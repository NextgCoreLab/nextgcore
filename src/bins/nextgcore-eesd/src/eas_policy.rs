//! Which consumer may register which EAS, and at which addresses: `ees.eas_policy`.
//!
//! TS 29.558 §5.2.2.2.2 has the EES *"check if the service consumer is authorized
//! to register itself at EES"*. EASes of one application share their `easId` (TS
//! 23.558 §7.2.4), so a registered `easId` says nothing about who else may use it;
//! the operator's list does. It also bounds the endpoint, which discovery hands to
//! clients and by which an ACR record names its S-EAS.
//!
//! Checked on create, PUT and PATCH against the profile that would be stored. The
//! list is read at start-up only and registrations are held in memory only, so none
//! outlives the list it was checked against.
//!
//! Without a list, the `production` SBI profile refuses every registration and
//! `dev` admits them all.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};

use nextgcore_sbi::owner_binding::same_nf_instance_id;
use serde_yaml::Value;

use crate::types::{EasProfile, EndPoint};

/// The config key, under the `ees:` block.
pub const EAS_POLICY_KEY: &str = "eas_policy";

/// How many pairs of entries with something in common are named at start-up.
pub(crate) const MAX_OVERLAP_WARNINGS: usize = 10;

/// One address, in a form that compares by value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Address {
    /// An IPv4-mapped IPv6 address is the IPv4 one.
    Ip(IpAddr),
    /// Lower case, without the trailing dot.
    Name(String),
}

impl Address {
    /// A host: an IP address, or a host name.
    fn parse(host: &str) -> Option<Self> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(Self::Ip(ip.to_canonical()));
        }
        let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let label = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        // A last label of digits is an IPv4 address in a form not read here.
        let digits = |l: &str| l.bytes().all(|b| b.is_ascii_digit());
        let valid = name.len() <= 253
            && name.split('.').all(label)
            && !name.rsplit('.').next().is_some_and(digits);
        valid.then_some(Self::Name(name))
    }

    /// The host of an absolute URI. `None` for userinfo, and for whatever a client
    /// could read as another host.
    fn of_uri(uri: &str) -> Option<Self> {
        let (scheme, rest) = uri.split_once("://")?;
        let scheme_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.');
        if scheme.is_empty() || !scheme.bytes().all(scheme_char) {
            return None;
        }
        let authority = rest.split(['/', '?', '#']).next()?;
        let (host, port) = match authority.strip_prefix('[') {
            Some(literal) => {
                let (host, port) = literal.split_once(']')?;
                host.parse::<Ipv6Addr>().ok()?;
                (host, port)
            }
            None => authority.split_at(authority.find(':').unwrap_or(authority.len())),
        };
        if !port.is_empty() {
            port.strip_prefix(':')?.parse::<u16>().ok()?;
        }
        Self::parse(host)
    }

    /// Every address of `end_pt`; `None` when it has none or one cannot be read.
    fn all_of(end_pt: &EndPoint) -> Option<Vec<Self>> {
        let v4 = |a: &String| Some(Self::Ip(a.parse::<Ipv4Addr>().ok()?.into()));
        let v6 = |a: &String| {
            let ip = IpAddr::from(a.parse::<Ipv6Addr>().ok()?);
            Some(Self::Ip(ip.to_canonical()))
        };
        let uri = end_pt.uri.iter().map(|u| Self::of_uri(u));
        let fqdn = end_pt.fqdn.iter().map(|f| Self::parse(f));
        let all = uri
            .chain(fqdn)
            .chain(end_pt.ipv4_addrs.iter().flatten().map(v4))
            .chain(end_pt.ipv6_addrs.iter().flatten().map(v6))
            .collect::<Option<Vec<_>>>()?;
        (!all.is_empty()).then_some(all)
    }
}

/// An entry of `addresses`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Allowed {
    /// An address (a full-length prefix) or a prefix.
    Net(IpAddr, u8),
    /// This name, whatever it resolves to.
    Name(String),
}

/// The first `len` bits of `ip`. Only addresses of one family compare.
fn prefix(ip: IpAddr, len: u8) -> u128 {
    let cut = |bits: u128, unused: u32| bits.checked_shr(unused).unwrap_or(0);
    match ip {
        IpAddr::V4(ip) => cut(u32::from(ip).into(), 32 - u32::from(len)),
        IpAddr::V6(ip) => cut(ip.into(), 128 - u32::from(len)),
    }
}

impl Allowed {
    fn parse(entry: &str) -> Option<Self> {
        let Some((ip, len)) = entry.split_once('/') else {
            return Address::parse(entry).map(|a| match a {
                Address::Ip(ip) => Self::Net(ip, if ip.is_ipv4() { 32 } else { 128 }),
                Address::Name(name) => Self::Name(name),
            });
        };
        let given = ip.parse::<IpAddr>().ok()?;
        let len = len.parse::<u8>().ok()?;
        let ip = given.to_canonical();
        // An IPv4-mapped prefix is the IPv4 one.
        let (len, max) = match (given, ip) {
            (IpAddr::V6(_), IpAddr::V4(_)) => (len.checked_sub(96)?, 32),
            (IpAddr::V4(_), _) => (len, 32),
            _ => (len, 128),
        };
        // Bits after the prefix: the entry does not say what was meant.
        let exact = || match ip {
            IpAddr::V4(v4) => len == 32 || u32::from(v4) << len == 0,
            IpAddr::V6(v6) => len == 128 || u128::from(v6) << len == 0,
        };
        (len <= max && exact()).then_some(Self::Net(ip, len))
    }

    fn covers(&self, address: &Address) -> bool {
        match (self, address) {
            (Self::Net(net, len), Address::Ip(ip)) => {
                net.is_ipv4() == ip.is_ipv4() && prefix(*net, *len) == prefix(*ip, *len)
            }
            (Self::Name(a), Address::Name(b)) => a == b,
            _ => false,
        }
    }

    fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Net(a, a_len), Self::Net(b, b_len)) => {
                let len = *a_len.min(b_len);
                a.is_ipv4() == b.is_ipv4() && prefix(*a, len) == prefix(*b, len)
            }
            (a, b) => a == b,
        }
    }
}

/// What one consumer may register (an entry of `ees.eas_policy`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct EasPolicy {
    /// The identity this EES verifies.
    nf_instance_id: String,
    eas_ids: Vec<String>,
    addresses: Vec<Allowed>,
}

/// `ees.eas_policy` as this EES applies it. The default refuses everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EasPolicies {
    /// `None`: not configured.
    list: Option<Vec<EasPolicy>>,
    /// Whether an unconfigured list admits every registration: the `dev` profile.
    open_without_list: bool,
}

impl EasPolicies {
    /// From the config root. Absent or null: not configured. Anything malformed
    /// fails start-up.
    pub fn from_root(root: &Value, production: bool) -> Result<Self, String> {
        let list = match root.get("ees").and_then(|ees| ees.get(EAS_POLICY_KEY)) {
            None | Some(Value::Null) => None,
            Some(Value::Sequence(items)) => Some(entries(items)?),
            Some(_) => return Err(format!("ees.{EAS_POLICY_KEY} must be a list")),
        };
        Ok(Self {
            list,
            open_without_list: !production,
        })
    }

    /// Whether `caller`, the verified identity, may have `profile` registered.
    /// `Err` with what is not covered, for the log only.
    pub fn check(&self, caller: Option<&str>, profile: &EasProfile) -> Result<(), &'static str> {
        if self.list.is_none() && self.open_without_list {
            return Ok(());
        }
        let policy = caller
            .and_then(|id| {
                let mut list = self.list.iter().flatten();
                list.find(|p| same_nf_instance_id(&p.nf_instance_id, id))
            })
            .ok_or("consumer")?;
        if !policy.eas_ids.contains(&profile.eas_id) {
            return Err("easId");
        }
        // Every address given, as a client may use any.
        let addresses = Address::all_of(&profile.end_pt).ok_or("unreadable endPt")?;
        let covered = |a: &Address| policy.addresses.iter().any(|allowed| allowed.covers(a));
        if !addresses.iter().all(covered) {
            return Err("endPt");
        }
        Ok(())
    }

    /// What the operator should know at start-up, one line each.
    pub fn startup_warnings(&self) -> Vec<String> {
        let key = EAS_POLICY_KEY;
        let Some(list) = &self.list else {
            return vec![if self.open_without_list {
                format!(
                    "ees.{key} is not set: any consumer may register any EAS. The production SBI \
                     profile refuses every EAS registration until it is set (TS 29.558 §5.2.2.2.2)"
                )
            } else {
                format!(
                    "ees.{key} is not set: every EAS registration will be refused with 403. List \
                     the consumers with their EASes and addresses"
                )
            }];
        };
        let mut warnings = Vec::new();
        for (i, policy) in list.iter().enumerate() {
            for allowed in &policy.addresses {
                if let Allowed::Net(net, 0) = allowed {
                    warnings.push(format!(
                        "ees.{key}[{i}].addresses has {net}/0: {} may register its EASes at any \
                         IPv{} address",
                        policy.nf_instance_id,
                        if net.is_ipv4() { 4 } else { 6 }
                    ));
                }
            }
        }
        warnings.extend(pair_warnings(
            key,
            list,
            |a, b| {
                let common = |x: &Allowed| b.addresses.iter().any(|y| x.overlaps(y));
                a.addresses.iter().any(common)
            },
            "addresses in common: an EAS endpoint there does not tell the two consumers apart",
        ));
        warnings
    }
}

/// A line for each pair of entries of `ees.<key>` that `overlap`, up to
/// [`MAX_OVERLAP_WARNINGS`], and one for the rest.
pub(crate) fn pair_warnings<T>(
    key: &str,
    list: &[T],
    overlap: impl Fn(&T, &T) -> bool,
    what: &str,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut overlaps = 0;
    for (i, a) in list.iter().enumerate() {
        for (j, b) in list.iter().enumerate().skip(i + 1) {
            if overlap(a, b) {
                overlaps += 1;
                if overlaps <= MAX_OVERLAP_WARNINGS {
                    warnings.push(format!("ees.{key}[{i}] and [{j}] have {what}"));
                }
            }
        }
    }
    if overlaps > MAX_OVERLAP_WARNINGS {
        warnings.push(format!(
            "ees.{key}: {} more pairs of entries like that",
            overlaps - MAX_OVERLAP_WARNINGS
        ));
    }
    warnings
}

/// An entry of a list of what each consumer may register.
pub(crate) struct Entry<'a> {
    /// Its place in the config, for errors.
    at: String,
    map: &'a serde_yaml::Mapping,
}

impl<'a> Entry<'a> {
    /// Entry `i` of `ees.<key>`: a mapping with no member but `members`.
    pub(crate) fn parse(
        key: &str,
        i: usize,
        item: &'a Value,
        members: &[&str],
    ) -> Result<Self, String> {
        let at = format!("ees.{key}[{i}]");
        let map = item
            .as_mapping()
            .ok_or_else(|| format!("{at} must have the members {members:?}"))?;
        let known = |k: &&Value| k.as_str().is_some_and(|k| members.contains(&k));
        if let Some(unknown) = map.keys().find(|k| !known(k)) {
            return Err(format!("{at}: unknown member {unknown:?}"));
        }
        Ok(Self { at, map })
    }

    pub(crate) fn nf_instance_id(&self) -> Result<String, String> {
        self.map
            .get("nf_instance_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| uuid::Uuid::parse_str(id).is_ok())
            .map(str::to_string)
            .ok_or_else(|| format!("{}.nf_instance_id must be a UUID", self.at))
    }

    fn strings(&self, name: &str) -> Result<Vec<&'a str>, String> {
        self.map
            .get(name)
            .and_then(Value::as_sequence)
            .filter(|values| !values.is_empty())
            .and_then(|values| values.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
            .ok_or_else(|| format!("{}.{name} must be a non-empty list of strings", self.at))
    }

    /// A list of identifiers, which compare exactly.
    pub(crate) fn identifiers(&self, name: &str) -> Result<Vec<String>, String> {
        let ids = self.strings(name)?;
        if ids.iter().any(|id| id.is_empty() || id.trim() != *id) {
            return Err(format!("{}.{name} has an empty or padded entry", self.at));
        }
        Ok(ids.into_iter().map(str::to_string).collect())
    }

    /// The error for a second entry of one consumer.
    pub(crate) fn second(&self, nf_instance_id: &str) -> String {
        format!("{}: a second entry for {nf_instance_id}", self.at)
    }
}

fn entries(items: &[Value]) -> Result<Vec<EasPolicy>, String> {
    let mut policies: Vec<EasPolicy> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let members = ["nf_instance_id", "eas_ids", "addresses"];
        let entry = Entry::parse(EAS_POLICY_KEY, i, item, &members)?;
        let nf_instance_id = entry.nf_instance_id()?;
        let eas_ids = entry.identifiers("eas_ids")?;
        let addresses = entry
            .strings("addresses")?
            .into_iter()
            .map(|address| {
                Allowed::parse(address).ok_or_else(|| {
                    format!(
                        "{}.addresses: {address:?} is not an IP address, a prefix without bits \
                         after its length, or an FQDN",
                        entry.at
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let same = |p: &EasPolicy| same_nf_instance_id(&p.nf_instance_id, &nf_instance_id);
        if policies.iter().any(same) {
            return Err(entry.second(&nf_instance_id));
        }
        policies.push(EasPolicy {
            nf_instance_id,
            eas_ids,
            addresses,
        });
    }
    Ok(policies)
}

/// `None` until [`set_policies`].
static POLICIES: RwLock<Option<Arc<EasPolicies>>> = RwLock::new(None);

/// Publish the configured policy. Called once at start-up.
pub fn set_policies(policies: EasPolicies) {
    *POLICIES.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(policies));
}

/// The policy in force. Unset it refuses everything, but in unit tests, which
/// register EASes of their own, it admits everything.
pub fn policies() -> Arc<EasPolicies> {
    let set = POLICIES.read().unwrap_or_else(|e| e.into_inner()).clone();
    set.unwrap_or_else(|| {
        Arc::new(EasPolicies {
            list: None,
            open_without_list: cfg!(test),
        })
    })
}

#[cfg(test)]
fn unset_policies() {
    *POLICIES.write().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
#[path = "eas_policy_tests.rs"]
mod tests;
