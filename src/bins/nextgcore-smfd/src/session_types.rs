//! The type of a PDU session (#2668, TS 23.501 §5.8.2.2.1, TS 24.501 §6.4.1.3).
//!
//! A DNN has IPv4 sessions, unless `smf.pdu_session_types` names others for it. The
//! subscription and the UPF can narrow that, never widen it.

use crate::address_pools::{rank, Slice, SnssaiYaml};
use crate::policy::{gsm_cause, pdu_session_type};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
enum TypeYaml {
    #[serde(rename = "IPV4")]
    Ipv4,
    #[serde(rename = "IPV6")]
    Ipv6,
    #[serde(rename = "IPV4V6")]
    Ipv4v6,
}

/// One entry of `smf.pdu_session_types`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionTypesYaml {
    dnn: Option<String>,
    s_nssai: Option<SnssaiYaml>,
    allowed: Vec<TypeYaml>,
}

/// The types that a session may have. IPV4V6 allows each of its two parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowed {
    ipv4: bool,
    ipv6: bool,
    ipv4v6: bool,
}

/// A checked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnnTypes {
    dnn: Option<String>,
    slice: Option<Slice>,
    allowed: Allowed,
}

/// What this SMF's `smf.pdu_session_types` allows ([`Allowed::configured`]).
pub fn configured(dnn: &str, slice: Option<(u8, Option<&str>)>) -> Allowed {
    let handle = crate::smf_self();
    let types = handle
        .read()
        .map(|ctx| Allowed::configured(&ctx.session_types[..], dnn, slice));
    types.unwrap_or(Allowed::IPV4)
}

/// The 5GSM cause of an accept with the type `selected`, which the UE did not ask for.
pub fn only_allowed(selected: u8) -> u8 {
    match selected {
        pdu_session_type::IPV6 => gsm_cause::PDU_SESSION_TYPE_IPV6_ONLY_ALLOWED,
        _ => gsm_cause::PDU_SESSION_TYPE_IPV4_ONLY_ALLOWED,
    }
}

/// Check `smf.pdu_session_types`.
pub fn parse(entries: Vec<SessionTypesYaml>) -> Result<Vec<DnnTypes>, String> {
    let mut types: Vec<DnnTypes> = Vec::new();
    for (n, entry) in (1..).zip(entries) {
        let slice = entry.s_nssai.as_ref().map(SnssaiYaml::check).transpose();
        let slice = slice.map_err(|e| format!("entry {n}: {e}"))?;
        if entry.dnn.as_deref().is_some_and(|d| d.trim().is_empty()) {
            return Err(format!("entry {n}: the DNN is empty"));
        }
        if entry.allowed.is_empty() {
            return Err(format!("entry {n}: no type is allowed"));
        }
        if types
            .iter()
            .any(|t| (&t.dnn, &t.slice) == (&entry.dnn, &slice))
        {
            return Err(format!(
                "entry {n}: an entry before is for the same DNN and slice"
            ));
        }
        let has = |t| entry.allowed.contains(&t);
        let allowed = Allowed::of(
            has(TypeYaml::Ipv4),
            has(TypeYaml::Ipv6),
            has(TypeYaml::Ipv4v6),
        );
        types.push(DnnTypes {
            dnn: entry.dnn,
            slice,
            allowed,
        });
    }
    Ok(types)
}

impl DnnTypes {
    pub fn has_ipv6(&self) -> bool {
        self.allowed.ipv6
    }
}

impl Allowed {
    pub const IPV4: Self = Self::of(true, false, false);

    const fn of(ipv4: bool, ipv6: bool, ipv4v6: bool) -> Self {
        Self {
            ipv4: ipv4 || ipv4v6,
            ipv6: ipv6 || ipv4v6,
            ipv4v6,
        }
    }

    /// What the entry that names the DNN and slice most closely allows, else IPv4.
    pub fn configured(types: &[DnnTypes], dnn: &str, slice: Option<(u8, Option<&str>)>) -> Self {
        let named = types
            .iter()
            .filter_map(|t| Some((rank(&t.dnn, &t.slice, dnn, slice)?, t.allowed)));
        named
            .max_by_key(|(rank, _)| *rank)
            .map_or(Self::IPV4, |(_, allowed)| allowed)
    }

    /// The types of a subscription (`PduSessionType`, TS 29.571 §5.4.3.3). It allows all
    /// when it names none.
    pub fn subscribed(types: &[String]) -> Self {
        let has = |t: &str| types.iter().any(|s| s == t);
        Self::of(has("IPV4"), has("IPV6"), has("IPV4V6") || types.is_empty())
    }

    pub fn and(self, other: Self) -> Self {
        Self {
            ipv4: self.ipv4 && other.ipv4,
            ipv6: self.ipv6 && other.ipv6,
            ipv4v6: self.ipv4v6 && other.ipv4v6,
        }
    }

    /// Whether a session may have an IPv6 prefix.
    pub fn has_ipv6(self) -> bool {
        self.ipv6
    }

    /// Without IPv6.
    pub fn ipv4_only(self) -> Self {
        Self::of(self.ipv4, false, false)
    }

    /// Whether the session of a request may have an IPv4 address, whatever narrows the types.
    pub fn may_have_ipv4(self, requested: Option<u8>) -> bool {
        self.ipv4 && requested != Some(pdu_session_type::IPV6)
    }

    /// The type for a request, with the 5GSM cause of the accept when it is not what the UE
    /// asked for. `Err` has the cause of the refusal; `None` in it: neither IPv4 nor IPv6
    /// is allowed.
    pub fn select(self, requested: Option<u8>) -> Result<(u8, Option<u8>), Option<u8>> {
        use pdu_session_type::{IPV4, IPV4V6, IPV6};
        const IPV4_ONLY: u8 = gsm_cause::PDU_SESSION_TYPE_IPV4_ONLY_ALLOWED;
        const IPV6_ONLY: u8 = gsm_cause::PDU_SESSION_TYPE_IPV6_ONLY_ALLOWED;
        match requested {
            Some(IPV4V6) if self.ipv4v6 => Ok((IPV4V6, None)),
            Some(IPV4V6) if self.ipv4 => Ok((IPV4, Some(IPV4_ONLY))),
            Some(IPV4V6) if self.ipv6 => Ok((IPV6, Some(IPV6_ONLY))),
            Some(IPV4) | None if self.ipv4 => Ok((IPV4, None)),
            Some(IPV6) | None if self.ipv6 => Ok((IPV6, None)),
            _ if self.ipv4 => Err(Some(IPV4_ONLY)),
            _ if self.ipv6 => Err(Some(IPV6_ONLY)),
            _ => Err(None),
        }
    }
}

#[cfg(test)]
#[path = "tests/session_types.rs"]
mod tests;
