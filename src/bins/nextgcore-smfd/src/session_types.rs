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
    #[serde(rename = "ETHERNET")]
    Ethernet,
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
    ethernet: bool,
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
            allowed: Allowed {
                ethernet: has(TypeYaml::Ethernet),
                ..allowed
            },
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
            ethernet: false,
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
        let all = types.is_empty();
        Self {
            ethernet: has("ETHERNET") || all,
            ..Self::of(has("IPV4"), has("IPV6"), has("IPV4V6") || all)
        }
    }

    pub fn and(self, other: Self) -> Self {
        Self {
            ipv4: self.ipv4 && other.ipv4,
            ipv6: self.ipv6 && other.ipv6,
            ipv4v6: self.ipv4v6 && other.ipv4v6,
            ethernet: self.ethernet && other.ethernet,
        }
    }

    /// The same IP versions, but not in one session.
    pub fn one_at_a_time(self) -> Self {
        Self {
            ipv4v6: false,
            ..self
        }
    }

    pub fn has_both_at_once(self) -> bool {
        self.ipv4v6
    }

    /// Whether a session may have an IPv6 prefix.
    pub fn has_ipv6(self) -> bool {
        self.ipv6
    }

    /// Whether the session of a request may have an IPv4 address, whatever narrows the types.
    pub fn may_have_ipv4(self, requested: Option<u8>) -> bool {
        self.ipv4 && requested != Some(pdu_session_type::IPV6)
    }

    /// Whether the session of a request may have the type Ethernet, whatever narrows the types.
    pub fn may_be_ethernet(self, requested: Option<u8>) -> bool {
        self.ethernet && requested.is_none_or(|t| t == pdu_session_type::ETHERNET)
    }

    /// Whether a session may have either IP version, together or alone. If not, that lasts,
    /// and the UE is told with cause #50 or #51 (TS 24.501 §6.4.1.3).
    pub fn has_either(self) -> bool {
        self.ipv4 && self.ipv6
    }

    /// The type for a request, with the 5GSM cause of the accept when the UE may not have the
    /// other IP version either. `Err` has the 5GSM cause of the refusal (TS 24.501 §6.4.1.4.1):
    /// #28 for Unstructured, for Ethernet where it is not allowed, and for an IP type where
    /// neither IPv4 nor IPv6 is. A UE that names no type gets Ethernet only without an IP type.
    pub fn select(self, requested: Option<u8>) -> Result<(u8, Option<u8>), u8> {
        use pdu_session_type::{ETHERNET, IPV4, IPV4V6, IPV6};
        const IPV4_ONLY: u8 = gsm_cause::PDU_SESSION_TYPE_IPV4_ONLY_ALLOWED;
        const IPV6_ONLY: u8 = gsm_cause::PDU_SESSION_TYPE_IPV6_ONLY_ALLOWED;
        match requested {
            Some(ETHERNET) if self.ethernet => Ok((ETHERNET, None)),
            Some(t) if ![IPV4, IPV6, IPV4V6].contains(&t) => {
                Err(gsm_cause::UNKNOWN_PDU_SESSION_TYPE)
            }
            Some(IPV4V6) if self.ipv4v6 => Ok((IPV4V6, None)),
            Some(IPV4V6) if self.has_either() => Ok((IPV4, None)),
            Some(IPV4V6) if self.ipv4 => Ok((IPV4, Some(IPV4_ONLY))),
            Some(IPV4V6) if self.ipv6 => Ok((IPV6, Some(IPV6_ONLY))),
            Some(IPV4) | None if self.ipv4 => Ok((IPV4, None)),
            Some(IPV6) | None if self.ipv6 => Ok((IPV6, None)),
            None if self.ethernet => Ok((ETHERNET, None)),
            _ if self.ipv4 => Err(IPV4_ONLY),
            _ if self.ipv6 => Err(IPV6_ONLY),
            _ => Err(gsm_cause::UNKNOWN_PDU_SESSION_TYPE),
        }
    }

    /// [`Self::select`] with what there is now: an IPv4 address (`v4`), and a prefix on a UPF
    /// that can serve it (`v6`), or a UPF that forwards frames (`switch`). A request for both IP
    /// versions gets the one there is, without a cause: the UE may ask for the other one later,
    /// in a session of its own.
    pub fn choose(
        self,
        requested: Option<u8>,
        v4: bool,
        v6: bool,
        switch: bool,
    ) -> Result<(u8, Option<u8>), Refused> {
        use pdu_session_type::{ETHERNET, IPV4, IPV4V6, IPV6};
        let (selected, cause) = self.select(requested).map_err(Refused::NotAllowed)?;
        match selected {
            IPV4V6 if v4 && v6 => Ok((IPV4V6, None)),
            IPV4 | IPV4V6 if v4 => Ok((IPV4, cause)),
            IPV6 if v6 => Ok((IPV6, cause)),
            ETHERNET if switch => Ok((ETHERNET, None)),
            _ if requested == Some(IPV4V6) && self.has_either() && v6 => Ok((IPV6, None)),
            _ => Err(Refused::NoneLeft),
        }
    }

    /// Whether a prefix is of use for the request, with an IPv4 address (`v4`) or without.
    pub fn wants_ipv6(self, requested: Option<u8>, v4: bool) -> bool {
        use pdu_session_type::{IPV4V6, IPV6};
        let with_prefix = self.choose(requested, v4, true, true);
        with_prefix.is_ok_and(|(t, _)| [IPV6, IPV4V6].contains(&t))
    }
}

/// Why a session gets no type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Its DNN or subscription does not have it. The 5GSM cause lasts: the UE does not ask again
    /// (TS 24.501 §6.4.1.4.3).
    NotAllowed(u8),
    /// It could have it at another time.
    NoneLeft,
}

/// Why a session goes without an IP version that it may have, or without Ethernet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortage {
    Ipv4Address,
    Ipv6Prefix,
    /// No UPF has shown that its tunnel to this SMF works.
    Tunnel,
    /// No UPF forwards the frames of the DNN (#3509).
    Switch,
}

impl Shortage {
    pub const ALL: [Self; 4] = [
        Self::Ipv4Address,
        Self::Ipv6Prefix,
        Self::Tunnel,
        Self::Switch,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Ipv4Address => "no_ipv4_address",
            Self::Ipv6Prefix => "no_ipv6_prefix",
            Self::Tunnel => "no_upf_tunnel",
            Self::Switch => "no_upf_ethernet",
        }
    }

    /// Count it, and tell the operator, who has to do something about it.
    pub fn note(self, dnn: &str, slice: Option<(u8, Option<&str>)>) {
        crate::session_metrics::observe_shortage(self);
        let what = match self {
            Self::Ipv4Address => "no IPv4 address is free; add a subnet to smf.session",
            Self::Ipv6Prefix => "no IPv6 prefix is free; add a subnet to smf.session",
            Self::Tunnel => {
                "no UPF has shown that its tunnel to the SMF works; see smf_upf_cp_tunnel_works"
            }
            Self::Switch => {
                "the UPF has no TAP device for this network instance; see its --ethernet-tap"
            }
        };
        let of = match slice {
            Some((sst, sd)) => format!("SST {sst}, SD {}", sd.unwrap_or("none")),
            None => "in EPS".into(),
        };
        log::warn!("DNN {dnn}, {of}: a session goes without a type that it may have: {what}");
    }
}

#[cfg(test)]
#[path = "tests/session_types.rs"]
mod tests;
