//! BSF Context Management
//!
//! Port of src/bsf/context.c - BSF context with session management and IP address hashing
//!
//! # Durability: this is a MEMORY-ONLY NF, by decision
//!
//! Every resource held here — PDU-session bindings, UE bindings, MBS bindings and
//! event subscriptions — lives in process memory and is lost on restart. The
//! `bsf_bindings` MongoDB helpers below exist, but the daemon never calls
//! `nextgcore_mongoc_init` / `nextgcore_dbi_init`, so every upsert, delete and load
//! does nothing; one line at the start says so. There is no config key and no
//! environment variable that would supply a database URI.
//!
//! **Restoring bindings would be worse than losing them**, which is why this is a
//! decision and not a gap. A TS 29.521 binding is a LIVE association between a UE's
//! PDU session and the PCF currently serving it. While the BSF is down that
//! association can change — the session can be released, or another PCF can take it
//! over — so a restored binding asserts a fact that may no longer hold, and a
//! consumer reading it is told the WRONG PCF. "No binding" makes the consumer
//! re-discover; a wrong binding makes it send policy traffic to a PCF that does not
//! serve the session.
//!
//! Restoring subscriptions ALONE would be worse still, and is specifically not
//! done: a subscriber that survived a restart while its bindings did not would
//! either be notified about nothing, or — if the sweep read absent bindings as
//! removed — be told bindings "deregistered" that were simply never restored, which
//! is a fabricated event.
//!
//! Consumers must therefore re-register their bindings and re-subscribe after a
//! restart. `docs-book/src/configuration/bsf.md` states this for interop partners,
//! and `tests::bsfd_is_declared_memory_only` fails if a future change initialises
//! the DBI layer without updating that page — so the posture cannot quietly stop
//! being true. The same page records what would have to change to make it durable,
//! bindings first and subscriptions with them.

use crate::notify::{Outbox, SessionChange, Side, SnssaiDnnPair};
use crate::stale::{Batch, CleanUp, CleanUpCallback, Kind};
use crate::table::{AskedAbout, HasCleanUp, Keyed, KeyedTable, SessTable};
use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use nextgcore_dbi::mongoc::{nextgcore_mongoc, DbiError, DbiResult};
use nextgcore_dbi::run_blocking;

/// Maximum number of IP addresses for PCF
pub const MAX_NUM_OF_PCF_IP: usize = 8;

/// S-NSSAI (Single Network Slice Selection Assistance Information)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SNssai {
    pub sst: u8,
    pub sd: Option<u32>,
}

impl SNssai {
    pub fn new(sst: u8, sd: Option<u32>) -> Self {
        Self { sst, sd }
    }

    /// Create S-NSSAI from SST and SD values
    pub fn from_sst_sd(sst: u8, sd: u32) -> Self {
        let sd_opt = if sd == 0xFFFFFF { None } else { Some(sd) };
        Self { sst, sd: sd_opt }
    }

    /// Whether both name one slice. The SD FFFFFF says "no SD" (TS 23.003 §28.4.2).
    pub fn is_same(&self, other: &Self) -> bool {
        let sd = |s: &Self| s.sd.filter(|sd| *sd != 0xFF_FFFF);
        self.sst == other.sst && sd(self) == sd(other)
    }

    /// As `Snssai` (TS 29.571 §5.4.4.2).
    pub fn json(&self) -> serde_json::Value {
        match self.sd {
            Some(sd) => serde_json::json!({ "sst": self.sst, "sd": format!("{sd:06x}") }),
            None => serde_json::json!({ "sst": self.sst }),
        }
    }

    /// Convert SD to string representation
    pub fn sd_to_string(&self) -> Option<String> {
        self.sd.map(|sd| format!("{sd:06X}"))
    }

    /// Parse SD from string
    pub fn sd_from_string(s: &str) -> Option<u32> {
        u32::from_str_radix(s, 16).ok()
    }
}

/// PCF IP endpoint information
#[derive(Debug, Clone, Default)]
pub struct PcfIpEndpoint {
    pub addr: Option<String>,
    pub addr6: Option<String>,
    pub is_port: bool,
    pub port: u16,
}

/// PCF for UE binding (TS 29.521 §4.2.2.3, pcf-ue-bindings resource).
/// Keyed by `binding_id`; discoverable by supi or gpsi.
#[derive(Debug, Clone, Default)]
pub struct PcfUeBinding {
    pub binding_id: String,
    pub supi: Option<String>,
    pub gpsi: Option<String>,
    pub pcf_fqdn: Option<String>,
    pub pcf_ip: Vec<PcfIpEndpoint>,
    pub pcf_id: Option<String>,
    pub pcf_set_id: Option<String>,
    pub bind_level: Option<String>,
    pub recovery_time: Option<String>,
    // NOTE: no pcf_diam_host / pcf_diam_realm here. Those ARE valid members of
    // PcfBinding (the PDU-session binding, TS29521_Nbsf_Management.yaml:1097)
    // and PcfBindingPatch (:1176), and the PDU path stores them -- but
    // PcfForUeBinding (:1390-1420) does not define them, so emitting them here
    // polluted the resource representation.
    pub management_features: u64,
    /// #1937: the verified identity of the PCF that registered it
    /// (`nextgcore_sbi::owner_binding`); only it may update or delete it.
    pub owner: Option<String>,
    /// When its PCF is asked whether it is still valid (#3210).
    pub clean_up: CleanUp,
}

/// PCF for MBS binding (TS 29.521 §4.2.2.4, pcf-mbs-bindings resource).
/// Keyed by `binding_id`; discoverable by `mbs_session_id`.
#[derive(Debug, Clone)]
pub struct PcfMbsBinding {
    pub binding_id: String,
    /// MBS Session ID as received. TS 29.571 `MbsSessionId` is an OBJECT
    /// (`anyOf` tmgi / ssm, plus optional nid), not a scalar -- it is stored
    /// verbatim so the create response and GET can echo the representation the
    /// consumer sent, and matched via [`mbs_session_key`] rather than by text.
    pub mbs_session_id: serde_json::Value,
    pub pcf_fqdn: Option<String>,
    pub pcf_ip: Vec<PcfIpEndpoint>,
    pub pcf_id: Option<String>,
    pub pcf_set_id: Option<String>,
    pub bind_level: Option<String>,
    pub recovery_time: Option<String>,
    pub management_features: u64,
    /// #1937: the verified identity of the PCF that registered it
    /// (`nextgcore_sbi::owner_binding`); only it may update or delete it.
    pub owner: Option<String>,
    /// When its PCF is asked whether it is still valid (#3210).
    pub clean_up: CleanUp,
}

fn ue_supi_key(supi: &str) -> String {
    format!("supi:{supi}")
}

fn ue_gpsi_key(gpsi: &str) -> String {
    format!("gpsi:{gpsi}")
}

impl Keyed for PcfUeBinding {
    fn binding_id(&self) -> &str {
        &self.binding_id
    }

    fn keys(&self) -> Vec<String> {
        let supi = self.supi.as_deref().map(ue_supi_key);
        let gpsi = self.gpsi.as_deref().map(ue_gpsi_key);
        supi.into_iter().chain(gpsi).collect()
    }
}

impl Keyed for PcfMbsBinding {
    fn binding_id(&self) -> &str {
        &self.binding_id
    }

    fn keys(&self) -> Vec<String> {
        mbs_session_key(&self.mbs_session_id).into_iter().collect()
    }
}

impl HasCleanUp for PcfUeBinding {
    fn clean_up(&self) -> &CleanUp {
        &self.clean_up
    }

    fn clean_up_mut(&mut self) -> &mut CleanUp {
        &mut self.clean_up
    }
}

impl HasCleanUp for PcfMbsBinding {
    fn clean_up(&self) -> &CleanUp {
        &self.clean_up
    }

    fn clean_up_mut(&mut self) -> &mut CleanUp {
        &mut self.clean_up
    }
}

/// Canonical comparison key for a TS 29.571 `MbsSessionId`.
///
/// Two objects can denote the SAME session yet differ byte-for-byte: JSON key
/// order is not significant, and `Tmgi.mbsServiceId` is `^[A-Fa-f0-9]{6}$` so
/// `0A1B2C` and `0a1b2c` are the same service. Comparing serialized text would
/// therefore make discovery miss a binding the consumer had just created, and
/// would let a duplicate registration slip past the EXISTING_BINDING_INFO_FOUND
/// check. Reducing to an order-independent, case-folded key fixes both.
///
/// `None` when the value carries neither a usable `tmgi` nor `ssm`, so a
/// malformed id never compares equal to anything (including another malformed
/// one).
pub fn mbs_session_key(v: &serde_json::Value) -> Option<String> {
    let obj = v.as_object()?;
    let nid = obj
        .get("nid")
        .and_then(|n| n.as_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if let Some(tmgi) = obj.get("tmgi").and_then(|t| t.as_object()) {
        let svc = tmgi.get("mbsServiceId").and_then(|s| s.as_str())?;
        let plmn = tmgi.get("plmnId").and_then(|p| p.as_object())?;
        let mcc = plmn.get("mcc").and_then(|s| s.as_str())?;
        let mnc = plmn.get("mnc").and_then(|s| s.as_str())?;
        return Some(format!(
            "tmgi:{}:{}:{}:{}",
            svc.to_ascii_lowercase(),
            mcc,
            mnc,
            nid
        ));
    }
    if let Some(ssm) = obj.get("ssm").and_then(|s| s.as_object()) {
        // IpAddr is itself a oneOf (ipv4Addr / ipv6Addr / ipv6Prefix); fold the
        // whole address object to a stable string rather than assuming a form.
        let fold = |k: &str| -> Option<String> {
            let a = ssm.get(k)?;
            match a {
                serde_json::Value::String(s) => Some(s.to_ascii_lowercase()),
                serde_json::Value::Object(m) => {
                    let mut parts: Vec<String> = m
                        .iter()
                        .filter_map(|(k, v)| {
                            v.as_str()
                                .map(|s| format!("{k}={}", s.to_ascii_lowercase()))
                        })
                        .collect();
                    parts.sort();
                    Some(parts.join(","))
                }
                _ => None,
            }
        };
        let src = fold("sourceIpAddr")?;
        let dst = fold("destIpAddr")?;
        return Some(format!("ssm:{src}:{dst}:{nid}"));
    }
    None
}

/// IPv6 prefix structure
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Ipv6Prefix {
    pub len: u8,
    pub addr6: [u8; 16],
}

impl Ipv6Prefix {
    pub fn from_string(prefix_str: &str) -> Option<Self> {
        let parts: Vec<&str> = prefix_str.split('/').collect();
        if parts.len() != 2 {
            return None;
        }

        let addr: Ipv6Addr = parts[0].parse().ok()?;
        let len: u8 = parts[1].parse().ok()?;

        Some(Self {
            len,
            addr6: addr.octets(),
        })
    }

    /// Get hash key bytes (prefix length / 8 + 1 bytes)
    pub fn hash_key(&self) -> Vec<u8> {
        let key_len = (self.len as usize >> 3) + 1;
        let mut key = vec![self.len];
        key.extend_from_slice(&self.addr6[..key_len.min(16)]);
        key
    }

    /// TS 29.521 §4.2.4.2: true when `addr` is within the address range covered
    /// by this prefix, i.e. the first `len` bits of `addr` equal the first `len`
    /// bits of the prefix. The final partial byte (when `len` is not a multiple
    /// of 8) is compared under a high-bit mask.
    pub fn contains(&self, addr: &Ipv6Addr) -> bool {
        let len = self.len as usize;
        if len > 128 {
            return false;
        }
        let octets = addr.octets();
        let full_bytes = len / 8;
        if self.addr6[..full_bytes] != octets[..full_bytes] {
            return false;
        }
        let rem_bits = len % 8;
        if rem_bits != 0 {
            let mask: u8 = 0xFFu8 << (8 - rem_bits);
            if (self.addr6[full_bytes] & mask) != (octets[full_bytes] & mask) {
                return false;
            }
        }
        true
    }

    /// True when the (typically /128) `query` prefix's address falls within this
    /// prefix. The query's own length is ignored; its address is treated as a
    /// single host address per the longest-prefix-match rule.
    pub fn contains_prefix(&self, query: &Ipv6Prefix) -> bool {
        self.contains(&Ipv6Addr::from(query.addr6))
    }
}

impl fmt::Display for Ipv6Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let addr = Ipv6Addr::from(self.addr6);
        write!(f, "{addr}/{}", self.len)
    }
}

// The RFC 3339 migration, copy 6 of 6: bsfd's own `rfc3339_to_epoch` used to live
// here. It is now `nextgcore_sbi::datetime::rfc3339_to_epoch_signed`, re-exported
// below under the old name so every call site reads unchanged.
//
// This copy was the one that could NOT simply be deleted, because it disagreed with
// the shared module rather than duplicating it: bsfd's parser APPLIED a numeric
// `±HH:MM` offset while the shared one refused any non-UTC offset outright. And bsfd
// was using BOTH: its own for the BINDING's `expiry` (`BsfSess::set_expiry`, and the
// ingress validation in `lib.rs`), and the shared one for the SUBSCRIPTION's
// `expiry` in the #98 matcher below. So the same RFC 3339 field name on two
// resources was parsed two ways in one daemon, and the disagreement was a live
// FAIL-OPEN bug on the subscription side: `lib.rs` stores a subscription's `expiry`
// verbatim with no validation, so a conformant `+02:00` value was accepted, the
// matcher's shared parser returned `None`, and `None` was read as "no deadline" --
// the subscription never expired and notifications kept being delivered to a lapsed
// subscriber.
//
// Resolved by teaching the shared parser to apply the offset -- see the reasoning on
// `rfc3339_to_epoch_signed` -- rather than by narrowing bsfd, which would have made
// bsfd reject conformant timestamps it accepts today.
pub use nextgcore_sbi::datetime::rfc3339_to_epoch_signed as rfc3339_to_epoch;

/// Current Unix epoch seconds.
pub fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Normalize a MAC address to the TS 29.571 MacAddr48 canonical form
/// (lowercase, `-` separated). Returns `None` when the input is not a valid
/// 48-bit MAC address.
pub fn normalize_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = if s.contains('-') {
        s.split('-').collect()
    } else {
        s.split(':').collect()
    };
    if parts.len() != 6
        || parts
            .iter()
            .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("-"),
    )
}

/// Discovery filter for TS 29.521 GET /pcfBindings query parameters.
#[derive(Debug, Clone, Default)]
pub struct BindingFilter {
    pub ipv4addr: Option<String>,
    pub ipv6prefix: Option<String>,
    pub mac_addr48: Option<String>,
    pub supi: Option<String>,
    pub gpsi: Option<String>,
    pub dnn: Option<String>,
    pub ip_domain: Option<String>,
    pub snssai: Option<SNssai>,
}

impl BindingFilter {
    /// At least one UE identity/address parameter must be present.
    pub fn has_ue_identifier(&self) -> bool {
        self.ipv4addr.is_some()
            || self.ipv6prefix.is_some()
            || self.mac_addr48.is_some()
            || self.supi.is_some()
            || self.gpsi.is_some()
    }

    /// TS 29.521 §4.2.4.2: a discovery query "shall include: UE address",
    /// where a UE address is one of `ipv4Addr` / `ipv6Prefix` / `macAddr48`.
    /// SUPI/GPSI/DNN/S-NSSAI are supplementary "may include" filters and do
    /// not by themselves satisfy the mandatory UE-address requirement.
    pub fn has_ue_address(&self) -> bool {
        self.ipv4addr.is_some() || self.ipv6prefix.is_some() || self.mac_addr48.is_some()
    }

    /// The first UE address parameter whose value is not an address (#3161).
    pub fn malformed_ue_address(&self) -> Option<&'static str> {
        let bad =
            |v: &Option<String>, parses: fn(&str) -> bool| v.as_deref().is_some_and(|v| !parses(v));
        if bad(&self.ipv4addr, |v| v.parse::<Ipv4Addr>().is_ok()) {
            return Some("ipv4Addr");
        }
        if bad(&self.ipv6prefix, |v| parse_query_ipv6(v).is_some()) {
            return Some("ipv6Prefix");
        }
        bad(&self.mac_addr48, |v| normalize_mac(v).is_some()).then_some("macAddr48")
    }
}

/// Parse a discovery IPv6 query value into a host address, accepting both the
/// bare-address form (`2001:db8::1`) and the `addr/len` form (`2001:db8::1/128`)
/// the TS 29.521 spec describes ("formatted as … /128"). The prefix length, if
/// present, is ignored — the query is always treated as a single host address.
pub(crate) fn parse_query_ipv6(v: &str) -> Option<Ipv6Addr> {
    let addr_part = v.split('/').next().unwrap_or(v);
    addr_part.parse::<Ipv6Addr>().ok()
}

/// An IPv4 CIDR (`a.b.c.d/n`), or an address alone, which is a /32.
pub(crate) fn ipv4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let Some((net, len)) = cidr.split_once('/') else {
        return Some((cidr.parse().ok()?, 32));
    };
    let len = len.parse().ok().filter(|len| *len <= 32)?;
    Some((net.parse().ok()?, len))
}

/// True when `addr` falls within the IPv4 CIDR `cidr`.
fn ipv4_in_cidr(addr: Ipv4Addr, cidr: &str) -> bool {
    ipv4_cidr(cidr).is_some_and(|(net, len)| {
        let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
        (u32::from(addr) & mask) == (u32::from(net) & mask)
    })
}

/// True when `addr` falls within the IPv6 CIDR `cidr` (`addr/len`).
fn ipv6_in_cidr(addr: &Ipv6Addr, cidr: &str) -> bool {
    Ipv6Prefix::from_string(cidr).is_some_and(|p| p.contains(addr))
}

/// BSF Session structure
/// Port of bsf_sess_t from context.h
#[derive(Debug, Clone)]
pub struct BsfSess {
    /// Key in the session list. Internal: it starts at 1 in every process and is
    /// never sent.
    pub id: u64,
    /// `{bindingId}` of the resource (TS 29.521 §5.3.3): not guessable, and not
    /// given again by a later process (#3010).
    pub binding_id: String,

    /// SUPI (Subscription Permanent Identifier)
    pub supi: Option<String>,
    /// GPSI (Generic Public Subscription Identifier)
    pub gpsi: Option<String>,

    /// IPv4 address string
    pub ipv4addr_string: Option<String>,
    /// IPv6 prefix string
    pub ipv6prefix_string: Option<String>,
    /// MAC address (TS 29.571 MacAddr48, canonical lowercase `-` form).
    /// Supports MAC-only bindings for Ethernet PDU sessions (no UE IP).
    pub mac_addr48: Option<String>,
    /// IPv4 address domain identifier (ipDomain)
    pub ip_domain: Option<String>,
    /// Binding expiry as RFC 3339 DateTime (TS 29.571 DateTime)
    pub expiry: Option<String>,
    /// Parsed expiry (Unix epoch seconds), derived from `expiry`
    pub expiry_epoch: Option<i64>,

    /// IPv4 frame route list
    pub ipv4_frame_route_list: Vec<String>,
    /// IPv6 frame route list
    pub ipv6_frame_route_list: Vec<String>,

    /// Parsed IPv4 address
    pub ipv4addr: Option<u32>,
    /// Parsed IPv6 prefix
    pub ipv6prefix: Option<Ipv6Prefix>,

    /// S-NSSAI
    pub s_nssai: SNssai,
    /// DNN (Data Network Name)
    pub dnn: Option<String>,

    /// PCF FQDN hosting Npcf_PolicyAuthorization (TS 29.521 PcfBinding.pcfFqdn)
    pub pcf_fqdn: Option<String>,
    /// PCF IP endpoints (PcfBinding.pcfIpEndPoints)
    pub pcf_ip: Vec<PcfIpEndpoint>,
    /// FQDN of the PCF hosting **Npcf_SMPolicyControl**
    /// (PcfBinding.pcfSmFqdn, TS29521_Nbsf_Management.yaml:1101). This is a
    /// DISTINCT endpoint from pcf_fqdn above, and it is what the SamePcf
    /// duplicate-detection 403 must advertise -- BindingResp (the ExtProblemDetails
    /// extension) defines pcfSmFqdn / pcfSmIpEndPoints, not the
    /// PolicyAuthorization address.
    pub pcf_sm_fqdn: Option<String>,
    /// IP end points of the PCF hosting Npcf_SMPolicyControl
    /// (PcfBinding.pcfSmIpEndPoints, :1104).
    pub pcf_sm_ip: Vec<PcfIpEndpoint>,
    /// PCF instance ID (TS 29.512 NF instance ID, bsfd-08)
    pub pcf_id: Option<String>,
    /// PCF set ID (bsfd-08)
    pub pcf_set_id: Option<String>,
    /// PCF binding level: NF_SET or NF_INSTANCE (bsfd-08)
    pub bind_level: Option<String>,
    /// PCF recovery time as RFC 3339 DateTime (TS 23.527, bsfd-08)
    pub recovery_time: Option<String>,
    /// PCF Diameter host for Rx interface (bsfd-08)
    pub pcf_diam_host: Option<String>,
    /// PCF Diameter realm for Rx interface (bsfd-08)
    pub pcf_diam_realm: Option<String>,

    /// SBI management features
    pub management_features: u64,

    /// When its PCF is asked whether it is still valid (#3009).
    pub clean_up: CleanUp,

    /// #1937: the verified identity of the PCF that registered this binding
    /// (`nextgcore_sbi::owner_binding`); only it may update or deregister it
    /// (TS 29.521 §5.2.2.3, §5.2.2.4). `None` when the creator proved none
    /// (dev), or for a binding restored from before #1937, which is frozen
    /// under the production profile.
    pub owner: Option<String>,
}

/// SBI feature flag for binding update
pub const SBI_NBSF_MANAGEMENT_BINDING_UPDATE: u64 = 1 << 0;

impl BsfSess {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            binding_id: nextgcore_sbi::owner_binding::unguessable_id(),
            supi: None,
            gpsi: None,
            ipv4addr_string: None,
            ipv6prefix_string: None,
            mac_addr48: None,
            ip_domain: None,
            expiry: None,
            expiry_epoch: None,
            ipv4_frame_route_list: Vec::new(),
            ipv6_frame_route_list: Vec::new(),
            ipv4addr: None,
            ipv6prefix: None,
            s_nssai: SNssai::default(),
            dnn: None,
            pcf_fqdn: None,
            pcf_sm_fqdn: None,
            pcf_sm_ip: Vec::new(),
            pcf_ip: Vec::new(),
            pcf_id: None,
            pcf_set_id: None,
            bind_level: None,
            recovery_time: None,
            pcf_diam_host: None,
            pcf_diam_realm: None,
            owner: None,
            clean_up: CleanUp::default(),
            management_features: SBI_NBSF_MANAGEMENT_BINDING_UPDATE,
        }
    }

    /// Set IPv4 address from string
    pub fn set_ipv4addr(&mut self, ipv4addr_string: &str) -> bool {
        match ipv4addr_string.parse::<Ipv4Addr>() {
            Ok(addr) => {
                self.ipv4addr = Some(u32::from(addr));
                self.ipv4addr_string = Some(ipv4addr_string.to_string());
                true
            }
            Err(_) => {
                log::error!("Failed to parse IPv4 address: {ipv4addr_string}");
                false
            }
        }
    }

    /// Set IPv6 prefix from string
    pub fn set_ipv6prefix(&mut self, ipv6prefix_string: &str) -> bool {
        match Ipv6Prefix::from_string(ipv6prefix_string) {
            Some(prefix) => {
                self.ipv6prefix = Some(prefix);
                self.ipv6prefix_string = Some(ipv6prefix_string.to_string());
                true
            }
            None => {
                log::error!("Failed to parse IPv6 prefix: {ipv6prefix_string}");
                false
            }
        }
    }

    /// Set MAC address (normalized); returns false on invalid MAC.
    pub fn set_mac_addr48(&mut self, mac: &str) -> bool {
        match normalize_mac(mac) {
            Some(m) => {
                self.mac_addr48 = Some(m);
                true
            }
            None => {
                log::error!("Failed to parse MAC address: {mac}");
                false
            }
        }
    }

    /// Set the UE IPv4 address, or clear it and with it the `ipDomain` (TS 29.521
    /// §4.2.5.2). `false`, and no change, when it does not parse. The lookups follow
    /// when the session is stored ([`BsfContext::sess_update`]), as for the two below.
    pub fn set_ue_ipv4(&mut self, value: Option<&str>) -> bool {
        if let Some(v) = value {
            return self.set_ipv4addr(v);
        }
        self.ipv4addr = None;
        self.ipv4addr_string = None;
        self.ip_domain = None;
        true
    }

    /// Set or clear the UE IPv6 prefix.
    pub fn set_ue_ipv6(&mut self, value: Option<&str>) -> bool {
        if let Some(v) = value {
            return self.set_ipv6prefix(v);
        }
        self.ipv6prefix = None;
        self.ipv6prefix_string = None;
        true
    }

    /// Set or clear the UE MAC address.
    pub fn set_ue_mac(&mut self, value: Option<&str>) -> bool {
        if let Some(v) = value {
            return self.set_mac_addr48(v);
        }
        self.mac_addr48 = None;
        true
    }

    /// Set expiry from an RFC 3339 DateTime; returns false on parse failure.
    pub fn set_expiry(&mut self, expiry: &str) -> bool {
        match rfc3339_to_epoch(expiry) {
            Some(epoch) => {
                self.expiry = Some(expiry.to_string());
                self.expiry_epoch = Some(epoch);
                true
            }
            None => {
                log::error!("Failed to parse RFC 3339 expiry: {expiry}");
                false
            }
        }
    }

    /// True when the binding has an expiry in the past.
    pub fn is_expired(&self, now: i64) -> bool {
        self.expiry_epoch.is_some_and(|e| e <= now)
    }

    /// TS 29.521 §4.2.4.2: true when an IPv4 query address is covered by any of
    /// this binding's `ipv4FrameRouteList` CIDRs.
    pub fn ipv4_in_frame_routes(&self, addr: Ipv4Addr) -> bool {
        self.ipv4_frame_route_list
            .iter()
            .any(|r| ipv4_in_cidr(addr, r))
    }

    /// TS 29.521 §4.2.4.2: true when an IPv6 query address is covered by any of
    /// this binding's `ipv6FrameRouteList` CIDRs.
    pub fn ipv6_in_frame_routes(&self, addr: &Ipv6Addr) -> bool {
        self.ipv6_frame_route_list
            .iter()
            .any(|r| ipv6_in_cidr(addr, r))
    }

    /// Longest prefix length (0..=128) by which this binding matches the IPv6
    /// query `addr`, considering both the primary UE prefix and any
    /// `ipv6FrameRouteList` route that contains it. Used for longest-prefix
    /// selection across candidate bindings (TS 29.521 §4.2.4.2).
    pub fn ipv6_best_match_len(&self, addr: &Ipv6Addr) -> Option<u8> {
        let mut best: Option<u8> = None;
        if let Some(ref p) = self.ipv6prefix {
            if p.contains(addr) {
                best = Some(best.map_or(p.len, |b| b.max(p.len)));
            }
        }
        for r in &self.ipv6_frame_route_list {
            if let Some(p) = Ipv6Prefix::from_string(r) {
                if p.contains(addr) {
                    best = Some(best.map_or(p.len, |b| b.max(p.len)));
                }
            }
        }
        best
    }

    /// True when this binding matches every provided discovery filter.
    ///
    /// IPv4/IPv6 addresses match either the binding's primary UE address (exact
    /// for IPv4, longest-prefix containment for IPv6) or any framed route. MAC
    /// and the remaining identity filters match exactly (DNN case-insensitively).
    pub fn matches(&self, f: &BindingFilter) -> bool {
        f.ipv4addr
            .as_deref()
            .is_none_or(|v| match v.parse::<Ipv4Addr>() {
                Ok(addr) => {
                    self.ipv4addr_string.as_deref() == Some(v) || self.ipv4_in_frame_routes(addr)
                }
                // Unparseable query: fall back to exact string comparison.
                Err(_) => self.ipv4addr_string.as_deref() == Some(v),
            })
            && f.ipv6prefix
                .as_deref()
                .is_none_or(|v| match parse_query_ipv6(v) {
                    Some(addr) => {
                        self.ipv6prefix.as_ref().is_some_and(|p| p.contains(&addr))
                            || self.ipv6_in_frame_routes(&addr)
                    }
                    // Unparseable query: fall back to exact string comparison.
                    None => self.ipv6prefix_string.as_deref() == Some(v),
                })
            && f.mac_addr48
                .as_deref()
                .is_none_or(|v| normalize_mac(v).is_some_and(|v| self.mac_addr48 == Some(v)))
            && f.supi
                .as_deref()
                .is_none_or(|v| self.supi.as_deref() == Some(v))
            && f.gpsi
                .as_deref()
                .is_none_or(|v| self.gpsi.as_deref() == Some(v))
            && f.dnn.as_deref().is_none_or(|v| {
                self.dnn
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case(v))
            })
            && f.ip_domain
                .as_deref()
                .is_none_or(|v| self.ip_domain.as_deref() == Some(v))
            && f.snssai
                .as_ref()
                .is_none_or(|v| self.s_nssai.sst == v.sst && self.s_nssai.sd == v.sd)
    }

    /// Check if session has PCF IP information
    pub fn has_pcf_ip(&self) -> bool {
        !self.pcf_ip.is_empty()
    }

    /// Get number of PCF IP endpoints
    pub fn num_of_pcf_ip(&self) -> usize {
        self.pcf_ip.len()
    }
}

/// BSF Context - main context structure for BSF
/// Port of bsf_context_t from context.h
/// An Individual Nbsf_Management event subscription (TS 29.521 §4.2.6,
/// `BsfSubscription`).
///
/// Before #98 there was no subscription surface at all: `/subscriptions` was
/// unrouted (405) and the only thing resembling it was a 501 stub on a
/// `pcfBindings/{id}/subscriptions` path the spec does not define. So a consumer —
/// typically a PCF detecting a binding created by a DIFFERENT PCF, or an AF/NWDAF
/// reacting to teardown — could not learn about binding changes at all.
#[derive(Debug, Clone, Default)]
pub struct BsfSubscription {
    /// The `{subId}` path segment of the individual resource.
    pub sub_id: String,
    /// `notifUri` — where `BsfNotification` is POSTed. Required by schema.
    pub notif_uri: String,
    /// `notifCorreId` — echoed in every notification. Required by schema, and
    /// `BsfNotification`'s `oneOf` makes it mandatory whenever `eventNotifs` is
    /// present, which is the form this BSF emits.
    pub notif_corre_id: String,
    /// `supi` — required by schema, so a subscription is always UE-scoped. This is
    /// what notification matching filters on: a subscription names the subscriber
    /// it cares about, so fanning every binding change out to every subscriber
    /// would leak one UE's binding activity to a consumer watching another.
    pub supi: String,
    /// `gpsi`: compared when the binding has one too (#3012).
    pub gpsi: Option<String>,
    /// `snssaiDnnPairs` and `addSnssaiDnnPairs`: which PDU sessions it asks about
    /// (#3012). Not empty when `events` has an event about PDU sessions.
    pub pairs: Vec<SnssaiDnnPair>,
    /// `events` — the subscribed `BsfEvent` tokens that the BSF reports.
    pub events: Vec<String>,
    /// `expiry` — RFC 3339. THIS is where TS 29.521 puts `expiry`: on the
    /// subscription resource, not on `PcfBinding`.
    pub expiry: Option<String>,
    /// The received document, echoed on replace so the resource is what the
    /// consumer sent.
    pub raw: serde_json::Value,
    /// #1865: the verified NF Instance ID of the consumer that subscribed
    /// (`nextgcore_sbi::owner_binding`), the only one that may replace or
    /// remove it. `None` when it subscribed with no verified identity (`dev`).
    pub owner: Option<String>,
}

impl BsfSubscription {
    /// Whether this subscription wants `event` for `supi` and has not expired.
    pub fn wants(&self, event: &str, supi: Option<&str>, now_secs: u64) -> bool {
        if !self.events.iter().any(|e| e == event) {
            return false;
        }
        // A binding with no SUPI cannot be matched against a SUPI-scoped
        // subscription; "unknown" must not be read as "matches".
        match supi {
            Some(s) if s == self.supi => {}
            _ => return false,
        }
        if let Some(ref e) = self.expiry {
            // #98 used the offset-REJECTING shared parser here while the binding
            // side used bsfd's offset-applying one. `lib.rs` stores a subscription
            // `expiry` verbatim without validating it, so a conformant `+02:00`
            // value parsed to `None` here and `None` was read as "no deadline" --
            // the subscription never expired. One parser now, and it applies the
            // offset.
            match rfc3339_to_epoch(e) {
                Some(deadline) => {
                    // Compare as i64: the shared parser is signed, so a
                    // positive-offset instant just after the epoch can be negative,
                    // and such a deadline is unambiguously already past. `now_secs`
                    // is seconds since the epoch and cannot overflow i64.
                    if now_secs as i64 >= deadline {
                        return false;
                    }
                }
                // Unparseable despite having passed ingress validation: only
                // reachable for a record restored from an older snapshot. Fail
                // CLOSED for matching -- an expiry we cannot read must not be
                // treated as permission to keep notifying.
                None => {
                    log::warn!("binding expiry {e:?} is unparseable; not matching it");
                    return false;
                }
            }
        }
        true
    }

    /// Whether a binding with `gpsi` can be of the UE this subscription asks about.
    pub fn is_for_gpsi(&self, gpsi: Option<&str>) -> bool {
        match (self.gpsi.as_deref(), gpsi) {
            (Some(asked), Some(held)) => asked == held,
            _ => true,
        }
    }

    /// The pair of this subscription that `sess` is one of; `None` when it is another
    /// UE's, or of an S-NSSAI and DNN that was not asked about (#3012).
    pub fn pair_of(&self, sess: &BsfSess) -> Option<&SnssaiDnnPair> {
        if sess.supi.as_ref() != Some(&self.supi) || !self.is_for_gpsi(sess.gpsi.as_deref()) {
            return None;
        }
        self.pairs.iter().find(|pair| pair.is_of(sess))
    }

    /// #2084: whether this subscription's `expiry` has passed. The same reading as
    /// [`Self::wants`]: an unparseable one counts as passed (it is never matched).
    pub fn is_expired(&self, now_secs: u64) -> bool {
        self.expiry
            .as_deref()
            .is_some_and(|e| rfc3339_to_epoch(e).is_none_or(|deadline| now_secs as i64 >= deadline))
    }
}

/// The most bindings held of each kind unless configured (#3011). Above the 65,534 UE
/// addresses of a /16 pool.
pub const DEFAULT_MAX_BINDINGS: usize = 100_000;

/// The most bindings held, by kind. A create past one is refused with 500
/// INSUFFICIENT_RESOURCES (TS 29.500 Table 5.2.7.2-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingLimits {
    pub pdu_session: usize,
    pub ue: usize,
    pub mbs: usize,
}

impl Default for BindingLimits {
    fn default() -> Self {
        Self {
            pdu_session: DEFAULT_MAX_BINDINGS,
            ue: DEFAULT_MAX_BINDINGS,
            mbs: DEFAULT_MAX_BINDINGS,
        }
    }
}

/// Why a binding was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingRefused {
    /// No UE address, or one that does not parse.
    Address,
    /// The table is full.
    Full,
}

/// TS 29.521 `ParameterCombination` (`paraCom`): for which combination a PCF asks
/// for the same PCF. A member that is absent is not compared (#3016).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParameterCombination {
    pub supi: Option<String>,
    pub dnn: Option<String>,
    pub snssai: Option<SNssai>,
}

impl ParameterCombination {
    fn is_of(&self, sess: &BsfSess) -> bool {
        (self.supi.is_none() || self.supi == sess.supi)
            && self.dnn.as_deref().is_none_or(|dnn| {
                let held = sess.dnn.as_deref();
                held.is_some_and(|held| held.eq_ignore_ascii_case(dnn))
            })
            && self
                .snssai
                .as_ref()
                .is_none_or(|s| (s.sst, s.sd) == (sess.s_nssai.sst, sess.s_nssai.sd))
    }
}

pub struct BsfContext {
    /// The PDU session bindings, with the index of their lookup keys
    sess_list: RwLock<SessTable>,
    /// Next session ID
    next_sess_id: AtomicUsize,
    /// The most bindings held of each kind
    limits: BindingLimits,
    /// Context initialized flag
    initialized: AtomicBool,
    /// Which kind of binding is asked about first in the next pass (#3210)
    stale_turn: AtomicUsize,
    /// UE policy bindings (pcf-ue-bindings, keyed by binding_id, bsfd-11)
    ue_binding_list: RwLock<KeyedTable<PcfUeBinding>>,
    /// MBS bindings (pcf-mbs-bindings, keyed by binding_id, bsfd-12)
    mbs_binding_list: RwLock<KeyedTable<PcfMbsBinding>>,
    /// Nbsf_Management event subscriptions, keyed by subId (#98).
    subscription_list: RwLock<HashMap<String, BsfSubscription>>,
    /// #2084: per subId, the BsfNotifications that failed in a row. Read and
    /// written with [`Self::note_notification`].
    notify_failures: RwLock<HashMap<String, u32>>,
    /// PDU session bindings that came, went or changed and have not been told yet, in
    /// that order. Written under the lock of `sess_list`.
    session_changes: Mutex<Vec<SessionChange>>,
    /// The notifications that wait. Its lock is taken before that of
    /// `session_changes` and of `subscription_list`.
    outbox: Mutex<Outbox>,
}

/// #2084: the most Nbsf_Management subscriptions held. A new one past it is refused
/// (500 INSUFFICIENT_RESOURCES, TS 29.500 Table 5.2.7.2-1); a replacement is not.
pub const MAX_SUBSCRIPTIONS: usize = 4096;

/// #2084: a subscription whose BsfNotifications fail this many times in a row (no
/// answer, or not 2xx) is removed: its consumer is gone, and without an `expiry` the
/// entry would otherwise stay for good.
pub const MAX_NOTIFY_FAILURES: u32 = 5;

impl BsfContext {
    // ── Nbsf_Management event subscriptions (TS 29.521 §4.2.6-4.2.8, #98) ────

    /// Create or replace a subscription. `subscription_add` is used by both POST
    /// and PUT: a replace keeps the same `subId`, so the resource URI the consumer
    /// holds stays valid.
    ///
    /// #2084: bounded at [`MAX_SUBSCRIPTIONS`]. `false` when a NEW subscription would
    /// pass it (nothing is stored); a replacement of a held one always succeeds.
    pub fn subscription_add(&self, sub: BsfSubscription) -> bool {
        let Ok(mut m) = self.subscription_list.write() else {
            return false;
        };
        if !m.contains_key(&sub.sub_id) && m.len() >= MAX_SUBSCRIPTIONS {
            return false;
        }
        if let Ok(mut f) = self.notify_failures.write() {
            f.remove(&sub.sub_id);
        }
        m.insert(sub.sub_id.clone(), sub);
        true
    }

    /// #2084: record how a BsfNotification to `sub_id` ended. A success clears its
    /// count; the [`MAX_NOTIFY_FAILURES`]th failure in a row removes the
    /// subscription. Returns whether it was removed.
    pub fn note_notification(&self, sub_id: &str, delivered: bool) -> bool {
        let failures = {
            let Ok(mut f) = self.notify_failures.write() else {
                return false;
            };
            if delivered {
                f.remove(sub_id);
                return false;
            }
            let n = f.entry(sub_id.to_string()).or_insert(0);
            *n += 1;
            *n
        };
        failures >= MAX_NOTIFY_FAILURES && self.subscription_remove(sub_id)
    }

    /// #2084: remove every subscription whose `expiry` has passed. They were only
    /// skipped by [`Self::subscriptions_wanting`], so they stayed for good. Returns
    /// the removed subIds.
    pub fn subscriptions_sweep_expired(&self, now_secs: u64) -> Vec<String> {
        let Ok(mut m) = self.subscription_list.write() else {
            return Vec::new();
        };
        let expired: Vec<String> = m
            .values()
            .filter(|s| s.is_expired(now_secs))
            .map(|s| s.sub_id.clone())
            .collect();
        for id in &expired {
            m.remove(id);
        }
        drop(m);
        if let Ok(mut f) = self.notify_failures.write() {
            for id in &expired {
                f.remove(id);
            }
        }
        expired
    }

    pub fn subscription_get(&self, sub_id: &str) -> Option<BsfSubscription> {
        self.subscription_list.read().ok()?.get(sub_id).cloned()
    }

    pub fn subscription_remove(&self, sub_id: &str) -> bool {
        if let Ok(mut f) = self.notify_failures.write() {
            f.remove(sub_id);
        }
        self.subscription_list
            .write()
            .map(|mut m| m.remove(sub_id).is_some())
            .unwrap_or(false)
    }

    /// PCF for a UE bindings held (#1334, `/metrics`).
    pub fn ue_binding_count(&self) -> usize {
        self.ue_binding_list.read().map(|m| m.len()).unwrap_or(0)
    }

    /// PCF for an MBS session bindings held (#1334, `/metrics`).
    pub fn mbs_binding_count(&self) -> usize {
        self.mbs_binding_list.read().map(|m| m.len()).unwrap_or(0)
    }

    pub fn subscription_count(&self) -> usize {
        self.subscription_list.read().map(|m| m.len()).unwrap_or(0)
    }

    /// The PDU session and UE bindings of `supi`, in the order they were made: what a
    /// new subscription is told at once (#3013). One that has expired may still be
    /// among them.
    pub fn bindings_of(&self, supi: &str) -> (Vec<BsfSess>, Vec<PcfUeBinding>) {
        let sess_list = self.sess_list.read().unwrap_or_else(|e| e.into_inner());
        let mut sessions: Vec<BsfSess> = sess_list.of_supi(supi).cloned().collect();
        sessions.sort_by_key(|s| s.id);
        (sessions, self.ue_binding_find_matching(Some(supi), None))
    }

    /// Write down what happened to a binding, for [`Self::queue_session_events`].
    /// `sess_list` is the table after it, still locked: a subscription that is stored
    /// later finds the change in the table.
    fn note_change(&self, sess_list: &SessTable, was: Option<BsfSess>, is: Option<BsfSess>) {
        let no_one =
            |subs: std::sync::RwLockReadGuard<HashMap<String, BsfSubscription>>| subs.is_empty();
        if self.subscription_list.read().is_ok_and(no_one) {
            return;
        }
        let side = |sess: BsfSess| {
            let same = |other: &&BsfSess| {
                other.id != sess.id
                    && other.s_nssai.is_same(&sess.s_nssai)
                    && match (&other.dnn, &sess.dnn) {
                        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                        _ => false,
                    }
            };
            let of_ue = sess.supi.iter().flat_map(|supi| sess_list.of_supi(supi));
            let others = of_ue.filter(same).map(|s| s.gpsi.clone()).collect();
            Side { sess, others }
        };
        let change = SessionChange {
            was: was.map(&side),
            is: is.map(&side),
        };
        let mut changes = self
            .session_changes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        changes.push(change);
    }

    /// Queue the notifications about every change of a PDU session binding so far.
    /// Returns the subscriptions nobody sends for yet: the caller has to start a task
    /// for each, which takes from [`Self::next_notification`].
    #[must_use]
    pub fn queue_session_events(&self) -> Vec<String> {
        // Held while the changes are taken, so two callers cannot swap them.
        let mut outbox = self.outbox.lock().unwrap_or_else(|e| e.into_inner());
        let changes = {
            let mut changes = self
                .session_changes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *changes)
        };
        let now = nextgcore_sbi::datetime::now_epoch_secs();
        let mut start = Vec::new();
        if changes.is_empty() {
            return start;
        }
        let Ok(subs) = self.subscription_list.read() else {
            return start;
        };
        for change in &changes {
            for sub in subs.values() {
                let events = change.events_for(sub, now);
                if !events.is_empty() && outbox.push(&sub.sub_id, events) {
                    start.push(sub.sub_id.clone());
                }
            }
        }
        start
    }

    /// Queue `events` for `sub_id`; `true` as for [`Self::queue_session_events`].
    #[must_use]
    pub fn queue_events(&self, sub_id: &str, events: Vec<serde_json::Value>) -> bool {
        let mut outbox = self.outbox.lock().unwrap_or_else(|e| e.into_inner());
        outbox.push(sub_id, events)
    }

    /// The next `eventNotifs` for `sub_id`, with the subscription as it is now. `None`
    /// when none waits or the subscription is gone; its task ends then.
    pub fn next_notification(
        &self,
        sub_id: &str,
    ) -> Option<(BsfSubscription, Vec<serde_json::Value>)> {
        let mut outbox = self.outbox.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sub) = self.subscription_get(sub_id) else {
            outbox.clear(sub_id);
            return None;
        };
        Some((sub, outbox.next(sub_id)?))
    }

    /// Every subscription that wants `event` for `supi` and has not expired.
    ///
    /// Returns clones so the caller can POST notifications without holding the
    /// lock across an await.
    pub fn subscriptions_wanting(&self, event: &str, supi: Option<&str>) -> Vec<BsfSubscription> {
        let now = nextgcore_sbi::datetime::now_epoch_secs();
        let Ok(m) = self.subscription_list.read() else {
            return Vec::new();
        };
        let mut out: Vec<BsfSubscription> = m
            .values()
            .filter(|s| s.wants(event, supi, now))
            .cloned()
            .collect();
        // Stable order so a multi-subscriber fan-out is deterministic in tests
        // rather than HashMap-iteration order.
        out.sort_by(|a, b| a.sub_id.cmp(&b.sub_id));
        out
    }

    pub fn new() -> Self {
        Self {
            sess_list: RwLock::new(SessTable::new()),
            next_sess_id: AtomicUsize::new(1),
            limits: BindingLimits::default(),
            initialized: AtomicBool::new(false),
            stale_turn: AtomicUsize::new(0),
            ue_binding_list: RwLock::new(KeyedTable::new()),
            mbs_binding_list: RwLock::new(KeyedTable::new()),
            notify_failures: RwLock::new(HashMap::new()),
            subscription_list: RwLock::new(HashMap::new()),
            session_changes: Mutex::default(),
            outbox: Mutex::default(),
        }
    }

    /// Initialize with room for `max_sess` PDU session bindings and the default for
    /// the other kinds.
    pub fn init(&mut self, max_sess: usize) {
        self.init_with(BindingLimits {
            pdu_session: max_sess,
            ..Default::default()
        });
    }

    /// Initialize with these limits.
    pub fn init_with(&mut self, limits: BindingLimits) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.limits = limits;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!("BSF context initialized with {limits:?}");
    }

    /// The most bindings held of each kind.
    pub fn limits(&self) -> BindingLimits {
        self.limits
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.sess_remove_all();
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("BSF context finalized");
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Add session by IP address
    /// Port of bsf_sess_add_by_ip_address
    pub fn sess_add_by_ip_address(
        &self,
        ipv4addr_string: Option<&str>,
        ipv6prefix_string: Option<&str>,
    ) -> Result<BsfSess, BindingRefused> {
        self.sess_add_binding(ipv4addr_string, ipv6prefix_string, None)
    }

    /// Add a session keyed by any combination of UE addresses.
    ///
    /// MAC-only bindings (Ethernet PDU sessions, no UE IP) are supported per
    /// TS 29.521 PcfBinding. At least one of ipv4/ipv6/MAC is required.
    pub fn sess_add_binding(
        &self,
        ipv4addr_string: Option<&str>,
        ipv6prefix_string: Option<&str>,
        mac_addr48: Option<&str>,
    ) -> Result<BsfSess, BindingRefused> {
        let sess = Self::sess_of_addresses(ipv4addr_string, ipv6prefix_string, mac_addr48)?;
        let mut sess_list = self.sess_list.write().unwrap_or_else(|e| e.into_inner());
        self.sess_insert(&mut sess_list, sess)
    }

    /// Add `sess`, unless there is a binding for `same_pcf`: that one is returned
    /// as the error (TS 29.521 §4.2.2.2). The check and the insert are under one
    /// lock, so of two registrations at the same time one is refused (#3016).
    pub fn sess_add_same_pcf(
        &self,
        sess: BsfSess,
        same_pcf: Option<&ParameterCombination>,
        now: i64,
    ) -> Result<Result<BsfSess, BindingRefused>, Box<BsfSess>> {
        let mut sess_list = self.sess_list.write().unwrap_or_else(|e| e.into_inner());
        if let Some(wanted) = same_pcf {
            let is_same = |held: &&BsfSess| wanted.is_of(held) && !held.is_expired(now);
            let held = match &wanted.supi {
                Some(supi) => sess_list.of_supi(supi).find(is_same),
                None => sess_list.values().find(is_same),
            };
            if let Some(held) = held {
                return Err(Box::new(held.clone()));
            }
        }
        Ok(self.sess_insert(&mut sess_list, sess))
    }

    /// A binding for these UE addresses that is not in the table yet.
    pub fn sess_of_addresses(
        ipv4addr_string: Option<&str>,
        ipv6prefix_string: Option<&str>,
        mac_addr48: Option<&str>,
    ) -> Result<BsfSess, BindingRefused> {
        if ipv4addr_string.is_none() && ipv6prefix_string.is_none() && mac_addr48.is_none() {
            log::error!("At least one of IPv4 address, IPv6 prefix, or MAC address is required");
            return Err(BindingRefused::Address);
        }
        let mut sess = BsfSess::new(0);
        if ipv4addr_string.is_some_and(|v| !sess.set_ipv4addr(v))
            || ipv6prefix_string.is_some_and(|v| !sess.set_ipv6prefix(v))
            || mac_addr48.is_some_and(|v| !sess.set_mac_addr48(v))
        {
            return Err(BindingRefused::Address);
        }
        Ok(sess)
    }

    fn sess_insert(
        &self,
        sess_list: &mut SessTable,
        mut sess: BsfSess,
    ) -> Result<BsfSess, BindingRefused> {
        if sess_list.len() >= self.limits.pdu_session {
            log::error!(
                "PDU session binding refused: {} are already held",
                self.limits.pdu_session
            );
            return Err(BindingRefused::Full);
        }
        sess.id = self.next_sess_id.fetch_add(1, Ordering::SeqCst) as u64;
        sess_list.put(sess.clone());
        self.note_change(sess_list, None, Some(sess.clone()));
        log::debug!("BSF session added (id={})", sess.id);
        Ok(sess)
    }

    /// Remove session
    pub fn sess_remove(&self, id: u64) -> Option<BsfSess> {
        self.sess_remove_checked(id, |_| Ok::<(), ()>(()))
            .ok()
            .flatten()
    }

    /// #1937 (R32 on #1959): remove session `id` only if `check` admits the
    /// session stored under it AT REMOVAL TIME. The check and the removal run
    /// under one `sess_list` write lock, so a pool id freed and reused by
    /// another PCF's binding in between cannot be removed on the strength of
    /// a check made against the old one. `Ok(None)`: nothing stored under `id`.
    pub fn sess_remove_checked<E>(
        &self,
        id: u64,
        check: impl FnOnce(&BsfSess) -> Result<(), E>,
    ) -> Result<Option<BsfSess>, E> {
        let Ok(mut sess_list) = self.sess_list.write() else {
            return Ok(None);
        };
        match sess_list.get(id) {
            Some(current) => check(current)?,
            None => return Ok(None),
        }
        log::debug!("BSF session removed (id={id})");
        let removed = sess_list.remove(id);
        if removed.is_some() {
            self.note_change(&sess_list, removed.clone(), None);
        }
        Ok(removed)
    }

    /// Remove all sessions
    pub fn sess_remove_all(&self) {
        if let Ok(mut list) = self.sess_list.write() {
            *list = SessTable::new();
        }
        if let Ok(mut list) = self.ue_binding_list.write() {
            *list = KeyedTable::new();
        }
        if let Ok(mut list) = self.mbs_binding_list.write() {
            *list = KeyedTable::new();
        }
    }

    /// Find session by MAC address (any accepted format)
    pub fn sess_find_by_mac(&self, mac: &str) -> Option<BsfSess> {
        let canonical = normalize_mac(mac)?;
        self.sess_list
            .read()
            .ok()?
            .newest_of_mac(&canonical)
            .cloned()
    }

    /// Find all non-expired sessions matching a discovery filter (TS 29.521
    /// GET /pcfBindings query parameter combination).
    pub fn sess_find_matching(&self, filter: &BindingFilter, now: i64) -> Vec<BsfSess> {
        let sess_list = match self.sess_list.read() {
            Ok(l) => l,
            Err(_) => return Vec::new(),
        };
        let candidates = sess_list
            .candidates(filter)
            .unwrap_or_else(|| sess_list.values().collect());
        let matches: Vec<BsfSess> = candidates
            .into_iter()
            .filter(|s| !s.is_expired(now) && s.matches(filter))
            .cloned()
            .collect();
        drop(sess_list);

        // TS 29.521 §4.2.4.2: for an IPv6 query, select the binding(s) with the
        // longest matching prefix. A single longest match wins (200); an
        // equal-length true multi-match is left for the caller to reject (400).
        if let Some(query) = filter.ipv6prefix.as_deref() {
            if let Some(addr) = parse_query_ipv6(query) {
                if matches.len() > 1 {
                    let scored: Vec<(Option<u8>, BsfSess)> = matches
                        .into_iter()
                        .map(|s| (s.ipv6_best_match_len(&addr), s))
                        .collect();
                    if let Some(max_len) = scored.iter().filter_map(|(l, _)| *l).max() {
                        return scored
                            .into_iter()
                            .filter(|(l, _)| *l == Some(max_len))
                            .map(|(_, s)| s)
                            .collect();
                    }
                    return scored.into_iter().map(|(_, s)| s).collect();
                }
            }
        }
        matches
    }

    /// Remove every expired binding; returns the removed binding ids so the
    /// caller can unpersist them (expired bindings excluded + swept).
    pub fn sweep_expired(&self, now: i64) -> Vec<String> {
        let expired: Vec<(u64, String)> = match self.sess_list.read() {
            Ok(list) => list
                .values()
                .filter(|s| s.is_expired(now))
                .map(|s| (s.id, s.binding_id.clone()))
                .collect(),
            Err(_) => return Vec::new(),
        };
        // Guard dropped above; remove each expired session (re-locks per id).
        let mut removed = Vec::with_capacity(expired.len());
        for (id, binding_id) in expired {
            if self.sess_remove(id).is_some() {
                log::info!("PCF Binding {binding_id} expired, swept");
                removed.push(binding_id);
            }
        }
        removed
    }

    /// The bindings whose PCF is to be asked at `now` whether they are still valid
    /// (#3009), at most `max_batches` batches. A batch has bindings of one kind and one
    /// callback URI, and a URI has one batch per kind. Their next question is moved to the
    /// retry time, so one that is not answered comes again.
    ///
    /// When there is no room for all, each kind comes first in every third pass (#3210).
    pub fn take_stale_batches(&self, now: i64, max_batches: usize) -> Vec<Batch> {
        let first = self.stale_turn.fetch_add(1, Ordering::Relaxed);
        let mut batches = Vec::new();
        for n in 0..Kind::ALL.len() {
            let kind = Kind::ALL[first.wrapping_add(n) % Kind::ALL.len()];
            let room = max_batches - batches.len();
            batches.extend(match kind {
                Kind::PduSession => take_due(&self.sess_list, kind, now, room),
                Kind::Ue => take_due(&self.ue_binding_list, kind, now, room),
                Kind::MbsSession => take_due(&self.mbs_binding_list, kind, now, room),
            });
        }
        batches
    }

    /// The PCF said at `now` that these bindings are valid: the registration
    /// expiration time starts again (TS 29.521 §4.2.8.2).
    pub fn confirm_bindings(&self, kind: Kind, binding_ids: &[String], now: i64) {
        match kind {
            Kind::PduSession => confirm(&self.sess_list, binding_ids, now),
            Kind::Ue => confirm(&self.ue_binding_list, binding_ids, now),
            Kind::MbsSession => confirm(&self.mbs_binding_list, binding_ids, now),
        }
    }

    /// How many bindings of `kind` the PCF has not confirmed for
    /// [`crate::stale::UNANSWERED_SECS`] after it was first asked (#3009).
    pub fn unanswered_count(&self, kind: Kind, now: i64) -> usize {
        match kind {
            Kind::PduSession => unanswered(&self.sess_list, now),
            Kind::Ue => unanswered(&self.ue_binding_list, now),
            Kind::MbsSession => unanswered(&self.mbs_binding_list, now),
        }
    }

    /// Find session by pool index
    pub fn sess_find(&self, index: u64) -> Option<BsfSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list.get(index).cloned()
    }

    /// Find session by binding ID
    pub fn sess_find_by_binding_id(&self, binding_id: &str) -> Option<BsfSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list.by_binding_id(binding_id).cloned()
    }

    /// Find session by IPv4 address string
    pub fn sess_find_by_ipv4addr(&self, ipv4addr_string: &str) -> Option<BsfSess> {
        let addr: Ipv4Addr = ipv4addr_string.parse().ok()?;
        self.sess_list.read().ok()?.newest_of_ipv4(addr).cloned()
    }

    /// Find session by IPv6 prefix string
    pub fn sess_find_by_ipv6prefix(&self, ipv6prefix_string: &str) -> Option<BsfSess> {
        let prefix = Ipv6Prefix::from_string(ipv6prefix_string)?;
        self.sess_list.read().ok()?.newest_of_ipv6(&prefix).cloned()
    }

    /// Find session by S-NSSAI and DNN
    pub fn sess_find_by_snssai_and_dnn(&self, s_nssai: &SNssai, dnn: &str) -> Option<BsfSess> {
        let sess_list = self.sess_list.read().ok()?;
        for sess in sess_list.values() {
            if sess.s_nssai.sst == s_nssai.sst {
                if let Some(ref sess_dnn) = sess.dnn {
                    if sess_dnn.eq_ignore_ascii_case(dnn) {
                        return Some(sess.clone());
                    }
                }
            }
        }
        None
    }

    /// Update session in the context
    pub fn sess_update(&self, sess: &BsfSess) -> bool {
        if let Ok(mut sess_list) = self.sess_list.write() {
            if let Some(existing) = sess_list.get(sess.id) {
                // #1937: a pool id freed and reused by another PCF's binding
                // while this update ran is not overwritten with the old one.
                // A fresh register sets the owner of an ownerless record.
                if existing.owner.is_some() && existing.owner != sess.owner {
                    return false;
                }
                let was = existing.clone();
                sess_list.put(sess.clone());
                let of = |s: &BsfSess| (s.supi.clone(), s.gpsi.clone(), s.dnn.clone());
                if of(&was) != of(sess) || !was.s_nssai.is_same(&sess.s_nssai) {
                    self.note_change(&sess_list, Some(was), Some(sess.clone()));
                }
                return true;
            }
        }
        false
    }

    /// Get session load percentage
    pub fn get_sess_load(&self) -> i32 {
        let sess_count = self.sess_list.read().map(|l| l.len()).unwrap_or(0);
        if self.limits.pdu_session == 0 {
            return 0;
        }
        ((sess_count * 100) / self.limits.pdu_session) as i32
    }

    /// Get session count
    pub fn sess_count(&self) -> usize {
        self.sess_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ------------------------------------------------------------------
    // bsfd-11: pcf-ue-bindings CRUD
    // ------------------------------------------------------------------

    /// Store a new binding; `Err` when the table is full (#3011).
    pub fn ue_binding_add(&self, binding: PcfUeBinding) -> Result<(), BindingRefused> {
        let mut list = self
            .ue_binding_list
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if list.len() >= self.limits.ue {
            log::error!("UE binding refused: {} are already held", self.limits.ue);
            return Err(BindingRefused::Full);
        }
        list.put(binding);
        Ok(())
    }

    pub fn ue_binding_find_by_id(&self, id: &str) -> Option<PcfUeBinding> {
        let list = self.ue_binding_list.read().ok()?;
        list.get(id).cloned()
    }

    /// Return all UE bindings whose supi/gpsi match the provided filters
    /// (None means "no filter on this field").
    pub fn ue_binding_find_matching(
        &self,
        supi: Option<&str>,
        gpsi: Option<&str>,
    ) -> Vec<PcfUeBinding> {
        let Ok(list) = self.ue_binding_list.read() else {
            return Vec::new();
        };
        let key = supi.map(ue_supi_key).or_else(|| gpsi.map(ue_gpsi_key));
        let candidates: Vec<&PcfUeBinding> = match key {
            Some(key) => list.with_key(&key).collect(),
            None => list.values().collect(),
        };
        candidates
            .into_iter()
            .filter(|b| {
                supi.is_none_or(|s| b.supi.as_deref() == Some(s))
                    && gpsi.is_none_or(|g| b.gpsi.as_deref() == Some(g))
            })
            .cloned()
            .collect()
    }

    pub fn ue_binding_remove(&self, id: &str) -> Option<PcfUeBinding> {
        self.ue_binding_list.write().ok()?.remove(id)
    }

    /// #1937: remove binding `id` only if `check` admits it, under one
    /// write lock. `Ok(None)`: no such binding.
    pub fn ue_binding_remove_checked<E>(
        &self,
        id: &str,
        check: impl FnOnce(&PcfUeBinding) -> Result<(), E>,
    ) -> Result<Option<PcfUeBinding>, E> {
        let Ok(mut list) = self.ue_binding_list.write() else {
            return Ok(None);
        };
        match list.get(id) {
            Some(current) => check(current)?,
            None => return Ok(None),
        }
        Ok(list.remove(id))
    }

    pub fn ue_binding_update(&self, binding: &PcfUeBinding) -> bool {
        if let Ok(mut list) = self.ue_binding_list.write() {
            if list.get(&binding.binding_id).is_some() {
                list.put(binding.clone());
                return true;
            }
        }
        false
    }

    // ------------------------------------------------------------------
    // bsfd-12: pcf-mbs-bindings CRUD
    // ------------------------------------------------------------------

    /// Store a new binding; `Err` when the table is full (#3011).
    pub fn mbs_binding_add(&self, binding: PcfMbsBinding) -> Result<(), BindingRefused> {
        let mut list = self
            .mbs_binding_list
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if list.len() >= self.limits.mbs {
            log::error!("MBS binding refused: {} are already held", self.limits.mbs);
            return Err(BindingRefused::Full);
        }
        list.put(binding);
        Ok(())
    }

    pub fn mbs_binding_find_by_id(&self, id: &str) -> Option<PcfMbsBinding> {
        let list = self.mbs_binding_list.read().ok()?;
        list.get(id).cloned()
    }

    /// Return all MBS bindings keyed by the given mbs_session_id.
    /// TS 29.521 §4.2.2.4: a duplicate is 403; multi-match is 400.
    pub fn mbs_binding_find_by_mbs_session_id(
        &self,
        mbs_session_id: &serde_json::Value,
    ) -> Vec<PcfMbsBinding> {
        // Semantic match on the canonical key, not on serialized text -- see
        // mbs_session_key. An unusable query id matches nothing.
        let Some(want) = mbs_session_key(mbs_session_id) else {
            return Vec::new();
        };
        match self.mbs_binding_list.read() {
            Ok(list) => list.with_key(&want).cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn mbs_binding_remove(&self, id: &str) -> Option<PcfMbsBinding> {
        self.mbs_binding_list.write().ok()?.remove(id)
    }

    /// #1937: remove binding `id` only if `check` admits it, under one
    /// write lock. `Ok(None)`: no such binding.
    pub fn mbs_binding_remove_checked<E>(
        &self,
        id: &str,
        check: impl FnOnce(&PcfMbsBinding) -> Result<(), E>,
    ) -> Result<Option<PcfMbsBinding>, E> {
        let Ok(mut list) = self.mbs_binding_list.write() else {
            return Ok(None);
        };
        match list.get(id) {
            Some(current) => check(current)?,
            None => return Ok(None),
        }
        Ok(list.remove(id))
    }

    pub fn mbs_binding_update(&self, binding: &PcfMbsBinding) -> bool {
        if let Ok(mut list) = self.mbs_binding_list.write() {
            if list.get(&binding.binding_id).is_some() {
                list.put(binding.clone());
                return true;
            }
        }
        false
    }
}

/// [`BsfContext::take_stale_batches`] of one table.
fn take_due<T: AskedAbout>(
    list: &RwLock<T>,
    kind: Kind,
    now: i64,
    max_batches: usize,
) -> Vec<Batch> {
    let mut batches: HashMap<String, Vec<String>> = HashMap::new();
    if max_batches == 0 {
        return Vec::new();
    }
    if let Ok(list) = list.read() {
        for (id, clean_up) in list.clean_ups(now) {
            let Some(CleanUpCallback(uri)) = clean_up.is_due(now) else {
                continue;
            };
            if batches.len() >= max_batches && !batches.contains_key(uri) {
                continue;
            }
            let ids = batches.entry(uri.clone()).or_default();
            if ids.len() < crate::stale::MAX_IDS {
                ids.push(id.to_string());
            }
        }
    }
    // Most passes take none, and then no lookup waits for this one.
    if !batches.is_empty() {
        if let Ok(mut list) = list.write() {
            for id in batches.values().flatten() {
                if let Some(clean_up) = list.clean_up_mut(id) {
                    clean_up.is_asked(now);
                }
            }
        }
    }
    let batches = batches.into_iter();
    batches.map(|(uri, ids)| Batch { kind, uri, ids }).collect()
}

fn confirm<T: AskedAbout>(list: &RwLock<T>, binding_ids: &[String], now: i64) {
    if let Ok(mut list) = list.write() {
        for id in binding_ids {
            if let Some(clean_up) = list.clean_up_mut(id) {
                clean_up.confirm(now);
            }
        }
    }
}

fn unanswered<T: AskedAbout>(list: &RwLock<T>, now: i64) -> usize {
    let count = |list: &T| {
        list.clean_ups(now)
            .filter(|(_, c)| c.is_unanswered(now))
            .count()
    };
    list.read().map(|list| count(&list)).unwrap_or(0)
}

impl BsfContext {
    /// Install a binding loaded from the database (startup restore path).
    ///
    /// Re-populates every lookup hash (including MAC) and advances the
    /// session-id allocator past the loaded id to avoid collisions.
    pub fn install_loaded_binding(&self, mut sess: BsfSess) {
        // #3009: its PCF is asked about it; age alone does not remove it.
        sess.clean_up.confirm(now_epoch());
        let id = sess.id;
        if let Ok(mut sess_list) = self.sess_list.write() {
            sess_list.put(sess);
        }
        // Keep the allocator ahead of restored ids.
        let mut current = self.next_sess_id.load(Ordering::SeqCst);
        while current <= id as usize {
            match self.next_sess_id.compare_exchange(
                current,
                id as usize + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }
}

/// Get the BSF bindings collection from MongoDB
fn get_bsf_bindings_collection() -> DbiResult<nextgcore_dbi::Collection> {
    let dbi = nextgcore_mongoc();
    let dbi_guard = dbi.lock().unwrap();
    let db = dbi_guard
        .mongoc
        .database
        .as_ref()
        .ok_or(nextgcore_dbi::DbiError::NotInitialized)?;
    Ok(db.collection("bsf_bindings"))
}

/// Convert a session to its MongoDB document representation.
///
/// Pure function (no I/O) so the round-trip can be unit-tested without a
/// database. Persists pcfIpEndPoints, MAC, ipDomain, and expiry so
/// bindings survive BSF restarts intact.
pub fn sess_to_doc(sess: &BsfSess) -> nextgcore_dbi::mongodb::bson::Document {
    use nextgcore_dbi::mongodb::bson::{doc, Bson, Document};

    let mut d = doc! {
        "binding_id": &sess.binding_id,
        "id": sess.id as i64,
    };
    if let Some(ref supi) = sess.supi {
        d.insert("supi", supi);
    }
    if let Some(ref gpsi) = sess.gpsi {
        d.insert("gpsi", gpsi);
    }
    if let Some(ref ipv4) = sess.ipv4addr_string {
        d.insert("ipv4Addr", ipv4);
    }
    if let Some(ref ipv6) = sess.ipv6prefix_string {
        d.insert("ipv6Prefix", ipv6);
    }
    if let Some(ref mac) = sess.mac_addr48 {
        d.insert("macAddr48", mac);
    }
    if let Some(ref ip_domain) = sess.ip_domain {
        d.insert("ipDomain", ip_domain);
    }
    if let Some(ref expiry) = sess.expiry {
        d.insert("expiry", expiry);
    }
    if let Some(ref dnn) = sess.dnn {
        d.insert("dnn", dnn);
    }
    d.insert("sst", sess.s_nssai.sst as i32);
    if let Some(sd) = sess.s_nssai.sd {
        d.insert("sd", sd as i64);
    }
    if let Some(ref v) = sess.pcf_sm_fqdn {
        d.insert("pcf_sm_fqdn", v);
    }
    if let Some(ref pcf_fqdn) = sess.pcf_fqdn {
        d.insert("pcf_fqdn", pcf_fqdn);
    }
    if let Some(ref v) = sess.pcf_id {
        d.insert("pcf_id", v);
    }
    if let Some(ref v) = sess.pcf_set_id {
        d.insert("pcf_set_id", v);
    }
    if let Some(ref v) = sess.bind_level {
        d.insert("bind_level", v);
    }
    if let Some(ref v) = sess.recovery_time {
        d.insert("recovery_time", v);
    }
    if let Some(ref v) = sess.pcf_diam_host {
        d.insert("pcf_diam_host", v);
    }
    if let Some(ref v) = sess.owner {
        d.insert("owner", v);
    }
    if let Some(CleanUpCallback(ref v)) = sess.clean_up.callback {
        d.insert("clean_up_callback", v);
    }
    if let Some(ref v) = sess.pcf_diam_realm {
        d.insert("pcf_diam_realm", v);
    }
    if !sess.pcf_ip.is_empty() {
        let endpoints: Vec<Bson> = sess
            .pcf_ip
            .iter()
            .map(|ep| {
                let mut e = Document::new();
                if let Some(ref a) = ep.addr {
                    e.insert("ipv4Address", a);
                }
                if let Some(ref a6) = ep.addr6 {
                    e.insert("ipv6Address", a6);
                }
                if ep.is_port {
                    e.insert("port", ep.port as i32);
                }
                Bson::Document(e)
            })
            .collect();
        d.insert("pcfIpEndPoints", endpoints);
    }
    d
}

/// Reconstruct a session from its MongoDB document representation.
pub fn doc_to_sess(doc: &nextgcore_dbi::mongodb::bson::Document) -> BsfSess {
    let id = doc.get_i64("id").unwrap_or(0) as u64;
    let mut sess = BsfSess::new(id);

    if let Ok(binding_id) = doc.get_str("binding_id") {
        sess.binding_id = binding_id.to_string();
    }
    if let Ok(supi) = doc.get_str("supi") {
        sess.supi = Some(supi.to_string());
    }
    if let Ok(gpsi) = doc.get_str("gpsi") {
        sess.gpsi = Some(gpsi.to_string());
    }
    if let Ok(ipv4) = doc.get_str("ipv4Addr") {
        sess.set_ipv4addr(ipv4);
    }
    if let Ok(ipv6) = doc.get_str("ipv6Prefix") {
        sess.set_ipv6prefix(ipv6);
    }
    if let Ok(mac) = doc.get_str("macAddr48") {
        sess.set_mac_addr48(mac);
    }
    if let Ok(ip_domain) = doc.get_str("ipDomain") {
        sess.ip_domain = Some(ip_domain.to_string());
    }
    if let Ok(expiry) = doc.get_str("expiry") {
        sess.set_expiry(expiry);
    }
    if let Ok(dnn) = doc.get_str("dnn") {
        sess.dnn = Some(dnn.to_string());
    }
    if let Ok(sst) = doc.get_i32("sst") {
        sess.s_nssai.sst = sst as u8;
    }
    if let Ok(sd) = doc.get_i64("sd") {
        sess.s_nssai.sd = Some(sd as u32);
    }
    if let Ok(v) = doc.get_str("pcf_sm_fqdn") {
        sess.pcf_sm_fqdn = Some(v.to_string());
    }
    if let Ok(pcf_fqdn) = doc.get_str("pcf_fqdn") {
        sess.pcf_fqdn = Some(pcf_fqdn.to_string());
    }
    if let Ok(v) = doc.get_str("pcf_id") {
        sess.pcf_id = Some(v.to_string());
    }
    if let Ok(v) = doc.get_str("pcf_set_id") {
        sess.pcf_set_id = Some(v.to_string());
    }
    if let Ok(v) = doc.get_str("bind_level") {
        sess.bind_level = Some(v.to_string());
    }
    if let Ok(v) = doc.get_str("recovery_time") {
        sess.recovery_time = Some(v.to_string());
    }
    if let Ok(v) = doc.get_str("pcf_diam_host") {
        sess.pcf_diam_host = Some(v.to_string());
    }
    if let Ok(v) = doc.get_str("owner") {
        sess.owner = Some(v.to_string());
    }
    if let Ok(v) = doc.get_str("clean_up_callback") {
        sess.clean_up.callback = Some(CleanUpCallback(v.to_string()));
    }
    if let Ok(v) = doc.get_str("pcf_diam_realm") {
        sess.pcf_diam_realm = Some(v.to_string());
    }
    if let Ok(endpoints) = doc.get_array("pcfIpEndPoints") {
        sess.pcf_ip = endpoints
            .iter()
            .filter_map(|b| b.as_document())
            .map(|e| PcfIpEndpoint {
                addr: e.get_str("ipv4Address").ok().map(|s| s.to_string()),
                addr6: e.get_str("ipv6Address").ok().map(|s| s.to_string()),
                is_port: e.get_i32("port").is_ok(),
                port: e.get_i32("port").unwrap_or(0) as u16,
            })
            .collect();
    }
    sess
}

/// Upsert a BSF binding to MongoDB
fn bsf_db_upsert_binding(sess: &BsfSess) -> DbiResult<()> {
    let collection = get_bsf_bindings_collection()?;
    let filter = nextgcore_dbi::mongodb::bson::doc! { "binding_id": &sess.binding_id };
    let doc = sess_to_doc(sess);

    let opts = nextgcore_dbi::mongodb::options::ReplaceOptions::builder()
        .upsert(true)
        .build();
    collection.replace_one(filter, doc, opts)?;

    log::debug!("BSF binding {} persisted to DB", sess.binding_id);
    Ok(())
}

/// Delete a BSF binding from MongoDB
fn bsf_db_delete_binding(binding_id: &str) -> DbiResult<()> {
    let collection = get_bsf_bindings_collection()?;
    let filter = nextgcore_dbi::mongodb::bson::doc! { "binding_id": binding_id };
    collection.delete_one(filter)?;
    log::debug!("BSF binding {binding_id} removed from DB");
    Ok(())
}

/// Load all BSF bindings from MongoDB
fn bsf_db_load_all_bindings() -> DbiResult<Vec<BsfSess>> {
    let collection = get_bsf_bindings_collection()?;
    let cursor = collection.find(nextgcore_dbi::mongodb::bson::doc! {})?;

    let mut bindings = Vec::new();
    for result in cursor {
        bindings.push(doc_to_sess(&result?));
    }
    Ok(bindings)
}

// ---------------------------------------------------------------------------
// Async persistence wrappers (sync -> async Mongo)
//
// The mongodb sync driver blocks; calling it from SBI handlers stalls the
// tokio runtime. These wrappers offload with `run_blocking`,
// mirroring the nextgcore-dbi `*_async` pattern. Persistence is best-effort: a binding
// stays in memory whatever the database answers.
// ---------------------------------------------------------------------------

/// The text of a database `failure`, `None` when there is no database (#3922): then there is
/// nothing to persist, and the start has said so.
fn with_database(failure: DbiError) -> Option<String> {
    match failure {
        DbiError::NotInitialized => None,
        failure => Some(failure.to_string()),
    }
}

/// Persist a binding off-thread.
pub async fn persist_binding_async(sess: BsfSess) {
    let result = run_blocking(move || bsf_db_upsert_binding(&sess)).await;
    if let Some(e) = result.err().and_then(with_database) {
        // Previously logged at debug level, i.e. invisible in every shipped
        // deployment (RUST_LOG=info).
        // The BSF still answers discovery correctly from memory, so nothing looks
        // wrong until a restart loses this binding -- having reported success for a
        // write that did not happen.
        log::error!(
            "A BSF binding was NOT confirmed as persisted: {e}. It may exist in memory only \
             and be lost on restart, even though the create was answered successfully."
        );
    }
}

/// Remove a persisted binding off-thread.
pub async fn unpersist_binding_async(binding_id: String) {
    let result = run_blocking(move || bsf_db_delete_binding(&binding_id)).await;
    if let Some(e) = result.err().and_then(with_database) {
        // Worse than a lost write: the row survives, so load_persisted_bindings_async
        // REINSTALLS this binding at the next boot. The BSF then reports a PCF
        // binding for a session that was deliberately deleted, and a consumer routes
        // policy to a PCF that is not serving it. Reconciling that is #193's job;
        // being loud about it is this function's.
        log::error!(
            "A BSF binding was deleted from memory but the database did not confirm it: {e}. \
             It may be RESURRECTED on the next restart and reported as live."
        );
    }
}

/// Load persisted bindings off-thread and install them into the context.
pub async fn load_persisted_bindings_async() {
    let result = run_blocking(bsf_db_load_all_bindings).await;
    match result {
        Ok(bindings) => {
            let count = bindings.len();
            let ctx = bsf_self();
            if let Ok(context) = ctx.read() {
                for sess in bindings {
                    context.install_loaded_binding(sess);
                }
            };
            log::info!("Loaded {count} persisted BSF bindings from database");
        }
        Err(e) => match with_database(e) {
            // An empty BSF is not a quiet condition: it answers "no binding" -- with a
            // 404, authoritatively -- for sessions that HAVE one, and a consumer cannot
            // tell that apart from a session that was never bound.
            Some(e) => log::error!(
                "BSF bindings could NOT be loaded from the database: {e}. Starting with ZERO \
                 bindings, so discovery will report no binding for sessions that have one."
            ),
            None => log::info!(
                "The bindings and subscriptions are in memory only: a restart loses them"
            ),
        },
    }
}

impl Default for BsfContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global BSF context (thread-safe singleton)
static GLOBAL_BSF_CONTEXT: std::sync::OnceLock<Arc<RwLock<BsfContext>>> =
    std::sync::OnceLock::new();

/// Get the global BSF context
pub fn bsf_self() -> Arc<RwLock<BsfContext>> {
    GLOBAL_BSF_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(BsfContext::new())))
        .clone()
}

/// Initialize the global BSF context with these limits (#3011).
pub fn bsf_context_init_with(limits: BindingLimits) {
    let ctx = bsf_self();
    if let Ok(mut context) = ctx.write() {
        context.init_with(limits);
    };
}

/// Initialize the global BSF context
pub fn bsf_context_init(max_sess: usize) {
    let ctx = bsf_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_sess);
    };
}

/// Finalize the global BSF context
pub fn bsf_context_final() {
    let ctx = bsf_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

/// Get session load (for NF instance load reporting)
pub fn get_sess_load() -> i32 {
    let ctx = bsf_self();
    if let Ok(context) = ctx.read() {
        return context.get_sess_load();
    }
    0
}

#[cfg(test)]
mod persistence_visibility_guards {
    use super::{bsf_db_delete_binding, bsf_db_load_all_bindings, bsf_db_upsert_binding};
    use super::{with_database, BsfSess, DbiError};

    /// #3922: without a database nothing has failed; with one, every failure is told, without
    /// the binding.
    #[test]
    fn only_a_database_can_fail_3922() {
        let sess = BsfSess::new(1);
        let without = [
            bsf_db_upsert_binding(&sess).err(),
            bsf_db_delete_binding(&sess.binding_id).err(),
            bsf_db_load_all_bindings().err(),
        ];
        for failure in without {
            assert_eq!(
                with_database(failure.expect("this test has no database")),
                None
            );
        }
        let of_a_database = [
            DbiError::Busy,
            DbiError::Timeout(std::time::Duration::from_secs(5)),
            DbiError::Retry,
        ];
        for failure in of_a_database {
            let text = failure.to_string();
            assert_eq!(with_database(failure), Some(text));
        }
    }

    /// A BSF binding-persistence failure must never be logged below `warn`.
    ///
    /// All three DB-failure arms — persist, unpersist, load-at-boot — were
    /// `log::debug!`, while every shipped deployment runs `RUST_LOG=info`
    /// (`docker/rust/docker-compose.yml`). So each failure was **invisible in
    /// practice**, and each has a consequence an operator would want to know
    /// about:
    ///
    /// * persist fails → the create was answered successfully but the binding is
    ///   memory-only and dies at restart;
    /// * unpersist fails → the row survives, so the deleted binding is
    ///   **resurrected** at the next boot and reported as live;
    /// * load fails → the BSF starts empty and answers "no binding" —
    ///   authoritatively, with a 404 — for sessions that have one.
    ///
    /// This is a source guard because the property is about the log *level*, which
    /// has no runtime signal to assert against. Keyed to the function bodies rather
    /// than to message text, so rewording a message does not break it.
    ///
    /// It greps for the macro token, so it also matches the token inside a comment —
    /// which it did on first run, against a comment written to explain this very
    /// fix. The comments in those functions therefore say "debug level" in prose.
    /// Stripping comments first was the alternative and is worse: a naive stripper
    /// cuts at the `//` in a URL, which this repo has already been bitten by.
    #[test]
    fn persistence_failures_are_not_logged_below_warn() {
        let src = include_str!("context.rs");

        for func in [
            "pub async fn persist_binding_async",
            "pub async fn unpersist_binding_async",
            "pub async fn load_persisted_bindings_async",
        ] {
            let start = src
                .find(func)
                .unwrap_or_else(|| panic!("{func} not found; move this guard with it"));
            // Each of these is short; the body ends at the first line that is a
            // closing brace at column 0.
            let rest = &src[start..];
            let end = rest.find("\n}\n").map(|i| start + i).unwrap_or(src.len());
            let body = &src[start..end];

            assert!(
                !body.contains("log::debug!"),
                "{func} logs a persistence outcome at debug level. Every shipped \
                 deployment runs RUST_LOG=info, so that failure is invisible: the BSF \
                 keeps answering from memory and nothing surfaces until a restart loses \
                 (or resurrects) a binding. Use warn! or error! and name the \
                 consequence."
            );
            assert!(
                body.contains("log::error!") || body.contains("log::warn!"),
                "{func} should report its DB-failure path at warn or error; if the \
                 failure handling moved elsewhere, move this guard with it rather than \
                 deleting it"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    /// Guards the memory-only durability posture documented on this module and in
    /// `docs-book/src/configuration/bsf.md`.
    ///
    /// A documented posture that nothing checks is a posture that stops being true
    /// quietly. This reads bsfd's own sources: if a future change initialises the
    /// shared DBI layer, the daemon is no longer memory-only and both the module doc
    /// and the docs-book page are wrong — so the test fails and names them.
    ///
    /// Modelled on `nextgcore_core::signal`'s `--kill` guard, including its
    /// self-check: it asserts the persistence helpers are still PRESENT, so the test
    /// cannot pass by silently having nothing left to look at.
    #[test]
    fn bsfd_is_declared_memory_only() {
        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        assert!(src_dir.is_dir(), "expected {} to exist", src_dir.display());

        let mut initialisers = Vec::new();
        let mut saw_persistence_helpers = false;
        for entry in std::fs::read_dir(&src_dir).expect("read bsfd src/") {
            let path = entry.expect("dir entry").path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // The two calls that would give this daemon a real database.
            //
            // Built by concatenation so THIS FILE never contains either marker as a
            // contiguous string. The first version skipped any line containing a
            // quote, to avoid matching the guard's own literals -- which would have
            // silently skipped a real `..._dbi_init("mongodb://...")` call, i.e. the
            // most likely form of the very thing being guarded against. Removing the
            // need for that heuristic removes the false negative.
            for marker in [
                concat!("nextgcore_", "mongoc_init"),
                concat!("nextgcore_", "dbi_init"),
            ] {
                for line in text.lines() {
                    if line.contains(marker) && !line.trim_start().starts_with("//") {
                        initialisers.push(format!("{name}: {}", line.trim()));
                    }
                }
            }
            if text.contains("fn bsf_db_upsert_binding") {
                saw_persistence_helpers = true;
            }
        }

        assert!(
            saw_persistence_helpers,
            "the guard expected to find the bsf_bindings persistence helpers; it found none, so              it is no longer checking anything"
        );
        assert!(
            initialisers.is_empty(),
            "bsfd now initialises the DBI layer, so it is NOT memory-only: {initialisers:?}.              Update the durability section of docs-book/src/configuration/bsf.md and this              module's doc comment, and decide what a restored binding owes a consumer \
             (see that section's 'Why restoring bindings would be worse')."
        );
    }

    use super::*;

    #[test]
    fn test_bsf_context_new() {
        let ctx = BsfContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.sess_count(), 0);
    }

    /// #1877 (R27 on #1976): removing an old binding keeps a newer binding for the
    /// same UE address (and IPv6 prefix and MAC) discoverable by that address.
    ///
    /// REVERT-VERIFIED: with the index entries removed unconditionally, this fails:
    /// the newer binding is no longer found by its UE address.
    #[test]
    fn removing_an_old_binding_keeps_the_new_one_found_by_address_1877() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        let mac = "02-00-00-00-18-76";
        let old = ctx
            .sess_add_binding(Some("10.18.76.1"), Some("fd18::1/128"), Some(mac))
            .expect("old");
        let new = ctx
            .sess_add_binding(Some("10.18.76.1"), Some("fd18::1/128"), Some(mac))
            .expect("new");
        assert_ne!(old.id, new.id);

        ctx.sess_remove(old.id);

        let by_v4 = ctx.sess_find_by_ipv4addr("10.18.76.1").map(|s| s.id);
        let by_v6 = ctx.sess_find_by_ipv6prefix("fd18::1/128").map(|s| s.id);
        let by_mac = ctx.sess_find_by_mac(mac).map(|s| s.id);
        assert_eq!(
            by_v4,
            Some(new.id),
            "the new binding is found by its UE address"
        );
        assert_eq!(by_v6, Some(new.id), "and by its IPv6 prefix");
        assert_eq!(by_mac, Some(new.id), "and by its MAC address");

        ctx.sess_remove(new.id);
        assert!(
            ctx.sess_find_by_ipv4addr("10.18.76.1").is_none(),
            "and gone with it"
        );
    }

    #[test]
    fn test_bsf_context_init_fini() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        assert!(ctx.is_initialized());
        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_sess_add_by_ipv4() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        let sess = ctx
            .sess_add_by_ip_address(Some("192.168.1.1"), None)
            .unwrap();
        assert_eq!(sess.ipv4addr_string, Some("192.168.1.1".to_string()));
        assert_eq!(ctx.sess_count(), 1);

        let found = ctx.sess_find_by_ipv4addr("192.168.1.1");
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, sess.id);
    }

    #[test]
    fn test_sess_add_by_ipv6() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        let sess = ctx
            .sess_add_by_ip_address(None, Some("2001:db8::1/128"))
            .unwrap();
        assert_eq!(sess.ipv6prefix_string, Some("2001:db8::1/128".to_string()));
        assert_eq!(ctx.sess_count(), 1);

        let found = ctx.sess_find_by_ipv6prefix("2001:db8::1/128");
        assert!(found.is_some());
    }

    #[test]
    fn test_sess_add_by_both() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        let sess = ctx
            .sess_add_by_ip_address(Some("10.0.0.1"), Some("fd00::1/128"))
            .unwrap();

        assert!(sess.ipv4addr_string.is_some());
        assert!(sess.ipv6prefix_string.is_some());
    }

    #[test]
    fn test_sess_remove() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        let sess = ctx
            .sess_add_by_ip_address(Some("192.168.1.1"), None)
            .unwrap();
        assert_eq!(ctx.sess_count(), 1);

        ctx.sess_remove(sess.id);
        assert_eq!(ctx.sess_count(), 0);

        let found = ctx.sess_find_by_ipv4addr("192.168.1.1");
        assert!(found.is_none());
    }

    #[test]
    fn test_sess_find_by_binding_id() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        let sess = ctx
            .sess_add_by_ip_address(Some("192.168.1.1"), None)
            .unwrap();
        let binding_id = sess.binding_id.clone();

        let found = ctx.sess_find_by_binding_id(&binding_id);
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, sess.id);
    }

    /// #3010: a binding id of an earlier process names no binding of this one, and
    /// an id cannot be derived from another.
    #[test]
    fn a_binding_id_is_not_given_again_after_a_restart_3010() {
        let mut before = BsfContext::new();
        before.init(100);
        let old = before
            .sess_add_by_ip_address(Some("10.30.10.1"), None)
            .unwrap();
        let mut after = BsfContext::new();
        after.init(100);
        let new = after
            .sess_add_by_ip_address(Some("10.30.10.2"), None)
            .unwrap();

        assert_ne!(old.binding_id, new.binding_id);
        assert!(after.sess_find_by_binding_id(&old.binding_id).is_none());
        assert!(after.sess_find_by_binding_id("1").is_none());
        assert_eq!(
            after.sess_find_by_binding_id(&new.binding_id).map(|s| s.id),
            Some(new.id)
        );
        after.sess_remove(new.id);
        assert!(after.sess_find_by_binding_id(&new.binding_id).is_none());
    }

    /// A create refused for one bad address leaves the binding that holds the other
    /// address discoverable by it.
    #[test]
    fn a_refused_create_does_not_touch_the_indexes_3010() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        let held = ctx
            .sess_add_by_ip_address(Some("10.30.10.3"), None)
            .unwrap();
        assert_eq!(
            ctx.sess_add_by_ip_address(Some("10.30.10.3"), Some("not-a-prefix"))
                .err(),
            Some(BindingRefused::Address)
        );
        assert_eq!(
            ctx.sess_find_by_ipv4addr("10.30.10.3").map(|s| s.id),
            Some(held.id)
        );
    }

    /// #3011: each table refuses a create at its own limit, says that it is full, and
    /// takes one again after a removal.
    #[test]
    fn each_table_has_its_own_limit_3011() {
        let mut ctx = BsfContext::new();
        assert_eq!(ctx.limits(), BindingLimits::default());
        ctx.init_with(BindingLimits {
            pdu_session: 2,
            ue: 1,
            mbs: 1,
        });
        let add = |n: u8| ctx.sess_add_by_ip_address(Some(&format!("10.30.11.{n}")), None);
        let first = add(1).unwrap();
        add(2).unwrap();
        assert_eq!(ctx.get_sess_load(), 100);
        assert_eq!(add(3).err(), Some(BindingRefused::Full));
        assert_eq!(ctx.sess_count(), 2);
        ctx.sess_remove(first.id);
        assert!(add(3).is_ok());

        let ue = |id: &str| PcfUeBinding {
            binding_id: id.to_string(),
            supi: None,
            gpsi: None,
            pcf_fqdn: None,
            pcf_ip: Vec::new(),
            pcf_id: None,
            pcf_set_id: None,
            bind_level: None,
            recovery_time: None,
            management_features: 0,
            owner: None,
            clean_up: CleanUp::default(),
        };
        assert!(ctx.ue_binding_add(ue("a")).is_ok());
        assert_eq!(ctx.ue_binding_add(ue("b")), Err(BindingRefused::Full));
        assert_eq!(ctx.ue_binding_count(), 1);

        let mbs = |id: &str| PcfMbsBinding {
            binding_id: id.to_string(),
            mbs_session_id: serde_json::json!({ "ssm": id }),
            pcf_fqdn: None,
            pcf_ip: Vec::new(),
            pcf_id: None,
            pcf_set_id: None,
            bind_level: None,
            recovery_time: None,
            management_features: 0,
            owner: None,
            clean_up: CleanUp::default(),
        };
        assert!(ctx.mbs_binding_add(mbs("a")).is_ok());
        assert_eq!(ctx.mbs_binding_add(mbs("b")), Err(BindingRefused::Full));
        assert!(ctx.mbs_binding_find_by_id("b").is_none());
    }

    #[test]
    fn test_get_sess_load() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        assert_eq!(ctx.get_sess_load(), 0);

        // Add 10 sessions
        for i in 0..10 {
            ctx.sess_add_by_ip_address(Some(&format!("192.168.1.{i}")), None)
                .unwrap();
        }

        assert_eq!(ctx.get_sess_load(), 10); // 10/100 = 10%
    }

    #[test]
    fn test_snssai() {
        let s1 = SNssai::new(1, Some(0x010203));
        let s2 = SNssai::from_sst_sd(1, 0x010203);
        assert_eq!(s1, s2);

        let s3 = SNssai::from_sst_sd(1, 0xFFFFFF);
        assert_eq!(s3.sd, None);

        assert_eq!(s1.sd_to_string(), Some("010203".to_string()));
    }

    #[test]
    fn test_ipv6_prefix() {
        let prefix = Ipv6Prefix::from_string("2001:db8::1/64").unwrap();
        assert_eq!(prefix.len, 64);

        let prefix_str = prefix.to_string();
        assert!(prefix_str.contains("/64"));
    }

    #[test]
    fn test_bsf_sess_set_ipv4addr() {
        let mut sess = BsfSess::new(1);
        assert!(sess.set_ipv4addr("192.168.1.1"));
        assert_eq!(sess.ipv4addr_string, Some("192.168.1.1".to_string()));
        assert!(sess.ipv4addr.is_some());
    }

    #[test]
    fn test_bsf_sess_set_ipv6prefix() {
        let mut sess = BsfSess::new(1);
        assert!(sess.set_ipv6prefix("2001:db8::1/128"));
        assert_eq!(sess.ipv6prefix_string, Some("2001:db8::1/128".to_string()));
        assert!(sess.ipv6prefix.is_some());
    }

    #[test]
    fn test_rfc3339_to_epoch() {
        // Reference: 2026-06-12T00:00:00Z = 1781222400
        assert_eq!(rfc3339_to_epoch("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(rfc3339_to_epoch("2026-06-12T00:00:00Z"), Some(1781222400));
        // Fractional seconds ignored
        assert_eq!(
            rfc3339_to_epoch("2026-06-12T00:00:00.500Z"),
            Some(1781222400)
        );
        // Positive offset subtracts
        assert_eq!(
            rfc3339_to_epoch("2026-06-12T02:00:00+02:00"),
            Some(1781222400)
        );
        // Negative offset adds
        assert_eq!(
            rfc3339_to_epoch("2026-06-11T22:00:00-02:00"),
            Some(1781222400)
        );
        // Malformed inputs
        assert_eq!(rfc3339_to_epoch("3600"), None);
        assert_eq!(rfc3339_to_epoch("2026-13-12T00:00:00Z"), None);
        // Still refused, and the important one: no zone names no instant.
        assert_eq!(rfc3339_to_epoch("2026-06-12T00:00:00"), None);

        // TWO ASSERTIONS INVERTED by the migration onto
        // `nextgcore_sbi::datetime::rfc3339_to_epoch_signed`, both because the shared
        // parser is the UNION of the three implementations' accepted spellings rather
        // than the intersection. Recorded as flips rather than quietly changed:
        //
        // 1. A space instead of `T`. RFC 3339 5.6 permits it by mutual agreement and
        //    the shared parser has always accepted it; bsfd's copy did not.
        assert_eq!(
            rfc3339_to_epoch("2026-06-12 00:00:00Z"),
            Some(1781222400),
            "the shared parser accepts the space separator RFC 3339 5.6 allows"
        );
        // 2. A no-colon `+HHMM` zone. bsfd's copy refused it while accepting
        //    `+HH:MM`; the shared parser already accepted `+0000`, and eesd's parser
        //    accepts `±HHMM` generally, so accepting both spellings uniformly is
        //    easier to explain than accepting `+0000` and refusing `+0200`.
        assert_eq!(
            rfc3339_to_epoch("2026-06-12T02:00:00+0200"),
            Some(1781222400),
            "the shared parser accepts +HHMM as well as +HH:MM"
        );
        // A MALFORMED zone is still refused rather than read as UTC — the widening is
        // about spellings that name a real offset, not about guessing.
        assert_eq!(rfc3339_to_epoch("2026-06-12T00:00:00+2:00"), None);
        assert_eq!(rfc3339_to_epoch("2026-06-12T00:00:00+25:00"), None);
    }

    fn subscription_with_expiry(expiry: Option<&str>) -> BsfSubscription {
        BsfSubscription {
            sub_id: "sub-1".to_string(),
            notif_uri: "http://pcf.example.com/notify".to_string(),
            notif_corre_id: "corr-1".to_string(),
            supi: "imsi-001010000000001".to_string(),
            events: vec!["PCF_UE_BINDING_REGISTRATION".to_string()],
            expiry: expiry.map(String::from),
            raw: serde_json::json!({}),
            ..Default::default()
        }
    }

    /// REGRESSION, the reason this migration is a fix and not a tidy-up.
    ///
    /// `lib.rs` stores a subscription's `expiry` verbatim without validating it, and
    /// `wants()` used the offset-REJECTING shared parser. So a conformant
    /// `+02:00` expiry parsed to `None`, `None` was read as "no deadline", and a
    /// LAPSED subscription kept matching — notifications were delivered to a
    /// subscriber whose subscription had expired hours earlier.
    ///
    /// The three cases together are the point: the UTC spelling always worked, the
    /// offset spelling did not, and both must now agree on the same instant.
    #[test]
    fn an_expired_subscription_does_not_match_whatever_zone_its_expiry_uses() {
        // 1781222400 == 2026-06-12T00:00:00Z. "now" is one second later, so every
        // subscription below has expired.
        let now = 1781222401u64;
        let event = "PCF_UE_BINDING_REGISTRATION";
        let supi = Some("imsi-001010000000001");

        for expiry in [
            "2026-06-12T00:00:00Z",
            "2026-06-12T02:00:00+02:00",
            "2026-06-11T22:00:00-02:00",
            "2026-06-12T02:00:00+0200",
        ] {
            assert!(
                !subscription_with_expiry(Some(expiry)).wants(event, supi, now),
                "an expired subscription must not match, expiry={expiry}"
            );
        }

        // The complement, so the test cannot pass by rejecting everything: the same
        // instants one second EARLIER are still live.
        for expiry in ["2026-06-12T00:00:00Z", "2026-06-12T02:00:00+02:00"] {
            assert!(
                subscription_with_expiry(Some(expiry)).wants(event, supi, 1781222399),
                "a subscription that has not expired must match, expiry={expiry}"
            );
        }

        // No expiry at all is unbounded, unchanged.
        assert!(subscription_with_expiry(None).wants(event, supi, now));

        // An expiry that cannot be parsed at all now fails CLOSED: it used to be
        // read as "no deadline", which is the same fail-open this test exists for.
        assert!(
            !subscription_with_expiry(Some("garbage")).wants(event, supi, now),
            "an unreadable expiry must not be treated as permission to keep notifying"
        );
    }

    #[test]
    fn test_normalize_mac() {
        assert_eq!(
            normalize_mac("00:1B:44:11:3A:B7"),
            Some("00-1b-44-11-3a-b7".to_string())
        );
        assert_eq!(
            normalize_mac("00-1b-44-11-3a-b7"),
            Some("00-1b-44-11-3a-b7".to_string())
        );
        assert_eq!(normalize_mac("00:1B:44:11:3A"), None);
        assert_eq!(normalize_mac("00:1B:44:11:3A:ZZ"), None);
        assert_eq!(normalize_mac("not-a-mac"), None);
    }

    #[test]
    fn test_mac_only_binding() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        // MAC-only binding (no UE IP) is valid per TS 29.521 PcfBinding.
        let sess = ctx
            .sess_add_binding(None, None, Some("00:1B:44:11:3A:B7"))
            .unwrap();
        assert!(sess.ipv4addr_string.is_none());
        assert_eq!(sess.mac_addr48, Some("00-1b-44-11-3a-b7".to_string()));

        // Lookup works with either separator/case.
        assert!(ctx.sess_find_by_mac("00-1B-44-11-3A-B7").is_some());
        assert!(ctx.sess_find_by_mac("00:1b:44:11:3a:b7").is_some());
        assert!(ctx.sess_find_by_mac("ff:ff:ff:ff:ff:ff").is_none());

        // Removal cleans the MAC hash.
        ctx.sess_remove(sess.id);
        assert!(ctx.sess_find_by_mac("00-1b-44-11-3a-b7").is_none());

        // No address at all is rejected.
        assert_eq!(
            ctx.sess_add_binding(None, None, None).err(),
            Some(BindingRefused::Address)
        );
    }

    #[test]
    fn test_binding_filter_matching() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        let sess = ctx
            .sess_add_binding(Some("10.45.0.2"), None, Some("aa:bb:cc:dd:ee:ff"))
            .unwrap();
        let mut sess = sess;
        sess.supi = Some("imsi-001010000000001".to_string());
        sess.dnn = Some("internet".to_string());
        sess.s_nssai = SNssai::new(1, Some(0x010203));
        ctx.sess_update(&sess);

        let now = 1_000_000;
        // SUPI-only is a UE *identifier* but NOT a UE *address* (bsfd-02):
        // such a query is rejected 400 by the discovery handler, though the
        // matcher itself still narrows correctly when combined with a UE address.
        let mut f = BindingFilter {
            supi: Some("imsi-001010000000001".to_string()),
            dnn: Some("INTERNET".to_string()), // case-insensitive DNN
            ..Default::default()
        };
        assert!(f.has_ue_identifier());
        assert!(!f.has_ue_address());
        assert_eq!(ctx.sess_find_matching(&f, now).len(), 1);

        f.snssai = Some(SNssai::new(1, Some(0x010203)));
        assert_eq!(ctx.sess_find_matching(&f, now).len(), 1);
        f.snssai = Some(SNssai::new(2, None));
        assert_eq!(ctx.sess_find_matching(&f, now).len(), 0);

        let f = BindingFilter {
            mac_addr48: Some("AA-BB-CC-DD-EE-FF".to_string()),
            ..Default::default()
        };
        assert!(f.has_ue_address());
        assert_eq!(ctx.sess_find_matching(&f, now).len(), 1);

        // ipv4 alone is a UE address; supi/gpsi alone is not.
        assert!(BindingFilter {
            ipv4addr: Some("10.45.0.2".to_string()),
            ..Default::default()
        }
        .has_ue_address());
        assert!(!BindingFilter {
            gpsi: Some("msisdn-1".to_string()),
            ..Default::default()
        }
        .has_ue_address());

        let f = BindingFilter::default();
        assert!(!f.has_ue_identifier());
        assert!(!f.has_ue_address());
    }

    #[test]
    fn test_ipv6_prefix_contains() {
        let p64 = Ipv6Prefix::from_string("2001:db8::/64").unwrap();
        assert!(p64.contains(&"2001:db8::1".parse().unwrap()));
        assert!(p64.contains(&"2001:db8:0:0:ffff::1".parse().unwrap()));
        assert!(!p64.contains(&"2001:db9::1".parse().unwrap()));

        // Non-byte-aligned prefix length masks the final partial byte. /60
        // fixes the first 60 bits, i.e. group3 in the range 0a00..=0a0f.
        let p60 = Ipv6Prefix::from_string("2001:db8:0:0a00::/60").unwrap();
        assert!(p60.contains(&"2001:db8:0:0a0f::5".parse().unwrap()));
        assert!(!p60.contains(&"2001:db8:0:0a10::5".parse().unwrap()));
        assert!(!p60.contains(&"2001:db8:0:0b00::5".parse().unwrap()));

        // contains_prefix treats a /128 query as a host address.
        let q = Ipv6Prefix::from_string("2001:db8::1/128").unwrap();
        assert!(p64.contains_prefix(&q));
    }

    #[test]
    fn test_binding_filter_ipv6_prefix_match() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        let _ = ctx
            .sess_add_by_ip_address(None, Some("2001:db8::/64"))
            .unwrap();
        let now = 1_000_000;

        // /128 query inside the stored /64 matches.
        let f = BindingFilter {
            ipv6prefix: Some("2001:db8::1/128".to_string()),
            ..Default::default()
        };
        assert_eq!(ctx.sess_find_matching(&f, now).len(), 1);

        // Bare-address form also matches.
        let f = BindingFilter {
            ipv6prefix: Some("2001:db8::abcd".to_string()),
            ..Default::default()
        };
        assert_eq!(ctx.sess_find_matching(&f, now).len(), 1);

        // Out-of-prefix query does not match.
        let f = BindingFilter {
            ipv6prefix: Some("2001:db9::1/128".to_string()),
            ..Default::default()
        };
        assert!(ctx.sess_find_matching(&f, now).is_empty());
    }

    #[test]
    fn test_longest_prefix_selection() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        // Two nested prefixes covering the same base address: the /64 is the
        // longest match, nested inside the broader /32.
        ctx.sess_add_by_ip_address(None, Some("2001:db8::/32"))
            .unwrap();
        let specific = ctx
            .sess_add_by_ip_address(None, Some("2001:db8::/64"))
            .unwrap();
        let now = 1_000_000;

        // Query inside both prefixes: the longest (/64) wins -> single result.
        let f = BindingFilter {
            ipv6prefix: Some("2001:db8::5/128".to_string()),
            ..Default::default()
        };
        let found = ctx.sess_find_matching(&f, now);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, specific.id);

        // Query inside only the broader /32 (4th hextet != 0): single result.
        let f = BindingFilter {
            ipv6prefix: Some("2001:db8:0:1::5/128".to_string()),
            ..Default::default()
        };
        assert_eq!(ctx.sess_find_matching(&f, now).len(), 1);
    }

    #[test]
    fn test_framed_route_match() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        let sess = ctx.sess_add_by_ip_address(Some("10.45.0.2"), None).unwrap();
        let mut sess = sess;
        sess.ipv4_frame_route_list = vec!["10.0.0.0/24".to_string()];
        sess.ipv6_frame_route_list = vec!["2001:dbf::/48".to_string()];
        ctx.sess_update(&sess);
        let now = 1_000_000;

        // IPv4 inside the framed route matches even though it is not the
        // binding's primary UE address.
        let f = BindingFilter {
            ipv4addr: Some("10.0.0.5".to_string()),
            ..Default::default()
        };
        assert_eq!(ctx.sess_find_matching(&f, now).len(), 1);
        // Outside the route: no match.
        let f = BindingFilter {
            ipv4addr: Some("10.1.0.5".to_string()),
            ..Default::default()
        };
        assert!(ctx.sess_find_matching(&f, now).is_empty());

        // IPv6 inside the framed route matches.
        let f = BindingFilter {
            ipv6prefix: Some("2001:dbf::1234/128".to_string()),
            ..Default::default()
        };
        assert_eq!(ctx.sess_find_matching(&f, now).len(), 1);
    }

    /// #3161: a MAC address that is not one matches no binding. It matched every
    /// binding without a MAC address.
    #[test]
    fn a_malformed_mac_address_matches_nothing_3161() {
        assert!(!BsfSess::new(1).matches(&BindingFilter {
            mac_addr48: Some("not-a-mac".to_string()),
            ..Default::default()
        }));
    }

    /// #3011: a removed binding, or a PATCH of one, leaves a newer binding for the same
    /// address where a lookup finds it.
    #[test]
    fn a_change_of_an_old_binding_leaves_the_newer_one_found_3011() {
        let mut ctx = BsfContext::new();
        ctx.init(10);
        let mut old = ctx.sess_add_by_ip_address(Some("10.45.3.1"), None).unwrap();
        let new = ctx.sess_add_by_ip_address(Some("10.45.3.1"), None).unwrap();
        assert!(old.set_ue_ipv4(Some("10.45.3.2")));
        assert!(ctx.sess_update(&old));
        let found = |ip: &str| ctx.sess_find_by_ipv4addr(ip).map(|s| s.id);
        assert_eq!(found("10.45.3.1"), Some(new.id));
        assert_eq!(found("10.45.3.2"), Some(old.id));
    }

    #[test]
    fn test_context_rekey_ipv4() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        let mut sess = ctx.sess_add_by_ip_address(Some("10.45.1.1"), None).unwrap();
        sess.ip_domain = Some("domain1".to_string());
        ctx.sess_update(&sess);
        assert!(ctx.sess_find_by_ipv4addr("10.45.1.1").is_some());

        // Change A -> B: hash follows.
        assert!(sess.set_ue_ipv4(Some("10.45.1.2")));
        ctx.sess_update(&sess);
        assert!(ctx.sess_find_by_ipv4addr("10.45.1.1").is_none());
        assert!(ctx.sess_find_by_ipv4addr("10.45.1.2").is_some());

        // Clear: hash key dropped and ipDomain cleared.
        assert!(sess.set_ue_ipv4(None));
        ctx.sess_update(&sess);
        assert!(ctx.sess_find_by_ipv4addr("10.45.1.2").is_none());
        assert!(sess.ip_domain.is_none());
        assert!(sess.ipv4addr_string.is_none());

        // Invalid address leaves the session unchanged.
        let mut s2 = ctx.sess_add_by_ip_address(Some("10.45.1.3"), None).unwrap();
        assert!(!s2.set_ue_ipv4(Some("not-an-ip")));
        assert_eq!(s2.ipv4addr_string.as_deref(), Some("10.45.1.3"));
    }

    #[test]
    fn test_context_rekey_ipv6_and_mac() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        let mut sess = ctx
            .sess_add_binding(None, Some("2001:db8::/64"), Some("aa:bb:cc:dd:ee:01"))
            .unwrap();

        // Re-key IPv6 prefix.
        assert!(sess.set_ue_ipv6(Some("2001:db8:1::/64")));
        ctx.sess_update(&sess);
        assert!(ctx.sess_find_by_ipv6prefix("2001:db8::/64").is_none());
        assert!(ctx.sess_find_by_ipv6prefix("2001:db8:1::/64").is_some());

        // Clear MAC: mac_hash drops the key.
        assert!(sess.set_ue_mac(None));
        ctx.sess_update(&sess);
        assert!(ctx.sess_find_by_mac("aa-bb-cc-dd-ee-01").is_none());
        assert!(sess.mac_addr48.is_none());
    }

    #[test]
    fn test_expiry_exclusion_and_sweep() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        let sess = ctx.sess_add_binding(Some("10.45.0.3"), None, None).unwrap();
        let mut sess = sess;
        assert!(sess.set_expiry("2026-01-01T00:00:00Z"));
        ctx.sess_update(&sess);

        let live = ctx.sess_add_binding(Some("10.45.0.4"), None, None).unwrap();

        // After expiry: expired binding excluded from discovery.
        let now = rfc3339_to_epoch("2026-02-01T00:00:00Z").unwrap();
        let f = BindingFilter {
            ipv4addr: Some("10.45.0.3".to_string()),
            ..Default::default()
        };
        assert!(ctx.sess_find_matching(&f, now).is_empty());
        // Before expiry it is discoverable.
        let before = rfc3339_to_epoch("2025-12-01T00:00:00Z").unwrap();
        assert_eq!(ctx.sess_find_matching(&f, before).len(), 1);

        // Sweep removes only the expired binding.
        let swept = ctx.sweep_expired(now);
        assert_eq!(swept, vec![sess.binding_id.clone()]);
        assert_eq!(ctx.sess_count(), 1);
        assert!(ctx.sess_find(live.id).is_some());
        // Idempotent.
        assert!(ctx.sweep_expired(now).is_empty());
    }

    #[test]
    fn test_sess_doc_roundtrip_with_pcf_endpoints() {
        let mut sess = BsfSess::new(42);
        sess.binding_id = "42".to_string();
        sess.supi = Some("imsi-001010000000001".to_string());
        sess.gpsi = Some("msisdn-1234".to_string());
        sess.set_ipv4addr("10.45.0.2");
        sess.set_mac_addr48("aa:bb:cc:dd:ee:ff");
        sess.ip_domain = Some("domain1".to_string());
        sess.set_expiry("2026-06-12T10:00:00Z");
        sess.dnn = Some("internet".to_string());
        sess.s_nssai = SNssai::new(1, Some(0x010203));
        sess.pcf_fqdn = Some("pcf.example.com".to_string());
        sess.pcf_ip = vec![
            PcfIpEndpoint {
                addr: Some("10.0.0.10".to_string()),
                addr6: None,
                is_port: true,
                port: 7777,
            },
            PcfIpEndpoint {
                addr: None,
                addr6: Some("2001:db8::10".to_string()),
                is_port: false,
                port: 0,
            },
        ];
        // bsfd-08: new optional PCF identity fields
        sess.pcf_id = Some("pcf-uuid-1234".to_string());
        sess.pcf_set_id = Some("pcfSet-01".to_string());
        sess.bind_level = Some("NF_INSTANCE".to_string());
        sess.recovery_time = Some("2026-06-01T00:00:00Z".to_string());
        sess.pcf_diam_host = Some("pcf.diam.example.com".to_string());
        sess.pcf_diam_realm = Some("example.com".to_string());
        sess.owner = Some("19370000-0000-4000-8000-0000000000bf".to_string());

        let doc = sess_to_doc(&sess);
        let restored = doc_to_sess(&doc);

        assert_eq!(restored.id, 42);
        assert_eq!(restored.binding_id, "42");
        assert_eq!(restored.supi, sess.supi);
        assert_eq!(restored.gpsi, sess.gpsi);
        assert_eq!(restored.ipv4addr_string, sess.ipv4addr_string);
        assert_eq!(restored.mac_addr48, sess.mac_addr48);
        assert_eq!(restored.ip_domain, sess.ip_domain);
        assert_eq!(restored.expiry, sess.expiry);
        assert_eq!(restored.expiry_epoch, sess.expiry_epoch);
        assert_eq!(restored.dnn, sess.dnn);
        assert_eq!(restored.s_nssai, sess.s_nssai);
        assert_eq!(restored.pcf_fqdn, sess.pcf_fqdn);
        assert_eq!(restored.pcf_ip.len(), 2);
        assert_eq!(restored.pcf_ip[0].addr.as_deref(), Some("10.0.0.10"));
        assert!(restored.pcf_ip[0].is_port);
        assert_eq!(restored.pcf_ip[0].port, 7777);
        assert_eq!(restored.pcf_ip[1].addr6.as_deref(), Some("2001:db8::10"));
        assert!(!restored.pcf_ip[1].is_port);
        // bsfd-08: new fields round-trip through Mongo doc
        assert_eq!(restored.pcf_id.as_deref(), Some("pcf-uuid-1234"));
        assert_eq!(restored.pcf_set_id.as_deref(), Some("pcfSet-01"));
        assert_eq!(restored.bind_level.as_deref(), Some("NF_INSTANCE"));
        assert_eq!(
            restored.recovery_time.as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
        assert_eq!(
            restored.pcf_diam_host.as_deref(),
            Some("pcf.diam.example.com")
        );
        assert_eq!(restored.pcf_diam_realm.as_deref(), Some("example.com"));
        // #1937: the registering PCF survives a restart.
        assert_eq!(
            restored.owner.as_deref(),
            Some("19370000-0000-4000-8000-0000000000bf")
        );
    }

    /// #3016: the attributes of the combination are compared, and no others. An
    /// expired binding does not count.
    #[test]
    fn the_same_pcf_check_compares_what_it_is_given_3016() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        let new = |addr: &str| {
            let mut sess = BsfContext::sess_of_addresses(Some(addr), None, None).unwrap();
            sess.dnn = Some("internet".to_string());
            sess.s_nssai = SNssai::new(1, Some(0x010203));
            sess.supi = Some("imsi-7001".to_string());
            sess
        };
        let slice = SNssai::new(1, Some(0x010203));
        let other = SNssai::new(1, None);
        let held = |supi: Option<&str>, dnn: Option<&str>, snssai: Option<&SNssai>| {
            let asked = ParameterCombination {
                supi: supi.map(str::to_string),
                dnn: dnn.map(str::to_string),
                snssai: snssai.cloned(),
            };
            match ctx.sess_add_same_pcf(new("10.45.3.2"), Some(&asked), 1000) {
                Ok(added) => {
                    ctx.sess_remove(added.unwrap().id);
                    false
                }
                Err(held) => held.ipv4addr_string.as_deref() == Some("10.45.3.1"),
            }
        };
        let ue = Some("imsi-7001");
        assert!(!held(ue, None, None), "an empty table");
        let mut first = ctx
            .sess_add_same_pcf(new("10.45.3.1"), None, 1000)
            .unwrap()
            .unwrap();
        assert!(held(ue, None, None));
        assert!(held(ue, None, Some(&slice)));
        assert!(held(ue, Some("INTERNET"), Some(&slice)), "case of the DNN");
        assert!(held(None, Some("internet"), None));
        assert!(!held(Some("imsi-9"), None, None));
        assert!(!held(ue, None, Some(&other)));
        assert!(!held(ue, Some("ims"), Some(&slice)));
        first.set_expiry("1970-01-01T00:10:00Z");
        ctx.sess_update(&first);
        assert!(!held(ue, None, None), "expired");
    }

    // bsfd-11: pcf-ue-bindings CRUD
    #[test]
    fn test_ue_binding_crud() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        let b = PcfUeBinding {
            binding_id: "ue-1".to_string(),
            supi: Some("imsi-001010000008001".to_string()),
            gpsi: None,
            pcf_fqdn: Some("pcf.example.com".to_string()),
            pcf_ip: Vec::new(),
            pcf_id: None,
            pcf_set_id: None,
            bind_level: None,
            recovery_time: None,
            management_features: 0x1,
            owner: None,
            clean_up: CleanUp::default(),
        };
        ctx.ue_binding_add(b.clone()).unwrap();

        // Find by ID.
        assert!(ctx.ue_binding_find_by_id("ue-1").is_some());
        assert!(ctx.ue_binding_find_by_id("ue-2").is_none());

        // Find by supi.
        let found = ctx.ue_binding_find_matching(Some("imsi-001010000008001"), None);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].pcf_fqdn.as_deref(), Some("pcf.example.com"));

        // No match on supi filter.
        assert!(ctx
            .ue_binding_find_matching(Some("imsi-000"), None)
            .is_empty());

        // Update.
        let mut updated = b.clone();
        updated.pcf_fqdn = Some("pcf2.example.com".to_string());
        assert!(ctx.ue_binding_update(&updated));
        assert_eq!(
            ctx.ue_binding_find_by_id("ue-1")
                .unwrap()
                .pcf_fqdn
                .as_deref(),
            Some("pcf2.example.com")
        );

        // Remove.
        assert!(ctx.ue_binding_remove("ue-1").is_some());
        assert!(ctx.ue_binding_find_by_id("ue-1").is_none());
    }

    // bsfd-12: pcf-mbs-bindings CRUD + duplicate detection
    #[test]
    fn test_mbs_binding_crud() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        // A real TS 29.571 MbsSessionId object. This test previously used the
        // string "TMGI-ABC", which is not a valid MbsSessionId in any form --
        // that spelling only worked because the store compared raw strings.
        let tmgi = |svc: &str| {
            serde_json::json!({
                "tmgi": {"mbsServiceId": svc, "plmnId": {"mcc": "001", "mnc": "01"}}
            })
        };
        let id_abc = tmgi("0a1b2c");
        let id_xyz = tmgi("ffeedd");

        let b1 = PcfMbsBinding {
            binding_id: "mbs-1".to_string(),
            mbs_session_id: id_abc.clone(),
            pcf_fqdn: Some("pcf.example.com".to_string()),
            pcf_ip: Vec::new(),
            pcf_id: None,
            pcf_set_id: None,
            bind_level: None,
            recovery_time: None,
            management_features: 0x1,
            owner: None,
            clean_up: CleanUp::default(),
        };
        ctx.mbs_binding_add(b1.clone()).unwrap();

        // Find by id.
        assert!(ctx.mbs_binding_find_by_id("mbs-1").is_some());

        // Find by mbs_session_id (single match).
        let found = ctx.mbs_binding_find_by_mbs_session_id(&id_abc);
        assert_eq!(found.len(), 1);

        // Duplicate mbs_session_id: two bindings → caller detects multi-match.
        let b2 = PcfMbsBinding {
            binding_id: "mbs-2".to_string(),
            mbs_session_id: id_abc.clone(),
            pcf_fqdn: Some("pcf2.example.com".to_string()),
            pcf_ip: Vec::new(),
            pcf_id: None,
            pcf_set_id: None,
            bind_level: None,
            recovery_time: None,
            management_features: 0x1,
            owner: None,
            clean_up: CleanUp::default(),
        };
        ctx.mbs_binding_add(b2).unwrap();
        assert_eq!(ctx.mbs_binding_find_by_mbs_session_id(&id_abc).len(), 2);

        // Remove one; only one left.
        ctx.mbs_binding_remove("mbs-1");
        assert_eq!(ctx.mbs_binding_find_by_mbs_session_id(&id_abc).len(), 1);

        // Different mbs_session_id: no match.
        assert!(ctx.mbs_binding_find_by_mbs_session_id(&id_xyz).is_empty());

        // Matching is SEMANTIC, not textual: mbsServiceId is ^[A-Fa-f0-9]{6}$,
        // so hex case must not matter, and JSON key order is not significant.
        // A textual == would miss both of these.
        let upper = serde_json::json!({
            "tmgi": {"mbsServiceId": "0A1B2C", "plmnId": {"mcc": "001", "mnc": "01"}}
        });
        assert_eq!(
            ctx.mbs_binding_find_by_mbs_session_id(&upper).len(),
            1,
            "hex case in mbsServiceId must not affect matching"
        );
        let reordered = serde_json::json!({
            "tmgi": {"plmnId": {"mnc": "01", "mcc": "001"}, "mbsServiceId": "0a1b2c"}
        });
        assert_eq!(
            ctx.mbs_binding_find_by_mbs_session_id(&reordered).len(),
            1,
            "JSON key order must not affect matching"
        );

        // A different PLMN is a different session even with the same service id.
        let other_plmn = serde_json::json!({
            "tmgi": {"mbsServiceId": "0a1b2c", "plmnId": {"mcc": "999", "mnc": "99"}}
        });
        assert!(ctx
            .mbs_binding_find_by_mbs_session_id(&other_plmn)
            .is_empty());

        // An unusable id matches nothing rather than everything.
        assert!(ctx
            .mbs_binding_find_by_mbs_session_id(&serde_json::json!({}))
            .is_empty());
        assert!(ctx
            .mbs_binding_find_by_mbs_session_id(&serde_json::json!("TMGI-ABC"))
            .is_empty());
    }

    /// The canonical key folds representational differences and separates
    /// genuinely different sessions (TS 29.571 MbsSessionId / Tmgi / Ssm).
    #[test]
    fn test_mbs_session_key_canonicalisation() {
        let a = serde_json::json!({
            "tmgi": {"mbsServiceId": "0A1B2C", "plmnId": {"mcc": "001", "mnc": "01"}}
        });
        let b = serde_json::json!({
            "tmgi": {"plmnId": {"mnc": "01", "mcc": "001"}, "mbsServiceId": "0a1b2c"}
        });
        assert_eq!(mbs_session_key(&a), mbs_session_key(&b));
        assert!(mbs_session_key(&a).is_some());

        // nid disambiguates SNPN sessions.
        let mut with_nid = a.clone();
        with_nid["nid"] = serde_json::json!("000007ABCDE");
        assert_ne!(mbs_session_key(&a), mbs_session_key(&with_nid));

        // ssm form keys on both addresses.
        let ssm = serde_json::json!({
            "ssm": {"sourceIpAddr": {"ipv4Addr": "10.0.0.1"},
                    "destIpAddr": {"ipv4Addr": "232.0.0.1"}}
        });
        assert!(mbs_session_key(&ssm).is_some());
        assert_ne!(mbs_session_key(&ssm), mbs_session_key(&a));

        // Neither tmgi nor ssm, and non-objects, are unusable.
        assert!(mbs_session_key(&serde_json::json!({"nid": "000007ABCDE"})).is_none());
        assert!(mbs_session_key(&serde_json::json!("TMGI-ABC")).is_none());
        // tmgi missing plmnId is unusable.
        assert!(
            mbs_session_key(&serde_json::json!({"tmgi": {"mbsServiceId": "0a1b2c"}})).is_none()
        );
    }

    /// #3009: a loaded binding is not removed by age. One with a callback is due
    /// for a question to its PCF; one with an `expiry` of its PCF goes at that time.
    #[test]
    fn a_loaded_binding_is_not_removed_by_age_3009() {
        let mut ctx = BsfContext::new();
        ctx.init(100);
        let now = now_epoch();
        let year = 365 * 86_400;
        let mut plain = BsfSess::new(11);
        plain.set_ipv4addr("10.45.20.84");
        let mut dated = BsfSess::new(12);
        dated.expiry_epoch = Some(now + 100);
        let mut asked = BsfSess::new(13);
        asked.clean_up.callback = Some(CleanUpCallback("http://pcf:7777/x/t".to_string()));
        let dated_id = dated.binding_id.clone();
        for sess in [plain, dated, asked] {
            ctx.install_loaded_binding(sess);
        }
        assert!(ctx.sweep_expired(now).is_empty(), "nothing is due yet");
        assert_eq!(ctx.sweep_expired(now + year), vec![dated_id]);
        assert!(ctx
            .sess_find(11)
            .is_some_and(|s| s.clean_up.check_at.is_none()));
        assert!(ctx
            .sess_find(13)
            .is_some_and(|s| s.clean_up.check_at.is_some()));
    }

    /// #3009: a binding whose PCF does not answer is counted after an hour of
    /// questions, and no longer once the PCF confirms it.
    #[test]
    fn a_binding_without_an_answer_is_counted_3009() {
        let mut ctx = BsfContext::new();
        ctx.init(10);
        let now = now_epoch();
        let mut sess = ctx
            .sess_add_by_ip_address(Some("10.30.9.20"), None)
            .unwrap();
        sess.clean_up = CleanUp::at(Some("http://pcf:7777/x/t"));
        sess.clean_up.check_at = Some(now);
        assert!(ctx.sess_update(&sess));
        let hour = crate::stale::UNANSWERED_SECS;
        assert_eq!(ctx.take_stale_batches(now, 1).len(), 1);
        assert_eq!(ctx.take_stale_batches(now + 600, 1).len(), 1, "again");
        assert_eq!(ctx.unanswered_count(Kind::PduSession, now + hour - 1), 0);
        assert_eq!(ctx.unanswered_count(Kind::PduSession, now + hour), 1);
        ctx.confirm_bindings(Kind::PduSession, &[sess.binding_id], now + hour);
        assert_eq!(ctx.unanswered_count(Kind::PduSession, now + hour), 0);
    }

    /// #3210: UE and MBS session bindings are asked about as well, never with those of
    /// another kind in one question. Without room for all, each kind has its turn, and each
    /// is counted for itself.
    #[test]
    fn each_kind_of_binding_has_its_turn_3210() {
        let mut ctx = BsfContext::new();
        ctx.init(10);
        let now = now_epoch();
        let clean_up = || {
            let mut clean_up = CleanUp::at(Some("http://pcf:7777/x/t"));
            assert!(clean_up.is_due(now).is_none(), "not at once");
            clean_up.check_at = Some(now);
            clean_up
        };
        let added = ctx.sess_add_by_ip_address(Some("10.30.9.21"), None);
        let mut sess = added.unwrap();
        sess.clean_up = clean_up();
        assert!(ctx.sess_update(&sess));
        for (id, clean_up) in [("ue", clean_up()), ("ue-plain", CleanUp::at(None))] {
            let binding = PcfUeBinding {
                binding_id: id.to_string(),
                clean_up,
                ..Default::default()
            };
            ctx.ue_binding_add(binding).unwrap();
        }
        for (id, clean_up) in [("mbs", clean_up()), ("mbs-plain", CleanUp::at(None))] {
            let binding = PcfMbsBinding {
                binding_id: id.to_string(),
                mbs_session_id: serde_json::json!({ "ssm": id }),
                pcf_fqdn: None,
                pcf_ip: Vec::new(),
                pcf_id: None,
                pcf_set_id: None,
                bind_level: None,
                recovery_time: None,
                management_features: 0,
                owner: None,
                clean_up,
            };
            ctx.mbs_binding_add(binding).unwrap();
        }
        let ids = [sess.binding_id.as_str(), "ue", "mbs"];
        let hour = crate::stale::UNANSWERED_SECS;
        // The PDU session binding is due in every pass, and there is room for one question.
        let mut asked = Vec::new();
        for _ in 0..3 {
            let mut sess = ctx.sess_find(sess.id).unwrap();
            sess.clean_up.check_at = Some(now);
            assert!(ctx.sess_update(&sess));
            asked.extend(ctx.take_stale_batches(now, 1));
        }
        for (kind, id) in Kind::ALL.into_iter().zip(ids) {
            let of_kind: Vec<&Batch> = asked.iter().filter(|b| b.kind == kind).collect();
            assert_eq!(of_kind.len(), 1, "{kind:?}");
            assert_eq!(of_kind[0].ids, [id]);
            assert_eq!(ctx.unanswered_count(kind, now + hour - 1), 0);
        }
        let mut all = ctx.take_stale_batches(now + crate::stale::RETRY_SECS, 8);
        all.sort_by_key(|b| Kind::ALL.iter().position(|kind| *kind == b.kind));
        assert_eq!(all.len(), 3, "each comes again");
        for (batch, id) in all.iter().zip(ids) {
            assert_eq!(batch.ids, [id]);
            // Since the first question, not since the last one.
            assert_eq!(ctx.unanswered_count(batch.kind, now + hour), 1);
            let of_all = ids.map(str::to_string);
            for other in Kind::ALL.into_iter().filter(|kind| *kind != batch.kind) {
                ctx.confirm_bindings(other, &[id.to_string()], now + hour);
            }
            assert_eq!(ctx.unanswered_count(batch.kind, now + hour), 1, "not it");
            ctx.confirm_bindings(batch.kind, &of_all, now + hour);
            assert_eq!(ctx.unanswered_count(batch.kind, now + hour), 0);
        }
        assert!(ctx.take_stale_batches(now + hour, 8).is_empty());
    }

    /// #3009: the questions are bounded: one batch per callback URI, at most
    /// `MAX_IDS` ids in it, at most the given number of URIs. What is left over is
    /// still due; what was taken comes again at the retry time.
    #[test]
    fn stale_questions_are_bounded_3009() {
        let mut ctx = BsfContext::new();
        ctx.init(1000);
        let now = now_epoch();
        let due = |n: usize, uri: &str| {
            let addr = format!("10.30.{}.{}", 90 + n / 250, n % 250);
            let mut sess = ctx.sess_add_by_ip_address(Some(&addr), None).unwrap();
            sess.clean_up = CleanUp::at(Some(uri));
            sess.clean_up.check_at = Some(now);
            assert!(ctx.sess_update(&sess));
        };
        for n in 0..crate::stale::MAX_IDS + 1 {
            due(n, "http://pcf-a:7777/x/t");
        }
        let first = ctx.take_stale_batches(now, 4);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].ids.len(), crate::stale::MAX_IDS);
        let second = ctx.take_stale_batches(now, 4);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].ids.len(), 1, "the one left over");
        assert!(ctx.take_stale_batches(now, 4).is_empty(), "all are asked");

        for n in 0..3 {
            due(300 + n, &format!("http://pcf-{n}:7777/x/t"));
        }
        assert_eq!(ctx.take_stale_batches(now, 2).len(), 2);
        assert_eq!(ctx.take_stale_batches(now, 2).len(), 1);

        let retried: usize = ctx
            .take_stale_batches(now + crate::stale::RETRY_SECS, 8)
            .iter()
            .map(|b| b.ids.len())
            .sum();
        assert_eq!(retried, crate::stale::MAX_IDS + 3, "one batch per URI");
        let shown = format!("{:?}", ctx.sess_find(1).unwrap());
        assert!(!shown.contains("pcf-a"), "the callback is not shown");
    }

    fn subscription_2084(n: usize, expiry: Option<&str>) -> BsfSubscription {
        BsfSubscription {
            sub_id: format!("sub-2084-{n}"),
            expiry: expiry.map(String::from),
            ..subscription_with_expiry(None)
        }
    }

    /// #2084: the subscription set is bounded. A new one past [`MAX_SUBSCRIPTIONS`]
    /// is refused and not stored; a replacement of a held one is not refused.
    ///
    /// REVERT-VERIFIED: with the bound removed from `subscription_add`, this fails:
    /// the one past the bound is stored.
    #[test]
    fn the_subscription_set_is_bounded_2084() {
        let ctx = BsfContext::new();
        for n in 0..MAX_SUBSCRIPTIONS {
            assert!(ctx.subscription_add(subscription_2084(n, None)));
        }
        assert!(!ctx.subscription_add(subscription_2084(MAX_SUBSCRIPTIONS, None)));
        assert_eq!(ctx.subscription_count(), MAX_SUBSCRIPTIONS);
        assert!(ctx.subscription_get("sub-2084-4096").is_none());
        assert!(
            ctx.subscription_add(subscription_2084(0, None)),
            "a replacement is not refused"
        );
    }

    /// #2084: a subscription whose notifications fail [`MAX_NOTIFY_FAILURES`] times
    /// in a row is removed; a delivery in between starts the count again.
    ///
    /// REVERT-VERIFIED: with `note_notification` never removing, this fails: the
    /// dead consumer's subscription stays.
    #[test]
    fn a_dead_consumers_subscription_is_removed_2084() {
        let ctx = BsfContext::new();
        assert!(ctx.subscription_add(subscription_2084(1, None)));
        for _ in 1..MAX_NOTIFY_FAILURES {
            assert!(!ctx.note_notification("sub-2084-1", false));
        }
        assert!(
            !ctx.note_notification("sub-2084-1", true),
            "a delivery resets"
        );
        for _ in 1..MAX_NOTIFY_FAILURES {
            assert!(!ctx.note_notification("sub-2084-1", false));
        }
        assert!(ctx.subscription_get("sub-2084-1").is_some(), "not yet");
        assert!(ctx.note_notification("sub-2084-1", false));
        assert!(ctx.subscription_get("sub-2084-1").is_none(), "removed");
    }

    /// #2084: subscriptions whose `expiry` has passed are removed by the sweep, not
    /// only skipped; one without an expiry, or with a later one, stays.
    ///
    /// REVERT-VERIFIED: with the sweep removing nothing, this fails.
    #[test]
    fn expired_subscriptions_are_swept_2084() {
        let ctx = BsfContext::new();
        assert!(ctx.subscription_add(subscription_2084(1, Some("2026-01-01T00:00:00Z"))));
        assert!(ctx.subscription_add(subscription_2084(2, Some("2099-01-01T00:00:00Z"))));
        assert!(ctx.subscription_add(subscription_2084(3, None)));
        let now = rfc3339_to_epoch("2026-06-01T00:00:00Z").unwrap() as u64;
        assert_eq!(
            ctx.subscriptions_sweep_expired(now),
            vec!["sub-2084-1".to_string()]
        );
        assert_eq!(ctx.subscription_count(), 2);
    }

    #[test]
    fn test_install_loaded_binding_advances_allocator() {
        let mut ctx = BsfContext::new();
        ctx.init(100);

        let mut sess = BsfSess::new(7);
        sess.binding_id = "7".to_string();
        sess.set_ipv4addr("10.45.0.9");
        sess.set_mac_addr48("aa-aa-aa-aa-aa-01");
        ctx.install_loaded_binding(sess);

        assert!(ctx.sess_find_by_ipv4addr("10.45.0.9").is_some());
        assert!(ctx.sess_find_by_mac("aa-aa-aa-aa-aa-01").is_some());

        // Next allocated id must not collide with the restored one.
        let fresh = ctx
            .sess_add_binding(Some("10.45.0.10"), None, None)
            .unwrap();
        assert!(fresh.id > 7);
    }
}
