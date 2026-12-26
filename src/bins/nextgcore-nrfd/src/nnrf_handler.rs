//! NRF Handler Implementation
//!
//! Port of src/nrf/nnrf-handler.c - Handlers for NF management and discovery

use crate::access::{domain_patterns, Access, Consumer};
use crate::json_limits::{
    json_bytes, json_depth, MAX_PATCH_OPERATIONS, MAX_PROFILE_BYTES, MAX_PROFILE_DEPTH,
};
use crate::nf_sm::{nrf_nf_fsm_fini, nrf_nf_fsm_init, NfSmContext, NfState};
use crate::selection::{
    infos, keep_only_slices, plmn_eq, range_lists, served_slices, serves_dnn, service_serves,
    snssai_eq, subscriber_infos, GPSI_RANGES, SUPI_RANGES,
};
use crate::serving_area::{
    has_bounds, profile_serves, serves_access, serves_tai, tac_patterns, tai_eq,
};
use crate::timer::deadline_after;
use nextgcore_sbi::service_list::{self, services_of, set_services};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// The registry key of an NF Instance ID (#1633): a UUID in lower case. TS 29.510
/// §5.2.2.2.2: "if the NF Service Consumer sends a request where the UUIDs are
/// formatted with upper-case hexadecimal letters, the NRF shall handle it as if
/// the request had been formatted with lower-case characters". Anything that is
/// not a UUID (TS 29.571 §5.3.2 makes the NF Instance ID one, but legacy and test
/// identifiers exist) is kept as it is: its case is not known to be insignificant.
pub fn canonical_nf_instance_id(id: &str) -> String {
    let b = id.as_bytes();
    let is_uuid = b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        });
    if is_uuid {
        id.to_ascii_lowercase()
    } else {
        id.to_string()
    }
}

/// Whether two NF Instance IDs name the same instance (#1633).
pub fn same_nf_instance_id(a: &str, b: &str) -> bool {
    canonical_nf_instance_id(a) == canonical_nf_instance_id(b)
}

/// Whether two NF Set IDs, or two NF Service Set IDs, name the same set (#1719).
/// Both are FQDN-style identifiers (TS 23.003 §28.12, TS 29.571 §5.4.2
/// `NfSetId`/`NfServiceSetId`) that "shall be handled as case-insensitive
/// string", so the comparison folds ASCII case. It also trims surrounding
/// whitespace, which neither format admits, so a padded spelling compares as the
/// set it pads.
pub fn same_nf_set_id(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// NF Profile data structure
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NfProfile {
    /// NF Instance ID
    pub nf_instance_id: String,
    /// NF Type
    pub nf_type: String,
    /// NF Status
    pub nf_status: String,
    /// Heartbeat timer (seconds)
    pub heartbeat_timer: Option<u32>,
    /// PLMN list
    pub plmn_list: Vec<PlmnId>,
    /// IPv4 addresses
    pub ipv4_addresses: Vec<String>,
    /// IPv6 addresses
    pub ipv6_addresses: Vec<String>,
    /// FQDN
    pub fqdn: Option<String>,
    /// NF services
    pub nf_services: Vec<NfService>,
    /// Full NFProfile document exactly as received on register (TS 29.510
    /// Table 6.1.6.2.2-1). Preserves every attribute (services, sNssais,
    /// capacities, *Info containers, ...) so GET / discovery / notifications
    /// can return the complete profile, not just the parsed summary above.
    /// `Value::Null` for profiles created via the legacy struct path.
    pub attributes: serde_json::Value,
}

/// Mandatory NFProfile attributes per TS 29.510 Table 6.1.6.2.2-1
/// (nfInstanceId, nfType, nfStatus are the only `M` attributes).
pub const MANDATORY_PROFILE_ATTRS: [&str; 3] = ["nfInstanceId", "nfType", "nfStatus"];

impl NfProfile {
    /// Returns the mandatory attributes missing (or empty/not a string) in a
    /// candidate NFProfile document.
    pub fn missing_mandatory_attrs(doc: &serde_json::Value) -> Vec<&'static str> {
        MANDATORY_PROFILE_ATTRS
            .iter()
            .filter(|attr| {
                !matches!(doc.get(**attr),
                          Some(serde_json::Value::String(s)) if !s.is_empty())
            })
            .copied()
            .collect()
    }

    /// Builds an NfProfile from a full NFProfile JSON document, preserving the
    /// document verbatim in `attributes` and parsing the summary fields the
    /// NRF core logic needs (heartbeat, status, addresses, services).
    ///
    /// Errors with the list of missing mandatory attributes (TS 29.510:
    /// nfInstanceId, nfType, nfStatus) for a 400 ProblemDetails response.
    pub fn from_json(doc: &serde_json::Value) -> Result<Self, Vec<&'static str>> {
        let missing = Self::missing_mandatory_attrs(doc);
        if !missing.is_empty() {
            return Err(missing);
        }

        let str_at = |key: &str| doc.get(key).and_then(|v| v.as_str()).map(|s| s.to_string());
        let str_vec = |key: &str| -> Vec<String> {
            doc.get(key)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default()
        };

        let plmn_list = doc
            .get("plmnList")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|p| {
                        Some(PlmnId {
                            mcc: p.get("mcc")?.as_str()?.to_string(),
                            mnc: p.get("mnc")?.as_str()?.to_string(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let nf_services = services_of(doc)
            .into_iter()
            .filter_map(|s| {
                Some(NfService {
                    service_instance_id: s.get("serviceInstanceId")?.as_str()?.to_string(),
                    service_name: s.get("serviceName")?.as_str()?.to_string(),
                    versions: s
                        .get("versions")
                        .and_then(|v| v.as_array())
                        .map(|vs| {
                            vs.iter()
                                .filter_map(|v| {
                                    v.get("apiVersionInUri")
                                        .and_then(|u| u.as_str())
                                        .or_else(|| v.as_str())
                                        .map(|s| s.to_string())
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                    scheme: s
                        .get("scheme")
                        .and_then(|v| v.as_str())
                        .unwrap_or("http")
                        .to_string(),
                    fqdn: s.get("fqdn").and_then(|v| v.as_str()).map(String::from),
                    ip_endpoints: s
                        .get("ipEndPoints")
                        .and_then(|v| v.as_array())
                        .map(|eps| {
                            eps.iter()
                                .map(|ep| IpEndpoint {
                                    ipv4_address: ep
                                        .get("ipv4Address")
                                        .and_then(|v| v.as_str())
                                        .map(String::from),
                                    ipv6_address: ep
                                        .get("ipv6Address")
                                        .and_then(|v| v.as_str())
                                        .map(String::from),
                                    port: ep.get("port").and_then(|v| v.as_u64()).unwrap_or(0)
                                        as u16,
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                })
            })
            .collect();

        // #1633: one registry key per NF instance, however the UUID is cased.
        let nf_instance_id = canonical_nf_instance_id(&str_at("nfInstanceId").unwrap_or_default());
        let mut attributes = doc.clone();
        if let Some(obj) = attributes.as_object_mut() {
            obj.insert(
                "nfInstanceId".to_string(),
                serde_json::Value::String(nf_instance_id.clone()),
            );
        }
        Ok(NfProfile {
            nf_instance_id,
            nf_type: str_at("nfType").unwrap_or_default(),
            nf_status: str_at("nfStatus").unwrap_or_default(),
            heartbeat_timer: doc
                .get("heartBeatTimer")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32),
            plmn_list,
            ipv4_addresses: str_vec("ipv4Addresses"),
            ipv6_addresses: str_vec("ipv6Addresses"),
            fqdn: str_at("fqdn"),
            nf_services,
            attributes,
        })
    }

    /// Returns the full NFProfile document. Prefers the verbatim registered
    /// document; falls back to a reconstruction from the summary fields for
    /// legacy profiles created without one.
    pub fn to_json(&self) -> serde_json::Value {
        if self.attributes.is_object() {
            let mut doc = self.attributes.clone();
            // nfStatus can change server-side (SUSPENDED/REGISTERED); keep
            // the returned document consistent with the live status.
            if let Some(obj) = doc.as_object_mut() {
                obj.insert(
                    "nfStatus".to_string(),
                    serde_json::Value::String(self.nf_status.clone()),
                );
            }
            return doc;
        }
        let mut doc = serde_json::json!({
            "nfInstanceId": self.nf_instance_id,
            "nfType": self.nf_type,
            "nfStatus": self.nf_status,
        });
        let obj = doc.as_object_mut().expect("doc is an object");
        if let Some(hb) = self.heartbeat_timer {
            obj.insert("heartBeatTimer".into(), hb.into());
        }
        if !self.plmn_list.is_empty() {
            obj.insert(
                "plmnList".into(),
                self.plmn_list
                    .iter()
                    .map(|p| serde_json::json!({"mcc": p.mcc, "mnc": p.mnc}))
                    .collect(),
            );
        }
        if !self.ipv4_addresses.is_empty() {
            obj.insert("ipv4Addresses".into(), self.ipv4_addresses.clone().into());
        }
        if !self.ipv6_addresses.is_empty() {
            obj.insert("ipv6Addresses".into(), self.ipv6_addresses.clone().into());
        }
        if let Some(ref fqdn) = self.fqdn {
            obj.insert("fqdn".into(), fqdn.clone().into());
        }
        doc
    }

    /// Sets the negotiated `heartBeatTimer` (nrfd-03) on both the parsed
    /// summary field and the verbatim `attributes` document, so the value the
    /// NRF enforces is the value GET / discovery / register-response return
    /// (TS 29.510 Table 6.1.6.2.2-1: the NRF returns the value it will use).
    pub fn set_heartbeat_timer(&mut self, seconds: u32) {
        self.heartbeat_timer = Some(seconds);
        if let Some(obj) = self.attributes.as_object_mut() {
            obj.insert("heartBeatTimer".to_string(), seconds.into());
        }
    }

    /// The S-NSSAIs this profile advertises (TS 29.510 NFProfile.sNssais),
    /// returned verbatim as JSON objects for slice-restriction matching.
    pub fn snssais(&self) -> Vec<serde_json::Value> {
        self.attributes
            .get("sNssais")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    }

    /// The PLMNs this profile advertises (TS 29.510 NFProfile.plmnList),
    /// returned verbatim as JSON objects for PLMN-restriction matching.
    pub fn plmns(&self) -> Vec<serde_json::Value> {
        self.attributes
            .get("plmnList")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    }

    /// Profile-level `allowedNfTypes` (TS 29.510 Table 6.1.6.2.2-1): the NF
    /// types permitted to access this NF instance. An empty/absent list means
    /// "no restriction" (any consumer type may access). Read from the verbatim
    /// registered document so it reflects exactly what the producer published.
    pub fn allowed_nf_types(&self) -> Vec<String> {
        self.attributes
            .get("allowedNfTypes")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The service names this profile advertises (TS 29.510
    /// NFService.serviceName).
    pub fn service_names(&self) -> Vec<String> {
        self.nf_services
            .iter()
            .map(|s| s.service_name.clone())
            .collect()
    }

    /// Authorization view of this (producer) profile for an access-token
    /// decision (TS 33.501 §13.4.1.1.2 step 2): does this producer authorize a
    /// consumer of type `consumer_nf_type` to consume `service_name`?
    ///
    /// Returns `(offered, permitted)` where `offered` is whether the profile
    /// advertises the service at all, and `permitted` is whether the consumer
    /// type passes the service's effective `allowedXXX` lists
    /// ([`Access`], the rule discovery uses too), for at least one
    /// registered NFService of that name. `access` is the consumer's to this profile.
    pub fn allows_service(&self, access: &Access<'_>, service_name: &str) -> (bool, bool) {
        let offered = self
            .nf_services
            .iter()
            .any(|s| s.service_name.eq_ignore_ascii_case(service_name));
        if !offered {
            return (false, false);
        }
        let mut named = self.named_services(service_name).peekable();
        // The parsed list has the service but the document does not (a profile
        // built without one): only the profile level can restrict it.
        let permitted = if named.peek().is_none() {
            access.to_profile()
        } else {
            named.any(|s| access.to_service(s))
        };
        (true, permitted)
    }

    /// The registered NFService documents named `service_name`.
    fn named_services<'a>(
        &'a self,
        service_name: &'a str,
    ) -> impl Iterator<Item = &'a serde_json::Value> {
        services_of(&self.attributes).into_iter().filter(move |s| {
            s.get("serviceName")
                .and_then(|v| v.as_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(service_name))
        })
    }

    /// #1811: does this producer authorize a consumer to be granted `scope`, a
    /// service-level scope (`nudr-dr`) or a resource/operation-level one
    /// (`nudr-dr:subscription-data:authentication-subscription:read`)?
    ///
    /// The scope's service is the part before the first `:` (TS 29.500 §6.7.3),
    /// and the consumer must first pass that service's `allowedXXX` lists
    /// ([`Self::allows_service`]). Then TS 29.510 Table 6.1.6.2.3-1 NOTE 11
    /// decides, per NFService of that name:
    /// - neither `allowedOperationsPerNfType` nor `allowedOperationsPerNfInstance`
    ///   registered: "the NRF should grant access tokens for the service-level
    ///   scope only", so a resource-level scope is never granted;
    /// - otherwise the scope must be listed for the consumer: in
    ///   `allowedOperationsPerNfInstance[<consumer NF Instance ID>]` alone when
    ///   `allowedOperationsPerNfInstanceOverrides` is true and the instance is a
    ///   key there, else in either map (the type map for the consumer's NF type).
    ///   This applies to the service-level scope too: "any NF type or NF
    ///   instance not listed in these IEs is disallowed to access the NF service
    ///   instance".
    ///
    /// Returns `(offered, permitted)` like [`Self::allows_service`].
    pub fn allows_scope(
        &self,
        access: &Access<'_>,
        consumer: ConsumerInstance<'_>,
        scope: &str,
    ) -> (bool, bool) {
        let service_name = scope.split(':').next().unwrap_or(scope);
        let resource_level = service_name.len() != scope.len();
        let (offered, permitted) = self.allows_service(access, service_name);
        if !permitted {
            return (offered, false);
        }
        let mut matched = false;
        // Two instances of one service may carry different lists: an instance
        // that does not admit the type grants it no scope either.
        for service in self
            .named_services(service_name)
            .filter(|s| access.to_service(s))
        {
            matched = true;
            let nf_type = access.nf_type();
            if service_operation_allows(service, nf_type, consumer, scope, resource_level) {
                return (true, true);
            }
        }
        // `allows_service` found the service in the parsed list; with no
        // registered document to read the maps from, only the service-level
        // scope is grantable (NOTE 11's default).
        (true, !matched && !resource_level)
    }

    /// [`Self::allows_service`] for a consumer of which only the NF type is known.
    pub fn authorizes_service(&self, nf_type: &str, service_name: &str) -> (bool, bool) {
        let consumer = Consumer::default();
        let access = Access::new(&self.attributes, nf_type, &consumer);
        self.allows_service(&access, service_name)
    }

    /// [`Self::allows_scope`] for a proven instance of which only the NF type is known.
    pub fn authorizes_scope(&self, nf_type: &str, id: &str, scope: &str) -> (bool, bool) {
        self.authorizes_scope_for(nf_type, ConsumerInstance::Proven(id), scope)
    }

    /// [`Self::allows_scope`] for an instance of which only the NF type is known.
    pub fn authorizes_scope_for(
        &self,
        nf_type: &str,
        instance: ConsumerInstance<'_>,
        scope: &str,
    ) -> (bool, bool) {
        let consumer = Consumer::default();
        let access = Access::new(&self.attributes, nf_type, &consumer);
        self.allows_scope(&access, instance, scope)
    }
}

/// Whether a consumer with this access to the profile may see it when it asks for NFs that
/// offer one of `service_names`, or, with none, for the NF itself (TS 33.501
/// §13.3.1.3; TS 29.510 Table 6.1.6.2.3-1 NOTE 5, #2570). One rule for discovery and
/// status notifications.
pub fn visible_to(
    profile: &serde_json::Value,
    service_names: &[&str],
    access: &Access<'_>,
) -> bool {
    if service_names.is_empty() {
        return access.to_profile();
    }
    services_of(profile)
        .into_iter()
        .any(|s| is_named(s, service_names) && access.to_service(s))
}

/// Whether `service` is one of `names`; without names, any is.
fn is_named(service: &serde_json::Value, names: &[&str]) -> bool {
    let name = service.get("serviceName").and_then(|v| v.as_str());
    names.is_empty() || name.is_some_and(|n| names.iter().any(|q| q.eq_ignore_ascii_case(n)))
}

/// The profile with its services as the map `nfServiceList` or as the array `nfServices`
/// (TS 29.510 Table 6.1.6.2.2-1 NOTE 15). It is kept as the NF registered it, as the
/// NF's patches name the places of that form.
pub fn with_services_as(profile: &serde_json::Value, as_map: bool) -> serde_json::Value {
    let other = if as_map {
        service_list::ARRAY
    } else {
        service_list::MAP
    };
    let mut answer = profile.clone();
    if profile.get(other).is_some() {
        let services = services_of(profile).into_iter().cloned().collect();
        set_services(&mut answer, services, as_map);
    }
    answer
}

/// The profile as a consumer may read it: without the authorization attributes, that
/// is every `allowedXXX` attribute of the profile and of its services (TS 29.510
/// Tables 6.2.6.2.2-1 and 6.1.6.2.17-1).
pub fn without_authorization_attributes(profile: &serde_json::Value) -> serde_json::Value {
    fn strip(v: &mut serde_json::Value) {
        if let Some(attributes) = v.as_object_mut() {
            attributes.retain(|name, _| !name.starts_with("allowed"));
        }
    }
    let mut profile = profile.clone();
    strip(&mut profile);
    if let Some(services) = profile.get_mut("nfServices").and_then(|v| v.as_array_mut()) {
        services.iter_mut().for_each(strip);
    }
    if let Some(services) = profile
        .get_mut("nfServiceList")
        .and_then(|v| v.as_object_mut())
    {
        services.values_mut().for_each(strip);
    }
    profile
}

/// The NF Instance ID an access token is requested for, and whether the client
/// proved it is that instance (its certificate, or the signature of its client
/// credentials assertion; TS 33.501 §13.3.8, §13.4.1.1).
///
/// A grant to one instance is worth nothing if any client can name that instance,
/// so for a [`Self::Claimed`] ID `allowedOperationsPerNfInstance` grants nothing.
/// The NRF only sees one when `nrf.sbi.oauth2.require_client_auth` is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumerInstance<'a> {
    Proven(&'a str),
    Claimed(&'a str),
}

/// TS 29.510 Table 6.1.6.2.3-1 NOTE 11 for one registered NFService document:
/// whether `scope` may be granted to the consumer (#1811). See
/// [`NfProfile::allows_scope`].
fn service_operation_allows(
    service: &serde_json::Value,
    consumer_nf_type: &str,
    consumer: ConsumerInstance<'_>,
    scope: &str,
    resource_level: bool,
) -> bool {
    let per_type = service
        .get("allowedOperationsPerNfType")
        .and_then(|v| v.as_object());
    let per_instance = service
        .get("allowedOperationsPerNfInstance")
        .and_then(|v| v.as_object());
    if per_type.is_none() && per_instance.is_none() {
        return !resource_level;
    }
    let lists = |scopes: Option<&serde_json::Value>| {
        scopes
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.iter().any(|s| s.as_str() == Some(scope)))
    };
    // NF types are matched case-insensitively, as `allowedNfTypes` is.
    let type_entry = per_type.and_then(|m| {
        m.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(consumer_nf_type))
            .map(|(_, v)| v)
    });
    let (id, proven) = match consumer {
        ConsumerInstance::Proven(id) => (id, true),
        ConsumerInstance::Claimed(id) => (id, false),
    };
    let instance_entry = per_instance.and_then(|m| m.get(id));
    let overrides = service
        .get("allowedOperationsPerNfInstanceOverrides")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // An entry that overrides replaces the type's rule, also for a claimed ID:
    // falling back to the type's rule could grant what the entry withholds.
    if overrides && instance_entry.is_some() {
        return proven && lists(instance_entry);
    }
    lists(type_entry) || (proven && lists(instance_entry))
}

/// PLMN ID
#[derive(Debug, Clone, PartialEq)]
pub struct PlmnId {
    pub mcc: String,
    pub mnc: String,
}

/// NF Service
#[derive(Debug, Clone, PartialEq)]
pub struct NfService {
    pub service_instance_id: String,
    pub service_name: String,
    pub versions: Vec<String>,
    pub scheme: String,
    pub fqdn: Option<String>,
    pub ip_endpoints: Vec<IpEndpoint>,
}

/// IP Endpoint
#[derive(Debug, Clone, PartialEq)]
pub struct IpEndpoint {
    pub ipv4_address: Option<String>,
    pub ipv6_address: Option<String>,
    pub port: u16,
}

/// Subscription data
#[derive(Debug, Clone)]
pub struct SubscriptionData {
    /// Subscription ID
    pub id: String,
    /// Requester NF type
    pub req_nf_type: Option<String>,
    /// Requester NF instance ID
    pub req_nf_instance_id: Option<String>,
    /// Notification URI
    pub notification_uri: String,
    /// Subscription condition
    pub subscr_cond: Option<SubscrCond>,
    /// Validity duration (seconds)
    pub validity_duration: u64,
    /// `reqNotifEvents` (TS 29.510 §5.2.2.5.2): the event types the subscriber
    /// asked for, as the wire strings (`NF_REGISTERED`, `NF_DEREGISTERED`,
    /// `NF_PROFILE_CHANGED`). `None` => the subscriber did not restrict the
    /// event set, so every event is delivered.
    pub req_notif_events: Option<Vec<String>>,
    /// `notifCondition` (TS 29.510 §5.2.2.5.2): which NFProfile attributes the
    /// subscriber wants `NF_PROFILE_CHANGED` for. `None` => no restriction.
    pub notif_condition: Option<NotifCondition>,
    /// #1809: the verified identity of the consumer that created the
    /// subscription (its client-certificate NF Instance ID, else the `sub` of
    /// the NRF-issued access token it presented). Only that consumer may update
    /// (TS 29.510 §5.2.2.5.6) or remove (§5.2.2.6) it. `None` when the creator
    /// presented no verified identity; such a subscription has nothing to bind
    /// to. Never echoed on the wire: `reqNfInstanceId` is the consumer's claim,
    /// this is what the NRF verified.
    pub owner: Option<String>,
    /// Whether the subscriber's `requesterFeatures` have "Service-Map" (TS 29.510 Table
    /// 6.1.9-1): it then gets the services of a profile as the map `nfServiceList`.
    pub service_map: bool,
    /// What was known of the subscriber beside its NF type when it subscribed, for the
    /// `allowedXXX` lists. Never echoed on the wire.
    pub consumer: Consumer,
}

/// `NotifCondition` (TS 29.510 §5.2.2.5.2 / `NotifCondition` schema): the list
/// of NFProfile attributes whose change does — or does not — warrant an
/// `NF_PROFILE_CHANGED` notification.
///
/// The schema is `not: required: [monitoredAttributes, unmonitoredAttributes]`,
/// i.e. the two forms are mutually exclusive; a body carrying both is refused at
/// parse time rather than silently resolved in one direction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotifCondition {
    /// Only a change to one of these attributes is notified.
    pub monitored_attributes: Option<Vec<String>>,
    /// A change to one of these attributes is *not* notified.
    pub unmonitored_attributes: Option<Vec<String>>,
}

impl NotifCondition {
    /// Parse a `NotifCondition` object. `None` when the object carries both
    /// `monitoredAttributes` and `unmonitoredAttributes` (the schema's `not`
    /// clause) or neither, so the caller can answer 400 rather than guess.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let list = |k: &str| -> Option<Vec<String>> {
            let arr = v.get(k)?.as_array()?;
            if arr.is_empty() {
                return None; // minItems: 1
            }
            Some(
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .map(String::from)
                    .collect(),
            )
        };
        let monitored = list("monitoredAttributes");
        let unmonitored = list("unmonitoredAttributes");
        match (&monitored, &unmonitored) {
            (Some(_), Some(_)) | (None, None) => None,
            _ => Some(Self {
                monitored_attributes: monitored,
                unmonitored_attributes: unmonitored,
            }),
        }
    }

    /// Serialize back to the wire/snapshot shape.
    pub fn to_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        if let Some(ref a) = self.monitored_attributes {
            map.insert("monitoredAttributes".into(), a.clone().into());
        }
        if let Some(ref a) = self.unmonitored_attributes {
            map.insert("unmonitoredAttributes".into(), a.clone().into());
        }
        serde_json::Value::Object(map)
    }

    /// Does a change at `path` (an RFC 6901
    /// JSON Pointer into the NFProfile) warrant a notification under this
    /// condition?
    ///
    /// `monitoredAttributes` is an allowlist, `unmonitoredAttributes` a
    /// denylist; exactly one of the two is populated (see [`Self::from_json`]).
    /// TS 29.510 §6.1.6.2.43 makes both lists of JSON Pointers (its example is
    /// `"/nfStatus"`), so an entry covers the change at its own location and
    /// everything below it; a monitored entry also matches a change to one of
    /// its ancestors (a replaced `/nfServices` changes `/nfServices/0/fqdn`).
    /// A bare attribute name (`"nfStatus"`, what nextgcore's AMF sent before
    /// #940) is read as the pointer to that top-level attribute.
    pub fn notifies_attribute(&self, path: &str) -> bool {
        let path = as_pointer(path);
        if let Some(ref monitored) = self.monitored_attributes {
            return monitored.iter().any(|m| {
                let m = as_pointer(m);
                pointer_covers(&m, &path) || pointer_covers(&path, &m)
            });
        }
        if let Some(ref unmonitored) = self.unmonitored_attributes {
            return !unmonitored
                .iter()
                .any(|m| pointer_covers(&as_pointer(m), &path));
        }
        true
    }
}

/// `p` as an RFC 6901 pointer: a bare name gains its leading `/`.
fn as_pointer(p: &str) -> String {
    if p.is_empty() || p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    }
}

/// Whether the location `outer` is `inner` or one of its ancestors, on whole
/// reference tokens (`/nfStatus` covers `/nfStatus` but not `/nfStatusX`).
fn pointer_covers(outer: &str, inner: &str) -> bool {
    inner == outer
        || outer.is_empty()
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The `SubscrCond` discriminator a subscription's condition was recognised as.
///
/// TS 29.510 §5.2.2.5.2 makes `SubscrCond` a `oneOf` over 17 condition schemas.
/// Modelling the tag separately from the payload — rather than flattening a few
/// fields into one struct — is what stops an unmodelled variant from parsing to
/// "no criteria" and therefore matching every NF (the match-all defect this
/// replaces). Same shape as the recorded decision to keep a received JSON object
/// verbatim and match on a canonical key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscrCondKind {
    /// `NfInstanceIdCond`
    NfInstanceId,
    /// `NfInstanceIdListCond`
    NfInstanceIdList,
    /// `NfTypeCond`
    NfType,
    /// `ServiceNameCond`
    ServiceName,
    /// `ServiceNameListCond` (`conditionType: SERVICE_NAME_LIST_COND`)
    ServiceNameList,
    /// `AmfCond`
    Amf,
    /// `GuamiListCond`
    GuamiList,
    /// `NetworkSliceCond`
    NetworkSlice,
    /// `NfGroupCond`
    NfGroup,
    /// `NfGroupListCond` (`conditionType: NF_GROUP_LIST_COND`)
    NfGroupList,
    /// `NfSetCond`
    NfSet,
    /// `NfServiceSetCond`
    NfServiceSet,
    /// `UpfCond` (`conditionType: UPF_COND`)
    Upf,
    /// `ScpDomainCond`
    ScpDomain,
    /// `NwdafCond` (`conditionType: NWDAF_COND`)
    Nwdaf,
    /// `NefCond` (`conditionType: NEF_COND`)
    Nef,
    /// `DccfCond` (`conditionType: DCCF_COND`)
    Dccf,
}

impl SubscrCondKind {
    /// The NF type a `conditionType`-tagged condition implicitly restricts to,
    /// or `None` when the condition is not NF-type-specific.
    ///
    /// `UPF_COND`/`NWDAF_COND`/`NEF_COND`/`DCCF_COND` name the produced NF type
    /// in the condition itself (TS 29.510 §5.2.2.5.2), so a UPF condition must
    /// never match, say, an AMF whose profile happens to carry no criteria.
    pub fn implied_nf_type(&self) -> Option<&'static str> {
        match self {
            SubscrCondKind::Upf => Some("UPF"),
            SubscrCondKind::Nwdaf => Some("NWDAF"),
            SubscrCondKind::Nef => Some("NEF"),
            SubscrCondKind::Dccf => Some("DCCF"),
            _ => None,
        }
    }

    /// The `*Info` container in an NFProfile that carries this condition's
    /// serving-area criteria, if any.
    pub fn info_container(&self) -> Option<&'static str> {
        match self {
            SubscrCondKind::Upf => Some("upfInfo"),
            SubscrCondKind::Nwdaf => Some("nwdafInfo"),
            SubscrCondKind::Nef => Some("nefInfo"),
            SubscrCondKind::Dccf => Some("dccfInfo"),
            _ => None,
        }
    }
}

/// Subscription condition: the recognised discriminator plus the condition
/// object exactly as received.
///
/// Keeping `raw` verbatim means a criterion this NRF does not yet evaluate is
/// still persisted and still visible in the subscription resource, instead of
/// being silently dropped on parse.
#[derive(Debug, Clone)]
pub struct SubscrCond {
    /// Which `oneOf` variant this condition was recognised as.
    pub kind: SubscrCondKind,
    /// The `subscrCond` object exactly as received.
    pub raw: serde_json::Value,
}

/// A `subscrCond` that parsed to a known variant but whose criteria this NRF
/// cannot evaluate against an NFProfile.
///
/// Returned so the caller can answer 400 naming the criterion, rather than
/// accept a subscription it would then either over-serve (notify for every NF)
/// or under-serve (notify for none). Both silent options are worse than a
/// refusal the consumer can see; see the recorded principle that an NF should
/// advertise only what it can actually serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedCriterion {
    /// The `subscrCond` member that cannot be evaluated.
    pub criterion: &'static str,
    /// Why it cannot be evaluated, for the ProblemDetails detail string.
    pub reason: &'static str,
}

impl SubscrCond {
    /// Recognise a `subscrCond` object as one of the TS 29.510 §5.2.2.5.2
    /// `oneOf` variants.
    ///
    /// `None` means no discriminator matched — an unknown or malformed
    /// condition, which the caller answers 400 for. That is the whole point of
    /// this function: the previous model parsed *any* object into a struct whose
    /// three fields were all `None`, and an all-`None` condition matched every
    /// NF in the registry.
    ///
    /// `conditionType` is checked first because it is the explicit
    /// discriminator; the untagged variants are then distinguished by their
    /// required members, in an order that respects the schemas' `not` clauses
    /// (`NfTypeCond` forbids `nfGroupId`, so `NfGroupCond` is tried first).
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let has = |k: &str| v.get(k).is_some_and(|x| !x.is_null());
        let non_empty_array = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_array())
                .is_some_and(|a| !a.is_empty())
        };

        let kind = if let Some(ct) = v.get("conditionType").and_then(|x| x.as_str()) {
            match ct {
                "SERVICE_NAME_LIST_COND" if non_empty_array("serviceNameList") => {
                    SubscrCondKind::ServiceNameList
                }
                "NF_GROUP_LIST_COND" if non_empty_array("nfGroupIdList") && has("nfType") => {
                    SubscrCondKind::NfGroupList
                }
                "UPF_COND" => SubscrCondKind::Upf,
                "NWDAF_COND" => SubscrCondKind::Nwdaf,
                "NEF_COND" => SubscrCondKind::Nef,
                "DCCF_COND" => SubscrCondKind::Dccf,
                // A conditionType we do not know, or one whose mandatory
                // members are missing, is malformed rather than match-all.
                _ => return None,
            }
        } else if has("nfInstanceId") {
            SubscrCondKind::NfInstanceId
        } else if non_empty_array("nfInstanceIdList") {
            SubscrCondKind::NfInstanceIdList
        } else if has("nfGroupId") && has("nfType") {
            SubscrCondKind::NfGroup
        } else if has("nfType") {
            SubscrCondKind::NfType
        } else if has("serviceName") {
            SubscrCondKind::ServiceName
        } else if has("nfServiceSetId") {
            SubscrCondKind::NfServiceSet
        } else if has("nfSetId") {
            SubscrCondKind::NfSet
        } else if non_empty_array("guamiList") {
            SubscrCondKind::GuamiList
        } else if non_empty_array("snssaiList") {
            SubscrCondKind::NetworkSlice
        } else if has("amfSetId") || has("amfRegionId") {
            SubscrCondKind::Amf
        } else if non_empty_array("scpDomains") {
            SubscrCondKind::ScpDomain
        } else {
            return None;
        };

        Some(Self {
            kind,
            raw: v.clone(),
        })
    }

    /// The criterion this NRF cannot evaluate against an NFProfile, if any.
    ///
    /// These are the AF and identifier-range criteria of `NefCond`. They match against
    /// `NefInfo.afEeData`, `gpsiRanges` and `externalGroupIdentifiersRanges`, which are
    /// nested range structures rather than directly comparable values. And a range of TAIs
    /// given by a `pattern`, as two patterns, or a pattern and a range, are not compared.
    pub fn unsupported_criterion(&self) -> Option<UnsupportedCriterion> {
        let present = |k: &str| self.raw.get(k).is_some_and(|x| !x.is_null());
        let has_area = self.kind.info_container().is_some();
        let ranges = self.obj_list_at("taiRangeList").filter(|_| has_area);
        if ranges.is_some_and(|l| !l.iter().all(has_bounds)) {
            return Some(UnsupportedCriterion {
                criterion: "taiRangeList",
                reason: "this NRF compares only TAC ranges that have a start and an end",
            });
        }
        match self.kind {
            SubscrCondKind::Nef => {
                for k in [
                    "afEvents",
                    "afInstanceId",
                    "applicationIds",
                    "externalIdentifiers",
                    "externalGroupIdentifiers",
                    "domainNames",
                ] {
                    if present(k) {
                        return Some(UnsupportedCriterion {
                            criterion: match k {
                                "afEvents" => "afEvents",
                                "afInstanceId" => "afInstanceId",
                                "applicationIds" => "applicationIds",
                                "externalIdentifiers" => "externalIdentifiers",
                                "externalGroupIdentifiers" => "externalGroupIdentifiers",
                                _ => "domainNames",
                            },
                            reason: "matching this criterion needs NefInfo afEeData / \
                                     gpsiRanges / externalGroupIdentifiersRanges, which are \
                                     nested range structures this NRF does not evaluate; \
                                     use snssaiList or taiList",
                        });
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Convenience constructor for an `NfTypeCond`.
    pub fn nf_type(nf_type: &str) -> Self {
        Self {
            kind: SubscrCondKind::NfType,
            raw: serde_json::json!({ "nfType": nf_type }),
        }
    }

    /// Convenience constructor for a `ServiceNameCond`.
    pub fn service_name(service_name: &str) -> Self {
        Self {
            kind: SubscrCondKind::ServiceName,
            raw: serde_json::json!({ "serviceName": service_name }),
        }
    }

    /// Convenience constructor for an `NfInstanceIdCond`.
    pub fn nf_instance_id(nf_instance_id: &str) -> Self {
        Self {
            kind: SubscrCondKind::NfInstanceId,
            raw: serde_json::json!({ "nfInstanceId": nf_instance_id }),
        }
    }

    /// Read a string member of the condition.
    pub fn str_at(&self, key: &str) -> Option<&str> {
        self.raw.get(key).and_then(|v| v.as_str())
    }

    /// Read an array-of-strings member of the condition.
    pub fn str_list_at(&self, key: &str) -> Option<Vec<&str>> {
        Some(
            self.raw
                .get(key)?
                .as_array()?
                .iter()
                .filter_map(|v| v.as_str())
                .collect(),
        )
    }

    /// Read an array-of-objects member of the condition.
    pub fn obj_list_at(&self, key: &str) -> Option<&Vec<serde_json::Value>> {
        self.raw.get(key)?.as_array()
    }
}

/// Search result for NF discovery
#[derive(Debug, Clone)]
pub struct SearchResult {
    /// Validity period (seconds)
    pub validity_period: u32,
    /// NF instances found
    pub nf_instances: Vec<NfProfile>,
    /// Number of NF instances complete
    pub num_nf_inst_complete: Option<u32>,
}

/// Handler result
#[derive(Debug)]
pub enum HandlerResult {
    /// Success with HTTP status code
    Success(u16),
    /// Error with HTTP status code and message
    Error(u16, String),
}

/// A subscription the NRF holds, and when it ends.
struct HeldSubscription {
    data: SubscriptionData,
    /// The end of the granted validity, on the monotonic clock: a step of the wall
    /// clock neither ends a subscription early nor keeps it.
    expires_at: Instant,
}

impl HeldSubscription {
    fn new(data: SubscriptionData) -> Self {
        let expires_at = deadline_after(Duration::from_secs(data.validity_duration));
        Self { data, expires_at }
    }

    /// The record for the state file. The end of the validity goes in as wall-clock
    /// time, the one clock that means the same after a restart.
    fn to_json(&self) -> serde_json::Value {
        let mut record = subscription_to_json(&self.data);
        let left = self.expires_at.saturating_duration_since(Instant::now());
        record[VALID_UNTIL] = since_epoch().saturating_add(left).as_secs().into();
        record
    }

    /// The record of a state file, or `None` when it is malformed or its validity has
    /// ended. A file from before the end was stored grants the whole duration again.
    /// More than the granted duration is never left, whatever the clock says now.
    fn from_json(record: &serde_json::Value) -> Option<Self> {
        let data = subscription_from_json(record)?;
        let mut held = Self::new(data);
        if let Some(until) = record.get(VALID_UNTIL).and_then(|v| v.as_u64()) {
            let left = Duration::from_secs(until).saturating_sub(since_epoch());
            if left.is_zero() {
                log::info!(
                    "Subscription {} ended while the NRF was down, not restored",
                    held.data.id
                );
                return None;
            }
            held.expires_at = held.expires_at.min(deadline_after(left));
        }
        Some(held)
    }
}

/// The member of a stored subscription that holds its end, in seconds since the epoch.
const VALID_UNTIL: &str = "validUntil";

fn since_epoch() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// NF Instance manager
///
/// When a `state_path` is configured, registered NFProfiles and subscriptions
/// are snapshotted to a JSON file on every change (atomic temp+rename) and
/// reloaded on startup, so they survive an NRF restart. With no path the
/// manager is purely in-memory (the previous behaviour and the E2E default).
pub struct NfInstanceManager {
    /// NF instances by ID (state machine context)
    instances: RwLock<HashMap<String, NfSmContext>>,
    /// NF profiles by ID
    profiles: RwLock<HashMap<String, NfProfile>>,
    /// Subscriptions by ID
    subscriptions: RwLock<HashMap<String, HeldSubscription>>,
    /// Held for the whole of one change to an NF profile, from reading the stored
    /// one to telling the subscribers ([`Self::change`]).
    changes: std::sync::Mutex<()>,
    /// Optional on-disk snapshot path. `None` => purely in-memory.
    state_path: Option<PathBuf>,
    /// Issue #66: set when `load` could not read the snapshot. While set,
    /// `persist` REFUSES to write, so an unreadable file is never replaced by the
    /// empty state that failing to read it produced. `AtomicBool` because
    /// `persist` takes `&self`.
    state_unreadable: std::sync::atomic::AtomicBool,
}

impl NfInstanceManager {
    /// Create a new in-memory NF instance manager (no persistence).
    pub fn new() -> Self {
        Self {
            instances: RwLock::new(HashMap::new()),
            profiles: RwLock::new(HashMap::new()),
            subscriptions: RwLock::new(HashMap::new()),
            changes: std::sync::Mutex::new(()),
            state_path: None,
            state_unreadable: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Create a manager that snapshots to `path`, loading any prior state.
    pub fn with_state_path(path: impl Into<PathBuf>) -> Self {
        let mut mgr = Self::new();
        mgr.state_path = Some(path.into());
        mgr.load();
        mgr
    }

    // -- persistence -------------------------------------------------------

    /// Serialize registered profiles (full NFProfile docs, reflecting live
    /// status) and subscriptions to a single snapshot document.
    fn snapshot(&self) -> serde_json::Value {
        let profiles: Vec<serde_json::Value> = self
            .profiles
            .read()
            .map(|p| p.values().map(|prof| prof.to_json()).collect())
            .unwrap_or_default();
        let subscriptions: Vec<serde_json::Value> = self
            .subscriptions
            .read()
            .map(|s| s.values().map(HeldSubscription::to_json).collect())
            .unwrap_or_default();
        serde_json::json!({
            "version": 1,
            "profiles": profiles,
            "subscriptions": subscriptions,
        })
    }

    /// Persist the current manager state. No-op without a configured path.
    fn persist(&self) {
        let Some(path) = self.state_path.as_ref() else {
            return;
        };
        // Issue #66: a failed load left this context EMPTY, so writing now would
        // replace the unreadable file with nothing and make the loss permanent --
        // here, the whole NF registry. Refuse, and keep saying so.
        if self
            .state_unreadable
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            log::error!(
                "NRF refusing to persist to {}: its previous contents could not be read, \
                 and overwriting them with the current (empty) state would make the loss \
                 permanent. Move the file aside to start fresh.",
                path.display()
            );
            return;
        }
        // #2151: snapshot under the path's write lock, so concurrent persists
        // publish in snapshot order.
        if let Err(e) = nextgcore_core::state_store::write_snapshot_with(path, || self.snapshot()) {
            log::warn!("NRF state persist failed: {e}");
        }
    }

    /// Load state from the configured path (no-op when unset/not-yet-created).
    fn load(&mut self) {
        let Some(path) = self.state_path.clone() else {
            return;
        };
        match nextgcore_core::state_store::read_snapshot(&path) {
            Ok(Some(doc)) => self.restore_from(&doc),
            // No file yet: a first boot, not a problem.
            Ok(None) => {}
            // Issue #66: unreadable or malformed. This USED to be a `warn!` and a
            // silent empty start, after which the first mutation rewrote the file
            // from that empty state and made the loss permanent. Now the context
            // is marked unreadable so `persist` refuses and the file survives.
            Err(e) => {
                log::error!(
                    "NRF state load failed, starting EMPTY and refusing to overwrite the \
                     file: {e}"
                );
                self.state_unreadable
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    /// Restore profiles (re-instantiating their FSMs) and subscriptions from a
    /// snapshot document. Tolerates malformed entries (skips them).
    fn restore_from(&self, doc: &serde_json::Value) {
        if let Some(arr) = doc.get("profiles").and_then(|v| v.as_array()) {
            for pd in arr {
                let Ok(mut profile) = NfProfile::from_json(pd) else {
                    log::warn!("Skipping malformed persisted NFProfile");
                    continue;
                };
                // Preserve the live status that `to_json` folded back in.
                if let Some(status) = pd.get("nfStatus").and_then(|v| v.as_str()) {
                    profile.nf_status = status.to_string();
                }
                // #1633: `from_json` canonicalised the ID, so a mixed-case key
                // persisted before #1633 lands on its canonical key, and two
                // spellings of one instance become one entry (the later wins).
                let id = profile.nf_instance_id.clone();
                if id.is_empty() {
                    continue;
                }
                if self.profiles.read().is_ok_and(|p| p.contains_key(&id)) {
                    log::warn!(
                        "persisted NF registry held NF instance {id} under two spellings; \
                         keeping one"
                    );
                }
                // Re-create the per-instance FSM and store the profile without
                // re-persisting (we are loading, not mutating).
                if let Ok(mut instances) = self.instances.write() {
                    if !instances.contains_key(&id) {
                        let mut ctx = NfSmContext::new(id.clone());
                        nrf_nf_fsm_init(&mut ctx);
                        instances.insert(id.clone(), ctx);
                    }
                }
                if let Ok(mut profiles) = self.profiles.write() {
                    profiles.insert(id, profile);
                }
            }
        }
        if let Some(arr) = doc.get("subscriptions").and_then(|v| v.as_array()) {
            for sd in arr {
                if let Some(held) = HeldSubscription::from_json(sd) {
                    if let Ok(mut subs) = self.subscriptions.write() {
                        subs.insert(held.data.id.clone(), held);
                    }
                }
            }
        }
    }

    /// Find an NF instance by ID
    pub fn find_instance(&self, id: &str) -> Option<NfState> {
        let id = canonical_nf_instance_id(id);
        let instances = self.instances.read().ok()?;
        instances.get(&id).map(|ctx| ctx.state())
    }

    /// Add a new NF instance
    pub fn add_instance(&self, id: String) -> bool {
        let id = canonical_nf_instance_id(&id);
        if let Ok(mut instances) = self.instances.write() {
            if instances.contains_key(&id) {
                return false;
            }
            let mut ctx = NfSmContext::new(id.clone());
            nrf_nf_fsm_init(&mut ctx);
            instances.insert(id, ctx);
            true
        } else {
            false
        }
    }

    /// Remove an NF instance
    pub fn remove_instance(&self, id: &str) -> bool {
        let id = canonical_nf_instance_id(id);
        let id = id.as_str();
        let removed = {
            if let Ok(mut instances) = self.instances.write() {
                if let Some(mut ctx) = instances.remove(id) {
                    nrf_nf_fsm_fini(&mut ctx);
                    // Also remove profile
                    if let Ok(mut profiles) = self.profiles.write() {
                        profiles.remove(id);
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if removed {
            self.persist();
        }
        removed
    }

    /// Get instance count
    pub fn instance_count(&self) -> usize {
        self.instances.read().map(|i| i.len()).unwrap_or(0)
    }

    /// Change the profile of one NF as one step (TS 29.510 §5.2.2.3.1B: an update
    /// is "executed atomically").
    ///
    /// `make` gets the stored profile and returns the one to store, or `None` to
    /// remove the NF; an error leaves the registry as it is. A profile that is the
    /// same, as after a heartbeat, is not stored again. `then` gets the profile
    /// before and after. The next change of any NF waits for both, so none
    /// is lost, and `then` sees the changes in the order they were stored in.
    ///
    /// Neither may call a function of this manager that changes a profile.
    pub fn change<E>(
        &self,
        id: &str,
        make: impl FnOnce(Option<&NfProfile>) -> Result<Option<NfProfile>, E>,
        then: impl FnOnce(Option<&NfProfile>, Option<&NfProfile>),
    ) -> Result<(Option<NfProfile>, Option<NfProfile>), E> {
        let _one_at_a_time = self.one_change();
        let before = self.get(id);
        let after = make(before.as_ref())?;
        match after {
            Some(_) if after == before => {}
            Some(ref profile) => self.store(profile.clone()),
            None => {
                self.remove_instance(id);
            }
        }
        then(before.as_ref(), after.as_ref());
        Ok((before, after))
    }

    fn one_change(&self) -> std::sync::MutexGuard<'_, ()> {
        self.changes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register an NF profile
    pub fn register(&self, profile: NfProfile) -> Result<(), String> {
        let _one_at_a_time = self.one_change();
        self.store(profile);
        Ok(())
    }

    fn store(&self, mut profile: NfProfile) {
        // #1633: a profile built in code (not through `from_json`) is keyed the
        // same way.
        profile.nf_instance_id = canonical_nf_instance_id(&profile.nf_instance_id);
        if let Some(obj) = profile.attributes.as_object_mut() {
            if obj.contains_key("nfInstanceId") {
                obj.insert(
                    "nfInstanceId".to_string(),
                    serde_json::Value::String(profile.nf_instance_id.clone()),
                );
            }
        }
        let id = profile.nf_instance_id.clone();

        // Add instance FSM if new
        self.add_instance(id.clone());

        // Store profile
        self.profiles
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, profile);
        self.persist();
    }

    /// Deregister an NF
    pub fn deregister(&self, id: &str) -> Result<(), String> {
        let _one_at_a_time = self.one_change();
        if self.remove_instance(id) {
            Ok(())
        } else {
            Err(format!("NF instance {id} not found"))
        }
    }

    /// Get an NF profile by ID
    pub fn get(&self, id: &str) -> Option<NfProfile> {
        let id = canonical_nf_instance_id(id);
        let profiles = self.profiles.read().ok()?;
        profiles.get(&id).cloned()
    }

    /// List all NF profiles
    pub fn list(&self) -> Vec<NfProfile> {
        self.profiles
            .read()
            .map(|p| p.values().cloned().collect())
            .expect("value expected")
    }

    /// Add a subscription
    pub fn add_subscription(&self, subscription: SubscriptionData) -> bool {
        let added = {
            if let Ok(mut subscriptions) = self.subscriptions.write() {
                subscriptions.insert(subscription.id.clone(), HeldSubscription::new(subscription));
                true
            } else {
                false
            }
        };
        if added {
            self.persist();
        }
        added
    }

    /// Find a subscription by ID
    pub fn find_subscription(&self, id: &str) -> Option<SubscriptionData> {
        let subscriptions = self.subscriptions.read().ok()?;
        subscriptions.get(id).map(|held| held.data.clone())
    }

    /// How long a subscription is still valid.
    pub fn subscription_time_left(&self, id: &str) -> Option<Duration> {
        let subscriptions = self.subscriptions.read().ok()?;
        let held = subscriptions.get(id)?;
        Some(held.expires_at.saturating_duration_since(Instant::now()))
    }

    /// Grant a subscription `validity_duration` from now, returning false when no such
    /// subscription exists (so the caller can answer 404 rather than a silent
    /// 200 -- TS 29.510 §5.2.2.5.6).
    pub fn set_subscription_validity(&self, id: &str, validity_duration: u64) -> bool {
        let updated = {
            match self.subscriptions.write() {
                Ok(mut subscriptions) => match subscriptions.get_mut(id) {
                    Some(held) => {
                        held.data.validity_duration = validity_duration;
                        held.expires_at = deadline_after(Duration::from_secs(validity_duration));
                        true
                    }
                    None => false,
                },
                Err(_) => false,
            }
        };
        if updated {
            self.persist();
        }
        updated
    }

    /// Every subscription id currently held, for re-arming validity timers after
    /// a state restore.
    pub fn subscription_ids(&self) -> Vec<String> {
        match self.subscriptions.read() {
            Ok(subscriptions) => subscriptions.keys().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Remove a subscription
    pub fn remove_subscription(&self, id: &str) -> bool {
        let removed = {
            if let Ok(mut subscriptions) = self.subscriptions.write() {
                subscriptions.remove(id).is_some()
            } else {
                false
            }
        };
        if removed {
            self.persist();
        }
        removed
    }

    /// Registered profiles by `(nfType, nfStatus)` (#1334: the `/metrics` census).
    pub fn profile_census(&self) -> Vec<(String, String, usize)> {
        let mut counts: std::collections::BTreeMap<(String, String), usize> =
            std::collections::BTreeMap::new();
        if let Ok(profiles) = self.profiles.read() {
            for p in profiles.values() {
                *counts
                    .entry((p.nf_type.clone(), p.nf_status.clone()))
                    .or_insert(0) += 1;
            }
        }
        counts.into_iter().map(|((t, s), n)| (t, s, n)).collect()
    }

    /// Get subscription count
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.read().map(|s| s.len()).unwrap_or(0)
    }

    /// List all subscriptions
    pub fn list_subscriptions(&self) -> Vec<SubscriptionData> {
        self.subscriptions
            .read()
            .map(|s| s.values().map(|held| held.data.clone()).collect())
            .expect("value expected")
    }

    /// Remove a subscription whose validity has ended at `now`. One renewed in the
    /// meantime stays, so a timer that fires while the renewal is being stored does
    /// not take it (TS 29.510 §5.2.2.5.6). Returns whether it was removed.
    pub fn remove_subscription_if_expired(&self, id: &str, now: Instant) -> bool {
        let removed = match self.subscriptions.write() {
            Ok(mut subscriptions) => {
                let ended = subscriptions.get(id).is_some_and(|h| h.expires_at <= now);
                ended && subscriptions.remove(id).is_some()
            }
            Err(_) => false,
        };
        if removed {
            self.persist();
        }
        removed
    }
}

/// Serialize a `SubscriptionData` to JSON for the on-disk snapshot.
fn subscription_to_json(sub: &SubscriptionData) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "id": sub.id,
        "notificationUri": sub.notification_uri,
        "validityDuration": sub.validity_duration,
    });
    let map = obj.as_object_mut().expect("object");
    if let Some(ref t) = sub.req_nf_type {
        map.insert("reqNfType".into(), t.clone().into());
    }
    if let Some(ref iid) = sub.req_nf_instance_id {
        map.insert("reqNfInstanceId".into(), iid.clone().into());
    }
    // The condition is snapshotted verbatim; the discriminator is re-derived on
    // load by the same `from_json` the wire path uses, so a restored
    // subscription cannot end up recognised differently from the one that was
    // accepted.
    if let Some(ref cond) = sub.subscr_cond {
        map.insert("subscrCond".into(), cond.raw.clone());
    }
    if let Some(ref events) = sub.req_notif_events {
        map.insert("reqNotifEvents".into(), events.clone().into());
    }
    if let Some(ref cond) = sub.notif_condition {
        map.insert("notifCondition".into(), cond.to_json());
    }
    if let Some(ref owner) = sub.owner {
        map.insert("owner".into(), owner.clone().into());
    }
    if sub.service_map {
        map.insert("serviceMap".into(), true.into());
    }
    if sub.consumer != Consumer::default() {
        if let Ok(consumer) = serde_json::to_value(&sub.consumer) {
            map.insert("consumer".into(), consumer);
        }
    }
    obj
}

/// Reconstruct a `SubscriptionData` from a persisted JSON object.
fn subscription_from_json(v: &serde_json::Value) -> Option<SubscriptionData> {
    let id = v.get("id")?.as_str()?.to_string();
    let notification_uri = v.get("notificationUri")?.as_str()?.to_string();
    let validity_duration = v
        .get("validityDuration")
        .and_then(|d| d.as_u64())
        .unwrap_or(0);
    let str_at = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string());
    // A persisted condition that no longer recognises (e.g. written by an older
    // build) is dropped to `None` rather than kept as an unrecognised object,
    // because `None` means "all NFs" and is at least a defined behaviour. Logged
    // so the narrowing is visible instead of silent.
    let subscr_cond = match v.get("subscrCond") {
        Some(c) => match SubscrCond::from_json(c) {
            Some(cond) => Some(cond),
            None => {
                log::warn!(
                    "Restored subscription {id} carries an unrecognised subscrCond {c}; \
                     treating it as unconditional"
                );
                None
            }
        },
        None => None,
    };
    let req_notif_events = v
        .get("reqNotifEvents")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| e.as_str())
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .filter(|a: &Vec<String>| !a.is_empty());
    let notif_condition = v.get("notifCondition").and_then(NotifCondition::from_json);
    Some(SubscriptionData {
        id,
        req_nf_type: str_at("reqNfType"),
        req_nf_instance_id: str_at("reqNfInstanceId"),
        notification_uri,
        subscr_cond,
        validity_duration,
        req_notif_events,
        notif_condition,
        owner: str_at("owner"),
        service_map: v.get("serviceMap").and_then(|x| x.as_bool()) == Some(true),
        consumer: v
            .get("consumer")
            .and_then(|x| Consumer::deserialize(x).ok())
            .unwrap_or_default(),
    })
}

impl Default for NfInstanceManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Global NF instance manager
static GLOBAL_NF_MANAGER: std::sync::OnceLock<Arc<NfInstanceManager>> = std::sync::OnceLock::new();

/// Get the global NF instance manager
///
/// Lazily initialises a purely in-memory manager when [`init_nf_manager`] has
/// not been called, preserving the previous behaviour.
pub fn nf_manager() -> Arc<NfInstanceManager> {
    GLOBAL_NF_MANAGER
        .get_or_init(|| Arc::new(NfInstanceManager::new()))
        .clone()
}

/// Initialise the global NF instance manager with an on-disk snapshot path,
/// restoring any previously persisted profiles/subscriptions. Must be called
/// before the first [`nf_manager`] use to take effect; returns `false` if the
/// manager was already initialised.
///
/// Passing `None` leaves the manager purely in-memory (the default).
pub fn init_nf_manager(state_path: Option<PathBuf>) -> bool {
    let mgr = match state_path {
        Some(p) => NfInstanceManager::with_state_path(p),
        None => NfInstanceManager::new(),
    };
    GLOBAL_NF_MANAGER.set(Arc::new(mgr)).is_ok()
}

/// Handle NF registration (PUT /nf-instances/{nfInstanceId})
pub fn nrf_nnrf_handle_nf_register(nf_instance_id: &str, profile: &NfProfile) -> HandlerResult {
    log::info!(
        "[{}] NF registration request (type={})",
        nf_instance_id,
        profile.nf_type
    );

    // Validate profile
    if profile.nf_instance_id.is_empty() {
        return HandlerResult::Error(400, "No NFProfile.NFInstanceId".to_string());
    }

    if profile.nf_type.is_empty() {
        return HandlerResult::Error(400, "No NFProfile.NFType".to_string());
    }

    if profile.nf_status.is_empty() {
        return HandlerResult::Error(400, "No NFProfile.NFStatus".to_string());
    }

    // Add NF instance and store profile
    let manager = nf_manager();
    let is_new = manager.add_instance(nf_instance_id.to_string());

    // Store the full profile
    if let Err(e) = manager.register(profile.clone()) {
        log::error!("[{nf_instance_id}] Failed to store NF profile: {e}");
        return HandlerResult::Error(500, "Internal server error".to_string());
    }

    if is_new {
        log::info!(
            "[{}] NF registered (new) - type={}, services={}",
            nf_instance_id,
            profile.nf_type,
            profile.nf_services.len()
        );
        HandlerResult::Success(201) // Created
    } else {
        log::info!(
            "[{}] NF registered (updated) - type={}, services={}",
            nf_instance_id,
            profile.nf_type,
            profile.nf_services.len()
        );
        HandlerResult::Success(200) // OK
    }
}

// nrfd-11: the duplicated NFManagement stubs `nrf_nnrf_handle_nf_update`,
// `nrf_nnrf_handle_nf_profile_retrieval`, `nrf_nnrf_handle_nf_list_retrieval`
// (and the `PatchItem` type they used) were removed. The single authoritative
// path is the live SBI dispatch in `main.rs` (`handle_nf_update`,
// `handle_nf_profile_retrieval`, `handle_nf_list_retrieval`), which implements
// the full RFC 6902 / RFC 7396 PATCH engine and returns the real NFProfile.

/// Handle NF status subscribe (POST /subscriptions)
pub fn nrf_nnrf_handle_nf_status_subscribe(subscription: SubscriptionData) -> HandlerResult {
    log::info!("[{}] NF status subscribe request", subscription.id);

    // Validate subscription
    if subscription.notification_uri.is_empty() {
        return HandlerResult::Error(400, "No nfStatusNotificationUri".to_string());
    }

    if subscription.subscr_cond.is_none() {
        return HandlerResult::Error(400, "No SubscrCond".to_string());
    }

    let manager = nf_manager();
    manager.add_subscription(subscription);

    HandlerResult::Success(201) // Created
}

/// Handle NF status update (PATCH /subscriptions/{subscriptionId})
pub fn nrf_nnrf_handle_nf_status_update(
    subscription_id: &str,
    _validity_time: Option<&str>,
) -> HandlerResult {
    log::debug!("[{subscription_id}] NF status update request");

    let manager = nf_manager();
    if manager.find_subscription(subscription_id).is_none() {
        return HandlerResult::Error(404, "Subscription not found".to_string());
    }

    // Note: Update validity time
    // Validity time update would extend the subscription expiration

    HandlerResult::Success(204) // No Content
}

/// Handle NF status unsubscribe (DELETE /subscriptions/{subscriptionId})
pub fn nrf_nnrf_handle_nf_status_unsubscribe(subscription_id: &str) -> HandlerResult {
    log::info!("[{subscription_id}] NF status unsubscribe request");

    let manager = nf_manager();
    if manager.remove_subscription(subscription_id) {
        HandlerResult::Success(204) // No Content
    } else {
        HandlerResult::Error(404, "Subscription not found".to_string())
    }
}

// nrfd-11: `nrf_nnrf_handle_nf_list_retrieval` and
// `nrf_nnrf_handle_nf_profile_retrieval` stubs removed — the authoritative
// implementations are `handle_nf_list_retrieval` / `handle_nf_profile_retrieval`
// on the live SBI path in `main.rs`.

/// Handle NF discover (GET /nf-instances for discovery)
pub fn nrf_nnrf_handle_nf_discover(
    target_nf_type: &str,
    requester_nf_type: &str,
    discovery_options: Option<&DiscoveryOptions>,
) -> HandlerResult {
    log::debug!("NF discover request (target={target_nf_type}, requester={requester_nf_type})");

    if target_nf_type.is_empty() {
        return HandlerResult::Error(400, "No target-nf-type".to_string());
    }

    if requester_nf_type.is_empty() {
        return HandlerResult::Error(400, "No requester-nf-type".to_string());
    }

    // Search for matching NF instances
    let manager = nf_manager();
    let all_profiles = manager.list();

    let matching: Vec<NfProfile> = all_profiles
        .into_iter()
        .filter(|profile| {
            // Filter by target NF type
            if profile.nf_type.to_uppercase() != target_nf_type.to_uppercase() {
                return false;
            }

            // Filter by NF status - must be REGISTERED
            if profile.nf_status.to_uppercase() != "REGISTERED" {
                return false;
            }

            // Apply discovery options if provided
            if let Some(opts) = discovery_options {
                // Filter by target NF instance ID
                if let Some(ref target_id) = opts.target_nf_instance_id {
                    if !same_nf_instance_id(&profile.nf_instance_id, target_id) {
                        return false;
                    }
                }

                // Filter by service names
                if !opts.service_names.is_empty() {
                    let has_service = profile.nf_services.iter().any(|svc| {
                        opts.service_names
                            .iter()
                            .any(|name| svc.service_name.to_lowercase() == name.to_lowercase())
                    });
                    if !has_service {
                        return false;
                    }
                }

                // Filter by S-NSSAI (if provided)
                // Note: Full S-NSSAI filtering would require profile to contain slice info
            }

            true
        })
        .collect();

    let limit = discovery_options.and_then(|o| o.limit).unwrap_or(10) as usize;
    let result_count = matching.len().min(limit);

    log::info!(
        "NF discover: found {} matching NF instances (returning {})",
        matching.len(),
        result_count
    );

    HandlerResult::Success(200)
}

/// Discovery options
#[derive(Debug, Clone, Default)]
pub struct DiscoveryOptions {
    pub target_nf_instance_id: Option<String>,
    pub requester_nf_instance_id: Option<String>,
    pub service_names: Vec<String>,
    pub snssais: Vec<Snssai>,
    pub dnn: Option<String>,
    pub limit: Option<u32>,
}

/// S-NSSAI (Single Network Slice Selection Assistance Information)
#[derive(Debug, Clone)]
pub struct Snssai {
    pub sst: u8,
    pub sd: Option<u32>,
}

// ============================================================================
// NFUpdate patch engines (TS 29.510 §5.2.2.3)
//
// TS 29.510 mandates `application/json-patch+json` (RFC 6902, array(PatchItem),
// minItems 1) as the NFUpdate PATCH body — see TS29510_Nnrf_NFManagement.yaml
// UpdateNFInstance requestBody. RFC 7396 merge-patch is additionally accepted
// for `application/merge-patch+json` bodies as a lenient-peer convenience.
// ============================================================================

/// Patch application failure, mapped to HTTP statuses by the caller:
/// `Malformed` -> 400 Bad Request, `TestFailed` -> 409 Conflict
/// (RFC 5789 §2.2 error-handling guidance for failed `test` ops),
/// `TooLarge` -> 413 Content Too Large.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchError {
    /// Structurally invalid patch document or inapplicable operation.
    Malformed(String),
    /// An RFC 6902 `test` operation did not match.
    TestFailed(String),
    /// The operations add more than [`MAX_PROFILE_BYTES`].
    TooLarge(String),
}

impl std::fmt::Display for PatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PatchError::Malformed(m) => write!(f, "malformed patch: {m}"),
            PatchError::TestFailed(m) => write!(f, "test operation failed: {m}"),
            PatchError::TooLarge(m) => write!(f, "patch too large: {m}"),
        }
    }
}

/// Applies an RFC 7396 JSON merge patch to `target` in place.
pub fn json_merge_patch(target: &mut serde_json::Value, patch: &serde_json::Value) {
    use serde_json::Value;
    if let Value::Object(patch_obj) = patch {
        if !target.is_object() {
            *target = Value::Object(serde_json::Map::new());
        }
        let target_obj = target.as_object_mut().expect("target coerced to object");
        for (key, value) in patch_obj {
            if value.is_null() {
                target_obj.remove(key);
            } else {
                json_merge_patch(target_obj.entry(key.clone()).or_insert(Value::Null), value);
            }
        }
    } else {
        *target = patch.clone();
    }
}

/// Splits an RFC 6901 JSON Pointer into unescaped reference tokens.
fn pointer_tokens(path: &str) -> Result<Vec<String>, PatchError> {
    if path.is_empty() {
        return Ok(vec![]);
    }
    if !path.starts_with('/') {
        return Err(PatchError::Malformed(format!(
            "JSON Pointer must start with '/': {path:?}"
        )));
    }
    Ok(path[1..]
        .split('/')
        .map(|t| t.replace("~1", "/").replace("~0", "~"))
        .collect())
}

/// Resolves a JSON Pointer to a reference inside `doc`.
fn pointer_get<'a>(
    doc: &'a serde_json::Value,
    path: &str,
) -> Result<&'a serde_json::Value, PatchError> {
    let mut current = doc;
    for token in pointer_tokens(path)? {
        current = match current {
            serde_json::Value::Object(map) => map.get(&token).ok_or_else(|| {
                PatchError::Malformed(format!("path {path:?}: no member {token:?}"))
            })?,
            serde_json::Value::Array(arr) => {
                let idx: usize = token.parse().map_err(|_| {
                    PatchError::Malformed(format!("path {path:?}: bad array index {token:?}"))
                })?;
                arr.get(idx).ok_or_else(|| {
                    PatchError::Malformed(format!("path {path:?}: index {idx} out of bounds"))
                })?
            }
            _ => {
                return Err(PatchError::Malformed(format!(
                    "path {path:?}: {token:?} indexes a scalar"
                )))
            }
        };
    }
    Ok(current)
}

/// Navigates to the parent container of `path` and returns it with the final
/// reference token. The empty pointer ("") has no parent.
fn pointer_parent<'a>(
    doc: &'a mut serde_json::Value,
    path: &str,
) -> Result<(&'a mut serde_json::Value, String), PatchError> {
    let mut tokens = pointer_tokens(path)?;
    let last = tokens.pop().ok_or_else(|| {
        PatchError::Malformed("operation on whole-document pointer \"\" is not supported".into())
    })?;
    let mut current = doc;
    for token in tokens {
        current = match current {
            serde_json::Value::Object(map) => map.get_mut(&token).ok_or_else(|| {
                PatchError::Malformed(format!("path {path:?}: no member {token:?}"))
            })?,
            serde_json::Value::Array(arr) => {
                let idx: usize = token.parse().map_err(|_| {
                    PatchError::Malformed(format!("path {path:?}: bad array index {token:?}"))
                })?;
                arr.get_mut(idx).ok_or_else(|| {
                    PatchError::Malformed(format!("path {path:?}: index {idx} out of bounds"))
                })?
            }
            _ => {
                return Err(PatchError::Malformed(format!(
                    "path {path:?}: {token:?} indexes a scalar"
                )))
            }
        };
    }
    Ok((current, last))
}

/// RFC 6902 `add` semantics: insert into arrays (index or `-`), insert or
/// replace object members.
fn pointer_add(
    doc: &mut serde_json::Value,
    path: &str,
    value: serde_json::Value,
) -> Result<(), PatchError> {
    if path.is_empty() {
        *doc = value;
        return Ok(());
    }
    let (parent, token) = pointer_parent(doc, path)?;
    match parent {
        serde_json::Value::Object(map) => {
            map.insert(token, value);
            Ok(())
        }
        serde_json::Value::Array(arr) => {
            let idx = if token == "-" {
                arr.len()
            } else {
                token.parse().map_err(|_| {
                    PatchError::Malformed(format!("path {path:?}: bad array index {token:?}"))
                })?
            };
            if idx > arr.len() {
                return Err(PatchError::Malformed(format!(
                    "path {path:?}: index {idx} out of bounds for add"
                )));
            }
            arr.insert(idx, value);
            Ok(())
        }
        _ => Err(PatchError::Malformed(format!(
            "path {path:?}: parent is a scalar"
        ))),
    }
}

/// RFC 6902 `remove` semantics; returns the removed value (used by `move`).
fn pointer_remove(
    doc: &mut serde_json::Value,
    path: &str,
) -> Result<serde_json::Value, PatchError> {
    let (parent, token) = pointer_parent(doc, path)?;
    match parent {
        serde_json::Value::Object(map) => map.remove(&token).ok_or_else(|| {
            PatchError::Malformed(format!("path {path:?}: no member {token:?} to remove"))
        }),
        serde_json::Value::Array(arr) => {
            let idx: usize = token.parse().map_err(|_| {
                PatchError::Malformed(format!("path {path:?}: bad array index {token:?}"))
            })?;
            if idx >= arr.len() {
                return Err(PatchError::Malformed(format!(
                    "path {path:?}: index {idx} out of bounds for remove"
                )));
            }
            Ok(arr.remove(idx))
        }
        _ => Err(PatchError::Malformed(format!(
            "path {path:?}: parent is a scalar"
        ))),
    }
}

/// What the operations of one JSON Patch may still add to the document (#2704). It is
/// charged before a value is copied and never given back, so neither the document nor
/// the work grows with each operation.
struct PatchBudget {
    bytes: usize,
}

impl PatchBudget {
    /// Allow `value` at `path`, or refuse the patch.
    fn charge(&mut self, path: &str, value: &serde_json::Value) -> Result<(), PatchError> {
        if pointer_tokens(path)?.len() + json_depth(value) > MAX_PROFILE_DEPTH {
            return Err(PatchError::Malformed(format!(
                "the result would be over {MAX_PROFILE_DEPTH} levels deep"
            )));
        }
        self.bytes = self.bytes.checked_sub(json_bytes(value)).ok_or_else(|| {
            PatchError::TooLarge(format!(
                "the operations add more than {MAX_PROFILE_BYTES} bytes"
            ))
        })?;
        Ok(())
    }
}

/// Applies an RFC 6902 JSON Patch (TS 29.510 PatchItem array, minItems 1) to
/// `doc` in place. Supports all six operations (add/remove/replace/move/copy/
/// test). On error the document is left in a partially patched state — callers
/// must apply to a copy and only commit on success. It is held to
/// [`MAX_PATCH_OPERATIONS`], [`MAX_PROFILE_DEPTH`] and [`MAX_PROFILE_BYTES`].
pub fn apply_json_patch(
    doc: &mut serde_json::Value,
    patch: &serde_json::Value,
) -> Result<(), PatchError> {
    let items = patch.as_array().ok_or_else(|| {
        PatchError::Malformed("JSON Patch body must be an array of PatchItem".into())
    })?;
    if items.is_empty() {
        return Err(PatchError::Malformed(
            "PatchItem array must contain at least one item (TS 29.510)".into(),
        ));
    }
    if items.len() > MAX_PATCH_OPERATIONS {
        return Err(PatchError::Malformed(format!(
            "the patch has {} operations, more than {MAX_PATCH_OPERATIONS}",
            items.len()
        )));
    }
    let mut budget = PatchBudget {
        bytes: MAX_PROFILE_BYTES,
    };
    for (i, item) in items.iter().enumerate() {
        let op = item
            .get("op")
            .and_then(|v| v.as_str())
            .ok_or_else(|| PatchError::Malformed(format!("PatchItem[{i}]: missing op")))?;
        let path = item
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| PatchError::Malformed(format!("PatchItem[{i}]: missing path")))?;
        let value = || {
            item.get("value")
                .ok_or_else(|| PatchError::Malformed(format!("PatchItem[{i}]: missing value")))
        };
        let from = || {
            item.get("from")
                .and_then(|v| v.as_str())
                .ok_or_else(|| PatchError::Malformed(format!("PatchItem[{i}]: missing from")))
        };
        match op {
            "add" => {
                let value = value()?;
                budget.charge(path, value)?;
                pointer_add(doc, path, value.clone())?;
            }
            "remove" => {
                pointer_remove(doc, path)?;
            }
            "replace" => {
                let value = value()?;
                budget.charge(path, value)?;
                // Target location must exist (RFC 6902 §4.3).
                pointer_get(doc, path)?;
                pointer_remove(doc, path)?;
                pointer_add(doc, path, value.clone())?;
            }
            "move" => {
                let from = from()?;
                budget.charge(path, pointer_get(doc, from)?)?;
                let moved = pointer_remove(doc, from)?;
                pointer_add(doc, path, moved)?;
            }
            "copy" => {
                let copied = pointer_get(doc, from()?)?;
                budget.charge(path, copied)?;
                let copied = copied.clone();
                pointer_add(doc, path, copied)?;
            }
            "test" => {
                let actual = pointer_get(doc, path)?;
                let expected = value()?;
                if actual != expected {
                    return Err(PatchError::TestFailed(format!(
                        "PatchItem[{i}]: value at {path:?} does not match"
                    )));
                }
            }
            other => {
                return Err(PatchError::Malformed(format!(
                    "PatchItem[{i}]: unknown op {other:?}"
                )))
            }
        }
    }
    Ok(())
}

// ============================================================================
// NF Discovery filtering (TS 29.510 §6.2.3.2.3.1 SearchNFInstances)
// ============================================================================

/// Parsed discovery query parameters (subset of TS 29.510 §6.2.3.2.3.1).
#[derive(Debug, Clone, Default)]
pub struct DiscoveryQuery {
    /// target-nf-type (mandatory)
    pub target_nf_type: String,
    /// requester-nf-type (mandatory)
    pub requester_nf_type: String,
    /// service-names (comma-separated ServiceName list)
    pub service_names: Vec<String>,
    /// snssais (JSON array of Snssai)
    pub snssais: Vec<serde_json::Value>,
    /// dnn (Dnn supported by the BSF, SMF or UPF)
    pub dnn: Option<String>,
    /// target-plmn-list (JSON array of PlmnId)
    pub target_plmn_list: Vec<serde_json::Value>,
    /// target-nf-instance-id
    pub target_nf_instance_id: Option<String>,
    /// target-nf-fqdn
    pub target_nf_fqdn: Option<String>,
    /// target-nf-set-id (TS 29.510 §6.2.3.2.3.1, `NfSetId`): only profiles whose
    /// `nfSetIdList` holds this set, compared case-insensitively (#1719).
    pub target_nf_set_id: Option<String>,
    /// tai: the tracking area that the NF must serve.
    pub tai: Option<serde_json::Value>,
    /// access-type: the `AccessType` that the SMF must support.
    pub access_type: Option<String>,
    /// limit (minimum 1)
    pub limit: Option<usize>,
    /// supi — select the UDM/UDR/AUSF instance whose `supiRanges` cover this
    /// subscriber (TS 29.510 §5.3.2.2.2).
    pub supi: Option<String>,
    /// gpsi — as `supi`, matched against `gpsiRanges`.
    pub gpsi: Option<String>,
    /// routing-indicator — matched against the profile's `routingIndicators`.
    pub routing_indicator: Option<String>,
    /// group-id-list — matched against the profile's NF `groupId`
    /// (style: form, explode: false => comma-separated).
    pub group_id_list: Vec<String>,
    /// ml-analytics-info-list (JSON array of MlAnalyticsInfo, TS 29.510
    /// Table 6.2.3.2.3.1-1): the NWDAF must support at least one item (#1570).
    pub ml_analytics_info_list: Vec<serde_json::Value>,
    /// Whether requester-features have "Service-Map" (TS 29.510 Table 6.2.9-1): the
    /// answer then has the services as the map `nfServiceList`.
    pub service_map: bool,
    /// What is known of the requester beside its NF type, for the `allowedXXX` lists.
    pub consumer: Consumer,
}

/// Whether one profile `MlAnalyticsInfo` (`have`) supports one queried
/// `MlAnalyticsInfo` (`want`), TS 29.510 Table 6.2.3.2.3.1-1
/// `ml-analytics-info-list` (`29510-k00.txt:20689-20800`): every attribute of
/// `want` must be matched by `have`; an array attribute matches when `have`
/// contains at least one of its elements.
///
/// Absent from `have`, `mlAnalyticsIds`, `snssaiList` and `trackingAreaList`
/// mean "any" (Table 6.1.6.2.84-1: "the NWDAF can serve any mlAnalyticsId", "can
/// apply to any snssai", "to any TAIs"), so they match. Every other attribute
/// absent from `have` means the capability is not offered (an absent
/// `mlModelInterInfo` means "the ML models are not allowed to be retrieved by
/// any NWDAF vendors", an absent `flCapabilityType` "can not support any type"),
/// so it does not, except `vflClientAggrCap`, whose default is `false`.
///
/// `flCapabilityType` and `vflCapabilityType` match by role subset (#2562): a
/// profile value satisfies a queried value when it offers every role the query
/// asks for. See [`fl_capability_supported`].
fn ml_analytics_info_supported(have: &serde_json::Value, want: &serde_json::Value) -> bool {
    use serde_json::Value;
    fn any_common(have: &Value, want: &Value, eq: fn(&Value, &Value) -> bool) -> bool {
        match (have.as_array(), want.as_array()) {
            (Some(h), Some(w)) => w.iter().any(|x| h.iter().any(|y| eq(y, x))),
            _ => false,
        }
    }
    fn json_eq(a: &Value, b: &Value) -> bool {
        a == b
    }
    let Some(want) = want.as_object() else {
        return false;
    };
    want.iter().all(|(key, w)| {
        let h = have.get(key);
        match key.as_str() {
            "mlAnalyticsIds" => h.is_none_or(|h| any_common(h, w, json_eq)),
            "snssaiList" => h.is_none_or(|h| any_common(h, w, snssai_eq)),
            "trackingAreaList" => h.is_none_or(|h| any_common(h, w, tai_eq)),
            "mlModelInterInfo" | "vflInterInfo" => h.is_some_and(|h| {
                // MlModelInterInfo: { vendorList: array(VendorId) }.
                w.as_object().is_some_and(|wo| {
                    wo.iter().all(|(k, wv)| {
                        h.get(k).is_some_and(|hv| match wv {
                            Value::Array(_) => any_common(hv, wv, json_eq),
                            _ => hv == wv,
                        })
                    })
                })
            }),
            "vflClientAggrCap" => h.unwrap_or(&Value::Bool(false)) == w,
            "flCapabilityType" => h.is_some_and(|h| fl_capability_supported(h, w, "FL_")),
            "vflCapabilityType" => h.is_some_and(|h| fl_capability_supported(h, w, "VFL_")),
            _ => h.is_some_and(|h| match w {
                Value::Array(_) => any_common(h, w, json_eq),
                _ => h == w,
            }),
        }
    })
}

/// The `(server, client)` roles of an `FlCapabilityType` (`prefix` `FL_`, TS
/// 29.510 Table 6.1.6.3.19-1, `29510-k00.txt:18731-18748`) or
/// `VflCapabilityType` (`prefix` `VFL_`, Table 6.1.6.3.24-1, :18779-18793)
/// value, or `None` for anything else: another enumeration's value, a value
/// this NRF does not know, or a non-string.
fn fl_roles(value: &serde_json::Value, prefix: &str) -> Option<(bool, bool)> {
    match value.as_str()?.strip_prefix(prefix)? {
        "SERVER" => Some((true, false)),
        "CLIENT" => Some((false, true)),
        "SERVER_AND_CLIENT" => Some((true, true)),
        _ => None,
    }
}

/// Whether a profile's FL capability value `have` supports a queried one
/// `want` (#2562).
///
/// `*_SERVER_AND_CLIENT` is "server and client" (TS 29.510 Tables 6.1.6.3.19-1
/// and 6.1.6.3.24-1), and TS 23.288 has an NWDAF register "FL server and/or FL
/// client" (§6.2C.2.1 steps 1-3, `23288-k10.txt:9599-9604`; NOTE 6 of §5.2,
/// :1851-1853) and then be discovered as an FL server or as an FL client (steps
/// 4-6, :9617-9625); VFL likewise (§6.2H.2.1, :11030-11045). TS 29.510 does not
/// say how an enumerated capability in `ml-analytics-info-list` is compared
/// (Table 6.2.3.2.3.1-1, :20689). So a profile matches when it offers every role
/// the query asks for: a `*_SERVER` or `*_CLIENT` query also returns
/// `*_SERVER_AND_CLIENT`, and a `*_SERVER_AND_CLIENT` query returns only that.
/// A value whose roles are unknown on either side is compared for equality, so
/// no role is ever guessed.
fn fl_capability_supported(
    have: &serde_json::Value,
    want: &serde_json::Value,
    prefix: &str,
) -> bool {
    match (fl_roles(have, prefix), fl_roles(want, prefix)) {
        (Some((hs, hc)), Some((ws, wc))) => (!ws || hs) && (!wc || hc),
        _ => have == want,
    }
}

/// Whether a profile supports at least one queried `MlAnalyticsInfo` (#1570).
/// A profile without `nwdafInfo.mlAnalyticsList` claims no ML analytics
/// capability, so it supports none: unlike `taiList` or `servingNfTypeList`,
/// TS 29.510 gives its absence no "any" meaning.
/// With `tai`, only the data that serves it counts.
fn ml_analytics_list_matches(
    doc: &serde_json::Value,
    wanted: &[serde_json::Value],
    tai: Option<&serde_json::Value>,
) -> bool {
    let infos = infos(doc, "nwdafInfo").into_iter();
    let mut have = infos
        .filter(|info| tai.is_none_or(|tai| serves_tai(info, tai)))
        .filter_map(|info| info.get("mlAnalyticsList")?.as_array())
        .flatten();
    have.any(|h| wanted.iter().any(|w| ml_analytics_info_supported(h, w)))
}

/// The digit run that identifies a subscriber, with the scheme prefix removed:
/// `imsi-001010000000001` -> `001010000000001`, `msisdn-14155550100` ->
/// `14155550100`. Returns `None` when no leading digit run is present (e.g. a
/// `nai-` GPSI), which makes range matching inapplicable rather than false.
fn identity_digits(id: &str) -> Option<&str> {
    let rest = id.split_once('-').map_or(id, |(_, rest)| rest);
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .map_or(rest, |end| &rest[..end]);
    (!digits.is_empty()).then_some(digits)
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
fn identity_in_range(digits: &str, range: &serde_json::Value) -> Option<bool> {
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

/// Longest `SupiRange`/`IdentityRange` `pattern` this NRF compiles (#1879).
/// TS 29.510 sets no limit; real patterns are a PLMN prefix and a digit class.
const MAX_RANGE_PATTERN_LEN: usize = 512;
/// Most `pattern` ranges one profile may declare across all its SUPI and GPSI
/// ranges (R32 on #1957 M1): enforced at NFRegister/NFUpdate
/// (400), and a profile restored over it is excluded at discovery rather than
/// compiled. Real profiles declare a handful.
pub const MAX_RANGE_PATTERNS_PER_PROFILE: usize = 64;

/// Every `pattern` a profile declares in its SUPI and GPSI ranges, as (JSON pointer,
/// pattern).
fn profile_range_patterns(profile: &serde_json::Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (at, ranges) in range_lists(profile) {
        for (k, r) in ranges.iter().enumerate() {
            if let Some(p) = r.get("pattern").and_then(|v| v.as_str()) {
                out.push((format!("{at}/{k}/pattern"), p.to_string()));
            }
        }
    }
    out
}

/// Whether the profile declares more patterns than [`MAX_RANGE_PATTERNS_PER_PROFILE`].
fn too_many_range_patterns(profile: &serde_json::Value) -> bool {
    let lists = range_lists(profile);
    let ranges = lists.iter().flat_map(|(_, ranges)| ranges.iter());
    ranges.filter(|r| r.get("pattern").is_some()).count() > MAX_RANGE_PATTERNS_PER_PROFILE
}

/// Whether the TAC ranges of the profile have more patterns than that.
pub(crate) fn too_many_tac_patterns(profile: &serde_json::Value) -> bool {
    tac_patterns(profile).len() > MAX_RANGE_PATTERNS_PER_PROFILE
}

/// Why a profile's range patterns, or those of its `allowedNfDomains`, are refused at
/// NFRegister/NFUpdate (R32 on #1957), as (`invalidParams` pointer, reason): too many patterns, or one
/// longer than `MAX_RANGE_PATTERN_LEN`. A pattern this NRF cannot evaluate
/// is still accepted (it excludes the candidate at discovery).
pub fn range_pattern_violation(profile: &serde_json::Value) -> Option<(String, String)> {
    pattern_violation("range", profile_range_patterns(profile))
        .or_else(|| pattern_violation("TAC range", tac_patterns(profile)))
        .or_else(|| pattern_violation("allowedNfDomains", domain_patterns(profile)))
}

fn pattern_violation(what: &str, patterns: Vec<(String, String)>) -> Option<(String, String)> {
    if patterns.len() > MAX_RANGE_PATTERNS_PER_PROFILE {
        return Some((
            patterns[MAX_RANGE_PATTERNS_PER_PROFILE].0.clone(),
            format!(
                "{} {what} patterns declared; this NRF accepts at most {MAX_RANGE_PATTERNS_PER_PROFILE} \
                 per profile",
                patterns.len()
            ),
        ));
    }
    patterns
        .into_iter()
        .find(|(_, p)| p.len() > MAX_RANGE_PATTERN_LEN)
        .map(|(at, p)| {
            (
                at,
                format!(
                    "a {}-byte {what} pattern; this NRF accepts at most {MAX_RANGE_PATTERN_LEN}",
                    p.len()
                ),
            )
        })
}

/// Compiled-program and lazy-DFA budgets per pattern, so one registered profile
/// cannot make every discovery that reaches it expensive (#1879).
const RANGE_PATTERN_SIZE_LIMIT: usize = 256 * 1024;
/// Patterns kept compiled; the cache is cleared rather than grown past this.
const RANGE_PATTERN_CACHE_CAP: usize = 1024;

/// A range `pattern` compiled for a full match, or `None` when it cannot be
/// evaluated faithfully: too long, beyond the size budgets, or using ECMA-262
/// syntax the linear-time engine does not have (backreferences, lookaround).
///
/// TS 29.510 §6.1.6.2.9 / §6.1.6.2.10: the pattern is "a regular expression
/// according to the ECMA-262 dialect", and an identity is in the range "if and
/// only if the SUPI [GPSI] string fully matches" it, hence `^(?:...)$`. The
/// engine is the `regex` crate in byte mode without Unicode, so `\d`, `\w` and
/// `\s` are ASCII classes as in ECMA-262 (without the `u` flag), and matching
/// is linear in the identity's length whatever the pattern: no catastrophic
/// backtracking for a peer to trigger.
pub(crate) fn range_pattern(pattern: &str) -> Option<std::sync::Arc<regex::bytes::Regex>> {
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
            log::debug!("NF Discovery: range pattern {pattern:?} is not evaluated: {e}");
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
/// A pattern this NRF cannot evaluate is `Some(false)`: it excludes the
/// candidate rather than letting it serve identities it may not own, since
/// serving one tenant's SUPI from another tenant's UDM is the failure this
/// filter exists to prevent.
fn identity_in_pattern(id: &str, range: &serde_json::Value) -> Option<bool> {
    let pattern = range.get("pattern").and_then(|v| v.as_str())?;
    Some(range_pattern(pattern).is_some_and(|re| re.is_match(id.as_bytes())))
}

/// Applies the identity-selection filters (`supi`, `gpsi`, `routing-indicator`,
/// `group-id-list`) to `info`, one entry of a candidate's subscriber data. All that the
/// query asks for must hold for the same entry.
///
/// Follows the same absence rule `profile_matches` documents for sNssais and
/// plmnList: **a profile that declares no ranges is not disqualified**. A
/// single-instance deployment normally declares nothing and serves everyone, so
/// failing closed here would turn the first `supi`-bearing query into an outage
/// rather than a refinement. A profile that DOES declare ranges but none
/// covering the request is excluded -- that is the whole point of the filter.
fn identity_matches(info: &serde_json::Value, query: &DiscoveryQuery) -> bool {
    let ranges_allow = |id: &Option<String>, names: [&str; 2]| -> bool {
        let Some(id) = id else { return true }; // filter not requested
        let ranges: Vec<&serde_json::Value> = names
            .iter()
            .filter_map(|name| info.get(*name)?.as_array())
            .flatten()
            .collect();
        if ranges.is_empty() {
            return true; // declares no ranges => serves any
        }
        // #1879: a `pattern` range matches the whole identity string; a
        // `start`/`end` range compares its digit run, and does not apply to an
        // identity with none (a `nai-` GPSI).
        let digits = identity_digits(id);
        let mut saw_evaluatable = false;
        for range in ranges {
            let verdict = identity_in_pattern(id, range)
                .or_else(|| digits.and_then(|d| identity_in_range(d, range)));
            match verdict {
                Some(true) => return true,
                Some(false) => saw_evaluatable = true,
                None => {}
            }
        }
        // Only ranges that cannot apply to this identity (malformed bounds, or
        // numeric bounds against a non-numeric identity): not a refusal.
        !saw_evaluatable
    };

    if !ranges_allow(&query.supi, SUPI_RANGES) {
        return false;
    }
    if !ranges_allow(&query.gpsi, GPSI_RANGES) {
        return false;
    }

    // routingIndicators: exact match against the declared list (each is
    // ^[0-9]{1,4}$; there is no pattern form).
    if let Some(ref ri) = query.routing_indicator {
        if let Some(list) = info.get("routingIndicators").and_then(|v| v.as_array()) {
            if !list.is_empty() && !list.iter().filter_map(|v| v.as_str()).any(|v| v == ri) {
                return false;
            }
        }
    }

    // group-id-list: the profile's groupId must be among those requested.
    if !query.group_id_list.is_empty() {
        if let Some(group) = info.get("groupId").and_then(|v| v.as_str()) {
            if !query.group_id_list.iter().any(|g| g == group) {
                return false;
            }
        }
    }

    true
}

/// Evaluates one full NFProfile document against the discovery query.
/// Per TS 29.510, an NF profile that omits an attribute (sNssais, plmnList,
/// DNN info) is not disqualified by the corresponding filter — absence means
/// "serves any". Returns the requester's access to a profile that matches.
fn profile_matches<'a>(
    doc: &serde_json::Value,
    status: &str,
    query: &'a DiscoveryQuery,
) -> Option<Access<'a>> {
    // target-nf-type and REGISTERED status are always required.
    if doc
        .get("nfType")
        .and_then(|v| v.as_str())
        .map(str::to_uppercase)
        != Some(query.target_nf_type.to_uppercase())
    {
        return None;
    }
    if status.to_uppercase() != "REGISTERED" {
        return None;
    }

    if let Some(ref target_id) = query.target_nf_instance_id {
        if !doc
            .get("nfInstanceId")
            .and_then(|v| v.as_str())
            .is_some_and(|id| same_nf_instance_id(id, target_id))
        {
            return None;
        }
    }

    if let Some(ref target_fqdn) = query.target_nf_fqdn {
        if doc.get("fqdn").and_then(|v| v.as_str()) != Some(target_fqdn.as_str()) {
            return None;
        }
    }

    // #1719: NF Set IDs are case-insensitive (TS 23.003 §28.12).
    if let Some(ref want) = query.target_nf_set_id {
        let in_set = doc
            .get("nfSetIdList")
            .and_then(|v| v.as_array())
            .is_some_and(|sets| {
                sets.iter()
                    .filter_map(|s| s.as_str())
                    .any(|s| same_nf_set_id(s, want))
            });
        if !in_set {
            return None;
        }
    }

    // allowedNfTypes (TS 33.501 §13.3.1.3: only producers the requester is
    // authorized to discover). With service-names, the profile must offer at
    // least one requested service the requester may access (NOTE 5, #2570).
    // Without, the query asks about the NF instance: the profile's list decides.
    // The access is made only for a profile that has passed the checks above and has one.
    let names: Vec<&str> = query.service_names.iter().map(String::as_str).collect();
    if !names.is_empty() && !services_of(doc).into_iter().any(|s| is_named(s, &names)) {
        return None;
    }
    let access = Access::new(doc, &query.requester_nf_type, &query.consumer);
    if !visible_to(doc, &names, &access) {
        return None;
    }

    // snssais: a profile that lists slices must serve one of those asked for.
    let slices = served_slices(doc, &query.snssais, &query.target_plmn_list);
    if slices.as_ref().is_some_and(Vec::is_empty) {
        return None;
    }

    // target-plmn-list: when the profile advertises PLMNs, one must match.
    if !query.target_plmn_list.is_empty() {
        if let Some(profile_plmns) = doc.get("plmnList").and_then(|v| v.as_array()) {
            if !profile_plmns.is_empty()
                && !profile_plmns
                    .iter()
                    .any(|p| query.target_plmn_list.iter().any(|q| plmn_eq(p, q)))
            {
                return None;
            }
        }
    }

    // tai, access-type: one info object must serve both, if the profile has any.
    let tai = query.tai.as_ref();
    if tai.is_some() && too_many_tac_patterns(doc) {
        return None;
    }
    let access_type = query.access_type.as_deref();
    let serves_ue = |info: &serde_json::Value| {
        tai.is_none_or(|tai| serves_tai(info, tai)) && serves_access(info, access_type)
    };
    if !profile_serves(doc, serves_ue) {
        return None;
    }

    // dnn: a profile that lists DNNs must serve it, in a slice asked for if any is, and
    // where and how the UE is connected.
    let dnn = query.dnn.as_deref();
    if (dnn.is_some() || tai.is_some() || access_type.is_some())
        && !serves_dnn(doc, dnn, slices.as_deref(), serves_ue)
    {
        return None;
    }

    // ml-analytics-info-list (#1570): an NWDAF supporting at least one item.
    if !query.ml_analytics_info_list.is_empty()
        && !ml_analytics_list_matches(doc, &query.ml_analytics_info_list, tai)
    {
        return None;
    }

    // Identity selection (supi / gpsi / routing-indicator / group-id-list): one entry of
    // the subscriber data must cover the subscriber (TS 29.510 Table 6.2.3.2.3.1-1). A
    // profile without such data serves any.
    let infos = subscriber_infos(doc);
    if !infos.is_empty() && !infos.iter().any(|info| identity_matches(info, query)) {
        return None;
    }
    // R32 on #1957: a profile over the pattern cap (one restored from before the cap) is
    // excluded rather than compiled.
    if (query.supi.is_some() || query.gpsi.is_some()) && too_many_range_patterns(doc) {
        return None;
    }

    Some(access)
}

/// The profile as the answer to `query` has it, or `None` when it does not match.
///
/// Of its services, those stay that the query names (all, without names), that allow the
/// requester (TS 33.501 §13.3.1.3) and that serve a slice asked for.
pub(crate) fn discovery_answer(
    doc: &serde_json::Value,
    status: &str,
    query: &DiscoveryQuery,
) -> Option<serde_json::Value> {
    let access = profile_matches(doc, status, query)?;
    let names: Vec<&str> = query.service_names.iter().map(String::as_str).collect();
    let mut services = services_of(doc);
    services.retain(|s| is_named(s, &names) && access.to_service(s));
    let offered = services.len();
    services.retain(|s| service_serves(s, &query.snssais, &query.target_plmn_list));
    if offered > 0 && services.is_empty() {
        return None;
    }
    let mut services: Vec<serde_json::Value> = services.into_iter().cloned().collect();
    for service in &mut services {
        keep_only_slices(service, &query.snssais);
    }
    let mut answer = doc.clone();
    set_services(&mut answer, services, query.service_map);
    keep_only_slices(&mut answer, &query.snssais);
    Some(without_authorization_attributes(&answer))
}

/// Runs discovery over all registered profiles and returns the matching full
/// NFProfile documents, as `discovery_answer` gives them. No match is a 200 with an
/// empty SearchResult, not a 404: the schema (TS 29.510 Table 6.2.6.2.2-1) requires
/// `nfInstances` but permits an empty array.
pub fn discover_profiles(query: &DiscoveryQuery) -> Vec<serde_json::Value> {
    // Copy the profile list out of the manager (no lock is held while we
    // evaluate filters — the documented lock-order rule).
    let profiles = nf_manager().list();

    let mut matches: Vec<serde_json::Value> = profiles
        .iter()
        .filter_map(|profile| discovery_answer(&profile.to_json(), &profile.nf_status, query))
        .collect();

    if let Some(limit) = query.limit {
        matches.truncate(limit.max(1));
    }
    matches
}

#[cfg(test)]
mod tests {
    /// #1633: a UUID is canonical in lower case; anything else keeps its case.
    #[test]
    fn nf_instance_ids_are_canonicalised_only_when_they_are_uuids_1633() {
        assert_eq!(
            canonical_nf_instance_id("4947A69A-F61B-4BC1-B9DA-47C9C5D14B64"),
            "4947a69a-f61b-4bc1-b9da-47c9c5d14b64"
        );
        assert_eq!(canonical_nf_instance_id("AMF-1"), "AMF-1");
        assert_eq!(
            canonical_nf_instance_id("4947A69A-F61B-4BC1-B9DA-47C9C5D14B6G"),
            "4947A69A-F61B-4BC1-B9DA-47C9C5D14B6G",
            "not hex"
        );
        assert!(same_nf_instance_id(
            "4947a69a-f61b-4bc1-b9da-47c9c5d14b64",
            "4947A69A-F61B-4bc1-B9DA-47C9C5D14B64"
        ));
        assert!(!same_nf_instance_id("amf-1", "AMF-1"));
    }

    /// #1633: a registry persisted before #1633 that holds one NF under two
    /// spellings loads as one entry, under the canonical ID.
    ///
    /// REVERT-VERIFIED: without the canonicalisation in `from_json`, two entries load.
    #[test]
    fn a_persisted_mixed_case_registry_loads_as_one_entry_1633() {
        let manager = NfInstanceManager::new();
        let lower = "1633cccc-dddd-4eee-8fff-000011110002";
        let doc = serde_json::json!({
            "profiles": [
                {"nfInstanceId": lower, "nfType": "CUSTOM_T1633B", "nfStatus": "REGISTERED"},
                {"nfInstanceId": lower.to_ascii_uppercase(), "nfType": "CUSTOM_T1633B",
                 "nfStatus": "SUSPENDED"},
            ]
        });
        manager.restore_from(&doc);
        assert_eq!(manager.list().len(), 1);
        let p = manager
            .get(&lower.to_ascii_uppercase())
            .expect("by either spelling");
        assert_eq!(p.nf_instance_id, lower);
        assert_eq!(p.to_json()["nfInstanceId"], lower);
        assert!(manager.find_instance(lower).is_some());
    }

    use super::*;

    /// #2709: the `allowedXXX` lists are looked at only in a profile that the cheap checks
    /// leave, not in every registered one.
    #[test]
    fn a_search_reads_the_lists_of_candidates_only() {
        let query = DiscoveryQuery {
            target_nf_type: "SMF".into(),
            requester_nf_type: "AMF".into(),
            service_names: vec!["nsmf-pdusession".into()],
            ..Default::default()
        };
        let profile = |n: usize, nf_type: &str, service: &str| {
            serde_json::json!({
                "nfInstanceId": n.to_string(), "nfType": nf_type,
                "allowedNfDomains": [".*"], "allowedNfTypes": ["AMF"],
                "nfServices": [{"serviceInstanceId": "s", "serviceName": service}],
            })
        };
        let built = || crate::access::BUILT.with(|n| n.get());
        let before = built();
        for n in 0..1000 {
            let other_type = profile(n, "UDM", "nsmf-pdusession");
            assert!(!matches(&other_type, "REGISTERED", &query));
        }
        let suspended = profile(0, "SMF", "nsmf-pdusession");
        assert!(!matches(&suspended, "SUSPENDED", &query));
        let other_service = profile(0, "SMF", "nsmf-event-exposure");
        assert!(!matches(&other_service, "REGISTERED", &query));
        assert_eq!(built() - before, 0);
        matches(&suspended, "REGISTERED", &query);
        assert_eq!(built() - before, 1);
    }

    fn ml_analytics_list_matches(doc: &serde_json::Value, wanted: &[serde_json::Value]) -> bool {
        super::ml_analytics_list_matches(doc, wanted, None)
    }

    /// Whether a profile matches the query.
    fn matches(doc: &serde_json::Value, status: &str, query: &DiscoveryQuery) -> bool {
        profile_matches(doc, status, query).is_some()
    }

    /// #1570: TS 29.510 Table 6.2.3.2.3.1-1 `ml-analytics-info-list`, the
    /// clause's own example (`29510-k00.txt:20715-20800`).
    #[test]
    fn ml_analytics_info_matching_follows_the_clause_example() {
        let have = serde_json::json!({
            "nwdafInfo": { "mlAnalyticsList": [{
                "mlAnalyticsIds": ["SLICE_LOAD_LEVEL", "NETWORK_PERFORMANCE"],
                "snssaiList": [{ "sst": 1 }, { "sst": 2 }],
                "trackingAreaList": [{ "plmnId": { "mcc": "090", "mnc": "880" }, "tac": "cb34" }],
                "mlModelInterInfo": { "vendorList": ["034523", "109296"] }
            }]}
        });
        let m = |q: serde_json::Value| ml_analytics_list_matches(&have, q.as_array().unwrap());
        // 1) the first item matches, so the instance is returned.
        assert!(m(serde_json::json!([
            { "mlAnalyticsIds": ["SLICE_LOAD_LEVEL"] },
            { "snssaiList": [{ "sst": 3 }] }
        ])));
        // 2) one item whose vendor does not match: not returned.
        assert!(!m(serde_json::json!([{
            "mlAnalyticsIds": ["NETWORK_PERFORMANCE"],
            "mlModelInterInfo": { "vendorList": ["002145"] }
        }])));
        assert!(m(serde_json::json!([{
            "mlAnalyticsIds": ["NETWORK_PERFORMANCE"],
            "mlModelInterInfo": { "vendorList": ["002145", "109296"] }
        }])));
        // Every attribute of one item must match the same profile item.
        assert!(!m(serde_json::json!([{
            "mlAnalyticsIds": ["SLICE_LOAD_LEVEL"],
            "snssaiList": [{ "sst": 3 }]
        }])));
        assert!(m(serde_json::json!([{
            "trackingAreaList": [{ "plmnId": { "mcc": "090", "mnc": "880" }, "tac": "CB34" }]
        }])));
        assert!(!m(serde_json::json!([{
            "trackingAreaList": [{ "plmnId": { "mcc": "090", "mnc": "880" }, "tac": "cb35" }]
        }])));
        // An attribute the profile item does not offer is not supported.
        assert!(!m(serde_json::json!([{ "flCapabilityType": "FL_SERVER" }])));
        assert!(m(serde_json::json!([{ "vflClientAggrCap": false }])));
        assert!(!m(serde_json::json!([{ "vflClientAggrCap": true }])));
        // An item with no mlAnalyticsIds, snssaiList or trackingAreaList serves any.
        let any = serde_json::json!({ "nwdafInfo": { "mlAnalyticsList": [{}] } });
        assert!(ml_analytics_list_matches(
            &any,
            &[serde_json::json!({
                "mlAnalyticsIds": ["NF_LOAD"],
                "snssaiList": [{ "sst": 1, "sd": "000001" }]
            })]
        ));
        // No mlAnalyticsList at all claims nothing.
        let none = serde_json::json!({ "nwdafInfo": { "nwdafEvents": ["NF_LOAD"] } });
        assert!(!ml_analytics_list_matches(
            &none,
            &[serde_json::json!({ "mlAnalyticsIds": ["NF_LOAD"] })]
        ));
    }

    /// #2562: the role-subset table, for one attribute and its enumeration
    /// prefix. Each case goes through `ml_analytics_list_matches` with an
    /// Analytics ID in the same item, as a discovery query has.
    fn assert_role_subset_table(attr: &str, p: &str) {
        let values = [
            format!("{p}SERVER"),
            format!("{p}CLIENT"),
            format!("{p}SERVER_AND_CLIENT"),
        ];
        // Rows: the query; columns: the profile (the three values, then absent).
        let table = [
            [true, false, true, false],
            [false, true, true, false],
            [false, false, true, false],
        ];
        for (qi, query) in values.iter().enumerate() {
            for (hi, expected) in table[qi].iter().enumerate() {
                let mut item = serde_json::json!({ "mlAnalyticsIds": ["NF_LOAD"] });
                if let Some(have) = values.get(hi) {
                    item[attr] = serde_json::json!(have);
                }
                let doc = serde_json::json!({ "nwdafInfo": { "mlAnalyticsList": [item] } });
                let want = serde_json::json!({ "mlAnalyticsIds": ["NF_LOAD"], (attr): query });
                assert_eq!(
                    ml_analytics_list_matches(&doc, &[want]),
                    *expected,
                    "{attr}: query {query} against profile {:?}",
                    values.get(hi)
                );
            }
        }
    }

    #[test]
    fn fl_capability_type_matches_by_role_subset() {
        assert_role_subset_table("flCapabilityType", "FL_");
    }

    #[test]
    fn vfl_capability_type_matches_by_role_subset() {
        assert_role_subset_table("vflCapabilityType", "VFL_");
    }

    /// #2562: `fl_roles` reads each value as (server, client). Matching alone
    /// cannot tell a consistent swap of the two apart, so the mapping is pinned
    /// here.
    #[test]
    fn fl_roles_reads_server_then_client() {
        let r = |v: &str, p: &str| fl_roles(&serde_json::json!(v), p);
        assert_eq!(r("FL_SERVER", "FL_"), Some((true, false)));
        assert_eq!(r("FL_CLIENT", "FL_"), Some((false, true)));
        assert_eq!(r("FL_SERVER_AND_CLIENT", "FL_"), Some((true, true)));
        assert_eq!(r("VFL_SERVER", "VFL_"), Some((true, false)));
        assert_eq!(r("VFL_CLIENT", "VFL_"), Some((false, true)));
        assert_eq!(r("VFL_SERVER_AND_CLIENT", "VFL_"), Some((true, true)));
        assert_eq!(r("VFL_SERVER", "FL_"), None);
        assert_eq!(r("FL_SERVER", "VFL_"), None);
        assert_eq!(r("FL_", "FL_"), None);
        assert_eq!(fl_roles(&serde_json::json!(1), "FL_"), None);
    }

    /// #2562: values outside the attribute's enumeration are compared for
    /// equality, and FL and VFL values never stand in for each other.
    #[test]
    fn unknown_fl_capability_values_match_only_themselves() {
        let one = |attr: &str, have: serde_json::Value, want: serde_json::Value| {
            let doc = serde_json::json!({ "nwdafInfo": { "mlAnalyticsList": [{ (attr): have }] } });
            ml_analytics_list_matches(&doc, &[serde_json::json!({ (attr): want })])
        };
        let j = |s: &str| serde_json::json!(s);
        assert!(one(
            "flCapabilityType",
            j("FL_SOMETHING_NEW"),
            j("FL_SOMETHING_NEW")
        ));
        assert!(!one(
            "flCapabilityType",
            j("FL_SOMETHING_NEW"),
            j("FL_SERVER")
        ));
        assert!(!one(
            "flCapabilityType",
            j("FL_SERVER_AND_CLIENT"),
            j("FL_SOMETHING_NEW")
        ));
        assert!(!one(
            "flCapabilityType",
            j("fl_server_and_client"),
            j("FL_SERVER")
        ));
        assert!(!one(
            "vflCapabilityType",
            j("VFL_SERVER_AND_CLIENT"),
            j("FL_SERVER")
        ));
        assert!(!one(
            "flCapabilityType",
            j("VFL_SERVER_AND_CLIENT"),
            j("FL_CLIENT")
        ));
        assert!(!one(
            "flCapabilityType",
            serde_json::json!(1),
            j("FL_SERVER")
        ));
        assert!(!one(
            "flCapabilityType",
            j("FL_SERVER"),
            serde_json::json!(1)
        ));
        assert!(one(
            "flCapabilityType",
            serde_json::json!(1),
            serde_json::json!(1)
        ));
    }

    /// #2562: the subset rule applies within one profile item, like every
    /// other attribute.
    #[test]
    fn fl_capability_matches_within_one_profile_item() {
        let doc = serde_json::json!({ "nwdafInfo": { "mlAnalyticsList": [
            { "mlAnalyticsIds": ["NF_LOAD"], "flCapabilityType": "FL_SERVER_AND_CLIENT" },
            { "mlAnalyticsIds": ["UE_MOBILITY"] }
        ]}});
        let m = |id: &str| {
            ml_analytics_list_matches(
                &doc,
                &[serde_json::json!({ "mlAnalyticsIds": [id], "flCapabilityType": "FL_CLIENT" })],
            )
        };
        assert!(m("NF_LOAD"));
        assert!(!m("UE_MOBILITY"));
    }

    #[test]
    fn test_nf_instance_manager_new() {
        let manager = NfInstanceManager::new();
        assert_eq!(manager.instance_count(), 0);
        assert_eq!(manager.subscription_count(), 0);
    }

    #[test]
    fn test_nf_instance_add_remove() {
        let manager = NfInstanceManager::new();

        assert!(manager.add_instance("nf-1".to_string()));
        assert_eq!(manager.instance_count(), 1);

        // Adding same instance should fail
        assert!(!manager.add_instance("nf-1".to_string()));
        assert_eq!(manager.instance_count(), 1);

        assert!(manager.remove_instance("nf-1"));
        assert_eq!(manager.instance_count(), 0);
    }

    #[test]
    fn test_subscription_add_remove() {
        let manager = NfInstanceManager::new();

        let subscription = SubscriptionData {
            id: "sub-1".to_string(),
            req_nf_type: Some("AMF".to_string()),
            req_nf_instance_id: None,
            notification_uri: "http://example.com/notify".to_string(),
            subscr_cond: Some(SubscrCond::nf_type("SMF")),
            validity_duration: 3600,
            req_notif_events: None,
            service_map: false,
            consumer: Default::default(),
            notif_condition: None,
            owner: None,
        };

        assert!(manager.add_subscription(subscription));
        assert_eq!(manager.subscription_count(), 1);

        let found = manager.find_subscription("sub-1");
        assert!(found.is_some());
        assert_eq!(found.unwrap().notification_uri, "http://example.com/notify");

        assert!(manager.remove_subscription("sub-1"));
        assert_eq!(manager.subscription_count(), 0);
    }

    #[test]
    fn test_nf_register_validation() {
        let profile = NfProfile {
            nf_instance_id: "".to_string(),
            nf_type: "AMF".to_string(),
            nf_status: "REGISTERED".to_string(),
            ..Default::default()
        };

        let result = nrf_nnrf_handle_nf_register("nf-1", &profile);
        match result {
            HandlerResult::Error(400, msg) => {
                assert!(msg.contains("NFInstanceId"));
            }
            _ => panic!("Expected error for empty nf_instance_id"),
        }
    }

    #[test]
    fn test_nf_register_success() {
        let profile = NfProfile {
            nf_instance_id: "nf-test".to_string(),
            nf_type: "AMF".to_string(),
            nf_status: "REGISTERED".to_string(),
            heartbeat_timer: Some(10),
            ipv4_addresses: vec!["192.168.1.1".to_string()],
            ..Default::default()
        };

        let result = nrf_nnrf_handle_nf_register("nf-test", &profile);
        match result {
            HandlerResult::Success(201) => {}
            _ => panic!("Expected success for valid registration"),
        }
    }

    #[test]
    fn test_nf_discover_validation() {
        let result = nrf_nnrf_handle_nf_discover("", "AMF", None);
        match result {
            HandlerResult::Error(400, msg) => {
                assert!(msg.contains("target-nf-type"));
            }
            _ => panic!("Expected error for empty target_nf_type"),
        }

        let result = nrf_nnrf_handle_nf_discover("SMF", "", None);
        match result {
            HandlerResult::Error(400, msg) => {
                assert!(msg.contains("requester-nf-type"));
            }
            _ => panic!("Expected error for empty requester_nf_type"),
        }
    }

    /// What a missed heartbeat does to the profile.
    fn suspend(manager: &NfInstanceManager, id: &str) {
        let mut profile = manager.get(id).expect("registered");
        profile.nf_status = "SUSPENDED".to_string();
        manager.register(profile).expect("stored");
    }

    #[test]
    fn test_nf_suspend_and_deregister() {
        let manager = NfInstanceManager::new();

        let profile = NfProfile {
            nf_instance_id: "nf-suspend-test".to_string(),
            nf_type: "SMF".to_string(),
            nf_status: "REGISTERED".to_string(),
            heartbeat_timer: Some(10),
            ipv4_addresses: vec!["10.0.0.1".to_string()],
            ..Default::default()
        };
        manager.register(profile).unwrap();

        // Verify initially registered
        let p = manager.get("nf-suspend-test").unwrap();
        assert_eq!(p.nf_status, "REGISTERED");

        // Suspend on first missed heartbeat
        suspend(&manager, "nf-suspend-test");
        let p = manager.get("nf-suspend-test").unwrap();
        assert_eq!(p.nf_status, "SUSPENDED");

        // Discovery must not return SUSPENDED NFs
        let query = DiscoveryQuery {
            target_nf_type: "SMF".to_string(),
            requester_nf_type: "AMF".to_string(),
            ..Default::default()
        };
        assert!(!discover_profiles(&query)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some("nf-suspend-test")));

        // Auto-deregister after grace period
        manager.deregister("nf-suspend-test").unwrap();
        assert!(manager.get("nf-suspend-test").is_none());
    }

    /// #2570: TS 29.510 NOTE 5, one table for the token grant and for discovery
    /// by service name. `P`/`S` are the profile's and the service's list.
    #[test]
    fn the_service_list_prevails_for_tokens_and_discovery_2570() {
        use serde_json::json;
        let profile = |p: serde_json::Value, services: serde_json::Value| {
            let mut doc = json!({
                "nfInstanceId": "aaaaaaaa-2570-4000-8000-000000000001",
                "nfType": "NWDAF", "nfStatus": "REGISTERED",
                "ipv4Addresses": ["10.0.0.1"], "nfServices": services,
            });
            if !p.is_null() {
                doc["allowedNfTypes"] = p;
            }
            doc
        };
        let service = |name: &str, s: serde_json::Value| {
            let mut doc = json!({"serviceInstanceId": name, "serviceName": name, "scheme": "http",
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                "nfServiceStatus": "REGISTERED"});
            if !s.is_null() {
                doc["allowedNfTypes"] = s;
            }
            doc
        };
        let none = serde_json::Value::Null;
        let cases = [
            (
                "the service admits more",
                json!(["AMF"]),
                json!(["AF"]),
                "AF",
                true,
            ),
            (
                "the service excludes",
                json!(["AMF", "AF"]),
                json!(["AMF"]),
                "AF",
                false,
            ),
            (
                "no service list, admitted",
                json!(["AF"]),
                none.clone(),
                "AF",
                true,
            ),
            (
                "no service list, excluded",
                json!(["AMF"]),
                none.clone(),
                "AF",
                false,
            ),
            ("no list", none.clone(), none.clone(), "AF", true),
            ("empty service list", json!(["AMF"]), json!([]), "AF", false),
            ("empty lists", json!([]), json!([]), "AF", true),
            (
                "only the service",
                none.clone(),
                json!(["AMF"]),
                "AF",
                false,
            ),
            ("case", json!(["AMF"]), json!(["AF"]), "af", true),
            (
                "a list of no strings",
                none.clone(),
                json!([5]),
                "AF",
                false,
            ),
        ];
        let query = |requester: &str, names: &[&str]| DiscoveryQuery {
            target_nf_type: "NWDAF".to_string(),
            requester_nf_type: requester.to_string(),
            service_names: names.iter().map(|n| n.to_string()).collect(),
            ..Default::default()
        };
        let both = |doc: &serde_json::Value, requester: &str, name: &str| {
            let token = NfProfile::from_json(doc).expect("profile");
            (
                token.allows_service(
                    &Access::new(&token.attributes, requester, &Consumer::default()),
                    name,
                ),
                matches(doc, "REGISTERED", &query(requester, &[name])),
            )
        };
        for (what, p, s, requester, want) in cases {
            let doc = profile(p, json!([service("svc-a", s)]));
            assert_eq!(
                both(&doc, requester, "svc-a"),
                ((true, want), want),
                "{what}"
            );
            assert_eq!(
                both(&doc, requester, "SVC-A"),
                ((true, want), want),
                "{what}, name case"
            );
            assert_eq!(
                both(&doc, requester, "svc-x"),
                ((false, false), false),
                "{what}, not offered"
            );
        }
        // Two services requested, one of them admitting: found. The other alone: not.
        let doc = profile(
            json!(["AMF", "AF"]),
            json!([
                service("svc-a", json!(["AMF"])),
                service("svc-b", json!(["AF"]))
            ]),
        );
        assert!(matches(
            &doc,
            "REGISTERED",
            &query("AF", &["svc-a", "svc-b"])
        ));
        assert!(!matches(&doc, "REGISTERED", &query("AF", &["svc-a"])));
        // Without service-names the profile's list decides, as before.
        assert!(matches(&doc, "REGISTERED", &query("AF", &[])));
        let narrow = profile(json!(["AMF"]), json!([service("svc-b", json!(["AF"]))]));
        assert!(!matches(&narrow, "REGISTERED", &query("AF", &[])));
        let empty = profile(json!([]), json!([service("svc-b", none.clone())]));
        assert!(matches(&empty, "REGISTERED", &query("AF", &[])));
        // One name, two instances: either may admit. The scope comes from an
        // instance that does, never from the other.
        let mut open = service("svc-a", json!(["AMF"]));
        open["allowedOperationsPerNfType"] = json!({"AF": ["svc-a:read"], "AMF": ["svc-a:read"]});
        let doc = profile(none, json!([open, service("svc-a", json!(["AF"]))]));
        assert_eq!(both(&doc, "AF", "svc-a"), ((true, true), true));
        let token = NfProfile::from_json(&doc).expect("profile");
        assert_eq!(token.authorizes_scope("AF", "i", "svc-a"), (true, true));
        assert_eq!(
            token.authorizes_scope("AF", "i", "svc-a:read"),
            (true, false)
        );
        assert_eq!(
            token.authorizes_scope("AMF", "i", "svc-a:read"),
            (true, true)
        );
    }

    /// #2160: the UCMF still discovers the NEF (the profile-level list admits
    /// it), although none of the NEF's services is for it. The service-level
    /// list (#2160) narrows the token grant only.
    ///
    /// REVERT-VERIFIED: with UCMF dropped from the profile-level list, the NEF is
    /// hidden from the UCMF and the `discovered` assertion fails.
    #[test]
    fn the_ucmf_still_discovers_the_nef_2160() {
        let nef = nextgcore_sbi::nf_profiles::nef(
            "aaaaaaaa-2160-4000-8000-0000000000ef",
            "10.0.0.9",
            7817,
            nextgcore_sbi::types::UriScheme::Http,
        );
        let query = |requester: &str| DiscoveryQuery {
            target_nf_type: "NEF".to_string(),
            requester_nf_type: requester.to_string(),
            ..Default::default()
        };
        assert!(matches(&nef, "REGISTERED", &query("UCMF")), "discovered");
        assert!(
            !matches(&nef, "REGISTERED", &query("PCF")),
            "a PCF does not"
        );
    }

    /// #1719: discovery's `target-nf-set-id` returns only the profiles in that
    /// NF Set, compared case-insensitively (TS 23.003 §28.12).
    ///
    /// REVERT-VERIFIED: with the filter removed, the other-set PCF is returned;
    /// with `same_nf_set_id` exact, the upper-case query returns nothing.
    #[test]
    fn discovery_filters_on_the_target_nf_set_id_1719() {
        let manager = nf_manager();
        for (id, set) in [
            ("pcf-1719-a", "set1.pcfset.5gc.mnc001.mcc001"),
            ("pcf-1719-b", "set2.pcfset.5gc.mnc001.mcc001"),
        ] {
            let p = NfProfile::from_json(&serde_json::json!({
                "nfInstanceId": id,
                "nfType": "PCF",
                "nfStatus": "REGISTERED",
                "nfSetIdList": [set],
            }))
            .expect("a valid profile");
            manager.register(p).unwrap();
        }
        let found = |set: &str| -> Vec<String> {
            let query = DiscoveryQuery {
                target_nf_type: "PCF".to_string(),
                requester_nf_type: "SMF".to_string(),
                target_nf_set_id: Some(set.to_string()),
                ..Default::default()
            };
            discover_profiles(&query)
                .iter()
                .filter_map(|p| p.get("nfInstanceId").and_then(|v| v.as_str()))
                .filter(|id| id.starts_with("pcf-1719-"))
                .map(String::from)
                .collect()
        };
        assert_eq!(found("SET1.PcfSet.5gc.mnc001.mcc001"), vec!["pcf-1719-a"]);
        assert_eq!(found("set2.pcfset.5gc.mnc001.mcc001"), vec!["pcf-1719-b"]);
        assert!(found("set3.pcfset.5gc.mnc001.mcc001").is_empty());
        for id in ["pcf-1719-a", "pcf-1719-b"] {
            manager.deregister(id).unwrap();
        }
    }

    #[test]
    fn test_subscription_validation() {
        let subscription = SubscriptionData {
            id: "sub-test".to_string(),
            req_nf_type: None,
            req_nf_instance_id: None,
            notification_uri: "".to_string(),
            subscr_cond: None,
            validity_duration: 3600,
            req_notif_events: None,
            service_map: false,
            consumer: Default::default(),
            notif_condition: None,
            owner: None,
        };

        let result = nrf_nnrf_handle_nf_status_subscribe(subscription);
        match result {
            HandlerResult::Error(400, msg) => {
                assert!(msg.contains("nfStatusNotificationUri"));
            }
            _ => panic!("Expected error for empty notification_uri"),
        }
    }

    // ------------------------------------------------------------------
    // Full-profile ingest fidelity (TS 29.510 Table 6.1.6.2.2-1)
    // ------------------------------------------------------------------

    fn full_profile_doc(id: &str, nf_type: &str) -> serde_json::Value {
        serde_json::json!({
            "nfInstanceId": id,
            "nfType": nf_type,
            "nfStatus": "REGISTERED",
            "heartBeatTimer": 10,
            "plmnList": [{"mcc": "001", "mnc": "01"}],
            "sNssais": [{"sst": 1, "sd": "010203"}, {"sst": 2}],
            "ipv4Addresses": ["10.0.0.1"],
            "ipv6Addresses": ["2001:db8::1"],
            "fqdn": "nf.example.com",
            "capacity": 100,
            "load": 12,
            "priority": 1,
            "allowedNfTypes": ["AMF", "SMF"],
            "nfServices": [{
                "serviceInstanceId": "svc-1",
                "serviceName": "nsmf-pdusession",
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                "scheme": "http",
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": "10.0.0.1", "port": 7777}]
            }],
            "smfInfo": {
                "sNssaiSmfInfoList": [{
                    "sNssai": {"sst": 1, "sd": "010203"},
                    "dnnSmfInfoList": [{"dnn": "internet"}, {"dnn": "ims"}]
                }]
            }
        })
    }

    /// #475: `*` is TS 29.571's `WildcardDnn`, which `DnnSmfInfoItem.dnn` accepts, so an
    /// SMF advertising it is discoverable by any DNN — and one advertising named DNNs is
    /// still discoverable only by those.
    #[test]
    fn a_wildcard_dnn_serves_every_dnn_and_a_named_one_only_itself() {
        let query = |dnn: &str| DiscoveryQuery {
            target_nf_type: "SMF".to_string(),
            requester_nf_type: "AMF".to_string(),
            dnn: Some(dnn.to_string()),
            ..Default::default()
        };
        let mut wildcard = full_profile_doc("nf-wild", "SMF");
        wildcard["smfInfo"]["sNssaiSmfInfoList"][0]["dnnSmfInfoList"] =
            serde_json::json!([{ "dnn": "*" }]);
        assert!(matches(&wildcard, "REGISTERED", &query("internet")));
        assert!(matches(&wildcard, "REGISTERED", &query("anything.else")));
        let named = full_profile_doc("nf-named", "SMF");
        assert!(matches(&named, "REGISTERED", &query("ims")));
        assert!(!matches(&named, "REGISTERED", &query("anything.else")));
    }

    #[test]
    fn test_from_json_round_trip_preserves_every_attribute() {
        let doc = full_profile_doc("nf-full-1", "SMF");
        let profile = NfProfile::from_json(&doc).expect("valid profile");

        // Summary fields parsed.
        assert_eq!(profile.nf_instance_id, "nf-full-1");
        assert_eq!(profile.nf_type, "SMF");
        assert_eq!(profile.heartbeat_timer, Some(10));
        assert_eq!(profile.plmn_list.len(), 1);
        assert_eq!(profile.ipv4_addresses, vec!["10.0.0.1"]);
        assert_eq!(profile.ipv6_addresses, vec!["2001:db8::1"]);
        assert_eq!(profile.fqdn.as_deref(), Some("nf.example.com"));
        assert_eq!(profile.nf_services.len(), 1);
        assert_eq!(profile.nf_services[0].service_name, "nsmf-pdusession");
        assert_eq!(profile.nf_services[0].versions, vec!["v1"]);
        assert_eq!(profile.nf_services[0].ip_endpoints[0].port, 7777);

        // Round-trip: every attribute survives, byte-for-byte as JSON values.
        assert_eq!(profile.to_json(), doc);
    }

    #[test]
    fn test_from_json_rejects_missing_mandatory_attrs() {
        // Strict-peer rejections: each mandatory attr absent/empty -> error.
        let missing_type = serde_json::json!({"nfInstanceId": "x", "nfStatus": "REGISTERED"});
        assert_eq!(
            NfProfile::from_json(&missing_type).unwrap_err(),
            vec!["nfType"]
        );

        let missing_status = serde_json::json!({"nfInstanceId": "x", "nfType": "AMF"});
        assert_eq!(
            NfProfile::from_json(&missing_status).unwrap_err(),
            vec!["nfStatus"]
        );

        let empty_id =
            serde_json::json!({"nfInstanceId": "", "nfType": "AMF", "nfStatus": "REGISTERED"});
        assert_eq!(
            NfProfile::from_json(&empty_id).unwrap_err(),
            vec!["nfInstanceId"]
        );

        let all_missing = serde_json::json!({"capacity": 100});
        assert_eq!(
            NfProfile::from_json(&all_missing).unwrap_err(),
            vec!["nfInstanceId", "nfType", "nfStatus"]
        );

        // Non-string mandatory attr is also rejected.
        let wrong_type =
            serde_json::json!({"nfInstanceId": 42, "nfType": "AMF", "nfStatus": "REGISTERED"});
        assert_eq!(
            NfProfile::from_json(&wrong_type).unwrap_err(),
            vec!["nfInstanceId"]
        );
    }

    // ------------------------------------------------------------------
    // RFC 7396 JSON merge patch — examples from RFC 7396 Appendix A
    // ------------------------------------------------------------------

    #[test]
    fn test_json_merge_patch_rfc7396_appendix_examples() {
        use serde_json::json;
        // (original, patch, expected) rows from RFC 7396 Appendix A.
        let cases = vec![
            (json!({"a":"b"}), json!({"a":"c"}), json!({"a":"c"})),
            (json!({"a":"b"}), json!({"b":"c"}), json!({"a":"b","b":"c"})),
            (json!({"a":"b"}), json!({"a":null}), json!({})),
            (
                json!({"a":"b","b":"c"}),
                json!({"a":null}),
                json!({"b":"c"}),
            ),
            (json!({"a":["b"]}), json!({"a":"c"}), json!({"a":"c"})),
            (json!({"a":"c"}), json!({"a":["b"]}), json!({"a":["b"]})),
            (
                json!({"a":{"b":"c"}}),
                json!({"a":{"b":"d","c":null}}),
                json!({"a":{"b":"d"}}),
            ),
            (json!({"a":[{"b":"c"}]}), json!({"a":[1]}), json!({"a":[1]})),
            (json!(["a", "b"]), json!(["c", "d"]), json!(["c", "d"])),
            (json!({"a":"b"}), json!(["c"]), json!(["c"])),
            (json!({"a":"foo"}), json!(null), json!(null)),
            (json!({"a":"foo"}), json!("bar"), json!("bar")),
            (json!({"e":null}), json!({"a":1}), json!({"e":null,"a":1})),
            (json!([1, 2]), json!({"a":"b","c":null}), json!({"a":"b"})),
            (
                json!({}),
                json!({"a":{"bb":{"ccc":null}}}),
                json!({"a":{"bb":{}}}),
            ),
        ];
        for (i, (mut original, patch, expected)) in cases.into_iter().enumerate() {
            json_merge_patch(&mut original, &patch);
            assert_eq!(original, expected, "RFC 7396 Appendix A case {i}");
        }
    }

    // ------------------------------------------------------------------
    // RFC 6902 JSON patch (TS 29.510-mandated NFUpdate format)
    // ------------------------------------------------------------------

    #[test]
    fn test_apply_json_patch_all_six_ops() {
        use serde_json::json;
        let mut doc = json!({"nfStatus": "REGISTERED", "load": 10, "tags": ["a", "b"]});
        let patch = json!([
            {"op": "test", "path": "/nfStatus", "value": "REGISTERED"},
            {"op": "replace", "path": "/load", "value": 50},
            {"op": "add", "path": "/capacity", "value": 100},
            {"op": "add", "path": "/tags/1", "value": "x"},
            {"op": "add", "path": "/tags/-", "value": "z"},
            {"op": "remove", "path": "/tags/0"},
            {"op": "copy", "from": "/capacity", "path": "/capacityCopy"},
            {"op": "move", "from": "/capacityCopy", "path": "/capacityMoved"}
        ]);
        apply_json_patch(&mut doc, &patch).expect("patch applies");
        assert_eq!(
            doc,
            json!({
                "nfStatus": "REGISTERED", "load": 50, "capacity": 100,
                "tags": ["x", "b", "z"], "capacityMoved": 100
            })
        );
    }

    #[test]
    fn test_apply_json_patch_pointer_escapes() {
        use serde_json::json;
        let mut doc = json!({"a/b": 1, "m~n": 2});
        let patch = json!([
            {"op": "replace", "path": "/a~1b", "value": 10},
            {"op": "remove", "path": "/m~0n"}
        ]);
        apply_json_patch(&mut doc, &patch).expect("escaped pointers resolve");
        assert_eq!(doc, json!({"a/b": 10}));
    }

    #[test]
    fn test_apply_json_patch_errors() {
        use serde_json::json;
        let mut doc = json!({"a": 1});

        // Not an array.
        assert!(matches!(
            apply_json_patch(&mut doc, &json!({"op": "add"})),
            Err(PatchError::Malformed(_))
        ));
        // Empty array violates TS 29.510 minItems 1.
        assert!(matches!(
            apply_json_patch(&mut doc, &json!([])),
            Err(PatchError::Malformed(_))
        ));
        // replace on a non-existent member.
        assert!(matches!(
            apply_json_patch(
                &mut doc,
                &json!([{"op": "replace", "path": "/zzz", "value": 1}])
            ),
            Err(PatchError::Malformed(_))
        ));
        // Unknown op.
        assert!(matches!(
            apply_json_patch(
                &mut doc,
                &json!([{"op": "merge", "path": "/a", "value": 1}])
            ),
            Err(PatchError::Malformed(_))
        ));
        // Failed test -> distinct error class (mapped to 409 by the server).
        assert!(matches!(
            apply_json_patch(&mut doc, &json!([{"op": "test", "path": "/a", "value": 2}])),
            Err(PatchError::TestFailed(_))
        ));
    }

    // ------------------------------------------------------------------
    // Discovery filter matrix (TS 29.510 §6.2.3.2.3.1)
    // ------------------------------------------------------------------

    #[test]
    fn test_discovery_filter_matrix() {
        let manager = nf_manager();
        // Unique ids so this test is independent of other tests sharing the
        // global manager.
        let smf_id = "disc-smf-1";
        let upf_id = "disc-upf-1";
        let suspended_id = "disc-smf-suspended";

        let smf = NfProfile::from_json(&full_profile_doc(smf_id, "SMF")).unwrap();
        manager.register(smf).unwrap();

        let upf_doc = serde_json::json!({
            "nfInstanceId": upf_id,
            "nfType": "UPF",
            "nfStatus": "REGISTERED",
            "plmnList": [{"mcc": "999", "mnc": "99"}],
            "upfInfo": {
                "sNssaiUpfInfoList": [{
                    "sNssai": {"sst": 1},
                    "dnnUpfInfoList": [{"dnn": "edge"}]
                }]
            }
        });
        manager
            .register(NfProfile::from_json(&upf_doc).unwrap())
            .unwrap();

        let suspended = NfProfile::from_json(&full_profile_doc(suspended_id, "SMF")).unwrap();
        manager.register(suspended).unwrap();
        suspend(&manager, suspended_id);

        let base = |target: &str| DiscoveryQuery {
            target_nf_type: target.to_string(),
            requester_nf_type: "AMF".to_string(),
            ..Default::default()
        };

        // target-nf-type only: REGISTERED SMF found, SUSPENDED one excluded.
        let found = discover_profiles(&base("SMF"));
        let ids: Vec<&str> = found
            .iter()
            .filter_map(|p| p.get("nfInstanceId").and_then(|v| v.as_str()))
            .collect();
        assert!(ids.contains(&smf_id));
        assert!(!ids.contains(&suspended_id));

        // Unregistered target type: empty result (200-empty per spec, not 404).
        assert!(discover_profiles(&base("AUSF")).is_empty());

        // service-names: match and trim.
        let mut q = base("SMF");
        q.service_names = vec!["nsmf-pdusession".to_string()];
        let found = discover_profiles(&q);
        assert!(found
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(smf_id)));
        // No SMF offers this service.
        let mut q = base("SMF");
        q.service_names = vec!["namf-comm".to_string()];
        assert!(!discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(smf_id)));

        // snssais: sst+sd match, sst-only match, and mismatch.
        let mut q = base("SMF");
        q.snssais = vec![serde_json::json!({"sst": 1, "sd": "010203"})];
        assert!(discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(smf_id)));
        let mut q = base("SMF");
        q.snssais = vec![serde_json::json!({"sst": 2})];
        assert!(discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(smf_id)));
        let mut q = base("SMF");
        q.snssais = vec![serde_json::json!({"sst": 7})];
        assert!(!discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(smf_id)));

        // dnn: SMF advertises internet+ims; UPF advertises edge.
        let mut q = base("SMF");
        q.dnn = Some("internet".to_string());
        assert!(discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(smf_id)));
        let mut q = base("SMF");
        q.dnn = Some("edge".to_string());
        assert!(!discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(smf_id)));
        let mut q = base("UPF");
        q.dnn = Some("edge".to_string());
        assert!(discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(upf_id)));

        // target-plmn-list: matching and non-matching PLMN.
        let mut q = base("UPF");
        q.target_plmn_list = vec![serde_json::json!({"mcc": "999", "mnc": "99"})];
        assert!(discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(upf_id)));
        let mut q = base("UPF");
        q.target_plmn_list = vec![serde_json::json!({"mcc": "310", "mnc": "260"})];
        assert!(!discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(upf_id)));

        // requester-nf-type vs allowedNfTypes: SMF profile allows AMF/SMF only.
        let mut q = base("SMF");
        q.requester_nf_type = "PCF".to_string();
        assert!(!discover_profiles(&q)
            .iter()
            .any(|p| p.get("nfInstanceId").and_then(|v| v.as_str()) == Some(smf_id)));

        // target-nf-instance-id pinpoint.
        let mut q = base("SMF");
        q.target_nf_instance_id = Some(smf_id.to_string());
        let found = discover_profiles(&q);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].get("nfInstanceId").and_then(|v| v.as_str()),
            Some(smf_id)
        );

        // limit truncation.
        let mut q = base("SMF");
        q.limit = Some(1);
        assert!(discover_profiles(&q).len() <= 1);

        manager.deregister(smf_id).ok();
        manager.deregister(upf_id).ok();
        manager.deregister(suspended_id).ok();
    }

    // ------------------------------------------------------------------
    // Identity-based producer selection (issue #67, TS 29.510 §5.3.2.2.2)
    // ------------------------------------------------------------------

    #[test]
    fn test_identity_range_numeric_not_lexical() {
        // The trap this guards: as STRINGS "100" < "99", so a lexical compare
        // would place 100 outside {99..101}. Both bounds are ^[0-9]+$ precisely
        // because they denote numbers.
        let range = serde_json::json!({"start": "99", "end": "101"});
        assert_eq!(identity_in_range("100", &range), Some(true));
        assert_eq!(identity_in_range("98", &range), Some(false));
        assert_eq!(identity_in_range("102", &range), Some(false));
        // Inclusive at both bounds.
        assert_eq!(identity_in_range("99", &range), Some(true));
        assert_eq!(identity_in_range("101", &range), Some(true));
        // Leading zeros do not change the value.
        let padded = serde_json::json!({"start": "0099", "end": "0101"});
        assert_eq!(identity_in_range("00100", &padded), Some(true));
        // A pattern-only range is not evaluatable => None, never a false verdict.
        assert_eq!(
            identity_in_range("100", &serde_json::json!({"pattern": "^1.*$"})),
            None
        );
        // Identities far beyond u128 still order correctly (length, then lexical).
        let big = serde_json::json!({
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
        let p = |pattern: &str| serde_json::json!({ "pattern": pattern });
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
            identity_in_pattern("imsi-1", &serde_json::json!({"start": "1", "end": "2"})),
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

    /// #1879: discovery with a `supi` excludes a candidate whose only ranges
    /// are patterns that do not match it, instead of returning tenant A's UDM
    /// for tenant B's SUPI; a `gpsi` likewise, including a non-numeric `nai-`.
    /// REVERT-VERIFIED: with `identity_in_pattern` returning `None` (the old
    /// "pattern-only stays eligible") tenant A is returned for tenant B's SUPI.
    #[test]
    fn discovery_excludes_a_candidate_whose_pattern_does_not_match_1879() {
        let tenant_a = serde_json::json!({
            "supiRanges": [{"pattern": "imsi-00101[0-9]+"}],
            "gpsiRanges": [{"pattern": "nai-.*@a\\.example"}],
        });
        let query = |supi: Option<&str>, gpsi: Option<&str>| DiscoveryQuery {
            supi: supi.map(str::to_string),
            gpsi: gpsi.map(str::to_string),
            ..Default::default()
        };
        assert!(identity_matches(
            &tenant_a,
            &query(Some("imsi-001010000000001"), None)
        ));
        assert!(!identity_matches(
            &tenant_a,
            &query(Some("imsi-001020000000001"), None)
        ));
        assert!(identity_matches(
            &tenant_a,
            &query(None, Some("nai-u1@a.example"))
        ));
        assert!(!identity_matches(
            &tenant_a,
            &query(None, Some("nai-u1@b.example"))
        ));
        // Mixed: a numeric range OR a pattern range covers the SUPI.
        let mixed = serde_json::json!({
            "supiRanges": [
                {"start": "001020000000000", "end": "001020000000099"},
                {"pattern": "imsi-00103.*"}
            ]
        });
        assert!(identity_matches(
            &mixed,
            &query(Some("imsi-001020000000042"), None)
        ));
        assert!(identity_matches(
            &mixed,
            &query(Some("imsi-001030000000042"), None)
        ));
        assert!(!identity_matches(
            &mixed,
            &query(Some("imsi-001040000000042"), None)
        ));
        // A pattern this NRF cannot evaluate excludes rather than admits.
        let unevaluatable = serde_json::json!({"supiRanges": [{"pattern": "(a)\\1"}]});
        assert!(!identity_matches(
            &unevaluatable,
            &query(Some("imsi-001010000000001"), None)
        ));
        // No ranges declared still serves everyone (unchanged).
        assert!(identity_matches(
            &serde_json::json!({}),
            &query(Some("imsi-1"), None)
        ));
    }

    /// R32 on #1957 M1: the per-profile pattern cap, checked at registration
    /// (pointer and reason for `invalidParams`) and again at discovery for a
    /// profile restored over it. REVERT-VERIFIED: with the discovery check
    /// removed the over-cap candidate is evaluated and admitted.
    #[test]
    fn the_range_pattern_cap_is_enforced_1879() {
        let ranges = |n: usize| -> Vec<serde_json::Value> {
            (0..n)
                .map(|k| serde_json::json!({ "pattern": format!("imsi-{k}.*") }))
                .collect()
        };
        let cap = MAX_RANGE_PATTERNS_PER_PROFILE;
        let profile =
            |n| serde_json::json!({ "nfType": "UDM", "udmInfo": { "supiRanges": ranges(n) } });
        assert_eq!(range_pattern_violation(&profile(cap)), None);
        let (at, why) = range_pattern_violation(&profile(cap + 1)).unwrap();
        assert_eq!(at, format!("/udmInfo/supiRanges/{cap}/pattern"));
        assert!(why.contains(&(cap + 1).to_string()), "{why}");
        let long = serde_json::json!({ "nfType": "AUSF", "ausfInfo": { "gpsiRanges": [
            { "pattern": "a".repeat(MAX_RANGE_PATTERN_LEN + 1) }
        ]}});
        assert_eq!(
            range_pattern_violation(&long).map(|v| v.0).as_deref(),
            Some("/ausfInfo/gpsiRanges/0/pattern")
        );
        // At discovery, a restored profile over the cap is no candidate, even
        // though its first pattern would match.
        let query = DiscoveryQuery {
            target_nf_type: "UDM".into(),
            supi: Some("imsi-0123".into()),
            ..Default::default()
        };
        assert!(!matches(&profile(cap + 1), "REGISTERED", &query));
        assert!(matches(&profile(cap), "REGISTERED", &query));
        // The entries of the map count together.
        let split = serde_json::json!({ "nfType": "UDM", "udmInfoList": {
            "a": { "supiRanges": ranges(cap) }, "b": { "supiRanges": ranges(1) }
        }});
        assert!(!matches(&split, "REGISTERED", &query));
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
        // A non-numeric GPSI has no digit run to range-match on.
        assert_eq!(identity_digits("nai-user@example.com"), None);
    }

    #[test]
    fn test_discovery_identity_selection() {
        let manager = nf_manager();
        let in_range = "disc-udm-in-range";
        let out_of_range = "disc-udm-out-of-range";
        let no_ranges = "disc-udm-no-ranges";

        // Two sharded UDMs plus one that declares nothing.
        manager
            .register(
                NfProfile::from_json(&serde_json::json!({
                    "nfInstanceId": in_range,
                    "nfType": "UDM",
                    "nfStatus": "REGISTERED",
                    "udmInfo": {
                        "groupId": "udm-group-a",
                        "supiRanges": [{"start": "001010000000000", "end": "001010000000999"}],
                        "gpsiRanges": [{"start": "14155550100", "end": "14155550199"}],
                        "routingIndicators": ["0001", "0002"]
                    }
                }))
                .unwrap(),
            )
            .unwrap();
        manager
            .register(
                NfProfile::from_json(&serde_json::json!({
                    "nfInstanceId": out_of_range,
                    "nfType": "UDM",
                    "nfStatus": "REGISTERED",
                    "udmInfo": {
                        "groupId": "udm-group-b",
                        "supiRanges": [{"start": "001010000001000", "end": "001010000001999"}],
                        "routingIndicators": ["0003"]
                    }
                }))
                .unwrap(),
            )
            .unwrap();
        manager
            .register(
                NfProfile::from_json(&serde_json::json!({
                    "nfInstanceId": no_ranges,
                    "nfType": "UDM",
                    "nfStatus": "REGISTERED",
                    "udmInfo": {}
                }))
                .unwrap(),
            )
            .unwrap();

        let base = || DiscoveryQuery {
            target_nf_type: "UDM".to_string(),
            requester_nf_type: "AMF".to_string(),
            ..Default::default()
        };
        let ids = |q: &DiscoveryQuery| -> Vec<String> {
            discover_profiles(q)
                .iter()
                .filter_map(|p| {
                    p.get("nfInstanceId")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                })
                .collect()
        };

        // No supi => every registered UDM is a candidate (unchanged behaviour).
        let all = ids(&base());
        assert!(all.contains(&in_range.to_string()));
        assert!(all.contains(&out_of_range.to_string()));
        assert!(all.contains(&no_ranges.to_string()));

        // supi inside the first shard's range: the other shard is EXCLUDED, and
        // the range-less profile still matches (absence means "serves any").
        let mut q = base();
        q.supi = Some("imsi-001010000000042".to_string());
        let got = ids(&q);
        assert!(
            got.contains(&in_range.to_string()),
            "the shard whose supiRanges cover the SUPI must be returned"
        );
        assert!(
            !got.contains(&out_of_range.to_string()),
            "a shard declaring ranges that do NOT cover the SUPI must be excluded"
        );
        assert!(
            got.contains(&no_ranges.to_string()),
            "a profile declaring no supiRanges serves any subscriber"
        );

        // The complementary SUPI selects the other shard.
        let mut q = base();
        q.supi = Some("imsi-001010000001500".to_string());
        let got = ids(&q);
        assert!(got.contains(&out_of_range.to_string()));
        assert!(!got.contains(&in_range.to_string()));

        // gpsi is matched against gpsiRanges, independently of supiRanges.
        let mut q = base();
        q.gpsi = Some("msisdn-14155550142".to_string());
        assert!(ids(&q).contains(&in_range.to_string()));
        let mut q = base();
        q.gpsi = Some("msisdn-14155559999".to_string());
        assert!(!ids(&q).contains(&in_range.to_string()));

        // routing-indicator: exact match against the declared list.
        let mut q = base();
        q.routing_indicator = Some("0002".to_string());
        let got = ids(&q);
        assert!(got.contains(&in_range.to_string()));
        assert!(!got.contains(&out_of_range.to_string()));
        let mut q = base();
        q.routing_indicator = Some("9999".to_string());
        let got = ids(&q);
        assert!(!got.contains(&in_range.to_string()));
        assert!(!got.contains(&out_of_range.to_string()));
        // ...but a profile declaring no routingIndicators is still eligible.
        assert!(got.contains(&no_ranges.to_string()));

        // group-id-list: only the named group's instance comes back.
        let mut q = base();
        q.group_id_list = vec!["udm-group-b".to_string()];
        let got = ids(&q);
        assert!(got.contains(&out_of_range.to_string()));
        assert!(!got.contains(&in_range.to_string()));

        // A non-identity NF type is untouched by these filters: an SMF has no
        // udmInfo/udrInfo/ausfInfo container, so supi must not exclude it.
        let smf_id = "disc-identity-smf";
        manager
            .register(NfProfile::from_json(&full_profile_doc(smf_id, "SMF")).unwrap())
            .unwrap();
        let mut q = DiscoveryQuery {
            target_nf_type: "SMF".to_string(),
            requester_nf_type: "AMF".to_string(),
            ..Default::default()
        };
        q.supi = Some("imsi-999999999999999".to_string());
        assert!(ids(&q).contains(&smf_id.to_string()));

        manager.deregister(in_range).ok();
        manager.deregister(out_of_range).ok();
        manager.deregister(no_ranges).ok();
        manager.deregister(smf_id).ok();
    }

    fn temp_state_path(tag: &str) -> PathBuf {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("nrfd-test-{tag}-{pid}-{nanos}.json"))
    }

    /// Register a profile + a subscription on a persisting manager, then re-open
    /// from the same file (simulated restart) and confirm both are retained,
    /// including the full NFProfile attributes (services / PLMNs / addresses).
    #[test]
    fn test_nrf_persistence_survives_restart() {
        let path = temp_state_path("restart");
        let _ = std::fs::remove_file(&path);

        let doc = serde_json::json!({
            "nfInstanceId": "11111111-1111-1111-1111-111111111111",
            "nfType": "SMF",
            "nfStatus": "REGISTERED",
            "heartBeatTimer": 10,
            "plmnList": [{"mcc": "001", "mnc": "01"}],
            "ipv4Addresses": ["10.0.0.5"],
            "fqdn": "smf.example.com",
            "nfServices": [{
                "serviceInstanceId": "smf-svc-1",
                "serviceName": "nsmf-pdusession",
                "versions": [{"apiVersionInUri": "v1"}],
                "scheme": "http"
            }]
        });
        let profile = NfProfile::from_json(&doc).expect("valid profile");

        // First lifetime: register + subscribe, then drop the manager.
        {
            let mgr = NfInstanceManager::with_state_path(&path);
            mgr.register(profile.clone()).expect("register");
            assert!(mgr.add_subscription(SubscriptionData {
                id: "sub-9".to_string(),
                req_nf_type: Some("AMF".to_string()),
                req_nf_instance_id: Some("amf-1".to_string()),
                notification_uri: "http://amf:8080/cb".to_string(),
                subscr_cond: Some(SubscrCond::nf_type("SMF")),
                validity_duration: 3600,
                req_notif_events: None,
                service_map: false,
                consumer: Default::default(),
                notif_condition: None,
                owner: Some("amf-1-cert".to_string()),
            }));
        }

        // Second lifetime: a fresh manager re-opened from the same file.
        {
            let mgr = NfInstanceManager::with_state_path(&path);
            let restored = mgr
                .get("11111111-1111-1111-1111-111111111111")
                .expect("profile retained across restart");
            assert_eq!(restored.nf_type, "SMF");
            assert_eq!(restored.nf_status, "REGISTERED");
            assert_eq!(restored.plmn_list.len(), 1);
            assert_eq!(restored.plmn_list[0].mcc, "001");
            assert_eq!(restored.ipv4_addresses, vec!["10.0.0.5".to_string()]);
            assert_eq!(restored.fqdn.as_deref(), Some("smf.example.com"));
            assert_eq!(restored.nf_services.len(), 1);
            assert_eq!(restored.nf_services[0].service_name, "nsmf-pdusession");
            // The verbatim attributes document is preserved too.
            assert_eq!(
                restored
                    .attributes
                    .get("nfInstanceId")
                    .and_then(|v| v.as_str()),
                Some("11111111-1111-1111-1111-111111111111")
            );

            let sub = mgr
                .find_subscription("sub-9")
                .expect("subscription retained across restart");
            assert_eq!(sub.notification_uri, "http://amf:8080/cb");
            assert_eq!(sub.req_nf_type.as_deref(), Some("AMF"));
            // The condition survives the snapshot verbatim AND is recognised as
            // the same variant it was accepted as; a restored subscription must
            // not silently widen (an unrecognised condition would mean "all NFs").
            let cond = sub.subscr_cond.as_ref().expect("condition retained");
            assert_eq!(cond.kind, SubscrCondKind::NfType);
            assert_eq!(cond.str_at("nfType"), Some("SMF"));
            assert_eq!(sub.validity_duration, 3600);
            // #1809: the verified creator survives too; a restart must not turn
            // a bound subscription into one any caller can cancel.
            assert_eq!(sub.owner.as_deref(), Some("amf-1-cert"));
        }

        let _ = std::fs::remove_file(&path);
    }

    /// A deregistration must also be persisted (restart must not resurrect it).
    #[test]
    fn test_nrf_persistence_deregister_survives_restart() {
        let path = temp_state_path("deregister");
        let _ = std::fs::remove_file(&path);
        let doc = serde_json::json!({
            "nfInstanceId": "22222222-2222-2222-2222-222222222222",
            "nfType": "UPF",
            "nfStatus": "REGISTERED"
        });
        let profile = NfProfile::from_json(&doc).expect("valid");
        {
            let mgr = NfInstanceManager::with_state_path(&path);
            mgr.register(profile).expect("register");
            assert!(mgr
                .deregister("22222222-2222-2222-2222-222222222222")
                .is_ok());
        }
        {
            let mgr = NfInstanceManager::with_state_path(&path);
            assert!(
                mgr.get("22222222-2222-2222-2222-222222222222").is_none(),
                "deregistered NF must not reappear after restart"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    /// No path configured => no file written, manager stays in-memory.
    #[test]
    fn test_nrf_no_path_is_pure_memory() {
        let mgr = NfInstanceManager::new();
        let doc = serde_json::json!({
            "nfInstanceId": "33333333-3333-3333-3333-333333333333",
            "nfType": "PCF",
            "nfStatus": "REGISTERED"
        });
        mgr.register(NfProfile::from_json(&doc).unwrap()).unwrap();
        mgr.persist(); // no-op without a path
        assert!(mgr.state_path.is_none());
    }
}
