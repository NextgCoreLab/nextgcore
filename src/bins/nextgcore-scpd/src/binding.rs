//! Routing Binding Indications (TS 29.500 §5.2.3.2.5, §6.12.1): which producers have
//! the context of the resource that a request is for.
//!
//! The SCP asks the NRF for them. It learns nothing from `3gpp-Sbi-Binding` in
//! responses: the producer writes that header, and an address kept from it would send
//! the requests for an NF or NF set to whoever named it.

use std::collections::BTreeMap;

use nextgcore_sbi::binding::{parse_routing_bindings, BindingEntity};
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::types::NfType;

use crate::proxy::nf_type_from_str;
use crate::sbi_path::{SelectedEndpoint, WantedSubscription};

/// Which of the discovered producers are meant. An empty one accepts all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Members {
    nf_instance: Option<String>,
    nf_set: Option<String>,
    service_instance: Option<String>,
    service_set: Option<String>,
    /// An NF service set whose equivalents in other NF instances come first.
    equivalent_to: Option<String>,
}

impl Members {
    /// Whether the profile says that the endpoint is one of these. The answer of the
    /// NRF is not enough: one that does not know a query parameter ignores it.
    pub fn include(&self, endpoint: &SelectedEndpoint<'_>) -> bool {
        let SelectedEndpoint {
            candidate, service, ..
        } = endpoint;
        let is = |wanted: &Option<String>, test: &dyn Fn(&str) -> bool| {
            wanted.as_deref().is_none_or(test)
        };
        is(&self.nf_instance, &|id| {
            same_nf_instance_id(id, &candidate.nf_instance_id)
        }) && is(&self.nf_set, &|set| {
            candidate
                .nf_set_ids
                .iter()
                .any(|s| s.eq_ignore_ascii_case(set))
        }) && is(&self.service_instance, &|id| {
            service.service_instance_id.as_deref() == Some(id)
        }) && is(&self.service_set, &|set| {
            service
                .service_set_ids
                .iter()
                .any(|s| s.eq_ignore_ascii_case(set))
        })
    }

    /// Whether the endpoint is to be tried before the others: its NF service set is
    /// equivalent to the bound one.
    pub fn prefer(&self, endpoint: &SelectedEndpoint<'_>) -> bool {
        self.equivalent_to.as_deref().is_some_and(|bound| {
            endpoint
                .service
                .service_set_ids
                .iter()
                .any(|set| equivalent_service_sets(set, bound))
        })
    }
}

/// `set<Set ID>.sn<Service Name>.nfi<NF Instance ID>.5gc…` (TS 23.003 §28.13): sets of
/// two NF instances are equivalent when the set and the service are the same.
fn equivalent_service_sets(a: &str, b: &str) -> bool {
    let set_and_service = |id: &str| {
        let mut labels = id.split('.').map(str::to_ascii_lowercase);
        labels.next().zip(labels.next())
    };
    set_and_service(a).is_some_and(|a| set_and_service(b) == Some(a))
}

/// The NF instance that an NF service set is in.
fn instance_of_service_set(id: &str) -> Option<String> {
    let label = id.split('.').nth(2)?;
    let prefix = label.get(..3)?;
    (prefix.eq_ignore_ascii_case("nfi") && label.len() > 3).then(|| label[3..].to_string())
}

/// The most queries to the NRF for one request. A binding names at most six entities.
pub const MAX_QUERIES: usize = 8;

/// A query to the NRF and which producers of its answer are meant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProducerQuery {
    /// `nnrf-disc` parameters.
    pub factors: BTreeMap<String, String>,
    pub members: Members,
    /// For a notification: the default subscription of theirs that it goes to.
    pub subscription: Option<WantedSubscription>,
}

/// The discovery factors that say which NF or service instances are wanted. In a query
/// for a binding entity, the entity takes their place.
const ENTITY_FACTORS: &[&str] = &[
    "target-nf-instance-id",
    "target-nf-set-id",
    "target-nf-service-set-id",
    "amf-region-id",
    "amf-set-id",
    "guami",
];

/// The factors of the request that also hold for a binding entity: who asks, and for
/// which service in which network and slice. The others, such as an area or a
/// subscriber, chose the producer when the context was made. They must not rule out the
/// one that has it now.
fn holds_for_a_binding(factor: &str) -> bool {
    factor.starts_with("requester-")
        || matches!(
            factor,
            "target-nf-type" | "target-plmn-list" | "target-snpn" | "service-names" | "snssais"
        )
}

/// The members of `nf_set`, asked for as `factors` ask, for a request whose producer is
/// not reachable. `None` when the request names the wanted set itself.
pub fn set_query(factors: &BTreeMap<String, String>, nf_set: &str) -> Option<ProducerQuery> {
    let names_a_set = factors.keys().any(|factor| {
        matches!(
            factor.as_str(),
            "target-nf-set-id" | "target-nf-service-set-id" | "amf-set-id"
        )
    });
    if names_a_set {
        return None;
    }
    let mut factors = factors.clone();
    factors.retain(|factor, _| !ENTITY_FACTORS.contains(&factor.as_str()));
    factors.insert("target-nf-set-id".to_string(), nf_set.to_string());
    Some(ProducerQuery {
        factors,
        members: Members {
            nf_set: Some(nf_set.to_string()),
            ..Members::default()
        },
        subscription: None,
    })
}

/// The producers with the context, the best first: the entity of the binding level, then
/// the other entities in the order of §6.12.1.
fn entities(binding: &BindingEntity) -> Vec<Members> {
    let instance = |id: &String| Members {
        nf_instance: Some(id.clone()),
        ..Members::default()
    };
    let in_service_set = |id: &String| Members {
        service_set: Some(id.clone()),
        ..Members::default()
    };
    let like_the_bound = |members: Members| Members {
        equivalent_to: binding.nfserviceset.clone(),
        ..members
    };
    let in_nf_set = binding.nfset.as_ref().map(|id| {
        like_the_bound(Members {
            nf_set: Some(id.clone()),
            ..Members::default()
        })
    });
    let preferred = match binding.level.as_str() {
        "nf-instance" => binding.nfinst.as_ref().map(instance),
        "nf-set" => in_nf_set.clone(),
        "nfservice-set" => binding.nfserviceset.as_ref().map(in_service_set),
        // Its ID is unique only within the NF instance or NF service set it comes with.
        "nfservice-instance" => binding.nfservinst.as_ref().map(|id| Members {
            service_instance: Some(id.clone()),
            nf_instance: binding.nfinst.clone(),
            service_set: binding.nfserviceset.clone(),
            ..Members::default()
        }),
        _ => None,
    };
    let mut entities: Vec<Members> = Vec::new();
    let in_order = preferred
        .into_iter()
        .chain(binding.backupnf.as_ref().map(instance))
        .chain(binding.nfserviceset.as_ref().map(in_service_set))
        .chain(binding.nfinst.as_ref().map(instance))
        .chain(
            binding
                .backupamfinst
                .as_ref()
                .map(|id| like_the_bound(instance(id))),
        )
        .chain(in_nf_set);
    for entity in in_order {
        if !entities.contains(&entity) {
            entities.push(entity);
        }
    }
    entities
}

/// The queries for the producers that a `3gpp-Sbi-Routing-Binding` names, in the order
/// in which they are to be tried. Empty when it names no binding entity.
///
/// `factors` are the discovery factors of the request, `service` is the service that its
/// URI names, and `user_agent` its `User-Agent`. The header has one binding, but a
/// consumer can copy the list of a `3gpp-Sbi-Binding`: those for other services are then
/// left out.
///
/// There are at most [`MAX_QUERIES`] and one more, which shows that some are missing.
pub fn binding_queries(
    value: &str,
    factors: &BTreeMap<String, String>,
    service: Option<&str>,
    user_agent: Option<&str>,
) -> Vec<ProducerQuery> {
    let mut bindings = parse_routing_bindings(value);
    let for_service = |binding: &BindingEntity| {
        binding.servnames.is_empty()
            || binding
                .servnames
                .iter()
                .any(|name| service.is_some_and(|s| s.eq_ignore_ascii_case(name)))
    };
    if bindings.iter().any(for_service) {
        bindings.retain(for_service);
    }

    let mut common = factors.clone();
    common.retain(|factor, _| holds_for_a_binding(factor));
    if let Some(service) = service {
        common.insert("service-names".to_string(), service.to_string());
        if let Some(nf_type) = nf_type_of_service(service) {
            common
                .entry("target-nf-type".to_string())
                .or_insert(nf_type);
        }
    }
    // TS 29.500 §6.10.5.1 NOTE 3: the User-Agent of an NF starts with its type. When it
    // tells nothing, the NF that asks is this SCP.
    common
        .entry("requester-nf-type".to_string())
        .or_insert_with(|| {
            user_agent
                .and_then(nf_type_of_user_agent)
                .map_or("SCP", |nf_type| nf_type.to_str())
                .to_string()
        });

    bindings
        .iter()
        .flat_map(entities)
        .take(MAX_QUERIES + 1)
        .map(|members| {
            let mut factors = common.clone();
            // An NF service set is in one NF instance. That is asked for when it is
            // known, as not every NRF can find a service set.
            let instance = members.nf_instance.clone().or_else(|| {
                members
                    .service_set
                    .as_deref()
                    .and_then(instance_of_service_set)
            });
            let entity = match (instance, &members.nf_set, &members.service_set) {
                (Some(id), _, _) => ("target-nf-instance-id", id),
                (None, Some(id), _) => ("target-nf-set-id", id.clone()),
                (None, None, id) => ("target-nf-service-set-id", id.clone().unwrap_or_default()),
            };
            factors.insert(entity.0.to_string(), entity.1);
            ProducerQuery {
                factors,
                members,
                subscription: None,
            }
        })
        .collect()
}

/// The NF type at the start of a `User-Agent` (TS 29.500 §5.2.2.2-1).
pub fn nf_type_of_user_agent(agent: &str) -> Option<NfType> {
    nf_type_from_str(agent.split(['-', ' ', '/']).next()?)
}

/// The NF type that offers a service: `n<nf>-<service>` (TS 29.510 §6.1.6.3.11).
fn nf_type_of_service(service: &str) -> Option<String> {
    let nf = match service.strip_prefix('n')? {
        eir if eir.starts_with("5g-eir") => "5G_EIR",
        name => name.split('-').next()?,
    };
    nf_type_from_str(nf).map(|nf_type| nf_type.to_str().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTANCE: &str = "54804518-4191-46b3-955c-ac631f953ed8";
    const BACKUP: &str = "54804519-4191-46b3-955c-ac631f953ed2";
    const SET: &str = "set1.smfset.5gc.mnc012.mcc345";
    const SERVICE_SET: &str =
        "setxyz.snnsmf-pdusession.nfi54804518-4191-46b3-955c-ac631f953ed8.5gc.mnc012.mcc345";

    fn queries(value: &str) -> Vec<ProducerQuery> {
        binding_queries(value, &BTreeMap::new(), Some("nsmf-pdusession"), None)
    }

    /// The entity parameters of each query.
    fn asked_for(value: &str) -> Vec<(String, String)> {
        queries(value)
            .into_iter()
            .map(|query| {
                let mut named = query
                    .factors
                    .into_iter()
                    .filter(|(name, _)| ENTITY_FACTORS.contains(&name.as_str()));
                let entity = named.next().expect("an entity");
                assert_eq!(named.next(), None);
                entity
            })
            .collect()
    }

    fn instance(id: &str) -> (String, String) {
        ("target-nf-instance-id".to_string(), id.to_string())
    }

    fn set(id: &str) -> (String, String) {
        ("target-nf-set-id".to_string(), id.to_string())
    }

    /// #3063: each binding level, and the order of the other entities (§6.12.1).
    #[test]
    fn the_entities_of_a_binding_are_tried_in_order_3063() {
        assert_eq!(asked_for(&format!("bl=nf-set; nfset={SET}")), [set(SET)]);
        assert_eq!(
            asked_for(&format!("bl=nf-set; nfinst={INSTANCE}; nfset={SET}")),
            [set(SET), instance(INSTANCE)]
        );
        assert_eq!(
            asked_for(&format!(
                "bl=nf-instance; nfinst={INSTANCE}; nfset={SET}; backupnf={BACKUP}"
            )),
            [instance(INSTANCE), instance(BACKUP), set(SET)]
        );
        assert_eq!(
            asked_for(&format!(
                "bl=nf-instance; nfinst={INSTANCE}; backupamfinst={BACKUP}"
            )),
            [instance(INSTANCE), instance(BACKUP)]
        );
        // The service instance, the service set and the NF instance are all asked for
        // by the NF instance, and told apart in the answer.
        let service_level = queries(&format!(
            "bl=nfservice-instance; nfservinst=xyz; nfserviceset={SERVICE_SET}; nfinst={INSTANCE}"
        ));
        assert_eq!(service_level.len(), 3);
        assert!(service_level
            .iter()
            .all(|q| q.factors["target-nf-instance-id"] == INSTANCE));
        assert_eq!(
            service_level[0].members.service_instance.as_deref(),
            Some("xyz")
        );
        assert_eq!(
            service_level[1].members.service_set.as_deref(),
            Some(SERVICE_SET)
        );
        assert_eq!(
            asked_for(&format!(
                "bl=nfservice-set; nfserviceset={SERVICE_SET}; nfset={SET}"
            )),
            [instance(INSTANCE), set(SET)]
        );
        // A service set of another form is asked for itself.
        assert_eq!(
            asked_for("bl=nfservice-set; nfserviceset=setxyz"),
            [("target-nf-service-set-id".to_string(), "setxyz".to_string())]
        );
    }

    /// #3063: the other parameters of a Binding Indication change nothing.
    #[test]
    fn a_routing_binding_is_read_by_its_entities_3063() {
        let short = queries(&format!("bl=nf-instance; nfinst={INSTANCE}; nfset={SET}"));
        for value in [
            format!("BL=NF-Instance;NFINST={INSTANCE} ;nfset={SET}"),
            format!(
                "bl=nf-instance; nfinst={INSTANCE}; nfset={SET}; \
                 recoverytime= \"Tue, 04 Feb 2020 08:49:37 GMT\"; scope=callback"
            ),
            // Of two indications, the one for another service is left out.
            format!(
                "bl=nf-set; nfset=other; servname=nsmf-event-exposure, \
                 bl=nf-instance; nfinst={INSTANCE}; nfset={SET}; servname=nsmf-pdusession"
            ),
        ] {
            assert_eq!(queries(&value), short, "{value}");
        }
        // Two indications for any service are both used.
        assert_eq!(
            asked_for(&format!(
                "bl=nf-set; nfset=a, bl=nf-instance; nfinst={INSTANCE}"
            )),
            [set("a"), instance(INSTANCE)]
        );
    }

    /// #3063: all entities of a binding are asked for, and of a long list no more than
    /// shows that it is too long.
    #[test]
    fn the_queries_of_a_long_list_are_bounded_3063() {
        let full = format!(
            "bl=nfservice-instance; nfservinst=xyz; nfserviceset={SERVICE_SET}; \
             nfinst={INSTANCE}; backupnf={BACKUP}; backupamfinst=b; nfset={SET}"
        );
        assert_eq!(queries(&full).len(), 6);
        let long = vec![full; 300].join(", ");
        assert_eq!(queries(&long).len(), MAX_QUERIES + 1);
    }

    /// #3063: a value that names no entity gives no query.
    #[test]
    fn a_binding_without_an_entity_gives_no_query_3063() {
        for value in [
            "",
            ",",
            "bl",
            "nf-set",
            "bl=nf-set",
            "bl=nf-set; nfset=",
            // Not unique without the NF instance or the service set.
            "bl=nfservice-instance; nfservinst=xyz",
            "bl=nf-region; nfset=a",
            "é=1; ü",
        ] {
            assert_eq!(queries(value), [], "{value:?}");
        }
    }

    /// #3063: what the request says about the consumer and the service goes with the
    /// query. What chose the producer at first does not.
    #[test]
    fn a_query_keeps_who_asks_and_for_what_3063() {
        let factors: BTreeMap<String, String> = [
            ("target-nf-type", "SMF"),
            ("requester-nf-type", "AMF"),
            ("requester-nf-instance-id", "amf-1"),
            ("service-names", "nsmf-pdusession,nsmf-event-exposure"),
            ("target-nf-instance-id", "another"),
            ("tai", "a"),
            ("supi", "b"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .into();
        let query = &binding_queries(
            &format!("bl=nf-set; nfset={SET}"),
            &factors,
            Some("nsmf-pdusession"),
            Some("SMF-1"),
        )[0];
        let expected: BTreeMap<String, String> = [
            ("target-nf-type", "SMF"),
            ("requester-nf-type", "AMF"),
            ("requester-nf-instance-id", "amf-1"),
            ("service-names", "nsmf-pdusession"),
            ("target-nf-set-id", SET),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .into();
        assert_eq!(query.factors, expected);
    }

    /// #3063: without discovery headers, the service names the NF type and the
    /// User-Agent the consumer's.
    #[test]
    fn the_nf_types_are_derived_when_the_headers_are_absent_3063() {
        let types = |service, agent| {
            let query = &binding_queries("bl=nf-set; nfset=a", &BTreeMap::new(), service, agent)[0];
            (
                query.factors.get("target-nf-type").cloned(),
                query.factors["requester-nf-type"].clone(),
            )
        };
        for (service, nf_type) in [
            ("nudm-sdm", "UDM"),
            ("nmbsmf-tmgi", "MB_SMF"),
            ("n5g-eir-eic", "5G_EIR"),
            ("nnrf-nfm", "NRF"),
        ] {
            assert_eq!(types(Some(service), None).0.as_deref(), Some(nf_type));
        }
        assert_eq!(types(Some("custom"), None).0, None);
        assert_eq!(types(None, None).0, None);
        for (agent, nf_type) in [
            (Some("AMF-54804518"), "AMF"),
            (Some("UDM"), "UDM"),
            (Some("curl/8"), "SCP"),
            (None, "SCP"),
        ] {
            assert_eq!(types(None, agent).1, nf_type, "{agent:?}");
        }
    }

    #[test]
    fn service_sets_are_equivalent_by_set_and_service_3063() {
        let other = SERVICE_SET.replace(INSTANCE, BACKUP);
        assert!(equivalent_service_sets(SERVICE_SET, &other));
        assert!(!equivalent_service_sets(
            SERVICE_SET,
            &other.replace("setxyz", "setabc")
        ));
        assert!(!equivalent_service_sets("a", "a"));
    }

    /// #3062: the set of an unreachable producer is asked for, unless the consumer
    /// named one.
    #[test]
    fn the_set_of_a_producer_takes_the_place_of_its_instance_3062() {
        let mut factors: BTreeMap<String, String> = BTreeMap::new();
        factors.insert("target-nf-type".to_string(), "UDM".to_string());
        factors.insert("target-nf-instance-id".to_string(), INSTANCE.to_string());
        let query = set_query(&factors, SET).expect("a query");
        assert_eq!(query.factors["target-nf-set-id"], SET);
        assert!(!query.factors.contains_key("target-nf-instance-id"));
        factors.insert("target-nf-service-set-id".to_string(), "x".to_string());
        assert_eq!(set_query(&factors, SET), None);
    }
}
