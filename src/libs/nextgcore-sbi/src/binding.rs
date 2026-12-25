//! Binding Indications (TS 29.500 §6.12, headers §5.2.3.2.5 and §5.2.3.2.6), #2385.
//!
//! A producer's `3gpp-Sbi-Binding` names the binding entity of a resource it holds; the
//! consumer stores it and sends it back as `3gpp-Sbi-Routing-Binding` on later requests
//! for the resource (§6.12.2), and selects or reselects a producer by it.

/// The binding entity of a Binding or Routing Binding Indication: its level (`bl`) and
/// the IDs that name it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindingEntity {
    /// `nf-instance`, `nf-set`, `nfservice-instance` or `nfservice-set`.
    pub level: String,
    /// `nfinst`: an NF instance ID.
    pub nfinst: Option<String>,
    /// `nfset`: an NF set ID.
    pub nfset: Option<String>,
    /// `nfservinst`: an NF service instance ID.
    pub nfservinst: Option<String>,
    /// `nfserviceset`: an NF service set ID.
    pub nfserviceset: Option<String>,
    /// `backupnf`: the NF instance ID of a backup NF.
    pub backupnf: Option<String>,
    /// `backupamfinst`: the NF instance ID of a backup AMF.
    pub backupamfinst: Option<String>,
    /// `servname`: the services the binding is for. Empty: it does not say.
    pub servnames: Vec<String>,
}

/// The parameters a Routing Binding Indication may carry (§5.2.3.2.5), besides `bl`.
const ROUTING_PARAMETERS: [&str; 8] = [
    "nfinst",
    "nfset",
    "nfservinst",
    "nfserviceset",
    "servname",
    "backupamfinst",
    "backupnf",
    "callback-uri-prefix",
];

/// The binding elements of a header value: §5.2.3.2.6 makes `3gpp-Sbi-Binding` a
/// comma-separated list of elements, each starting with `bl=`. A comma inside an
/// element (an `nr` URI may hold one) does not start a new one.
fn elements(value: &str) -> Vec<String> {
    let starts_element = |piece: &str| {
        piece
            .split_once('=')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("bl"))
    };
    let mut out: Vec<String> = Vec::new();
    for piece in value.split(',') {
        match out.last_mut() {
            Some(last) if !starts_element(piece) => {
                last.push(',');
                last.push_str(piece);
            }
            _ => out.push(piece.to_string()),
        }
    }
    out
}

/// The `name=value` parameters of one element, names lowered, in order. `None` when the
/// element does not start with a valid `bl` or names no entity its level needs.
fn parameters(element: &str) -> Option<Vec<(String, String)>> {
    let params: Vec<(String, String)> = element
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((n, v)) => (n.trim().to_ascii_lowercase(), v.trim().to_string()),
            None => (p.to_ascii_lowercase(), String::new()),
        })
        // The levels are literals of the ABNF, which have no case (RFC 5234 §2.3).
        .map(|(n, v)| match n.as_str() {
            "bl" => (n, v.to_ascii_lowercase()),
            _ => (n, v),
        })
        .collect();
    let (name, level) = params.first()?;
    if name != "bl" {
        return None;
    }
    let has = |n: &str| params.iter().any(|(k, v)| k == n && !v.is_empty());
    let complete = match level.as_str() {
        "nf-instance" => has("nfinst"),
        "nf-set" => has("nfset"),
        "nfservice-instance" => has("nfservinst") && (has("nfinst") || has("nfserviceset")),
        "nfservice-set" => has("nfserviceset"),
        _ => false,
    };
    complete.then_some(params)
}

/// The Routing Binding Indication (§5.2.3.2.5) to send for a resource whose
/// producer gave `binding`, the value of its `3gpp-Sbi-Binding` (§5.2.3.2.6).
///
/// The element taken is the first with no `scope`: a scope applies to a binding sent
/// in a request or a notification response, not to a resource's. It keeps `bl` and the
/// Routing Binding's parameters; `scope`, `recoverytime`, `nr`, `group` and its
/// parameters, and `no-redundancy` are not part of a Routing Binding. `None` when no
/// element is well formed.
pub fn routing_binding_of(binding: &str) -> Option<String> {
    let mut candidates = elements(binding)
        .into_iter()
        .filter_map(|e| parameters(&e))
        .collect::<Vec<_>>();
    let pick = candidates
        .iter()
        .position(|p| !p.iter().any(|(n, _)| n == "scope"))?;
    let params = candidates.swap_remove(pick);
    let kept: Vec<String> = params
        .iter()
        .enumerate()
        .filter(|(i, (n, _))| *i == 0 || ROUTING_PARAMETERS.contains(&n.as_str()))
        .map(|(_, (n, v))| format!("{n}={v}"))
        .collect();
    Some(kept.join("; "))
}

/// The binding entity a `3gpp-Sbi-Routing-Binding` value names, `None` when it is not
/// well formed.
pub fn parse_routing_binding(value: &str) -> Option<BindingEntity> {
    entity_of(elements(value).first()?)
}

/// The binding entity of each well-formed element of `value`. The header has one, but a
/// consumer can copy the list of a `3gpp-Sbi-Binding` into it.
pub fn parse_routing_bindings(value: &str) -> Vec<BindingEntity> {
    elements(value)
        .iter()
        .filter_map(|e| entity_of(e))
        .collect()
}

fn entity_of(element: &str) -> Option<BindingEntity> {
    let params = parameters(element)?;
    let get = |n: &str| {
        params
            .iter()
            .find(|(k, v)| k == n && !v.is_empty())
            .map(|(_, v)| v.clone())
    };
    Some(BindingEntity {
        level: params[0].1.clone(),
        nfinst: get("nfinst"),
        nfset: get("nfset"),
        nfservinst: get("nfservinst"),
        nfserviceset: get("nfserviceset"),
        backupnf: get("backupnf"),
        backupamfinst: get("backupamfinst"),
        servnames: params
            .iter()
            .filter(|(k, v)| k == "servname" && !v.is_empty())
            .map(|(_, v)| v.clone())
            .collect(),
    })
}

impl BindingEntity {
    /// Whether the NF instance `id`, in the NF sets `sets`, is the binding entity or
    /// part of it, so it has access to the resource (§6.12.1, TS 23.501 §6.3.1.0).
    ///
    /// An NF instance or service instance binding names its NF instance; an NF set
    /// binding its set. A service set binding is read by its `nfinst`, else its
    /// `nfset`, as this cache keeps no service sets; with neither, any instance. IDs
    /// compare without regard to case (TS 29.571 §5.3.2, TS 23.003 §28.12).
    pub fn admits(&self, id: &str, sets: &[String]) -> bool {
        let instance = |i: &String| i.eq_ignore_ascii_case(id);
        let set = |s: &String| sets.iter().any(|m| m.eq_ignore_ascii_case(s));
        match self.level.as_str() {
            "nf-instance" | "nfservice-instance" => self.nfinst.as_ref().is_none_or(instance),
            "nf-set" => self.nfset.as_ref().is_some_and(set),
            _ => match (&self.nfinst, &self.nfset) {
                (Some(i), _) => instance(i),
                (None, Some(s)) => set(s),
                (None, None) => true,
            },
        }
    }

    /// Whether `id` is the backup NF the binding names, the next candidate after the
    /// entity (§6.12.1, first bullet of the reselection order).
    pub fn is_backup(&self, id: &str) -> bool {
        self.backupnf
            .as_deref()
            .is_some_and(|b| b.eq_ignore_ascii_case(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_routing_binding_keeps_the_entity_and_drops_what_it_may_not_carry() {
        assert_eq!(
            routing_binding_of("bl=nf-set; nfset=set1.smfset.5gc.mnc012.mcc345").as_deref(),
            Some("bl=nf-set; nfset=set1.smfset.5gc.mnc012.mcc345")
        );
        assert_eq!(
            routing_binding_of(
                "bl=nf-instance;nfinst=54804518-4191-46b3-955c-ac631f953ed8; nfset=s1; \
                 recoverytime=\"2026-12-16T10:00:00Z\"; group=true; groupid=g1; \
                 no-redundancy=true; backupnf=b2"
            )
            .as_deref(),
            Some(
                "bl=nf-instance; nfinst=54804518-4191-46b3-955c-ac631f953ed8; nfset=s1; \
                 backupnf=b2"
            )
        );
    }

    #[test]
    fn the_resource_element_is_the_one_without_a_scope() {
        assert_eq!(
            routing_binding_of(
                "bl=nf-instance; nfinst=a; scope=other-service; servname=namf-comm, \
                 bl=nf-set; nfset=s9; nr=http://x/a,b"
            )
            .as_deref(),
            Some("bl=nf-set; nfset=s9")
        );
        assert_eq!(
            routing_binding_of("bl=nf-instance; nfinst=a; scope=callback"),
            None
        );
    }

    #[test]
    fn a_malformed_binding_gives_none() {
        for bad in [
            "",
            "nfinst=a",
            "bl=nf-instance",
            "bl=nf-set; nfinst=a",
            "bl=nf-pool; nfinst=a",
            "bl=nfservice-instance; nfservinst=x",
        ] {
            assert_eq!(routing_binding_of(bad), None, "{bad:?}");
            assert_eq!(parse_routing_binding(bad), None, "{bad:?}");
        }
    }

    /// nextgcore#3063: every element is read, whatever the case of the names, and one
    /// that is malformed does not hide the others.
    #[test]
    fn each_element_of_a_list_gives_its_entity_3063() {
        let entities = parse_routing_bindings(
            "BL=NF-Set; NFSET=s1; recoverytime= \"Tue, 04 Feb 2020 08:49:37 GMT\", \
             bl=nf-set, bl=nf-instance;nfinst=Ab;backupamfinst=c;servname=x;servname=y",
        );
        assert_eq!(
            entities,
            [
                BindingEntity {
                    level: "nf-set".to_string(),
                    nfset: Some("s1".to_string()),
                    ..BindingEntity::default()
                },
                BindingEntity {
                    level: "nf-instance".to_string(),
                    nfinst: Some("Ab".to_string()),
                    backupamfinst: Some("c".to_string()),
                    servnames: vec!["x".to_string(), "y".to_string()],
                    ..BindingEntity::default()
                },
            ]
        );
        assert_eq!(parse_routing_bindings(""), []);
    }

    #[test]
    fn the_entity_admits_its_instance_or_its_set_members() {
        let inst = parse_routing_binding("bl=nf-instance; nfinst=ABC; backupnf=def").unwrap();
        assert!(inst.admits("abc", &[]));
        assert!(!inst.admits("def", &[]));
        assert!(inst.is_backup("DEF"));
        let set = parse_routing_binding("bl=nf-set; nfset=s1; nfinst=abc").unwrap();
        assert!(set.admits("other", &["S1".to_string()]));
        assert!(!set.admits("abc", &["s2".to_string()]));
        let servset = parse_routing_binding("bl=nfservice-set; nfserviceset=x").unwrap();
        assert!(servset.admits("anything", &[]));
        let servset_set =
            parse_routing_binding("bl=nfservice-set; nfserviceset=x; nfset=s1").unwrap();
        assert!(servset_set.admits("i", &["s1".to_string()]));
        assert!(!servset_set.admits("i", &[]));
    }
}
