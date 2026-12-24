//! The protection policy of N32-f in PRINS mode (TS 29.573 §5.2.3.3, §6.1.5.2.6).
//!
//! What this SEPP encrypts does not depend on a policy
//! ([`crate::prins::protect_message`]). The policy that it offers and selects says
//! what the peer SEPP encrypts, and some data types are mandatory in it (TS 33.501
//! §5.9.3.3).

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use crate::intermediary::Intermediaries;
use crate::n32c_handler::{ApiIeMapping, ApiSignature, IeInfo, IeType, ProtectionPolicy};
use crate::prins::IeLocation;

/// The types that this SEPP offers: all but `RECURSIVE_NON_LEAF`, which is the
/// form of an attribute and no kind of data.
const OFFERED: [IeType; 7] = [
    IeType::Ueid,
    IeType::Location,
    IeType::KeyMaterial,
    IeType::AuthenticationMaterial,
    IeType::AuthorizationToken,
    IeType::Other,
    IeType::Nonsensitive,
];

/// TS 33.501 §5.9.3.3: authentication vectors, cryptographic material, location
/// data and authorization tokens are always encrypted.
const MANDATORY: [IeType; 4] = [
    IeType::AuthenticationMaterial,
    IeType::KeyMaterial,
    IeType::Location,
    IeType::AuthorizationToken,
];

/// Without these there is a warning: a SUPI should be encrypted (§5.9.3.3), and
/// SMS content has no type of its own.
const ADVISED: [IeType; 2] = [IeType::Ueid, IeType::Other];

/// The headers of every operation that have sensitive values: name, type, and
/// whether they are in answers instead of requests.
const HEADERS: [(&str, IeType, bool); 6] = [
    ("Authorization", IeType::AuthorizationToken, false),
    (
        "3gpp-Sbi-Client-Credentials",
        IeType::AuthorizationToken,
        false,
    ),
    (
        "3gpp-Sbi-Source-Nf-Client-Credentials",
        IeType::AuthorizationToken,
        false,
    ),
    ("3gpp-Sbi-Correlation-Info", IeType::Ueid, false),
    ("3gpp-Sbi-Discovery-supi", IeType::Ueid, false),
    ("Location", IeType::Ueid, true),
];

static MAPPINGS: LazyLock<Vec<ApiIeMapping>> = LazyLock::new(|| {
    // The file is a part of the program, and a test parses it.
    parse(include_str!("protection_policy.txt")).expect("protection_policy.txt")
});

/// The `IeType` with this name in TS 29.573 Table 6.1.5.3.5-1.
pub fn ie_type(name: &str) -> Option<IeType> {
    serde_json::from_value(name.into())
        .ok()
        .filter(|kind| !matches!(kind, IeType::Unknown(_)))
}

/// The name of `kind` in TS 29.573 Table 6.1.5.3.5-1.
fn name_of(kind: &IeType) -> String {
    match serde_json::to_value(kind) {
        Ok(serde_json::Value::String(name)) => name,
        _ => format!("{kind:?}"),
    }
}

/// Whether a policy can ask for `kind`.
pub fn is_offered(kind: &IeType) -> bool {
    OFFERED.contains(kind)
}

/// Whether an IE of this type is always encrypted, so that no intermediary may change
/// it.
pub(crate) fn is_mandatory(kind: &IeType) -> bool {
    MANDATORY.contains(kind)
}

/// The mappings in `text`, whose form is described in the file.
fn parse(text: &str) -> Result<Vec<ApiIeMapping>, String> {
    let mut groups: HashMap<&str, Vec<(IeType, &str)>> = HashMap::new();
    let mut group = None;
    let mut mappings: Vec<ApiIeMapping> = Vec::new();
    for line in text.lines() {
        let bad = || format!("not understood: {line:?}");
        let mut words = line.split_whitespace();
        let Some(first) = words.next().filter(|word| *word != "#") else {
            continue;
        };
        if let Some(name) = line.strip_prefix('@') {
            groups.insert(name, Vec::new());
            group = Some(name);
        } else if !line.starts_with(' ') {
            group = None;
            let signature = words.next().ok_or_else(bad)?;
            mappings.push(ApiIeMapping {
                api_signature: match signature.starts_with("{apiRoot}/") {
                    true => ApiSignature::Uri(signature.to_string()),
                    false => ApiSignature::Callback {
                        callback_type: signature.to_string(),
                    },
                },
                api_method: first.to_string(),
                ie_list: HEADERS
                    .iter()
                    .map(|(name, kind, answer)| {
                        ie(IeLocation::Header, kind.clone(), name, !answer, *answer)
                    })
                    .collect(),
            });
        } else if let Some(members) = group.and_then(|name| groups.get_mut(name)) {
            let kind = ie_type(first).ok_or_else(bad)?;
            members.extend(words.map(|pointer| (kind.clone(), pointer)));
        } else {
            let list = &mut mappings.last_mut().ok_or_else(bad)?.ie_list;
            let (req, rsp) = match first {
                "req" => (true, false),
                "rsp" => (false, true),
                "both" => (true, true),
                _ => return Err(bad()),
            };
            let mut word = words.next().ok_or_else(bad)?;
            if let Some((root, name)) = word.split_once('@') {
                let members = groups.get(name).ok_or_else(bad)?;
                list.extend(members.iter().map(|(kind, pointer)| {
                    let pointer = format!("{root}{}", pointer.trim_start_matches('-'));
                    ie(IeLocation::Body, kind.clone(), &pointer, req, rsp)
                }));
                continue;
            }
            let part = word == "part";
            if part {
                word = words.next().ok_or_else(bad)?;
            }
            let kind = ie_type(word).ok_or_else(bad)?;
            list.extend(words.map(|name| {
                let (location, name) = match name.as_bytes()[0] {
                    b'-' => (IeLocation::Body, ""),
                    b'/' if part => (IeLocation::MultipartBinary, name),
                    b'/' => (IeLocation::Body, name),
                    b'{' => (IeLocation::UriPath, name),
                    _ => (IeLocation::UriParam, name),
                };
                ie(location, kind.clone(), name, req, rsp)
            }));
        }
    }
    Ok(mappings)
}

/// The IE `name`, in requests, answers or both.
fn ie(ie_loc: IeLocation, ie_type: IeType, name: &str, req: bool, rsp: bool) -> IeInfo {
    IeInfo {
        ie_loc,
        ie_type,
        req_ie: req.then(|| name.to_string()),
        rsp_ie: rsp.then(|| name.to_string()),
        is_modifiable: None,
        is_modifiable_by_ipx: None,
        ancestor_ie: None,
    }
}

/// The policy that this SEPP offers.
pub fn local_protection_policy() -> ProtectionPolicy {
    ProtectionPolicy {
        api_ie_mapping_list: MAPPINGS.clone(),
        data_type_enc_policy: Some(OFFERED.to_vec()),
    }
}

/// The same for a peer SEPP with `--peer-intermediary`: the IEs that the intermediary on
/// the side of this SEPP may change have `isModifiable` (TS 29.573 Table 6.1.5.2.8-1).
pub fn policy_with(own: Option<&Intermediaries>) -> ProtectionPolicy {
    let mut policy = local_protection_policy();
    let list = &mut policy.api_ie_mapping_list;
    for api in own.iter().flat_map(|own| &own.modifiable) {
        let same = |a: &ApiIeMapping| {
            a.api_signature == api.api_signature && a.api_method == api.api_method
        };
        let at = list.iter().position(same).unwrap_or_else(|| {
            list.push(ApiIeMapping {
                ie_list: Vec::new(),
                ..api.clone()
            });
            list.len() - 1
        });
        let ies = &mut list[at].ie_list;
        for ie in &api.ie_list {
            // An IE is in one entry only, so another one gives up this name.
            for other in ies.iter_mut().filter(|other| other.ie_loc == ie.ie_loc) {
                let same = |a: &Option<String>, b: &Option<String>| match (a, b) {
                    (Some(a), Some(b)) if ie.ie_loc == IeLocation::Header => {
                        a.eq_ignore_ascii_case(b)
                    }
                    _ => a.is_some() && a == b,
                };
                if same(&other.req_ie, &ie.req_ie) {
                    other.req_ie = None;
                }
                if same(&other.rsp_ie, &ie.rsp_ie) {
                    other.rsp_ie = None;
                }
            }
            ies.retain(|other| other.req_ie.is_some() || other.rsp_ie.is_some());
            ies.push(ie.clone());
        }
    }
    policy
}

/// The policy that this SEPP selects for the one of the peer: the entries of both,
/// the types that both list, and those of the peer that this SEPP does not know. So
/// an IE of an unknown type is encrypted if the peer asks for it. `isModifiable` is only
/// about the side of the SEPP that sends the policy, so it is not taken over.
pub fn select_protection_policy(
    peer: Option<&ProtectionPolicy>,
    own: Option<&Intermediaries>,
) -> ProtectionPolicy {
    let mut selected = policy_with(own);
    let Some(peer) = peer else {
        return selected;
    };
    let types = peer.data_type_enc_policy.as_deref().unwrap_or_default();
    if let Some(own) = selected.data_type_enc_policy.as_mut() {
        own.retain(|kind| types.contains(kind));
        let mut seen = HashSet::new();
        own.extend(
            types
                .iter()
                .filter(|kind| matches!(kind, IeType::Unknown(_)) && seen.insert(*kind))
                .cloned(),
        );
    }

    let key = |api: &ApiIeMapping| (api.api_signature.clone(), api.api_method.clone());
    let list = &mut selected.api_ie_mapping_list;
    let mut places: HashMap<_, _> = list.iter().enumerate().map(|(n, a)| (key(a), n)).collect();
    let mut known: HashSet<(usize, IeInfo)> = list
        .iter()
        .enumerate()
        .flat_map(|(n, api)| api.ie_list.iter().map(move |ie| (n, without_flags(ie))))
        .collect();
    for api in &peer.api_ie_mapping_list {
        let place = *places.entry(key(api)).or_insert_with(|| {
            list.push(ApiIeMapping {
                ie_list: Vec::new(),
                ..api.clone()
            });
            list.len() - 1
        });
        for ie in &api.ie_list {
            let ie = without_flags(ie);
            if known.insert((place, ie.clone())) {
                list[place].ie_list.push(ie);
            }
        }
    }
    selected
}

/// `ie` without what intermediaries may do with it.
fn without_flags(ie: &IeInfo) -> IeInfo {
    IeInfo {
        is_modifiable: None,
        is_modifiable_by_ipx: None,
        ..ie.clone()
    }
}

/// Whether PRINS may be used with `peer`, whose message has `policy`: it must list
/// the mandatory types, and those that the operator demands of this peer (TS 33.501
/// §13.2.3.6). The error is for the peer; the log line is for the operator.
pub fn check_peer_policy(
    peer: &str,
    policy: Option<&ProtectionPolicy>,
    demanded: &[IeType],
) -> Result<(), String> {
    let names = |types: &[IeType]| {
        let names: Vec<String> = types.iter().map(name_of).collect();
        names.join(", ")
    };
    let Some(policy) = policy else {
        if demanded.is_empty() {
            log::warn!(
                "[{peer}] the peer SEPP sent no protection policy, so nothing says what it \
                 encrypts in PRINS mode"
            );
            return Ok(());
        }
        log::error!(
            "[{peer}] the peer SEPP sent no protection policy, and --peer-encryption demands {}",
            names(demanded)
        );
        return Err("no protection policy, which this SEPP needs".to_string());
    };
    let types = policy.data_type_enc_policy.as_deref().unwrap_or_default();
    let missing = |wanted: &[&[IeType]]| {
        let mut missing: Vec<IeType> = wanted.concat();
        let mut seen = Vec::new();
        missing.retain(|kind| {
            let new = !types.contains(kind) && !seen.contains(kind);
            seen.push(kind.clone());
            new
        });
        missing
    };
    let refused = missing(&[&MANDATORY, demanded]);
    if !refused.is_empty() {
        let refused = names(&refused);
        log::error!(
            "[{peer}] peer offers no encryption of {refused}; an older seppd does this: upgrade \
             both SEPPs"
        );
        return Err(format!("dataTypeEncPolicy without {refused}"));
    }
    let advised = missing(&[&ADVISED]);
    if !advised.is_empty() {
        log::warn!(
            "[{peer}] peer offers no encryption of {}; --peer-encryption can demand it",
            names(&advised)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_types(types: &[IeType]) -> ProtectionPolicy {
        ProtectionPolicy {
            data_type_enc_policy: Some(types.to_vec()),
            ..local_protection_policy()
        }
    }

    /// Every entry has the form of TS 29.573 Tables 6.1.5.2.7-1 to 6.1.5.2.9-1, and
    /// no operation or IE is there twice.
    #[test]
    fn the_offered_policy_has_the_form_of_ts_29_573() {
        let policy = local_protection_policy();
        let mut operations = HashSet::new();
        for api in &policy.api_ie_mapping_list {
            let what = format!("{} {:?}", api.api_method, api.api_signature);
            assert!(operations.insert(what.clone()), "{what} twice");
            assert!(["GET", "PUT", "POST", "PATCH", "DELETE"].contains(&&api.api_method[..]));
            let uri = match &api.api_signature {
                ApiSignature::Uri(uri) => uri.as_str(),
                ApiSignature::Callback { callback_type } => {
                    assert!(callback_type.starts_with('N'), "{what}");
                    ""
                }
            };
            let mut names = HashSet::new();
            for ie in &api.ie_list {
                let what = format!("{what}: {ie:?}");
                assert!(is_offered(&ie.ie_type), "{what}");
                assert!(ie.req_ie.is_some() || ie.rsp_ie.is_some(), "{what}");
                for (name, answer) in [(&ie.req_ie, false), (&ie.rsp_ie, true)] {
                    let Some(name) = name else { continue };
                    assert!(names.insert((ie.ie_loc, name.clone(), answer)), "{what}");
                    assert!(!name.contains(['@', ' ', '*']), "{what}");
                    let valid = match ie.ie_loc {
                        IeLocation::Body => name.is_empty() || name.starts_with('/'),
                        IeLocation::MultipartBinary => {
                            name.starts_with('/') && name.ends_with("/data")
                        }
                        IeLocation::UriPath => uri.contains(name.as_str()) && !answer,
                        IeLocation::UriParam => !name.contains(['/', '{', '=']) && !answer,
                        IeLocation::Header => !name.contains('/'),
                    };
                    assert!(valid, "{what}");
                }
            }
        }

        let sent = serde_json::to_value(&policy).unwrap();
        let create = sent["apiIeMappingList"]
            .as_array()
            .unwrap()
            .iter()
            .find(|api| api["apiSignature"] == "{apiRoot}/nsmf-pdusession/v1/pdu-sessions")
            .unwrap();
        let cell = "/ueLocation/nrLocation/ncgi/nrCellId";
        let wanted = serde_json::json!({ "ieLoc": "BODY", "ieType": "LOCATION", "reqIe": cell });
        let list = create["IeList"].as_array().unwrap();
        assert!(list.contains(&wanted), "{create}");
        let callback = serde_json::json!({ "callbackType": "Nsmf_PDUSession_Update" });
        let list = sent["apiIeMappingList"].as_array().unwrap();
        assert!(list.iter().any(|api| api["apiSignature"] == callback));
        // It fits in the parameter exchange, also next to the policy of a peer.
        let bytes = sent.to_string().len();
        assert!(
            bytes < nextgcore_sbi::server::DEFAULT_MAX_REQUEST_BODY_SIZE / 2,
            "{bytes}"
        );
        assert_eq!(
            serde_json::from_value::<ProtectionPolicy>(sent).unwrap(),
            policy
        );
    }

    /// A value that is not described by its data type has the most sensitive type that
    /// can be in it, and an array that of its elements.
    #[test]
    fn an_open_value_has_the_most_sensitive_type_in_it() {
        let policy = local_protection_policy();
        for (operation, name, kind) in [
            // Any attribute of the data sets, with sorInfo and upuInfo.
            ("Nudm_SDM_Notification", "/notifyItems", IeType::KeyMaterial),
            // Shared data has access and mobility data in it.
            ("/{supi}/am-data", "/sharedDataList", IeType::KeyMaterial),
            // Any query parameter, with tai.
            ("/nf-instances", "complex-query", IeType::Location),
            // Areas and TAIs (TS 29.522, TS 29.534).
            ("/policies", "/vpsUePolGuidance", IeType::Location),
            (
                "Npcf_UEPolicyControl_UpdateNotify",
                "/delivReport",
                IeType::Location,
            ),
            // The areas of a subscription.
            ("/{supi}/am-data", "/forbiddenAreas", IeType::Location),
            (
                "/{supi}/am-data",
                "/serviceAreaRestriction/areas",
                IeType::Location,
            ),
            // Positions, and what the events of an AMF tell of them.
            (
                "/provide-pos-info",
                "/locationEstimate/point/lat",
                IeType::Location,
            ),
            (
                "Namf_Location_onUELocationNotification",
                "/civicAddress/A1",
                IeType::Location,
            ),
            (
                "Nlmf_Location_EventNotify",
                "/velocityEstimate/hSpeed",
                IeType::Location,
            ),
            ("Namf_EventExposure_Notify", "/reportList", IeType::Location),
            // With the security information for the LCS client (TS 23.273).
            ("/provide-pos-info", "/upLocRepInfoAf", IeType::KeyMaterial),
            ("/prose-authentications", "/knrProSe", IeType::KeyMaterial),
            (
                "/prose-authentications",
                "/proSeAuthData",
                IeType::AuthenticationMaterial,
            ),
        ] {
            let kinds: Vec<IeType> = policy
                .api_ie_mapping_list
                .iter()
                .filter(|api| match &api.api_signature {
                    ApiSignature::Uri(uri) => uri.ends_with(operation),
                    ApiSignature::Callback { callback_type } => callback_type == operation,
                })
                .flat_map(|api| &api.ie_list)
                .filter(|ie| [&ie.req_ie, &ie.rsp_ie].contains(&&Some(name.to_string())))
                .map(|ie| ie.ie_type.clone())
                .collect();
            assert!(!kinds.is_empty(), "{operation} {name}");
            assert!(
                kinds.iter().all(|k| *k == kind),
                "{operation} {name}: {kinds:?}"
            );
        }
    }

    /// #2950: a type that the specification does not have is no error, and it is
    /// selected if the peer wants it encrypted, with its entries.
    #[test]
    fn a_type_that_is_not_known_is_encrypted_if_the_peer_asks_for_it() {
        let mut offered = serde_json::to_value(local_protection_policy()).unwrap();
        let types = offered["dataTypeEncPolicy"].as_array_mut().unwrap();
        types.extend(["OF_LATER".into(), "OF_LATER".into()]);
        offered["apiIeMappingList"] = serde_json::json!([{
            "apiSignature": { "callbackType": "Nof_Later_Notify" },
            "apiMethod": "POST",
            "IeList": [{ "ieLoc": "BODY", "ieType": "OF_LATER", "reqIe": "/new" }],
        }]);
        let offered: ProtectionPolicy = serde_json::from_value(offered).unwrap();
        check_peer_policy("sepp.example.com", Some(&offered), &[]).unwrap();
        let selected = select_protection_policy(Some(&offered), None);
        let later = IeType::Unknown("OF_LATER".to_string());
        let types = selected.data_type_enc_policy.unwrap();
        assert_eq!(types.iter().filter(|kind| **kind == later).count(), 1);
        assert_eq!(types.len(), OFFERED.len() + 1);
        assert!(selected
            .api_ie_mapping_list
            .contains(&offered.api_ie_mapping_list[0]));
        assert_eq!(ie_type("OF_LATER"), None, "not for --peer-encryption");
    }

    #[test]
    fn a_line_that_is_not_understood_is_an_error() {
        for text in [
            "GET",
            "  req UEID /a",
            "GET {apiRoot}/x\n  UEID /a",
            "GET {apiRoot}/x\n  req NAME /a",
            "GET {apiRoot}/x\n  req /a@Unknown",
            "@Group\n  NAME /a",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    /// The selected policy has the entries of both SEPPs, each once, and the types
    /// that both list. No entry of the peer takes one of this SEPP away.
    #[test]
    fn the_selected_policy_has_the_entries_of_both() {
        let own = local_protection_policy();
        assert_eq!(select_protection_policy(Some(&own), None), own);
        assert_eq!(select_protection_policy(None, None), own);

        let mut peer = with_types(&[IeType::Location, IeType::Ueid]);
        peer.api_ie_mapping_list.truncate(1);
        let more = IeInfo {
            is_modifiable: Some(true),
            ancestor_ie: Some("/a".to_string()),
            ..ie(
                IeLocation::Body,
                IeType::RecursiveNonLeaf,
                "/a/b/a",
                true,
                false,
            )
        };
        peer.api_ie_mapping_list[0].ie_list = vec![more.clone(), more.clone()];
        let other = ApiIeMapping {
            api_signature: ApiSignature::Uri("{apiRoot}/nchf/v1/x".to_string()),
            api_method: "POST".to_string(),
            ie_list: vec![more.clone()],
        };
        peer.api_ie_mapping_list.push(other.clone());

        let selected = select_protection_policy(Some(&peer), None);
        let mut wanted = own;
        wanted.data_type_enc_policy = Some(vec![IeType::Ueid, IeType::Location]);
        // What intermediaries on the side of the peer may change is not repeated.
        wanted.api_ie_mapping_list[0]
            .ie_list
            .push(without_flags(&more));
        wanted.api_ie_mapping_list.push(ApiIeMapping {
            ie_list: vec![without_flags(&more)],
            ..other
        });
        assert_eq!(selected, wanted);
    }

    /// TS 33.501 §5.9.3.3: without one mandatory type there is no context. The
    /// operator can demand more types of a peer, and then a policy.
    #[test]
    fn a_policy_without_a_mandatory_type_is_refused() {
        for kind in OFFERED {
            let rest: Vec<IeType> = OFFERED.into_iter().filter(|k| *k != kind).collect();
            let policy = with_types(&rest);
            let result = check_peer_policy("sepp.a.example", Some(&policy), &[]);
            assert_eq!(result.is_err(), MANDATORY.contains(&kind), "{kind:?}");
            let demanded =
                check_peer_policy("sepp.a.example", Some(&policy), std::slice::from_ref(&kind));
            assert!(demanded.unwrap_err().ends_with(&name_of(&kind)), "{kind:?}");
        }
        let all = local_protection_policy();
        assert_eq!(check_peer_policy("a", Some(&all), &OFFERED), Ok(()));
        let without_types = ProtectionPolicy {
            data_type_enc_policy: None,
            ..all
        };
        assert!(check_peer_policy("a", Some(&without_types), &[]).is_err());
        assert_eq!(check_peer_policy("a", None, &[]), Ok(()));
        for kind in [IeType::Location, IeType::Other] {
            assert!(check_peer_policy("a", None, &[kind]).is_err());
        }
    }
}
