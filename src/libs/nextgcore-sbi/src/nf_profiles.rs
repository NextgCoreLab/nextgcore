//! #2178: NFProfiles one NF registers and another NF's tests reason about,
//! built once so the two cannot drift (R41 on #2174: nrfd's grant test used a
//! hand-built copy of the NEF's profile).

/// The NF types that consume `nnef-eventexposure` (TS 23.502 §4.15.3.2): the
/// AF; the AMF and the UDM, peers of the monitoring-event exchanges; the SCP
/// that relays. #2160: not the UCMF, which only discovers the NEF.
///
/// #2178: not the NWDAF either. TS 23.288 §6.2.2 lets an NWDAF collect AF
/// data through the NEF (Nnef_EventExposure), but nextgcore's nwdafd has no
/// Nnef consumer path: the only producer service it calls is the AMF's
/// Namf_EventExposure (`/namf-evts/v1/subscriptions`), besides the NRF. Granting
/// it the service would be privilege nothing uses; an NWDAF that does consume
/// it is the change that adds NWDAF here, with its consumer path.
pub const NEF_EVENT_EXPOSURE_CONSUMERS: &[&str] = &["AF", "AMF", "UDM", "SCP"];

/// #2271: the NF types that consume `nnef-ueid`'s UE ID mapping retrieval (TS
/// 29.591 §4.7.1.3.2, `UEIDMappingInfoRetrieval`): the GMLC, and the LMF, which
/// nefd admits as this tree's stand-in for the GMLC (nefd `nnef_ueid`). The
/// service's other operation (`fetch`, for a V-NEF) is not served.
pub const NEF_UEID_CONSUMERS: &[&str] = &["GMLC", "LMF"];

/// The NEF profile's `allowedNfTypes`: the service consumers, plus the UCMF,
/// which discovers the NEF to verify a NEF provisioner's type (#2141) and is
/// granted no NEF service ([`NEF_EVENT_EXPOSURE_CONSUMERS`],
/// [`NEF_UEID_CONSUMERS`]). The UDR discovers it too, to tell it of a data loss
/// ([`crate::data_restoration`], #3999), and uses no service.
pub const NEF_PROFILE_ALLOWED_NF_TYPES: &[&str] =
    &["AF", "AMF", "UDM", "SCP", "UCMF", "GMLC", "LMF", "UDR"];

/// The NEF's NFProfile (TS 29.510 §6.1.6.2.2) as nefd registers it, without
/// its demo-only grants: nfType NEF advertising `nnef-eventexposure` and (#2271)
/// `nnef-ueid`.
pub fn nef(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: crate::types::UriScheme,
) -> serde_json::Value {
    serde_json::json!({
        "nfInstanceId": nf_instance_id,
        "nfType": "NEF",
        "nfStatus": "REGISTERED",
        "ipv4Addresses": [sbi_addr],
        "nfServices": [
            {
                "serviceInstanceId": format!("{nf_instance_id}-nnef-eventexposure"),
                "serviceName": "nnef-eventexposure",
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                "scheme": scheme.as_str(),
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
                // #2160: the NRF grants a service token only to these types; the
                // service's list prevails (TS 29.510 §6.1.6.2.3 NOTE 5).
                "allowedNfTypes": NEF_EVENT_EXPOSURE_CONSUMERS
            },
            {
                // #2271: TS 29.591 §5.6, Nnef_UEId (TS29591_Nnef_UEId.yaml 1.1.1).
                "serviceInstanceId": format!("{nf_instance_id}-nnef-ueid"),
                "serviceName": "nnef-ueid",
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.1.1"}],
                "scheme": scheme.as_str(),
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
                "allowedNfTypes": NEF_UEID_CONSUMERS
            }
        ],
        "allowedNfTypes": NEF_PROFILE_ALLOWED_NF_TYPES,
        "heartBeatTimer": 10
    })
}

/// Keep an operator's narrowed profile-level `allowedNfTypes` narrowing every
/// service (#2570). TS 29.510 Table 6.1.6.2.3-1 NOTE 5: a service's own list
/// prevails over the profile's, so a service that carries one would stay open
/// to types the operator left out. Each service's list becomes its intersection
/// with the profile's (NF types compared ignoring case, order kept).
///
/// A service whose intersection is empty is taken out of the profile: no type
/// may use it, and an empty list would mean "no restriction". A service without
/// a list follows the profile's already, and a profile without one restricts
/// nothing; both are left as they are.
///
/// Returns the names of the services taken out, for the caller to log.
pub fn narrow_services_to_profile(profile: &mut serde_json::Value) -> Vec<String> {
    let types = |v: &serde_json::Value| -> Option<Vec<String>> {
        let list = v.get("allowedNfTypes")?.as_array()?;
        (!list.is_empty()).then(|| {
            list.iter()
                .filter_map(|t| t.as_str().map(str::to_string))
                .collect()
        })
    };
    let Some(allowed) = types(profile) else {
        return Vec::new();
    };
    let mut withheld = Vec::new();
    if let Some(services) = profile.get_mut("nfServices").and_then(|s| s.as_array_mut()) {
        services.retain_mut(|service| {
            let Some(mut own) = types(service) else {
                return true;
            };
            own.retain(|t| allowed.iter().any(|a| a.eq_ignore_ascii_case(t)));
            if own.is_empty() {
                let name = service.get("serviceName").and_then(|n| n.as_str());
                withheld.push(name.unwrap_or_default().to_string());
                return false;
            }
            service["allowedNfTypes"] = serde_json::json!(own);
            true
        });
    }
    withheld
}

/// Let the NWDAF see the NF, but use none of its services (#2699). The NWDAF subscribes
/// to the status of every NF for its NF load analytics (TS 23.288 §6.5), and the NRF
/// tells a subscriber only of the NFs whose `allowedNfTypes` admit its type.
///
/// A service without a list of its own follows the profile's (TS 29.510 Table
/// 6.1.6.2.3-1 NOTE 5), so it first gets the profile's list as it was. A profile
/// without a list, or with an empty one, admits the NWDAF already.
pub fn visible_to_nwdaf(mut profile: serde_json::Value) -> serde_json::Value {
    let listed = |v: &serde_json::Value| -> Option<Vec<serde_json::Value>> {
        let list = v.get("allowedNfTypes")?.as_array()?;
        (!list.is_empty()).then(|| list.clone())
    };
    let Some(mut allowed) = listed(&profile) else {
        return profile;
    };
    if let Some(services) = profile.get_mut("nfServices").and_then(|s| s.as_array_mut()) {
        for service in services.iter_mut().filter(|s| listed(s).is_none()) {
            service["allowedNfTypes"] = serde_json::json!(allowed);
        }
    }
    let nwdaf = crate::types::NfType::Nwdaf.to_str();
    let admits = |t: &serde_json::Value| t.as_str().is_some_and(|t| t.eq_ignore_ascii_case(nwdaf));
    if !allowed.iter().any(admits) {
        allowed.push(serde_json::json!(nwdaf));
        profile["allowedNfTypes"] = serde_json::json!(allowed);
    }
    profile
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn services_are_narrowed_to_the_profile_2570() {
        let services = json!([
            {"serviceName": "both", "allowedNfTypes": ["AF", "amf", "SMF"]},
            {"serviceName": "none-left", "allowedNfTypes": ["LMF"]},
            {"serviceName": "no-list"},
            {"serviceName": "empty-list", "allowedNfTypes": []},
        ]);
        let mut profile = json!({"allowedNfTypes": ["SMF", "AMF"], "nfServices": services});
        assert_eq!(narrow_services_to_profile(&mut profile), ["none-left"]);
        assert_eq!(
            profile["nfServices"],
            json!([
                {"serviceName": "both", "allowedNfTypes": ["amf", "SMF"]},
                {"serviceName": "no-list"},
                {"serviceName": "empty-list", "allowedNfTypes": []},
            ])
        );
        // No profile-level restriction: nothing changes.
        for list in [json!([]), serde_json::Value::Null] {
            let before = json!({"allowedNfTypes": list, "nfServices": services});
            let mut after = before.clone();
            assert!(narrow_services_to_profile(&mut after).is_empty());
            assert_eq!(after, before);
        }
    }

    /// The NEF's profile list covers every service's, so narrowing is a no-op.
    #[test]
    fn a_covering_profile_list_changes_nothing_2570() {
        let before = nef("n", "10.0.0.9", 7817, crate::types::UriScheme::Http);
        let mut after = before.clone();
        assert!(narrow_services_to_profile(&mut after).is_empty());
        assert_eq!(after, before);
    }

    #[test]
    fn the_nwdaf_sees_the_nf_and_no_service_opens_to_it() {
        let shown = visible_to_nwdaf(json!({
            "allowedNfTypes": ["SMF", "AMF"],
            "nfServices": [
                {"serviceName": "own", "allowedNfTypes": ["AMF"]},
                {"serviceName": "no-list"},
                {"serviceName": "empty-list", "allowedNfTypes": []},
            ],
        }));
        assert_eq!(
            shown,
            json!({
                "allowedNfTypes": ["SMF", "AMF", "NWDAF"],
                "nfServices": [
                    {"serviceName": "own", "allowedNfTypes": ["AMF"]},
                    {"serviceName": "no-list", "allowedNfTypes": ["SMF", "AMF"]},
                    {"serviceName": "empty-list", "allowedNfTypes": ["SMF", "AMF"]},
                ],
            })
        );
        assert_eq!(visible_to_nwdaf(shown.clone()), shown, "once is enough");
        for open in [
            json!({"nfServices": [{"serviceName": "a"}]}),
            json!({"allowedNfTypes": []}),
        ] {
            assert_eq!(visible_to_nwdaf(open.clone()), open);
        }
    }
}
