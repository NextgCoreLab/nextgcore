//! What an access token says of its issuer and of the producer that it is for: the claims
//! `iss`, `producerSnssaiList`, `producerNsiList`, `producerNfSetId` and
//! `producerNfServiceSetId` (TS 33.501 §13.4.1.1.2, TS 29.510 §6.3.5.2.4, #2913).
//!
//! The producer compares them with the NFProfile that it registered.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::oauth::AccessTokenClaims;

/// The NRFs that may issue access tokens to this NF, by their NF instance IDs with commas
/// between them. Not set: the keys of the NRF alone say who issued a token.
pub const TOKEN_ISSUERS_ENV: &str = "NEXTGCORE_SBI_TOKEN_ISSUERS";

/// The claims about the producer. Without one of them there is nothing to compare.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProducerClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_snssai_list: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_nsi_list: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_nf_set_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_nf_service_set_id: Option<String>,
}

/// A claim that does not fit this NF, and why.
pub(crate) type Mismatch = (&'static str, String);

/// Whether an NRF that may do so issued the token.
pub(crate) fn check_issuer(claims: &AccessTokenClaims) -> Result<(), Mismatch> {
    static ISSUERS: OnceLock<Vec<String>> = OnceLock::new();
    let issuers = ISSUERS.get_or_init(|| {
        let issuers = issuers_of(&std::env::var(TOKEN_ISSUERS_ENV).unwrap_or_default());
        if !issuers.is_empty() {
            log::info!("access tokens are accepted from the NRFs {issuers:?} only");
        }
        issuers
    });
    is_issuer(issuers, &claims.iss)
}

fn issuers_of(setting: &str) -> Vec<String> {
    let ids = setting.split(',').map(str::trim);
    ids.filter(|id| !id.is_empty()).map(String::from).collect()
}

fn is_issuer(issuers: &[String], iss: &str) -> Result<(), Mismatch> {
    if issuers.is_empty() || issuers.iter().any(|id| id.eq_ignore_ascii_case(iss)) {
        return Ok(());
    }
    Err((
        "iss",
        "the access token was not issued by an NRF of this NF".to_string(),
    ))
}

/// Whether the token is for a producer like this one, for `service`. `for_this_instance`: its
/// audience names this very NF.
pub(crate) fn check(
    claims: &AccessTokenClaims,
    service: Option<&str>,
    for_this_instance: bool,
) -> Result<(), Mismatch> {
    crate::heartbeat::with_registered_profile(|profile| match profile {
        Some(profile) => check_with(&claims.producer, profile, service),
        // The NRF took the claims from the profile of this NF, which is not registered since
        // its start.
        None if for_this_instance => Ok(()),
        None => check_with(&claims.producer, &Value::Null, service),
    })
}

/// TS 29.510 Table 6.1.6.2.2-1: an NF without slices or NSIs in its profile serves any, and one
/// without an NF set is in none.
fn check_with(
    claims: &ProducerClaims,
    profile: &Value,
    service: Option<&str>,
) -> Result<(), Mismatch> {
    let mismatch = |claim, what: &str| {
        Err((
            claim,
            format!("the access token is for producers {what}, and this NF is none of them"),
        ))
    };
    if let (Some(wanted), Some(served)) = (&claims.producer_snssai_list, slices(profile)) {
        let overlap = |a: &Slice, b: &Slice| {
            a.sst == b.sst
                && a.sds
                    .iter()
                    .any(|a| b.sds.iter().any(|b| a.0 <= b.1 && b.0 <= a.1))
        };
        let wanted: Vec<Slice> = wanted.iter().filter_map(Slice::of).collect();
        if !served.iter().any(|s| wanted.iter().any(|w| overlap(s, w))) {
            return mismatch("producerSnssaiList", "of certain slices");
        }
    }
    let texts = |list: &Value| -> Vec<String> {
        let list = list.as_array().into_iter().flatten();
        list.filter_map(|id| id.as_str().map(String::from))
            .collect()
    };
    let nsis = texts(&profile["nsiList"]);
    if let Some(wanted) = claims
        .producer_nsi_list
        .as_ref()
        .filter(|_| !nsis.is_empty())
    {
        if !wanted.iter().any(|nsi| nsis.contains(nsi)) {
            return mismatch("producerNsiList", "of certain network slice instances");
        }
    }
    let is_in = |sets: &Value, set: &String| {
        let sets = texts(sets);
        sets.iter().any(|own| own.eq_ignore_ascii_case(set))
    };
    if let Some(set) = &claims.producer_nf_set_id {
        if !is_in(&profile["nfSetIdList"], set) {
            return mismatch("producerNfSetId", "of an NF set");
        }
    }
    if let Some(set) = &claims.producer_nf_service_set_id {
        let services = crate::service_list::services_of(profile);
        if !services.iter().any(|s| {
            service.is_none_or(|name| s["serviceName"] == name)
                && is_in(&s["nfServiceSetIdList"], set)
        }) {
            return mismatch("producerNfServiceSetId", "of an NF service set");
        }
    }
    Ok(())
}

/// An S-NSSAI, or an ExtSnssai (TS 29.571 §5.4.4.62), with the first and last SD of each range.
/// No SD is the reserved FFFFFF (TS 23.003 §28.4.2).
struct Slice {
    sst: u64,
    sds: Vec<(u32, u32)>,
}

impl Slice {
    fn of(value: &Value) -> Option<Self> {
        const NO_SD: u32 = 0xff_ffff;
        let sd = |value: &Value| u32::from_str_radix(value.as_str()?, 16).ok();
        let ranges = value["sdRanges"].as_array().into_iter().flatten();
        let mut sds: Vec<_> = ranges
            .filter_map(|range| Some((sd(&range["start"])?, sd(&range["end"])?)))
            .collect();
        match &value["sd"] {
            _ if value["wildcardSd"] == true => sds = vec![(0, NO_SD)],
            Value::Null if sds.is_empty() => sds.push((NO_SD, NO_SD)),
            own => sds.extend(sd(own).map(|sd| (sd, sd))),
        }
        Some(Self {
            sst: value["sst"].as_u64()?,
            sds,
        })
    }
}

/// The slices that an NF with this profile serves; `None` for any.
fn slices(profile: &Value) -> Option<Vec<Slice>> {
    let of = |list: &Value| -> Option<Vec<Slice>> {
        let list = list.as_array().filter(|list| !list.is_empty())?;
        Some(list.iter().filter_map(Slice::of).collect())
    };
    let per_plmn = profile["perPlmnSnssaiList"].as_array();
    match per_plmn.filter(|list| !list.is_empty()) {
        Some(plmns) => {
            let lists = plmns.iter().filter_map(|plmn| of(&plmn["sNssaiList"]));
            Some(lists.flatten().collect())
        }
        None => of(&profile["sNssais"]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The claim that does not fit, of a token with `claims` at an NF with `profile`.
    fn mismatch(claims: Value, profile: &Value) -> Option<&'static str> {
        let claims: ProducerClaims = serde_json::from_value(claims).expect("claims");
        check_with(&claims, profile, Some("nudm-sdm"))
            .err()
            .map(|(claim, _)| claim)
    }

    #[test]
    fn one_slice_of_the_token_is_served_2913() {
        let own = json!([{"sst": 1, "sd": "00000a"}, {"sst": 2}]);
        let profile = json!({ "sNssais": own });
        for (list, fits) in [
            (json!([{"sst": 1, "sd": "00000A"}]), true),
            (json!([{"sst": 3}, {"sst": 2}]), true),
            (json!([{"sst": 2, "sd": "FFFFFF"}]), true),
            (json!([{"sst": 1}]), false),
            (json!([{"sst": 1, "sd": "00000B"}]), false),
            (json!([{"sst": 2, "sd": "00000A"}, {"sst": 3}]), false),
            (
                json!([{"sst": 2, "sd": "000001", "wildcardSd": true}]),
                true,
            ),
            (
                json!([{"sst": 1, "sdRanges": [{"start": "000001", "end": "000010"}]}]),
                true,
            ),
            (
                json!([{"sst": 1, "sdRanges": [{"start": "00000B", "end": "000010"}]}]),
                false,
            ),
            (json!([{"sst": 1, "sd": "no"}, {"sd": "00000A"}, 1]), false),
            (json!([]), false),
        ] {
            let expected = (!fits).then_some("producerSnssaiList");
            assert_eq!(
                mismatch(json!({ "producerSnssaiList": list }), &profile),
                expected,
                "{list}"
            );
        }
    }

    #[test]
    fn the_slices_are_those_of_the_profile_2913() {
        let of_plmns = |slices: Value| {
            json!({"sNssais": [{"sst": 9}],
                "perPlmnSnssaiList": [{"sNssaiList": [{"sst": 8}]}, {"sNssaiList": slices}]})
        };
        for (profile, fits) in [
            // It serves any.
            (json!({}), true),
            (json!({"sNssais": [], "perPlmnSnssaiList": []}), true),
            (
                json!({"sNssais": [{"sst": 1, "sd": "ffffff", "wildcardSd": true}]}),
                true,
            ),
            (
                json!({"sNssais": [{"sst": 1, "sdRanges": [
                    {"start": "000000", "end": "000001"}, {"start": "000005", "end": "000006"}
                ]}]}),
                true,
            ),
            (
                json!({"sNssais": [{"sst": 1, "sdRanges": [{"start": "000006", "end": "000007"}]}]}),
                false,
            ),
            // Instead of `sNssais`.
            (of_plmns(json!([{"sst": 1, "sd": "000005"}])), true),
            (of_plmns(json!([{"sst": 1}])), false),
        ] {
            let claims = json!({"producerSnssaiList": [{"sst": 1, "sd": "000005"}]});
            let expected = (!fits).then_some("producerSnssaiList");
            assert_eq!(mismatch(claims, &profile), expected, "{profile}");
        }
        let nine = json!({"producerSnssaiList": [{"sst": 9}]});
        assert!(mismatch(nine, &of_plmns(json!([]))).is_some());
    }

    #[test]
    fn the_nsi_and_the_sets_are_those_of_this_nf_2913() {
        let nsi = |ids: &[&str]| json!({ "producerNsiList": ids });
        let own = json!({"nsiList": ["a", "b"]});
        assert_eq!(mismatch(nsi(&["x", "b"]), &own), None);
        assert_eq!(mismatch(nsi(&["x"]), &json!({})), None, "it serves any");
        assert_eq!(mismatch(nsi(&["x"]), &own), Some("producerNsiList"));

        let set = || json!({"producerNfSetId": "set1.udmset.5gc.mnc001.mcc001"});
        let sets = |ids: &[&str]| json!({ "nfSetIdList": ids });
        let mine = sets(&["set2.x", "Set1.udmset.5gc.mnc001.mcc001"]);
        assert_eq!(mismatch(set(), &mine), None);
        for profile in [sets(&["set2.x"]), json!({})] {
            assert_eq!(mismatch(set(), &profile), Some("producerNfSetId"));
        }

        let claim = || json!({"producerNfServiceSetId": "set1.s"});
        let services = |name: &str, set: &str| {
            json!({"nfServices": [{"serviceName": "nudm-ueau"},
                {"serviceName": name, "nfServiceSetIdList": [set]}]})
        };
        assert_eq!(mismatch(claim(), &services("nudm-sdm", "Set1.s")), None);
        for profile in [
            services("nudm-sdm", "set2.s"),
            services("nudm-uecm", "set1.s"),
            json!({}),
        ] {
            let expected = Some("producerNfServiceSetId");
            assert_eq!(mismatch(claim(), &profile), expected, "{profile}");
        }
        assert_eq!(mismatch(json!({"consumerPlmnId": {}}), &json!({})), None);
    }

    /// The claims are read from a token, and one of another type is no token (TS 29.510).
    #[test]
    fn the_claims_are_part_of_the_token_2913() {
        let token = |more: Value| {
            let mut claims = json!({"iss": "n", "sub": "c", "aud": "UDM", "scope": "s", "exp": 1});
            let more = more.as_object().expect("claims").clone();
            claims.as_object_mut().expect("claims").extend(more);
            serde_json::from_value::<AccessTokenClaims>(claims)
        };
        let plain = token(json!({})).expect("a token");
        assert_eq!(plain.producer, ProducerClaims::default());
        assert_eq!(
            serde_json::to_value(plain)
                .unwrap()
                .as_object()
                .unwrap()
                .len(),
            5
        );
        let set = token(json!({"producerNfSetId": "s"})).expect("a token");
        assert_eq!(set.producer.producer_nf_set_id.as_deref(), Some("s"));
        for wrong in [
            json!({"producerSnssaiList": {"sst": 1}}),
            json!({"producerNsiList": "a"}),
            json!({"producerNfSetId": ["a"]}),
        ] {
            assert!(token(wrong.clone()).is_err(), "{wrong}");
        }
    }

    #[test]
    fn the_issuers_are_a_list_2913() {
        assert!(issuers_of("").is_empty() && issuers_of(" , ").is_empty());
        let two = issuers_of(" a1, B2,");
        assert_eq!(two, ["a1", "B2"]);
        for (iss, accepted) in [("A1", true), ("b2", true), ("a", false), ("", false)] {
            let refused = is_issuer(&two, iss).err().map(|(claim, _)| claim);
            assert_eq!(refused, (!accepted).then_some("iss"), "{iss}");
            assert!(is_issuer(&[], iss).is_ok());
        }
    }
}
