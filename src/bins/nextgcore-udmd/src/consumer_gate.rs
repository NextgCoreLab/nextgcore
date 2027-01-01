//! #1866: which NF types may consume a Nudm service, enforced at the producer.
//!
//! Nudm_UEAU hands out the AKA material (`xresStar`, `kausf`): whoever holds
//! KAUSF derives KSEAF and KAMF. TS 29.503 §5.4.2.2.2 names the AUSF as the one
//! consumer of the service, and TS 33.501 §13.4.1.1 has the producer authorize the
//! consumer. Two layers do that here:
//!
//! 1. **The NRF's grant.** The NFProfile lists `allowedNfTypes: ["AUSF"]` on the
//!    `nudm-ueau` NFService (TS 29.510 Table 6.1.6.2.3-1), so the NRF refuses an
//!    `nudm-ueau` access token to any other NF type (`unauthorized_client`). An
//!    access token has no consumer-type claim (TS 29.510 `AccessTokenClaims`), so
//!    its verified `nudm-ueau` scope is the type proof whenever the direct peer is
//!    not the consumer itself.
//! 2. **The producer's gate**, before the handler: #2082 moved it onto the
//!    shared `nextgcore_sbi::owner_binding::nf_type_refusal` (CONVENTIONS: the
//!    caller's identity and NF type come from the verified-identity helpers). A
//!    typed certificate must name AUSF (RFC 9310 NFTypes, TS 33.310 §6.1.3c.3);
//!    a token, alone or through an SCP (TS 33.501 §13.3), must belong to an
//!    instance the NRF lists as an AUSF; under production a certificate without
//!    NF types, or a relay's, alone is refused. Anything else is refused `403`
//!    before any data is read.
//!
//! Nudm_UECM has one gate per registration ([`registration_refusal`]): each kind is
//! written by the NF type it is about, and names the NF that writes it
//! ([`not_the_registering_nf`]). That NF, or one of its NF set, changes or ends it
//! ([`not_its_registration`]). The reads keep the consumers of the whole service.

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::types::NfType;

/// TS 29.503 §5.4.2.2.2, §5.4.2.3.2, §5.4.2.3.3: every Nudm_UEAU operation this
/// UDM serves (GenerateAuthData, ConfirmAuth, DeleteAuth) is consumed by the
/// AUSF. GetHssAv (HSS) and GetProseAv / GetGbaAv are not routed here.
pub const UEAU_CONSUMER_NF_TYPES: &[&str] = &["AUSF"];

/// The NF types that may use the Nudm service `name`, registered as its
/// `allowedNfTypes` (TS 29.510 Table 6.1.6.2.3-1): the consumers of TS 23.502 Table
/// 5.2.3.1-1 and, for the operations that TS 29.503 defines for them, the HSS
/// (#2772) and the DCCF, which reads the user consent (§5.2.2.2.24, #3355). Nobody for
/// another name.
pub fn service_consumers(name: &str) -> &'static [&'static str] {
    match name {
        "nudm-ueau" => UEAU_CONSUMER_NF_TYPES,
        "nudm-sdm" => &[
            "AMF", "SMF", "SMSF", "NEF", "5G_DDNMF", "TSCTSF", "NWDAF", "DCCF", "LMF", "GMLC",
            "EIF",
        ],
        "nudm-uecm" => &[
            "AMF", "SMF", "SMSF", "NEF", "GMLC", "NWDAF", "TSCTSF", "EIF", "SMS_GMSC", "HSS",
        ],
        "nudm-ee" => &["NEF", "NWDAF", "SMS_GMSC", "SMSF"],
        "nudm-pp" => &["NEF", "AMF"],
        "nudm-mt" => &["HSS"],
        _ => &[],
    }
}

/// The NF types that may see the UDM, registered as the profile's `allowedNfTypes`:
/// the consumers of every service, the SCP that finds the UDM for them, and the UDR,
/// which looks the UDM up to know that a caller is one (#2123).
pub fn profile_consumers() -> Vec<String> {
    let mut all: Vec<&str> = Vec::new();
    let services = crate::sbi_path::UDM_ADVERTISED_SERVICES;
    let consumers = services
        .iter()
        .flat_map(|(name, ..)| service_consumers(name));
    for nf_type in consumers.chain(&["SCP", "UDR"]) {
        if !all.contains(nf_type) {
            all.push(nf_type);
        }
    }
    all.into_iter().map(str::to_string).collect()
}

/// The 403 for a caller that is no verified `nf_type`, which alone writes the registration
/// `what` (TS 23.502 Table 5.2.3.1-1), or `None` to go on. The rule is
/// [`owner_binding::nf_type_refusal`]'s, but for a caller of another PLMN: the NRF here
/// has no profile of it, so its inter-PLMN token decides. An HSS is of this PLMN.
pub async fn registration_refusal(
    request: &SbiRequest,
    nf_type: NfType,
    what: &str,
) -> Option<SbiResponse> {
    if nf_type != NfType::Hss && is_of_another_plmn(request) {
        return None;
    }
    owner_binding::nf_type_refusal(request, nf_type, what).await
}

/// Whether the home SEPP relays `request` for an NF of another PLMN: the verified token has
/// `consumerPlmnId` and `producerPlmnId`, and they differ (TS 33.501 §13.4.1.2, TS 29.510
/// `AccessTokenClaims`). The NRF gave it to a consumer of this service.
fn is_of_another_plmn(request: &SbiRequest) -> bool {
    let types = &request.peer_cert_nf_types;
    let by_sepp = !types.is_empty() && types.iter().all(|t| t.eq_ignore_ascii_case("SEPP"));
    let verified = request.oauth2_subject.as_deref();
    if !by_sepp || verified.is_none_or(|sub| sub.trim().is_empty()) {
        return false;
    }
    let claims = || {
        let token = request.http.get_header("Authorization")?;
        let token = token.split_once(' ')?.1.trim();
        let (_, claims, _) = nextgcore_sbi::oauth::decode_jwt_parts(token).ok()?;
        serde_json::from_slice::<serde_json::Value>(&claims).ok()
    };
    let Some(claims) = claims() else {
        return false;
    };
    let plmn = |claim: &str| {
        let part = |name: &str| claims[claim][name].as_str().filter(|v| !v.is_empty());
        Some((part("mcc")?, part("mnc")?))
    };
    let (consumer, producer) = (plmn("consumerPlmnId"), plmn("producerPlmnId"));
    consumer.is_some() && producer.is_some() && consumer != producer
}

/// The 403 when `member` of the registration `body` names another NF instance than the
/// verified caller, or `None` to go on. A body without it is for its validation. A caller
/// without an identity gets here under the dev profile only.
pub fn not_the_registering_nf(
    request: &SbiRequest,
    body: &serde_json::Value,
    member: &str,
    what: &str,
) -> Option<SbiResponse> {
    let caller = match owner_binding::owner_for_new_resource(request, what) {
        Ok(caller) => caller?,
        Err(refused) => return Some(*refused),
    };
    let named = body.get(member)?.as_str()?;
    if owner_binding::same_nf_instance_id(named, &caller) {
        return None;
    }
    log::debug!("{what} refused: {member} {named} is not the requester ({caller})");
    Some(nextgcore_sbi::server::send_forbidden(
        &format!("{what}: {member} is not the NF instance of the requester"),
        None,
    ))
}

/// The 403 when the registration `stored` is of another NF than the verified caller, or
/// `None` to go on. An NF of the same NF set may take over for the registered one: the
/// registration or the NRF says which sets that one is in, and the NRF which ones the caller
/// is in. For a caller of another PLMN there is its instance ID only.
///
/// A caller without an identity gets here under the dev profile only. What an SMF says of
/// itself in the query counts then (TS 29.503 Table 6.2.3.5.2.2-1).
pub async fn not_its_registration(
    request: &SbiRequest,
    stored: &serde_json::Value,
    nf_type: NfType,
    what: &str,
) -> Option<SbiResponse> {
    let (id_member, set_member) = match nf_type {
        NfType::Amf => ("amfInstanceId", ""),
        NfType::Smf => ("smfInstanceId", "smfSetId"),
        _ => ("smsfInstanceId", "smsfSetId"),
    };
    let registered = stored[id_member].as_str().unwrap_or_default();
    let set = match nf_type {
        NfType::Amf => crate::sbi_path::amf_set_of(&stored["guami"]),
        _ => stored[set_member].as_str().map(str::to_string),
    };
    let its_own = match owner_binding::owner_for_new_resource(request, what) {
        Err(refused) => return Some(*refused),
        Ok(Some(caller)) => {
            owner_binding::same_nf_instance_id(registered, &caller)
                || (!is_of_another_plmn(request)
                    && Box::pin(in_the_set_of(nf_type, &caller, registered, set)).await)
        }
        Ok(None) => {
            let said = |name: &str| request.http.get_param(name);
            match (said("smf-set-id"), set, said("smf-instance-id")) {
                (Some(said), Some(set), _) => same_nf_set(said, &set),
                (_, _, Some(said)) => owner_binding::same_nf_instance_id(registered, said),
                _ => true,
            }
        }
    };
    if its_own {
        return None;
    }
    log::debug!("{what} refused: it is of the NF instance {registered}");
    Some(nextgcore_sbi::server::send_forbidden(
        &format!("{what}: another NF instance is registered"),
        None,
    ))
}

/// Whether the NRF lists `caller` in an NF set of the `registered` instance: in `set`, which
/// its registration names, else in one that the NRF lists that instance in.
async fn in_the_set_of(
    nf_type: NfType,
    caller: &str,
    registered: &str,
    set: Option<String>,
) -> bool {
    let of_caller = crate::sbi_path::nf_sets_at_nrf(nf_type, caller).await;
    if of_caller.is_empty() {
        return false;
    }
    let of_registered = match set {
        Some(set) => vec![set],
        None => crate::sbi_path::nf_sets_at_nrf(nf_type, registered).await,
    };
    of_caller
        .iter()
        .any(|a| of_registered.iter().any(|b| same_nf_set(a, b)))
}

/// Whether the SMFs of the registrations `old` and `new` are in one SMF set. A registration
/// that does not name its set is looked up at the NRF.
pub(crate) async fn in_one_smf_set(old: &serde_json::Value, new: &serde_json::Value) -> bool {
    let sets = async |doc: &serde_json::Value| match doc["smfSetId"].as_str() {
        Some(set) => vec![set.to_string()],
        None => {
            let id = doc["smfInstanceId"].as_str().unwrap_or_default();
            Box::pin(crate::sbi_path::nf_sets_at_nrf(NfType::Smf, id)).await
        }
    };
    let of_new = sets(new).await;
    if of_new.is_empty() {
        return false;
    }
    let of_old = sets(old).await;
    of_new
        .iter()
        .any(|a| of_old.iter().any(|b| same_nf_set(a, b)))
}

/// Whether two NF Set IDs are the same one: without case, and with the former spelling of an
/// AMF Set, `set<Set>.region<Region>` (TS 23.003 §28.12).
fn same_nf_set(a: &str, b: &str) -> bool {
    let id = |set: &str| {
        let set = set.trim().to_ascii_lowercase();
        set.replacen(".region", "-region", 1)
    };
    !a.trim().is_empty() && id(a) == id(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_service_names_its_consumers_2772() {
        for (name, ..) in crate::sbi_path::UDM_ADVERTISED_SERVICES {
            let consumers = service_consumers(name);
            assert!(
                !consumers.is_empty(),
                "{name}: an empty list admits everybody"
            );
            for nf_type in consumers {
                assert!(profile_consumers().iter().any(|t| t == nf_type));
            }
            assert_eq!(consumers.contains(&"AUSF"), name == "nudm-ueau", "{name}");
        }
        assert_eq!(service_consumers("nudm-ueau"), ["AUSF"]);
        // TS 29.503 §5.2.2.2.24: the consumers of the user consent (#3355).
        for nf_type in ["NWDAF", "DCCF", "NEF", "LMF", "EIF"] {
            assert!(service_consumers("nudm-sdm").contains(&nf_type));
        }
        assert!(!service_consumers("nudm-uecm").contains(&"DCCF"));
        assert_eq!(service_consumers("nudm-other"), [""; 0]);
    }

    #[test]
    fn nf_set_ids_are_compared_as_ts_23_003_says() {
        let amf = "set001-region48.amfset.5gc.mnc012.mcc345";
        for (a, b, same) in [
            (amf, "SET001.Region48.amfset.5gc.mnc012.mcc345", true),
            (amf, "set001-region49.amfset.5gc.mnc012.mcc345", false),
            (
                "setx.smfset.5gc.mnc012.mcc345",
                "setX.smfset.5gc.mnc012.mcc345",
                true,
            ),
            (
                "setx.smfset.5gc.mnc012.mcc345",
                "setx.pcfset.5gc.mnc012.mcc345",
                false,
            ),
            ("", "", false),
            (" ", "", false),
        ] {
            assert_eq!(same_nf_set(a, b), same, "{a} {b}");
        }
        // The example of TS 23.003 §28.12, and an SNPN.
        let guami = |id: &str, plmn| serde_json::json!({"plmnId": plmn, "amfId": id});
        let plmn = serde_json::json!({"mcc": "345", "mnc": "12"});
        let set_of = |g: &serde_json::Value| crate::sbi_path::amf_set_of(g);
        assert_eq!(set_of(&guami("480043", plmn.clone())).as_deref(), Some(amf));
        let snpn = serde_json::json!({"mcc": "345", "mnc": "012", "nid": "000007ed9d5"});
        assert_eq!(
            set_of(&guami("480040", snpn)).as_deref(),
            Some("set001-region48.amfset.5gc.nid000007ed9d5.mnc012.mcc345")
        );
        for bad in ["4800", "48004x", "", "00480040"] {
            assert_eq!(set_of(&guami(bad, plmn.clone())), None, "{bad}");
        }
        assert_eq!(set_of(&serde_json::Value::Null), None);
    }

    /// The shipped file names the default, so that it can be edited from there.
    #[test]
    fn the_shipped_list_is_the_default_2772() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../docker/rust/configs/5gc/udm.yaml"
        );
        let file = std::fs::read_to_string(path).expect("udm.yaml");
        let file: serde_yaml::Value = serde_yaml::from_str(&file).expect("YAML");
        let listed = &file["udm"]["sbi"]["nrf_profile"]["allowed_nf_types"];
        let listed: Vec<String> = serde_yaml::from_value(listed.clone()).expect("a list");
        assert_eq!(listed, profile_consumers());
    }
}
