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
        "nudm-ee" => &["NEF", "NWDAF", "SMS_GMSC"],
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
