//! Which requests only the producer that has their resource can answer (#3896).
//!
//! A producer that made a resource keeps it in itself: another one that is not in its NF
//! set does not know it, and "it shall not assume that the resources created in the former
//! service instance are still valid" (TS 23.527 §6.5.3). Its `404` would say that the
//! resource is gone, though the first one still has it.

/// The collections of such resources.
const HELD: [&str; 12] = [
    "app-sessions",
    "chargingdata",
    "dns-contexts",
    "ee-subscriptions",
    "mbs-sessions",
    "pdu-sessions",
    "policies",
    "sdm-subscriptions",
    "sm-contexts",
    "sm-policies",
    "subscriptions",
    "ue-authentications",
];

/// Whether `path` (without its first `/`) is that of one resource in one of [`HELD`], or of
/// something below it. The UDR and the NRF keep theirs in a store that all their instances
/// may share.
pub(crate) fn is_held(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or_default();
    if ["nudr-", "nnrf-"].iter().any(|s| path.starts_with(s)) {
        return false;
    }
    let segments: Vec<&str> = path.split('/').collect();
    (segments.windows(2)).any(|pair| HELD.contains(&pair[0]) && !pair[1].is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resource_is_held_and_its_collection_is_not() {
        for path in [
            "nausf-auth/v1/ue-authentications/1/5g-aka-confirmation",
            "npcf-am-policy-control/v1/policies/1",
            "npcf-ue-policy-control/v1/policies/1/update",
            "npcf-smpolicycontrol/v1/sm-policies/1/delete",
            "npcf-policyauthorization/v1/app-sessions/1/events-subscription",
            "nsmf-pdusession/v1/sm-contexts/1/release?x=y",
            "nchf-convergedcharging/v3/chargingdata/1/update",
            "neasdf-dnscontext/v1/dns-contexts/1",
            "nudm-sdm/v2/imsi-001010000000001/sdm-subscriptions/1",
            "nudm-ee/v1/imsi-001010000000001/ee-subscriptions/1",
            "nmbsmf-mbssession/v1/mbs-sessions/1",
            "namf-evts/v1/subscriptions/1",
        ] {
            assert!(is_held(path), "{path}");
        }
        for path in [
            "npcf-am-policy-control/v1/policies",
            "npcf-am-policy-control/v1/policies/",
            "nsmf-pdusession/v1/sm-contexts?x=/sm-contexts/1",
            "nudm-sdm/v2/imsi-001010000000001/am-data",
            "nudm-uecm/v1/imsi-001010000000001/registrations/amf-3gpp-access",
            "nudr-dr/v2/subscription-data/subs-to-notify/1",
            "nudr-dr/v2/policy-data/subscriptions/1",
            "nnrf-nfm/v1/subscriptions/1",
        ] {
            assert!(!is_held(path), "{path}");
        }
    }
}
