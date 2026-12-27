//! #3020: the features of the T8 APIs this NEF supports, one constant per API, and
//! what an AF's body is granted (TS 29.122 §5.2.7, TS 29.500 §6.6.2).

use serde_json::{json, Value};

/// MonitoringEvent (TS 29.122 §5.3.4), as a bitmask with feature 1 in the lowest bit
/// (TS 29.571 `SupportedFeatures`): Loss_of_connectivity_notification (1),
/// Ue-reachability_notification (2), Location_notification (3) and enNB1 (31), whose
/// only effect in this API is `LocationInfo.userLocation`. Not
/// Subscription_modification (11) and Subscription_Patch (28): the individual
/// subscription has no PUT and no PATCH.
pub(crate) const MONITORING_EVENT: u64 = 0b111 | EN_NB1;
pub(crate) const EN_NB1: u64 = 1 << 30;

/// UserConsentRevocation (27) of MonitoringEvent, supported while `nef.user_consent.required`
/// is set (#3600), with its member `revocationNotifUri`.
pub(crate) const USER_CONSENT_REVOCATION: u64 = 1 << 26;

/// The feature of each served event (TS 29.122 Table 5.3.2.4.3-1). A location report is
/// also an event of eLCS (18).
const EVENT_FEATURES: &[(&str, u64)] = &[
    ("LOSS_OF_CONNECTIVITY", 1),
    ("UE_REACHABILITY", 1 << 1),
    ("LOCATION_REPORTING", 1 << 2 | 1 << 17),
];

/// Whether the AF of `body` has the feature of the served event `monitoring_type`
/// (#3021, TS 29.122 §4.4.2.2.1). One that sends no `supportedFeatures`, which is
/// optional, has said nothing about it and is not refused.
pub(crate) fn has_event_feature(body: &Value, monitoring_type: &str) -> Result<bool, String> {
    let event = EVENT_FEATURES.iter().find(|(t, _)| *t == monitoring_type);
    let wanted = event.map_or(0, |(_, features)| *features);
    Ok(common(body, wanted)?.is_none_or(|had| had != 0))
}

/// DeviceTriggering (TS 29.122 §5.7.4): PatchUpdate (3).
pub(crate) const DEVICE_TRIGGERING: u64 = 0b100;

/// AsSessionWithQoS (TS 29.122 §5.14.4): enNB (11), the events of the AF's choice and the
/// queries of the collection, and ExtErrors (21).
pub(crate) const AS_SESSION_WITH_QOS: u64 = 1 << 10 | 1 << 20;

/// The `MonitoringEventSubscription` members (TS 29.122 Table 5.3.2.1.2-1) that
/// apply only with features outside [`MONITORING_EVENT`].
const UNSERVED_MONITORING: &[&str] = &[
    "addExtGroupId",
    "addedExternalIds",
    "addedMsisdns",
    "addnMonEventReports",
    "addnMonTypes",
    "afServiceId",
    "apiNames",
    "appIds",
    "appRankingInd",
    "associationType",
    "codeWord",
    "dddStati",
    "dddTraDescriptors",
    "dnn",
    "enePerBitInd",
    "energyCatInd",
    "enrgRepThres",
    "excludedExternalIds",
    "excludedMsisdns",
    "flowDescs",
    "immediateRep",
    "ipDomain",
    "ldrType",
    "linearDistance",
    "locQoS",
    "locTimeWindow",
    "locationArea",
    "locationArea5G",
    "maxAgeOfLocEst",
    "maxRptExpireIntvl",
    "nsRepFormat",
    "plmnIndication",
    "relatedUes",
    "repPeriodThres",
    "repTimeWin",
    "reportingLocEstInd",
    "reqRangSlRes",
    "requestTestNotification",
    "revocationNotifUri",
    "samplingInterval",
    "sesEstInd",
    "snssai",
    "subType",
    "supportedGADShapes",
    "svcId",
    "tgtNsThreshold",
    "uavPolicy",
    "ueIpAddr",
    "ueMacAddr",
    "upLocRepAddrAf",
    "upLocRepIndAf",
    "velocityRequested",
    "websockNotifConfig",
];

/// The same for `DeviceTriggering` (TS 29.122 Table 5.7.2.1.2-1): the test
/// notification and the notification over a WebSocket.
const UNSERVED_TRIGGERING: &[&str] = &["requestTestNotification", "websockNotifConfig"];

/// The same for `AsSessionWithQoSSubscription` (TS 29.122 Table 5.14.2.1.2-1).
const UNSERVED_QOS: &[&str] = &[
    "altQoSReferences",
    "altQosReqs",
    "avlBitRateMon",
    "avrgWndw",
    "datBurstSizeInd",
    "directNotifInd",
    "disUeNotif",
    "enEthFlowInfo",
    "energyInd",
    "ethFlowInfo",
    "expTranInd",
    "extGroupId",
    "exterAppId",
    "gpsi",
    "l4sInd",
    "listUeAddrs",
    "listUeConsDtRt",
    "macAddr",
    "multiModDatFlows",
    "multiModalId",
    "onPathN6SigInfo",
    "pdb",
    "pduSetQosDl",
    "pduSetQosUl",
    "pdvMon",
    "periodDl",
    "periodUl",
    "protoDescDl",
    "protoDescUl",
    "psi",
    "qosDuration",
    "qosInactInt",
    "qosMonCapRepoTypes",
    "qosMonConReq",
    "qosMonDatRate",
    "qosMonInfo",
    "rTLatencyInd",
    "requestTestNotification",
    "sconeMarkInd",
    "servAuthInfo",
    "tempInValidity",
    "timetoNextBurstInd",
    "tscQosReq",
    "ulBrRecInd",
    "websockNotifConfig",
];

/// The features common to the `supportedFeatures` of `body` and `supported`: `None`
/// when the AF names none, `Err` for a value that is no TS 29.571
/// `SupportedFeatures`.
pub(crate) fn common(body: &Value, supported: u64) -> Result<Option<u64>, String> {
    let offered = match body.get("supportedFeatures") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s.bytes().all(|b| b.is_ascii_hexdigit()) => s,
        Some(_) => return Err("must be a hexadecimal string (TS 29.571)".to_string()),
    };
    // Every feature this NEF knows is in the last 16 digits.
    let low = &offered[offered.len().saturating_sub(16)..];
    Ok(Some(
        u64::from_str_radix(low, 16).unwrap_or_default() & supported,
    ))
}

/// Reduce the monitoring subscription `body` to what is granted: the common
/// features, and no member that only works with a feature this NEF has not. With
/// `consent` it has [`USER_CONSENT_REVOCATION`].
pub(crate) fn grant_monitoring(body: &mut Value, consent: bool) -> Result<(), String> {
    if !consent {
        return grant(body, MONITORING_EVENT, UNSERVED_MONITORING);
    }
    let notify = body.get("revocationNotifUri").cloned();
    let supported = MONITORING_EVENT | USER_CONSENT_REVOCATION;
    grant(body, supported, UNSERVED_MONITORING)?;
    if let Some(notify) = notify {
        body["revocationNotifUri"] = notify;
    }
    Ok(())
}

/// The same for the device triggering `body`.
pub(crate) fn grant_triggering(body: &mut Value) -> Result<(), String> {
    grant(body, DEVICE_TRIGGERING, UNSERVED_TRIGGERING)
}

/// The same for the AS session with QoS `body`, whose `events` keep only those of
/// [`crate::af_qos::EVENTS`].
pub(crate) fn grant_qos(body: &mut Value) -> Result<(), String> {
    grant(body, AS_SESSION_WITH_QOS, UNSERVED_QOS)?;
    if let Some(events) = body.get_mut("events").and_then(Value::as_array_mut) {
        events.retain(|event| crate::af_qos::EVENTS.iter().any(|served| event == served));
    }
    Ok(())
}

fn grant(body: &mut Value, supported: u64, unserved: &[&str]) -> Result<(), String> {
    let features = common(body, supported)?;
    if let Some(members) = body.as_object_mut() {
        members.retain(|name, _| !unserved.contains(&name.as_str()));
        if let Some(features) = features {
            members.insert("supportedFeatures".into(), json!(format!("{features:x}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All bits offered: only the implemented ones are answered, for each API.
    #[test]
    fn only_the_implemented_features_are_granted_3020() {
        let all = "F".repeat(24);
        let mut body = json!({ "supportedFeatures": all });
        grant_monitoring(&mut body, false).unwrap();
        assert_eq!(body["supportedFeatures"], "40000007");
        let mut body = json!({ "supportedFeatures": all, "revocationNotifUri": "http://af/r" });
        grant_monitoring(&mut body, true).unwrap();
        assert_eq!(
            body,
            json!({ "supportedFeatures": "44000007", "revocationNotifUri": "http://af/r" })
        );
        let mut body = json!({ "supportedFeatures": all });
        grant_triggering(&mut body).unwrap();
        assert_eq!(body["supportedFeatures"], "4");
        for bad in [json!("0x4"), json!(4), json!(["4"])] {
            let mut body = json!({ "supportedFeatures": bad });
            assert!(grant_monitoring(&mut body, false).is_err(), "{bad}");
            assert!(grant_triggering(&mut body).is_err(), "{bad}");
        }
    }

    /// A member of a feature this NEF has not is dropped, with or without
    /// `supportedFeatures`; one of a feature it has, and an unknown one, stay.
    #[test]
    fn members_of_other_features_are_dropped_3020() {
        for features in [None, Some("fffffffffff")] {
            let mut body = json!({
                "monitoringType": "LOCATION_REPORTING",
                "accuracy": "TA_RA",
                "maximumDetectionTime": 60,
                "vendorSpecific": 1,
                "requestTestNotification": true,
                "addnMonTypes": ["LOSS_OF_CONNECTIVITY"],
                "locationArea5G": {},
            });
            if let Some(features) = features {
                body["supportedFeatures"] = json!(features);
            }
            grant_monitoring(&mut body, false).unwrap();
            let mut names: Vec<&str> = body
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .filter(|name| *name != "supportedFeatures")
                .collect();
            names.sort_unstable();
            assert_eq!(
                names,
                [
                    "accuracy",
                    "maximumDetectionTime",
                    "monitoringType",
                    "vendorSpecific"
                ]
            );
            assert_eq!(body.get("supportedFeatures").is_some(), features.is_some());
        }
        assert!(UNSERVED_MONITORING.windows(2).all(|w| w[0] < w[1]));
    }
}
