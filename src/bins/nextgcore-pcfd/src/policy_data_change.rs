//! The body of a `Nudr_DM_Notification` for policy data (TS 29.519 §5.3.2, #2966): an array
//! of `PolicyDataChangeNotification`.

use std::collections::BTreeSet;

use serde_json::Value;

/// The cause and the detail for a 400.
pub type Refused = (&'static str, String);

/// The members that have a document of one UE (Table 5.4.2.11-1). Without `ueId` nobody can
/// say whose it is.
const OF_A_UE: [&str; 6] = [
    "amPolicyData",
    "uePolicySet",
    "smPolicyData",
    "usageMonData",
    "opSpecData",
    "opSpecDataMap",
];

/// The UEs whose policy data changed or was deleted, each once.
///
/// A deletion has no `ueId`, as that is there only with a document: the UE is in the URIs of
/// `delResources`. What is about no UE, such as the data of a sponsor, is passed over.
///
/// The one object with a `ueId` that a UDR of an earlier release sends is accepted, too.
pub fn changed_ues(body: &Value) -> Result<BTreeSet<String>, Refused> {
    let missing = |detail: &str| ("MANDATORY_IE_MISSING", detail.to_string());
    let items = match body {
        Value::Array(items) if !items.is_empty() => items.as_slice(),
        Value::Array(_) => return Err(missing("no PolicyDataChangeNotification in the array")),
        Value::Object(_) => {
            let ues = ues_of(body)?;
            return match ues.is_empty() {
                true => Err(missing("PolicyDataChangeNotification.ueId is required")),
                false => Ok(ues),
            };
        }
        _ => {
            let detail = "the body is not an array of PolicyDataChangeNotification";
            return Err(("INVALID_MSG_FORMAT", detail.into()));
        }
    };
    let mut ues = BTreeSet::new();
    for item in items {
        ues.append(&mut ues_of(item)?);
    }
    Ok(ues)
}

fn ues_of(item: &Value) -> Result<BTreeSet<String>, Refused> {
    let Some(members) = item.as_object() else {
        let detail = "a PolicyDataChangeNotification is not an object";
        return Err(("INVALID_MSG_FORMAT", detail.into()));
    };
    let mut ues = BTreeSet::new();
    match members.get("ueId").map(Value::as_str) {
        Some(Some(ue)) if !ue.is_empty() => {
            ues.insert(ue.to_string());
        }
        Some(_) => return Err(("OPTIONAL_IE_INCORRECT", "ueId is not a UE identity".into())),
        None => {
            if let Some(member) = OF_A_UE.iter().find(|m| members.contains_key(**m)) {
                return Err(("MANDATORY_IE_MISSING", format!("{member} without ueId")));
            }
        }
    }
    let deleted = members.get("delResources").and_then(Value::as_array);
    let deleted = deleted.into_iter().flatten().filter_map(Value::as_str);
    ues.extend(deleted.filter_map(ue_of_uri));
    Ok(ues)
}

/// The UE of `{apiRoot}/nudr-dr/v2/policy-data/ues/{ueId}/...`.
fn ue_of_uri(uri: &str) -> Option<String> {
    let (_, below) = uri.split_once("/policy-data/ues/")?;
    let ue = below.split(['/', '?', '#']).next()?;
    (!ue.is_empty()).then(|| ue.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read(body: Value) -> Result<Vec<String>, &'static str> {
        let ues = changed_ues(&body).map(|ues| ues.into_iter().collect());
        ues.map_err(|(cause, _)| cause)
    }

    #[test]
    fn every_ue_of_the_array_is_read_once_2966() {
        let body = json!([
            { "ueId": "imsi-2", "smPolicyData": { "smPolicySnssaiData": {} }, "notifId": "n" },
            { "ueId": "imsi-1", "usageMonId": "u", "usageMonData": { "limitId": "u" } },
            { "ueId": "imsi-2", "amPolicyData": {} },
            { "sponsorId": "s", "SponsorConnectivityData": { "aspIds": ["a"] } },
            { "plmnId": { "mcc": "001", "mnc": "01" }, "plmnUePolicySet": {} },
            { "delResources": [
                "http://udr:80/nudr-dr/v2/policy-data/ues/imsi-3/sm-data/u",
                "/nudr-dr/v2/policy-data/ues/imsi-4",
                "/nudr-dr/v2/policy-data/bdt-data/b",
                "/nudr-dr/v2/policy-data/ues/"
            ] }
        ]);
        let ues = ["imsi-1", "imsi-2", "imsi-3", "imsi-4"].map(String::from);
        assert_eq!(read(body), Ok(ues.to_vec()));
        assert_eq!(
            read(json!([{ "bdtRefId": "b", "bdtData": {} }])),
            Ok(vec![])
        );
    }

    #[test]
    fn a_body_that_cannot_be_read_is_refused_whole_2966() {
        let good = json!({ "ueId": "imsi-1", "amPolicyData": {} });
        for missing in [
            json!([]),
            json!([good, { "smPolicyData": {} }]),
            json!([{ "opSpecDataMap": { "a": {} } }]),
            json!({ "amPolicyData": {} }),
            json!({}),
        ] {
            assert_eq!(read(missing), Err("MANDATORY_IE_MISSING"));
        }
        for wrong in [json!([good, "x"]), json!("x"), json!(null), json!([[good]])] {
            assert_eq!(read(wrong), Err("INVALID_MSG_FORMAT"));
        }
        for ue in [json!(5), json!(""), json!(null)] {
            assert_eq!(read(json!([{ "ueId": ue }])), Err("OPTIONAL_IE_INCORRECT"));
        }
    }

    /// The body of a UDR of an earlier release.
    #[test]
    fn the_earlier_body_is_still_read_2966() {
        let path = "/nudr-dr/v2/policy-data/ues/imsi-1/am-data";
        for body in [
            json!({ "ueId": "imsi-1", "reportId": path, "policyDataSubset": {} }),
            json!({ "ueId": "imsi-1", "reportId": path, "delResources": [path] }),
        ] {
            assert_eq!(read(body), Ok(vec!["imsi-1".to_string()]));
        }
    }
}
