//! #2636: the TS 29.122 `LocationInfo` (Table 5.3.2.3.5-1) of a location report,
//! from the TS 29.571 `UserLocation` the AMF sends, and the T8 Monitoring Event
//! features that decide its form.
//!
//! `userLocation`, the whole `UserLocation`, applies only with the feature
//! `enNB1` (number 31 of clause 5.3.4), and "may be provided instead of"
//! `cellId`, `trackingAreaId`, `plmnId` and `ageOfLocationInfo` then (NOTE 4).
//! Without it those individual attributes are sent.
//!
//! They are strings with no encoding given for 5G beyond "the context of the
//! property shall refer to the Ecgi or Ncgi" and the Tai data types (NOTE 2 and
//! 3). They are written as TS 23.003 composes the identities (§19.6, §19.6A,
//! §28.6): MCC, MNC, then the cell identity or TAC in the hexadecimal digits the
//! AMF sent. An NCGI is `99970000000010` for PLMN 999-70 and cell `000000010`.
//!
//! A subscription without cell level (`NefMonitoringSubscription::cell_location`)
//! is never sent the cell. The AMF puts it in every report, and
//! `UserLocation` cannot leave it out (`ncgi` is mandatory in `NrLocation`), so
//! such a subscription gets the individual attributes whatever it negotiated.

use serde_json::{json, Value};

/// The T8 Monitoring Event features this NEF supports (TS 29.122 §5.3.4), as a
/// bitmask with feature 1 in the lowest bit (TS 29.571 `SupportedFeatures`):
/// Loss_of_connectivity_notification (1), Ue-reachability_notification (2),
/// Location_notification (3) and enNB1 (31), whose only effect in this API is
/// `LocationInfo.userLocation`.
const SUPPORTED: u64 = 0b111 | EN_NB1;
const EN_NB1: u64 = 1 << 30;

/// The features common to the `supportedFeatures` of `subscription` (a create
/// body) and this NEF: `None` when it offers none, `Err` for a value that is no
/// TS 29.571 `SupportedFeatures`.
pub(crate) fn negotiated(subscription: &Value) -> Result<Option<u64>, String> {
    let offered = match subscription.get("supportedFeatures") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s.bytes().all(|b| b.is_ascii_hexdigit()) => s,
        Some(_) => return Err("must be a hexadecimal string (TS 29.571)".to_string()),
    };
    // Every feature this NEF knows is in the last 16 digits.
    let low = &offered[offered.len().saturating_sub(16)..];
    Ok(Some(
        u64::from_str_radix(low, 16).unwrap_or_default() & SUPPORTED,
    ))
}

/// Whether the stored create body `raw` negotiated `enNB1`.
pub(crate) fn en_nb1(raw: &str) -> bool {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| negotiated(&v).ok().flatten())
        .is_some_and(|features| features & EN_NB1 != 0)
}

/// The `LocationInfo` for `location`, a TS 29.571 `UserLocation`: with the cell
/// only at cell level (`cell`), and as `userLocation` only with `enNB1`. `None`
/// when nothing in `location` can be said, so no empty object is sent.
pub(crate) fn from_user_location(location: &Value, cell: bool, en_nb1: bool) -> Option<Value> {
    if cell && en_nb1 {
        return Some(json!({ "userLocation": location }));
    }
    let (access, cell_member, cell_id) =
        match (location.get("nrLocation"), location.get("eutraLocation")) {
            (Some(nr), _) => (nr, "ncgi", "nrCellId"),
            (None, Some(eutra)) => (eutra, "ecgi", "eutraCellId"),
            (None, None) => return None,
        };
    let mut info = serde_json::Map::new();
    if cell {
        if let Some(id) = identity(access.get(cell_member), cell_id) {
            info.insert("cellId".to_string(), json!(id));
        }
    }
    if let Some(tai) = identity(access.get("tai"), "tac") {
        info.insert("trackingAreaId".to_string(), json!(tai));
    }
    if let Some(plmn) = access.get("tai").and_then(plmn_digits) {
        info.insert("plmnId".to_string(), json!(plmn));
    }
    // Minutes in both (NrLocation, and DurationMin).
    if let Some(age) = access
        .get("ageOfLocationInformation")
        .and_then(Value::as_u64)
    {
        info.insert("ageOfLocationInfo".to_string(), json!(age));
    }
    (!info.is_empty()).then_some(Value::Object(info))
}

/// PLMN digits followed by `member`, the way TS 23.003 composes the identity.
fn identity(of: Option<&Value>, member: &str) -> Option<String> {
    let of = of?;
    Some(format!("{}{}", plmn_digits(of)?, of.get(member)?.as_str()?))
}

fn plmn_digits(of: &Value) -> Option<String> {
    let plmn = of.get("plmnId")?;
    Some(format!(
        "{}{}",
        plmn.get("mcc")?.as_str()?,
        plmn.get("mnc")?.as_str()?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What amfd sends (`nr_location_json`).
    fn nr() -> Value {
        json!({ "nrLocation": {
            "tai": { "plmnId": { "mcc": "999", "mnc": "70" }, "tac": "0001" },
            "ncgi": { "plmnId": { "mcc": "999", "mnc": "70" }, "nrCellId": "000000010" },
            "ueLocationTimestamp": "2026-12-23T10:00:00Z",
            "ageOfLocationInformation": 2,
        }})
    }

    #[test]
    fn without_en_nb1_the_individual_attributes_are_sent_2636() {
        assert_eq!(
            from_user_location(&nr(), true, false),
            Some(json!({
                "cellId": "99970000000010",
                "trackingAreaId": "999700001",
                "plmnId": "99970",
                "ageOfLocationInfo": 2,
            }))
        );
        let eutra = json!({ "eutraLocation": {
            "tai": { "plmnId": { "mcc": "001", "mnc": "010" }, "tac": "0001" },
            "ecgi": { "plmnId": { "mcc": "001", "mnc": "010" }, "eutraCellId": "0000010" },
        }});
        assert_eq!(
            from_user_location(&eutra, true, false),
            Some(json!({
                "cellId": "0010100000010",
                "trackingAreaId": "0010100001",
                "plmnId": "001010",
            }))
        );
    }

    #[test]
    fn with_en_nb1_the_user_location_is_sent_instead_2636() {
        assert_eq!(
            from_user_location(&nr(), true, true),
            Some(json!({ "userLocation": nr() }))
        );
    }

    /// The AMF names the cell in every report; TA level must not pass it on,
    /// whatever was negotiated.
    #[test]
    fn at_ta_level_the_cell_is_never_sent_2636() {
        for en_nb1 in [false, true] {
            let info = from_user_location(&nr(), false, en_nb1).expect("the TA");
            assert_eq!(info["trackingAreaId"], "999700001");
            assert!(!info.to_string().contains("000000010"), "{info}");
        }
    }

    #[test]
    fn a_location_that_says_nothing_gives_no_empty_object_2636() {
        for location in [
            json!({}),
            json!(null),
            json!({ "nrLocation": {} }),
            json!({ "nrLocation": { "tai": { "tac": "0001" } } }),
            json!({ "n3gaLocation": {} }),
        ] {
            assert_eq!(
                from_user_location(&location, true, false),
                None,
                "{location}"
            );
        }
    }

    /// TS 29.571 `SupportedFeatures`: feature 31 is the third bit of the eighth
    /// digit from the right.
    #[test]
    fn features_are_the_common_ones_2636() {
        let of = |f: Value| negotiated(&json!({ "supportedFeatures": f }));
        assert_eq!(negotiated(&json!({})), Ok(None));
        assert_eq!(of(json!("40000000")), Ok(Some(0x4000_0000)));
        // Everything offered, more digits than this NEF knows features.
        assert_eq!(of(json!("F".repeat(40))), Ok(Some(0x4000_0007)));
        assert_eq!(of(json!("bfffffff")), Ok(Some(7)), "all but enNB1");
        assert_eq!(of(json!("")), Ok(Some(0)));
        for bad in [json!("0x4"), json!("é"), json!(4)] {
            assert!(of(bad.clone()).is_err(), "{bad}");
        }
        assert!(en_nb1(r#"{"supportedFeatures":"40000000"}"#));
        assert!(!en_nb1(r#"{"supportedFeatures":"20000000"}"#));
        assert!(!en_nb1("{}"));
    }
}
