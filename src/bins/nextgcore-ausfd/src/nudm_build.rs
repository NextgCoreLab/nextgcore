//! NUDM UEAU request helpers
//!
//! Port of src/ausf/nudm-build.c. The live Nudm_UEAuthentication requests
//! are built and sent by `app` (`send_udm_generate_auth_data` /
//! `udm_report`). The C port's synchronous request builders were
//! only reachable from the deleted per-UE FSM (#654); what is left here is
//! shared with the live path.

/// Resynchronization info for authentication (TS 29.503 ResynchronizationInfo)
#[derive(Clone)]
pub struct ResynchronizationInfo {
    pub rand: String,
    pub auts: String,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (rand, auts) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for ResynchronizationInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("ResynchronizationInfo");
        d.field("rand", &"<redacted>");
        d.field("auts", &"<redacted>");
        d.finish()
    }
}

/// Get current timestamp in ISO 8601 format
pub fn get_current_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("value expected");

    // Format as ISO 8601
    let secs = duration.as_secs();

    chrono_lite_format(secs)
}

/// Simple ISO 8601 timestamp formatter (without chrono dependency)
fn chrono_lite_format(secs: u64) -> String {
    // Calculate date/time components from Unix timestamp
    let days = secs / 86400;
    let remaining = secs % 86400;
    let hours = remaining / 3600;
    let minutes = (remaining % 3600) / 60;
    let seconds = remaining % 60;

    // Calculate year, month, day (simplified - doesn't handle leap years perfectly)
    let mut year = 1970;
    let mut remaining_days = days;

    loop {
        let days_in_year = if is_leap_year(year) { 366 } else { 365 };
        if remaining_days < days_in_year {
            break;
        }
        remaining_days -= days_in_year;
        year += 1;
    }

    let days_in_months: [u64; 12] = if is_leap_year(year) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };

    let mut month = 1;
    for days_in_month in days_in_months.iter() {
        if remaining_days < *days_in_month {
            break;
        }
        remaining_days -= days_in_month;
        month += 1;
    }

    let day = remaining_days + 1;

    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}Z")
}

fn is_leap_year(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// What the AMF's `AuthenticationInfo` (TS 29.509 Table 6.1.6.2.2-1) says that
/// the UDM's `AuthenticationInfoRequest` (TS 29.503 Table 6.3.6.2.2-1) has a
/// place for. The AUSF passes it on (#2651).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForUdm {
    /// `cellCagInfo`: the CAG IDs of the cell, 8 hexadecimal digits each
    cell_cag_info: Vec<[u8; 8]>,
    /// The value of each of [`Self::INDICATIONS`] that was there
    indications: [Option<bool>; 4],
}

impl ForUdm {
    const INDICATIONS: [&'static str; 4] = ["n5gcInd", "nswoInd", "disasterRoamingInd", "aun3Ind"];

    /// The most CAG IDs a cell has (`maxnoofCAGSperCell`, TS 38.413 §9.4.7). It
    /// bounds what one authentication stores.
    const MAX_CAGS: usize = 64;

    /// Read them from an `AuthenticationInfo`. `Err` is the name of the
    /// attribute that is not of its type.
    pub fn parse(info: &serde_json::Value) -> Result<Self, &'static str> {
        let mut parsed = Self::default();
        if let Some(cags) = info.get("cellCagInfo") {
            parsed.cell_cag_info = cags
                .as_array()
                .filter(|cags| (1..=Self::MAX_CAGS).contains(&cags.len()))
                .and_then(|cags| cags.iter().map(cag_id).collect())
                .ok_or("cellCagInfo")?;
        }
        for (value, name) in parsed.indications.iter_mut().zip(Self::INDICATIONS) {
            if let Some(given) = info.get(name) {
                *value = Some(given.as_bool().ok_or(name)?);
            }
        }
        Ok(parsed)
    }

    /// Whether it is for non-seamless WLAN offload.
    pub fn nswo(&self) -> bool {
        self.indications[1] == Some(true)
    }

    /// Whether the AMF asks for disaster roaming.
    pub fn disaster_roaming(&self) -> bool {
        self.indications[2] == Some(true)
    }

    /// Put them into an `AuthenticationInfoRequest`.
    pub fn add_to(&self, request: &mut serde_json::Value) {
        if !self.cell_cag_info.is_empty() {
            let cags = self.cell_cag_info.iter();
            request["cellCagInfo"] = cags.map(|cag| String::from_utf8_lossy(cag)).collect();
        }
        for (value, name) in self.indications.iter().zip(Self::INDICATIONS) {
            if let Some(value) = value {
                request[name] = (*value).into();
            }
        }
    }
}

/// A `CagId` (TS 29.571): 8 hexadecimal digits.
fn cag_id(value: &serde_json::Value) -> Option<[u8; 8]> {
    let digits: [u8; 8] = value.as_str()?.as_bytes().try_into().ok()?;
    digits.iter().all(u8::is_ascii_hexdigit).then_some(digits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_current_timestamp() {
        let ts = get_current_timestamp();
        // Should be in ISO 8601 format
        assert!(ts.contains("T"));
        assert!(ts.ends_with("Z"));
    }

    #[test]
    fn test_chrono_lite_format() {
        // Test Unix epoch
        assert_eq!(chrono_lite_format(0), "1970-01-01T00:00:00Z");

        // Test a known timestamp (2024-01-01 00:00:00 UTC)
        let ts_2024 = 1704067200;
        assert_eq!(chrono_lite_format(ts_2024), "2024-01-01T00:00:00Z");
    }

    #[test]
    fn test_is_leap_year() {
        assert!(!is_leap_year(1970));
        assert!(is_leap_year(2000));
        assert!(!is_leap_year(1900));
        assert!(is_leap_year(2024));
    }

    /// #2651: what the AMF gave comes out unchanged, and nothing else does.
    #[test]
    fn the_attributes_for_the_udm_are_checked_and_unchanged_2651() {
        use serde_json::json;
        let out = |info: &serde_json::Value| {
            let mut request = json!({});
            ForUdm::parse(info).expect("valid").add_to(&mut request);
            request
        };
        assert_eq!(out(&json!({"supiOrSuci": "imsi-1", "pei": "x"})), json!({}));
        for info in [
            json!({"cellCagInfo": ["0000aBcD", "00000002"]}),
            json!({"cellCagInfo": vec!["00000001"; 64]}),
            json!({"n5gcInd": true}),
            json!({"nswoInd": true}),
            json!({"disasterRoamingInd": true}),
            json!({"aun3Ind": true}),
            json!({"n5gcInd": false, "nswoInd": false, "disasterRoamingInd": false, "aun3Ind": false}),
        ] {
            assert_eq!(out(&info), info);
            let asked = info["disasterRoamingInd"] == true;
            assert_eq!(ForUdm::parse(&info).unwrap().disaster_roaming(), asked);
            let nswo = info["nswoInd"] == true;
            assert_eq!(ForUdm::parse(&info).unwrap().nswo(), nswo);
        }
        for (info, name) in [
            (json!({"cellCagInfo": []}), "cellCagInfo"),
            (json!({"cellCagInfo": null}), "cellCagInfo"),
            (json!({"cellCagInfo": "00000001"}), "cellCagInfo"),
            (json!({"cellCagInfo": ["00000001", 2]}), "cellCagInfo"),
            (json!({"cellCagInfo": ["0000000g"]}), "cellCagInfo"),
            (json!({"cellCagInfo": ["000000001"]}), "cellCagInfo"),
            (json!({"cellCagInfo": vec!["00000001"; 65]}), "cellCagInfo"),
            (json!({"n5gcInd": "true"}), "n5gcInd"),
            (json!({"nswoInd": 1}), "nswoInd"),
            (json!({"disasterRoamingInd": null}), "disasterRoamingInd"),
            (json!({"aun3Ind": []}), "aun3Ind"),
        ] {
            assert_eq!(ForUdm::parse(&info), Err(name), "{info}");
        }
    }
}
