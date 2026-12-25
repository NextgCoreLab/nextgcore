//! `Nlmf_Broadcast` (TS 29.572 §5.3, `nlmf-broadcast/v1`, `POST /cipher-key-data`), #104.
//!
//! `Nlmf_DataExposure`, the third service of TS 23.501 Table 7.2.25-1, is not served
//! (#3095).

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Nlmf_Broadcast (TS29572_Nlmf_Broadcast.yaml)
// ---------------------------------------------------------------------------

/// `CipherRequestData` — the `POST /cipher-key-data` request body.
/// Required: `amfCallBackURI`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CipherRequestData {
    /// Where the LMF delivers `CipheringKeyInfo` notifications (REQUIRED).
    #[serde(rename = "amfCallBackURI", default)]
    pub amf_call_back_uri: String,
    #[serde(rename = "supportedFeatures", skip_serializing_if = "Option::is_none")]
    pub supported_features: Option<String>,
}

/// `CipherResponseData` — the `200` response. Required: `dataAvailability`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CipherResponseData {
    #[serde(rename = "dataAvailability")]
    pub data_availability: String,
}

/// `DataAvailability` values (`TS29572_Nlmf_Broadcast.yaml`).
pub mod data_availability {
    /// The LMF holds ciphering key data and will notify the AMF.
    pub const AVAILABLE: &str = "CIPHERING_KEY_DATA_AVAILABLE";
    /// The LMF holds none.
    pub const NOT_AVAILABLE: &str = "CIPHERING_KEY_DATA_NOT_AVAILABLE";
}

/// `CipheringDataSet` — one ciphering key set (`CipheringKeyInfo.cipheringData[]`).
///
/// Required by the yaml: `cipheringSetID`, `cipheringKey`, `c0`,
/// `validityStartTime`, `validityDuration`. Modelled in full because this is what
/// the LMF would notify to the AMF, and a partial model would silently drop a
/// mandatory member if the store ever gains a real source.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CipheringDataSet {
    #[serde(rename = "cipheringSetID")]
    pub ciphering_set_id: u16,
    /// Base64 (`format: byte`) ciphering key.
    #[serde(rename = "cipheringKey")]
    pub ciphering_key: String,
    /// Base64 first component of the initial ciphering counter.
    pub c0: String,
    #[serde(rename = "ltePosSibTypes", skip_serializing_if = "Option::is_none")]
    pub lte_pos_sib_types: Option<String>,
    #[serde(rename = "nrPosSibTypes", skip_serializing_if = "Option::is_none")]
    pub nr_pos_sib_types: Option<String>,
    /// RFC 3339 validity start.
    #[serde(rename = "validityStartTime")]
    pub validity_start_time: String,
    /// Validity duration, 1..65535.
    #[serde(rename = "validityDuration")]
    pub validity_duration: u16,
    #[serde(rename = "taiList", skip_serializing_if = "Option::is_none")]
    pub tai_list: Option<String>,
}

/// `CipheringKeyInfo` — the notification body POSTed to `amfCallBackURI`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CipheringKeyInfo {
    #[serde(rename = "cipheringData")]
    pub ciphering_data: Vec<CipheringDataSet>,
    #[serde(rename = "supportedFeatures", skip_serializing_if = "Option::is_none")]
    pub supported_features: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Broadcast bodies use the yaml member names — asserted on the serialized
    /// TEXT, since a round trip of our own struct passes even when every name is
    /// wrong (both directions share the mistake).
    #[test]
    fn broadcast_bodies_use_the_yaml_member_names() {
        let json = serde_json::to_string(&CipherResponseData {
            data_availability: data_availability::NOT_AVAILABLE.to_string(),
        })
        .expect("json");
        assert_eq!(
            json,
            r#"{"dataAvailability":"CIPHERING_KEY_DATA_NOT_AVAILABLE"}"#
        );

        // `amfCallBackURI` — note the capitalisation, which no rename_all rule
        // produces.
        let parsed: CipherRequestData =
            serde_json::from_str(r#"{"amfCallBackURI":"http://amf/cipher-notify"}"#)
                .expect("parses");
        assert_eq!(parsed.amf_call_back_uri, "http://amf/cipher-notify");
        let out = serde_json::to_string(&parsed).expect("json");
        assert!(out.contains(r#""amfCallBackURI""#), "got {out}");
        assert!(!out.contains("amfCallBackUri"), "got {out}");

        // A ciphering data set round-trips through the spec spelling.
        let set: CipheringDataSet = serde_json::from_str(
            r#"{"cipheringSetID":7,"cipheringKey":"a2V5","c0":"YzA=",
                "validityStartTime":"2026-01-01T00:00:00Z","validityDuration":600}"#,
        )
        .expect("parses");
        assert_eq!(set.ciphering_set_id, 7);
        assert_eq!(set.validity_duration, 600);
        let info = CipheringKeyInfo {
            ciphering_data: vec![set],
            supported_features: None,
        };
        let json = serde_json::to_string(&info).expect("json");
        assert!(json.contains(r#""cipheringData""#), "got {json}");
        assert!(json.contains(r#""cipheringSetID":7"#), "got {json}");
    }
}
