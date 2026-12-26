//! The DNN of a new PDU session, from the UE's SMF Selection Subscription data (TS 23.501
//! §5.6.1, TS 23.502 §4.3.2.2.1 step 2, TS 24.501 §5.4.5.2.3 and §5.4.5.3.1).

use serde_json::Value;

use crate::context::SNssai;
use crate::slice_selection::normal;

/// The members of the `SmfSelectionSubscriptionData` (TS 29.503 §6.1.6.2.5) this AMF acts on.
pub const APPLIED_MEMBERS: [&str; 2] = ["subscribedSnssaiInfos", "supportedFeatures"];

/// The wildcard DNN (TS 29.571 §5.4.2 `WildcardDnn`).
const WILDCARD: &str = "*";

/// A DNN of `amf.default_dnn`, for the slices whose subscription has no default DNN.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfiguredDnn {
    pub s_nssai: SNssai,
    pub dnn: String,
}

/// The network identifier of `dnn`, without the operator identifier a UE may add
/// (TS 23.003 §9A: `<NI>.mnc<MNC>.mcc<MCC>.gprs`).
fn network_identifier(dnn: &str) -> &str {
    let labels: Vec<&str> = dnn.rsplitn(4, '.').collect();
    let digits = |label: &str, name: &str| {
        label.len() == 6
            && label.is_char_boundary(3)
            && label[..3].eq_ignore_ascii_case(name)
            && label[3..].bytes().all(|b| b.is_ascii_digit())
    };
    match labels[..] {
        [gprs, mcc, mnc, ni]
            if gprs.eq_ignore_ascii_case("gprs") && digits(mcc, "mcc") && digits(mnc, "mnc") =>
        {
            ni
        }
        _ => dnn,
    }
}

fn same_dnn(a: &str, b: &str) -> bool {
    network_identifier(a).eq_ignore_ascii_case(network_identifier(b))
}

/// The `dnnInfos` that `data` has for `slice`. A subscription to the SST alone is for each
/// slice of it that has no entry of its own, as the SMF reads it.
fn dnn_infos<'a>(data: &'a Value, slice: &SNssai) -> Option<&'a Vec<Value>> {
    let slices = data.get("subscribedSnssaiInfos")?.as_object()?;
    let of = |key: &str| {
        let entry = slices.iter().find(|(k, _)| k.eq_ignore_ascii_case(key));
        entry.map(|(_, info)| info)
    };
    let sst = format!("{:02x}", slice.sst);
    normal(slice)
        .sd
        .and_then(|sd| of(&format!("{sst}-{sd:06x}")))
        .or_else(|| of(&sst))
        .or_else(|| of(&format!("{sst}-ffffff")))?
        .get("dnnInfos")?
        .as_array()
}

/// The DNN the AMF determines for a new PDU session on `slice` for which the UE named
/// `requested`: the default DNN of the subscription when it named none, else the one that is
/// configured. `Ok(None)` when there is neither: the SMF decides.
///
/// `Err` has the DNN that is not subscribed for the slice, when no wildcard DNN is. With no
/// SMF Selection Subscription data for the slice nothing is refused here.
pub fn determine_dnn(
    data: Option<&Value>,
    slice: &SNssai,
    requested: Option<&str>,
    configured: &[ConfiguredDnn],
) -> Result<Option<String>, String> {
    let Some(infos) = data.and_then(|d| dnn_infos(d, slice)) else {
        return Ok(requested.map(str::to_string));
    };
    let name = |info: &Value| info["dnn"].as_str().map(str::to_string);
    let configured = || {
        let of_slice = |c: &&ConfiguredDnn| normal(&c.s_nssai) == normal(slice);
        configured.iter().find(of_slice).map(|c| c.dnn.clone())
    };
    let dnn = match requested {
        Some(dnn) => dnn.to_string(),
        None => {
            let default = infos
                .iter()
                .filter(|info| info["defaultDnnIndicator"] == true)
                .filter_map(name)
                .find(|dnn| dnn != WILDCARD);
            match default.or_else(configured) {
                Some(dnn) => dnn,
                None => return Ok(None),
            }
        }
    };
    let subscribed = |s: String| s == WILDCARD || same_dnn(&s, &dnn);
    if infos.iter().filter_map(name).any(subscribed) {
        Ok(Some(dnn))
    } else {
        Err(dnn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const S1: SNssai = SNssai { sst: 1, sd: None };
    const S1A: SNssai = SNssai {
        sst: 1,
        sd: Some(0xA),
    };

    fn data(key: &str, infos: Value) -> Value {
        json!({ "subscribedSnssaiInfos": { key: { "dnnInfos": infos } } })
    }

    fn some(dnn: &str) -> Result<Option<String>, String> {
        Ok(Some(dnn.to_string()))
    }

    /// TS 23.501 §5.6.1: the default DNN of the slice, else the configured one.
    #[test]
    fn a_request_without_a_dnn_gets_the_default_one() {
        let configured = [ConfiguredDnn {
            s_nssai: S1,
            dnn: "ims".to_string(),
        }];
        let two = data(
            "01",
            json!([{ "dnn": "ims" }, { "dnn": "xr", "defaultDnnIndicator": true }]),
        );
        assert_eq!(
            determine_dnn(Some(&two), &S1, None, &configured),
            some("xr")
        );
        // None is flagged, or the flag is on the wildcard DNN, which is no default DNN.
        let none = data(
            "01",
            json!([{ "dnn": "ims", "defaultDnnIndicator": false }]),
        );
        let wildcard = data("01", json!([{ "dnn": "*", "defaultDnnIndicator": true }]));
        for data in [&none, &wildcard] {
            assert_eq!(
                determine_dnn(Some(data), &S1, None, &configured),
                some("ims")
            );
            assert_eq!(determine_dnn(Some(data), &S1, None, &[]), Ok(None));
        }
        // Another slice has no DNN configured.
        let other = data("01-00000a", json!([{ "dnn": "ims" }]));
        assert_eq!(
            determine_dnn(Some(&other), &S1A, None, &configured),
            Ok(None)
        );
        // The configured one is not subscribed.
        let xr = data("01", json!([{ "dnn": "xr" }]));
        assert_eq!(
            determine_dnn(Some(&xr), &S1, None, &configured),
            Err("ims".to_string())
        );
    }

    /// TS 24.501 §5.4.5.3.1: refused when neither the DNN nor the wildcard DNN is subscribed
    /// for the slice.
    #[test]
    fn a_dnn_that_is_not_subscribed_is_refused() {
        let xr = data("01", json!([{ "dnn": "xr" }]));
        for dnn in ["xr", "XR", "xr.mnc001.mcc001.gprs"] {
            assert_eq!(determine_dnn(Some(&xr), &S1, Some(dnn), &[]), some(dnn));
        }
        for dnn in ["ims", "xr.example", "xr.mnc001.gprs", ""] {
            assert_eq!(
                determine_dnn(Some(&xr), &S1, Some(dnn), &[]),
                Err(dnn.to_string())
            );
        }
        let any = data("01", json!([{ "dnn": "xr" }, { "dnn": "*" }]));
        assert_eq!(
            determine_dnn(Some(&any), &S1, Some("ims"), &[]),
            some("ims")
        );
        // An entry without a DNN allows nothing.
        let empty = data("01", json!([{}]));
        assert!(determine_dnn(Some(&empty), &S1, Some("ims"), &[]).is_err());
    }

    /// The entry of the slice is used, with the SD in either case, else that of its SST.
    #[test]
    fn the_slice_has_its_own_dnns() {
        let both = json!({ "subscribedSnssaiInfos": {
            "01": { "dnnInfos": [{ "dnn": "ims" }] },
            "01-00000A": { "dnnInfos": [{ "dnn": "xr" }] },
        }});
        assert!(determine_dnn(Some(&both), &S1A, Some("ims"), &[]).is_err());
        assert_eq!(
            determine_dnn(Some(&both), &S1A, Some("xr"), &[]),
            some("xr")
        );
        assert_eq!(
            determine_dnn(Some(&both), &S1, Some("ims"), &[]),
            some("ims")
        );
        let other = SNssai {
            sst: 1,
            sd: Some(0xB),
        };
        assert_eq!(
            determine_dnn(Some(&both), &other, Some("ims"), &[]),
            some("ims")
        );
    }

    /// Without data for the slice the SMF decides, on the DNN the UE named.
    #[test]
    fn nothing_is_refused_without_data() {
        let other = data("02", json!([{ "dnn": "xr" }]));
        let no_list = json!({ "subscribedSnssaiInfos": { "01": {} } });
        for data in [None, Some(&json!({})), Some(&other), Some(&no_list)] {
            assert_eq!(determine_dnn(data, &S1, Some("ims"), &[]), some("ims"));
            assert_eq!(determine_dnn(data, &S1, None, &[]), Ok(None));
        }
    }
}
