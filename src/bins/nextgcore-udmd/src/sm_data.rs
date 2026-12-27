//! The session management subscription data of one network slice and one DNN: the query
//! parameters `single-nssai` and `dnn` of sm-data (TS 29.503 §5.2.2.2.5), in a request
//! (#2786) and in the URI that a subscription monitors (#2783).

use serde_json::{json, Value};

/// The part of sm-data that a consumer asks for.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct SmDataFilter {
    slice: Option<(u64, Sd)>,
    dnn: Option<String>,
}

/// `singleNssai` and `dnn` of an `SdmSubscription`: the part of the sm-data that it is for (TS
/// 29.503 Table 6.1.6.2.3-1, #2733).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SdmFilter {
    single_nssai: Option<Value>,
    dnn: Option<String>,
}

impl SdmFilter {
    /// Of the document `subscription`; `Err` names the member that cannot be read.
    pub(crate) fn of(subscription: &Value) -> Result<Self, &'static str> {
        let single_nssai = subscription.get("singleNssai").cloned();
        if single_nssai
            .as_ref()
            .is_some_and(|s| asked_slice(s).is_none())
        {
            return Err("singleNssai");
        }
        let dnn = match subscription.get("dnn") {
            None => None,
            Some(Value::String(dnn)) if !dnn.is_empty() => Some(dnn.clone()),
            Some(_) => return Err("dnn"),
        };
        Ok(Self { single_nssai, dnn })
    }

    /// Write it to the document of the subscription.
    pub(crate) fn tell(&self, subscription: &mut Value) {
        if let Some(slice) = &self.single_nssai {
            subscription["singleNssai"] = slice.clone();
        }
        if let Some(dnn) = &self.dnn {
            subscription["dnn"] = dnn.as_str().into();
        }
    }

    /// Whether a subscription with it is told all that one with `other` is.
    pub(crate) fn covers(&self, other: &Self) -> bool {
        *self == Self::default() || self == other
    }
}

/// The SD that `single-nssai` asks for (TS 29.503 Table 6.1.3.8.3.1-1).
#[derive(Debug, PartialEq)]
enum Sd {
    /// None given: any slice with the SST.
    Any,
    /// One, in lower case. [`NO_SD`] asks for the slice without an SD.
    Is(String),
}

/// The SD that stands for none (TS 23.003 §28.4.2).
const NO_SD: &str = "ffffff";

/// The slice that the `Snssai` in `single-nssai` asks for.
fn asked_slice(snssai: &Value) -> Option<(u64, Sd)> {
    let sd = match &snssai["sd"] {
        Value::Null => Sd::Any,
        Value::String(sd) => Sd::Is(sd.to_ascii_lowercase()),
        _ => return None,
    };
    Some((snssai["sst"].as_u64()?, sd))
}

/// The Network Identifier of `dnn` in lower case, without an Operator Identifier
/// ".mnc<3 digits>.mcc<3 digits>.gprs" (TS 23.003 §9.1).
fn network_identifier(dnn: &str) -> String {
    let dnn = dnn.to_ascii_lowercase();
    let labels: Vec<&str> = dnn.split('.').collect();
    let code = |label: &str, name: &str| {
        label
            .strip_prefix(name)
            .is_some_and(|digits| digits.len() == 3 && digits.bytes().all(|b| b.is_ascii_digit()))
    };
    match labels.as_slice() {
        [network @ .., mnc, mcc, "gprs"]
            if !network.is_empty() && code(mnc, "mnc") && code(mcc, "mcc") =>
        {
            network.join(".")
        }
        _ => dnn,
    }
}

impl SmDataFilter {
    /// The filter that the query parameters give, by name; `Err` names the wrong one.
    pub(crate) fn new(param: impl Fn(&str) -> Option<String>) -> Result<Self, &'static str> {
        let slice = match param("single-nssai") {
            None => None,
            Some(snssai) => {
                let snssai = serde_json::from_str::<Value>(&snssai).ok();
                let slice = snssai.as_ref().and_then(asked_slice);
                Some(slice.ok_or("single-nssai")?)
            }
        };
        let dnn = param("dnn").map(|dnn| network_identifier(&dnn));
        Ok(Self { slice, dnn })
    }

    /// The filter in the query of the monitored URI. smfd names the slice there by `sst`
    /// and `sd`, which count as `single-nssai`, and means none by no `sd`.
    pub(crate) fn of_uri_query(query: &str) -> Result<Self, &'static str> {
        let param = |name: &str| {
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(key, _)| *key == name)
                .map(|(_, value)| nextgcore_sbi::uri_encode::decode_query_value(value))
        };
        Self::new(|name| {
            param(name).or_else(|| {
                let sst = param("sst").filter(|_| name == "single-nssai")?;
                let sst: u64 = sst.parse().ok()?;
                let sd = param("sd").unwrap_or_else(|| NO_SD.to_string());
                Some(json!({ "sst": sst, "sd": sd }).to_string())
            })
        })
    }

    /// The filter for a monitored URI with `query` in a subscription with `members`. What the
    /// query says of the slice or the DNN goes before.
    pub(crate) fn of_monitored(query: &str, members: &SdmFilter) -> Result<Self, &'static str> {
        let of_query = Self::of_uri_query(query)?;
        let slice = members.single_nssai.as_ref().and_then(asked_slice);
        // A slice without an SD is just that one here (TS 29.571 §5.4.4.2).
        let slice = slice.map(|(sst, sd)| match sd {
            Sd::Any => (sst, Sd::Is(NO_SD.to_string())),
            one => (sst, one),
        });
        let dnn = members.dnn.as_deref().map(network_identifier);
        Ok(Self {
            slice: of_query.slice.or(slice),
            dnn: of_query.dnn.or(dnn),
        })
    }

    /// What of `sm_data` it asks for: the entry of the slice, and in each entry the
    /// configuration of the DNN, or else of the wildcard DNN. An entry without one is left
    /// out. Data in another form than one entry per slice is given as it is.
    pub(crate) fn apply(&self, sm_data: &Value) -> Value {
        let entries = match sm_data {
            Value::Array(entries) => entries.clone(),
            one if one.get("singleNssai").is_some() => vec![one.clone()],
            other => return other.clone(),
        };
        if *self == Self::default() {
            return sm_data.clone();
        }
        let of_slice = |entry: &Value| {
            let Some((sst, sd)) = &self.slice else {
                return true;
            };
            let subscribed = &entry["singleNssai"];
            let same_sd = |sd: &String| {
                let subscribed = subscribed["sd"].as_str().unwrap_or(NO_SD);
                subscribed.eq_ignore_ascii_case(sd)
            };
            subscribed["sst"].as_u64() == Some(*sst)
                && match sd {
                    Sd::Any => true,
                    Sd::Is(sd) => same_sd(sd),
                }
        };
        let of_dnn = |mut entry: Value| {
            let Some(dnn) = &self.dnn else {
                return Some(entry);
            };
            let all = entry["dnnConfigurations"].as_object()?;
            let (key, configuration) = all
                .iter()
                .find(|(key, _)| network_identifier(key) == *dnn)
                .or_else(|| all.get_key_value("*"))?;
            entry["dnnConfigurations"] = json!({ key: configuration });
            Some(entry)
        };
        let asked = entries.into_iter().filter(of_slice).filter_map(of_dnn);
        Value::Array(asked.collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data() -> Value {
        json!([
            {"singleNssai": {"sst": 1}, "dnnConfigurations": {"internet": {"a": 1}, "ims": {"a": 2}}},
            {"singleNssai": {"sst": 1, "sd": "00000A"}, "dnnConfigurations": {"Internet": {"a": 3}, "*": {"a": 4}}},
            {"singleNssai": {"sst": 2}},
        ])
    }

    /// The value `a` of each configuration left, per entry, in order.
    fn left(filter: &SmDataFilter) -> Vec<Vec<u64>> {
        let left = filter.apply(&data());
        let entry = |e: &Value| {
            let all = e["dnnConfigurations"].as_object();
            let values = all.into_iter().flat_map(|all| all.values());
            let mut values: Vec<u64> = values.filter_map(|c| c["a"].as_u64()).collect();
            values.sort_unstable();
            values
        };
        left.as_array()
            .expect("entries")
            .iter()
            .map(entry)
            .collect()
    }

    #[test]
    fn the_slice_and_the_dnn_are_applied_2786() {
        let of = |snssai: Option<&str>, dnn: Option<&str>| {
            let param = |name: &str| match name {
                "single-nssai" => snssai.map(String::from),
                _ => dnn.map(String::from),
            };
            left(&SmDataFilter::new(param).expect("a filter"))
        };
        let none: Vec<Vec<u64>> = Vec::new();
        assert_eq!(of(None, None).len(), 3);
        // Without an SD it is every slice of the SST.
        assert_eq!(of(Some(r#"{"sst":1}"#), None), [[1, 2], [3, 4]]);
        assert_eq!(of(Some(r#"{"sst":1,"sd":"FFFFFF"}"#), None), [[1, 2]]);
        assert_eq!(of(Some(r#"{"sst":1,"sd":"00000a"}"#), None), [[3, 4]]);
        assert_eq!(of(Some(r#"{"sst":3}"#), None), none);
        assert_eq!(of(None, Some("internet")), [[1], [3]]);
        assert_eq!(of(None, Some("INTERNET.mnc070.mcc999.gprs")), [[1], [3]]);
        // Only the second slice has the wildcard DNN.
        assert_eq!(of(None, Some("video")), [[4]]);
        assert_eq!(of(Some(r#"{"sst":1,"sd":"ffffff"}"#), Some("video")), none);
        assert_eq!(of(Some(r#"{"sst":1}"#), Some("ims")), [[2], [4]]);
        for wrong in ["", "1", "{}", r#"{"sst":"1"}"#, r#"{"sst":1,"sd":10}"#] {
            let param = |name: &str| (name == "single-nssai").then(|| wrong.to_string());
            assert_eq!(SmDataFilter::new(param), Err("single-nssai"), "{wrong}");
        }
    }

    /// A subscription for all of it takes the place of any, one for a part only of its like.
    #[test]
    fn a_filter_covers_its_like_2733() {
        let of = |document: Value| SdmFilter::of(&document).expect("a filter");
        let (all, internet) = (of(json!({})), of(json!({ "dnn": "internet" })));
        let ims = of(json!({ "dnn": "ims" }));
        for (filter, other, covers) in [
            (&all, &internet, true),
            (&internet, &internet, true),
            (&internet, &ims, false),
            (&internet, &all, false),
        ] {
            assert_eq!(filter.covers(other), covers, "{filter:?} {other:?}");
        }
    }

    #[test]
    fn a_monitored_uri_names_the_slice_in_either_way_2783() {
        let of = |query: &str| SmDataFilter::of_uri_query(query);
        let want = Ok(SmDataFilter {
            slice: Some((1, Sd::Is("00000a".to_string()))),
            dnn: Some("internet".to_string()),
        });
        assert_eq!(of("dnn=internet&sst=1&sd=00000A"), want);
        let json = "single-nssai=%7B%22sst%22%3A1%2C%22sd%22%3A%2200000a%22%7D&dnn=internet";
        assert_eq!(of(json), want);
        let none = of("sst=1").expect("a filter");
        assert_eq!(none.slice, Some((1, Sd::Is(NO_SD.to_string()))));
        assert_eq!(of(""), Ok(SmDataFilter::default()));
        assert_eq!(of("single-nssai=x"), Err("single-nssai"));
    }

    /// Shared data (TS 29.503 `ExtendedSmSubsData`) is not taken apart, and one entry
    /// that is not in a list is.
    #[test]
    fn other_forms_of_sm_data_2786() {
        let ims = SmDataFilter::new(|name| (name == "dnn").then(|| "ims".to_string()));
        let ims = ims.expect("a filter");
        let shared = json!({"sharedSmSubsDataIds": ["99970-1"]});
        assert_eq!(ims.apply(&shared), shared);
        assert_eq!(
            ims.apply(&data()[0])[0]["dnnConfigurations"],
            json!({"ims": {"a": 2}})
        );
        assert_eq!(ims.apply(&data()[2]), json!([]));
    }
}
