//! The NF services of an NFProfile. They are in the array `nfServices`, which is
//! deprecated, or in the map `nfServiceList`, whose keys are the `serviceInstanceId`s
//! (TS 29.510 Table 6.1.6.2.2-1).

use serde_json::{Map, Value};
use std::collections::HashSet;

/// The attribute with the services as an array.
pub const ARRAY: &str = "nfServices";
/// The attribute with the services as a map.
pub const MAP: &str = "nfServiceList";

/// The number of the feature "Service-Map" in Nnrf_NFManagement (TS 29.510 Table 6.1.9-1).
pub const MANAGEMENT_SERVICE_MAP: u32 = 1;
/// The number of the feature "Service-Map" in Nnrf_NFDiscovery (TS 29.510 Table 6.2.9-1).
pub const DISCOVERY_SERVICE_MAP: u32 = 6;

fn instance_id(service: &Value) -> Option<&str> {
    service.get("serviceInstanceId").and_then(Value::as_str)
}

/// The services of `profile`, in whichever form it has them. With both forms, a service
/// instance that is in both counts once, as the map has it.
pub fn services_of(profile: &Value) -> Vec<&Value> {
    let map = profile.get(MAP).and_then(Value::as_object);
    let array = profile.get(ARRAY).and_then(Value::as_array);
    let mut services: Vec<&Value> = map.into_iter().flat_map(Map::values).collect();
    let in_map: HashSet<&str> = services.iter().filter_map(|s| instance_id(s)).collect();
    let array = array.into_iter().flatten();
    services.extend(array.filter(|s| instance_id(s).is_none_or(|id| !in_map.contains(id))));
    services
}

/// Give `profile` these services, in the map if `as_map`, else in the array, and take
/// the other form out. Without services it has neither, as both need one entry. The map
/// leaves out a service without its mandatory `serviceInstanceId`.
pub fn set_services(profile: &mut Value, services: Vec<Value>, as_map: bool) {
    let Some(attributes) = profile.as_object_mut() else {
        return;
    };
    attributes.remove(ARRAY);
    attributes.remove(MAP);
    if as_map {
        let map: Map<String, Value> = services
            .into_iter()
            .filter_map(|s| Some((instance_id(&s)?.to_string(), s)))
            .collect();
        if !map.is_empty() {
            attributes.insert(MAP.to_string(), Value::Object(map));
        }
    } else if !services.is_empty() {
        attributes.insert(ARRAY.to_string(), Value::Array(services));
    }
}

/// Whether `features`, a SupportedFeatures string (TS 29.571 §5.2.2), has the feature
/// `number`. The last hexadecimal digit stands for the features 1 to 4.
pub fn has_feature(features: &str, number: u32) -> bool {
    let Some(bit) = number.checked_sub(1) else {
        return false;
    };
    features
        .chars()
        .rev()
        .nth((bit / 4) as usize)
        .and_then(|c| c.to_digit(16))
        .is_some_and(|digit| digit & (1 << (bit % 4)) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn names(profile: &Value) -> Vec<&str> {
        let mut names: Vec<&str> = services_of(profile)
            .into_iter()
            .filter_map(|s| s["serviceName"].as_str())
            .collect();
        names.sort_unstable();
        names
    }

    #[test]
    fn the_services_are_read_from_either_form() {
        let a = json!({"serviceInstanceId": "1", "serviceName": "a"});
        let b = json!({"serviceInstanceId": "2", "serviceName": "b"});
        let old_a = json!({"serviceInstanceId": "1", "serviceName": "old-a"});
        assert_eq!(names(&json!({"nfServices": [a, b]})), ["a", "b"]);
        assert_eq!(
            names(&json!({"nfServiceList": {"1": a, "2": b}})),
            ["a", "b"]
        );
        let both = json!({"nfServices": [old_a, b], "nfServiceList": {"1": a}});
        assert_eq!(names(&both), ["a", "b"]);
        // Services without an ID cannot be told apart: all of the array stay.
        let nameless = json!({"serviceName": "c"});
        let both = json!({"nfServices": [nameless, nameless], "nfServiceList": {"1": a}});
        assert_eq!(names(&both), ["a", "c", "c"]);
        assert!(names(&json!({"nfServices": {}, "nfServiceList": []})).is_empty());
        assert!(names(&json!({})).is_empty());
    }

    #[test]
    fn the_services_are_written_in_one_form() {
        let a = json!({"serviceInstanceId": "1", "serviceName": "a"});
        let mut profile = json!({"nfType": "SMF", "nfServices": [a]});
        set_services(&mut profile, vec![a.clone()], true);
        assert_eq!(profile, json!({"nfType": "SMF", "nfServiceList": {"1": a}}));
        set_services(&mut profile, vec![a.clone()], false);
        assert_eq!(profile, json!({"nfType": "SMF", "nfServices": [a]}));
        for as_map in [true, false] {
            let mut profile = json!({"nfType": "SMF", "nfServices": [a]});
            set_services(&mut profile, Vec::new(), as_map);
            assert_eq!(profile, json!({"nfType": "SMF"}));
        }
    }

    #[test]
    fn a_feature_is_a_bit_counted_from_the_last_digit() {
        assert!(has_feature("1", 1));
        assert!(!has_feature("1", 6));
        assert!(has_feature("20", 6));
        assert!(has_feature("2b", 6) && has_feature("2B", 4));
        assert!(!has_feature("2b", 3));
        assert!(!has_feature("20", 9));
        assert!(!has_feature("", 1) && !has_feature("zz", 1) && !has_feature("1", 0));
    }
}
