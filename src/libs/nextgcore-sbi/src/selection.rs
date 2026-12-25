//! The order in which a consumer takes the producers it discovered (#2919).
//!
//! TS 29.510 Table 6.2.6.2.4-1 NOTE 2: "The priority and capacity attributes shall be
//! used for NF selection in the same way that priority and weight are used for server
//! selection as defined in IETF RFC 2782". So the lowest `priority` goes first, and
//! among equals one is drawn at random, weighted by `capacity`. The values of the NF
//! service go before those of the NF (Table 6.1.6.2.2-1, `priority`).
//!
//! A consumer applies its own filters (slice, DNN, TAI, SUPI) first, then this order.

use rand::Rng;
use serde_json::Value;

use crate::context::{global_context, NfInstance, NfService};
use crate::nf_addressing::{service_host, service_port};
use crate::types::SbiServiceType;

/// The `priority` of a profile that states none: as good as any other.
pub const DEFAULT_PRIORITY: u16 = 0;
/// The `capacity` of a profile that states none.
pub const DEFAULT_CAPACITY: u16 = 100;

/// How producers of the same priority are ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Among {
    /// At random by capacity: each request, or each new context whose producer the
    /// consumer records, may go to another one.
    ByCapacity,
    /// By instance ID, the same in every process. For a consumer that keeps something
    /// at the producer and finds it again by selecting anew, or whose producer counts
    /// over all its consumers (an NSACF).
    Fixed,
}

/// `items` by `rank`, and among those of one rank as drawn one after the other with
/// the weights of RFC 2782: one of weight 0 has a very small chance while others have
/// a weight.
fn weighted_by<T, R: Ord>(
    items: Vec<T>,
    rank: impl Fn(&T) -> R,
    weight: impl Fn(&T) -> u16,
    rng: &mut impl Rng,
) -> Vec<T> {
    let mut left: Vec<(R, T)> = items.into_iter().map(|i| (rank(&i), i)).collect();
    // RFC 2782: those of weight 0 first within a priority.
    left.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| (weight(&a.1) != 0).cmp(&(weight(&b.1) != 0)))
    });
    let mut ordered = Vec::with_capacity(left.len());
    while let Some((best, _)) = left.first() {
        let equals = left.iter().take_while(|(r, _)| r == best).count();
        let total: u64 = left[..equals]
            .iter()
            .map(|(_, i)| u64::from(weight(i)))
            .sum();
        let point = rng.random_range(0..=total);
        let mut sum = 0;
        let drawn = left[..equals]
            .iter()
            .position(|(_, i)| {
                sum += u64::from(weight(i));
                sum >= point
            })
            .unwrap_or(0);
        ordered.push(left.remove(drawn).1);
    }
    ordered
}

/// `instances` in the order to take them, `held_back` last: priority and capacity of
/// `service` when named and stated there, else those of the NF.
pub(crate) fn order_instances<H: Ord>(
    mut instances: Vec<NfInstance>,
    service: Option<SbiServiceType>,
    among: Among,
    held_back: impl Fn(&NfInstance) -> H,
) -> Vec<NfInstance> {
    fn of(i: &NfInstance, service: Option<SbiServiceType>) -> Option<&NfService> {
        i.find_service(service?)
    }
    let priority = |i: &NfInstance| {
        of(i, service)
            .and_then(|s| s.priority)
            .unwrap_or(i.priority)
    };
    let capacity = |i: &NfInstance| {
        of(i, service)
            .and_then(|s| s.capacity)
            .unwrap_or(i.capacity)
    };
    let rank = |i: &NfInstance| (held_back(i), priority(i));
    match among {
        Among::ByCapacity => weighted_by(instances, rank, capacity, &mut rand::rng()),
        Among::Fixed => {
            instances.sort_by_cached_key(|i| (rank(i), i.id.to_ascii_lowercase()));
            instances
        }
    }
}

/// The NFProfiles of a discovery answer in the order to take them for the NF service
/// `service`, one whose endpoint just failed last. For a consumer that reads the
/// answer itself.
pub fn order_profiles<'a>(profiles: &'a [Value], service: &str, among: Among) -> Vec<&'a Value> {
    let of = |p: &'a Value| {
        p.get("nfServices")
            .and_then(Value::as_array)
            .and_then(|all| {
                all.iter().find(|s| {
                    s.get("serviceName")
                        .and_then(Value::as_str)
                        .is_some_and(|n| n.eq_ignore_ascii_case(service))
                })
            })
    };
    let stated = |p: &'a Value, key: &str| {
        of(p)
            .and_then(|s| u16_member(s, key))
            .or_else(|| u16_member(p, key))
    };
    let context = global_context();
    let rank = |p: &&'a Value| {
        let held_down = service_host(p, of(p))
            .zip(service_port(of(p)))
            .is_some_and(|(host, port)| context.endpoint_held_down(&host, port));
        (held_down, stated(p, "priority").unwrap_or(DEFAULT_PRIORITY))
    };
    let mut profiles: Vec<&Value> = profiles.iter().collect();
    match among {
        Among::ByCapacity => weighted_by(
            profiles,
            rank,
            |p| stated(p, "capacity").unwrap_or(DEFAULT_CAPACITY),
            &mut rand::rng(),
        ),
        Among::Fixed => {
            profiles.sort_by_cached_key(|p| {
                let id = p.get("nfInstanceId").and_then(Value::as_str);
                (rank(p), id.unwrap_or_default().to_ascii_lowercase())
            });
            profiles
        }
    }
}

/// The member `key` of `json`, when it is an integer from 0 to 65535.
pub(crate) fn u16_member(json: &Value, key: &str) -> Option<u16> {
    json.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NfType;
    use rand::{rngs::StdRng, SeedableRng};
    use serde_json::json;

    /// How often each of `items` (name, priority, capacity) comes first in 10000 draws.
    fn firsts(items: &[(&'static str, u16, u16)]) -> std::collections::HashMap<&'static str, u32> {
        let mut rng = StdRng::seed_from_u64(2919);
        let mut count = std::collections::HashMap::new();
        for _ in 0..10_000 {
            let order = weighted_by(items.to_vec(), |i| i.1, |i| i.2, &mut rng);
            assert_eq!(order.len(), items.len(), "nobody is lost");
            *count.entry(order[0].0).or_default() += 1;
        }
        count
    }

    #[test]
    fn among_equals_the_share_follows_the_capacity() {
        let count = firsts(&[("a", 1, 90), ("b", 1, 10)]);
        assert!((8_800..9_200).contains(&count["a"]), "{count:?}");

        let count = firsts(&[("a", 1, 0), ("b", 1, 0)]);
        assert!(!count.is_empty(), "all of weight 0: one is still taken");

        let count = firsts(&[("a", 1, 100), ("b", 1, 0)]);
        assert!(count["a"] > 9_700, "{count:?}");
    }

    #[test]
    fn the_lowest_priority_value_goes_first_whatever_the_capacity() {
        let items = [("c", 65_535, 65_535), ("b", 2, 65_535), ("a", 1, 0)];
        assert_eq!(firsts(&items)["a"], 10_000);
        let order = weighted_by(items.to_vec(), |i| i.1, |i| i.2, &mut rand::rng());
        assert_eq!(order.iter().map(|i| i.0).collect::<String>(), "abc");
    }

    fn instance(id: &str, priority: u16, service: Option<u16>) -> NfInstance {
        let mut instance = NfInstance::new(id, NfType::Udm);
        instance.priority = priority;
        let mut sdm = NfService::new("nudm-sdm", SbiServiceType::NudmSdm);
        sdm.priority = service;
        instance.add_service(sdm);
        instance
    }

    fn ids(instances: &[NfInstance]) -> Vec<&str> {
        instances.iter().map(|i| i.id.as_str()).collect()
    }

    #[test]
    fn the_service_s_priority_goes_before_that_of_the_nf() {
        let all = || vec![instance("a", 1, Some(9)), instance("b", 5, None)];
        let sdm = Some(SbiServiceType::NudmSdm);
        for among in [Among::ByCapacity, Among::Fixed] {
            let by_service = order_instances(all(), sdm, among, |_| false);
            assert_eq!(ids(&by_service), ["b", "a"]);
            let by_nf = order_instances(all(), None, among, |_| false);
            assert_eq!(ids(&by_nf), ["a", "b"]);
            let held_back = order_instances(all(), None, among, |i| i.id == "a");
            assert_eq!(ids(&held_back), ["b", "a"], "one held back goes last");
        }
    }

    #[test]
    fn the_fixed_order_does_not_depend_on_the_order_found() {
        let order = |names: [&str; 3]| {
            let found = names.map(|n| instance(n, 1, None)).to_vec();
            let order = order_instances(found, None, Among::Fixed, |_| false);
            ids(&order).join("").to_lowercase()
        };
        assert_eq!(order(["c", "a", "B"]), "abc");
        assert_eq!(order(["B", "c", "a"]), "abc");
    }

    fn profile(id: &str, host: &str, extra: Value) -> Value {
        let mut profile = json!({
            "nfInstanceId": id,
            "nfServices": [{
                "serviceName": "npcf-smpolicycontrol",
                "ipEndPoints": [{"ipv4Address": host, "port": 2919}]
            }]
        });
        for (key, value) in extra.as_object().expect("an object") {
            profile[key] = value.clone();
        }
        profile
    }

    #[test]
    fn a_discovery_answer_is_ordered_the_same_way() {
        let service = "npcf-smpolicycontrol";
        let mut answer = vec![
            profile("a", "192.0.2.1", json!({"priority": 7})),
            // Out of range or of another type: as if it was not stated.
            profile(
                "b",
                "192.0.2.2",
                json!({"priority": 70000, "capacity": "9"}),
            ),
            profile("c", "192.0.2.3", json!({"priority": 3})),
        ];
        let order = |answer: &[Value], among| {
            order_profiles(answer, service, among)
                .iter()
                .map(|p| p["nfInstanceId"].as_str().expect("an ID"))
                .collect::<String>()
        };
        for among in [Among::ByCapacity, Among::Fixed] {
            assert_eq!(order(&answer, among), "bca");
        }
        answer[0]["nfServices"][0]["priority"] = json!(0);
        answer[1]["priority"] = json!(1);
        for among in [Among::ByCapacity, Among::Fixed] {
            assert_eq!(order(&answer, among), "abc", "the service's own first");
        }
        global_context().note_endpoint_failure("192.0.2.1", 2919, true);
        for among in [Among::ByCapacity, Among::Fixed] {
            assert_eq!(order(&answer, among), "bca", "a failed one last");
        }
        global_context().clear_endpoint_failure("192.0.2.1", 2919);
        assert!(order_profiles(&[], service, Among::ByCapacity).is_empty());
    }
}
