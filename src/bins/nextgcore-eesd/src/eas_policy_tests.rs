use super::*;
use crate::tests::{bearer_sub, block_on, jwks_for, signing_key};
use crate::{auth, ees_context_final, ees_context_init, ees_sbi_request_handler, ees_self};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::json;

const A: &str = "6b1d7e3c-0000-4000-8000-00000000b001";
const B: &str = "6b1d7e3c-0000-4000-8000-00000000b002";
const OTHER: &str = "6b1d7e3c-0000-4000-8000-00000000b003";

const LIST: &str = r#"
ees:
  eas_policy:
    - nf_instance_id: 6B1D7E3C-0000-4000-8000-00000000B001
      eas_ids: [app.example.com, two.example.com]
      addresses: [10.60.0.11, 10.60.1.0/24, "2001:db8::/32", "::ffff:192.0.2.0/120", EAS.example.com.]
    - nf_instance_id: 6b1d7e3c-0000-4000-8000-00000000b002
      eas_ids: [app.example.com]
      addresses: [198.51.100.7]
"#;

fn policies_of(text: &str, production: bool) -> Result<EasPolicies, String> {
    EasPolicies::from_root(&serde_yaml::from_str(text).unwrap(), production)
}

fn at(end_pt: serde_json::Value) -> EasProfile {
    serde_json::from_value(json!({"easId": "app.example.com", "endPt": end_pt})).unwrap()
}

#[test]
fn an_endpoint_is_compared_by_value() {
    let p = policies_of(LIST, true).unwrap();
    let check = |end_pt: serde_json::Value| p.check(Some(A), &at(end_pt));
    for end_pt in [
        json!({"ipv4Addrs": ["10.60.0.11"]}),
        json!({"ipv4Addrs": ["10.60.1.0", "10.60.1.255"]}),
        json!({"ipv6Addrs": ["2001:db8:0:0::1"]}),
        json!({"ipv6Addrs": ["::ffff:10.60.0.11"]}),
        json!({"ipv4Addrs": ["192.0.2.9"]}),
        json!({"fqdn": "eas.EXAMPLE.com"}),
        json!({"fqdn": "eas.example.com."}),
        json!({"fqdn": "10.60.0.11"}),
        json!({"uri": "https://eas.example.com:8443/a?b=c@d"}),
        json!({"uri": "http://10.60.1.9:80"}),
        json!({"uri": "http://[2001:DB8::1]:8080/x"}),
        json!({"uri": "http://[::ffff:10.60.0.11]"}),
    ] {
        assert_eq!(check(end_pt.clone()), Ok(()), "{end_pt}");
    }
    for end_pt in [
        json!({"ipv4Addrs": ["10.60.0.12"]}),
        json!({"ipv4Addrs": ["10.60.2.0"]}),
        json!({"ipv4Addrs": ["10.60.0.11", "10.60.0.12"]}),
        json!({"ipv4Addrs": ["10.60.0.11"], "ipv6Addrs": ["2001:db9::1"]}),
        json!({"ipv4Addrs": ["10.60.0.11"], "fqdn": "other.example.com"}),
        json!({"ipv6Addrs": ["::ffff:10.60.0.12"]}),
        json!({"fqdn": "eas.example.com.evil.example"}),
        json!({"fqdn": "a.eas.example.com"}),
        json!({"uri": "http://10.60.0.12/10.60.0.11"}),
        json!({"uri": "http://198.51.100.7"}),
    ] {
        assert_eq!(check(end_pt.clone()), Err("endPt"), "{end_pt}");
    }
    for end_pt in [
        json!({}),
        json!({"ipv4Addrs": []}),
        json!({"ipv4Addrs": ["10.60.0.11", "10.60.11"]}),
        json!({"ipv4Addrs": ["::1"]}),
        json!({"fqdn": "eas.example.com.."}),
        json!({"fqdn": "0177.0.0.1"}),
        json!({"uri": "http://user@eas.example.com"}),
        json!({"uri": "http://eas.example.com:80@evil.example"}),
        json!({"uri": "http://eas.example.com\\@evil.example"}),
        json!({"uri": "http://eas.example%2ecom"}),
        json!({"uri": "http:///eas.example.com"}),
        json!({"uri": "http://eas.example.com:x"}),
        json!({"uri": "http://[2001:db8::1"}),
        json!({"uri": "http://[eas.example.com]"}),
        json!({"uri": "http://[2001:db8::1]evil"}),
        json!({"uri": " http://eas.example.com"}),
        json!({"uri": "eas.example.com"}),
    ] {
        assert_eq!(check(end_pt.clone()), Err("unreadable endPt"), "{end_pt}");
    }
}

/// `0.0.0.0/0` is every IPv4 address, IPv4-mapped ones included, and no IPv6 one;
/// `::/0` the reverse.
#[test]
fn a_prefix_covers_its_own_address_family_only() {
    let v4 = Address::parse("10.0.0.1").unwrap();
    let mapped = Address::parse("::ffff:10.0.0.1").unwrap();
    let v6 = Address::parse("2001:db8::1").unwrap();
    let any4 = Allowed::parse("0.0.0.0/0").unwrap();
    let any6 = Allowed::parse("::/0").unwrap();
    let of = |any: &Allowed| [&v4, &mapped, &v6].map(|a| any.covers(a));
    assert_eq!(of(&any4), [true, true, false]);
    assert_eq!(of(&any6), [false, false, true]);
    assert!(!any4.overlaps(&any6) && !any6.overlaps(&any4));
    // The same leading bits in the other family.
    let long = Allowed::parse("a00:1::/32").unwrap();
    assert!(!long.covers(&v4) && !long.overlaps(&Allowed::parse("10.0.0.1").unwrap()));
}

#[test]
fn the_consumer_and_the_eas_id_count_too() {
    let p = policies_of(LIST, true).unwrap();
    let ours = at(json!({"ipv4Addrs": ["10.60.0.11"]}));
    assert_eq!(p.check(Some(A), &ours), Ok(()));
    // Several consumers may have one easId, each at its own addresses.
    assert_eq!(p.check(Some(B), &ours), Err("endPt"));
    let theirs = at(json!({"ipv4Addrs": ["198.51.100.7"]}));
    assert_eq!(p.check(Some(B), &theirs), Ok(()));
    assert_eq!(p.check(Some(OTHER), &ours), Err("consumer"));
    assert_eq!(p.check(None, &ours), Err("consumer"));
    let mut other_app = ours.clone();
    other_app.eas_id = "App.example.com".into();
    assert_eq!(p.check(Some(A), &other_app), Err("easId"));
}

/// Without a list `production` refuses everyone and `dev` nobody; an empty list is
/// a list.
#[test]
fn without_a_list_the_profile_decides() {
    let ours = at(json!({"ipv4Addrs": ["10.60.0.11"]}));
    for text in ["{}", "ees: {}", "ees: {eas_policy: }"] {
        let of = |production| policies_of(text, production).unwrap();
        assert_eq!(of(false).check(None, &ours), Ok(()), "{text}");
        assert_eq!(of(true).check(Some(A), &ours), Err("consumer"), "{text}");
    }
    for text in ["ees: {eas_policy: []}", LIST] {
        let dev = policies_of(text, false).unwrap();
        assert_eq!(dev.check(None, &ours), Err("consumer"), "{text}");
        assert_eq!(dev.check(Some(OTHER), &ours), Err("consumer"), "{text}");
    }
    let default = EasPolicies::default();
    assert_eq!(default.check(Some(A), &ours), Err("consumer"));
}

#[test]
fn a_malformed_policy_is_an_error_that_names_the_member() {
    let entry = |eas_ids: &str, addresses: &str, more: &str| {
        format!("ees: {{eas_policy: [{{nf_instance_id: {A}, eas_ids: {eas_ids}, addresses: {addresses}{more}}}]}}")
    };
    let mut cases = vec![
        (
            "ees: {eas_policy: all}".to_string(),
            "ees.eas_policy must be a list",
        ),
        (
            "ees: {eas_policy: [a]}".into(),
            "ees.eas_policy[0] must have the members",
        ),
        (
            "ees: {eas_policy: [{nf_instance_id: eas-1}]}".into(),
            "[0].nf_instance_id must be",
        ),
        (
            "ees: {eas_policy: [{eas_ids: [a]}]}".into(),
            "[0].nf_instance_id must be",
        ),
        (entry("[a]", "[10.0.0.1]", ", eas_id: b"), "unknown member"),
        (entry("a", "[10.0.0.1]", ""), "[0].eas_ids must be"),
        (entry("[]", "[10.0.0.1]", ""), "[0].eas_ids must be"),
        (entry("[1]", "[10.0.0.1]", ""), "[0].eas_ids must be"),
        (
            entry("[' a']", "[10.0.0.1]", ""),
            "[0].eas_ids has an empty or padded",
        ),
        (entry("[a]", "[]", ""), "[0].addresses must be"),
    ];
    for bad in [
        "10.0.0.1/33",
        "10.0.0.1/24",
        "10.0.0/24",
        "2001:db8::1/64",
        "2001:db8::/129",
        "::ffff:10.0.0.0/80",
        "eas.example.com/24",
        "'*'",
        "http://eas.example.com",
        "eas.example.com:80",
    ] {
        cases.push((
            entry("[a]", &format!("['{}']", bad.trim_matches('\'')), ""),
            "[0].addresses:",
        ));
    }
    let twice = format!(
        "ees: {{eas_policy: [{{nf_instance_id: {A}, eas_ids: [a], addresses: [e]}}, \
         {{nf_instance_id: {}, eas_ids: [b], addresses: [f]}}]}}",
        A.to_uppercase()
    );
    cases.push((twice, "[1]: a second entry for"));
    for (text, error) in cases {
        let got = policies_of(&text, false).expect_err(&text);
        assert!(got.contains(error), "{text}: {got}");
    }
}

#[test]
fn the_start_up_warnings_name_open_and_common_addresses() {
    let warn = |text: &str, production| policies_of(text, production).unwrap().startup_warnings();
    assert_eq!(warn(LIST, true), Vec::<String>::new());
    let dev = warn("{}", false);
    assert!(
        dev.len() == 1 && dev[0].contains("any consumer may register any EAS"),
        "{dev:?}"
    );
    let production = warn("{}", true);
    assert!(production.len() == 1 && production[0].contains("will be refused with 403"));

    let list = |addresses: &[&str]| {
        let entry = |(i, a): (usize, &&str)| {
            format!("{{nf_instance_id: 6b1d7e3c-0000-4000-8000-{i:012}, eas_ids: [a], addresses: ['{a}']}}")
        };
        let entries: Vec<String> = addresses.iter().enumerate().map(entry).collect();
        format!("ees: {{eas_policy: [{}]}}", entries.join(", "))
    };
    let any = warn(&list(&["0.0.0.0/0", "::/0"]), true);
    assert_eq!(any.len(), 2, "{any:?}");
    assert!(any[0].contains("[0].addresses has 0.0.0.0/0"), "{any:?}");
    assert!(any[1].contains("[1].addresses has ::/0"), "{any:?}");

    let common = warn(
        &list(&[
            "10.0.0.0/8",
            "e.example",
            "10.1.2.3",
            "E.example.",
            "11.0.0.1",
        ]),
        true,
    );
    assert_eq!(common.len(), 2, "{common:?}");
    assert!(common[0].contains("[0] and [2]") && common[1].contains("[1] and [3]"));

    // Six entries at one address: 15 pairs, ten named.
    let many = warn(&list(&["10.0.0.1"; 6]), true);
    assert_eq!(many.len(), MAX_OVERLAP_WARNINGS + 1, "{many:?}");
    assert!(
        many[MAX_OVERLAP_WARNINGS].contains("5 more pairs"),
        "{many:?}"
    );
}

/// The router with [`LIST`] in force, or what `new` is given.
struct Rig {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl Rig {
    fn new(policies: Option<EasPolicies>) -> Self {
        let _lock = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_final();
        ees_context_init(64);
        auth::set_auth_jwks(jwks_for(&signing_key(), "k1"));
        unset_policies();
        if let Some(policies) = policies {
            set_policies(policies);
        }
        Self { _lock }
    }

    fn send(&self, who: &str, request: SbiRequest, body: serde_json::Value) -> SbiResponse {
        let scope = "eees-easregistration";
        let token = bearer_sub(&signing_key(), "k1", scope, who);
        block_on(ees_sbi_request_handler(
            request
                .with_header("Authorization", token)
                .with_body(body.to_string(), "application/json"),
        ))
    }

    fn register(&self, who: &str, eas_id: &str, end_pt: serde_json::Value) -> SbiResponse {
        let body = json!({"easProf": {"easId": eas_id, "endPt": end_pt}});
        self.send(who, SbiRequest::post(format!("{PATH}/registrations")), body)
    }

    fn stored(&self) -> usize {
        ees_self().read().unwrap().live_eas().len()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        unset_policies();
        auth::clear_auth_jwks();
    }
}

const PATH: &str = "/eees-easregistration/v1";

/// A registration the list does not cover is refused with one answer, and nothing
/// is stored, so discovery cannot offer it.
#[test]
fn a_registration_outside_the_list_is_refused_and_not_stored() {
    let rig = Rig::new(Some(policies_of(LIST, true).unwrap()));
    let ours = json!({"ipv4Addrs": ["10.60.0.11"]});
    let refused = [
        rig.register(OTHER, "app.example.com", ours.clone()),
        rig.register(A, "other.example.com", ours.clone()),
        rig.register(A, "app.example.com", json!({"ipv4Addrs": ["198.51.100.7"]})),
        rig.register(
            A,
            "app.example.com",
            json!({"uri": "http://u@eas.example.com"}),
        ),
    ];
    for (i, answer) in refused.iter().enumerate() {
        assert_eq!(answer.status, 403, "{i}");
        assert_eq!(
            answer.http.content, refused[0].http.content,
            "{i}: one answer"
        );
    }
    assert_eq!(rig.stored(), 0);
    assert_eq!(rig.register(A, "app.example.com", ours).status, 201);
    assert_eq!(rig.stored(), 1);
}

#[test]
fn put_and_patch_cannot_leave_the_list() {
    let rig = Rig::new(Some(policies_of(LIST, true).unwrap()));
    let ours = json!({"ipv4Addrs": ["10.60.0.11"]});
    let created = rig.register(A, "app.example.com", ours.clone());
    let id = serde_json::from_str::<serde_json::Value>(created.http.content.as_deref().unwrap())
        .unwrap()["registrationId"]
        .clone();
    let id = id.as_str().unwrap();
    let path = format!("{PATH}/registrations/{id}");
    let put = |end_pt: serde_json::Value| {
        let body = json!({"easProf": {"easId": "app.example.com", "endPt": end_pt}});
        rig.send(A, SbiRequest::put(path.clone()), body).status
    };
    let patch = |end_pt: serde_json::Value| {
        let body = json!({"easProf": {"endPt": end_pt}});
        rig.send(A, SbiRequest::patch(path.clone()), body).status
    };
    let end_pt = || {
        let ctx = ees_self();
        let ctx = ctx.read().unwrap();
        serde_json::to_value(&ctx.eas_find(id).unwrap().eas_prof.end_pt).unwrap()
    };
    let theirs = json!({"ipv4Addrs": ["198.51.100.7"]});
    assert_eq!((put(theirs.clone()), patch(theirs)), (403, 403));
    // The merged profile counts: the stored address stays beside the new one.
    assert_eq!(patch(json!({"fqdn": "other.example.com"})), 403);
    assert_eq!(end_pt(), ours, "a refused update changes nothing");
    assert_eq!(put(json!({"ipv4Addrs": ["10.60.1.1"]})), 200);
    assert_eq!(patch(json!({"fqdn": "eas.example.com"})), 200);
    assert_eq!(
        end_pt(),
        json!({"ipv4Addrs": ["10.60.1.1"], "fqdn": "eas.example.com"})
    );
}

/// The shipped demo configs let each EAS of the demo register as itself, at its
/// address, and nothing else. The Kubernetes rows are those the EASes start from.
#[test]
fn the_demo_configs_cover_their_eases() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");
    let read = |path: &str| std::fs::read_to_string(format!("{root}/{path}")).unwrap();
    let k8s = |path: &str| {
        let text = read(&format!("deploy/eks/overlays/{path}"));
        let doc = text
            .split("\n---\n")
            .map(|doc| serde_yaml::from_str::<Value>(doc).unwrap())
            .find(|doc| doc["metadata"]["name"] == "ees-config")
            .unwrap();
        policies_of(doc["data"]["ees.yaml"].as_str().unwrap(), false).unwrap()
    };
    let compose = |demo: &str| {
        let text = read(&format!("docker/rust/configs/{demo}/ees.yaml.in"));
        policies_of(&text.replace("@MODE@", "x"), false).unwrap()
    };
    // `<easId> <address> ... <nfInstanceId> ...`, as the sidecars read them.
    let rows = |paths: &[&str]| -> Vec<(String, String, String)> {
        let text: String = paths
            .iter()
            .map(|p| read(&format!("deploy/eks/overlays/{p}")))
            .collect();
        text.lines()
            .map(|l| l.trim().trim_start_matches("value: ").trim_matches('"'))
            .filter(|l| l.starts_with("eas-"))
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let id = f.iter().find(|v| uuid::Uuid::parse_str(v).is_ok())?;
                Some((f[0].to_string(), f[1].to_string(), id.to_string()))
            })
            .collect()
    };
    let d443a = k8s("demo-d443a-edge-budget/ees.yaml");
    let d443f = k8s("demo-d443f-compute-upf/ees.yaml");
    assert_eq!(compose("demo-d443a"), d443a);
    assert_eq!(compose("demo-d443f"), d443f);
    for (policies, rows, count) in [
        (d443a, rows(&["demo-d443a-edge-budget/eas.yaml"]), 3),
        (
            k8s("demo-d443b-eas-lifecycle/ees-config.yaml"),
            rows(&["demo-d443b-eas-lifecycle/eas-config.yaml"]),
            5,
        ),
        (
            d443f,
            rows(&[
                "demo-d443f-compute-upf/patches/upf-a.yaml",
                "demo-d443f-compute-upf/patches/upf-b.yaml",
            ]),
            2,
        ),
    ] {
        assert_eq!(rows.len(), count, "{rows:?}");
        for (eas_id, address, _) in &rows {
            let mut profile = at(json!({"ipv4Addrs": [address]}));
            profile.eas_id = eas_id.clone();
            for (other, _, caller) in &rows {
                let covered = policies.check(Some(caller), &profile).is_ok();
                assert_eq!(covered, eas_id == other, "{eas_id} as {other}");
            }
        }
    }
}
