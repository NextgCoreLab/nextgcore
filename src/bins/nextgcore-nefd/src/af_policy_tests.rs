use super::*;
use crate::context::{nef_self, PendingSouthbound, SouthboundProducer, SouthboundRef};
use crate::tests::{
    as_scs_as, block_on, lock_globals, monitoring_request, producer_2102, requests_2102,
    reset_context, set_producers, valid_monitoring_body, verified,
};
use crate::{nef_sbi_request_handler, southbound_reconcile};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

const AF: &str = "6b1d7e3c-0000-4000-8000-0000000000a1";
const OTHER: &str = "6b1d7e3c-0000-4000-8000-0000000000a2";

const LIST: &str = r#"
nef:
  af_policy:
    - af: 6B1D7E3C-0000-4000-8000-0000000000A1
      scs_as_ids: [af1]
      events: [LOCATION_REPORTING, LOSS_OF_CONNECTIVITY]
      external_id_domains: [fl.example.com]
      external_ids: [one@example.org]
      msisdns: ["491700000001"]
    - af: inside
      scs_as_ids: [inside]
      events: [LOCATION_REPORTING]
      allow_supi: true
"#;

fn policies(text: &str, production: bool) -> Result<AfPolicies, String> {
    AfPolicies::from_root(&serde_yaml::from_str(text).unwrap(), production)
}

fn check(
    p: &AfPolicies,
    caller: Option<&str>,
    scs: &str,
    event: &str,
    ue: Value,
) -> Result<(), &'static str> {
    p.check(
        caller,
        &Asked {
            api: NorthboundApi::T8MonitoringEvent,
            scs_as_id: scs,
            monitoring_type: event,
            body: &ue,
        },
    )
}

#[test]
fn an_entry_covers_what_it_lists_and_nothing_else() {
    let p = policies(LIST, true).unwrap();
    let loc = "LOCATION_REPORTING";
    let ours = json!({"msisdn": "491700000001"});
    for ue in [
        ours.clone(),
        json!({"externalId": "any@fl.example.com"}),
        json!({"externalId": "any@FL.example.com"}),
        json!({"externalId": "one@example.org", "msisdn": "491700000001"}),
        json!({"msisdn": "491700000001", "supi": null}),
        // No UE named: a missing mandatory parameter, answered as such later.
        json!({}),
    ] {
        assert_eq!(check(&p, Some(AF), "af1", loc, ue.clone()), Ok(()), "{ue}");
    }
    for ue in [
        json!({"msisdn": "491700000002"}),
        json!({"msisdn": "+491700000001"}),
        json!({"externalId": "two@example.org"}),
        json!({"externalId": "any@evil.fl.example.com"}),
        json!({"externalId": "any@evil@fl.example.com"}),
        json!({"externalId": "fl.example.com"}),
        json!({"supi": "imsi-001010000000001"}),
        // Each identity counts, whichever would be used.
        json!({"msisdn": "491700000001", "supi": "imsi-001010000000001"}),
        json!({"externalId": "any@fl.example.com", "msisdn": "491700000002"}),
        json!({"externalId": "two@example.org", "msisdn": "491700000001"}),
        // Not a string.
        json!({"msisdn": 491700000001u64}),
    ] {
        assert_eq!(
            check(&p, Some(AF), "af1", loc, ue.clone()),
            Err("subscriber"),
            "{ue}"
        );
    }
    let supi = json!({"supi": "imsi-001010000000001"});
    assert_eq!(check(&p, Some("inside"), "inside", loc, supi), Ok(()));
    assert_eq!(
        check(&p, Some("inside"), "inside", loc, ours.clone()),
        Err("subscriber")
    );

    assert_eq!(
        check(&p, Some(AF), "inside", loc, ours.clone()),
        Err("scsAsId")
    );
    assert_eq!(
        check(&p, Some(AF), "af1", "UE_REACHABILITY", ours.clone()),
        Err("event")
    );
    assert_eq!(check(&p, Some(OTHER), "af1", loc, ours.clone()), Err("AF"));
    assert_eq!(check(&p, None, "af1", loc, ours), Err("AF"));
}

/// Without a list `production` refuses everyone and `dev` nobody. An empty list is
/// a list. What was never set refuses.
#[test]
fn without_a_list_the_profile_decides() {
    let ue = json!({"msisdn": "491700000001"});
    let ask = |p: &AfPolicies, who| check(p, who, "af1", "LOCATION_REPORTING", ue.clone());
    for text in ["{}", "nef: {}", "nef: {af_policy: }"] {
        assert_eq!(ask(&policies(text, false).unwrap(), None), Ok(()), "{text}");
        assert_eq!(
            ask(&policies(text, true).unwrap(), Some(AF)),
            Err("AF"),
            "{text}"
        );
    }
    for production in [false, true] {
        let empty = policies("nef: {af_policy: []}", production).unwrap();
        assert_eq!(ask(&empty, Some(AF)), Err("AF"));
        let list = policies(LIST, production).unwrap();
        assert_eq!(ask(&list, None), Err("AF"));
    }
    assert_eq!(ask(&AfPolicies::default(), Some(AF)), Err("AF"));
}

#[test]
fn a_malformed_policy_is_an_error_that_names_the_member() {
    let entry = |more: &str| {
        format!("nef: {{af_policy: [{{af: a, events: [LOCATION_REPORTING], {more}}}]}}")
    };
    for (text, error) in [
        ("nef: {af_policy: all}".into(), "nef.af_policy must be a list"),
        ("nef: {af_policy: [a]}".into(), "nef.af_policy[0] must be a mapping"),
        ("nef: {af_policy: [{events: [LOCATION_REPORTING]}]}".into(), "[0].af must be"),
        ("nef: {af_policy: [{af: ' ', events: [LOCATION_REPORTING]}]}".into(), "[0].af must be"),
        ("nef: {af_policy: [{af: a}]}".into(), "[0].events must name at least one"),
        ("nef: {af_policy: [{af: a, events: [LOCATION]}]}".into(), "[0].events must be a list of"),
        (entry("msisdn: ['491700000001']"), "unknown member"),
        (entry("msisdns: [491700000001]"), "[0].msisdns must be a list of"),
        (entry("msisdns: ['+491700000001']"), "[0].msisdns must be a list of"),
        (entry("external_id_domains: fl.example.com"), "[0].external_id_domains must be"),
        (entry("external_id_domains: ['*']"), "[0].external_id_domains must be"),
        (entry("external_id_domains: ['a@b']"), "[0].external_id_domains must be"),
        (entry("external_ids: [b]"), "[0].external_ids must be"),
        (entry("scs_as_ids: ['']"), "[0].scs_as_ids must be"),
        (entry("allow_supi: 'yes'"), "[0].allow_supi must be true or false"),
        (
            "nef: {af_policy: [{af: a, events: [LOCATION_REPORTING]}, {af: A, events: [LOCATION_REPORTING]}]}".into(),
            "[1]: a second entry for the AF",
        ),
    ] {
        let got = policies(&text, false).expect_err(&text);
        assert!(got.contains(error), "{text}: {got}");
    }
}

#[test]
fn the_start_up_warnings_name_what_will_be_refused() {
    let cell = [AF.to_string(), "gone".to_string()];
    let warn = |text: &str, production| policies(text, production).unwrap().startup_warnings(&cell);
    let list = warn(LIST, true);
    assert_eq!(list.len(), 1, "{list:?}");
    assert!(list[0].contains("\"gone\""), "{list:?}");
    let dev = warn("{}", false);
    assert_eq!(dev.len(), 1, "{dev:?}");
    assert!(dev[0].contains("any AF may monitor any subscriber"));
    let production = warn("{}", true);
    assert!(production[0].contains("every monitoring request of every AF will be refused"));
    assert_eq!(production.len(), 3, "{production:?}");
}

/// Run `requests` in turn against a producer standing in for both the AMF and the
/// UDM, under `policies`: each answer, with how many calls the producer had by then.
fn answers(policies: AfPolicies, requests: Vec<SbiRequest>) -> Vec<(SbiResponse, usize)> {
    let _guard = lock_globals();
    southbound_reconcile::clear_for_test();
    reset_context();
    nef_self().write().unwrap().set_af_policies(policies);
    let out = as_scs_as(async {
        let ok = Arc::new(std::sync::atomic::AtomicU16::new(200));
        let (peer, uri, seen) = producer_2102(SouthboundProducer::Amf, Duration::ZERO, ok).await;
        set_producers(Some(&uri), Some(&uri));
        nef_self().write().unwrap().set_udm_sdm_uri(Some(uri));
        let mut out = Vec::new();
        for request in requests {
            let answer = nef_sbi_request_handler(request).await;
            let calls = seen.lock().unwrap().len();
            out.push((answer, calls));
        }
        assert!(requests_2102(&seen, "DELETE").is_empty());
        peer.stop().await.ok();
        out
    });
    southbound_reconcile::clear_for_test();
    reset_context();
    out
}

fn t8(who: Option<&str>, member: &str, id: &str) -> SbiRequest {
    let mut body = valid_monitoring_body();
    body.as_object_mut().unwrap().remove("supi");
    body[member] = json!(id);
    let request = monitoring_request(body);
    match who {
        Some(who) => verified(request, who),
        None => request,
    }
}

fn nnef(who: &str, event: &str, member: &str, id: &str) -> SbiRequest {
    let mut sub = json!({ "eventId": event });
    sub[member] = json!(id);
    let body =
        json!({"notifUri": "http://af.example.com/n", "notifId": "n1", "nefEventSubs": [sub]});
    let request = SbiRequest::post("/nnef-eventexposure/v1/subscriptions");
    verified(request.with_json_body(&body).unwrap(), who)
}

/// Both APIs refuse with the same 403 before the UDM or the AMF is asked anything,
/// whatever is not covered. A covered request reaches the UDM.
#[test]
fn a_refusal_comes_before_any_southbound_call() {
    let supi = "imsi-001010000000001";
    let refused = vec![
        t8(Some(AF), "msisdn", "491700000002"),
        t8(Some(AF), "externalId", "two@example.org"),
        t8(Some(AF), "supi", supi),
        t8(Some(OTHER), "msisdn", "491700000001"),
        t8(None, "msisdn", "491700000001"),
        // `af1` is not the scsAsId of this one.
        t8(Some("inside"), "supi", supi),
        nnef(AF, "LOCATION_REPORT", "msisdn", "491700000002"),
        nnef(AF, "UE_REACHABILITY", "msisdn", "491700000001"),
        nnef(OTHER, "LOCATION_REPORT", "msisdn", "491700000001"),
    ];
    let got = answers(policies(LIST, true).unwrap(), refused);
    let text = got[0].0.http.content.clone();
    assert!(text.as_deref().unwrap().contains("not authorized"));
    for (i, (answer, calls)) in got.iter().enumerate() {
        assert_eq!((answer.status, *calls), (403, 0), "request {i}");
        assert_eq!(
            answer.http.content, text,
            "request {i}: one answer for every reason"
        );
    }

    // The stand-in knows no GPSI: 404 is the UDM's answer.
    let covered = vec![
        t8(Some(AF), "msisdn", "491700000001"),
        nnef(AF, "LOCATION_REPORT", "externalId", "x@fl.example.com"),
        nnef("inside", "LOCATION_REPORT", "supi", supi),
    ];
    let got = answers(policies(LIST, true).unwrap(), covered);
    let status: Vec<u16> = got.iter().map(|(a, _)| a.status).collect();
    assert_eq!(status, [404, 404, 201]);
    assert!(got[0].1 > 0, "the UDM was asked");

    // No list: `production` refuses, `dev` does not.
    for (production, status) in [(true, 403), (false, 201)] {
        let p = policies("{}", production).unwrap();
        assert_eq!(
            answers(p, vec![t8(Some(AF), "supi", supi)])[0].0.status,
            status
        );
    }
}

/// At start-up a restored subscription that the policy does not cover is removed:
/// the DELETE of a live leg is owed. A covered one stays.
#[test]
fn an_uncovered_subscription_is_removed_at_start() {
    let _guard = lock_globals();
    southbound_reconcile::clear_for_test();
    reset_context();
    let add = |owner: Option<&str>, scs: &str, event: &str, raw: Value, leg: Option<&str>| {
        let mut sub =
            NefMonitoringSubscription::new(scs, event, "http://127.0.0.1:9/af", raw.to_string())
                .with_owner_id(owner.map(str::to_string));
        sub.southbound = leg.map(|leg| SouthboundRef {
            producer: SouthboundProducer::Amf,
            subscription_id: leg.to_string(),
            delete_path: format!("/namf-evts/v1/subscriptions/{leg}"),
            producer_base: Some("http://127.0.0.1:9".to_string()),
        });
        if leg.is_none() {
            sub.pending = Some(PendingSouthbound {
                producer: SouthboundProducer::Amf,
                path: "/namf-evts/v1/subscriptions".to_string(),
                body: json!({}),
                since: crate::context::now_unix_secs(),
            });
        }
        let id = sub.id.clone();
        nef_self().read().unwrap().subscription_insert(sub).unwrap();
        id
    };
    let ours = json!({"msisdn": "491700000001"});
    let loc = "LOCATION_REPORTING";
    let left = |ids: &[String]| {
        let ctx = nef_self();
        let c = ctx.read().unwrap();
        ids.iter()
            .filter(|id| c.subscription_find(id).is_some())
            .count()
    };
    block_on(async {
        let kept = [
            add(Some(AF), "af1", loc, ours.clone(), Some("s-kept")),
            add(Some(AF), "af1", loc, ours.clone(), None),
        ];
        let removed = [
            add(Some(OTHER), "af1", loc, ours.clone(), Some("s-af")),
            add(None, "af1", loc, ours.clone(), None),
            add(Some(AF), "af2", loc, ours.clone(), None),
            add(Some(AF), "af1", "UE_REACHABILITY", ours.clone(), None),
            add(
                Some(AF),
                "af1",
                loc,
                json!({"msisdn": "491700000002"}),
                None,
            ),
        ];
        let p = policies(LIST, true).unwrap();
        assert_eq!(crate::remove_uncovered_subscriptions(&p), 5);
        assert_eq!((left(&kept), left(&removed)), (2, 0));
        let owed = southbound_reconcile::snapshot();
        let owed: Vec<&str> = owed.iter().map(|r| r.subscription_id.as_str()).collect();
        assert_eq!(owed, ["s-af"]);

        // `dev` without a list removes nothing.
        assert_eq!(
            crate::remove_uncovered_subscriptions(&AfPolicies::open()),
            0
        );
        assert_eq!(left(&kept), 2);
    });
    southbound_reconcile::clear_for_test();
    reset_context();
}

/// What start-up does with restored subscriptions: without a config file it keeps
/// them; with one, what the policy does not cover goes, all of it under `production`
/// without a list.
#[test]
fn start_up_keeps_restored_subscriptions_only_without_a_config() {
    let _guard = lock_globals();
    block_on(async {
        for (text, removed, left) in [
            ("", None, 2),
            ("logger: {level: info}", Some(2), 0),
            (LIST, Some(1), 1),
        ] {
            southbound_reconcile::clear_for_test();
            reset_context();
            for msisdn in ["491700000001", "491700000002"] {
                let raw = json!({ "msisdn": msisdn }).to_string();
                let af = "http://127.0.0.1:9/af";
                let mut sub = NefMonitoringSubscription::new("af1", "LOCATION_REPORTING", af, raw)
                    .with_owner_id(Some(AF.to_string()));
                sub.pending = Some(PendingSouthbound {
                    producer: SouthboundProducer::Amf,
                    path: "/namf-evts/v1/subscriptions".to_string(),
                    body: json!({}),
                    since: crate::context::now_unix_secs(),
                });
                let ctx = nef_self();
                ctx.read().unwrap().subscription_insert(sub).unwrap();
            }
            let root: Yaml = serde_yaml::from_str(text).unwrap();
            let policies = AfPolicies::from_root(&root, true).unwrap();
            let got = crate::apply_policy_to_restored(&root, &policies);
            assert_eq!(got, removed, "{text}");
            let ctx = nef_self();
            let stored = ctx.read().unwrap().subscriptions_pending();
            assert_eq!(stored.len(), left, "{text}");
            assert!(stored
                .iter()
                .all(|s| left == 2 || s.raw.contains("491700000001")));
        }
    });
    southbound_reconcile::clear_for_test();
    reset_context();
}

/// Demo D445A's two nefd configs cover what its AF asks for, and no more.
#[test]
fn the_d445a_configs_cover_the_demos_af() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");
    let read = |path: &str| std::fs::read_to_string(format!("{root}/{path}")).unwrap();
    let compose = read("docker/rust/configs/demo-d445a/nef.yaml").replace("@MODE@", "x");
    let overlay = read("deploy/eks/overlays/demo-d445a-fl-t8/nef.yaml");
    let config_map: Yaml = overlay
        .split("\n---\n")
        .map(|doc| serde_yaml::from_str::<Yaml>(doc).unwrap())
        .find(|doc| doc["kind"] == "ConfigMap")
        .unwrap();
    for text in [&compose, config_map["data"]["nef.yaml"].as_str().unwrap()] {
        let p = policies(text, true).unwrap();
        let af = Some("6b1d7e3c-0000-4000-8000-00000000480a");
        let ue = json!({"externalId": "ue001@fl.nextg"});
        let ask = |event| check(&p, af, "d445a-fl-af", event, ue.clone());
        assert_eq!(ask("LOSS_OF_CONNECTIVITY"), Ok(()));
        assert_eq!(ask("LOCATION_REPORTING"), Err("event"));
    }
}
