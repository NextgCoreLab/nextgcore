//! nextgsim#476 (D443F, P5): eesd's EDN filter.

use super::*;
use std::time::Duration;

fn root(yaml: &str) -> serde_yaml::Value {
    serde_yaml::from_str(yaml).expect("yaml")
}

fn policy(yaml: &str) -> Result<Option<Policy>, String> {
    config_from_root(&root(yaml))
}

fn eas(id: &str) -> EasProfile {
    EasProfile {
        eas_id: id.into(),
        ..Default::default()
    }
}

fn peer(ip: &str) -> Option<SocketAddr> {
    Some(SocketAddr::new(ip.parse().unwrap(), 40_000))
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

const TWO_EDNS: &str = "ees:\n  edn_policy:\n    edns:\n      \
    dn-a: {sources: [172.23.0.7], eas: [eas-a]}\n      \
    dn-b: {sources: [172.23.0.8, UPF-B-Pods], eas: [eas-b, eas-b2]}\n";

fn ids(v: &[EasProfile]) -> Vec<&str> {
    v.iter().map(|e| e.eas_id.as_str()).collect()
}

#[test]
fn an_absent_or_null_policy_is_none() {
    assert_eq!(policy("{}"), Ok(None));
    assert_eq!(policy("ees: {}"), Ok(None));
    assert_eq!(policy("ees: {edn_policy: ~}"), Ok(None));
}

#[test]
fn the_policy_parses_ip_and_host_sources_in_order() {
    let p = policy(TWO_EDNS).unwrap().unwrap();
    assert_eq!(p.edns.len(), 2);
    assert_eq!(p.edns[0].name, "dn-a");
    assert_eq!(p.edns[0].sources, [Source::Ip(ip("172.23.0.7"))]);
    assert_eq!(p.edns[0].eas, ["eas-a"]);
    assert_eq!(p.edns[1].name, "dn-b");
    assert_eq!(
        p.edns[1].sources,
        [
            Source::Ip(ip("172.23.0.8")),
            Source::Host("upf-b-pods".into())
        ],
        "host names are case-insensitive"
    );
    assert_eq!(p.service_cidr, (ip("10.96.0.0"), 12));
    assert_eq!(p.hosts(), ["upf-b-pods"]);
}

#[test]
fn a_service_vip_source_is_refused_at_validation() {
    let err = policy("ees: {edn_policy: {edns: {dn-a: {sources: [10.96.0.10], eas: [eas-a]}}}}")
        .unwrap_err();
    assert!(
        err.contains("Service VIP") && err.contains("10.96.0.10"),
        "{err}"
    );
    // The range is configurable; outside it the same address is a pod address.
    let p = policy(
        "ees: {edn_policy: {service_cidr: 10.200.0.0/16, \
         edns: {dn-a: {sources: [10.96.0.10], eas: [eas-a]}}}}",
    )
    .unwrap()
    .unwrap();
    assert_eq!(p.edns[0].sources, [Source::Ip(ip("10.96.0.10"))]);
    let err = policy(
        "ees: {edn_policy: {service_cidr: 10.200.0.0/16, \
         edns: {dn-a: {sources: [10.200.3.4], eas: [eas-a]}}}}",
    )
    .unwrap_err();
    assert!(err.contains("Service VIP"), "{err}");
}

#[test]
fn malformed_policies_are_refused() {
    let cases = [
        ("ees: {edn_policy: [a]}", "must be a mapping"),
        ("ees: {edn_policy: {edns: {}}}", "non-empty mapping"),
        ("ees: {edn_policy: {}}", "non-empty mapping"),
        ("ees: {edn_policy: {edns: {dn-a: {sources: [h], eas: [e]}}, ttl: 3}}", "unknown key"),
        ("ees: {edn_policy: {edns: {dn-a: {sources: [h], eas: [e], x: 1}}}}", "unknown key"),
        ("ees: {edn_policy: {edns: {dn-a: {eas: [e]}}}}", "sources is missing"),
        ("ees: {edn_policy: {edns: {dn-a: {sources: [h]}}}}", "eas is missing"),
        ("ees: {edn_policy: {edns: {dn-a: {sources: [], eas: [e]}}}}", "non-empty list"),
        ("ees: {edn_policy: {edns: {dn-a: {sources: [h], eas: ['']}}}}", "non-empty string"),
        ("ees: {edn_policy: {edns: {dn-a: {sources: ['not a host'], eas: [e]}}}}", "neither an IP"),
        ("ees: {edn_policy: {edns: {'dn a': {sources: [h], eas: [e]}}}}", "EDN name"),
        ("ees: {edn_policy: {edns: {unmapped: {sources: [h], eas: [e]}}}}", "reserved"),
        (
            "ees: {edn_policy: {edns: {dn-a: {sources: [h1, 172.23.0.8], eas: [e1]}, \
             dn-b: {sources: [172.23.0.8], eas: [e2]}}}}",
            "in both dn-a and dn-b",
        ),
        (
            "ees: {edn_policy: {edns: {dn-a: {sources: [Upf-A], eas: [e1]}, \
             dn-b: {sources: [upf-a], eas: [e2]}}}}",
            "in both dn-a and dn-b",
        ),
        (
            "ees: {edn_policy: {edns: {dn-a: {sources: [h1], eas: [e1]}, \
             dn-b: {sources: [h2], eas: [e1]}}}}",
            "EAS \"e1\" is in both",
        ),
        ("ees: {edn_policy: {service_cidr: 10.96.0.0, edns: {dn-a: {sources: [h], eas: [e]}}}}", "service_cidr"),
        ("ees: {edn_policy: {service_cidr: 10.96.0.0/33, edns: {dn-a: {sources: [h], eas: [e]}}}}", "service_cidr"),
    ];
    for (yaml, want) in cases {
        let err = policy(yaml).expect_err(yaml);
        assert!(err.contains(want), "{yaml}: {err}");
    }
}

#[test]
fn a_request_keeps_only_the_eases_of_its_source_edn() {
    // EDN is process-global; the router test counts it too.
    let _l = lock_for_test();
    let plan = Plan::new(policy(TWO_EDNS).unwrap());
    let matched = || vec![eas("eas-a"), eas("eas-b"), eas("eas-other"), eas("eas-b2")];
    let before = EDN.get(&["dn-b"]);
    assert_eq!(
        ids(&plan.filter(peer("172.23.0.8"), matched())),
        ["eas-b", "eas-b2"]
    );
    assert_eq!(EDN.get(&["dn-b"]), before + 1);
    assert_eq!(ids(&plan.filter(peer("172.23.0.7"), matched())), ["eas-a"]);
    // The v4-mapped form of a dual-stack listener's peer is the same source.
    assert_eq!(
        ids(&plan.filter(peer("::ffff:172.23.0.7"), matched())),
        ["eas-a"]
    );
    // An EDN none of whose EASes matched keeps nothing; the ranking then refuses.
    assert!(plan
        .filter(peer("172.23.0.7"), vec![eas("eas-b")])
        .is_empty());
}

#[test]
fn an_unknown_or_missing_source_is_left_unfiltered_and_counted() {
    // EDN is process-global; the router test counts it too.
    let _l = lock_for_test();
    let plan = Plan::new(policy(TWO_EDNS).unwrap());
    let matched = || vec![eas("eas-a"), eas("eas-b")];
    let before = EDN.get(&[UNMAPPED]);
    assert_eq!(
        ids(&plan.filter(peer("172.23.0.101"), matched())),
        ["eas-a", "eas-b"]
    );
    assert_eq!(ids(&plan.filter(None, matched())), ["eas-a", "eas-b"]);
    assert!(EDN.get(&[UNMAPPED]) >= before + 2);
    // With the demo on but no policy, everything is unmapped.
    let none = Plan::new(None);
    assert_eq!(
        ids(&none.filter(peer("172.23.0.8"), matched())),
        ["eas-a", "eas-b"]
    );
}

#[test]
fn the_unmapped_warn_is_rate_limited_per_source() {
    let plan = Plan::new(None);
    let t0 = Instant::now();
    assert!(plan.warn_unmapped("172.23.0.101", t0));
    assert!(!plan.warn_unmapped("172.23.0.101", t0 + Duration::from_secs(59)));
    assert!(plan.warn_unmapped("172.23.0.102", t0 + Duration::from_secs(1)));
    assert!(plan.warn_unmapped("172.23.0.101", t0 + Duration::from_secs(60)));
    // Bounded: a flood of sources clears the memory instead of growing it.
    for i in 0..(UNMAPPED_WARN_CAP + 10) {
        plan.warn_unmapped(&format!("src-{i}"), t0);
    }
    assert!(plan.unmapped_warned.lock().unwrap().len() <= UNMAPPED_WARN_CAP);
}

#[test]
fn a_host_source_maps_once_resolved_and_keeps_its_last_good_addresses() {
    // EDN is process-global; the router test counts it too.
    let _l = lock_for_test();
    let plan = Plan::new(policy(TWO_EDNS).unwrap());
    let matched = || vec![eas("eas-a"), eas("eas-b")];
    // Not resolved yet: unmapped.
    assert_eq!(
        ids(&plan.filter(peer("10.244.1.5"), matched())),
        ["eas-a", "eas-b"]
    );
    let one: BTreeSet<IpAddr> = [ip("10.244.1.5")].into();
    assert_eq!(
        plan.record("upf-b-pods", Ok(vec![ip("10.244.1.5")])),
        Resolution::Changed(one.clone())
    );
    assert_eq!(ids(&plan.filter(peer("10.244.1.5"), matched())), ["eas-b"]);
    assert_eq!(
        plan.record("upf-b-pods", Ok(vec![ip("10.244.1.5")])),
        Resolution::Unchanged
    );
    // A DNS failure keeps the mapping, and is reported once.
    assert_eq!(
        plan.record("upf-b-pods", Err("NXDOMAIN".into())),
        Resolution::Failed {
            why: "NXDOMAIN".into(),
            kept: one.clone()
        }
    );
    assert_eq!(
        plan.record("upf-b-pods", Err("NXDOMAIN".into())),
        Resolution::StillFailing
    );
    assert_eq!(ids(&plan.filter(peer("10.244.1.5"), matched())), ["eas-b"]);
    // The pod restarts with a new IP: the next resolution follows it.
    let moved: BTreeSet<IpAddr> = [ip("10.244.2.9")].into();
    assert_eq!(
        plan.record("upf-b-pods", Ok(vec![ip("10.244.2.9")])),
        Resolution::Changed(moved)
    );
    assert_eq!(ids(&plan.filter(peer("10.244.2.9"), matched())), ["eas-b"]);
    assert_eq!(
        ids(&plan.filter(peer("10.244.1.5"), matched())),
        ["eas-a", "eas-b"]
    );
}

#[test]
fn a_resolved_service_vip_is_not_used() {
    // EDN is process-global; the router test counts it too.
    let _l = lock_for_test();
    let plan = Plan::new(policy(TWO_EDNS).unwrap());
    // Only a VIP: a failure, nothing mapped.
    match plan.record("upf-b-pods", Ok(vec![ip("10.96.4.4")])) {
        Resolution::Failed { why, kept } => {
            assert!(why.contains("Service VIP"), "{why}");
            assert!(kept.is_empty());
        }
        other => panic!("{other:?}"),
    }
    // So a request from the VIP is unmapped (unfiltered), not dn-b.
    assert_eq!(
        ids(&plan.filter(peer("10.96.4.4"), vec![eas("eas-a"), eas("eas-b")])),
        ["eas-a", "eas-b"]
    );
    // A mix: the pod address is used, the VIP dropped.
    assert_eq!(
        plan.record("upf-b-pods", Ok(vec![ip("10.96.4.4"), ip("10.244.1.5")])),
        Resolution::Changed([ip("10.244.1.5")].into())
    );
    // An empty answer is a failure too.
    assert!(matches!(
        plan.record("upf-b-pods", Ok(vec![])),
        Resolution::Failed { .. }
    ));
}

/// The real resolver: `localhost` resolves, a `.invalid` name (RFC 6761) fails.
#[test]
fn the_resolver_reports_success_and_failure() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ok = rt
        .block_on(resolve("localhost"))
        .expect("localhost resolves");
    assert!(ok.iter().any(|a| a.is_loopback()), "{ok:?}");
    assert!(rt.block_on(resolve("no-such-host.invalid")).is_err());
}

#[test]
fn with_the_demo_off_the_filter_is_inert() {
    let _l = lock_for_test();
    install(None);
    let before = (EDN.get(&[UNMAPPED]), EDN.get(&["dn-a"]));
    let out = filter(peer("172.23.0.7"), vec![eas("eas-a"), eas("eas-b")]);
    assert_eq!(ids(&out), ["eas-a", "eas-b"]);
    assert_eq!((EDN.get(&[UNMAPPED]), EDN.get(&["dn-a"])), before);
    assert!(spawn_resolver().is_none());
}

#[test]
fn the_demo_requires_d443a_edge_budget() {
    let reg = crate::demos::registry();
    let only_f =
        root("demo: {enabled: true, d443f-compute-upf: {enabled: true, mode: colocated-eas}}");
    let err = nextgcore_demo::DemoConfig::from_root(&only_f)
        .unwrap()
        .validate(&reg)
        .unwrap_err();
    assert!(
        matches!(
            &err,
            nextgcore_demo::DemoConfigError::MissingDependency { .. }
        ),
        "{err:?}"
    );
    let both = root(
        "demo: {enabled: true, d443a-edge-budget: {enabled: true, mode: static}, \
         d443f-compute-upf: {enabled: true, mode: sessions}}",
    );
    let active = nextgcore_demo::DemoConfig::from_root(&both)
        .unwrap()
        .validate(&reg)
        .unwrap();
    assert_eq!(active.mode(DEMO_KEY), Some("sessions"));
    let bogus = root(
        "demo: {enabled: true, d443a-edge-budget: {enabled: true, mode: static}, \
         d443f-compute-upf: {enabled: true, mode: bogus}}",
    );
    let err = nextgcore_demo::DemoConfig::from_root(&bogus)
        .unwrap()
        .validate(&reg)
        .unwrap_err();
    assert!(
        matches!(&err, nextgcore_demo::DemoConfigError::UnknownMode { demo, mode, .. }
            if demo == DEMO_KEY && mode == "bogus"),
        "{err:?}"
    );
}

#[test]
fn the_metrics_body_carries_the_edn_family() {
    // EDN is process-global; the router test counts it too.
    let _l = lock_for_test();
    let plan = Plan::new(policy(TWO_EDNS).unwrap());
    plan.filter(peer("172.23.0.7"), vec![eas("eas-a")]);
    let m = render_metrics();
    assert!(m.contains("# TYPE eees_d443f_edn_total counter"), "{m}");
    assert!(m.contains("eees_d443f_edn_total{edn=\"dn-a\"}"), "{m}");
}
