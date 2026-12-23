//! nextgsim#482 PR 2: `nwdaf.fl`, its gating and the FL NF profile.
use super::*;
use nextgcore_sbi::types::UriScheme;

fn root(y: &str) -> serde_yaml::Value {
    serde_yaml::from_str(y).expect("yaml")
}

fn fl(y: &str) -> Result<FlConfig, FlConfigError> {
    parse(&root(y))
}

const CLIENT: &str = "nwdaf: {fl: {capability: client}}";
const SERVER: &str = "nwdaf: {fl: {capability: server}}";

/// The gating matrix: with the demo off nothing is parsed, so even an invalid
/// `nwdaf.fl` is only ignored; with the demo on and no `nwdaf.fl`, FL is off.
#[test]
fn fl_is_read_only_with_the_demo_on() {
    let on = Some("federated");
    let invalid = "nwdaf: {fl: {capability: both, bogus: 1}}";
    assert_eq!(
        resolve(None, &root("nwdaf: {}"), Role::Both, true),
        Ok(Plan::Off)
    );
    assert_eq!(
        resolve(None, &root(CLIENT), Role::Both, true),
        Ok(Plan::Ignored)
    );
    assert_eq!(
        resolve(None, &root(invalid), Role::Anlf, false),
        Ok(Plan::Ignored)
    );
    assert_eq!(
        resolve(on, &root("nwdaf: {}"), Role::Anlf, false),
        Ok(Plan::Off)
    );
    assert_eq!(
        resolve(on, &root(CLIENT), Role::Mtlf, true),
        Ok(Plan::Configured(FlConfig::new(Capability::Client)))
    );
    assert_eq!(
        resolve(Some("local-only"), &root(SERVER), Role::Both, true),
        Ok(Plan::Configured(FlConfig::new(Capability::Server)))
    );
    assert!(resolve(on, &root(invalid), Role::Both, true).is_err());
}

/// The demo key at the registry level: registered under `hfl`, `mode: bogus`
/// fails with `UnknownMode`, the kill switch wins, and a build without the
/// feature does not know the key.
#[test]
fn the_demo_key_is_registered_under_hfl() {
    let cfg = |y: &str| nextgcore_demo::DemoConfig::from_root(&root(y)).expect("parse");
    let registry = crate::demo_registry();
    assert!(registry.get(DEMO_KEY).is_some());
    let err = cfg("demo: {enabled: true, d445e-nwdaf-hfl: {enabled: true, mode: bogus}}")
        .validate(&registry)
        .expect_err("bogus must fail");
    assert!(
        matches!(&err, nextgcore_demo::DemoConfigError::UnknownMode { demo, mode, .. }
            if demo == DEMO_KEY && mode == "bogus"),
        "{err:?}"
    );
    for mode in MODES {
        let y =
            format!("demo: {{enabled: true, d445e-nwdaf-hfl: {{enabled: true, mode: {mode}}}}}");
        let on = cfg(&y).validate(&registry).expect("valid");
        assert_eq!(on.mode(DEMO_KEY), Some(*mode));
        // `nextg_demo_enabled` while the demo is on (served under `hfl`).
        let mut out = String::new();
        on.render_metrics(&mut out);
        assert!(
            out.contains(&format!(
                "nextg_demo_enabled{{demo=\"d445e-nwdaf-hfl\",mode=\"{mode}\"}} 1"
            )),
            "{out}"
        );
    }
    let off = cfg("demo: {enabled: false, d445e-nwdaf-hfl: {enabled: true, mode: federated}}")
        .validate(&registry)
        .expect("valid");
    assert!(off.is_empty(), "the kill switch leaves nothing active");
    let mut out = String::new();
    off.render_metrics(&mut out);
    assert!(out.is_empty(), "no demo series with the demo off: {out}");
    let err = cfg("demo: {enabled: true, d445e-nwdaf-hfl: {enabled: true, mode: federated}}")
        .validate(&nextgcore_demo::DemoRegistry::default())
        .expect_err("no feature, no key");
    assert!(
        matches!(err, nextgcore_demo::DemoConfigError::UnknownKey { .. }),
        "{err:?}"
    );
}

/// TS 29.510 `FlCapabilityType` is a capability of the MTLF, and training
/// subscriptions are bound to the verified caller: an AnLF and a listener
/// without OAuth2 enforced are refused. The config is checked first.
#[test]
fn an_anlf_and_a_listener_without_oauth2_are_refused() {
    let on = Some("federated");
    assert_eq!(
        resolve(on, &root(CLIENT), Role::Anlf, true),
        Err(FlConfigError::RequiresMtlf)
    );
    assert_eq!(
        resolve(on, &root(SERVER), Role::Both, false),
        Err(FlConfigError::RequiresOauth2)
    );
    assert_eq!(
        resolve(on, &root(SERVER), Role::Mtlf, false),
        Err(FlConfigError::RequiresOauth2)
    );
    assert_eq!(
        resolve(on, &root("nwdaf: {fl: {capability: x}}"), Role::Anlf, false),
        Err(invalid("capability", "must be server or client"))
    );
}

#[test]
fn the_capability_is_required_and_only_server_or_client() {
    assert_eq!(fl("{}"), Err(FlConfigError::MissingCapability));
    assert_eq!(
        fl("{capability: server_and_client}"),
        Err(FlConfigError::UnsupportedCapability)
    );
    assert!(matches!(
        fl("{capability: 1}"),
        Err(FlConfigError::InvalidValue {
            key: "capability",
            ..
        })
    ));
    assert_eq!(fl("[]"), Err(FlConfigError::NotAMapping));
    assert_eq!(
        fl("{capability: client, rounds: 3}"),
        Err(FlConfigError::UnknownKey {
            key: "rounds".into()
        })
    );
    assert_eq!(
        Capability::Server.fl_capability_type(),
        "FL_SERVER",
        "TS 29.510 Table 6.1.6.3.19-1"
    );
    assert_eq!(Capability::Client.fl_capability_type(), "FL_CLIENT");
}

/// Every server key is refused under `capability: client`, and accepted under
/// `server`.
#[test]
fn server_keys_are_refused_on_a_client() {
    let values = [
        ("rounds_max", "3"),
        ("max_response_time_s", "3"),
        ("on_timeout", "wait"),
        ("min_clients", "3"),
        ("sample_cap", "3"),
        ("round_interval_ms", "3"),
        ("target_accuracy", "3"),
    ];
    assert_eq!(values.len(), SERVER_KEYS.len());
    for (key, v) in values {
        assert_eq!(
            fl(&format!("{{capability: client, {key}: {v}}}")),
            Err(FlConfigError::ServerOnlyKey {
                key: SERVER_KEYS
                    .iter()
                    .copied()
                    .find(|k| *k == key)
                    .expect("listed")
            }),
            "{key}"
        );
        assert!(
            fl(&format!("{{capability: server, {key}: {v}}}")).is_ok(),
            "{key}"
        );
    }
}

/// The integer keys at both edges of their ranges.
#[test]
fn integer_keys_are_range_checked() {
    let ranges: [(&str, u64, u64); 6] = [
        ("rounds_max", 1, 1000),
        ("max_response_time_s", 1, 300),
        ("min_clients", 1, 16),
        ("sample_cap", 1, 1_000_000_000),
        ("round_interval_ms", 0, 60_000),
        ("target_accuracy", 0, 100),
    ];
    for (key, min, max) in ranges {
        let at = |n: String| fl(&format!("{{capability: server, {key}: {n}}}"));
        assert!(at(min.to_string()).is_ok(), "{key}={min}");
        assert!(at(max.to_string()).is_ok(), "{key}={max}");
        assert!(at((max + 1).to_string()).is_err(), "{key}={}", max + 1);
        if min > 0 {
            assert!(at((min - 1).to_string()).is_err(), "{key}={}", min - 1);
        } else {
            assert!(at("-1".into()).is_err(), "{key}=-1");
        }
        assert!(at("x".into()).is_err(), "{key}=x");
    }
    let s = |y: &str| fl(&format!("{{capability: server, {y}}}")).expect(y);
    assert_eq!(s("rounds_max: 50").rounds_max, 50);
    assert_eq!(s("max_response_time_s: 30").max_response_time_s, 30);
    assert_eq!(s("min_clients: 3").min_clients, 3);
    assert_eq!(s("sample_cap: 600").sample_cap, 600);
    assert_eq!(s("round_interval_ms: 1000").round_interval_ms, 1000);
    assert_eq!(s("on_timeout: wait").on_timeout, OnTimeout::Wait);
    assert_eq!(
        s("on_timeout: aggregate-received").on_timeout,
        OnTimeout::AggregateReceived
    );
    assert!(fl("{capability: server, on_timeout: drop}").is_err());
    assert_eq!(s("target_accuracy: 87.5").target_accuracy, Some(87.5));
    assert!(fl("{capability: server, target_accuracy: 100.5}").is_err());
    assert!(fl("{capability: server, target_accuracy: .nan}").is_err());
    let d = FlConfig::new(Capability::Server);
    assert_eq!(
        (
            d.rounds_max,
            d.max_response_time_s,
            d.min_clients,
            d.sample_cap
        ),
        (10, 10, 2, 100_000)
    );
    assert_eq!((d.round_interval_ms, d.target_accuracy), (0, None));
    assert_eq!(d.analytics_ids, vec![AnalyticsId::NfLoad]);
}

#[test]
fn analytics_ids_must_be_trained_and_unique() {
    assert_eq!(
        fl("{capability: client, analytics_ids: [NF_LOAD]}")
            .expect("valid")
            .analytics_ids,
        vec![AnalyticsId::NfLoad]
    );
    for bad in [
        "[]",
        "[NF_LOAD, NF_LOAD]",
        "[UE_MOBILITY]",
        "[NOT_AN_EVENT]",
        "NF_LOAD",
        "[1]",
    ] {
        assert!(
            matches!(
                fl(&format!("{{capability: client, analytics_ids: {bad}}}")),
                Err(FlConfigError::InvalidValue {
                    key: "analytics_ids",
                    ..
                })
            ),
            "{bad}"
        );
    }
}

#[test]
fn the_time_interval_is_an_ordered_rfc3339_window() {
    let ok = fl("{capability: client, time_interval: \
                 {start_time: '2026-12-22T10:00:00Z', stop_time: '2026-12-22T12:00:00+01:00'}}")
    .expect("valid");
    assert_eq!(
        ok.time_interval,
        Some(TimeInterval {
            start_time: "2026-12-22T10:00:00Z".into(),
            stop_time: "2026-12-22T12:00:00+01:00".into(),
        })
    );
    for bad in [
        "{start_time: '2026-12-22T10:00:00Z', stop_time: '2026-12-22T11:00:00+01:00'}",
        "{start_time: '2026-12-22T10:00:00Z', stop_time: '2026-12-22T10:00:00Z'}",
        "{start_time: '2026-12-22T10:00:00Z'}",
        "{start_time: '2026-12-22T10:00:00Z', stop_time: tomorrow}",
        "{start_time: '2026-12-22T10:00:00Z', stop_time: '2026-12-22T11:00:00Z', x: 1}",
        "{start_time: '2026-12-22T10:00:00Z', end_time: '2026-12-22T11:00:00Z'}",
        "'2026-12-22T10:00:00Z'",
    ] {
        assert!(
            matches!(
                fl(&format!("{{capability: client, time_interval: {bad}}}")),
                Err(FlConfigError::InvalidValue {
                    key: "time_interval",
                    ..
                })
            ),
            "{bad}"
        );
    }
}

fn profile(ml: crate::MlProvision) -> Value {
    crate::build_nf_profile_for(
        "nwdaf-fl-test",
        "127.0.0.1",
        7815,
        UriScheme::Http,
        &crate::spec_allowed_nf_types(),
        ml,
    )
}

const PROVISIONS: [crate::MlProvision; 3] = [
    crate::MlProvision::Offered,
    crate::MlProvision::NoMtlf,
    crate::MlProvision::NotExportable,
];

/// A client appends one `FL_CLIENT` item and the `nnwdaf-mlmodeltraining`
/// service (NWDAF consumers only); a server appends one `FL_SERVER` item and
/// no service. The rest of the profile is untouched, and the FL item is
/// never merged into the provisioning item.
#[test]
fn the_fl_profile_adds_one_item_and_a_client_service() {
    for ml in PROVISIONS {
        for cap in [Capability::Client, Capability::Server] {
            let base = profile(ml);
            let mut p = base.clone();
            advertise(
                &mut p,
                &FlConfig::new(cap),
                "nwdaf-fl-test",
                "127.0.0.1",
                7815,
                UriScheme::Http,
            );
            let before = base["nwdafInfo"]["mlAnalyticsList"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let after = p["nwdafInfo"]["mlAnalyticsList"]
                .as_array()
                .cloned()
                .expect("a list");
            assert_eq!(after.len(), before.len() + 1, "{ml:?} {cap:?}");
            assert_eq!(
                after[..before.len()],
                before[..],
                "existing items unchanged"
            );
            assert_eq!(
                after[before.len()],
                json!({
                    "mlAnalyticsIds": ["NF_LOAD"],
                    "flCapabilityType": cap.fl_capability_type()
                })
            );
            let services = p["nfServices"].as_array().expect("services");
            let base_services = base["nfServices"].as_array().expect("services");
            // A server's provisioning service names FederatedLearning as well.
            let mut want = base_services.clone();
            for s in &mut want {
                if cap == Capability::Server && s["serviceName"] == "nnwdaf-mlmodelprovision" {
                    assert_eq!(s["supportedFeatures"], "8");
                    s["supportedFeatures"] = json!("9");
                }
            }
            assert_eq!(services[..base_services.len()], want[..]);
            let added = &services[base_services.len()..];
            match cap {
                Capability::Server => assert!(added.is_empty(), "a server consumes the service"),
                Capability::Client => {
                    assert_eq!(added.len(), 1);
                    assert_eq!(added[0]["serviceName"], "nnwdaf-mlmodeltraining");
                    assert_eq!(added[0]["allowedNfTypes"], json!(["NWDAF"]));
                    assert_eq!(
                        added[0]["ipEndPoints"],
                        json!([{"ipv4Address": "127.0.0.1", "port": 7815}])
                    );
                }
            }
            let mut q = p.clone();
            q["nwdafInfo"]["mlAnalyticsList"] = base["nwdafInfo"]
                .get("mlAnalyticsList")
                .cloned()
                .unwrap_or(Value::Null);
            if base["nwdafInfo"].get("mlAnalyticsList").is_none() {
                q["nwdafInfo"]
                    .as_object_mut()
                    .expect("object")
                    .remove("mlAnalyticsList");
            }
            q["nfServices"] = base["nfServices"].clone();
            assert_eq!(q, base, "nothing else changes");
        }
    }
}

#[test]
fn a_time_interval_is_advertised_as_fl_time_interval() {
    let mut cfg = FlConfig::new(Capability::Client);
    cfg.time_interval = Some(TimeInterval {
        start_time: "2026-12-22T10:00:00Z".into(),
        stop_time: "2026-12-22T11:00:00Z".into(),
    });
    assert_eq!(
        ml_analytics_item(&cfg)["flTimeInterval"],
        json!({"startTime": "2026-12-22T10:00:00Z", "stopTime": "2026-12-22T11:00:00Z"})
    );
    assert!(ml_analytics_item(&FlConfig::new(Capability::Client))
        .get("flTimeInterval")
        .is_none());
}

/// A profile advertises only what is served (issue #109): a client only with
/// a trainer, a server only while its engine runs, nothing for an off or
/// ignored plan.
#[test]
fn fl_is_advertised_only_for_what_is_served() {
    let client = Plan::Configured(FlConfig::new(Capability::Client));
    let server = Plan::Configured(FlConfig::new(Capability::Server));
    assert_eq!(
        live_advert(&client, true, false),
        Some(&FlConfig::new(Capability::Client))
    );
    assert_eq!(live_advert(&client, false, true), None, "no trainer");
    assert_eq!(
        live_advert(&server, false, true),
        Some(&FlConfig::new(Capability::Server))
    );
    assert_eq!(live_advert(&server, true, false), None, "no engine runs");
    assert_eq!(live_advert(&Plan::Off, true, true), None);
    assert_eq!(live_advert(&Plan::Ignored, true, true), None);
}

/// The live registration does not advertise FL in this build, even with a
/// configured client installed: no trainer is installed, so the client cannot
/// train. The change that installs one (the demo data source) changes this.
#[test]
fn the_live_profile_carries_no_fl_without_a_trainer() {
    let configured = Plan::Configured(FlConfig::new(Capability::Client));
    assert!(!client::trainer_installed());
    install(configured.clone());
    assert_eq!(installed(), &configured, "the plan is installed");
    let live = crate::build_nf_profile(
        "nwdaf-fl-live",
        "127.0.0.1",
        7815,
        UriScheme::Http,
        &crate::spec_allowed_nf_types(),
    );
    let text = live.to_string();
    assert!(!text.contains("flCapabilityType"), "{text}");
    assert!(!text.contains("nnwdaf-mlmodeltraining"), "{text}");
}

/// nrfd's discovery (`ml-analytics-info-list`, TS 29.510 Table 6.2.3.2.3.1-1)
/// over the profiles built here: an FL_CLIENT query returns exactly the
/// clients and an FL_SERVER query exactly the server. The training service's
/// own `allowedNfTypes` is enforced where nrfd grants the token (TS 29.510
/// §6.1.6.2.3, ANDed with the profile's): an NWDAF is authorized, an AF is
/// not.
#[test]
fn nrfd_discovery_finds_fl_clients_and_the_server() {
    use nextgcore_nrfd::{discover_profiles, nf_manager, DiscoveryQuery, NfProfile};
    let pid = std::process::id();
    let id = |n: u32| format!("6b1d7e3c-0482-4000-8000-{:08x}{n:04x}", pid);
    let cases = [
        (id(1), Some(Capability::Server)),
        (id(2), Some(Capability::Client)),
        (id(3), Some(Capability::Client)),
        (id(4), None),
    ];
    for (nf_id, cap) in &cases {
        let mut doc = crate::build_nf_profile_for(
            nf_id,
            "127.0.0.1",
            7815,
            UriScheme::Http,
            &crate::spec_allowed_nf_types(),
            crate::MlProvision::Offered,
        );
        if let Some(cap) = cap {
            advertise(
                &mut doc,
                &FlConfig::new(*cap),
                nf_id,
                "127.0.0.1",
                7815,
                UriScheme::Http,
            );
        }
        nf_manager()
            .register(NfProfile::from_json(&doc).expect("nrfd accepts the profile"))
            .expect("register at nrfd");
    }
    let ours: Vec<String> = cases.iter().map(|(i, _)| i.clone()).collect();
    let found = |requester: &str, service: &str, fl_type: &str| -> Vec<String> {
        let mut ids: Vec<String> = discover_profiles(&DiscoveryQuery {
            target_nf_type: "NWDAF".to_string(),
            requester_nf_type: requester.to_string(),
            service_names: vec![service.to_string()],
            ml_analytics_info_list: vec![
                json!({ "mlAnalyticsIds": ["NF_LOAD"], "flCapabilityType": fl_type }),
            ],
            ..Default::default()
        })
        .iter()
        .filter_map(|p| p["nfInstanceId"].as_str().map(String::from))
        .filter(|i| ours.contains(i))
        .collect();
        ids.sort();
        ids
    };
    let clients = found("NWDAF", "nnwdaf-mlmodeltraining", "FL_CLIENT");
    let servers = found("NWDAF", "nnwdaf-mlmodelprovision", "FL_SERVER");
    let client = NfProfile::from_json(&{
        let mut doc = crate::build_nf_profile_for(
            &id(2),
            "127.0.0.1",
            7815,
            UriScheme::Http,
            &crate::spec_allowed_nf_types(),
            crate::MlProvision::Offered,
        );
        advertise(
            &mut doc,
            &FlConfig::new(Capability::Client),
            &id(2),
            "127.0.0.1",
            7815,
            UriScheme::Http,
        );
        doc
    })
    .expect("valid profile");
    for (nf_id, _) in &cases {
        let _ = nf_manager().deregister(nf_id);
    }
    assert_eq!(clients, vec![id(2), id(3)]);
    assert_eq!(servers, vec![id(1)]);
    assert_eq!(
        client.authorizes_service("NWDAF", "nnwdaf-mlmodeltraining"),
        (true, true)
    );
    assert_eq!(
        client.authorizes_service("AF", "nnwdaf-mlmodeltraining"),
        (true, false),
        "the profile admits the AF, the training service does not"
    );
}
