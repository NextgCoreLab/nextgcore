use super::*;
use nextgcore_nrfd::nnrf_handler::{ConsumerInstance, NfProfile};

const A: &str = "0446c000-0000-4000-8000-00000000000a";
const B: &str = "0446c000-0000-4000-8000-00000000000b";

fn yaml(text: &str) -> serde_yaml::Value {
    serde_yaml::from_str(text).unwrap()
}

fn config(instances: &str) -> serde_yaml::Value {
    yaml(&format!(
        "nwdaf:\n  demo_d446c:\n    granted_instances: {instances}\n"
    ))
}

fn all_types() -> Vec<String> {
    crate::spec_allowed_nf_types()
}

/// The profile this nwdafd builds with the demo off: nothing in this test binary
/// installs the grants.
fn profile(provision: crate::MlProvision) -> Value {
    crate::build_nf_profile_for(
        "0446c000-0000-4000-8000-000000000001",
        "127.0.0.1",
        7815,
        nextgcore_sbi::types::UriScheme::Http,
        &all_types(),
        provision,
    )
}

fn granted() -> Grants {
    resolve(
        Some("granted"),
        &config(&format!("[{A}]")),
        true,
        &all_types(),
    )
    .unwrap()
    .unwrap()
}

/// What the real NRF grant check answers for `scope` from the registered profile.
fn permits(profile: &Value, nf_type: &str, consumer: ConsumerInstance<'_>, scope: &str) -> bool {
    NfProfile::from_json(profile)
        .expect("the NRF accepts the profile")
        .authorizes_scope_for(nf_type, consumer, scope)
        .1
}

#[test]
fn the_demo_off_reads_nothing() {
    assert_eq!(resolve(None, &config("nonsense"), false, &[]), Ok(None));
}

#[test]
fn both_modes_need_access_tokens() {
    for mode in ["granted", "deny-default"] {
        assert_eq!(
            resolve(Some(mode), &config(&format!("[{A}]")), false, &all_types()),
            Err(D446cConfigError::RequiresOauth2)
        );
    }
}

#[test]
fn granted_needs_valid_instances() {
    let of = |root: &serde_yaml::Value| resolve(Some("granted"), root, true, &all_types());
    for root in [yaml("nwdaf: {}"), config("[]"), config("yes")] {
        assert_eq!(of(&root), Err(D446cConfigError::NoGrantedInstance));
    }
    for bad in [
        "agent-a",
        "12",
        "\"\"",
        "0446c000000040008000000000000000a",
        "\"{0446c000-0000-4000-8000-00000000000a}\"",
    ] {
        assert!(
            matches!(
                of(&config(&format!("[{A}, {bad}]"))),
                Err(D446cConfigError::BadInstanceId { .. })
            ),
            "{bad}"
        );
    }
    assert!(matches!(
        of(&yaml("nwdaf: {demo_d446c: {granted_instance: []}}")),
        Err(D446cConfigError::UnknownKey { .. })
    ));
    let upper = A.to_uppercase();
    assert_eq!(
        of(&config(&format!("[{upper}, {A}]"))).unwrap().unwrap(),
        Grants {
            instances: vec![A.to_string()]
        },
        "one entry, in the spelling the NRF keeps"
    );
}

#[test]
fn a_grant_that_allowed_nf_types_would_void_fails_startup() {
    let types = ["AMF".to_string()];
    let root = config(&format!("[{A}]"));
    assert_eq!(
        resolve(Some("granted"), &root, true, &types),
        Err(D446cConfigError::AfNotAllowed)
    );
    assert!(resolve(Some("deny-default"), &root, true, &types).is_ok());
}

/// `deny-default` ignores the granted instances, so an arm changes only `mode`.
#[test]
fn deny_default_grants_no_instance() {
    let grants = resolve(
        Some("deny-default"),
        &config(&format!("[{A}]")),
        true,
        &all_types(),
    )
    .unwrap()
    .unwrap();
    let mut p = profile(crate::MlProvision::Offered);
    grants.apply(&mut p);
    for scope in ["nnwdaf-analyticsinfo", "nnwdaf-eventssubscription"] {
        assert!(!permits(&p, "AF", ConsumerInstance::Proven(A), scope));
    }
    assert!(!p.to_string().contains("allowedOperationsPerNfInstance"));
}

/// The contract with the NRF: who gets which scope before and after.
#[test]
fn only_the_granted_instance_gets_analyticsinfo_from_the_nrf() {
    let before = profile(crate::MlProvision::Offered);
    let mut after = before.clone();
    let lines = granted().apply(&mut after);
    let (info, events) = ("nnwdaf-analyticsinfo", "nnwdaf-eventssubscription");
    for id in [A, B] {
        for scope in [info, events] {
            assert!(
                permits(&before, "AF", ConsumerInstance::Proven(id), scope),
                "by default every AF gets {scope}"
            );
        }
        assert!(!permits(&after, "AF", ConsumerInstance::Proven(id), events));
    }
    assert!(permits(&after, "AF", ConsumerInstance::Proven(A), info));
    assert!(!permits(&after, "AF", ConsumerInstance::Proven(B), info));
    assert!(
        !permits(&after, "AF", ConsumerInstance::Claimed(A), info),
        "naming A is not enough"
    );
    // A granted AF gets the service, not a resource-level scope of it.
    let resource = "nnwdaf-analyticsinfo:analytics:read";
    assert!(!permits(
        &after,
        "AF",
        ConsumerInstance::Proven(A),
        resource
    ));

    // Every other consumer of every service keeps what it had.
    for service in before["nfServices"].as_array().unwrap() {
        let scope = service["serviceName"].as_str().unwrap();
        for nf_type in all_types().iter().filter(|t| *t != "AF") {
            let who = ConsumerInstance::Proven(B);
            assert_eq!(
                permits(&before, nf_type, who, scope),
                permits(&after, nf_type, who, scope),
                "{nf_type} {scope}"
            );
        }
    }
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("nnwdaf-eventssubscription grants: types=[PCF,NSSF,"));
    assert!(lines[0].ends_with("(AF withheld) instances=[]"));
    assert!(lines[1].starts_with("nnwdaf-analyticsinfo grants: types=[PCF,NSSF,"));
    assert!(lines[1].ends_with(&format!("(AF withheld) instances=[{A}]")));
}

/// Services are chosen by admitting AFs: one without its own list follows the
/// profile's, and one that never admitted them is left alone.
#[test]
fn every_service_that_admits_afs_is_covered_and_no_other() {
    let mut p = json!({
        "allowedNfTypes": ["AMF", "AF"],
        "nfServices": [
            {"serviceName": "later", "allowedNfTypes": ["af", "SMF"]},
            {"serviceName": "inherits"},
            {"serviceName": "never", "allowedNfTypes": ["NWDAF"]},
        ]
    });
    granted().apply(&mut p);
    assert_eq!(
        p["nfServices"],
        json!([
            {"serviceName": "later", "allowedNfTypes": ["af", "SMF"],
             "allowedOperationsPerNfType": {"SMF": ["later"]}},
            {"serviceName": "inherits",
             "allowedOperationsPerNfType": {"AMF": ["inherits"]}},
            {"serviceName": "never", "allowedNfTypes": ["NWDAF"]},
        ])
    );
}

/// The demo off registers what a build without the feature does.
#[test]
fn the_demo_off_changes_no_profile() {
    for provision in [crate::MlProvision::Offered, crate::MlProvision::NoMtlf] {
        let before = profile(provision);
        let mut after = before.clone();
        advertise(&mut after);
        assert_eq!(before.to_string(), after.to_string());
        assert!(!after.to_string().contains("allowedOperationsPerNf"));
    }
}

#[test]
fn the_answer_line_names_the_verified_subject() {
    assert_eq!(
        answer_line("NF_LOAD", Some(A), 200),
        format!("AnalyticsInfo NF_LOAD answered 200 to {A}")
    );
    assert_eq!(
        answer_line("NF_LOAD", Some("x\ny"), 200),
        "AnalyticsInfo NF_LOAD answered 200 to <invalid token>"
    );
    assert_eq!(
        answer_line("NF_LOAD", None, 401),
        "AnalyticsInfo NF_LOAD answered 401 to <no subject>"
    );
}
