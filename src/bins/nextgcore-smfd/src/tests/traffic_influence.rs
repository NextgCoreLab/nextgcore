//! A PCC rule whose traffic is to be routed to a DNAI is reported (#2739).

use super::pcc_rules::{rule, Rig, VIDEO};
use super::session_release::{create, until};
use super::*;
use serde_json::{json, Value};
use std::sync::Mutex;

/// The decision of [`rule`], with `locations` for the traffic of rule `id`.
fn steered(id: &str, precedence: u32, status: &str, locations: Value) -> Value {
    let mut decision = rule(id, precedence, VIDEO, "DOWNLINK", status);
    decision["traffContDecs"][format!("t-{id}")]["routeToLocs"] = locations;
    decision
}

fn to(dnai: &str) -> Value {
    json!([{ "dnai": dnai, "routeProfId": "profile-1" }])
}

fn report(id: &str) -> Value {
    json!({
        "pccRuleIds": [id], "ruleStatus": "ACTIVE", "failureCode": "DNAI_STEERING_ERROR",
    })
}

/// Over the UpdateNotify path: the rule is in force, and reported once for the locations it
/// has. Without any it is a rule as others are.
#[tokio::test]
async fn a_rule_with_locations_is_enforced_and_reported_2739() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(27, 0).await;
    let locations = |l: Value| json!({ "traffContDecs": { "t-A": { "routeToLocs": l } } });

    let (code, reports, _) = rig
        .notify(steered("A", 101, "DISABLED", to("edge-1")))
        .await;
    assert_eq!((code, reports), (200, json!([report("A")])));
    let held = rig.binding().pcc_sdf;
    assert_eq!(held.len(), 1);
    assert!(held[0].dl_closed, "its gate is closed");

    let other = rule("B", 102, VIDEO, "DOWNLINK", "ENABLED");
    assert_eq!(rig.notify(other).await.0, 204, "not reported again");
    let (code, reports, _) = rig.notify(locations(to("edge-2"))).await;
    assert_eq!((code, reports), (200, json!([report("A")])));
    for none in [json!([]), Value::Null] {
        assert_eq!(rig.notify(locations(none)).await.0, 204);
    }
    let (code, reports, _) = rig.notify(locations(to("edge-2"))).await;
    assert_eq!((code, reports), (200, json!([report("A")])));
    assert_eq!(rig.binding().pcc_sdf.len(), 2);

    // A rule that comes to have locations: the rest of the change is applied.
    let change = json!({
        "traffContDecs": { "t-B": { "flowStatus": "DISABLED", "routeToLocs": to("edge-1") } },
        "qosDecs": { "q-B": { "maxbrDl": "4 Mbps" } },
    });
    let (code, reports, _) = rig.notify(change).await;
    assert_eq!((code, reports), (200, json!([report("B")])));
    let held = rig.binding().pcc_sdf;
    let b = held.iter().find(|r| r.rule_id == "B").expect("rule B");
    assert_eq!((b.dl_closed, b.mbr_dl_bps), (true, 4_000_000));

    // One that the UPF has no PDR for: it does what the default flow does, after the others.
    let mut plain = steered("C", 900, "ENABLED", to("edge-1"));
    plain["qosDecs"]["q-C"] = json!({ "qosId": "q-C", "defQosFlowIndication": true });
    let (code, reports, _) = rig.notify(plain).await;
    assert_eq!((code, reports), (200, json!([report("C")])));

    // One that the UPF refuses has one report, for that.
    let refused = steered("D", 666, "ENABLED", to("edge-1"));
    let (code, reports, _) = rig.notify(refused).await;
    assert_eq!((code, reports.as_array().unwrap().len()), (200, 1));
    assert_eq!(reports[0]["pccRuleIds"], json!(["D"]));
    assert_eq!(reports[0]["ruleStatus"], "INACTIVE");
    assert_ne!(reports[0]["failureCode"], "DNAI_STEERING_ERROR");
    assert!(!rig.binding().pcc_decisions.pcc_rules.contains_key("D"));
    rig.pcf.stop().await.ok();
}

/// A rule of the create answer is reported in an update. Without the enforcement of PCC rules
/// nothing is reported, as for any other rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_of_the_create_answer_is_reported_2739() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let updates = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sink = updates.clone();
    let mut decision = steered("A", 101, "ENABLED", to("edge-1"));
    decision["sessRules"] = json!({ "r": {
        "sessRuleId": "r",
        "authDefQos": { "5qi": 9, "arp": { "priorityLevel": 8 } },
        "authSessAmbr": { "uplink": "30 Mbps", "downlink": "70 Mbps" },
    }});
    let (pcf, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
        let created = req.header.uri.ends_with("/sm-policies");
        if req.header.uri.ends_with("/update") {
            let body = req.http.content.as_deref().unwrap_or("null");
            sink.lock()
                .unwrap()
                .push(serde_json::from_str(body).unwrap());
        }
        let decision = decision.clone();
        async move {
            match created {
                true => SbiResponse::with_status(201)
                    .with_header("Location", "/npcf-smpolicycontrol/v1/sm-policies/pol-2739")
                    .with_json_body(&decision)
                    .unwrap(),
                false => SbiResponse::with_status(200)
                    .with_json_body(&json!({}))
                    .unwrap(),
            }
        }
    })
    .await;
    std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", at.port()));
    let make = |psi: u8| async move {
        let request = create(
            "imsi-001010000027390",
            psi,
            1,
            1,
            "status",
            "INITIAL_REQUEST",
        );
        assert_eq!(handle_sm_context_create(&request).await.status, 201);
    };
    make(5).await;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(updates.lock().unwrap().is_empty());
    let _sdf = pcc_sdf::EnforcementForTest::on();
    make(6).await;
    until("the report", || !updates.lock().unwrap().is_empty()).await;
    let sent = updates.lock().unwrap().clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["ruleReports"], json!([report("A")]));
    pcf.stop().await.ok();
}
