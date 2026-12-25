//! What the PCF is told of the UE's access, and when it is asked again (#2721, #2722, #2727).

use super::pcc_rules::Rig;
use super::session_release::{create, until};
use super::*;
use nextgcore_sbi::datetime::{epoch_to_rfc3339, now_epoch_secs};
use serde_json::{json, Value};

const AMF: &str = "11111111-2222-4333-8444-555555555555";
const NEW_AMF: &str = "99999999-2222-4333-8444-555555555555";

fn at(tac: &str, cell: &str) -> Value {
    let plmn = json!({ "mcc": "262", "mnc": "01" });
    json!({ "nrLocation": {
        "tai": { "plmnId": plmn, "tac": tac },
        "ncgi": { "plmnId": plmn, "nrCellId": cell },
    }})
}

fn guami(set: &str) -> Value {
    json!({ "plmnId": { "mcc": "262", "mnc": "01" }, "amfId": set })
}

fn full() -> Value {
    json!({
        "anType": "3GPP_ACCESS", "ratType": "NR",
        "servingNetwork": { "mcc": "262", "mnc": "01", "nid": "000007ed9d5" },
        "ueLocation": at("0001", "000000010"),
        "servingNfId": AMF, "guami": guami("020040"),
        "gpsi": "msisdn-491234567890", "pei": "imeisv-3540910000027300",
    })
}

/// #2721, #2722: the create to the PCF has what the AMF gave, and nothing else. Without
/// `servingNetwork` the PLMN is the one of the GUAMI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_policy_create_has_the_access_of_the_ue_2721_2722() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    let names = [
        "accessType",
        "ratType",
        "servingNetwork",
        "userLocationInfo",
        "servNfId",
        "gpsi",
        "pei",
    ];
    let mut policies = Vec::new();
    let only_guami = json!({ "guami": guami("020040") });
    let malformed = json!({
        "anType": 7, "ratType": "", "servingNetwork": { "mcc": "26", "mnc": "01" },
        "ueLocation": "here", "servingNfId": null, "guami": [], "pei": "../x",
    });
    for (psi, given) in [(5, full()), (6, json!({})), (7, only_guami), (8, malformed)] {
        let kind = "INITIAL_REQUEST";
        let mut request = create("imsi-001010000002722", psi, 1, 1, "status", kind);
        let content = request.http.content.as_deref().unwrap();
        let mut body: Value = serde_json::from_str(content).unwrap();
        for name in full().as_object().unwrap().keys() {
            body.as_object_mut().unwrap().remove(name);
        }
        policy::merge_patch(&mut body, &given);
        request.http.content = Some(body.to_string());
        assert_eq!(handle_sm_context_create(&request).await.status, 201);
        let log = seen.lock().unwrap();
        let mut creates = log.iter().filter(|(_, u, _)| u.ends_with("/sm-policies"));
        let sent: Value = serde_json::from_str(&creates.next_back().unwrap().2).unwrap();
        assert_eq!(sent["pduSessionId"], psi);
        let mut sent = sent.as_object().unwrap().clone();
        sent.retain(|name, _| names.contains(&name.as_str()));
        policies.push(Value::Object(sent));
    }
    side_effects_settled().await;
    let all = full();
    let expected = json!({
        "accessType": "3GPP_ACCESS", "ratType": "NR",
        "servingNetwork": all["servingNetwork"], "userLocationInfo": all["ueLocation"],
        "servNfId": { "servNfInstId": AMF, "guami": all["guami"] },
        "gpsi": all["gpsi"], "pei": all["pei"],
    });
    assert_eq!(policies[0], expected);
    assert_eq!(policies[1], json!({}));
    let plmn = json!({ "mcc": "262", "mnc": "01" });
    let from_guami = json!({
        "servingNetwork": plmn, "servNfId": { "guami": guami("020040") },
    });
    assert_eq!(policies[2], from_guami);
    assert_eq!(policies[3], json!({}));
    peers.stop().await.ok();
}

async fn amf_sends(rig: &Rig, body: Value) -> u16 {
    let request = SbiRequest::post("/x/modify").with_body(body.to_string(), "application/json");
    let answer = handle_sm_context_update(&rig.reference, &request).await;
    answer.status
}

/// The session is as after a create with [`full`], and the PCF provisioned `triggers`.
async fn provisioned(psi: u8, triggers: Value) -> Rig {
    let rig = Rig::new(psi, 0).await;
    crate::session_modification::update_binding(&rig.reference, |b| {
        b.access = ue_access::UeAccess::of_create(&full());
    });
    let asked = json!({ "policyCtrlReqTriggers": triggers });
    assert_eq!(rig.notify(asked).await.0, 204);
    rig
}

/// #2727: each trigger, with its attribute and nothing else. What did not change is not
/// reported again.
#[tokio::test]
async fn a_change_of_the_access_is_reported_2727() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let all = json!([
        "AC_TY_CH",
        "RAT_TY_CH",
        "PLMN_CH",
        "SCNN_CH",
        "SAREA_CH",
        "SCELL_CH"
    ]);
    let rig = provisioned(61, all).await;
    let (cell, area) = (at("0001", "000000020"), at("0002", "000000030"));
    let plmn = json!({ "mcc": "262", "mnc": "02" });
    let steps = [
        (
            json!({ "ratType": "NR_REDCAP" }),
            json!({
                "repPolicyCtrlReqTriggers": ["RAT_TY_CH"], "ratType": "NR_REDCAP",
            }),
        ),
        (
            json!({ "servingNetwork": plmn }),
            json!({
                "repPolicyCtrlReqTriggers": ["PLMN_CH"], "servingNetwork": plmn,
            }),
        ),
        (
            json!({ "ueLocation": cell }),
            json!({
                "repPolicyCtrlReqTriggers": ["SCELL_CH"], "userLocationInfo": cell,
            }),
        ),
        (
            json!({ "ueLocation": area }),
            json!({
                "repPolicyCtrlReqTriggers": ["SAREA_CH", "SCELL_CH"], "userLocationInfo": area,
            }),
        ),
        // The RAT type of the access before does not go with the new one.
        (
            json!({ "anType": "NON_3GPP_ACCESS" }),
            json!({
                "repPolicyCtrlReqTriggers": ["AC_TY_CH"], "accessType": "NON_3GPP_ACCESS",
            }),
        ),
        (
            json!({
                "servingNfId": NEW_AMF, "guami": guami("030040"),
                "smContextStatusUri": "http://127.0.0.1:9/status",
            }),
            json!({
                "repPolicyCtrlReqTriggers": ["SCNN_CH"],
                "servNfId": { "servNfInstId": NEW_AMF, "guami": guami("030040") },
            }),
        ),
    ];
    for (i, (change, report)) in steps.into_iter().enumerate() {
        assert!(amf_sends(&rig, change.clone()).await < 300, "{change}");
        let updates = rig.updates(i + 1).await;
        assert_eq!(updates[i..], [report]);
        assert!(amf_sends(&rig, change).await < 300);
    }
    assert_eq!(rig.updates(6).await.len(), 6);
    rig.pcf.stop().await.ok();
}

/// #2727: not reported: a trigger the PCF did not provision, a request that failed, and the
/// preparation of a handover. The change is recorded where the request was accepted.
#[tokio::test]
async fn what_is_no_change_for_the_pcf_is_not_reported_2727() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = provisioned(62, json!(["RAT_TY_CH"])).await;
    let access = || rig.binding().access;
    let before = access();
    let failing = json!({ "ratType": "EUTRA", "n2SmInfoType": "PATH_SWITCH_REQ" });
    assert_eq!(amf_sends(&rig, failing).await, 400);
    for state in ["PREPARING", "CANCELLED"] {
        amf_sends(&rig, json!({ "ratType": "EUTRA", "hoState": state })).await;
    }
    assert_eq!(access(), before);
    amf_sends(&rig, json!({ "ueLocation": at("0009", "000000090") })).await;
    assert_ne!(access(), before);
    assert_eq!(rig.updates(0).await, [] as [Value; 0]);

    // Not known before: no change either.
    crate::session_modification::update_binding(&rig.reference, |b| {
        b.access = Default::default();
    });
    amf_sends(&rig, json!({ "ratType": "NR" })).await;
    assert_eq!(rig.updates(0).await, [] as [Value; 0]);
    amf_sends(&rig, json!({ "ratType": "EUTRA" })).await;
    assert_eq!(rig.updates(1).await.len(), 1);
    rig.pcf.stop().await.ok();
}

fn revalidate_at(seconds_from_now: u64) -> Value {
    let time = epoch_to_rfc3339(now_epoch_secs() + seconds_from_now);
    json!({ "policyCtrlReqTriggers": ["RE_TIMEOUT"], "revalidationTime": time })
}

fn revalidation() -> Value {
    json!({ "repPolicyCtrlReqTriggers": ["RE_TIMEOUT"] })
}

/// #2727: the PCF is asked before the time, its answer is applied, and the time in the answer
/// starts the timer again. An answer without one leaves it stopped.
#[tokio::test]
async fn the_policy_is_asked_for_before_the_revalidation_time_2727() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(63, 1).await;
    let mut next = revalidate_at(5);
    next["sessRules"] = json!({ "s": {
        "sessRuleId": "s", "authSessAmbr": { "uplink": "7 Mbps", "downlink": "8 Mbps" },
    }});
    rig.answer(200, next.clone());
    let started = std::time::Instant::now();
    assert_eq!(rig.notify(revalidate_at(3)).await.0, 204);
    // The first is answered with 503.
    let updates = rig.updates(2).await;
    assert!(started.elapsed().as_secs_f32() < 3.0, "before the time");
    assert_eq!(updates, [revalidation(), revalidation()]);
    until("the answer", || rig.binding().ambr_dl_bps == 8_000_000).await;
    let held = rig.binding().pcc_decisions.revalidation_time;
    assert_eq!(held.as_deref(), next["revalidationTime"].as_str());
    let updates = rig.updates(3).await;
    assert_eq!(updates[2..], [revalidation()]);
    assert_eq!(rig.binding().pcc_decisions.revalidation_time, None);
    rig.pcf.stop().await.ok();
}

/// #2727: without the trigger there is no timer: not started, and stopped when the PCF takes
/// the trigger back. A time that passed, or that cannot be read, starts none.
#[tokio::test]
async fn no_revalidation_without_the_trigger_or_a_time_to_come_2727() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(64, 0).await;
    let mut other = revalidate_at(2);
    other["policyCtrlReqTriggers"] = json!(["RAT_TY_CH"]);
    let past = json!({
        "policyCtrlReqTriggers": ["RE_TIMEOUT"], "revalidationTime": "2020-01-01T00:00:00Z",
    });
    let unreadable = json!({ "revalidationTime": "tomorrow" });
    for decision in [other, past, unreadable] {
        assert_eq!(rig.notify(decision).await.0, 204);
        assert_eq!(rig.binding().pcc_decisions.revalidation_time, None);
    }
    rig.notify(revalidate_at(2)).await;
    assert!(rig.binding().pcc_decisions.revalidation_time.is_some());
    rig.notify(json!({ "policyCtrlReqTriggers": null })).await;
    assert_eq!(rig.binding().pcc_decisions.revalidation_time, None);
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    assert_eq!(rig.updates(0).await, [] as [Value; 0]);
    rig.pcf.stop().await.ok();
}

/// #2727: after a restart the timer runs again; a time that passed meanwhile is asked for at
/// once, also when the PCF is away for longer than one update is tried.
#[tokio::test]
async fn the_revalidation_survives_a_restart_2727() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(65, 6).await;
    rig.notify(revalidate_at(3600)).await;
    let snapshot = serde_json::to_value(rig.binding()).unwrap();
    let mut binding: context::PolicyBinding = serde_json::from_value(snapshot).unwrap();
    assert!(binding.pcc_decisions.revalidation_time.is_some());
    assert_eq!(binding.revalidation_timer, 0);
    binding.pcc_decisions.revalidation_time = Some("2020-01-01T00:00:00Z".into());
    crate::session_modification::update_binding(&rig.reference, |b| *b = binding);
    revalidation::restored();
    let updates = rig.updates(7).await;
    assert_eq!(updates.len(), 7);
    assert!(updates.iter().all(|u| *u == revalidation()));
    assert_eq!(rig.binding().pcc_decisions.revalidation_time, None);
    rig.pcf.stop().await.ok();
}

/// #2727: many sessions whose time passed while the SMF was down do not all ask at once, and
/// each is served in the end, also when the PCF is overloaded at first.
#[tokio::test]
async fn overdue_revalidations_are_held_back_2727() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    const SESSIONS: usize = 150;
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(66, 0).await;
    let counts: Arc<[AtomicUsize; 3]> = Arc::default();
    let seen = counts.clone();
    let (pcf, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |_: SbiRequest| {
        let seen = seen.clone();
        async move {
            let [open, most, all] = &*seen;
            most.fetch_max(open.fetch_add(1, SeqCst) + 1, SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            open.fetch_sub(1, SeqCst);
            let status = if all.fetch_add(1, SeqCst) < 40 {
                503
            } else {
                200
            };
            SbiResponse::with_status(status).with_body("{}", "application/json")
        }
    })
    .await;
    std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", at.port()));

    let mut overdue = rig.binding();
    overdue.pcc_decisions.revalidation_time = Some("2020-01-01T00:00:00Z".into());
    let refs: Vec<String> = (0..SESSIONS).map(|n| format!("overdue-{n}")).collect();
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.extend(refs.iter().map(|r| (r.clone(), overdue.clone())));
    }
    revalidation::restored();
    let waits = |r: &String| {
        lookup_policy_binding(r).is_some_and(|b| b.pcc_decisions.revalidation_time.is_some())
    };
    until("all answers", || !refs.iter().any(waits)).await;
    let [_, most, all] = &*counts;
    assert_eq!(all.load(SeqCst), SESSIONS + 40);
    let most = most.load(SeqCst);
    assert!((2..=revalidation::MAX_AT_THE_PCF).contains(&most), "{most}");
    pcf.stop().await.ok();
    rig.pcf.stop().await.ok();
}
