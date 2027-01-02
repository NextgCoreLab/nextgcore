//! AF app sessions through pcfd's real router, against an SMF that merges the
//! decisions it is sent into what it holds, as TS 29.512 §4.2.6.1 has it.

use super::*;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// What the SMF was sent and holds.
#[derive(Default)]
struct SmfState {
    /// The PCC rules in force there.
    rules: serde_json::Map<String, serde_json::Value>,
    qos: serde_json::Map<String, serde_json::Value>,
    tc: serde_json::Map<String, serde_json::Value>,
    /// Every decision received, also one it did not take.
    received: Vec<serde_json::Value>,
    /// How long it takes to answer.
    takes: Duration,
    /// How many decisions it has answered.
    answered: usize,
    /// What to answer next; 204 when there is nothing.
    answers: VecDeque<u16>,
    /// Report the rules of the next decision as failed, for this SM policy, before
    /// answering it.
    refuse_first: Option<String>,
    /// The body of the next answer, made of the rule reports it is to carry.
    report: Option<fn(serde_json::Value) -> serde_json::Value>,
    /// The `EventsNotification`s sent to the AFs, by the path they went to.
    events: Vec<(String, serde_json::Value)>,
}

type Smf = Arc<Mutex<SmfState>>;

fn merge(held: &mut serde_json::Map<String, serde_json::Value>, delta: &serde_json::Value) {
    for (id, entry) in delta.as_object().into_iter().flatten() {
        if entry.is_null() {
            held.remove(id);
        } else {
            crate::rule_status::merge_patch(
                held.entry(id.clone()).or_insert(serde_json::Value::Null),
                entry,
            );
        }
    }
}

async fn start_smf() -> (Smf, u16, nextgcore_sbi::server::SbiServer) {
    let smf: Smf = Arc::default();
    let state = smf.clone();
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let state = state.clone();
            async move {
                let body: serde_json::Value =
                    serde_json::from_str(req.http.content.as_deref().unwrap_or("null")).unwrap();
                if !req.header.uri.ends_with("/update") {
                    let uri = req.header.uri.clone();
                    state.lock().unwrap().events.push((uri, body));
                    return SbiResponse::with_status(204);
                }
                let decision = body["smPolicyDecision"].clone();
                let (answer, refuse, report) = {
                    let mut smf = state.lock().unwrap();
                    smf.received.push(decision.clone());
                    let answer = smf.answers.pop_front().unwrap_or(204);
                    if answer < 300 {
                        merge(&mut smf.rules, &decision["pccRules"]);
                        merge(&mut smf.qos, &decision["qosDecs"]);
                        merge(&mut smf.tc, &decision["traffContDecs"]);
                    }
                    (answer, smf.refuse_first.take(), smf.report.take())
                };
                if let Some(sm_policy_id) = refuse {
                    let reports: Vec<_> = decision["pccRules"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(id, _)| sbi_path::RuleReport {
                            pcc_rule_ids: vec![id.clone()],
                            rule_status: "INACTIVE".to_string(),
                            failure_code: Some("NO_QOS_FLOW_BOUND".to_string()),
                        })
                        .collect();
                    sbi_path::record_rule_reports(&sm_policy_id, &reports, "test");
                }
                let takes = state.lock().unwrap().takes;
                tokio::time::sleep(takes).await;
                state.lock().unwrap().answered += 1;
                match report {
                    Some(report) => {
                        let ids: Vec<_> = decision["pccRules"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .map(|(id, _)| id)
                            .collect();
                        SbiResponse::with_status(answer)
                            .with_json_body(&report(serde_json::json!([{
                                "pccRuleIds": ids,
                                "ruleStatus": "INACTIVE",
                                "failureCode": "NO_QOS_FLOW_BOUND",
                            }])))
                            .unwrap()
                    }
                    None => SbiResponse::with_status(answer),
                }
            }
        })
        .await;
    (smf, addr.port(), server)
}

/// Wait until `done` holds for the SMF.
async fn until(smf: &Smf, what: &str, done: impl Fn(&SmfState) -> bool) {
    for _ in 0..1000 {
        if done(&smf.lock().unwrap()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what}: {:?}", smf.lock().unwrap().received);
}

/// Send `method uri` through the router: the status, the path in the Location and the JSON.
async fn call(
    method: &str,
    uri: &str,
    body: serde_json::Value,
) -> (u16, Option<String>, serde_json::Value) {
    let req = match method {
        "PATCH" => SbiRequest::patch(uri),
        _ => SbiRequest::post(uri),
    };
    let resp = pcf_sbi_request_handler(req.with_json_body(&body).unwrap()).await;
    let json = resp
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or(serde_json::Value::Null);
    let location = resp.http.get_header("location");
    let path = location.map(|l| crate::sbi_path::path_of_location_for_test(l));
    (resp.status, path, json)
}

/// An SM policy for `ipv4`, notified at `port`. Returns the smPolicyId.
async fn sm_policy(port: u16, supi: &str, ipv4: &str) -> String {
    let (status, _, body) = call(
        "POST",
        "/npcf-smpolicycontrol/v1/sm-policies",
        serde_json::json!({
            "supi": supi,
            "pduSessionId": 5,
            "pduSessionType": "IPV4",
            "dnn": "internet",
            "notificationUri": format!("http://127.0.0.1:{port}/smf/{supi}"),
            "ipv4Address": ipv4,
            "sliceInfo": { "sst": 1 },
            "servingNetwork": { "mcc": "001", "mnc": "01" },
            "suppFeat": "0",
        }),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    body["smPolicyId"].as_str().unwrap().to_string()
}

fn component(n: u32, flow: &str) -> serde_json::Value {
    serde_json::json!({
        "medCompN": n,
        "medType": "AUDIO",
        "marBwDl": "256 Kbps",
        "marBwUl": "128 Kbps",
        "medSubComps": { "1": { "fNum": 1, "fDescs": [flow] } },
    })
}

/// Create an app session on `ipv4` with `components`; its URI.
async fn app_session(ipv4: &str, components: serde_json::Value) -> String {
    app_session_of("http://127.0.0.1:9/af", ipv4, components, &[]).await
}

/// [`app_session`] of the AF at `notif_uri`, subscribed to `events`.
async fn app_session_of(
    notif_uri: &str,
    ipv4: &str,
    components: serde_json::Value,
    events: &[&str],
) -> String {
    let events: Vec<_> = events
        .iter()
        .map(|e| serde_json::json!({ "event": e }))
        .collect();
    let mut req = serde_json::json!({
        "notifUri": notif_uri,
        "suppFeat": "0",
        "ueIpv4": ipv4,
        "medComponents": components,
    });
    if !events.is_empty() {
        req["evSubsc"] = serde_json::json!({ "events": events });
    }
    let (status, location, body) = call(
        "POST",
        "/npcf-policyauthorization/v1/app-sessions",
        serde_json::json!({ "ascReqData": req }),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    location.expect("Location")
}

async fn patch(uri: &str, change: serde_json::Value) -> (u16, serde_json::Value) {
    let (status, _, body) = call("PATCH", uri, serde_json::json!({ "ascReqData": change })).await;
    (status, body)
}

fn stored(ipv4: &str) -> PcfSess {
    let ctx = pcf_self();
    let ctx = ctx.read().unwrap();
    ctx.sess_find_by_ipv4addr(ipv4).expect("session")
}

fn setup() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    crate::test_support::init_context();
}

/// #2847: AF sessions created at the same time on one PDU session each keep their
/// rule. Each handler used to write back the copy of the session it had read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn app_sessions_created_together_all_keep_their_rules_2847() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.47";
    sm_policy(port, "imsi-001010000028470", ip).await;
    const N: usize = 32;
    let creates: Vec<_> = (0..N)
        .map(|i| {
            tokio::spawn(async move {
                let flow = format!("permit out ip from 192.0.2.{i} to assigned");
                app_session(ip, serde_json::json!({ "1": component(1, &flow) })).await
            })
        })
        .collect();
    for create in creates {
        create.await.unwrap();
    }
    assert_eq!(stored(ip).af_pcc_rules.len(), N);
    until(&smf, "every rule at the SMF", |s| s.rules.len() == N).await;
    server.stop().await.ok();
}

/// #2847: an address changed through `sess_modify` is the one the session is found by.
#[test]
fn sess_modify_reindexes_a_changed_address_2847() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::test_support::init_context();
    let ctx = pcf_self();
    let ctx = ctx.read().unwrap();
    let ue = ctx.ue_sm_add("imsi-001010000028471").unwrap();
    let id = ctx.sess_add(ue.id, 5).unwrap().id;
    let set = |ip: &str| {
        let ip: std::net::Ipv4Addr = ip.parse().unwrap();
        ctx.sess_modify(id, |s| s.ipv4addr = u32::from(ip)).unwrap();
    };
    let found = |ip: &str| ctx.sess_find_by_ipv4addr(ip).map(|s| s.id);
    set("10.45.28.48");
    assert_eq!(found("10.45.28.48"), Some(id));
    set("10.45.28.49");
    assert_eq!(
        (found("10.45.28.48"), found("10.45.28.49")),
        (None, Some(id))
    );
}

/// #2842, TS 29.514 §4.2.3.2: a PATCH changes the members it names. The component's
/// flows, its 5QI and the other component stay; a rate set to `null` and a component
/// set to `null` are gone, at the SMF too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn a_patch_of_one_rate_keeps_the_rest_of_the_app_session_2842() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.42";
    sm_policy(port, "imsi-001010000028420", ip).await;
    let (flow_1, flow_2) = (
        "permit out ip from 192.0.2.1 to assigned",
        "permit out ip from 192.0.2.2 to assigned",
    );
    let uri = app_session(
        ip,
        serde_json::json!({ "1": component(1, flow_1), "2": component(2, flow_2) }),
    )
    .await;
    until(&smf, "both rules", |s| s.rules.len() == 2).await;
    let before = smf.lock().unwrap().rules.clone();
    let rule_1 = before
        .iter()
        .find(|(_, r)| r.to_string().contains("192.0.2.1"))
        .map(|(id, _)| id.clone())
        .expect("the rule of component 1");
    let qos_1 = before[&rule_1]["refQosData"][0]
        .as_str()
        .unwrap()
        .to_string();
    let five_qi = smf.lock().unwrap().qos[&qos_1]["5qi"].clone();

    let (status, body) = patch(
        &uri,
        serde_json::json!({ "medComponents": { "1":
            { "medCompN": 1, "marBwDl": "64 Kbps", "marBwUl": null } } }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    until(&smf, "the uplink rate gone", |s| {
        s.qos[&qos_1].get("maxbrUl").is_none()
    })
    .await;
    {
        let smf = smf.lock().unwrap();
        assert_eq!(smf.rules, before, "the flows of both components");
        assert_eq!(smf.qos[&qos_1]["5qi"], five_qi);
        assert_ne!(smf.qos[&qos_1]["maxbrDl"], serde_json::Value::Null);
    }

    let (status, body) = patch(&uri, serde_json::json!({ "medComponents": { "1": null } })).await;
    assert_eq!(status, 200, "{body}");
    until(&smf, "component 1 gone", |s| !s.rules.contains_key(&rule_1)).await;
    assert_eq!(smf.lock().unwrap().rules.len(), 1);
    assert_eq!(stored(ip).af_pcc_rules.len(), 1);
    server.stop().await.ok();
}

/// #2842: an app session from a state file written before its service information was
/// kept. A PATCH of a part of a media component is refused and changes nothing; the
/// whole component, or its removal, is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn a_partial_patch_without_stored_information_is_refused_not_guessed_2842() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.43";
    sm_policy(port, "imsi-001010000028421", ip).await;
    let flow = "permit out ip from 192.0.2.1 to assigned";
    let uri = app_session(ip, serde_json::json!({ "1": component(1, flow) })).await;
    until(&smf, "the rule", |s| s.rules.len() == 1).await;
    {
        let ctx = pcf_self();
        let ctx = ctx.read().unwrap();
        let app = ctx
            .app_find_by_app_session_id(uri.rsplit('/').next().unwrap())
            .unwrap();
        ctx.app_modify(app.id, |app| app.service_info = None);
    }
    let before = stored(ip).af_pcc_rules;
    let (status, body) = patch(
        &uri,
        serde_json::json!({ "medComponents": { "1": { "medCompN": 1, "marBwDl": "64 Kbps" } } }),
    )
    .await;
    assert_eq!(
        (status, body["cause"].as_str()),
        (400, Some("INVALID_SERVICE_INFORMATION")),
        "{body}"
    );
    assert_eq!(stored(ip).af_pcc_rules, before);

    let other = "permit out ip from 192.0.2.9 to assigned";
    let (status, body) = patch(
        &uri,
        serde_json::json!({ "medComponents": { "1": component(1, other) } }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    until(&smf, "the new flow", |s| {
        s.rules
            .values()
            .any(|r| r.to_string().contains("192.0.2.9"))
    })
    .await;
    assert_eq!(stored(ip).af_pcc_rules.len(), 1);
    server.stop().await.ok();
}

/// #2854: the install fails once and the app session is deleted before the retry. The
/// SMF ends without the rule: the retry used to repeat the first body, after the
/// removal, and nothing removed the rule again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn a_retried_install_does_not_undo_a_later_removal_2854() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.54";
    sm_policy(port, "imsi-001010000028540", ip).await;
    smf.lock().unwrap().answers = VecDeque::from([500]);
    let flow = "permit out ip from 192.0.2.1 to assigned";
    let uri = app_session(ip, serde_json::json!({ "1": component(1, flow) })).await;
    until(&smf, "the first attempt", |s| s.received.len() == 1).await;
    let (status, _, _) = call("POST", &format!("{uri}/delete"), serde_json::json!({})).await;
    assert_eq!(status, 204);
    until(&smf, "the removal and the retry", |s| s.received.len() == 3).await;
    // Whatever else was still due.
    tokio::time::sleep(Duration::from_millis(600)).await;
    {
        let smf = smf.lock().unwrap();
        assert!(smf.rules.is_empty(), "{:?}", smf.received);
    }
    assert!(stored(ip).sm_removals.is_empty(), "confirmed by the SMF");
    server.stop().await.ok();
}

/// #2854: a removal the SMF did not take is repeated until it does, without another
/// change of the session, and ends when the SMF does not know the association.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn a_removal_the_smf_did_not_take_is_repeated_and_ends_2854() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    // Sent: the rule, the removal three times, then the repeats.
    for (i, (what, answers, sent, held)) in [
        ("taken on the second repeat", vec![500; 4], 6, 0),
        (
            "unknown on the first repeat",
            vec![500, 500, 500, 404],
            5,
            1,
        ),
        ("given up", vec![500; 20], 9, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let (smf, port, server) = start_smf().await;
        let ip = format!("10.45.30.{i}");
        sm_policy(port, &format!("imsi-00101000002855{i}"), &ip).await;
        let uri = app_session(&ip, serde_json::json!({ "1": component(1, FLOW) })).await;
        until(&smf, "the rule", |s| s.rules.len() == 1).await;
        smf.lock().unwrap().answers = answers.into();
        call("POST", &format!("{uri}/delete"), serde_json::json!({})).await;
        until(&smf, what, |s| s.received.len() == sent).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        {
            let smf = smf.lock().unwrap();
            assert_eq!(smf.received.len(), sent, "{what}: no more after that");
            assert_eq!(smf.rules.len(), held, "{what}");
        }
        assert_eq!(stored(&ip).sm_removals.is_empty(), what != "given up");
        server.stop().await.ok();
    }
}

/// #2854: a session that ends while its removals wait for the next repeat leaves no
/// task behind: it ends with the session, not when its pause is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn a_pausing_repeat_ends_with_its_session_2854() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.58";
    let pol = sm_policy(port, "imsi-001010000028544", ip).await;
    let uri = app_session(ip, serde_json::json!({ "1": component(1, FLOW) })).await;
    until(&smf, "the rule", |s| s.rules.len() == 1).await;
    smf.lock().unwrap().answers = vec![500; 20].into();
    call("POST", &format!("{uri}/delete"), serde_json::json!({})).await;
    // The rule, the removal three times, and four repeats; then a pause of 1.6 s.
    until(&smf, "the fourth repeat", |s| s.received.len() == 8).await;
    let retry = stored(ip).sm_removal_retry;
    assert!(retry.is_running());
    let ended = std::time::Instant::now();
    let (status, _, _) = call(
        "POST",
        &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}/delete"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, 204);
    while retry.is_running() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let took = ended.elapsed();
    assert!(took < Duration::from_millis(1200), "ended after {took:?}");
    assert_eq!(smf.lock().unwrap().received.len(), 8);
    server.stop().await.ok();
}

/// #2854: while a removal is being repeated, a later change goes to the SMF at once,
/// and takes the removal along.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn a_later_change_takes_a_due_removal_along_2854() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.55";
    sm_policy(port, "imsi-001010000028541", ip).await;
    let uri = app_session(ip, serde_json::json!({ "1": component(1, FLOW) })).await;
    until(&smf, "the rule", |s| s.rules.len() == 1).await;
    smf.lock().unwrap().answers = VecDeque::from([500, 500, 500]);
    call("POST", &format!("{uri}/delete"), serde_json::json!({})).await;
    until(&smf, "every attempt", |s| s.received.len() == 4).await;
    let other = "permit out ip from 192.0.2.2 to assigned";
    app_session(ip, serde_json::json!({ "1": component(1, other) })).await;
    until(&smf, "the new rule alone", |s| {
        s.rules.len() == 1
            && s.rules
                .values()
                .all(|r| r.to_string().contains("192.0.2.2"))
    })
    .await;
    server.stop().await.ok();
}

/// #2854: the AF is answered when its rules are stored, not when the SMF has answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn an_af_does_not_wait_for_the_smf_2854() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.57";
    sm_policy(port, "imsi-001010000028543", ip).await;
    smf.lock().unwrap().takes = Duration::from_secs(2);
    let uri = app_session(ip, serde_json::json!({ "1": component(1, FLOW) })).await;
    let change = serde_json::json!({ "1": { "medCompN": 1, "marBwDl": "64 Kbps" } });
    let (status, body) = patch(&uri, serde_json::json!({ "medComponents": change })).await;
    assert_eq!(status, 200, "{body}");
    call("POST", &format!("{uri}/delete"), serde_json::json!({})).await;
    assert_eq!(smf.lock().unwrap().answered, 0);
    until(&smf, "all three, one after the other", |s| s.answered == 3).await;
    server.stop().await.ok();
}

/// #2854: "sends the current state" leaves out a rule the SMF refused meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn a_retry_does_not_send_a_rule_the_smf_refused_2854() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.56";
    let pol = sm_policy(port, "imsi-001010000028542", ip).await;
    {
        let mut smf = smf.lock().unwrap();
        smf.answers = VecDeque::from([500]);
        smf.refuse_first = Some(pol);
    }
    let flow = "permit out ip from 192.0.2.1 to assigned";
    app_session(ip, serde_json::json!({ "1": component(1, flow) })).await;
    until(&smf, "the retry", |s| s.received.len() == 2).await;
    {
        let smf = smf.lock().unwrap();
        assert!(smf.received[0].get("pccRules").is_some());
        assert!(
            smf.received[1].get("pccRules").is_none(),
            "{:?}",
            smf.received
        );
    }
    server.stop().await.ok();
}

const FLOW: &str = "permit out ip from 192.0.2.1 to assigned";

/// An Update of the SMF about `rule`.
async fn smf_reports(pol: &str, rule: &str, triggers: &[&str], status: &str, code: Option<&str>) {
    let mut report = serde_json::json!({ "pccRuleIds": [rule], "ruleStatus": status });
    if let Some(code) = code {
        report["failureCode"] = serde_json::json!(code);
    }
    let (status, _, body) = call(
        "POST",
        &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}/update"),
        serde_json::json!({ "repPolicyCtrlReqTriggers": triggers, "ruleReports": [report] }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("lastReqRuleData").is_none(), "{body}");
}

/// Everything the AFs were sent, once nothing more can be under way.
async fn settled_events(smf: &Smf) -> Vec<(String, serde_json::Value)> {
    tokio::time::sleep(Duration::from_millis(500)).await;
    smf.lock().unwrap().events.clone()
}

/// #2845, TS 29.512 §4.2.6.5.5 and TS 29.514 §4.2.5.8: the SMF is asked to confirm the
/// resources of a subscribed AF's rule. That it took the rule tells the AF nothing; its
/// report does, once, and only the AF the rule was made for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn success_is_told_when_the_smf_reports_it_and_to_the_owner_only_2845() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.45";
    let pol = sm_policy(port, "imsi-001010000028450", ip).await;
    let af = |n: u32| format!("http://127.0.0.1:{port}/af{n}");
    let both = [crate::af_events::SUCCESS, crate::af_events::FAILURE];
    let components = || serde_json::json!({ "1": component(1, FLOW) });
    app_session_of(&af(1), ip, components(), &both).await;
    until(&smf, "the first rule", |s| s.rules.len() == 1).await;
    let rule = smf.lock().unwrap().rules.keys().next().unwrap().clone();
    {
        let smf = smf.lock().unwrap();
        let decision = smf.received.last().unwrap();
        assert_eq!(
            decision["lastReqRuleData"],
            serde_json::json!([{ "reqData": ["SUCC_RES_ALLO"], "refPccRuleIds": [rule] }])
        );
        let triggers = decision["policyCtrlReqTriggers"].as_array().unwrap();
        assert!(triggers.contains(&serde_json::json!("SUCC_RES_ALLO")));
        assert!(triggers.len() > 1, "the create's, restated: {triggers:?}");
    }
    app_session_of(&af(2), ip, components(), &both).await;
    until(&smf, "the second rule", |s| s.rules.len() == 2).await;
    assert!(
        settled_events(&smf).await.is_empty(),
        "nothing reported yet"
    );

    smf_reports(&pol, &rule, &["SUCC_RES_ALLO"], "ACTIVE", None).await;
    smf_reports(&pol, &rule, &["SUCC_RES_ALLO"], "ACTIVE", None).await;
    let events = settled_events(&smf).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].0.ends_with("/af1/notify"), "{events:?}");
    assert_eq!(
        events[0].1["evNotifs"],
        serde_json::json!([{ "event": "SUCCESSFUL_RESOURCES_ALLOCATION" }])
    );
    server.stop().await.ok();
}

/// #2845: a rule the SMF does not enforce is told as failed: in its 200 answer, in a
/// 400 ErrorReport, when it never took the decision, and in a later Update.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn a_rule_the_smf_does_not_enforce_is_told_as_failed_2845() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let partial: fn(serde_json::Value) -> serde_json::Value =
        |reports| serde_json::json!([{ "failureCause": "PCC_RULE_EVENT", "ruleReports": reports }]);
    let error: fn(serde_json::Value) -> serde_json::Value =
        |reports| serde_json::json!({ "ruleReports": reports });
    let failed = serde_json::json!({
        "evNotifs": [{ "event": "FAILED_RESOURCES_ALLOCATION" }],
        "failedResourcAllocReports": [{ "mcResourcStatus": "INACTIVE" }],
    });
    for (i, (what, answers, report)) in [
        ("200 PartialSuccessReport", vec![200], Some(partial)),
        ("400 ErrorReport", vec![400], Some(error)),
        ("400 without reports", vec![400], None),
        ("never taken", vec![500, 500, 500], None),
        ("later Update", vec![], None),
    ]
    .into_iter()
    .enumerate()
    {
        let (smf, port, server) = start_smf().await;
        let ip = format!("10.45.29.{i}");
        let pol = sm_policy(port, &format!("imsi-00101000002846{i}"), &ip).await;
        {
            let mut smf = smf.lock().unwrap();
            smf.answers = answers.into();
            smf.report = report;
        }
        app_session_of(
            &format!("http://127.0.0.1:{port}/af"),
            &ip,
            serde_json::json!({ "1": component(1, FLOW) }),
            &[crate::af_events::SUCCESS, crate::af_events::FAILURE],
        )
        .await;
        if what == "later Update" {
            until(&smf, "the rule", |s| s.rules.len() == 1).await;
            assert!(settled_events(&smf).await.is_empty());
            let rule = stored(&ip).af_pcc_rules[0].pcc_rule_id.clone();
            for _ in 0..2 {
                let code = Some("RESOURCE_RELEASED");
                smf_reports(&pol, &rule, &["RES_MO_RE"], "INACTIVE", code).await;
            }
        }
        until(&smf, what, |s| !s.events.is_empty()).await;
        let mut events = settled_events(&smf).await;
        assert_eq!(events.len(), 1, "{what}: {events:?}");
        let mut body = events.remove(0).1;
        body.as_object_mut().unwrap().remove("evSubsUri");
        assert_eq!(body, failed, "{what}");
        server.stop().await.ok();
    }
}

/// #2846, TS 29.514 §4.2.2.2, §4.2.3.2: create, PATCH and GET answer the
/// `AppSessionContext` in force: the merged service information and the events
/// subscription, with the UE identity and `notifUri` a PATCH cannot change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn the_answers_carry_the_app_session_context_in_force_2846() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (_smf, port, server) = start_smf().await;
    let ip = "10.45.28.46";
    sm_policy(port, "imsi-001010000028463", ip).await;
    let uri = app_session(ip, serde_json::json!({ "1": component(1, FLOW) })).await;
    let get = || async {
        let resp = pcf_sbi_request_handler(SbiRequest::get(&uri)).await;
        assert_eq!(resp.status, 200);
        serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap()).unwrap()
    };
    let mut want = serde_json::json!({
        "ascReqData": {
            "notifUri": "http://127.0.0.1:9/af",
            "suppFeat": "0",
            "ueIpv4": ip,
            "medComponents": { "1": component(1, FLOW) },
        },
        "ascRespData": { "suppFeat": "0" },
    });
    assert_eq!(get().await, want);

    let events = serde_json::json!({ "events": [{ "event": "FAILED_RESOURCES_ALLOCATION" }] });
    let (status, body) = patch(
        &uri,
        serde_json::json!({
            "medComponents": { "1": { "medCompN": 1, "marBwDl": "64 Kbps" } },
            "evSubsc": events,
            "ueIpv4": "10.45.28.1",
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    want["ascReqData"]["medComponents"]["1"]["marBwDl"] = serde_json::json!("64 Kbps");
    want["ascReqData"]["evSubsc"] = events;
    assert_eq!(body, want);
    assert_eq!(get().await, want);

    // An app session restored without its service information.
    {
        let ctx = pcf_self();
        let ctx = ctx.read().unwrap();
        let app = ctx
            .app_find_by_app_session_id(uri.rsplit('/').next().unwrap())
            .unwrap();
        ctx.app_modify(app.id, |app| app.service_info = None);
    }
    want["ascReqData"]
        .as_object_mut()
        .unwrap()
        .remove("medComponents");
    assert_eq!(get().await, want);
    server.stop().await.ok();
}

/// #2847: an AMF's Update that lands while a re-evaluation reads the UDR is kept. The
/// re-evaluation used to write back the association it had read before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn an_am_policy_reevaluation_keeps_a_change_made_during_its_read_2847() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let ctx = pcf_self();
    let id = {
        let ctx = ctx.read().unwrap();
        let id = ctx.ue_am_add("imsi-001010000028472").unwrap().id;
        ctx.ue_am_modify(id, |ue_am| {
            ue_am.am_policy = Some(serde_json::json!({ "rfsp": 7 }));
            ue_am.notification_uri = Some("http://127.0.0.1:9/old-amf".to_string());
        });
        id
    };
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |_req: SbiRequest| async move {
            pcf_self().read().unwrap().ue_am_modify(id, |ue_am| {
                ue_am.notification_uri = Some("http://127.0.0.1:9/new-amf".to_string());
            });
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({}))
                .unwrap()
        })
        .await;
    let udr = Producer::At("127.0.0.1".to_string(), addr.port());
    let read = |ctx: &std::sync::Arc<std::sync::RwLock<crate::context::PcfContext>>| {
        ctx.read().unwrap().ue_am_modify(id, |ue_am| ue_am.clone())
    };
    reevaluate_am_policy(&udr, read(&ctx).unwrap()).await;
    let after = read(&ctx).unwrap();
    assert_eq!(
        after.notification_uri.as_deref(),
        Some("http://127.0.0.1:9/new-amf")
    );
    assert_eq!(after.am_policy, None, "nothing is provisioned any more");
    server.stop().await.ok();
}

impl SmfState {
    /// The gate and the maximum uplink rate that the flow with `of` in its description has.
    fn gate(&self, of: &str) -> Option<(String, String)> {
        let mut rules = self.rules.values();
        let rule = rules.find(|r| r["flowInfos"].to_string().contains(of))?;
        let entry = |member: &str, map: &serde_json::Map<String, serde_json::Value>| {
            map.get(rule[member][0].as_str()?).cloned()
        };
        let status = entry("refTcData", &self.tc)?["flowStatus"].clone();
        let rate = entry("refQosData", &self.qos)?["maxbrUl"].clone();
        Some((status.as_str()?.into(), rate.as_str()?.into()))
    }
}

/// #2843, TS 29.514 §4.2.2.3: the gate of each flow is in the traffic control decision of
/// its rule. A subcomponent can have its own; RTCP passes whatever the component says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn each_flow_has_the_gate_the_af_gave_it_2843() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.44";
    sm_policy(port, "imsi-001010000028430", ip).await;
    let flow = |n: u32| format!("permit out 17 from 192.0.2.{n} to assigned");
    let mut call_media = component(1, &flow(1));
    call_media["fStatus"] = "DISABLED".into();
    call_media["medSubComps"]["2"] =
        serde_json::json!({ "fNum": 2, "fDescs": [flow(2)], "flowUsage": "RTCP" });
    call_media["medSubComps"]["3"] =
        serde_json::json!({ "fNum": 3, "fDescs": [flow(3)], "fStatus": "ENABLED-UPLINK" });
    let uri = app_session(ip, serde_json::json!({ "1": call_media })).await;
    until(&smf, "three rules", |s| s.rules.len() == 3).await;
    let has = |n: u32, status: &str, rate: &str| {
        let gate = smf.lock().unwrap().gate(&format!("192.0.2.{n} "));
        assert_eq!(gate, Some((status.into(), rate.into())), "flow {n}");
    };
    has(1, "DISABLED", "128 Kbps");
    has(2, "ENABLED", "6400 bps");
    has(3, "ENABLED-UPLINK", "128 Kbps");
    for rule in smf.lock().unwrap().rules.values() {
        assert!(rule.get("flowStatus").is_none(), "not in a PccRule: {rule}");
    }

    let answered = serde_json::json!({ "medComponents": { "1": { "fStatus": "ENABLED" } } });
    assert_eq!(patch(&uri, answered).await.0, 200);
    until(&smf, "one rule less", |s| s.rules.len() == 2).await;
    has(1, "ENABLED", "128 Kbps");
    has(2, "ENABLED", "128 Kbps");
    has(3, "ENABLED-UPLINK", "128 Kbps");

    let held = serde_json::json!({ "medComponents": { "1": { "fStatus": "ENABLED-DOWNLINK" } } });
    assert_eq!(patch(&uri, held).await.0, 200);
    until(&smf, "RTCP on its own again", |s| s.rules.len() == 3).await;
    has(1, "ENABLED-DOWNLINK", "128 Kbps");
    has(2, "ENABLED", "6400 bps");

    call("POST", &format!("{uri}/delete"), serde_json::json!({})).await;
    until(&smf, "all gone", |s| {
        s.rules.is_empty() && s.tc.is_empty() && s.qos.is_empty()
    })
    .await;
    server.stop().await.ok();
}

/// Send an update of SM policy `id`; the answer.
async fn sm_update(id: &str, update: serde_json::Value) -> serde_json::Value {
    let uri = format!("/npcf-smpolicycontrol/v1/sm-policies/{id}/update");
    let (status, _, body) = call("POST", &uri, update).await;
    assert_eq!(status, 200, "{body}");
    body
}

/// #2875, TS 29.514 §4.2.5.4: the AF that subscribed learns that the guaranteed rate of its
/// flows is not kept, or is again. Another AF does not, and the NG-RAN is asked to tell only
/// for the rules of the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn an_af_learns_that_its_guaranteed_rate_is_not_kept_2875() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.75";
    let id = sm_policy(port, "imsi-001010000028750", ip).await;
    let af = |name: &str| format!("http://127.0.0.1:{port}/{name}");
    let flow = |n: u32| format!("permit out ip from 192.0.2.{n} to assigned");
    let mut data = component(3, &flow(3));
    data["medType"] = "APPLICATION".into();
    let components =
        serde_json::json!({ "1": component(1, &flow(1)), "2": component(2, &flow(2)), "3": data });
    let uri = app_session_of(&af("one"), ip, components, &["QOS_NOTIF"]).await;
    let other = serde_json::json!({ "1": component(1, &flow(4)) });
    app_session_of(&af("two"), ip, other, &["FAILED_RESOURCES_ALLOCATION"]).await;
    until(&smf, "four rules", |s| s.rules.len() == 4).await;
    let rule = |n: u32| {
        let smf = smf.lock().unwrap();
        let of = format!("192.0.2.{n} ");
        let mut rules = smf.rules.iter();
        let (id, rule) = rules.find(|(_, r)| r.to_string().contains(&of)).unwrap();
        let qos = &smf.qos[rule["refQosData"][0].as_str().unwrap()];
        (id.clone(), qos.get("qnc").cloned())
    };
    let yes = Some(serde_json::json!(true));
    assert_eq!([rule(1).1, rule(2).1], [yes.clone(), yes]);
    assert_eq!([rule(3).1, rule(4).1], [None, None], "not GBR, not asked");
    let triggers = |s: &SmfState| s.received.last().unwrap()["policyCtrlReqTriggers"].to_string();
    assert!(triggers(&smf.lock().unwrap()).contains("QOS_NOTIF"));

    let report = |rules: Vec<String>, kind: &str| {
        serde_json::json!({
            "repPolicyCtrlReqTriggers": ["QOS_NOTIF"],
            "qncReports": [{ "refPccRuleIds": rules, "notifType": kind }],
        })
    };
    let lost = report(vec![rule(1).0, rule(4).0], "NOT_GUARANTEED");
    assert_eq!(sm_update(&id, lost).await, serde_json::json!({}));
    let all = vec![rule(1).0, rule(2).0, rule(3).0];
    until(&smf, "the first event", |s| s.events.len() == 1).await;
    sm_update(&id, report(all, "GUARANTEED")).await;
    until(&smf, "the second event", |s| s.events.len() == 2).await;
    sm_update(&id, report(vec![rule(4).0], "NOT_GUARANTEED")).await;
    sm_update(&id, report(vec![rule(1).0], "SOMETHING_NEW")).await;
    for malformed in [serde_json::json!(null), serde_json::json!([{}, 1])] {
        let update = serde_json::json!({ "repPolicyCtrlReqTriggers": ["QOS_NOTIF"], "qncReports": malformed });
        sm_update(&id, update).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let events = smf.lock().unwrap().events.clone();
    assert_eq!(events.len(), 2, "{events:?}");
    let some = serde_json::json!([{ "notifType": "NOT_GUARANTEED", "flows": [{ "medCompN": 1 }] }]);
    let every = serde_json::json!([{ "notifType": "GUARANTEED" }]);
    for ((to, body), reports) in events.iter().zip([some, every]) {
        assert!(to.ends_with("/one/notify"), "{to}");
        assert_eq!(
            body["evNotifs"],
            serde_json::json!([{ "event": "QOS_NOTIF" }])
        );
        assert_eq!(body["qncReports"], reports);
    }

    // It does not want to know any more.
    assert_eq!(
        patch(&uri, serde_json::json!({ "evSubsc": null })).await.0,
        200
    );
    let gone = |s: &SmfState| !triggers(s).contains("QOS_NOTIF");
    until(&smf, "the trigger gone", gone).await;
    assert_eq!(rule(1).1, Some(serde_json::json!(false)));
    server.stop().await.ok();
}

/// #2876, TS 29.514 §4.2.5.2: an AF reads the access type and the serving network when it
/// subscribes, as far as they are known, and learns of a change of each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn an_af_learns_the_access_type_and_the_serving_network_2876() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.28.76";
    let id = sm_policy(port, "imsi-001010000028760", ip).await;
    let af = |name: &str| format!("http://127.0.0.1:{port}/{name}");
    let home = serde_json::json!({ "mcc": "001", "mnc": "01" });
    let app = |name: &str, events: &[&str]| {
        let events: Vec<_> = events
            .iter()
            .map(|e| serde_json::json!({ "event": e }))
            .collect();
        serde_json::json!({ "ascReqData": {
            "notifUri": af(name), "suppFeat": "0", "ueIpv4": ip, "evSubsc": { "events": events },
        } })
    };
    let uri = "/npcf-policyauthorization/v1/app-sessions";
    let both = ["ACCESS_TYPE_CHANGE", "PLMN_CHG"];
    // The SMF has not told the access type yet.
    let (_, one, body) = call("POST", uri, app("one", &both)).await;
    let met = &body["evsNotif"];
    assert_eq!(
        met["evNotifs"],
        serde_json::json!([{ "event": "PLMN_CHG" }]),
        "{body}"
    );
    assert_eq!((&met["plmnId"], met.get("accessType")), (&home, None));
    let (_, two, body) = call("POST", uri, app("two", &["QOS_MONITORING"])).await;
    assert!(body.get("evsNotif").is_none(), "{body}");

    let access = |access: &str, rat: Option<&str>| {
        let mut update =
            serde_json::json!({ "repPolicyCtrlReqTriggers": ["AC_TY_CH"], "accessType": access });
        if let Some(rat) = rat {
            update["ratType"] = rat.into();
        }
        update
    };
    sm_update(&id, access("3GPP_ACCESS", Some("NR"))).await;
    sm_update(&id, access("3GPP_ACCESS", Some("NR"))).await;
    until(&smf, "the access type", |s| s.events.len() == 1).await;
    sm_update(&id, access("NON_3GPP_ACCESS", None)).await;
    until(&smf, "Wi-Fi", |s| s.events.len() == 2).await;
    let visited = serde_json::json!({ "mcc": "262", "mnc": "01" });
    let moved =
        serde_json::json!({ "repPolicyCtrlReqTriggers": ["PLMN_CH"], "servingNetwork": visited });
    sm_update(&id, moved.clone()).await;
    sm_update(&id, moved).await;
    let broken = serde_json::json!({ "repPolicyCtrlReqTriggers": ["PLMN_CH"], "servingNetwork": { "mcc": 1 } });
    sm_update(&id, broken).await;
    until(&smf, "the network", |s| s.events.len() == 3).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let events = smf.lock().unwrap().events.clone();
    let seen: Vec<_> = events
        .iter()
        .map(|(to, b)| {
            assert!(to.ends_with("/one/notify"), "{to}");
            let event = b["evNotifs"][0]["event"].as_str().unwrap();
            (
                event,
                b["accessType"].as_str(),
                b["ratType"].as_str(),
                b["plmnId"]["mcc"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("ACCESS_TYPE_CHANGE", Some("3GPP_ACCESS"), Some("NR"), None),
            ("ACCESS_TYPE_CHANGE", Some("NON_3GPP_ACCESS"), None, None),
            ("PLMN_CHG", None, None, Some("262")),
        ]
    );

    // What is known, in the answers to a PATCH and to a PUT of the subscription.
    let events = serde_json::json!({ "events": [{ "event": both[0] }, { "event": both[1] }] });
    let (_, body) = patch(&two.unwrap(), serde_json::json!({ "evSubsc": events })).await;
    assert_eq!(body["evsNotif"]["accessType"], "NON_3GPP_ACCESS");
    assert_eq!(body["evsNotif"]["plmnId"], visited);
    let put = SbiRequest::put(format!("{}/events-subscription", one.unwrap()));
    let resp = pcf_sbi_request_handler(put.with_json_body(&events).unwrap()).await;
    let body: serde_json::Value =
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    assert_eq!((resp.status, &body["events"]), (200, &events["events"]));
    assert_eq!(
        (&body["accessType"], &body["plmnId"]),
        (&"NON_3GPP_ACCESS".into(), &visited)
    );
    server.stop().await.ok();
}

/// The flows of the only PCC rule at the SMF, without their identifiers.
fn flows_at(smf: &Smf) -> serde_json::Value {
    let rules = smf.lock().unwrap().rules.clone();
    assert_eq!(rules.len(), 1, "{rules:?}");
    let mut flows = rules.values().next().unwrap()["flowInfos"].clone();
    for flow in flows.as_array_mut().expect("flows") {
        flow.as_object_mut().unwrap().remove("packFiltId");
    }
    flows
}

/// #3614, TS 29.212 §5.4.2: the SMF gets the uplink IP flow of an AF as for the downlink.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn an_uplink_ip_flow_is_written_as_for_the_downlink_3614() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.36.14";
    sm_policy(port, "imsi-001010000036140", ip).await;
    let out = "permit out 17 from 192.0.2.1 4000 to 10.45.36.14 5004";
    let mut media = component(1, out);
    media["medSubComps"]["1"]["fDescs"] =
        serde_json::json!([out, "permit in 17 from 10.45.36.14 5004 to 192.0.2.1 4000"]);
    app_session(ip, serde_json::json!({ "1": media })).await;
    until(&smf, "the rule", |s| s.rules.len() == 1).await;
    assert_eq!(
        flows_at(&smf),
        serde_json::json!([
            { "flowDescription": out, "flowDirection": "DOWNLINK" },
            { "flowDescription": out, "flowDirection": "UPLINK" },
        ])
    );
    server.stop().await.ok();
}

/// #3545, TS 29.514 §5.6.2.17 and TS 29.512 §5.6.2.14: the Ethernet flows of an AF reach the
/// SMF as for the downlink, and a PATCH changes them. Wrong ones, a mix with IP flows, and those
/// for an IP session are refused, and nothing is changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn the_ethernet_flows_of_an_af_reach_the_smf_3545() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let (smf, port, server) = start_smf().await;
    let ue = "0a-00-00-00-35-45";
    let (status, _, body) = call(
        "POST",
        "/npcf-smpolicycontrol/v1/sm-policies",
        serde_json::json!({
            "supi": "imsi-001010000035450",
            "pduSessionId": 5,
            "pduSessionType": "ETHERNET",
            "dnn": "internet",
            "notificationUri": format!("http://127.0.0.1:{port}/smf/eth"),
            "sliceInfo": { "sst": 1 },
            "servingNetwork": { "mcc": "001", "mnc": "01" },
            "suppFeat": "0",
        }),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let policy = body["smPolicyId"].as_str().unwrap();
    let (status, _, body) = call(
        "POST",
        &format!("/npcf-smpolicycontrol/v1/sm-policies/{policy}/update"),
        serde_json::json!({ "repPolicyCtrlReqTriggers": ["UE_MAC_CH"], "ueMac": ue }),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let with = |flows: serde_json::Value| {
        let mut media = component(1, "");
        media["medSubComps"]["1"] = flows;
        serde_json::json!({ "1": media })
    };
    let create = |address: &'static str, value: &str, flows: serde_json::Value| {
        let req = serde_json::json!({
            "notifUri": "http://127.0.0.1:9/af", "suppFeat": "0",
            address: value, "medComponents": with(flows),
        });
        async move {
            let uri = "/npcf-policyauthorization/v1/app-sessions";
            call("POST", uri, serde_json::json!({ "ascReqData": req })).await
        }
    };
    let ptp = serde_json::json!({ "ethType": "88F7" });
    let mixed = serde_json::json!({ "fNum": 1, "ethfDescs": [ptp],
                                    "fDescs": ["permit out ip from any to any"] });
    for flows in [
        serde_json::json!({ "fNum": 1, "ethfDescs": [{ "destMacAddr": ue }] }),
        serde_json::json!({ "fNum": 1, "ethfDescs": [] }),
        serde_json::json!({ "fNum": 1, "ethfDescs": [ptp, ptp, ptp] }),
        serde_json::json!({ "fNum": 1, "ethfDescs": ptp }),
        mixed.clone(),
    ] {
        let (status, _, body) = create("ueMac", ue, flows).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["cause"], "INVALID_SERVICE_INFORMATION");
    }
    let ip = "10.45.35.45";
    sm_policy(port, "imsi-001010000035451", ip).await;
    let one = serde_json::json!({ "fNum": 1, "ethfDescs": [ptp] });
    let (status, _, body) = create("ueIpv4", ip, one).await;
    assert_eq!(status, 400, "{body}");
    assert!(smf.lock().unwrap().rules.is_empty());

    let remote = "02-00-00-00-00-01";
    let (status, uri, body) = create(
        "ueMac",
        ue,
        serde_json::json!({ "fNum": 1, "ethfDescs": [
            { "ethType": "88F7", "fDir": "DOWNLINK", "sourceMacAddr": remote, "destMacAddr": ue },
            { "ethType": "88F7", "fDir": "UPLINK", "sourceMacAddr": ue, "destMacAddr": remote },
        ]}),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let uri = uri.expect("Location");
    until(&smf, "the rule", |s| s.rules.len() == 1).await;
    let down = serde_json::json!({ "ethType": "88F7", "fDir": "DOWNLINK",
                                   "sourceMacAddr": remote, "destMacAddr": ue });
    let both = serde_json::json!([
        { "ethFlowDescription": down, "flowDirection": "DOWNLINK" },
        { "ethFlowDescription": down, "flowDirection": "UPLINK" },
    ]);
    assert_eq!(flows_at(&smf), both);

    let received = smf.lock().unwrap().received.len();
    let change = |flows| {
        serde_json::json!({ "medComponents":
            { "1": { "medCompN": 1, "medSubComps": { "1": flows } } } })
    };
    for flows in [
        mixed,
        serde_json::json!({ "fNum": 1, "fDescs": ["permit out ip from any to any"] }),
        serde_json::json!({ "fNum": 1, "ethfDescs": [{ "ethType": "88F7", "fDir": "BIDIRECTIONAL" }] }),
    ] {
        let (status, body) = patch(&uri, change(flows)).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["cause"], "INVALID_SERVICE_INFORMATION");
    }
    assert_eq!(smf.lock().unwrap().received.len(), received);
    assert_eq!(flows_at(&smf), both);

    let new = serde_json::json!({ "fNum": 1, "ethfDescs": [{ "ethType": "8892" }] });
    let (status, body) = patch(&uri, change(new)).await;
    assert_eq!(status, 200, "{body}");
    until(&smf, "the new flow", |s| s.received.len() > received).await;
    assert_eq!(
        flows_at(&smf),
        serde_json::json!([
            { "ethFlowDescription": { "ethType": "8892" }, "flowDirection": "BIDIRECTIONAL" },
        ])
    );
    server.stop().await.ok();
}

/// IMS_SBI and ProvAFsignalFlow.
const IMS_FEATURES: &str = "50";
const SIP_DOWN: &str = "permit out 17 from 192.0.2.60 5060 to 10.45.38.66 5060";
const SIP_UP: &str = "permit in 17 from 10.45.38.66 5060 to 192.0.2.60 5060";

/// The app session request of a P-CSCF.
fn p_cscf(port: u16, ipv4: &str, components: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "notifUri": format!("http://127.0.0.1:{port}/p-cscf"),
        "suppFeat": IMS_FEATURES,
        "ueIpv4": ipv4,
        "medComponents": components,
        "evSubsc": { "events": [{ "event": crate::af_events::FAILURE }] },
    })
}

/// Create the app session of `req`: its URI and the answer.
async fn create(req: serde_json::Value) -> (String, serde_json::Value) {
    let app_sessions = "/npcf-policyauthorization/v1/app-sessions";
    let (status, uri, body) = call(
        "POST",
        app_sessions,
        serde_json::json!({ "ascReqData": req }),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    (uri.expect("Location"), body)
}

/// Media component 0 that names no flow. What else is in it "shall not be used".
fn path_only() -> serde_json::Value {
    serde_json::json!({ "0": {
        "medCompN": 0,
        "medSubComps": { "0": { "fNum": 0, "flowUsage": "AF_SIGNALLING", "fDescs": [FLOW] } },
    } })
}

/// Media component 0 with the SIP flows.
fn sip_flows() -> serde_json::Value {
    serde_json::json!({ "0": {
        "medCompN": 0,
        "medSubComps": { "1": {
            "fNum": 1,
            "flowUsage": "AF_SIGNALLING",
            "fDescs": [SIP_DOWN, SIP_UP],
            "fStatus": "ENABLED",
            "afSigProtocol": "SIP",
        } },
    } })
}

/// #3866, TS 29.514 §4.2.6.7, §4.2.3.17 and §4.2.5.10: a P-CSCF subscribes to the state of the
/// signalling path, which makes no PCC rule. It names the SIP flows in the same app session,
/// which get 5QI 5 and no guaranteed rate, and takes them back. It is told when the path is lost:
/// its own rule, or the one of the session while it has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn a_p_cscf_follows_the_signalling_path_3866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let _ims = crate::test_support::ims(true);
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.38.66";
    let pol = sm_policy(port, "imsi-001010000038660", ip).await;
    let (uri, body) = create(p_cscf(port, ip, path_only())).await;
    assert_eq!(body["ascRespData"]["suppFeat"], IMS_FEATURES);
    assert!(stored(ip).af_pcc_rules.is_empty());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        smf.lock().unwrap().received.is_empty(),
        "nothing for the SMF"
    );
    let lost = serde_json::json!({
        "evNotifs": [{
            "event": "FAILED_RESOURCES_ALLOCATION",
            "flows": [{ "medCompN": 0 }],
        }],
        "failedResourcAllocReports": [{
            "mcResourcStatus": "INACTIVE",
            "flows": [{ "medCompN": 0 }],
        }],
    });
    let told = || async {
        let events = settled_events(&smf).await;
        smf.lock().unwrap().events.clear();
        let bodies = events.into_iter().map(|(_, mut body)| {
            let uri = body.as_object_mut().unwrap().remove("evSubsUri").unwrap();
            assert!(uri.as_str().unwrap().ends_with("/events-subscription"));
            body
        });
        bodies.collect::<Vec<_>>()
    };

    let (status, _) = patch(&uri, serde_json::json!({ "medComponents": sip_flows() })).await;
    assert_eq!(status, 200);
    until(&smf, "the SIP flows", |s| s.rules.len() == 1).await;
    let rule = {
        let smf = smf.lock().unwrap();
        let (id, rule) = smf.rules.iter().next().unwrap();
        let qos = smf.qos[rule["refQosData"][0].as_str().unwrap()].clone();
        assert_eq!(qos["5qi"], 5);
        for rate in ["gbrUl", "gbrDl", "maxbrUl", "maxbrDl"] {
            assert!(qos.get(rate).is_none(), "{qos}");
        }
        let flows = rule["flowInfos"].as_array().unwrap();
        assert_eq!(flows.len(), 2, "only the named ones: {rule}");
        assert!(rule.to_string().contains("192.0.2.60"), "{rule}");
        let gate = &smf.tc[rule["refTcData"][0].as_str().unwrap()];
        assert_eq!(gate["flowStatus"], "ENABLED");
        id.clone()
    };
    smf_reports(
        &pol,
        &rule,
        &["RES_MO_RE"],
        "INACTIVE",
        Some("RESOURCE_RELEASED"),
    )
    .await;
    let mut own = lost.clone();
    own["failedResourcAllocReports"][0]
        .as_object_mut()
        .unwrap()
        .remove("flows");
    assert_eq!(told().await, [own], "all that it has");

    let gone = serde_json::json!({ "0": { "medCompN": 0, "medSubComps": {
        "1": { "fNum": 1, "fStatus": "REMOVED" } } } });
    let (status, _) = patch(&uri, serde_json::json!({ "medComponents": gone })).await;
    assert_eq!(status, 200);
    until(&smf, "the SIP flows gone", |s| s.rules.is_empty()).await;
    assert!(stored(ip).af_pcc_rules.is_empty());

    // It names no flow again: nothing for the SMF.
    let sent = smf.lock().unwrap().received.len();
    let (status, _) = patch(&uri, serde_json::json!({ "medComponents": path_only() })).await;
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(smf.lock().unwrap().received.len(), sent);

    // Another AF's rule for signalling, with a 5QI that it chose, then one for media.
    let mut other = p_cscf(port, ip, sip_flows());
    other.as_object_mut().unwrap().remove("evSubsc");
    other["medComponents"]["0"]["qosReference"] = serde_json::json!("7");
    create(other).await;
    until(&smf, "the other's", |s| s.rules.len() == 1).await;
    let signalling = smf.lock().unwrap().rules.keys().next().unwrap().clone();
    // An AF with media alone is not told of the signalling path.
    let of_media = serde_json::json!({ "1": component(1, FLOW) });
    let mut of_media = p_cscf(port, ip, of_media);
    of_media["evSubsc"]["notifUri"] = serde_json::json!(format!("http://127.0.0.1:{port}/media"));
    create(of_media).await;
    until(&smf, "the media", |s| s.rules.len() == 2).await;
    let rules = smf.lock().unwrap().rules.clone();
    let media = rules.keys().find(|id| **id != signalling).unwrap();
    let code = Some("RESOURCE_RELEASED");
    smf_reports(&pol, media, &["RES_MO_RE"], "INACTIVE", code).await;
    let events = settled_events(&smf).await;
    smf.lock().unwrap().events.clear();
    assert_eq!(events.len(), 1, "media is not the signalling path");
    assert!(events[0].0.ends_with("/media/notify"), "{events:?}");
    smf_reports(&pol, &signalling, &["RES_MO_RE"], "ACTIVE", code).await;
    assert!(told().await.is_empty(), "still there as it was");
    smf_reports(&pol, &signalling, &["RES_MO_RE"], "INACTIVE", code).await;
    assert_eq!(told().await, [lost]);
    server.stop().await.ok();
}

/// #3866, TS 29.514 §4.2.5.10: where no AF named the SIP flows, the signalling is on the rule
/// of the session's own policy with 5QI 5; one with another 5QI is not the path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn the_path_can_be_a_rule_of_the_subscriber_3866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let _ims = crate::test_support::ims(true);
    let (smf, port, server) = start_smf().await;
    for (n, five_qi) in [(1, 9), (2, 5)] {
        let ip = format!("10.45.38.7{n}");
        let pol = sm_policy(port, &format!("imsi-00101000003867{n}"), &ip).await;
        let rule = format!("PccRule-default-{pol}");
        let mut decision = serde_json::json!({ "smPolicyDecision": {
            "pccRules": { &rule: { "pccRuleId": rule, "refQosData": ["q"] } },
            "qosDecs": { "q": { "qosId": "q", "5qi": five_qi } },
        } });
        {
            let ctx = pcf_self();
            let ctx = ctx.read().unwrap();
            let id = ctx.sess_find_by_ipv4addr(&ip).unwrap().id;
            ctx.sess_modify(id, |s| sbi_path::hold_reported_rules(s, &mut decision));
        }
        create(p_cscf(port, &ip, path_only())).await;
        let code = Some("RESOURCE_RELEASED");
        smf_reports(&pol, &rule, &["RES_MO_RE"], "INACTIVE", code).await;
        let events = settled_events(&smf).await;
        assert_eq!(events.len(), usize::from(five_qi == 5), "{events:?}");
    }
    server.stop().await.ok();
}

/// #3866, TS 29.514 §4.2.2.16: the SIP flows named in the create, and removed with the app
/// session (§4.2.4.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn sip_flows_come_and_go_with_the_app_session_3866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let _ims = crate::test_support::ims(true);
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.38.67";
    sm_policy(port, "imsi-001010000038661", ip).await;
    let (uri, _) = create(p_cscf(port, ip, sip_flows())).await;
    until(&smf, "the SIP flows", |s| s.rules.len() == 1).await;
    let qos = smf.lock().unwrap().qos.clone();
    assert_eq!(qos.values().next().unwrap()["5qi"], 5);
    let (status, _, _) = call("POST", &format!("{uri}/delete"), serde_json::json!({})).await;
    assert_eq!(status, 204);
    until(&smf, "the SIP flows gone", |s| s.rules.is_empty()).await;
    server.stop().await.ok();
}

/// #3866, TS 29.514 §4.2.2.15 and §4.2.3.15: an SDP offer installs nothing, its answer does. An
/// offer during the call leaves the rules in force, and the next answer replaces them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn an_offer_installs_nothing_and_its_answer_does_3866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let _ims = crate::test_support::ims(true);
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.38.68";
    sm_policy(port, "imsi-001010000038662", ip).await;
    let with = |status: &str, components: serde_json::Value| serde_json::json!({ "servInfStatus": status, "medComponents": components });
    let mut offer = p_cscf(port, ip, serde_json::json!({ "1": component(1, FLOW) }));
    offer["servInfStatus"] = serde_json::json!("PRELIMINARY");
    let (uri, body) = create(offer).await;
    assert_eq!(body["ascReqData"]["servInfStatus"], "PRELIMINARY");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(smf.lock().unwrap().received.is_empty(), "an offer");

    let answer = serde_json::json!({ "1": component(1, FLOW) });
    let (status, _) = patch(&uri, with("FINAL", answer)).await;
    assert_eq!(status, 200);
    until(&smf, "the answer", |s| s.rules.len() == 1).await;
    for qos in smf.lock().unwrap().qos.values() {
        assert_eq!(qos["5qi"], 1, "audio");
    }
    let before = smf.lock().unwrap().rules.clone();

    let other = "permit out ip from 192.0.2.2 to assigned";
    let again = serde_json::json!({ "1": null, "2": component(2, other) });
    let (status, _) = patch(&uri, with("PRELIMINARY", again)).await;
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    {
        let smf = smf.lock().unwrap();
        assert_eq!((smf.received.len(), &smf.rules), (1, &before));
    }
    // Without a status it is final.
    let (status, body) = patch(
        &uri,
        serde_json::json!({ "medComponents": { "2": component(2, other) } }),
    )
    .await;
    assert_eq!(status, 200);
    assert!(body["ascReqData"].get("servInfStatus").is_none(), "{body}");
    until(&smf, "the second answer", |s| {
        s.rules.len() == 1
            && s.rules
                .values()
                .all(|r| r.to_string().contains("192.0.2.2"))
    })
    .await;
    server.stop().await.ok();
}

/// #3866, TS 29.514 Annex B.3: while two telephones answer, the SMF holds the flows of both with
/// the highest rate, and one that takes its audio back changes nothing. When one takes the call,
/// its flows stay and the others go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn the_answers_of_two_telephones_are_authorised_until_one_takes_the_call_3866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    let _ims = crate::test_support::ims(true);
    let (smf, port, server) = start_smf().await;
    let ip = "10.45.38.69";
    sm_policy(port, "imsi-001010000038663", ip).await;
    let other = "permit out ip from 192.0.2.2 to assigned";
    let answer = |flow: &str, rate: &str| {
        let mut c = component(1, flow);
        c["marBwDl"] = serde_json::json!(rate);
        serde_json::json!({ "1": c })
    };
    let forked = |c: serde_json::Value| serde_json::json!({ "sipForkInd": "SEVERAL_DIALOGUES", "medComponents": c });
    let holds = |s: &SmfState, flows: &[&str], rate: &str| {
        let text = serde_json::json!(s.rules).to_string();
        let qos: Vec<_> = s.qos.values().filter(|q| !q.is_null()).collect();
        s.rules.len() == 1
            && [FLOW, other]
                .iter()
                .all(|f| text.contains(f) == flows.contains(f))
            && qos
                .iter()
                .all(|q| q["maxbrDl"] == rate && q["gbrDl"] == rate)
    };

    let (uri, _) = create(p_cscf(port, ip, answer(FLOW, "100 Kbps"))).await;
    until(&smf, "the first", |s| holds(s, &[FLOW], "100 Kbps")).await;
    let (status, body) = patch(&uri, forked(answer(other, "64 Kbps"))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["ascReqData"]["sipForkInd"], "SEVERAL_DIALOGUES");
    until(&smf, "both", |s| holds(s, &[FLOW, other], "100 Kbps")).await;

    let received = smf.lock().unwrap().received.len();
    let gone = serde_json::json!({ "1": { "medCompN": 1, "fStatus": "REMOVED" } });
    let (status, _) = patch(&uri, forked(gone)).await;
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(smf.lock().unwrap().received.len(), received, "no action");

    let mut taken = forked(answer(other, "64 Kbps"));
    taken["sipForkInd"] = serde_json::Value::Null;
    let (status, body) = patch(&uri, taken).await;
    assert_eq!(status, 200);
    assert!(body["ascReqData"].get("sipForkInd").is_none(), "{body}");
    until(&smf, "the call", |s| holds(s, &[other], "64 Kbps")).await;
    server.stop().await.ok();
}

/// #3866: without `pcf.ims`, and with it for an AF that does not ask for IMS_SBI, a component
/// without a media type, one of signalling and a preliminary one are handled as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
async fn without_ims_sbi_nothing_changes_3866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup();
    for (n, on, asked) in [(0, false, IMS_FEATURES), (1, true, "0"), (2, true, "40")] {
        let _ims = crate::test_support::ims(on);
        let (smf, port, server) = start_smf().await;
        let ip = format!("10.45.38.8{n}");
        let pol = sm_policy(port, &format!("imsi-00101000003868{n}"), &ip).await;
        let mut components = path_only();
        components["1"] = component(1, FLOW);
        components["1"].as_object_mut().unwrap().remove("medType");
        let mut req = p_cscf(port, &ip, components);
        req["suppFeat"] = serde_json::json!(asked);
        req["servInfStatus"] = serde_json::json!("PRELIMINARY");
        let (uri, body) = create(req).await;
        assert_eq!(body["ascRespData"]["suppFeat"], "0", "{n}");
        until(&smf, "both rules", |s| s.rules.len() == 2).await;
        {
            let smf = smf.lock().unwrap();
            assert!(
                smf.qos.values().all(|q| q["5qi"] == 1),
                "{n}: {:?}",
                smf.qos
            );
        }
        let change = serde_json::json!({ "1": { "medCompN": 1, "marBwDl": "64 Kbps" } });
        let change = serde_json::json!({ "servInfStatus": "PRELIMINARY", "medComponents": change });
        let (status, _) = patch(&uri, change).await;
        assert_eq!(status, 200);
        until(&smf, "the new rate", |s| {
            s.qos.values().any(|q| q["maxbrDl"] == "64 Kbps")
        })
        .await;
        let rule = format!("PccRule-default-{pol}");
        let code = Some("RESOURCE_RELEASED");
        smf_reports(&pol, &rule, &["RES_MO_RE"], "INACTIVE", code).await;
        assert!(settled_events(&smf).await.is_empty(), "{n}");
        let app_rule = smf.lock().unwrap().rules.keys().next().unwrap().clone();
        smf_reports(&pol, &app_rule, &["RES_MO_RE"], "INACTIVE", code).await;
        let events = settled_events(&smf).await;
        assert_eq!(
            events[0].1["evNotifs"],
            serde_json::json!([{ "event": "FAILED_RESOURCES_ALLOCATION" }])
        );
        server.stop().await.ok();
    }
}
