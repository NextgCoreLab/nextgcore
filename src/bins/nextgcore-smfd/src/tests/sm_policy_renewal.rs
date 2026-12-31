//! A new SM policy association for a session whose association its PCF lost (#4027).

use super::pcc_rules::{rule, VIDEO};
use super::session_release::{contexts_of, create, until};
use super::*;
use crate::context::SessionCallback;
use gsm_build::message_type as mt;
use nextgcore_sbi::server::SbiServer;
use serde_json::{json, Value};
use std::sync::Mutex;

pub(super) const POLICIES: &str = "/npcf-smpolicycontrol/v1/sm-policies";

/// What a [`Pcf`] has and got.
#[derive(Default)]
pub(super) struct Has {
    /// The associations by ID, and how many it ever made.
    pub(super) associations: Vec<String>,
    made: usize,
    /// It loses each association as soon as it has made it.
    forgets: bool,
    /// Its decision for the next create, and its answer to updates.
    pub(super) decision: Value,
    pub(super) answer: Value,
    seen: Vec<(String, Value)>,
}

impl Has {
    pub(super) fn bodies(&self, end: &str) -> Vec<Value> {
        let all = self.seen.iter().filter(|(path, _)| path.ends_with(end));
        all.map(|(_, body)| body.clone()).collect()
    }
}

/// A PCF that answers 404 for an association that it does not have.
pub(super) struct Pcf {
    pub(super) server: SbiServer,
    has: Arc<Mutex<Has>>,
    /// A create waits for it.
    may_create: Arc<tokio::sync::Semaphore>,
}

impl Pcf {
    /// The SMF uses it from now on.
    pub(super) async fn new(decision: Value) -> Self {
        let has = Arc::new(Mutex::new(Has {
            decision,
            answer: json!({}),
            ..Default::default()
        }));
        let may_create = Arc::new(tokio::sync::Semaphore::new(100));
        let (held, gate) = (has.clone(), may_create.clone());
        let (server, at) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let (held, gate) = (held.clone(), gate.clone());
                async move {
                    let path = req.header.uri.clone();
                    let body = req.http.content.as_deref().unwrap_or("null");
                    let body: Value = serde_json::from_str(body).unwrap();
                    let creates = path.ends_with(POLICIES);
                    held.lock().unwrap().seen.push((path.clone(), body));
                    if creates {
                        gate.acquire().await.unwrap().forget();
                    }
                    let mut has = held.lock().unwrap();
                    if creates {
                        has.made += 1;
                        let id = format!("pol-{}", has.made);
                        if !has.forgets {
                            has.associations.push(id.clone());
                        }
                        let answer = SbiResponse::with_status(201).with_json_body(&has.decision);
                        return answer
                            .unwrap()
                            .with_header("Location", format!("{POLICIES}/{id}"));
                    }
                    let mut end = path.rsplit('/');
                    let (operation, id) = (end.next().unwrap(), end.next().unwrap());
                    let Some(at) = has.associations.iter().position(|a| a == id) else {
                        let problem = json!({ "status": 404, "cause": "POLICY_NOT_FOUND" });
                        let answer = SbiResponse::with_status(404).with_json_body(&problem);
                        return answer.unwrap();
                    };
                    if operation == "delete" {
                        has.associations.remove(at);
                        return SbiResponse::with_status(204);
                    }
                    let answer = SbiResponse::with_status(200).with_json_body(&has.answer);
                    answer.unwrap()
                }
            })
            .await;
        std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", at.port()));
        Self {
            server,
            has,
            may_create,
        }
    }

    pub(super) fn has(&self) -> std::sync::MutexGuard<'_, Has> {
        self.has.lock().unwrap()
    }

    /// It starts again without its state, and decides `decision` from now on.
    pub(super) fn restarts(&self, decision: Value) {
        let mut has = self.has();
        has.associations.clear();
        has.seen.clear();
        has.decision = decision;
    }
}

struct Net {
    pcf: Pcf,
    reference: String,
    upf: pfcp_path::stand_in::StandInUpf,
    _sdf: pcc_sdf::EnforcementForTest,
    _seeded: crate::context::SeededState,
}

pub(super) fn sess_rule(ambr: (&str, &str), five_qi: u8) -> Value {
    json!({ "sessRules": { "s": {
        "sessRuleId": "s",
        "authSessAmbr": { "uplink": ambr.0, "downlink": ambr.1 },
        "authDefQos": { "5qi": five_qi, "arp": {
            "priorityLevel": 8, "preemptCap": "NOT_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE",
        }},
    }}})
}

/// A decision with the rule `id`.
fn decision(ambr: (&str, &str), five_qi: u8, id: &str, trigger: &str) -> Value {
    let mut all = sess_rule(ambr, five_qi);
    policy::merge_patch(&mut all, &rule(id, 100, VIDEO, "DOWNLINK", "ENABLED"));
    all["policyCtrlReqTriggers"] = json!([trigger]);
    all
}

fn first() -> Value {
    decision(("100 Mbps", "200 Mbps"), 9, "old", "RAT_TY_CH")
}

fn second() -> Value {
    decision(("20 Mbps", "40 Mbps"), 8, "new", "PLMN_CH")
}

impl Net {
    /// A session of `supi` with the policy [`first`]. The test holds `PROCESS_STATE_TEST_LOCK`.
    async fn new(supi: &str) -> Self {
        let _seeded = crate::context::SeededState::track();
        let upf = pfcp_path::stand_in::associated_upf().await;
        let _sdf = pcc_sdf::EnforcementForTest::on();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        crate::sm_policy_renewal::forget_tries_for_test();
        let pcf = Pcf::new(first()).await;
        let mut request = create(supi, 5, 1, 1, "status", "INITIAL_REQUEST");
        let body = request.http.content.as_deref().unwrap();
        let mut body: Value = serde_json::from_str(body).unwrap();
        body["pei"] = "imeisv-0010010000402701".into();
        request.http.content = Some(body.to_string());
        assert_eq!(handle_sm_context_create(&request).await.status, 201);
        side_effects_settled().await;
        let reference = contexts_of(supi).pop().expect("the session").0;
        // As with a subscription.
        crate::session_modification::update_binding(&reference, |b| {
            b.told_pcf = Some(udm::ToldPcf {
                sess_ambr: Some((300_000_000, 400_000_000)),
                default_qos: None,
            });
        });
        Self {
            pcf,
            reference,
            upf,
            _sdf,
            _seeded,
        }
    }

    fn binding(&self) -> context::PolicyBinding {
        lookup_policy_binding(&self.reference).expect("the session")
    }

    /// The PCF notifies `decision`, and it is taken.
    async fn is_notified(&self, decision: Value) {
        let token = self.binding().sm_policy_notify_token.unwrap();
        let (r, token) = (&self.reference, token.as_str());
        let uri = format!("/nsmf-callback/v1/{r}/sm-policy-notify/{token}/update");
        let body = json!({ "smPolicyDecision": decision }).to_string();
        let request = SbiRequest::post(uri).with_body(body, "application/json");
        assert_eq!(smf_sbi_request_handler(request).await.status, 204);
    }

    async fn amf_sends(&self, body: Value) {
        let request = SbiRequest::post("/x/modify").with_body(body.to_string(), "application/json");
        let answer = handle_sm_context_update(&self.reference, &request).await;
        assert!(answer.status < 300, "{}", answer.status);
    }
}

/// [`first`] with `rules` that are monitored, each by a decision `m-` and its ID.
fn monitored(rules: &[&str]) -> Value {
    let mut all = first();
    for id in rules {
        let mut more = rule(id, 100, VIDEO, "DOWNLINK", "ENABLED");
        more["pccRules"][id]["refQosMon"] = json!([format!("m-{id}")]);
        let id = format!("m-{id}");
        more["qosMonDecs"] = json!({ &id: {
            "qmId": id, "reqQosMonParams": ["DOWNLINK"], "repFreqs": ["PERIODIC"], "repPeriod": 5,
        }});
        policy::merge_patch(&mut all, &more);
    }
    all
}

fn update() -> Value {
    json!({ "repPolicyCtrlReqTriggers": ["RE_TIMEOUT"] })
}

fn is_404<T>(answer: &Result<T, policy::PolicyError>) -> bool {
    matches!(
        answer,
        Err(policy::PolicyError::Rejected { status: 404, .. })
    )
}

/// A change that the PCF asked for finds no association: a new one is made with the values of
/// now, all of its policy takes the place of the old one, and the change goes to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_association_is_replaced_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let supi = "imsi-001010000040271";
    let net = Net::new(supi).await;
    let before = net.binding();
    assert_eq!(before.sm_policy_id.as_deref(), Some("pol-1"));
    let created = net.pcf.has().bodies(POLICIES).remove(0);
    net.amf_sends(json!({ "ratType": "NR" })).await;
    net.pcf.restarts(second());

    net.amf_sends(json!({ "ratType": "NR_REDCAP" })).await;
    until("the change is told", || {
        net.pcf.has().bodies("/pol-2/update").len() == 1
    })
    .await;
    let mut again = net.pcf.has().bodies(POLICIES);
    assert_eq!(again.len(), 1);
    let again = again.remove(0);
    for name in [
        "supi",
        "pei",
        "pduSessionId",
        "pduSessionType",
        "dnn",
        "sliceInfo",
        "ipv4Address",
        "suppFeat",
    ] {
        assert!(!created[name].is_null(), "{name}");
        assert_eq!(again[name], created[name], "{name}");
    }
    assert_eq!(again["ratType"], "NR_REDCAP");
    let ambr = json!({ "uplink": "300 Mbps", "downlink": "400 Mbps" });
    assert_eq!(again["subsSessAmbr"], ambr);
    let told = net.pcf.has().bodies("/pol-2/update").remove(0);
    assert_eq!(told["ratType"], "NR_REDCAP");

    let now = net.binding();
    assert_eq!(now.sm_policy_id.as_deref(), Some("pol-2"));
    assert_ne!(now.sm_policy_uri, before.sm_policy_uri);
    assert!(now.sm_policy_uri.as_deref().unwrap().ends_with("/pol-2"));
    assert_eq!((now.ambr_ul_bps, now.ambr_dl_bps), (20_000_000, 40_000_000));
    assert_eq!(now.five_qi, 8);
    let decisions = &now.pcc_decisions;
    for (map, id) in [
        (&decisions.pcc_rules, "new"),
        (&decisions.qos_decs, "q-new"),
        (&decisions.traff_cont_decs, "t-new"),
    ] {
        assert_eq!(map.keys().collect::<Vec<_>>(), [id]);
    }
    assert_eq!(decisions.policy_ctrl_req_triggers, ["PLMN_CH"]);
    let at_upf = |b: &context::PolicyBinding| -> Vec<String> {
        b.pcc_sdf.iter().map(|r| r.rule_id.clone()).collect()
    };
    assert_eq!(
        (at_upf(&before), at_upf(&now)),
        (vec!["old".into()], vec!["new".into()])
    );

    // The PCF notifies under the new URI, and nobody under the old one.
    let uri = again["notificationUri"].as_str().unwrap().to_string();
    let token = |uri: &str| uri.rsplit('/').next().unwrap().to_string();
    let old = token(created["notificationUri"].as_str().unwrap());
    let now = net.binding();
    let admits = |token: &str| now.admits_callback(SessionCallback::SmPolicyNotify, Some(token));
    assert_eq!((admits(&token(&uri)), admits(&old)), (true, false));

    // The one that is lost is not deleted; the new one is, with the session.
    assert!(net.pcf.has().bodies("/delete").is_empty());
    handle_sm_context_release(&net.reference, None).await;
    until("deleted", || net.pcf.has().associations.is_empty()).await;
    assert_eq!(net.pcf.has().bodies("/pol-2/delete").len(), 1);
    net.pcf.server.stop().await.ok();
}

/// Requests at the same time lead to one new association, which all of them go to, also one
/// that was on its way with the old ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_new_association_for_a_session_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new("imsi-001010000040272").await;
    let lost = net.binding().sm_policy().unwrap();
    net.pcf.restarts(second());
    let body = update();
    let ask = || policy::post_sm_policy_update(&lost, &body);
    let (a, b, c) = tokio::join!(ask(), ask(), ask());
    assert!(a.is_ok() && b.is_ok() && c.is_ok());
    assert!(ask().await.is_ok(), "after it too");
    assert_eq!(net.pcf.has().made, 2);
    assert_eq!(net.pcf.has().bodies("/pol-2/update").len(), 4);
    net.pcf.server.stop().await.ok();
}

/// The session has the new ID, and the UPF does not have its policy yet: an update with the old
/// ID goes to the new association then too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_while_the_policy_is_put_in_force_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new("imsi-001010000040279").await;
    let lost = net.binding().sm_policy().unwrap();
    net.pcf.restarts(second());
    net.upf.delay_modifications(200);
    let of_a = lost.clone();
    let a = tokio::spawn(async move {
        policy::post_sm_policy_update(&of_a, &update())
            .await
            .is_ok()
    });
    until("the new ID", || {
        net.binding().sm_policy_id.as_deref() == Some("pol-2")
    })
    .await;
    assert!(!a.is_finished());
    assert!(policy::post_sm_policy_update(&lost, &update())
        .await
        .is_ok());
    assert!(a.await.unwrap());
    assert_eq!(net.pcf.has().made, 2);
    net.pcf.server.stop().await.ok();
}

/// A PCF that loses the new one too is not asked again and again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_loop_with_a_pcf_that_loses_each_association_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new("imsi-001010000040273").await;
    net.pcf.restarts(second());
    net.pcf.has().forgets = true;
    for _ in 0..3 {
        let association = net.binding().sm_policy().unwrap();
        assert!(is_404(
            &policy::post_sm_policy_update(&association, &update()).await
        ));
    }
    assert_eq!(net.pcf.has().made, 2);
    // Later it is tried again.
    crate::sm_policy_renewal::forget_tries_for_test();
    net.pcf.has().forgets = false;
    let association = net.binding().sm_policy().unwrap();
    assert!(policy::post_sm_policy_update(&association, &update())
        .await
        .is_ok());
    assert_eq!(net.binding().sm_policy_id.as_deref(), Some("pol-3"));
    net.pcf.server.stop().await.ok();
}

/// The session is released, or a release of it begins, while the PCF makes the new association:
/// nothing stays there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_ends_meanwhile_leaves_no_association_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    for released in [true, false] {
        let net = Net::new("imsi-001010000040274").await;
        let lost = net.binding().sm_policy().unwrap();
        net.pcf.restarts(second());
        net.pcf.may_create.forget_permits(100);
        let asked = tokio::spawn(async move {
            let answer = policy::post_sm_policy_update(&lost, &update()).await;
            is_404(&answer)
        });
        until("the create is there", || {
            net.pcf.has().bodies(POLICIES).len() == 1
        })
        .await;
        match released {
            true => {
                handle_sm_context_release(&net.reference, None).await;
            }
            false => {
                crate::session_modification::update_binding(&net.reference, |b| {
                    b.release_command = Some(Vec::new());
                });
            }
        }
        net.pcf.may_create.add_permits(1);
        assert!(asked.await.unwrap());
        assert_eq!(net.pcf.has().made, 2);
        assert!(net.pcf.has().associations.is_empty());
        net.pcf.server.stop().await.ok();
    }
}

/// The UPF does not take the new policy: the session stays as it is, and the PCF does not keep an
/// association that is not in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_that_the_upf_refuses_is_not_kept_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new("imsi-001010000040275").await;
    let _on = pcc_qos_mon::PccForTest::on();
    net.is_notified(monitored(&["old"])).await;
    side_effects_settled().await;
    let before = net.binding();
    net.pcf.restarts(second());
    net.upf.reject_modification(1);
    let lost = before.sm_policy().unwrap();
    assert!(is_404(
        &policy::post_sm_policy_update(&lost, &update()).await
    ));
    let now = net.binding();
    assert_eq!(now.sm_policy(), before.sm_policy());
    assert_eq!(now.ambr_ul_bps, before.ambr_ul_bps);
    assert_eq!(now.pcc_decisions, before.pcc_decisions);
    let r = &net.reference;
    assert_eq!(pcc_qos_mon::rules_of(r, "m-old"), ["old"]);
    assert!(pcc_qos_mon::policy(r, "m-old").is_some());
    let created = net.pcf.has().bodies(POLICIES).remove(0);
    let uri = created["notificationUri"].as_str().unwrap();
    let token = uri.rsplit('/').next();
    assert!(!now.admits_callback(SessionCallback::SmPolicyNotify, token));
    assert!(net.pcf.has().associations.is_empty());
    assert_eq!(net.pcf.has().bodies("/pol-2/delete").len(), 1);
    net.pcf.server.stop().await.ok();
}

/// Each decision of the PCF of which the UPF refuses the Session-AMBR: the QoS monitoring stays
/// as it was, too. It changes with a decision that the UPF takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_decision_leaves_the_qos_monitoring_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new("imsi-001010000040280").await;
    let _on = pcc_qos_mon::PccForTest::on();
    let (udm, _, subscription, _) = super::subscription::udm_answering().await;
    let r = &net.reference;
    let is_monitored = || pcc_qos_mon::policy(r, "m-old").is_some();
    let without = |ambr: &str| {
        let mut all = sess_rule((ambr, ambr), 9);
        all["pccRules"] = json!({ "old": { "refQosMon": null } });
        all["qosMonDecs"] = json!({ "m-old": null });
        all
    };
    // By a request of the UE, a notification and a changed subscription.
    let decides = |by: &'static str, ambr: &'static str| {
        let (net, subscription) = (&net, &subscription);
        async move {
            net.pcf.has().answer = without(ambr);
            let body = match by {
                "notification" => json!({ "smPolicyDecision": without(ambr) }),
                _ => json!({ "notifyItems": [] }),
            };
            let request = SbiRequest::post("/").with_body(body.to_string(), "application/json");
            match by {
                "notification" => handle_sm_policy_notify(r, &request).await.status,
                "subscription" => {
                    let config = json!({ "sessionAmbr": { "uplink": ambr, "downlink": ambr } });
                    *subscription.lock().unwrap() =
                        super::subscription::configured("internet", config);
                    handle_sdm_notification(r, &request).await.status
                }
                _ => {
                    let asked = n1(5, 5, mt::PDU_SESSION_MODIFICATION_REQUEST, &[]);
                    handle_n1_sm_message(r, &asked).await.status
                }
            }
        }
    };
    for (by, refused, taken) in [
        // First, as the UE has to answer the commands that follow from the others.
        ("UE", "15 Mbps", "16 Mbps"),
        ("notification", "11 Mbps", "12 Mbps"),
        ("subscription", "13 Mbps", "14 Mbps"),
    ] {
        net.is_notified(monitored(&["old"])).await;
        side_effects_settled().await;
        assert!(is_monitored(), "{by}");
        let before = net.binding().ambr_ul_bps;
        net.upf.reject_modification(1);
        assert_eq!(decides(by, refused).await, 504, "{by}");
        assert_eq!(net.binding().ambr_ul_bps, before, "{by}");
        assert!(is_monitored(), "{by}");
        let status = decides(by, taken).await;
        assert!((200..300).contains(&status), "{by}: {status}");
        assert!(!is_monitored(), "{by}");
        side_effects_settled().await;
    }
    cancel_gsm_timer_for_test(r);
    udm.stop().await.ok();
    net.pcf.server.stop().await.ok();
}

/// A report about the PCC rules of the lost association does not go to the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_report_is_not_for_the_new_association_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new("imsi-001010000040276").await;
    net.pcf.restarts(second());
    let lost = net.binding().sm_policy().unwrap();
    let report = policy::rule_report(&[], &["old".to_string()]);
    assert!(is_404(&policy::post_sm_policy_update(&lost, &report).await));
    assert_eq!(net.binding().sm_policy_id.as_deref(), Some("pol-2"));
    assert!(net.pcf.has().bodies("/pol-2/update").is_empty());
    net.pcf.server.stop().await.ok();
}

/// The usage for the PCF starts anew with the new association, whether a usage report or another
/// update found out. The charging session goes on: the CHF gets all, in one session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_usage_starts_anew_and_the_charging_goes_on_4027() {
    use super::charged_sessions::{all_traffic, limits, Chf};
    use super::usage_monitoring::{merged, octets_of, session_limit, Net, OTHER};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    for (psi, threshold) in [(1, 5000), (2, 50_000)] {
        crate::sm_policy_renewal::forget_tries_for_test();
        let chf = Chf::start(limits(0)).await;
        let net = Net::new(psi, merged(all_traffic(), session_limit(threshold))).await;
        chf.until("the Initial", |g| g.requests.len() == 1).await;
        let limit = || {
            let b = net.binding();
            let mut live = b.usage.live().filter(|u| u.um_id == "month");
            live.next().map(|u| u.id)
        };
        until("the limit is at the UPF", || limit().is_some()).await;
        let (before, charged) = (limit(), net.binding().usage.charging_urrs());
        assert!(!charged.is_empty());

        net.pcf().answers = vec![(404, json!({}))];
        net.uplink(OTHER, 6).await;
        net.until_counted(6000).await;
        if threshold > 6000 {
            let lost = net.binding().sm_policy().unwrap();
            assert!(policy::post_sm_policy_update(&lost, &update())
                .await
                .is_ok());
        }
        until("counted anew", || {
            limit().is_some_and(|id| Some(id) != before)
        })
        .await;
        assert_eq!(net.pcf().creates, 2);
        assert!(net.binding().usage.pending.is_empty());
        assert_eq!(net.binding().usage.charging_urrs(), charged);

        net.uplink(OTHER, 4).await;
        net.until_counted(10_000).await;
        let last = net.release().await;
        assert_eq!(octets_of(&last, "month"), 4000, "{last}");
        chf.until("the Termination", |g| g.done()).await;
        let got = chf.all();
        assert_eq!(got.octets(10), 10_000);
        let operations: Vec<&str> = got.requests.iter().map(|(o, ..)| o.as_str()).collect();
        assert_eq!(operations, ["create", "release"]);
        chf.stop().await;
    }
}

/// The QoS monitoring of the old policy ends too, unless the new one has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_qos_monitoring_is_replaced_too_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new("imsi-001010000040277").await;
    let _on = pcc_qos_mon::PccForTest::on();
    net.is_notified(monitored(&["old", "gone"])).await;
    assert_eq!(pcc_qos_mon::requesters(&net.reference).len(), 2);

    // It has the rule "old" as before, but without monitoring.
    net.pcf.restarts(monitored(&["added"]));
    let lost = net.binding().sm_policy().unwrap();
    assert!(policy::post_sm_policy_update(&lost, &update())
        .await
        .is_ok());
    let r = &net.reference;
    assert_eq!(pcc_qos_mon::rules_of(r, "m-added"), ["added"]);
    for id in ["m-old", "m-gone"] {
        assert!(pcc_qos_mon::policy(r, id).is_none(), "{id}");
        assert!(pcc_qos_mon::rules_of(r, id).is_empty(), "{id}");
    }
    // Nor is it known when a rule names it again.
    let again = json!({ "pccRules": { "old": { "refQosMon": ["m-old"] } } });
    pcc_qos_mon::apply(r, &policy::parse_qos_mon_delta(&again));
    assert!(pcc_qos_mon::policy(r, "m-old").is_none());
    net.pcf.server.stop().await.ok();
}
