//! The geofence policy through the real router, toward a scripted stub SMF.

use std::collections::VecDeque;
use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};

use super::*;
use crate::app::pcf_sbi_request_handler;

const NO_FLY: &str = "d442f-no-fly";
const AF: &str = "c0c0c0c0-0798-4000-8000-0000000000af";
const OTHER: &str = "c0c0c0c0-0798-4000-8000-0000000000bf";
const CAP: (&str, &str) = ("1 Mbps", "1 Mbps");
const SUBSCRIBED: (&str, &str) = ("11 Mbps", "22 Mbps");

/// How the stub SMF answers one notify; 204 when the script has run out.
enum Answer {
    Status(u16),
    /// 204, once the test says so.
    Held(Arc<Notify>),
}

/// The stub SMF, which is the AF's notification sink too.
struct Peer {
    server: SbiServer,
    port: u16,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    script: Arc<Mutex<VecDeque<Answer>>>,
}

impl Peer {
    async fn start() -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let seen: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
        let script: Arc<Mutex<VecDeque<Answer>>> = Arc::default();
        let (sink, answers) = (seen.clone(), script.clone());
        server
            .start(move |req: SbiRequest| {
                let (sink, answers) = (sink.clone(), answers.clone());
                async move {
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str(c).ok())
                        .unwrap_or(Value::Null);
                    let answer = answers.lock().unwrap().pop_front();
                    sink.lock().unwrap().push((req.header.uri.clone(), body));
                    match answer {
                        None => SbiResponse::with_status(204),
                        Some(Answer::Status(s)) => SbiResponse::with_status(s),
                        Some(Answer::Held(go)) => {
                            go.notified().await;
                            SbiResponse::with_status(204)
                        }
                    }
                }
            })
            .await
            .expect("stub SMF");
        Self {
            server,
            port: addr.port(),
            seen,
            script,
        }
    }

    fn answers(&self, script: impl IntoIterator<Item = Answer>) {
        *self.script.lock().unwrap() = script.into_iter().collect();
    }

    /// The Session-AMBR (uplink, downlink) of every notify so far, in order.
    fn ambrs(&self) -> Vec<(String, String)> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(uri, _)| uri.ends_with("/update"))
            .map(|(_, body)| {
                let ambr = &rule(body)["authSessAmbr"];
                (
                    ambr["uplink"].as_str().unwrap().to_string(),
                    ambr["downlink"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    async fn wait_for(&self, n: usize) -> Vec<(String, String)> {
        until("the stub SMF's notifies", || self.ambrs().len() >= n).await;
        self.ambrs()
    }

    fn clear(&self) {
        self.seen.lock().unwrap().clear();
    }
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "no {what} in 30 s");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn rule(notify: &Value) -> Value {
    let rules = notify["smPolicyDecision"]["sessRules"]
        .as_object()
        .expect("sessRules");
    assert_eq!(rules.len(), 1);
    rules.values().next().unwrap().clone()
}

fn strs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn settings() -> Settings {
    Settings {
        af_app_id: NO_FLY.into(),
        cap: Cap {
            uplink_bps: 1_000_000,
            downlink_bps: 1_000_000,
        },
        retry: RestoreRetry {
            rounds: 3,
            first: Duration::from_millis(20),
            max: Duration::from_millis(20),
        },
    }
}

/// The policy in force for one test; off again when it ends, however it ends.
struct Installed;
impl Installed {
    fn mode(mode: &str) -> Self {
        install(Some((settings(), mode)));
        Self
    }
}
impl Drop for Installed {
    fn drop(&mut self) {
        install(None);
    }
}

async fn call(method: &str, uri: &str, body: Option<Value>, who: &str) -> SbiResponse {
    let mut req = SbiRequest::post(uri);
    req.header.method = method.to_string();
    let mut req = match body {
        Some(b) => req.with_json_body(&b).unwrap(),
        None => req,
    };
    req.oauth2_subject = Some(who.to_string());
    pcf_sbi_request_handler(req).await
}

/// One drone PDU session, created through the router: `n` keeps the tests'
/// subscribers and addresses apart.
struct Drone {
    n: u8,
    sess_id: u64,
    sm_policy_id: String,
}

impl Drone {
    async fn new(n: u8, peer: &Peer) -> Self {
        use nextgcore_dbi::mongodb::bson::doc;
        crate::test_support::init_context();
        let supi = format!("imsi-0010100000798{n:02}");
        nextgcore_dbi::test_store::provision_subscriber_document(
            &supi,
            doc! {
                "imsi": supi.trim_start_matches("imsi-"),
                "slice": [{ "sst": 1, "session": [{
                    "name": "internet",
                    "qos": { "index": 7, "arp": { "priority_level": 2,
                        "pre_emption_capability": 1, "pre_emption_vulnerability": 1 } },
                    "ambr": { "uplink": { "value": 11, "unit": 2 },
                              "downlink": { "value": 22, "unit": 2 } },
                }]}],
            },
        );
        Self::attach(n, peer).await
    }

    async fn attach(n: u8, peer: &Peer) -> Self {
        let created = call(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(json!({
                "supi": format!("imsi-0010100000798{n:02}"),
                "pduSessionId": 5,
                "pduSessionType": "IPV4",
                "dnn": "internet",
                "notificationUri":
                    format!("http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/{n}", peer.port),
                "ipv4Address": format!("10.79.8.{n}"),
                "sliceInfo": { "sst": 1 },
                "servingNetwork": { "mcc": "001", "mnc": "01" },
                "suppFeat": "0",
            })),
            AF,
        )
        .await;
        assert_eq!(created.status, 201, "{:?}", created.http.content);
        let ip = u32::from(std::net::Ipv4Addr::new(10, 79, 8, n));
        let sess = pcf_self()
            .read()
            .unwrap()
            .sess_find_all(|s| s.ipv4addr == ip)
            .pop()
            .expect("the session");
        Self {
            n,
            sess_id: sess.id,
            sm_policy_id: sess.sm_policy_id,
        }
    }

    /// The AF's create; the `appSessionId`.
    async fn enter(&self, af_app_id: Value, peer: &Peer) -> String {
        let r = call(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(json!({ "ascReqData": {
                "ueIpv4": format!("10.79.8.{}", self.n),
                "notifUri": format!("http://127.0.0.1:{}/af", peer.port),
                "suppFeat": "0",
                "afAppId": af_app_id,
            }})),
            AF,
        )
        .await;
        assert_eq!(r.status, 201, "{:?}", r.http.content);
        let location = r.http.headers.iter().find_map(|(k, v)| {
            k.eq_ignore_ascii_case("location")
                .then(|| v.rsplit('/').next().unwrap().to_string())
        });
        location.expect("Location")
    }

    async fn patch_as(&self, app: &str, changes: Value, flat: bool, who: &str) -> u16 {
        let body = if flat {
            changes
        } else {
            json!({ "ascReqData": changes })
        };
        let uri = format!("/npcf-policyauthorization/v1/app-sessions/{app}");
        call("PATCH", &uri, Some(body), who).await.status
    }

    async fn patch(&self, app: &str, changes: Value, flat: bool) {
        assert_eq!(self.patch_as(app, changes, flat, AF).await, 200);
    }

    async fn leave_as(&self, app: &str, who: &str) -> u16 {
        call(
            "POST",
            &format!("/npcf-policyauthorization/v1/app-sessions/{app}/delete"),
            None,
            who,
        )
        .await
        .status
    }

    async fn leave(&self, app: &str) {
        assert_eq!(self.leave_as(app, AF).await, 204);
    }

    fn record(&self) -> Option<DemoAmbrCap> {
        session(self.sess_id).and_then(|s| s.demo_ambr_cap)
    }

    async fn settled(&self) {
        until("end of the session's task", || !is_driving(self.sess_id)).await;
    }

    /// Release the session and stop the stub.
    async fn done(self, peer: Peer) {
        self.settled().await;
        let _ = pcf_self()
            .read()
            .unwrap()
            .sess_remove_with_apps(self.sess_id);
        assert!(!holds_cap(&self.sm_policy_id));
        peer.server.stop().await.ok();
    }
}

macro_rules! serial {
    () => {
        crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    };
}

/// ENTERING caps, LEAVING restores, the 5QI never moves, and the default PCC rule's
/// rates follow the Session-AMBR: smfd would refuse a match-all rule below it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn an_app_session_caps_its_session_and_its_delete_restores_it_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(1, &peer).await;

    let app = d.enter(json!(NO_FLY), &peer).await;
    assert_eq!(peer.wait_for(1).await, strs(&[CAP]));
    d.settled().await;
    assert_eq!(d.record().map(|c| c.writer), Some(DEMO_KEY.to_string()));
    let first = peer.seen.lock().unwrap()[0].1.clone();
    assert_eq!(rule(&first)["authDefQos"]["5qi"], 7);
    for (_, q) in first["smPolicyDecision"]["qosDecs"].as_object().unwrap() {
        for direction in ["maxbrUl", "maxbrDl"] {
            if let Some(rate) = q[direction].as_str() {
                assert_eq!(rate, "1 Mbps", "{direction}: {q}");
            }
        }
    }

    // A re-evaluation from the subscription keeps the cap.
    peer.clear();
    assert!(crate::sbi_path::pcf_sbi_send_smpolicycontrol_update_notify(
        d.sess_id
    ));
    assert_eq!(peer.wait_for(1).await, strs(&[CAP]));

    peer.clear();
    d.leave(&app).await;
    assert_eq!(peer.wait_for(1).await, strs(&[SUBSCRIBED]));
    d.settled().await;
    assert_eq!(d.record(), None, "confirmed: the record is cleared");
    let last = peer.seen.lock().unwrap()[0].1.clone();
    assert_eq!(rule(&last)["authDefQos"]["5qi"], 7);
    d.done(peer).await;
}

/// No `afAppId`, another one, or one that is not a string: accepted as ever, and
/// not capped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn an_untagged_app_session_is_not_capped_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(2, &peer).await;
    for id in [Value::Null, json!("another-app"), json!(123), json!("")] {
        peer.clear();
        let app = d.enter(id.clone(), &peer).await;
        assert_eq!(peer.wait_for(1).await, strs(&[SUBSCRIBED]), "{id}");
        assert_eq!(d.record(), None, "{id}");
        d.leave(&app).await;
    }
    d.done(peer).await;
}

/// `observe` and the demo switched off: the same app session, no cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn observe_and_off_cap_nothing_798() {
    let _guard = serial!();
    let peer = Peer::start().await;
    let d = Drone::new(3, &peer).await;
    for observe in [true, false] {
        let _on = observe.then(|| Installed::mode(OBSERVE));
        peer.clear();
        let app = d.enter(json!(NO_FLY), &peer).await;
        assert_eq!(peer.wait_for(1).await, strs(&[SUBSCRIBED]));
        d.leave(&app).await;
        assert_eq!(d.record(), None);
        assert!(!is_driving(d.sess_id));
    }
    d.done(peer).await;
}

/// ENTERING twice (a re-created app session, or a second AF): one cap, which stays
/// until the last app session is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn a_repeated_entering_keeps_one_cap_until_the_last_delete_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(4, &peer).await;
    let first = d.enter(json!(NO_FLY), &peer).await;
    d.settled().await;
    let record = d.record().expect("capped");
    let second = d.enter(json!(NO_FLY), &peer).await;
    d.settled().await;
    assert_eq!(d.record(), Some(record), "the same cap, not a new one");
    d.leave(&first).await;
    d.settled().await;
    assert!(holds_cap(&d.sm_policy_id), "the second still holds it");
    assert!(peer.ambrs().iter().all(|a| *a == strs(&[CAP])[0]));
    peer.clear();
    d.leave(&second).await;
    assert_eq!(peer.wait_for(1).await, strs(&[SUBSCRIBED]));
    d.settled().await;
    assert_eq!(d.record(), None);
    assert_eq!(d.leave_as(&second, AF).await, 404, "a repeated LEAVING");
    d.done(peer).await;
}

/// A PATCH moves the cap with the `afAppId` (TS 29.514 Table 5.6.2.5-1): to the
/// configured one caps; another, or `null`, lifts; without the attribute, or with the
/// same value, nothing changes. The later delete finds nothing left to restore.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn a_patch_of_the_af_app_id_moves_the_cap_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(31, &peer).await;
    let app = d.enter(json!("another-app"), &peer).await;
    peer.wait_for(1).await;
    assert_eq!(d.record(), None);
    for flat in [false, true] {
        for other in [json!("another-app"), Value::Null] {
            peer.clear();
            d.patch(&app, json!({ "afAppId": NO_FLY }), flat).await;
            assert_eq!(peer.wait_for(1).await, strs(&[CAP]), "to {NO_FLY}");
            d.settled().await;
            let record = d.record().expect("capped");

            for same in [json!({ "aspId": "x" }), json!({ "afAppId": NO_FLY })] {
                d.patch(&app, same.clone(), flat).await;
                assert!(!is_driving(d.sess_id), "{same}: nothing to tell");
                assert_eq!(d.record(), Some(record.clone()), "{same}");
                assert!(holds_cap(&d.sm_policy_id), "{same}");
            }

            peer.clear();
            d.patch(&app, json!({ "afAppId": other }), flat).await;
            assert_eq!(peer.wait_for(1).await, strs(&[SUBSCRIBED]), "to {other}");
            d.settled().await;
            assert_eq!(d.record(), None, "{other}");
            d.patch(&app, json!({ "aspId": "x" }), flat).await;
            assert_eq!(d.record(), None, "no attribute, no cap");
        }
    }
    peer.clear();
    d.leave(&app).await;
    d.settled().await;
    assert_eq!(peer.ambrs(), strs(&[]), "there was no cap to restore");
    d.done(peer).await;
}

/// A PATCH away from the configured `afAppId` keeps the cap while another geofence app
/// session stands, and one from another NF changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn a_patch_lifts_only_the_last_cap_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(32, &peer).await;
    let first = d.enter(json!(NO_FLY), &peer).await;
    let second = d.enter(json!(NO_FLY), &peer).await;
    d.settled().await;
    let away = json!({ "afAppId": "another-app" });
    assert_eq!(d.patch_as(&first, away.clone(), false, OTHER).await, 403);
    d.patch(&first, away.clone(), false).await;
    d.settled().await;
    assert!(holds_cap(&d.sm_policy_id), "the second still holds it");
    peer.clear();
    d.patch(&second, away, false).await;
    assert_eq!(peer.wait_for(1).await, strs(&[SUBSCRIBED]));
    d.settled().await;
    assert_eq!(d.record(), None);
    d.done(peer).await;
}

/// `observe` and the demo off: a PATCH to the configured `afAppId` caps nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn observe_and_off_cap_nothing_on_a_patch_798() {
    let _guard = serial!();
    let peer = Peer::start().await;
    let d = Drone::new(33, &peer).await;
    for observe in [true, false] {
        let _on = observe.then(|| Installed::mode(OBSERVE));
        let app = d.enter(json!("another-app"), &peer).await;
        d.patch(&app, json!({ "afAppId": NO_FLY }), false).await;
        assert_eq!(d.record(), None);
        assert!(!holds_cap(&d.sm_policy_id) && !is_driving(d.sess_id));
        d.leave(&app).await;
    }
    d.done(peer).await;
}

/// LEAVING while the SMF has not answered the cap yet: the restore is sent after
/// that answer, never beside it, so the SMF ends at the subscribed rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn a_leaving_waits_for_the_unanswered_cap_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(5, &peer).await;
    let go = Arc::new(Notify::new());
    peer.answers([Answer::Held(go.clone())]);
    let app = d.enter(json!(NO_FLY), &peer).await;
    peer.wait_for(1).await;
    d.leave(&app).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(peer.ambrs(), strs(&[CAP]), "nothing beside the open notify");
    assert!(d.record().is_some(), "the SMF may hold the cap");
    go.notify_one();
    assert_eq!(peer.wait_for(2).await, strs(&[CAP, SUBSCRIBED]));
    d.settled().await;
    assert_eq!(d.record(), None);
    assert_eq!(peer.ambrs().len(), 2);
    d.done(peer).await;
}

/// LEAVING between two tries of the cap: the next thing sent is the restore, and
/// the cap is not retried after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn a_leaving_ends_the_caps_retries_798() {
    let _guard = serial!();
    let mut slow = settings();
    slow.retry.first = Duration::from_secs(60);
    slow.retry.max = Duration::from_secs(60);
    let _on = Installed::mode(RESTRICT);
    install(Some((slow, RESTRICT)));
    let peer = Peer::start().await;
    let d = Drone::new(6, &peer).await;
    peer.answers([Answer::Status(503)]);
    let app = d.enter(json!(NO_FLY), &peer).await;
    peer.wait_for(1).await;
    // In its 60 s wait now, which the delete ends.
    d.leave(&app).await;
    assert_eq!(peer.wait_for(2).await, strs(&[CAP, SUBSCRIBED]));
    d.settled().await;
    assert_eq!(peer.ambrs().len(), 2, "no cap after the restore");
    assert_eq!(d.record(), None);
    d.done(peer).await;
}

/// ENTERING again while the SMF has not answered the restore: it ends capped, and
/// the restore's answer does not clear the new cap's record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn an_entering_during_the_restore_ends_capped_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(7, &peer).await;
    let app = d.enter(json!(NO_FLY), &peer).await;
    d.settled().await;
    peer.clear();
    let go = Arc::new(Notify::new());
    peer.answers([Answer::Held(go.clone())]);
    d.leave(&app).await;
    peer.wait_for(1).await;
    d.enter(json!(NO_FLY), &peer).await;
    go.notify_one();
    assert_eq!(peer.wait_for(2).await, strs(&[SUBSCRIBED, CAP]));
    d.settled().await;
    assert!(d.record().is_some());
    d.done(peer).await;
}

/// The SMF never confirms the restore: the record stays, and the next start-up,
/// here with the demo off, brings the subscribed rate back and only then clears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn an_unconfirmed_restore_keeps_its_record_798() {
    let _guard = serial!();
    let on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(8, &peer).await;
    let app = d.enter(json!(NO_FLY), &peer).await;
    d.settled().await;
    peer.clear();
    peer.answers((0..3).map(|_| Answer::Status(503)));
    d.leave(&app).await;
    d.settled().await;
    assert_eq!(peer.ambrs(), strs(&[SUBSCRIBED; 3]));
    assert!(d.record().is_some(), "not confirmed: kept");
    drop(on);
    assert_eq!(
        crate::sbi_path::restore_demo_cap(d.sess_id, settings().retry).await,
        crate::sbi_path::RestoreOutcome::Delivered
    );
    assert_eq!(d.record(), None);
    d.done(peer).await;
}

/// A restart with the app session still there. In `restrict` the cap is put back
/// and the generic restore leaves the session alone; in `observe`, or with the demo
/// off, the subscribed rate comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn a_restart_reinstates_only_in_restrict_798() {
    let _guard = serial!();
    let peer = Peer::start().await;
    let d = Drone::new(9, &peer).await;
    for mode in [Some(RESTRICT), Some(OBSERVE), None] {
        let on = Installed::mode(RESTRICT);
        let app = d.enter(json!(NO_FLY), &peer).await;
        d.settled().await;
        // The restart: what is only in memory is gone.
        ambr_override::forget(&d.sm_policy_id);
        drop(on);
        let _on = mode.map(Installed::mode);
        peer.clear();
        let capped = mode == Some(RESTRICT);
        assert_eq!(reinstate_after_restart(), usize::from(capped), "{mode:?}");
        assert_eq!(
            crate::sbi_path::pcf_restore_demo_capped_sessions(),
            usize::from(!capped),
            "{mode:?}: a session capped again is not counted as one to restore"
        );
        let want = if capped { CAP } else { SUBSCRIBED };
        assert_eq!(peer.wait_for(1).await, strs(&[want]), "{mode:?}");
        d.settled().await;
        until("the record", || d.record().is_some() == capped).await;
        assert_eq!(peer.ambrs(), strs(&[want]), "{mode:?}: one notify");
        d.leave(&app).await;
        d.settled().await;
        assert_eq!(d.record(), None, "{mode:?}");
    }
    d.done(peer).await;
}

/// A restored session without one of this demo's app sessions is not capped, not
/// even when it has a record of the cap: the subscribed rate comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn a_restart_does_not_reinstate_without_the_app_session_798() {
    let _guard = serial!();
    let on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(10, &peer).await;
    peer.answers([Answer::Status(204)]);
    let app = d.enter(json!(NO_FLY), &peer).await;
    d.settled().await;
    let record = d.record();
    d.leave(&app).await;
    d.settled().await;
    d.enter(json!("another-app"), &peer).await;
    peer.wait_for(3).await;
    pcf_self()
        .read()
        .unwrap()
        .sess_modify(d.sess_id, |s| s.demo_ambr_cap = record);
    peer.clear();
    assert_eq!(reinstate_after_restart(), 0);
    crate::sbi_path::pcf_restore_demo_capped_sessions();
    assert_eq!(peer.wait_for(1).await, strs(&[SUBSCRIBED]));
    until("the record's end", || d.record().is_none()).await;
    drop(on);
    d.done(peer).await;
}

/// The SMF answers 404, so there is no association to cap: the cap and its record
/// go, and nothing is retried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn an_association_the_smf_does_not_know_drops_the_cap_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(11, &peer).await;
    // The SMF had the association. A 404 right after the create is tried again (#3921).
    session(d.sess_id).expect("the session").create.settle();
    peer.answers([Answer::Status(404)]);
    d.enter(json!(NO_FLY), &peer).await;
    peer.wait_for(1).await;
    d.settled().await;
    assert!(!holds_cap(&d.sm_policy_id));
    assert_eq!(d.record(), None);
    assert_eq!(peer.ambrs().len(), 1);
    d.done(peer).await;
}

/// The PDU session is released inside the area: the AF is told to terminate, its
/// Delete is answered 204, and the drone's next session starts uncapped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn a_released_session_takes_its_cap_with_it_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(12, &peer).await;
    let app = d.enter(json!(NO_FLY), &peer).await;
    d.settled().await;
    let released = call(
        "POST",
        &format!(
            "/npcf-smpolicycontrol/v1/sm-policies/{}/delete",
            d.sm_policy_id
        ),
        Some(json!({})),
        AF,
    )
    .await;
    assert_eq!(released.status, 204, "{:?}", released.http.content);
    assert!(!holds_cap(&d.sm_policy_id));
    until("the terminate", || {
        let seen = peer.seen.lock().unwrap();
        seen.iter().any(|(uri, _)| uri.ends_with("/af/terminate"))
    })
    .await;
    d.leave(&app).await;
    let again = Drone::attach(12, &peer).await;
    assert_ne!(again.sm_policy_id, d.sm_policy_id);
    peer.clear();
    assert!(crate::sbi_path::pcf_sbi_send_smpolicycontrol_update_notify(
        again.sess_id
    ));
    assert_eq!(peer.wait_for(1).await, strs(&[SUBSCRIBED]));
    again.done(peer).await;
}

/// Only the AF that created the app session can lift the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn another_nf_cannot_lift_the_cap_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(13, &peer).await;
    let app = d.enter(json!(NO_FLY), &peer).await;
    d.settled().await;
    assert_eq!(d.leave_as(&app, OTHER).await, 403);
    assert!(holds_cap(&d.sm_policy_id));
    d.done(peer).await;
}

/// A restored ownerless app session that lapses takes the cap with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // serialises the process-global PCF context
async fn a_lapsed_app_session_lifts_the_cap_798() {
    let _guard = serial!();
    let _on = Installed::mode(RESTRICT);
    let peer = Peer::start().await;
    let d = Drone::new(14, &peer).await;
    let app = d.enter(json!(NO_FLY), &peer).await;
    d.settled().await;
    peer.clear();
    on_apps_lapsed();
    assert!(holds_cap(&d.sm_policy_id), "none lapsed");
    {
        let pcf = pcf_self();
        let ctx = pcf.read().unwrap();
        let id = ctx.app_find_by_app_session_id(&app).unwrap().id;
        ctx.app_remove(id);
    }
    on_apps_lapsed();
    assert_eq!(peer.wait_for(1).await, strs(&[SUBSCRIBED]));
    d.done(peer).await;
}

fn parse(block: &str) -> Result<Option<Settings>, String> {
    settings_from_root(&serde_yaml::from_str(block).unwrap())
}

#[test]
fn the_block_parses_and_a_bad_one_is_named_798() {
    let good =
        "pcf: {geofence_policy: {af_app_id: a, ambr_cap: {uplink: 1 Mbps, downlink: 64 Kbps}}}";
    let s = parse(good).unwrap().unwrap();
    assert_eq!((s.cap.uplink_bps, s.cap.downlink_bps), (1_000_000, 64_000));
    assert_eq!(s.af_app_id, "a");
    assert_eq!(parse("pcf: {}"), Ok(None));
    for (block, names) in [
        (good.replace("1 Mbps", "0 bps"), "ambr_cap.uplink"),
        (good.replace("64 Kbps", "63 Kbps"), "ambr_cap.downlink"),
        (good.replace("1 Mbps", "fast"), "ambr_cap.uplink"),
        (good.replace("af_app_id: a", "af_app_id: ''"), "af_app_id"),
        (good.replace("af_app_id: a,", ""), "af_app_id"),
        (good.replace("af_app_id: a", "af_app_id: a, x: 1"), "x"),
    ] {
        let e = parse(&block).unwrap_err();
        assert!(e.contains(names), "{block}: {e}");
    }
}
