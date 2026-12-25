//! #3113, #3114, #3122: what becomes of the N4mb sessions when the MB-UPF restarts,
//! is silent or refuses, through the SBI handler and against a stand-in MB-UPF.

use crate::context::{MbSmfContext, TEST_CONTEXT};
use crate::n4mb::test_upf::{Answer, TestUpf, INGRESS, REMOTE_SEID, TRANSPORT};
use crate::n4mb::N4mbPfcpNode;
use crate::n4mb_restore::{pass, supervise};
use crate::n4mb_session_test::{body, context_update, create, send, tmgi, NEF, SESSIONS};
use crate::session_events_test::Consumer;
use crate::{mbsmf_self, spawn_detached, TEST_N4MB_NODE};
use nextgcore_pfcp::types::PfcpCause;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Run `test` with a stand-in MB-UPF and an MB-SMF of its own: a pass looks at every
/// session.
pub(crate) async fn with_mb_upf<F: Future>(test: impl FnOnce(TestUpf, Arc<N4mbPfcpNode>) -> F) {
    let upf = TestUpf::start(Answer::Full).await;
    let node = upf.node().await;
    let context = Arc::new(RwLock::new(MbSmfContext::new()));
    let test = TEST_N4MB_NODE.scope(node.clone(), test(upf, node));
    TEST_CONTEXT.scope(context, test).await;
}

pub(crate) async fn created(service_id: &str, service_type: &str) -> String {
    let rsp = create(service_id, service_type, json!({})).await;
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
    rsp.http.get_header("location").unwrap().to_string()
}

async fn delete(session: &str) -> SbiResponse {
    send(SbiRequest::delete(session), NEF).await
}

pub(crate) async fn subscribe(kind: &str, subscription: Value) {
    let body = json!({ "subscription": subscription }).to_string();
    let uri = format!("{SESSIONS}/{kind}");
    let rsp = send(
        SbiRequest::post(uri).with_body(body, "application/json"),
        NEF,
    )
    .await;
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
}

/// The MB-UPF restarts: a new association, each session again with its addresses, and
/// new sessions work. Nothing needs to ask for a session for that.
#[tokio::test]
async fn a_restarted_mb_upf_gets_its_sessions_again() {
    with_mb_upf(|upf, node| async move {
        created("311301", "MULTICAST").await;
        created("311302", "BROADCAST").await;
        let task = spawn_detached(supervise(node, Duration::from_millis(50)));
        // The first heartbeats, by which the MB-SMF knows since when it runs.
        wait(|| upf.heartbeats() >= 2).await;
        assert_eq!((upf.associations(), upf.establishments().len()), (1, 2));

        upf.restart();
        wait(|| upf.establishments().len() >= 4).await;
        let requests = upf.establishments();
        assert_eq!((upf.associations(), requests.len()), (2, 4));
        for before in &requests[..2] {
            let after = requests[2..]
                .iter()
                .find(|r| r.cp_f_seid == before.cp_f_seid)
                .expect("the same local SEID");
            let (old, new) = (
                before.n4mb_control.as_ref().unwrap(),
                after.n4mb_control.as_ref().unwrap(),
            );
            assert!(new.restoration && !old.restoration);
            assert_eq!(new.session_id, old.session_id);
            assert_eq!(new.transport, old.provide_ll_ssm.then_some(TRANSPORT));
        }

        // The stand-in does not repeat the addresses; they are the same.
        wait(|| !lost()).await;
        let started = context_update("311301", "START").await;
        assert_eq!(started.status, 200, "{:?}", started.http.content);
        assert_eq!(body(&started)["cTeid"], TRANSPORT.c_teid);
        created("311303", "MULTICAST").await;
        assert_eq!(upf.associations(), 2);
        task.abort();
    })
    .await;
}

/// The MB-UPF does not answer any more: the sessions count as lost, and no START is
/// answered with addresses that lead nowhere, until it is back.
#[tokio::test]
async fn a_silent_mb_upf_has_lost_its_sessions_until_it_answers_again() {
    with_mb_upf(|upf, node| async move {
        let session = created("311311", "MULTICAST").await;
        let kept = created("311312", "MULTICAST").await;
        pass(&node).await;
        assert_eq!((upf.heartbeats(), lost()), (1, false));

        upf.reachable.store(false, Ordering::SeqCst);
        pass(&node).await;
        // The heartbeat went out N1 + 1 times.
        assert_eq!((upf.heartbeats(), lost()), (3, true));
        let started = context_update("311311", "START").await;
        assert_eq!(started.status, 504, "{:?}", started.http.content);
        assert_eq!(body(&started)["cause"], "TARGET_NF_NOT_REACHABLE");

        // A session released now has ended with the association.
        assert_eq!(delete(&session).await.status, 204);
        pass(&node).await;
        assert!(lost());
        upf.reachable.store(true, Ordering::SeqCst);
        pass(&node).await;
        assert!(!lost());
        assert_eq!(upf.deletions(), []);
        assert_eq!(
            upf.establishments().len(),
            3,
            "the released one is not restored"
        );
        assert_eq!(context_update("311312", "START").await.status, 200);
        assert_eq!(delete(&kept).await.status, 204);
        assert_eq!(upf.deletions(), [Some(REMOTE_SEID)]);
    })
    .await;
}

/// The MB-UPF does not have the old addresses any more: the session gets new ones, and
/// the content provider and the SMF are told (TS 23.527 §8.2.3).
#[tokio::test]
async fn new_addresses_after_a_restart_are_reported() {
    let mut consumer = Consumer::start().await;
    let base = consumer.base.clone();
    let consumer = &mut consumer;
    with_mb_upf(|upf, node| async move {
        created("311321", "MULTICAST").await;
        let id = json!({ "tmgi": tmgi("311321") });
        let nef = json!({
            "mbsSessionId": id, "notifyUri": format!("{base}/nef"),
            "eventList": [{ "eventType": "INGRESS_TUNNEL_ADD_CHANGE" }],
        });
        subscribe("subscriptions", nef).await;
        let smf = json!({
            "nfcInstanceId": NEF, "mbsSessionId": id, "notifyUri": format!("{base}/smf"),
            "eventList": [{ "eventType": "MULT_TRANS_ADD_CHANGE" }],
        });
        subscribe("contexts/subscriptions", smf).await;

        // Restored with the same addresses, there is nothing to tell.
        for moved in [false, true] {
            pass(&node).await;
            upf.moved.store(moved, Ordering::SeqCst);
            upf.restart();
            pass(&node).await;
            assert!(!lost());
        }
        let mut told = [consumer.next().await, consumer.next().await];
        told.sort_by(|a, b| a.0.cmp(&b.0));
        let [(nef, to_nef), (smf, to_smf)] = told;
        assert_eq!((nef.as_str(), smf.as_str()), ("/nef", "/smf"));
        let report = &to_nef["eventList"]["eventReportList"][0];
        assert_eq!(report["eventType"], "INGRESS_TUNNEL_ADD_CHANGE");
        assert_eq!(
            report["ingressTunAddrInfo"],
            json!({ "ingressTunAddr": [
                { "ipv4Addr": "192.0.2.7", "portNumber": INGRESS.1 + 1 }
            ] })
        );
        let report = &to_smf["reportList"][0];
        assert_eq!(report["eventType"], "MULT_TRANS_ADD_CHANGE");
        let transport = json!({
            "llSsm": {
                "sourceIpAddr": { "ipv4Addr": "192.0.2.7" },
                "destIpAddr": { "ipv4Addr": "232.1.2.3" },
            },
            "cTeid": TRANSPORT.c_teid + 1,
        });
        assert_eq!(report["multicastTransAddInfo"], transport);
        assert_eq!(body(&context_update("311321", "START").await), transport);
    })
    .await;
}

/// A session released while it is being restored is deleted when the answer is there.
#[tokio::test]
async fn a_release_during_the_restoration_leaves_nothing_on_the_mb_upf() {
    with_mb_upf(|upf, node| async move {
        let session = created("311331", "MULTICAST").await;
        pass(&node).await;
        upf.restart();
        *upf.delay.lock().unwrap() = Duration::from_millis(200);
        let release = async {
            wait(|| upf.establishments().len() == 2).await;
            assert_eq!(delete(&session).await.status, 204);
            assert_eq!(upf.deletions(), [], "its SEID is not known yet");
        };
        tokio::join!(pass(&node), release);
        assert_eq!(upf.deletions(), [Some(REMOTE_SEID)]);
    })
    .await;
}

/// #3122: a deletion that is not answered, or refused, is sent again with the same SEID
/// until the MB-UPF confirms it, but not for ever.
#[tokio::test]
async fn a_failed_deletion_is_sent_again() {
    with_mb_upf(|upf, node| async move {
        // Not answered twice (N1 is 1), then confirmed.
        let session = created("312201", "MULTICAST").await;
        upf.answers_deletion.store(false, Ordering::SeqCst);
        assert_eq!(delete(&session).await.status, 204);
        assert_eq!(upf.deletions(), [Some(REMOTE_SEID); 2]);
        upf.answers_deletion.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            pass(&node).await;
            assert_eq!(upf.deletions(), [Some(REMOTE_SEID); 3]);
        }

        for (service_id, cause, sent) in [
            ("312202", PfcpCause::SystemFailure, 11),
            ("312203", PfcpCause::SessionContextNotFound, 1),
        ] {
            *upf.deletion_cause.lock().unwrap() = PfcpCause::RequestAccepted;
            let session = created(service_id, "BROADCAST").await;
            let before = upf.deletions().len();
            *upf.deletion_cause.lock().unwrap() = cause;
            assert_eq!(delete(&session).await.status, 204);
            for _ in 0..12 {
                pass(&node).await;
            }
            assert_eq!(upf.deletions().len() - before, sent, "{cause:?}");
        }
        assert_eq!(upf.associations(), 1);
    })
    .await;
}

/// A deletion that failed is not sent into the next association: its session ended.
#[tokio::test]
async fn a_failed_deletion_ends_with_the_association() {
    with_mb_upf(|upf, node| async move {
        let session = created("312211", "MULTICAST").await;
        pass(&node).await;
        *upf.deletion_cause.lock().unwrap() = PfcpCause::SystemFailure;
        assert_eq!(delete(&session).await.status, 204);
        upf.restart();
        pass(&node).await;
        created("312212", "MULTICAST").await;
        pass(&node).await;
        assert_eq!((upf.deletions().len(), upf.associations()), (1, 2));
    })
    .await;
}

/// #3114: a consumer that goes away during its DELETE leaves no half-released session.
#[tokio::test]
async fn a_release_goes_on_without_its_consumer() {
    with_mb_upf(|upf, _| async move {
        let session = created("311401", "MULTICAST").await;
        upf.answers_deletion.store(false, Ordering::SeqCst);
        let sent = async { wait(|| !upf.deletions().is_empty()).await };
        tokio::select! {
            rsp = delete(&session) => panic!("{} already", rsp.status),
            () = sent => {}
        }
        wait(|| mbsmf_self().read().unwrap().session_count() == 0).await;
    })
    .await;
}

/// Whether the MB-SMF has a session that the MB-UPF lost.
fn lost() -> bool {
    let sessions = mbsmf_self().read().unwrap().all_sessions();
    let state = |s: &crate::context::MbsSession| s.n4mb_session.as_ref().map(|n| n.state);
    let lost = Some(crate::context::N4mbSessionState::Lost);
    sessions.iter().any(|s| state(s) == lost)
}

pub(crate) async fn wait(until: impl Fn() -> bool) {
    for _ in 0..500 {
        if until() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not within 10 s");
}
