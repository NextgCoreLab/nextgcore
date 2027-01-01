use super::*;
use crate::callback;
use crate::operations::Deactivation;
use crate::phone::*;
use crate::stand_in::*;
use nextgcore_sbi::callback_auth::{admits_without_bearer_from, VerifiedPeer};
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sms::cp::{CpCause, CpMessage};
use nextgcore_sms::tpdu::Tpdu;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

/// Alice, and Bob who is at the SMSF and does not answer.
async fn silent<'a>(core: &'a StandIn, file: Option<&Path>) -> (Phone<'a>, Phone<'a>) {
    let smsf = core.smsf(file).await;
    let (alice, bob) = (Phone::new(core, &smsf, ALICE), Phone::new(core, &smsf, BOB));
    alice.switch_on().await;
    bob.switch_on().await;
    core.answers(REACH, 504, "UE_NOT_RESPONDING");
    core.asked();
    (alice, bob)
}

fn order_of(smsf: &Smsf) -> Option<Subscription> {
    smsf.store.get(BOB).and_then(|ue| ue.reachability)
}

async fn until(what: &str, is: impl Fn() -> bool) {
    for _ in 0..500 {
        if is() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not in time: {what}");
}

async fn is_ordered(smsf: &Smsf) -> Subscription {
    until("an order", || order_of(smsf).is_some()).await;
    order_of(smsf).unwrap()
}

/// Nothing goes on, and nothing begins.
async fn quiet() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

fn reports(order: &Subscription, body: &Value) -> SbiRequest {
    let path = callback::uri("", About::Reachability, &order.reference, &order.token);
    SbiRequest::post(path).with_json_body(body).unwrap()
}

async fn status(smsf: &Arc<Smsf>, request: SbiRequest) -> u16 {
    crate::service::handle(smsf.clone(), request).await.status
}

fn of_the_amf(state: &str) -> Value {
    json!({"reportList": [{"type": "REACHABILITY_REPORT", "reachability": state}]})
}

fn text(tpdu: Tpdu) -> String {
    match tpdu {
        Tpdu::Deliver(deliver) => deliver.user_data.ucs2().unwrap(),
        _ => panic!("no SMS-DELIVER"),
    }
}

/// The time of the next attempt has come.
async fn is_due(smsf: &Arc<Smsf>) {
    let (id, _) = smsf.store.messages.first_for(BOB).expect("a message");
    smsf.store.postpone(id, 0).await.expect("kept");
    smsf.deliver_due(now()).await;
}

fn count(asked: &[&str], name: &str) -> usize {
    asked.iter().filter(|a| **a == name).count()
}

/// Among others.
async fn is_asked(core: &StandIn, name: &str) {
    for _ in 0..500 {
        if count(&core.asked(), name) > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no {name}");
}

#[tokio::test]
async fn a_report_brings_the_message_that_waits() {
    let udm = json!([{"referenceId": 1, "eventType": "UE_REACHABILITY_FOR_SMS",
        "report": {"smsfAccessType": "3GPP_ACCESS"}, "timeStamp": "2027-01-01T00:00:00Z"}]);
    for body in [
        udm.clone(),
        json!({ "reportList": udm }),
        of_the_amf("REACHABLE"),
    ] {
        let core = StandIn::start().await;
        let (alice, bob) = silent(&core, None).await;
        alice.sends_well(1, submit("hello")).await;
        let order = is_ordered(&alice.smsf).await;
        let asked = core.asked_with_bodies();
        let (_, asked) = asked.iter().find(|a| a.0 == ORDER).expect("an order");
        let uri = callback::uri(
            &alice.smsf.udm.api_root,
            About::Reachability,
            &order.reference,
            &order.token,
        );
        assert_eq!(asked["callbackReference"], uri);
        let events = json!({"1": {"eventType": "UE_REACHABILITY_FOR_SMS"}});
        assert_eq!(asked["monitoringConfigurations"], events);
        assert!(asked["reportingOptions"]["expiry"].is_string());

        core.is_good_again();
        assert_eq!(status(&alice.smsf, reports(&order, &body)).await, 204);
        assert_eq!(text(bob.takes().await), "hello");
        until("the end", || order_of(&alice.smsf).is_none()).await;
        is_asked(&core, END_ORDER).await;
        // The order is over.
        assert_eq!(status(&alice.smsf, reports(&order, &body)).await, 404);
    }
}

/// The AMF reports a UE that did not answer as reachable until its timer ends.
#[tokio::test]
async fn a_report_for_a_ue_that_is_still_silent_makes_no_circle() {
    let core = StandIn::start().await;
    let (alice, _bob) = silent(&core, None).await;
    alice.sends_well(1, submit("hello")).await;
    let order = is_ordered(&alice.smsf).await;
    quiet().await;
    let (_, before) = alice.smsf.store.messages.first_for(BOB).unwrap();
    core.asked();
    let report = reports(&order, &of_the_amf("REACHABLE"));
    assert_eq!(status(&alice.smsf, report).await, 204);
    quiet().await;
    assert_eq!(core.asked(), [REACH], "one attempt, and no new order");
    assert!(order_of(&alice.smsf) == Some(order));
    let (_, after) = alice.smsf.store.messages.first_for(BOB).unwrap();
    assert_eq!(
        (after.attempts, after.next_at),
        (before.attempts, before.next_at),
        "the attempts by time stay as they are"
    );
}

#[tokio::test]
async fn a_report_during_an_attempt_that_finds_nobody_is_not_lost() {
    let core = StandIn::start().await;
    let (alice, bob) = silent(&core, None).await;
    alice.sends_well(1, submit("hello")).await;
    let order = is_ordered(&alice.smsf).await;
    quiet().await;
    core.asked();
    core.waits(REACH, Duration::from_millis(400));
    is_due(&alice.smsf).await;
    until("the attempt", || core.count() == 1).await;
    let report = reports(&order, &of_the_amf("REACHABLE"));
    assert_eq!(status(&alice.smsf, report).await, 204);
    // This attempt has its answer already: the next one is good.
    core.is_good_again();
    assert_eq!(text(bob.takes().await), "hello");
    assert_eq!(count(&core.asked(), REACH), 2);
}

/// The page of an attempt makes the AMF report the UE. That is no reason for another attempt.
#[tokio::test]
async fn a_report_of_the_own_attempt_does_not_repeat_it() {
    let core = StandIn::start().await;
    let (alice, bob) = silent(&core, None).await;
    alice.sends_well(1, submit("hello")).await;
    let order = is_ordered(&alice.smsf).await;
    quiet().await;
    core.is_good_again();
    is_due(&alice.smsf).await;
    let (ti, ..) = bob.is_offered().await;
    let report = reports(&order, &of_the_amf("REACHABLE"));
    assert_eq!(status(&alice.smsf, report.clone()).await, 204);
    let ti = ti.of_peer();
    let cause = CpCause::CONGESTION;
    bob.says(&CpMessage::Error { ti, cause });
    quiet().await;
    assert!(core.got(BOB).is_none());
    // A later one is.
    assert_eq!(status(&alice.smsf, report).await, 204);
    assert_eq!(text(bob.takes().await), "hello");
}

#[tokio::test]
async fn only_a_ue_that_does_not_answer_is_ordered() {
    let core = StandIn::start().await;
    let (alice, bob) = silent(&core, None).await;
    core.is_good_again();
    alice.sends_well(1, submit("hello")).await;
    let (ti, ..) = bob.is_offered().await;
    let ti = ti.of_peer();
    let cause = CpCause::CONGESTION;
    bob.says(&CpMessage::Error { ti, cause });
    quiet().await;
    assert_eq!(count(&core.asked(), ORDER), 0);
    // It went away after it was reached.
    core.answers(TRANSFER, 504, "UE_NOT_REACHABLE");
    is_due(&alice.smsf).await;
    is_ordered(&alice.smsf).await;
}

#[tokio::test]
async fn what_is_no_report_for_the_order_changes_nothing() {
    let core = StandIn::start().await;
    let (alice, _bob) = silent(&core, None).await;
    alice.sends_well(1, submit("hello")).await;
    let order = is_ordered(&alice.smsf).await;
    let data = alice.smsf.store.get(BOB).unwrap().subscription.unwrap();
    quiet().await;
    core.asked();
    let good = of_the_amf("REACHABLE");
    let other = |reference: &str, token: &str| {
        let path = callback::uri("", About::Reachability, reference, token);
        SbiRequest::post(path).with_json_body(&good).unwrap()
    };
    let smsf = &alice.smsf;
    assert_eq!(status(smsf, other("unknown", &order.token)).await, 404);
    assert_eq!(status(smsf, other(&order.reference, "0")).await, 404);
    assert_eq!(status(smsf, other(&data.reference, &data.token)).await, 404);
    // And the token of the order is not for the data.
    let path = callback::uri("", About::Data, &order.reference, &order.token);
    let changed = json!({"notifyItems": []});
    let changed = SbiRequest::post(path).with_json_body(&changed).unwrap();
    assert_eq!(status(smsf, changed).await, 404);
    let unreachable = of_the_amf("UNREACHABLE");
    assert_eq!(status(smsf, reports(&order, &unreachable)).await, 204);
    assert_eq!(status(smsf, reports(&order, &json!([]))).await, 204);
    assert_eq!(status(smsf, reports(&order, &json!({}))).await, 400);
    let mut get = reports(&order, &good);
    get.header.method = "GET".to_string();
    assert_eq!(status(smsf, get).await, 405);
    quiet().await;
    assert!(core.asked().is_empty());
}

/// A UDM without the event: the messages are tried by time, as before.
#[tokio::test]
async fn without_an_order_the_attempts_go_on_by_time() {
    let core = StandIn::start().await;
    let (alice, bob) = silent(&core, None).await;
    core.answers(ORDER, 403, "UNSUPPORTED_EVENT");
    alice.sends_well(1, submit("hello")).await;
    quiet().await;
    assert!(order_of(&alice.smsf).is_none());
    let (_, waits) = alice.smsf.store.messages.first_for(BOB).unwrap();
    assert_eq!(waits.attempts, 1);
    assert!((55..=60).contains(&(waits.next_at - now())));
    assert_eq!(count(&core.asked(), ORDER), 1);
    is_due(&alice.smsf).await;
    quiet().await;
    assert_eq!(core.asked(), [REACH, ORDER]);
    core.is_good_again();
    is_due(&alice.smsf).await;
    assert_eq!(text(bob.takes().await), "hello");
}

#[tokio::test]
async fn an_order_lasts_over_a_restart_and_a_new_amf_and_ends_with_the_context() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("state");
    let core = StandIn::start().await;
    let (alice, bob) = silent(&core, Some(&file)).await;
    alice.sends_well(1, submit("hello")).await;
    let order = is_ordered(&alice.smsf).await;
    drop((alice, bob));
    // The file is free when the last task of the old one has ended.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let smsf = core.smsf(Some(&file)).await;
    assert!(order_of(&smsf) == Some(order.clone()));
    let bob = Phone::new(&core, &smsf, BOB);
    core.asked();
    // Activated again: the UE is tried at once, and it is the same order.
    bob.switch_on().await;
    quiet().await;
    assert_eq!(core.asked(), [REACH]);
    assert!(order_of(&smsf) == Some(order));
    let gone = Deactivation {
        supi: BOB.to_string(),
        amf_id: None,
        sent: None,
        if_match: None,
    };
    assert_eq!(smsf.deactivate(gone).await, Ok(()));
    core.is_asked(&[END_ORDER, UNSUBSCRIBE, DEREGISTER]).await;
    assert_eq!(smsf.store.messages.count_for(BOB), 1);
}

/// The AMF can report the UE before the UDM has answered.
#[tokio::test]
async fn a_report_can_come_before_the_order_is_stored() {
    let core = StandIn::start().await;
    let (alice, bob) = silent(&core, None).await;
    core.waits(ORDER, Duration::from_millis(500));
    alice.sends_well(1, submit("hello")).await;
    let mut callback = None;
    for _ in 0..500 {
        let asked = core.asked_with_bodies();
        if let Some((_, body)) = asked.into_iter().find(|a| a.0 == ORDER) {
            callback = body["callbackReference"].as_str().map(str::to_string);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let callback = callback.expect("an order");
    let path = callback.strip_prefix(&alice.smsf.udm.api_root).unwrap();
    assert!(order_of(&alice.smsf).is_none());
    // Its token is not for the data.
    let of_data = path.replace("/ue-reachability/", "/sdm-notify/");
    let changed = json!({"notifyItems": []});
    let changed = SbiRequest::post(of_data).with_json_body(&changed).unwrap();
    assert_eq!(status(&alice.smsf, changed).await, 404);
    core.is_good_again();
    let report = SbiRequest::post(path).with_json_body(&of_the_amf("REACHABLE"));
    assert_eq!(status(&alice.smsf, report.unwrap()).await, 204);
    assert_eq!(text(bob.takes().await), "hello");
}

#[tokio::test]
async fn an_order_ends_when_the_message_is_too_old() {
    let core = StandIn::start().await;
    let (alice, _bob) = silent(&core, None).await;
    alice.sends_well(1, submit("hello")).await;
    is_ordered(&alice.smsf).await;
    quiet().await;
    alice.smsf.deliver_due(now() + 30 * 86_400).await;
    is_asked(&core, END_ORDER).await;
    assert!(order_of(&alice.smsf).is_none());
}

/// As after a stop of the SMSF between the last message and the end of the order.
#[tokio::test]
async fn a_report_ends_an_order_that_no_message_needs() {
    let core = StandIn::start().await;
    let (alice, _bob) = silent(&core, None).await;
    alice.sends_well(1, submit("hello")).await;
    let order = is_ordered(&alice.smsf).await;
    quiet().await;
    let (id, _) = alice.smsf.store.messages.first_for(BOB).unwrap();
    alice.smsf.store.finish(id).await.expect("kept");
    core.asked();
    let report = reports(&order, &of_the_amf("REACHABLE"));
    assert_eq!(status(&alice.smsf, report).await, 204);
    core.is_asked(&[END_ORDER]).await;
}

/// A UE that has lost its subscription to SMS, and has it again, gets a new context.
#[tokio::test]
async fn a_new_context_ends_the_order_of_the_old_one() {
    let core = StandIn::start().await;
    let (alice, bob) = silent(&core, None).await;
    alice.sends_well(1, submit("hello")).await;
    is_ordered(&alice.smsf).await;
    core.has(subscribed(false, false));
    assert!(alice.smsf.follow_change(BOB.to_string()).await);
    core.has(subscribed(true, true));
    quiet().await;
    core.asked();
    bob.switch_on().await;
    is_asked(&core, END_ORDER).await;
}

/// The context ends while the UDM makes the order. Nothing of it stays there.
#[tokio::test]
async fn an_order_without_a_context_is_ended() {
    let core = StandIn::start().await;
    let (alice, _bob) = silent(&core, None).await;
    core.waits(ORDER, Duration::from_millis(300));
    alice.sends_well(1, submit("hello")).await;
    is_asked(&core, ORDER).await;
    alice.smsf.store.remove(BOB).await.expect("removed");
    is_asked(&core, END_ORDER).await;
}

/// Only an attempt that had its time replaces an order that ends soon. Otherwise a UDM that
/// confirms a short time would make a circle of reports and orders.
#[tokio::test]
async fn an_order_that_ends_soon_is_replaced_at_the_next_attempt_by_time() {
    let core = StandIn::start().await;
    let (alice, bob) = silent(&core, None).await;
    core.confirms(Some(1));
    alice.sends_well(1, submit("hello")).await;
    let first = is_ordered(&alice.smsf).await;
    assert!(first.expiry.is_some());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    core.asked();
    bob.switch_on().await;
    quiet().await;
    assert_eq!(core.asked(), [REACH]);
    core.confirms(Some(86_400));
    is_due(&alice.smsf).await;
    quiet().await;
    assert_eq!(core.asked(), [REACH, ORDER, END_ORDER]);
    let second = order_of(&alice.smsf).expect("an order");
    assert!(second.id != first.id);
    is_due(&alice.smsf).await;
    quiet().await;
    assert_eq!(core.asked(), [REACH], "a good one stays");
}

/// TS 33.501 §13.4.1: without an access token an NF with its certificate that can report it.
#[tokio::test]
async fn a_report_needs_no_access_token_from_a_udm_or_an_amf() {
    let core = StandIn::start().await;
    let (alice, _bob) = silent(&core, None).await;
    alice.sends_well(1, submit("hello")).await;
    let order = is_ordered(&alice.smsf).await;
    let exemptions = callback::exemptions(&alice.smsf);
    let admits = async |nf_type: &str, token: &str| {
        let path = callback::uri("", About::Reachability, &order.reference, token);
        let peer = VerifiedPeer {
            nf_instance_id: AMF_ID.to_string(),
            nf_types: vec![nf_type.to_string()],
        };
        admits_without_bearer_from(&exemptions, "POST", &path, Some(&peer)).await
    };
    assert!(admits("UDM", &order.token).await);
    assert!(admits("AMF", &order.token).await);
    assert!(!admits("SMF", &order.token).await);
    assert!(!admits("AMF", "0").await);
}

#[test]
fn no_log_has_the_token_of_an_order() {
    let uri = callback::uri("http://smsf", About::Reachability, "r", "secret");
    let logged = nextgcore_sbi::log_redact::redact_uri(&uri);
    assert!(!logged.contains("secret"), "{logged}");
}
