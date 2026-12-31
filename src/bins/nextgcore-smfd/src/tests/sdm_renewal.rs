//! The subscriptions at the UDM are renewed before they expire (#2733).

use std::sync::{Arc, Mutex};

use nextgcore_sbi::datetime::{epoch_to_rfc3339_signed, rfc3339_to_epoch_signed};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};

use super::*;
use crate::context::{smf_context_init, AmbientRestore, SeededState, PROCESS_STATE_TEST_LOCK};

const DAY: i64 = 86_400;
const PSI: u8 = 5;

type Seen = Arc<Mutex<Vec<(String, Value)>>>;
type Answers = dyn Fn(&str) -> Option<SbiResponse> + Send + Sync;

fn supi(n: u64) -> String {
    format!("imsi-00101000273300{n}")
}

/// Session `n` with a subscription that is to be renewed now and expires in `left` seconds.
fn add(n: u64, left: i64) -> String {
    let smf = smf_self();
    let smf = smf.read().unwrap();
    let ue = smf.ue_add_by_supi(&supi(n)).expect("ue");
    let sess = smf.sess_add_by_psi(ue.id, PSI).expect("session");
    let of = sess.sm_context_ref.expect("reference");
    let mut b = PolicyBinding::snapshot_default();
    b.supi = supi(n);
    b.psi = PSI;
    b.dnn = "internet".to_string();
    (b.sst, b.sd) = (1, Some("010203".to_string()));
    let token = |name: &str| Some(serde_json::from_value(name.into()).expect("a token"));
    b.dereg_notify_token = token("reg");
    b.sdm_notify_token = token("sdm");
    b.sdm_subscription_id = Some("old".to_string());
    b.sdm_subscription_expiry = Some(SdmExpiry {
        at: now() + left,
        renew_at: now(),
    });
    smf.policy_bindings.write().unwrap().insert(of.clone(), b);
    of
}

fn session(of: &str) -> PolicyBinding {
    crate::lookup_policy_binding(of).expect("the session")
}

struct Rig {
    udm: SbiServer,
    seen: Seen,
    _seeded: SeededState,
}

/// A UDM that answers `answer`; where that is `None`, it takes everything and confirms an hour.
async fn rig(_held: &AmbientRestore<'_>, answer: Box<Answers>) -> Rig {
    let seeded = SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    crate::reconcile::clear_for_test();
    let seen = Seen::default();
    let sink = Arc::clone(&seen);
    let (udm, at) = sbi_server_on_free_port(move |request: SbiRequest| {
        let method = request.header.method.clone();
        let what = format!("{method} {}", request.header.uri);
        let body = request.http.content.as_deref();
        let body = body.and_then(|c| serde_json::from_str(c).ok());
        sink.lock()
            .unwrap()
            .push((what.clone(), body.unwrap_or_default()));
        let given = answer(&what).unwrap_or_else(|| match method.as_str() {
            "POST" => confirmed(201, 3600).with_header("Location", "/subs/new"),
            "PATCH" => confirmed(200, 3600),
            _ => SbiResponse::with_status(404),
        });
        async move { given }
    })
    .await;
    std::env::remove_var("NRF_URI");
    std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
    std::env::set_var("UDM_SBI_PORT", at.port().to_string());
    udm::set_for_test(true);
    Rig {
        udm,
        seen,
        _seeded: seeded,
    }
}

/// A subscription that expires in `left` seconds.
fn confirmed(status: u16, left: i64) -> SbiResponse {
    let body = json!({ "expires": epoch_to_rfc3339_signed(now() + left) });
    SbiResponse::with_status(status)
        .with_json_body(&body)
        .unwrap()
}

impl Rig {
    /// The requests since the last call.
    fn sent(&self) -> Vec<(String, Value)> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }

    async fn end(self) {
        self.udm.stop().await.expect("stop");
    }
}

fn lines(sent: &[(String, Value)]) -> Vec<String> {
    sent.iter().map(|(what, _)| what.clone()).collect()
}

fn patch(n: u64) -> String {
    format!("PATCH /nudm-sdm/v2/{}/sdm-subscriptions/old", supi(n))
}

fn post(n: u64) -> String {
    format!("POST /nudm-sdm/v2/{}/sdm-subscriptions", supi(n))
}

/// `at` is `left` seconds from now, or was some seconds ago.
fn is_in(at: i64, left: i64) -> bool {
    (left - 30..=left).contains(&(at - now()))
}

/// The document names what is monitored without a query, and an expiry where the subscription
/// has no registration to end with.
#[test]
fn the_document_of_a_subscription_2733() {
    let of = |dnn, sd, registered| {
        udm::subscription_body("imsi-1", "http://smf/cb", dnn, (1, sd), registered)
    };
    let registered = of("internet.mnc001.mcc001.gprs", Some("010203"), true);
    let expected = json!({
        "nfInstanceId": udm::smf_instance_id(),
        "callbackReference": "http://smf/cb",
        "monitoredResourceUris": ["/nudm-sdm/v2/imsi-1/sm-data"],
        "singleNssai": { "sst": 1, "sd": "010203" },
        "dnn": "internet",
        "implicitUnsubscribe": true,
    });
    assert_eq!(registered, expected);
    let alone = of("internet", None, false);
    assert_eq!(alone["singleNssai"], json!({ "sst": 1 }));
    assert!(alone.get("implicitUnsubscribe").is_none());
    let expires = rfc3339_to_epoch_signed(alone["expires"].as_str().unwrap()).unwrap();
    assert!(is_in(expires, DAY), "{expires}");
}

/// It is renewed after three quarters of its life. An expiry in the past, of a UDM with another
/// time, is not a reason to ask without a pause.
#[test]
fn the_time_of_a_renewal_2733() {
    for (left, wait) in [
        (DAY, DAY / 4 * 3),
        (100, 75),
        (3, 3),
        (1, 1),
        (0, SUBSCRIBE_AGAIN),
        (-50, SUBSCRIBE_AGAIN),
    ] {
        let expiry = SdmExpiry::confirmed(1000 + left, 1000);
        assert_eq!((expiry.at, expiry.renew_at), (1000 + left, 1000 + wait));
    }
}

/// The confirmed expiry is with the session, and in the state file. A session of an older state
/// file has none.
#[tokio::test]
async fn the_confirmed_expiry_is_kept_2733() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, Box::new(|_| None)).await;
    let supi = supi(1);
    let made = udm::subscribe_sm_data(&supi, "http://smf/cb", "internet", 1, None, false);
    let made = made.await.expect("subscribed");
    let expiry = made.expiry.expect("confirmed");
    assert!(is_in(expiry.at, 3600) && is_in(expiry.renew_at, 2700));

    let mut b = PolicyBinding::snapshot_default();
    b.has_sdm_subscription(Some(made.clone()));
    let mut kept = serde_json::to_value(&b).unwrap();
    let read: PolicyBinding = serde_json::from_value(kept.clone()).unwrap();
    assert_eq!(read.sdm_subscription(), Some(made));
    let fields = kept.as_object_mut().unwrap();
    assert!(fields.remove("sdm_subscription_expiry").is_some());
    let old: PolicyBinding = serde_json::from_value(kept).unwrap();
    assert_eq!(old.sdm_subscription().expect("kept").expiry, None);
    b.has_sdm_subscription(None);
    assert_eq!(
        (b.sdm_subscription(), b.sdm_subscription_expiry),
        (None, None)
    );
    rig.end().await;
}

/// Only what is due is renewed, once, with the expiry that the UDM confirms.
#[tokio::test]
async fn a_subscription_is_renewed_in_time_2733() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    // The second one takes the proposal, without a content.
    let answer = |what: &str| (what == patch(2)).then(|| SbiResponse::with_status(204));
    let rig = rig(&ambient, Box::new(answer)).await;
    let of: Vec<String> = (1..=4).map(|n| add(n, 100)).collect();
    assert!(change_session(
        &of[2],
        |_| true,
        |b| {
            b.sdm_subscription_expiry.as_mut().unwrap().renew_at += 50;
        }
    ));
    assert!(change_session(
        &of[3],
        |_| true,
        |b| b.sdm_subscription_expiry = None
    ));

    assert_eq!(renew_due(now()).await, 2);
    let mut sent = rig.sent();
    sent.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(lines(&sent), [patch(1), patch(2)]);
    for (_, body) in &sent {
        assert_eq!(body.as_object().unwrap().len(), 1, "{body}");
        let expires = rfc3339_to_epoch_signed(body["expires"].as_str().unwrap());
        assert!(is_in(expires.unwrap(), DAY), "{body}");
    }
    for (n, left) in [(0, 3600), (1, DAY)] {
        let b = session(&of[n]);
        assert_eq!(b.sdm_subscription_id.as_deref(), Some("old"));
        let expiry = b.sdm_subscription_expiry.expect("renewed");
        assert!(is_in(expiry.at, left), "{n}: {expiry:?}");
        assert!(is_in(expiry.renew_at, left / 4 * 3), "{n}: {expiry:?}");
    }
    assert_eq!(renew_due(now()).await, 0);
    assert_eq!(rig.sent(), []);
    udm::set_for_test(false);
    assert_eq!(renew_due(now() + 60).await, 0);
    assert_eq!(rig.sent(), []);
    rig.end().await;
}

/// A subscription that the UDM does not know, or that is over, is made anew with the same
/// callback, and the data is read: nobody told of a change in between.
#[tokio::test]
async fn a_lost_subscription_is_made_again_2733() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let answer = |what: &str| (what == patch(1)).then(|| SbiResponse::with_status(404));
    let rig = rig(&ambient, Box::new(answer)).await;
    for (n, left, first) in [(1, 100, Some(patch(1))), (2, -1, None)] {
        let of = add(n, left);
        let home = crate::home_slice::HomeSlice { sst: 7, sd: None };
        assert!(change_session(&of, |_| true, |b| b.home_slice = Some(home)));
        assert_eq!(renew_due(now()).await, 1, "{n}");
        let sent = rig.sent();
        let asked = Vec::from_iter(first.into_iter().chain([post(n)]));
        let (writes, reads) = sent.split_at(asked.len());
        assert_eq!(lines(writes), asked);
        let read = format!("GET /nudm-sdm/v2/{}/sm-data", supi(n));
        assert!(!reads.is_empty() && reads.iter().all(|(r, _)| r.starts_with(&read)));
        // As the UDM knows the slice of a roamer (#4011).
        assert_eq!(writes.last().unwrap().1["singleNssai"], json!({ "sst": 7 }));
        let callback = writes.last().unwrap().1["callbackReference"].as_str();
        assert!(callback
            .unwrap()
            .ends_with(&format!("/{of}/sdm-notify/sdm")));
        let b = session(&of);
        assert_eq!(b.sdm_subscription_id.as_deref(), Some("new"));
        assert!(is_in(b.sdm_subscription_expiry.unwrap().at, 3600));
    }
    assert_eq!(crate::reconcile::parked_for_test().len(), 0);
    rig.end().await;
}

/// A UDM that refuses or fails is asked again later, before the end where there is time.
#[tokio::test]
async fn a_failed_renewal_is_tried_again_2733() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let answer = |what: &str| {
        let status = match what {
            _ if what == patch(1) => 403,
            _ if what == patch(4) => 404,
            _ => 503,
        };
        Some(SbiResponse::with_status(status))
    };
    let rig = rig(&ambient, Box::new(answer)).await;
    for (n, left, wait) in [(1, 1000, 250), (2, 20, 10), (3, -1, 300), (4, 1000, 250)] {
        let of = add(n, left);
        let before = session(&of).sdm_subscription_expiry.unwrap();
        let at = now();
        assert_eq!(renew_due(at).await, 0, "{n}");
        assert!(!rig.sent().is_empty(), "{n}");
        let b = session(&of);
        assert_eq!(b.sdm_subscription_id.as_deref(), Some("old"), "{n}");
        let after = b.sdm_subscription_expiry.unwrap();
        // `left` counts from the start of the test, which may be a second ago.
        assert!((wait - 1..=wait).contains(&(after.renew_at - at)), "{n}");
        assert_eq!(after.at, before.at, "{n}");
        assert_eq!(renew_due(at).await, 0, "{n}");
        assert_eq!(rig.sent(), [], "{n}: not at once");
    }
    rig.end().await;
}

/// The session ends, or gets another subscription, while the UDM answers: the answer changes
/// nothing, and a subscription that nobody has is ended.
#[tokio::test]
async fn an_answer_that_is_too_late_changes_nothing_2733() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let meanwhile = |what: &str| {
        let smf = smf_self();
        let smf = smf.read().unwrap();
        let mut all = smf.policy_bindings.write().unwrap();
        if what == post(1) {
            all.retain(|_, b| b.supi != supi(1));
        } else if what == patch(2) {
            all.change_each(
                |_, b| b.supi == supi(2),
                |_, b| b.sdm_subscription_id = Some("other".to_string()),
            );
        }
        None
    };
    let rig = rig(&ambient, Box::new(meanwhile)).await;
    let (over, renewed) = (add(1, -1), add(2, 100));
    let before = session(&renewed).sdm_subscription_expiry;
    assert_eq!(renew_due(now()).await, 0);
    assert!(crate::lookup_policy_binding(&over).is_none());
    let ended = Cleanup::SdmUnsubscribe {
        supi: supi(1),
        subscription_id: "new".to_string(),
        // #3532: the UDM that made it.
        udm: Some(("127.0.0.1".to_string(), rig.udm.config().addr.port())),
    };
    assert_eq!(crate::reconcile::parked_for_test(), [ended]);
    let b = session(&renewed);
    assert_eq!(b.sdm_subscription_id.as_deref(), Some("other"));
    assert_eq!(b.sdm_subscription_expiry, before);
    crate::reconcile::clear_for_test();
    rig.end().await;
}

/// The UDM that has the subscription cannot be reached: another one of the group renews it,
/// or, when it does not know the subscription, makes a new one (#3532).
#[tokio::test]
async fn another_udm_renews_when_the_first_is_not_reachable_3532() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let unknown = |what: &str| (what == patch(2)).then(|| SbiResponse::with_status(404));
    let rig = rig(&ambient, Box::new(unknown)).await;
    let (gone, at) = sbi_server_on_free_port(|_| async { SbiResponse::with_status(500) }).await;
    gone.stop().await.expect("stop");
    let of = [add(1, 100), add(2, 100)];
    {
        let smf = smf_self();
        let smf = smf.read().unwrap();
        let mut all = smf.policy_bindings.write().unwrap();
        let udm = Some(("127.0.0.1".to_string(), at.port()));
        all.change_each(|_, _| true, |_, b| b.sdm_subscription_udm = udm.clone());
    }
    assert_eq!(renew_due(now()).await, 2);
    let mut sent = lines(&rig.sent());
    sent.retain(|what| !what.starts_with("GET"));
    sent.sort();
    assert_eq!(sent, [patch(1), patch(2), post(2)]);
    let ids = of.each_ref().map(|of| session(of).sdm_subscription_id);
    assert_eq!(ids, [Some("old".to_string()), Some("new".to_string())]);
    for of in &of {
        assert!(is_in(session(of).sdm_subscription_expiry.unwrap().at, 3600));
    }
    let made_at = session(&of[1]).sdm_subscription_udm;
    let port = rig.udm.config().addr.port();
    assert_eq!(made_at, Some(("127.0.0.1".to_string(), port)));
    rig.end().await;
}
