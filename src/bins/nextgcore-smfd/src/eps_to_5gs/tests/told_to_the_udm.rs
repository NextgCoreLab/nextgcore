//! A PDU session that came from EPS is told to the UDM like any other (#3584).

use super::*;
use crate::context::{AmbientRestore, PolicyBinding, SeededState, PROCESS_STATE_TEST_LOCK};
use crate::pfcp_path::stand_in::{associated_upf, StandInUpf};
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// The requests at the UDM: method, URI and body.
type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;

const REGISTRATION: &str = "/nudm-uecm/v1/imsi-001010000004750/registrations/smf-registrations/5";
const SUBSCRIPTIONS: &str = "/nudm-sdm/v2/imsi-001010000004750/sdm-subscriptions";

/// The subscription data of the default slice of a session from EPS, with this downlink AMBR.
fn sm_data(downlink: &str) -> Value {
    let slice = eps_iwk::interworking_snssai();
    let mut name = json!({ "sst": slice.sst });
    if let Some(sd) = slice.sd {
        name["sd"] = format!("{sd:06x}").into();
    }
    let config = json!({
        "pduSessionTypes": { "defaultSessionType": "IPV4" },
        "sscModes": { "defaultSscMode": "SSC_MODE_1" },
        "sessionAmbr": { "uplink": "50 Mbps", "downlink": downlink },
        "5gQosProfile": { "5qi": 9, "arp": {
            "priorityLevel": 8, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE" } },
    });
    json!([{ "singleNssai": name, "dnnConfigurations": { "*": config } }])
}

pub(super) struct Move {
    pub(super) reference: String,
    seen: Seen,
    downlink: Arc<Mutex<&'static str>>,
    udm: SbiServer,
    upf: StandInUpf,
    s5: Arc<crate::gtp_path::S5S8Server>,
    _seeded: SeededState,
}

/// A session of EPS whose move to 5GS is prepared. The UDM answers `answer`, or takes what it
/// gets where that is `None`.
pub(super) async fn eps_move_to_udm(
    _held: &AmbientRestore<'_>,
    answer: impl Fn(&str) -> Option<SbiResponse> + Send + Sync + 'static,
) -> Move {
    let seeded = SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    std::env::remove_var("SMF_PGW_FQDN");
    let upf = associated_upf().await;
    crate::context::smf_context_init(64, 256, 512);
    crate::reconcile::clear_for_test();
    let seen = Seen::default();
    let downlink = Arc::new(Mutex::new("100 Mbps"));
    let (sink, ambr) = (Arc::clone(&seen), Arc::clone(&downlink));
    let (udm, at) = sbi_server_on_free_port(move |request: SbiRequest| {
        let (method, uri) = (request.header.method.clone(), request.header.uri.clone());
        let body = request.http.content.as_deref().unwrap_or_default();
        let body = serde_json::from_str(body).unwrap_or_default();
        sink.lock()
            .unwrap()
            .push((method.clone(), uri.clone(), body));
        let given = answer(&method).unwrap_or_else(|| match method.as_str() {
            "GET" => SbiResponse::with_status(200)
                .with_json_body(&sm_data(*ambr.lock().unwrap()))
                .unwrap(),
            "POST" => SbiResponse::with_status(201).with_header("Location", "/subs/new"),
            _ => SbiResponse::with_status(204),
        });
        async move { given }
    })
    .await;
    std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
    std::env::set_var("UDM_SBI_PORT", at.port().to_string());
    crate::udm::set_for_test(true);

    let (s5, pgw_c, _) = establish_pdn(Some(&pco_with_psi(5))).await;
    use base64::Engine as _;
    let pdn = base64::engine::general_purpose::STANDARD.encode(pdn_connection(pgw_c));
    let created = handle_create(&json!({
        "supi": format!("imsi-{IMSI}"),
        "hoState": "PREPARING",
        "ueEpsPdnConnection": pdn,
        "servingNetwork": { "mcc": "999", "mnc": "70" },
    }))
    .await;
    assert_eq!(created.status, 201);
    let reference = created_reference(&created);
    let acknowledged = handle_prepared(&reference, &ho_ack_transfer_with_forwarding()).await;
    assert_eq!(acknowledged.status, 200);
    Move {
        reference,
        seen,
        downlink,
        udm,
        upf,
        s5,
        _seeded: seeded,
    }
}

impl Move {
    /// What the UDM got since the last call, but for reads.
    fn told(&self) -> Vec<(String, String, Value)> {
        let mut seen = std::mem::take(&mut *self.seen.lock().unwrap());
        seen.retain(|(method, _, _)| method != "GET");
        seen
    }

    fn session(&self) -> PolicyBinding {
        crate::lookup_policy_binding(&self.reference).expect("the session")
    }

    pub(super) async fn end(self) {
        self.s5.close();
        self.udm.stop().await.expect("stop");
        drop(self.upf);
    }
}

pub(super) async fn settled() {
    crate::drain_release_side_effects(Duration::from_secs(20)).await;
}

/// The method and the URI of `told`.
fn lines(told: &[(String, String, Value)]) -> Vec<String> {
    let line = |(method, uri, _): &(String, String, Value)| format!("{method} {uri}");
    told.iter().map(line).collect()
}

/// The session is registered and subscribes when the move is complete, a change of its
/// subscription reaches it, and its release ends both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_session_is_told_to_the_udm_3584() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let moved = eps_move_to_udm(&ambient, |_| None).await;
    settled().await;
    assert_eq!(lines(&moved.told()), Vec::<String>::new(), "it is in EPS");

    let of = &moved.reference;
    assert_eq!(handle_completed(of, None).await.status, 200);
    settled().await;
    let told = moved.told();
    let expected = [
        format!("PUT {REGISTRATION}"),
        format!("POST {SUBSCRIPTIONS}"),
    ];
    assert_eq!(lines(&told), expected);
    let b = moved.session();
    let uri = |callback: &str, token: &Option<CallbackToken>| {
        let token = token.as_ref().expect("a token").as_str();
        format!("/nsmf-callback/v1/{of}/{callback}/{token}")
    };
    let registration = &told[0].2;
    assert_eq!(registration["plmnId"], json!({ "mcc": "999", "mnc": "70" }));
    let callback = registration["deregCallbackUri"].as_str().unwrap();
    assert!(callback.ends_with(&uri("dereg-notify", &b.dereg_notify_token)));
    let subscription = &told[1].2;
    assert_eq!(subscription["implicitUnsubscribe"], true);
    let callback = subscription["callbackReference"].as_str().unwrap();
    let sdm_notify = uri("sdm-notify", &b.sdm_notify_token);
    assert!(callback.ends_with(&sdm_notify));
    // As it is restored after a data loss at the UDR.
    let registration = b.udm_registration.expect("it is registered");
    assert_eq!(registration.plmn, ("999".to_string(), "70".to_string()));
    assert_eq!(
        registration.eps_interworking,
        crate::udm::EpsInterworkingInd::WithN26
    );
    assert_eq!(b.sdm_subscription_id.as_deref(), Some("new"));

    *moved.downlink.lock().unwrap() = "20 Mbps";
    let changed = SbiRequest::post(sdm_notify).with_body("{}".to_string(), "application/json");
    let answer = crate::smf_sbi_request_handler(changed).await;
    assert_eq!(answer.status, 204);
    assert_eq!(moved.session().ambr_dl_bps, 20_000_000);

    moved.told();
    let released = crate::handle_sm_context_release(of, None).await;
    assert_eq!(released.status, 204);
    settled().await;
    let ended = [
        format!("DELETE {SUBSCRIPTIONS}/new"),
        format!("DELETE {REGISTRATION}"),
    ];
    assert_eq!(lines(&moved.told()), ended);
    moved.end().await;
}

/// The AMF does not wait for a UDM that is slow, and the move is complete without the
/// registration. The subscription does not end with one then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_does_not_need_the_udm_3584() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let (answers, may_answer) = std::sync::mpsc::channel::<()>();
    let may_answer = Mutex::new(may_answer);
    let moved = eps_move_to_udm(&ambient, move |method| {
        (method == "PUT").then(|| {
            let wait = || {
                let may_answer = may_answer.lock().unwrap();
                may_answer.recv_timeout(Duration::from_secs(8))
            };
            tokio::task::block_in_place(wait).expect("the AMF has its answer");
            SbiResponse::with_status(504)
        })
    })
    .await;
    // As the UDM knows the slice of a roamer (#4011).
    let home = crate::home_slice::HomeSlice { sst: 7, sd: None };
    let has_it = crate::udm_restoration::change_session(
        &moved.reference,
        |_| true,
        |b| b.home_slice = Some(home),
    );
    assert!(has_it);
    assert_eq!(handle_completed(&moved.reference, None).await.status, 200);
    answers.send(()).unwrap();
    settled().await;
    let told = moved.told();
    assert_eq!(told.len(), 2, "{told:?}");
    for (_, _, body) in &told {
        assert_eq!(body["singleNssai"], json!({ "sst": 7 }));
    }
    assert_eq!(told[1].2.get("implicitUnsubscribe"), None);
    let b = moved.session();
    assert_eq!(b.udm_registration, None);
    assert_eq!(b.sdm_subscription_id.as_deref(), Some("new"));
    moved.end().await;
}

/// The session ends while it is told to the UDM: nothing of it is left there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_session_that_ended_leaves_nothing_at_the_udm_3584() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let deregistered = || format!("DELETE {REGISTRATION}");
    for (during, expected) in [
        ("PUT", vec![format!("PUT {REGISTRATION}"), deregistered()]),
        (
            "POST",
            vec![
                format!("PUT {REGISTRATION}"),
                format!("POST {SUBSCRIPTIONS}"),
                format!("DELETE {SUBSCRIPTIONS}/new"),
                deregistered(),
            ],
        ),
    ] {
        let of = Arc::new(Mutex::new(String::new()));
        let ends = Arc::clone(&of);
        let moved = eps_move_to_udm(&ambient, move |method| {
            if method == during {
                let of = ends.lock().unwrap().clone();
                let taken = crate::take_sm_context(&of);
                assert!(taken.is_some(), "it is there");
            }
            None
        })
        .await;
        *of.lock().unwrap() = moved.reference.clone();
        assert_eq!(handle_completed(&moved.reference, None).await.status, 200);
        settled().await;
        assert_eq!(lines(&moved.told()), expected, "{during}");
        moved.end().await;
    }
}

/// A move that is given up is not told to the UDM.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_move_is_not_told_3584() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let moved = eps_move_to_udm(&ambient, |_| None).await;
    assert_eq!(handle_cancelled(&moved.reference).await.status, 200);
    settled().await;
    assert_eq!(lines(&moved.told()), Vec::<String>::new());
    moved.end().await;
}

/// Another session has the reference of the moved one when the UDM answers: it does not get
/// what belongs to the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_session_does_not_get_the_registration_3584() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let of = Arc::new(Mutex::new(String::new()));
    let replaced = Arc::clone(&of);
    let moved = eps_move_to_udm(&ambient, move |method| {
        if method == "PUT" {
            let smf = smf_self();
            let smf = smf.read().unwrap();
            let mut all = smf.policy_bindings.write().unwrap();
            let session = all
                .get_mut(&*replaced.lock().unwrap())
                .expect("it is there");
            session.dereg_notify_token = Some(CallbackToken::mint());
        }
        None
    })
    .await;
    *of.lock().unwrap() = moved.reference.clone();
    assert_eq!(handle_completed(&moved.reference, None).await.status, 200);
    settled().await;
    let other = moved.session();
    assert_eq!(other.udm_registration, None);
    assert_eq!(other.sdm_subscription_id, None);
    moved.end().await;
}

/// The serving PLMN is `servingNetwork`, and without it the one of the AMF.
#[test]
fn the_serving_plmn_of_a_create_3584() {
    let plmn = |mnc: &str| json!({ "mcc": "999", "mnc": mnc });
    let named = |mnc: &str| Some(("999".to_string(), mnc.to_string()));
    let guami = json!({ "plmnId": plmn("71"), "amfId": "020041" });
    let of = crate::serving_plmn_of;
    let both = json!({ "servingNetwork": plmn("70"), "guami": guami });
    assert_eq!(of(&both), named("70"));
    assert_eq!(of(&json!({ "guami": guami })), named("71"));
    assert_eq!(of(&json!({ "servingNetwork": { "mcc": "999" } })), None);
}
