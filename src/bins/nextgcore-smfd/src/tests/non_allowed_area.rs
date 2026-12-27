//! A UE in a non-allowed area is reachable only for regulatory prioritized service (#3543).

use super::session_release::until;
use super::*;
use context::UpCnxState;
use serde_json::{json, Value};
use std::sync::Mutex;
use timer::SmfTimerId::T3591;

const EMERGENCY: u8 = 7;
const REPORT_WAIT: std::time::Duration = std::time::Duration::from_millis(300);

/// An AMF, and three idle sessions of one UE: 5, 6 and one for emergency services.
struct Rig {
    seen: Arc<Mutex<Vec<(String, String, Value)>>>,
    answer: Arc<Mutex<(u16, &'static str)>>,
    server: nextgcore_sbi::server::SbiServer,
    port: u16,
    sessions: Vec<String>,
    _seeded: crate::context::SeededState,
}

fn error(cause: &str) -> Value {
    json!({
        "error": { "status": 0, "cause": cause },
        "errInfo": { "retryAfter": 0 },
        "cause": cause,
    })
}

impl Rig {
    async fn new(supi: &str) -> Self {
        let _seeded = crate::context::SeededState::track();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        let seen: Arc<Mutex<Vec<(String, String, Value)>>> = Arc::default();
        let answer = Arc::new(Mutex::new((403, "UE_IN_NON_ALLOWED_AREA")));
        let (sink, answers) = (seen.clone(), answer.clone());
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let (sink, answers) = (sink.clone(), answers.clone());
                async move {
                    let body = req.http.content.as_deref().unwrap_or("null");
                    let body: Value = serde_json::from_str(body).unwrap_or_default();
                    let (method, uri) = (req.header.method.clone(), req.header.uri.clone());
                    sink.lock().unwrap().push((method, uri.clone(), body));
                    let (status, body) = if uri.ends_with("/n1-n2-messages") {
                        let mut answer = answers.lock().unwrap();
                        let (status, cause) = *answer;
                        if status == 409 {
                            *answer = (403, "UE_IN_NON_ALLOWED_AREA");
                        }
                        (status, error(cause))
                    } else if uri.ends_with("/subscriptions") {
                        (201, json!({ "subscriptionId": "sub-3543" }))
                    } else {
                        (204, Value::Null)
                    };
                    SbiResponse::with_status(status).with_body(body.to_string(), "application/json")
                }
            })
            .await;
        let port = addr.port();
        let sessions = [5, 6, EMERGENCY].map(|psi| seed_paged_session_1631(supi, psi, port).0);
        let rig = Rig {
            seen,
            answer,
            server,
            port,
            sessions: sessions.to_vec(),
            _seeded,
        };
        for (r, emergency) in rig.sessions.iter().zip([false, false, true]) {
            crate::session_modification::update_in_memory(r, |b| {
                b.emergency = emergency;
                b.sm_context_status_uri = Some(format!("http://127.0.0.1:{port}"));
            });
        }
        rig
    }

    fn answers(&self, status: u16, cause: &'static str) {
        *self.answer.lock().unwrap() = (status, cause);
    }

    fn sent(&self, method: &str, path: &str) -> Vec<Value> {
        let seen = self.seen.lock().unwrap();
        let of = seen
            .iter()
            .filter(|(m, p, _)| m == method && p.contains(path));
        of.map(|(_, _, b)| b.clone()).collect()
    }

    /// The PDU sessions that the AMF got a transfer for since the last call.
    fn transfers(&self) -> Vec<u64> {
        let sent = self.sent("POST", "/n1-n2-messages");
        let mut seen = self.seen.lock().unwrap();
        seen.retain(|(_, p, _)| !p.ends_with("/n1-n2-messages"));
        let mut of: Vec<_> = sent
            .iter()
            .filter_map(|b| b["pduSessionId"].as_u64())
            .collect();
        of.sort();
        of
    }

    /// Downlink data for each session in turn: the PDU sessions that the UE is paged for.
    async fn paged(&self) -> Vec<u64> {
        for r in &self.sessions {
            mark_up_cnx_state(r, UpCnxState::Deactivated);
            trigger_network_initiated_service_request(smf_n4_seid_for(r), None).await;
        }
        self.transfers()
    }

    fn restricted(&self) -> Vec<bool> {
        let of = self.sessions.iter();
        of.map(|r| ue_reachability::is_restricted(r)).collect()
    }

    fn unreachable(&self) -> Vec<bool> {
        let of = self.sessions.iter();
        of.map(|r| ue_reachability::is_unreachable(r)).collect()
    }

    /// The AMF reports `states` for the subscription of the first session.
    async fn reports(&self, states: &[&str]) {
        let record = lookup_policy_binding(&self.sessions[0])
            .unwrap()
            .ue_unreachable;
        let token = record.expect("a record").notify_token;
        let reports: Vec<_> = states
            .iter()
            .map(|s| json!({ "type": "REACHABILITY_REPORT", "reachability": s }))
            .collect();
        let uri = format!(
            "/nsmf-callback/v1/{}/ue-reachability/{}",
            self.sessions[0],
            token.as_str()
        );
        let body = json!({ "reportList": reports }).to_string();
        let report = SbiRequest::post(uri).with_body(body, "application/json");
        assert_eq!(smf_sbi_request_handler(report).await.status, 204);
    }

    async fn modify(&self, session: usize) {
        let uri = format!("http://127.0.0.1:{}", self.port);
        let command = policy::build_modification_command(5, 0, 1_000, 1_000);
        let r = &self.sessions[session];
        let retries = PagingRetries::Awaited(None);
        send_n1_n2_modify_transfer(&uri, "imsi", 5, &command, &[0], None, r, retries).await;
    }

    async fn stop(self) {
        for r in &self.sessions {
            cancel_gsm_timer(r, T3591);
        }
        self.server.stop().await.ok();
    }
}

/// A refused paging is not repeated for the UE's sessions, but for an emergency one, until
/// the AMF reports the UE reachable. Then the UE is paged for the data that waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_allowed_area_holds_the_paging_3543() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new("imsi-001010000035430").await;
    // Session 6 is not asked for: the refusal is for the UE.
    assert_eq!(rig.paged().await, [5, 7]);
    assert_eq!(rig.restricted(), [true, true, false]);
    assert_eq!(rig.unreachable(), [false; 3]);
    let subscribed = || rig.sent("POST", "/namf-evts/v1/subscriptions");
    until("a subscription", || !subscribed().is_empty()).await;
    let event = &subscribed()[0]["subscription"]["eventList"][0];
    assert_eq!(event["reachabilityFilter"], "UE_REACHABILITY_STATUS_CHANGE");
    assert_eq!(rig.paged().await, [7]);

    // It says the same again, or nothing of use.
    rig.reports(&["REGULATORY_ONLY"]).await;
    rig.reports(&[]).await;
    assert_eq!(rig.restricted(), [true, true, false]);
    // The emergency session gets its user plane, and has no data waiting then.
    mark_up_cnx_state(&rig.sessions[2], UpCnxState::Activated);
    assert_eq!(rig.restricted(), [true, true, false]);

    // The last report of a notification counts.
    rig.answers(200, "ATTEMPTING_TO_REACH_UE");
    rig.reports(&["UNREACHABLE", "REACHABLE"]).await;
    assert_eq!(rig.restricted(), [false; 3]);
    until("paged", || rig.sent("POST", "/n1-n2-messages").len() >= 2).await;
    tokio::time::sleep(REPORT_WAIT).await;
    assert_eq!(rig.transfers(), [5, 6]);
    until("unsubscribed", || {
        !rig.sent("DELETE", "/sub-3543").is_empty()
    })
    .await;
    assert_eq!(subscribed().len(), 1);
    rig.stop().await;
}

/// Without data that waits nobody is paged; and a refusal right after the report does not
/// lead to a page at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reachable_ue_is_paged_only_for_data_3543() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new("imsi-001010000035431").await;
    rig.modify(0).await;
    assert_eq!(rig.transfers(), [5]);
    assert_eq!(rig.restricted(), [true, true, false]);
    rig.reports(&["REACHABLE"]).await;
    tokio::time::sleep(REPORT_WAIT).await;
    assert_eq!(rig.transfers(), [0u64; 0]);

    // The data that waited went with the user plane.
    assert_eq!(rig.paged().await, [5, 7]);
    for r in &rig.sessions {
        mark_up_cnx_state(r, UpCnxState::Activated);
        mark_up_cnx_state(r, UpCnxState::Deactivated);
        ue_reachability::page_for_pending_data(r, std::time::Instant::now());
    }
    tokio::time::sleep(REPORT_WAIT).await;
    assert_eq!(rig.transfers(), [0u64; 0]);

    // The UPF has dropped the data of session 5, not that of session 6.
    assert_eq!(rig.paged().await, [5, 7]);
    crate::session_modification::update_in_memory(&rig.sessions[0], |b| {
        b.ue_unreachable.as_mut().unwrap().upf_action = Some(n4_build::apply_action::DROP);
    });
    mark_up_cnx_state(&rig.sessions[2], UpCnxState::Activated);
    rig.answers(200, "ATTEMPTING_TO_REACH_UE");
    let start = std::time::Instant::now();
    rig.reports(&["REACHABLE"]).await;
    until("paged", || !rig.sent("POST", "/n1-n2-messages").is_empty()).await;
    assert!(start.elapsed() >= std::time::Duration::from_millis(100));
    tokio::time::sleep(REPORT_WAIT).await;
    assert_eq!(rig.transfers(), [6]);
    rig.stop().await;
}

/// The reports say which sessions are held, and a session with service ends the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_changes_what_is_held_3543() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new("imsi-001010000035432").await;
    let (regulatory, none) = ([true, true, false], [false; 3]);
    rig.answers(504, "UE_NOT_REACHABLE");
    assert_eq!(rig.paged().await, [5]);
    assert_eq!(
        (rig.restricted(), rig.unreachable()),
        (none.into(), [true; 3].into())
    );
    let subscribed = || rig.sent("POST", "/namf-evts/v1/subscriptions");
    until("a subscription", || !subscribed().is_empty()).await;
    let event = &subscribed()[0]["subscription"]["eventList"][0];
    assert_eq!(event["reachabilityFilter"], "UE_REACHABLE_DL_TRAFFIC");

    rig.reports(&["REGULATORY_ONLY"]).await;
    assert_eq!(
        (rig.restricted(), rig.unreachable()),
        (regulatory.into(), none.into())
    );
    // Also when the record is one of the emergency session itself.
    let record = lookup_policy_binding(&rig.sessions[0]).and_then(|b| b.ue_unreachable);
    crate::session_modification::update_in_memory(&rig.sessions[2], |b| b.ue_unreachable = record);
    assert_eq!(rig.restricted(), regulatory);
    crate::session_modification::update_in_memory(&rig.sessions[2], |b| b.ue_unreachable = None);
    rig.answers(200, "ATTEMPTING_TO_REACH_UE");
    assert_eq!(rig.paged().await, [7]);
    rig.reports(&["UNREACHABLE"]).await;
    assert_eq!(
        (rig.restricted(), rig.unreachable()),
        (none.into(), [true; 3].into())
    );
    assert_eq!(rig.paged().await, [0u64; 0]);

    // A transfer that is sent all the same tells it too.
    rig.answers(403, "UE_IN_NON_ALLOWED_AREA");
    rig.modify(0).await;
    assert_eq!(
        (rig.restricted(), rig.unreachable()),
        (regulatory.into(), none.into())
    );
    mark_up_cnx_state(&rig.sessions[1], UpCnxState::Activating);
    assert_eq!(
        (rig.restricted(), rig.unreachable()),
        (none.into(), none.into())
    );

    // Another refusal, or one of an emergency session, says nothing of the others.
    rig.modify(2).await;
    assert_eq!(rig.restricted(), none);
    rig.answers(403, "SOMETHING_ELSE");
    rig.modify(0).await;
    assert_eq!(rig.restricted(), none);

    // The AMF was paging the UE for another transfer, and refuses the one sent again.
    rig.transfers();
    rig.answers(409, "HIGHER_PRIORITY_REQUEST_ONGOING");
    rig.modify(0).await;
    assert_eq!(rig.transfers(), [5, 5]);
    assert_eq!(rig.restricted(), regulatory);
    rig.stop().await;
}

/// A modification waits, without an attempt of T3591, and a release does not wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_allowed_area_holds_a_modification_3543() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new("imsi-001010000035433").await;
    let uri = format!("http://127.0.0.1:{}", rig.port);
    let command = policy::build_modification_command(5, 0, 1_000, 1_000);
    for r in &rig.sessions {
        arm_gsm_timer(r, T3591, &command, "imsi", 5, Some(&uri));
    }
    rig.modify(0).await;
    rig.modify(1).await;
    assert_eq!(rig.transfers().len(), 1, "the second is not sent");
    let n1_only = |r: usize, n1: &'static [u8]| {
        let (uri, r) = (uri.clone(), rig.sessions[r].clone());
        async move { send_n1_n2_message_transfer(Some(&uri), "imsi", 5, n1, &r, false).await }
    };
    let modification = &[
        0x2E,
        5,
        0,
        gsm_build::message_type::PDU_SESSION_MODIFICATION_COMMAND,
    ];
    let release = &[
        0x2E,
        5,
        0,
        gsm_build::message_type::PDU_SESSION_RELEASE_COMMAND,
        36,
    ];
    assert_eq!(n1_only(1, modification).await, N1Delivery::NotTransferred);
    assert!(rig.transfers().is_empty());
    // This AMF does not take a release either; it is asked.
    assert_eq!(n1_only(1, release).await, N1Delivery::NotTransferred);
    assert_eq!(rig.transfers().len(), 1);

    let mut now = std::time::Instant::now();
    let mut due = || {
        now += std::time::Duration::from_secs(17);
        let due = expire_gsm_timers(now).into_iter();
        let ours = due.filter(|(r, ..)| rig.sessions.contains(r));
        let mut ours: Vec<_> = ours.map(|(r, t, _)| (r, t.attempts)).collect();
        ours.sort();
        ours
    };
    for attempt in 1..=4 {
        assert_eq!(due(), [(rig.sessions[2].clone(), attempt)]);
    }
    assert_eq!(due().len(), 1, "the emergency session gives up");
    rig.reports(&["REACHABLE"]).await;
    let both: Vec<_> = rig.sessions[..2].iter().map(|r| (r.clone(), 1)).collect();
    assert_eq!(due(), both);
    rig.stop().await;
}

/// A release by the network is told to the UE in a non-allowed area, and not to one that is
/// unreachable, also when another session shows that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_is_told_in_a_non_allowed_area_3543() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _upf = pfcp_path::stand_in::associated_upf().await;
    for (regulatory, transfers) in [(true, 1), (false, 0)] {
        let rig = Rig::new("imsi-001010000035434").await;
        if regulatory {
            rig.modify(0).await;
        } else {
            ue_reachability::record_ue_unreachable(&rig.sessions[0], true, None);
        }
        rig.transfers();
        rig.answers(200, "N1_MSG_NOT_TRANSFERRED");
        let command = policy::build_release_command(6, 0, 36);
        run_network_release(&rig.sessions[1], &command).await;
        assert_eq!(rig.transfers().len(), transfers, "{regulatory}");
        assert!(lookup_policy_binding(&rig.sessions[1]).is_none());
        side_effects_settled().await;
        rig.stop().await;
    }
}

/// #3552, TS 29.502 §5.2.2.5.1: the AMF is told of a release that it did not ask for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_amf_is_not_told_of_its_own_release_3552() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _upf = pfcp_path::stand_in::associated_upf().await;
    let rig = Rig::new("imsi-001010000035520").await;
    let r = &rig.sessions[0];
    let request = SbiRequest::post(format!("/nsmf-pdusession/v1/sm-contexts/{r}/release"));
    assert_eq!(smf_sbi_request_handler(request).await.status, 204);
    side_effects_settled().await;
    let status = || {
        let seen = rig.seen.lock().unwrap();
        let of = seen.iter().filter(|(_, _, b)| b["statusInfo"].is_object());
        of.count()
    };
    assert_eq!(status(), 0);
    assert!(lookup_policy_binding(r).is_none());
    let answer = release_context(&rig.sessions[1], Release::ByNetwork).await;
    assert_eq!(answer.status, 204);
    assert_eq!(status(), 1);
    rig.stop().await;
}
