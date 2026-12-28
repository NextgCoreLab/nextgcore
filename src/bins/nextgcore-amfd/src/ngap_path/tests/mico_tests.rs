//! A UE in MICO mode (#3632, TS 24.501 §5.3.6): what it gets, when it can be paged, and what
//! the other NFs hear while it sleeps.

use super::authenticated_supi_tests::{protected, registered, At, Subscriber, X};
use super::connection_end_tests::{end, uplink, ASSOC};
use super::handler_tests::registration_accept_of_plain;
use super::steering_tests::accept_of;
use super::unconfirmed_identity_tests::Rig;
use super::*;
use crate::gmm_build::registration_type::{MOBILITY_UPDATING, PERIODIC_UPDATING};
use crate::namf_server::test_namf_request_handler as namf;
use crate::power_saving::{Mico, Settings, Timer};
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

/// The MICO indication, T3324 of 10 s and a T3512 of 1 h, as a UE asks for them.
const MICO: u8 = 0xB0;
const ACTIVE_10_S: [u8; 3] = [0x6A, 1, 0x65];
const T3512_1_H: [u8; 3] = [0x3B, 1, 0x06];
const HOUR: Duration = Duration::from_secs(3600);

/// `amf.mico` and T3512 of a test.
struct Configured;

impl Configured {
    fn set(mico: Settings) -> Self {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        (ctx.mico, ctx.t3512_value) = (mico, 540);
        Self
    }
}

impl Drop for Configured {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        (ctx.mico, ctx.t3512_value) = (Settings::default(), 540);
    }
}

fn update(kind: u8, tmsi: u32, ies: &[u8]) -> Vec<u8> {
    let guti = super::guti_from(&super::local_guami(), tmsi);
    let mut nas = registration_request_with_guti(&guti, kind);
    nas.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0]);
    nas.extend_from_slice(ies);
    nas
}

/// The connected UE `x` updates its registration, asking for `ies`: the plain ACCEPT.
async fn asks(rig: &mut Rig, x: &Subscriber, ies: &[u8], count: u32) -> Vec<u8> {
    let tmsi = held(rig, x).amf_ue.next_guti.tmsi;
    let request = protected(x, &update(MOBILITY_UPDATING, tmsi, ies), count);
    uplink(&mut rig.server, x.id, x.ran, &request).await;
    let accept = accept_of(rig, x.id);
    let complete = [0x7E, 0, message_type::REGISTRATION_COMPLETE];
    let complete = protected(x, &complete, count + 1);
    uplink(&mut rig.server, x.id, x.ran, &complete).await;
    assert!(held(rig, x).retx.is_none(), "completed");
    accept
}

fn held(rig: &Rig, x: &Subscriber) -> UeNasContext {
    rig.server.ue_auth_state.get(x.id).expect("the UE")
}

/// A UE that has registered with `ies` and has gone idle.
async fn idle_with(rig: &mut Rig, n: u32, ies: &[u8]) -> Subscriber {
    let x = registered(rig, n, At::Connected, &[1], 1);
    asks(rig, &x, ies, 5).await;
    end(&mut rig.server, "complete", x.id, x.ran).await;
    rig.server.settle_steps().await;
    x
}

/// The running timer of the UE is over.
async fn expires(rig: &mut Rig, x: &Subscriber) {
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.reachability.as_mut().expect("a timer").deadline = Instant::now();
    });
    let timers = rig.server.process_reachability_timers().await;
    timers.expect("timers");
}

/// How long from now the UE is waited for.
fn time_left(rig: &Rig, x: &Subscriber) -> Duration {
    let timer = held(rig, x).reachability.expect("a timer");
    timer.deadline.saturating_duration_since(Instant::now())
}

fn about(left: Duration, expected: Duration) -> bool {
    left <= expected && left + Duration::from_secs(60) > expected
}

fn json_of(resp: &SbiResponse) -> Value {
    serde_json::from_str(resp.http.content.as_deref().unwrap_or("null")).expect("JSON")
}

/// The SMF has downlink data for PDU session 1.
async fn downlink_data(ext_buf_support: Option<bool>) -> SbiResponse {
    let mut body = json!({
        "pduSessionId": 1,
        "n2InfoContainer": {
            "n2InformationClass": "SM",
            "smInfo": {
                "pduSessionId": 1,
                "n2InfoContent": { "ngapIeType": "PDU_RES_SETUP_REQ" },
            },
        },
    });
    if let Some(support) = ext_buf_support {
        body["extBufSupport"] = json!(support);
    }
    let uri = format!("/namf-comm/v1/ue-contexts/{X}/n1-n2-messages");
    namf(SbiRequest::post(uri).with_json_body(&body).expect("json")).await
}

async fn enable_reachability(ext_buf_support: Option<bool>) -> SbiResponse {
    let mut body = json!({ "reachability": "REACHABLE" });
    if let Some(support) = ext_buf_support {
        body["extBufSupport"] = json!(support);
    }
    let uri = format!("/namf-mt/v1/ue-contexts/{X}/ue-reachind");
    namf(SbiRequest::post(uri).with_json_body(&body).expect("json")).await
}

/// Whether a page for the UE is out, which is taken away.
fn is_paged(x: &Subscriber) -> bool {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let paged = ctx.paging_find(x.id).is_some();
    ctx.paging_remove(x.id);
    paged
}

fn is_asleep(rig: &Rig, x: &Subscriber) -> bool {
    held(rig, x).sleeps_for().is_some()
}

/// The ACCEPT has the MICO indication, the T3324 value and the T3512 of this UE, each time it
/// asks. Without the indication MICO mode ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_accept_answers_what_the_ue_asks_for_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::set(Settings::default());
    let x = registered(&mut rig, 363_201, At::Connected, &[], 1);
    let all = [&[MICO][..], &ACTIVE_10_S, &T3512_1_H].concat();
    let cases: [(&[u8], Option<Option<u64>>, u64); 5] = [
        (&all, Some(Some(10)), 3600),
        (&[], None, 540),
        (&[MICO], Some(None), 540),
        // The timers alone are no request for MICO mode.
        (&all[1..], None, 540),
        // The UE also asks for "all PLMN registration area", which it does not get.
        (&[MICO | 1], Some(None), 540),
    ];
    for (count, (ies, mico, t3512)) in (5u32..).step_by(2).zip(cases) {
        let plain = asks(&mut rig, &x, ies, count).await;
        let accept = registration_accept_of_plain(&plain);
        let what = format!("{ies:02x?}");
        assert_eq!(accept.mico_indication.is_some(), mico.is_some(), "{what}");
        if let Some(indication) = accept.mico_indication {
            assert!(!indication.raai && !indication.sprti, "{what}");
        }
        let timer = accept.t3512_value.expect("T3512");
        let octet = match (t3512, mico) {
            (3600, _) => 0x06,
            (_, Some(_)) => 0x92, // 18 times 30 s
            (_, None) => 0xA9,    // 9 times 1 minute
        };
        assert_eq!(timer.unit << 5 | timer.value, octet, "{what}");
        let t3324 = plain.windows(3).any(|w| w == ACTIVE_10_S);
        assert_eq!(t3324, mico == Some(Some(10)), "{what}: {plain:02x?}");
        let is = held(&rig, &x).amf_ue.mico;
        assert_eq!(
            is.map(|m| (m.active_time.map(Timer::secs), m.t3512.secs())),
            mico.map(|a| (a, t3512))
        );
    }
    rig.server.forget_ue(x.id);
}

/// A UE whose subscription forbids it, one with an emergency session, and one at an AMF where
/// it is switched off, do not get MICO mode, and are paged as ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_does_not_get_mico_mode_3632() {
    let mut rig = Rig::new().await;
    for (n, why) in (363_210u32..).zip(["subscription", "emergency", "setting"]) {
        let _configured = Configured::set(Settings {
            enabled: why != "setting",
            ..Default::default()
        });
        let x = registered(&mut rig, n, At::Connected, &[1], 1);
        match why {
            "subscription" => {
                rig.server.ue_auth_state.with_mut(x.id, |s| {
                    s.amf_ue.am_data = Some(json!({ "micoAllowed": false }));
                });
            }
            "emergency" => {
                rig.server.emergency.assign_emergency_pdu_session(x.id, 1);
                rig.server
                    .emergency
                    .handle_emergency_registration(x.id, true);
            }
            _ => {}
        }
        let accept = asks(&mut rig, &x, &[MICO], 5).await;
        let accept = registration_accept_of_plain(&accept);
        assert_eq!(accept.mico_indication, None, "{why}");
        end(&mut rig.server, "complete", x.id, x.ran).await;
        assert!(!is_asleep(&rig, &x), "{why}");
        let phase = held(&rig, &x).reachability.map(|r| r.phase);
        assert_eq!(phase, Some(ReachabilityPhase::MobileReachable), "{why}");
        assert_eq!(downlink_data(Some(true)).await.status, 202, "{why}");
        assert!(is_paged(&x), "{why}");
        rig.server.emergency.release_emergency(x.id);
        rig.server.forget_ue(x.id);
    }
}

/// A UE is paged in its active time and not after it. The NF that asks hears how long the UE
/// can sleep if it has said that it buffers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sleeping_ue_is_not_paged_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::set(Settings::default());
    let all = [&[MICO][..], &ACTIVE_10_S, &T3512_1_H].concat();
    let x = idle_with(&mut rig, 363_220, &all).await;
    assert!(!is_asleep(&rig, &x), "the active time runs");
    assert!(time_left(&rig, &x) <= Duration::from_secs(10));
    let resp = downlink_data(Some(true)).await;
    assert_eq!(resp.status, 202, "{:?}", resp.http.content);
    assert!(is_paged(&x));

    expires(&mut rig, &x).await;
    assert!(is_asleep(&rig, &x));
    assert!(about(time_left(&rig, &x), HOUR - Duration::from_secs(10)));

    let resp = downlink_data(Some(true)).await;
    let body = json_of(&resp);
    assert_eq!(resp.status, 504, "{body}");
    assert_eq!(body["error"]["cause"], "UE_NOT_REACHABLE", "{body}");
    let wait = body["errInfo"]["maxWaitingTime"].as_u64().expect("a time");
    assert!((3500..=3600).contains(&wait), "{wait}");
    for support in [None, Some(false)] {
        let resp = downlink_data(support).await;
        assert_eq!(resp.status, 504);
        assert!(json_of(&resp).get("errInfo").is_none(), "{support:?}");
        let resp = enable_reachability(support).await;
        assert_eq!(resp.status, 504);
        assert!(
            json_of(&resp).get("maxWaitingTime").is_none(),
            "{support:?}"
        );
    }
    let resp = enable_reachability(Some(true)).await;
    let body = json_of(&resp);
    assert_eq!(resp.status, 504, "{body}");
    assert_eq!(body["cause"], "UE_NOT_REACHABLE", "{body}");
    let wait = body["maxWaitingTime"].as_u64().expect("a time");
    assert!((3500..=3600).contains(&wait), "{wait}");
    assert!(!is_paged(&x), "nobody pages it");

    // The mobile reachable timer of the other UEs, 13 minutes, does not end this one early.
    let of_others = rig.server.timer_configs.mobile_reachable.duration;
    assert!(time_left(&rig, &x) > 4 * of_others);
    // Nor for the LMF.
    let transfer = super::positioning_reach_tests::positioning_transfer(X);
    assert_eq!(namf(transfer).await.status, 504);
    assert!(!is_paged(&x));
    rig.server.forget_ue(x.id);
}

/// A transfer that was taken while the UE was connected is not sent, and starts no page, when it
/// comes to the UE after it fell asleep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transfer_that_finds_the_ue_asleep_3632() {
    let _queue = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let mut rig = Rig::new().await;
    let _configured = Configured::set(Settings::default());
    for (n, ies) in [(363_270, &[MICO][..]), (363_271, &[])] {
        let x = registered(&mut rig, n, At::Connected, &[1], 1);
        asks(&mut rig, &x, ies, 5).await;
        let command = Some(&super::handler_tests::MOD_CMD[..]);
        let resp = super::handler_tests::n1n2_transfer(X, 1, None, command).await;
        assert_eq!(resp.status, 200);
        rig.sent();
        end(&mut rig.server, "complete", x.id, x.ran).await;
        assert_eq!(is_asleep(&rig, &x), !ies.is_empty());
        rig.server.process_connected_downlinks().await;
        settle_offloaded_sbi(&mut rig.server).await;
        assert_eq!(is_paged(&x), ies.is_empty());
        rig.server.forget_ue(x.id);
    }
}

/// Without an active time the UE sleeps as soon as it is idle. It can be paged again once it
/// has come back without asking for MICO mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_comes_back_can_be_reached_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::set(Settings::default());
    let x = idle_with(&mut rig, 363_230, &[MICO]).await;
    assert!(is_asleep(&rig, &x));
    assert_eq!(downlink_data(None).await.status, 504);

    let tmsi = held(&rig, &x).amf_ue.current_guti.tmsi;
    let request = protected(&x, &update(PERIODIC_UPDATING, tmsi, &[]), 7);
    let (id, ran) = rig.connect(ASSOC, 363_230, request).await;
    let accept = registration_accept_of_plain(&accept_of(&rig, id));
    assert_eq!(accept.mico_indication, None);
    let complete = [0x7E, 0, message_type::REGISTRATION_COMPLETE];
    uplink(&mut rig.server, id, ran, &protected(&x, &complete, 8)).await;
    let s = rig.server.ue_auth_state.get(id).expect("the UE");
    assert!(!s.cm_idle && s.sleeps_for().is_none() && s.amf_ue.mico.is_none());
    end(&mut rig.server, "complete", id, ran).await;
    let x = Subscriber { id, ran, ..x };
    assert!(!is_asleep(&rig, &x));
    assert_eq!(downlink_data(None).await.status, 202);
    assert!(is_paged(&x));
    rig.server.forget_ue(id);
}

/// Subscribe the sink on `port` to the events `kind` of the UE.
async fn subscribe(kind: &str, port: u16) -> crate::namf_server::EventSubscriptionGuard {
    let request = json!({ "subscription": {
        "eventList": [{ "type": kind }],
        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/3632"),
        "notifyCorrelationId": "corr-3632",
        "nfId": "3fa85f64-5717-4562-b3fc-2c963f663632",
        "supi": X,
    }});
    let request = SbiRequest::post("/namf-evts/v1/subscriptions").with_json_body(&request);
    let resp = namf(request.expect("json")).await;
    assert_eq!(resp.status, 201);
    crate::namf_server::EventSubscriptionGuard::of(&resp)
}

/// The subscribers hear that the UE cannot be reached when it falls asleep, and that it is
/// lost only when it does not register in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_does_not_register_is_lost_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::set(Settings::default());
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let x = registered(&mut rig, 363_240, At::Connected, &[], 1);
    let ue = held(&rig, &x).amf_ue;
    {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.amf_ue_publish(&ue, x.ran, ASSOC);
    }
    let ies = [&[MICO][..], &ACTIVE_10_S].concat();
    asks(&mut rig, &x, &ies, 5).await;
    let (_sink, port, mut reached) = notify_sink().await;
    let (_subscribed, _) = subscribe_reachability(X, port, None, false).await;
    let (_sink2, port, mut lost) = notify_sink().await;
    let _subscribed2 = subscribe("LOSS_OF_CONNECTIVITY", port).await;
    let (_sink3, port, mut connected) = notify_sink().await;
    let _subscribed3 = subscribe("CONNECTIVITY_STATE_REPORT", port).await;

    end(&mut rig.server, "complete", x.id, x.ran).await;
    expires(&mut rig, &x).await;
    // The first report can be the state at the subscription.
    let mut said = next_reachability(&mut reached).await;
    if said == "REACHABLE" {
        said = next_reachability(&mut reached).await;
    }
    assert_eq!(said, "UNREACHABLE");
    assert!(lost.try_recv().is_err(), "a sleeping UE is not lost");
    let (_subscribed4, resp) = subscribe_reachability(X, 9, None, true).await;
    let now = &json_of(&resp)["reportList"][0]["reachability"];
    assert_eq!(now, "UNREACHABLE", "to a new subscriber too");
    let mut said = String::new();
    while !said.contains("\"IDLE\"") {
        let next = tokio::time::timeout(Duration::from_secs(5), connected.recv()).await;
        said = next.expect("IDLE in time").expect("a report");
    }
    // It is late, and can come at any time.
    expires(&mut rig, &x).await;
    assert!(is_asleep(&rig, &x), "no page either");
    assert!(about(time_left(&rig, &x), Duration::from_secs(240)));
    assert!(lost.try_recv().is_err(), "it has four minutes more");
    // It is waited for until it is given up, and for four minutes at most.
    for (left, wait) in [(30, 30), (9_000, 240)] {
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            let timer = s.reachability.as_mut().expect("a timer");
            timer.deadline = Instant::now() + Duration::from_secs(left);
        });
        assert_eq!(held(&rig, &x).sleeps_for(), Some(wait));
    }
    let mut connected_again = held(&rig, &x);
    connected_again.cm_idle = false;
    assert_eq!(connected_again.sleeps_for(), None);
    assert!(rig.server.ue_auth_state.contains(x.id));

    expires(&mut rig, &x).await;
    let report = tokio::time::timeout(Duration::from_secs(5), lost.recv()).await;
    let report: Value =
        serde_json::from_str(&report.expect("in time").expect("a report")).expect("JSON");
    let report = &report["reportList"][0];
    assert_eq!(report["type"], "LOSS_OF_CONNECTIVITY", "{report}");
    assert_eq!(report["lossOfConnectReason"], "DEREGISTERED", "{report}");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut rig.server).await;
    }
    assert!(!rig.server.ue_auth_state.contains(x.id), "deregistered");
}

/// The subscription withdraws a UE that sleeps: it is deregistered here at once, not paged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sleeping_ue_is_deregistered_without_a_page_3632() {
    let mut rig = Rig::new().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    let _configured = Configured::set(Settings::default());
    let ies = [&[MICO][..], &ACTIVE_10_S].concat();
    for (n, sleeps) in [(363_246, false), (363_247, true)] {
        let x = idle_with(&mut rig, n, &ies).await;
        if sleeps {
            expires(&mut rig, &x).await;
        }
        super::deregistration_tests::is_to_be_deregistered(&mut rig, x.id, false).await;
        rig.server.process_held_deregistrations().await;
        assert_eq!(is_paged(&x), !sleeps);
        assert_eq!(rig.server.ue_auth_state.contains(x.id), !sleeps);
        rig.server.held_deregistrations.clear();
        rig.server.forget_ue(x.id);
    }
}

/// Without the implicit deregistration timer a UE that is late is kept, and not paged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_ue_is_kept_without_the_timer_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::set(Settings::default());
    rig.server.timer_configs.implicit_deregistration.enabled = false;
    let x = idle_with(&mut rig, 363_245, &[MICO]).await;
    expires(&mut rig, &x).await;
    assert!(held(&rig, &x).reachability.is_none());
    let body = json_of(&downlink_data(Some(true)).await);
    assert_eq!(body["errInfo"]["maxWaitingTime"], 240, "{body}");
    rig.server.forget_ue(x.id);
}

/// An emergency session ends MICO mode at once. The UE keeps its T3512, so the AMF waits for
/// it for that time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_session_ends_mico_mode_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::set(Settings::default());
    let x = registered(&mut rig, 363_250, At::Connected, &[1], 1);
    asks(&mut rig, &x, &[&[MICO][..], &T3512_1_H].concat(), 5).await;
    rig.server
        .emergency
        .handle_emergency_registration(x.id, true);
    rig.server.emergency.assign_emergency_pdu_session(x.id, 1);
    end(&mut rig.server, "complete", x.id, x.ran).await;
    let s = held(&rig, &x);
    assert!(s.sleeps_for().is_none());
    assert_eq!(
        s.amf_ue.mico.map(|m| (m.t3512.secs(), m.is_over)),
        Some((3600, true))
    );
    let phase = s.reachability.map(|r| r.phase);
    assert_eq!(phase, Some(ReachabilityPhase::MobileReachable));
    assert!(about(time_left(&rig, &x), HOUR + Duration::from_secs(240)));

    // The session ends: MICO mode does not come back by itself.
    rig.server.emergency.release_emergency(x.id);
    rig.server.start_reachability_supervision(x.id).await;
    assert!(!is_asleep(&rig, &x));
    rig.server.forget_ue(x.id);
}

/// The UE sleeps on after a restart of the AMF. A record of before has no MICO mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mico_mode_outlasts_a_restart_3632() {
    use super::ue_context_store::{MemoryBackend, UeContextBackend};
    let mut rig = Rig::new().await;
    let _configured = Configured::set(Settings::default());
    let ies = [&[MICO][..], &T3512_1_H].concat();
    let x = idle_with(&mut rig, 363_260, &ies).await;
    let backend = Arc::new(MemoryBackend::default());
    let store = Arc::clone(&backend) as Arc<dyn UeContextBackend>;
    rig.server.attach_ue_context_store(store);
    rig.server.flush_ue_contexts(Duration::from_secs(2)).await;
    let record = backend.get(X).expect("stored");
    let given = Mico {
        active_time: None,
        t3512: Timer::of(3600),
        is_over: false,
    };
    assert_eq!(record.mico, Some(given));
    let mut old = serde_json::to_value(&record).expect("json");
    old.as_object_mut().expect("an object").remove("mico");
    let old = serde_json::from_value(old).expect("a record of before");

    rig.server.forget_ue(x.id);
    for (record, mico) in [(record, Some(given)), (old, None)] {
        let restored = rig.server.restore_ue_contexts(vec![record]).await.restored;
        assert_eq!(restored.len(), 1);
        let (id, s) = rig.server.ue_auth_state.find_by_supi(X).expect("restored");
        assert_eq!(s.amf_ue.mico, mico);
        assert_eq!(s.sleeps_for().is_some(), mico.is_some());
        rig.server.forget_ue(id);
    }
}
