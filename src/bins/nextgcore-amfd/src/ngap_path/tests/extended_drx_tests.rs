//! A UE that uses extended DRX (#3632, TS 24.501 §5.3.16): what it gets, when it is paged, and
//! what the other NFs hear between two Paging Time Windows.

use super::authenticated_supi_tests::{registered, At, Subscriber, X};
use super::connection_end_tests::end;
use super::mico_tests::{
    asks, downlink_data, enable_reachability, held, idle_with, is_paged, json_of,
};
use super::unconfirmed_identity_tests::Rig;
use super::*;
use crate::extended_drx::tests::tmsi_with;
use crate::extended_drx::Settings;
use crate::namf_server::test_namf_request_handler as namf;
use serde_json::Value;

/// A request for the longest cycle, 10485.76 s, and for one of 10.24 s.
const LONGEST: [u8; 3] = [0x6E, 1, 0x0C];
const SHORT: [u8; 3] = [0x6E, 1, 0x02];

/// `amf.extended_drx` of a test.
struct Configured;

impl Configured {
    fn set(settings: Settings) -> Self {
        let ctx = crate::context::amf_self();
        ctx.write().unwrap_or_else(|e| e.into_inner()).extended_drx = settings;
        Self
    }

    fn all_cycles() -> Self {
        Self::set(Settings {
            max_cycle_ms: 10_485_760,
            ..Default::default()
        })
    }
}

impl Drop for Configured {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        ctx.write().unwrap_or_else(|e| e.into_inner()).extended_drx = Settings::default();
    }
}

/// The association of the gNB in the registration area.
const GNB: u64 = 363;

/// Give the UE a 5G-TMSI with which it can be paged after a time in `wanted`.
fn can_be_paged(rig: &Rig, x: &Subscriber, wanted: impl Fn(Option<Duration>) -> bool) {
    let drx = held(rig, x).amf_ue.extended_drx.expect("extended DRX");
    let tmsi = tmsi_with(drx, wanted);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.current_guti.tmsi = tmsi;
        s.amf_ue.next_guti = s.amf_ue.current_guti.clone();
    });
}

/// Its window is an hour away or more.
fn in_an_hour(wait: Option<Duration>) -> bool {
    wait.is_some_and(|wait| wait > Duration::from_secs(3600))
}

fn page_of(x: &Subscriber) -> Option<crate::context::PagingContext> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.paging_find(x.id)
}

/// The NR Paging eDRX Information of each PAGING sent: the cycle and the window as coded.
fn pagings(rig: &mut Rig) -> Vec<Option<(u8, Option<u8>)>> {
    use nextgcore_ngap_gen::{decode, generated as g};
    let read = |pdu: &[u8]| {
        let g::NGAP_PDU::InitiatingMessage(message) = decode(pdu).expect("NGAP") else {
            return None;
        };
        let g::InitiatingMessageValue::Id_Paging(paging) = message.value else {
            return None;
        };
        let drx = paging
            .protocol_i_es
            .0
            .into_iter()
            .find_map(|ie| match ie.value {
                g::PagingProtocolIEs_EntryValue::Id_NR_PagingeDRXInformation(drx) => Some((
                    drx.nr_paging_e_drx_cycle.0,
                    drx.nr_paging_time_window.map(|window| window.0),
                )),
                _ => None,
            });
        Some(drx)
    };
    take_sent_ngap(&mut rig.server)
        .iter()
        .filter_map(|(_, pdu)| read(pdu))
        .collect()
}

/// A gNB that serves the registration area of `x`.
async fn serve_area_of(rig: &Rig, x: &Subscriber) {
    let tai = held(rig, x).amf_ue.nr_tai.clone();
    super::insert_pws_test_gnb(
        &rig.server,
        GNB,
        0x3632,
        crate::context::RatType::Nr,
        &[("001", "01", tai.tac)],
    )
    .await;
    let mut sessions = rig.server.sessions.write().await;
    let gnb = &mut sessions.get_mut(&GNB).expect("the gNB").gnb;
    gnb.supported_ta_list[0].bplmn_list[0].plmn_id = tai.plmn_id;
}

/// The ACCEPT has what the UE gets, each time it asks, and only on NR.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_accept_has_the_extended_drx_parameters_3632() {
    let mut rig = Rig::new().await;
    let x = registered(&mut rig, 363_301, At::Connected, &[], 1);
    let association = held(&rig, &x).association_id();
    let set_rat = |rat| {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        match rat {
            Some(rat) => ctx.association_rat_set(association, rat),
            None => ctx.association_rat_remove(association),
        }
    };
    let cases: [(&[u8], u64, &[u8]); 5] = [
        (&LONGEST, 10_240, &[0x6E, 1, 0x02]),
        (&LONGEST, 10_485_760, &[0x6E, 2, 0x0C, 0x0F]),
        (&[0x6E, 2, 0xF4, 0x01], 10_485_760, &[0x6E, 2, 0x04, 0x0F]),
        (&[], 10_485_760, &[]),
        // On an ng-eNB, whose coded values are others.
        (&LONGEST, 10_485_761, &[]),
    ];
    for (count, (ies, max_cycle_ms, answer)) in (5u32..).step_by(2).zip(cases) {
        let is_eutra = max_cycle_ms == 10_485_761;
        set_rat(is_eutra.then_some(crate::context::RatType::Eutra));
        let _configured = Configured::set(Settings {
            max_cycle_ms,
            ..Default::default()
        });
        let plain = asks(&mut rig, &x, ies, count).await;
        let what = format!("{ies:02x?} of {max_cycle_ms}: {plain:02x?}");
        let is_answer = |w: &[u8]| w[0] == 0x6E && (1..=2).contains(&w[1]) && w[2] <= 12;
        let is_answered = plain.windows(3).any(is_answer);
        assert_eq!(is_answered, !answer.is_empty(), "{what}");
        assert!(plain.ends_with(answer), "{what}");
        let has = held(&rig, &x).amf_ue.extended_drx;
        assert_eq!(has.map(|drx| drx.ie()).unwrap_or_default(), answer);
    }
    set_rat(None);
    rig.server.forget_ue(x.id);
}

/// It comes before the active time of MICO mode in the ACCEPT (TS 24.501 Table 8.2.7.1.1). A
/// connected UE does not use it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connected_ue_does_not_use_it_3632() {
    let mut rig = Rig::new().await;
    let x = registered(&mut rig, 363_302, At::Connected, &[], 1);
    // MICO mode with an active time of 60 s.
    let ies = [&[0xB0, 0x6A, 1, 0x7E][..], &SHORT].concat();
    let plain = asks(&mut rig, &x, &ies, 5).await;
    let answer = [0x6E, 1, 0x02, 0x6A, 1, 0x7E];
    assert!(plain.ends_with(&answer), "{plain:02x?}");

    let _configured = Configured::all_cycles();
    asks(&mut rig, &x, &LONGEST, 7).await;
    can_be_paged(&rig, &x, in_an_hour);
    assert_eq!(held(&rig, &x).sleeps_for(), None);
    rig.server.forget_ue(x.id);
}

/// Between two windows nobody pages the UE, and the NF that asks hears how long that lasts. In
/// a window it is paged, and the gNB hears of the cycle and the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_is_paged_in_its_window_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::all_cycles();
    let x = idle_with(&mut rig, 363_310, &LONGEST).await;
    serve_area_of(&rig, &x).await;
    can_be_paged(&rig, &x, in_an_hour);
    let left = held(&rig, &x).window_wait().expect("a wait").as_secs();
    let is_left = |wait: &Value| {
        let wait = wait.as_u64().expect("a time");
        assert!((left - 60..=left + 1).contains(&wait), "{wait} of {left}");
    };

    let resp = downlink_data(Some(true)).await;
    let body = json_of(&resp);
    assert_eq!(resp.status, 504, "{body}");
    assert_eq!(body["error"]["cause"], "UE_NOT_REACHABLE", "{body}");
    is_left(&body["errInfo"]["maxWaitingTime"]);
    let resp = enable_reachability(Some(true)).await;
    let body = json_of(&resp);
    assert_eq!(resp.status, 504, "{body}");
    is_left(&body["maxWaitingTime"]);
    let resp = downlink_data(None).await;
    assert_eq!(resp.status, 504);
    assert!(json_of(&resp).get("errInfo").is_none());
    let transfer = super::positioning_reach_tests::positioning_transfer(X);
    assert_eq!(namf(transfer).await.status, 504);
    assert!(!is_paged(&x));

    can_be_paged(&rig, &x, |wait| wait.is_none());
    let resp = downlink_data(Some(true)).await;
    assert_eq!(resp.status, 202, "{:?}", resp.http.content);
    rig.sent();
    rig.server
        .process_paging_with(Duration::from_secs(60))
        .await;
    assert_eq!(pagings(&mut rig), [Some((12, Some(15)))]);
    assert!(is_paged(&x));
    rig.server.forget_ue(x.id);
}

/// A cycle of 10.24 s has no window: the UE is paged at any time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_short_cycle_has_no_window_3632() {
    let mut rig = Rig::new().await;
    for (n, ies, expected) in [
        (363_320, &SHORT[..], Some((2, None))),
        (363_321, &[][..], None),
    ] {
        let x = idle_with(&mut rig, n, ies).await;
        serve_area_of(&rig, &x).await;
        assert_eq!(held(&rig, &x).sleeps_for(), None);
        assert_eq!(downlink_data(Some(true)).await.status, 202);
        rig.sent();
        rig.server
            .process_paging_with(Duration::from_secs(60))
            .await;
        assert_eq!(pagings(&mut rig), [expected]);
        // The UE can listen later than a short T3513.
        rig.server.process_paging_with(Duration::ZERO).await;
        assert_eq!(pagings(&mut rig).is_empty(), expected.is_some());
        assert!(is_paged(&x));
        rig.server.forget_ue(x.id);
    }
}

/// What the AMF itself has for the UE waits for the window. A page that is not answered in the
/// window is not repeated after it, and ends in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_waits_for_the_window_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::all_cycles();
    let x = idle_with(&mut rig, 363_330, &LONGEST).await;
    serve_area_of(&rig, &x).await;
    can_be_paged(&rig, &x, in_an_hour);
    let ue = held(&rig, &x).amf_ue;
    assert!(crate::namf_server::ue_can_wait_for_page(&ue));
    assert!(!crate::namf_server::ue_pageable(&ue));
    let item = |n1_only| crate::context::PendingConnectedDownlink {
        amf_ue_ngap_id: x.id,
        pdu_session_id: 1,
        n1: Some(super::handler_tests::MOD_CMD.to_vec()),
        n2: crate::context::ConnectedN2::None,
        failure_notify_uri: None,
        n1_only,
    };
    rig.server.page_for_queued_downlink(&ue, item(false));
    rig.sent();
    for _ in 0..8 {
        rig.server.process_paging_with(Duration::ZERO).await;
    }
    assert_eq!(pagings(&mut rig), []);
    let page = page_of(&x).expect("it waits");
    assert_eq!((page.last_sent, page.retransmit_count), (None, 0));

    // The window opens.
    let set_tmsi = |tmsi| {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let mut page = ctx.paging_remove(x.id).expect("the page");
        page.tmsi = tmsi;
        assert!(ctx.paging_add(page));
    };
    let drx = ue.extended_drx.expect("extended DRX");
    set_tmsi(tmsi_with(drx, |wait| wait.is_none()));
    rig.server.process_paging_with(Duration::ZERO).await;
    rig.server.process_paging_with(Duration::ZERO).await;
    assert_eq!(pagings(&mut rig).len(), 2);
    // And closes.
    set_tmsi(tmsi_with(drx, in_an_hour));
    for _ in 0..4 {
        assert!(page_of(&x).is_some());
        rig.server.process_paging_with(Duration::ZERO).await;
    }
    assert_eq!(pagings(&mut rig), []);
    assert!(page_of(&x).is_none(), "abandoned");
    rig.server.forget_ue(x.id);
}

/// A deregistration by the network waits for the window too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deregistration_waits_for_the_window_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::all_cycles();
    let x = idle_with(&mut rig, 363_331, &LONGEST).await;
    can_be_paged(&rig, &x, in_an_hour);
    super::deregistration_tests::is_to_be_deregistered(&mut rig, x.id, false).await;
    rig.server.process_held_deregistrations().await;
    rig.server.process_paging_with(Duration::ZERO).await;
    assert!(page_of(&x).expect("a page").last_sent.is_none());
    assert!(rig.server.ue_auth_state.contains(x.id));
    rig.server.held_deregistrations.clear();
    rig.server.forget_ue(x.id);
}

/// A UE that is registered for emergency services only gets none (TS 24.501 §5.3.16).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_registration_gets_none_3632() {
    let mut rig = Rig::new().await;
    let x = registered(&mut rig, 363_333, At::Connected, &[], 1);
    let mut state = held(&rig, &x);
    state.amf_ue.power_saving_asked.extended_drx = Some(2);
    rig.server.negotiate_power_saving(&mut state, x.id);
    assert!(state.amf_ue.extended_drx.is_some());
    state.amf_ue.registration_type = crate::gmm_build::registration_type::EMERGENCY;
    rig.server.negotiate_power_saving(&mut state, x.id);
    assert_eq!(state.amf_ue.extended_drx, None);
    rig.server.forget_ue(x.id);
}

/// The SMF that waits for the UE hears that it is reachable when its window opens, and not
/// before. That the state is REACHABLE does not change in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_hears_when_the_window_opens_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::all_cycles();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let x = idle_with(&mut rig, 363_340, &LONGEST).await;
    can_be_paged(&rig, &x, in_an_hour);
    const DL_TRAFFIC: Option<&str> = Some("UE_REACHABLE_DL_TRAFFIC");
    let (_sink, port, mut reports) = notify_sink().await;
    for immediate in [false, true] {
        let (_guard, resp) = subscribe_reachability(X, port, DL_TRAFFIC, immediate).await;
        assert!(json_of(&resp)["reportList"][0].is_null(), "{immediate}");
        let (_guard, resp) = subscribe_reachability(X, port, None, true).await;
        let state = json_of(&resp)["reportList"][0]["reachability"].clone();
        assert_eq!(state, "REACHABLE");
    }
    assert!(reports.try_recv().is_err());

    let soon = |wait: Option<Duration>| {
        wait.is_some_and(|w| (500..1_800).contains(&(w.as_millis() as u64)))
    };
    for by in ["subscription", "transfer", "request"] {
        // It hears of each of the two only once.
        can_be_paged(&rig, &x, |wait| wait.is_none());
        let (_guard, _) = subscribe_reachability(X, port, DL_TRAFFIC, by != "subscription").await;
        if by == "subscription" {
            assert_eq!(next_reachability(&mut reports).await, "REACHABLE", "now");
        }
        can_be_paged(&rig, &x, soon);
        let _second = match by {
            "transfer" => {
                assert_eq!(downlink_data(None).await.status, 504);
                None
            }
            "request" => {
                assert_eq!(enable_reachability(None).await.status, 504);
                None
            }
            _ => {
                drop(_guard);
                Some(subscribe_reachability(X, port, DL_TRAFFIC, false).await)
            }
        };
        assert!(reports.try_recv().is_err(), "{by}: too early");
        assert_eq!(next_reachability(&mut reports).await, "REACHABLE", "{by}");
        assert!(held(&rig, &x).sleeps_for().is_none(), "{by}");
    }
    rig.server.forget_ue(x.id);
}

/// With an emergency session the idle UE does not use it. It does again when it has been
/// connected without one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_session_pauses_it_3632() {
    let mut rig = Rig::new().await;
    let _configured = Configured::all_cycles();
    let x = registered(&mut rig, 363_350, At::Connected, &[1], 1);
    let emergency = &mut rig.server.emergency;
    emergency.assign_emergency_pdu_session(x.id, 1);
    emergency.handle_emergency_registration(x.id, true);
    asks(&mut rig, &x, &LONGEST, 5).await;
    end(&mut rig.server, "complete", x.id, x.ran).await;
    let given = held(&rig, &x).amf_ue.extended_drx.expect("negotiated");
    assert!(given.is_paused);
    assert_eq!(held(&rig, &x).sleeps_for(), None);

    rig.server.emergency.release_emergency(x.id);
    assert_eq!(held(&rig, &x).sleeps_for(), None, "not yet");
    rig.server.start_reachability_supervision(x.id).await;
    can_be_paged(&rig, &x, in_an_hour);
    assert!(held(&rig, &x).sleeps_for().is_some());
    rig.server.forget_ue(x.id);
}

/// A stored UE context has it. A record of before does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_outlasts_a_restart_3632() {
    use super::ue_context_store::{MemoryBackend, UeContextBackend};
    let mut rig = Rig::new().await;
    let _configured = Configured::all_cycles();
    let x = idle_with(&mut rig, 363_360, &LONGEST).await;
    let given = held(&rig, &x).amf_ue.extended_drx;
    assert!(given.is_some());
    let backend = Arc::new(MemoryBackend::default());
    let store = Arc::clone(&backend) as Arc<dyn UeContextBackend>;
    rig.server.attach_ue_context_store(store);
    rig.server.flush_ue_contexts(Duration::from_secs(2)).await;
    let record = backend.get(X).expect("stored");
    let mut old = serde_json::to_value(&record).expect("json");
    let removed = old.as_object_mut().expect("object").remove("extended_drx");
    assert!(removed.is_some());
    let old = serde_json::from_value(old).expect("a record of before");
    rig.server.forget_ue(x.id);
    for (record, drx) in [(record, given), (old, None)] {
        let restored = rig.server.restore_ue_contexts(vec![record]).await.restored;
        assert_eq!(restored.len(), 1);
        let (id, s) = rig.server.ue_auth_state.find_by_supi(X).expect("restored");
        assert_eq!(s.amf_ue.extended_drx, drx);
        rig.server.forget_ue(id);
    }
}
