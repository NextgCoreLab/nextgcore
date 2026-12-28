//! A subscriber whose packet services the operator bars (#2973), through the handlers.

use super::authenticated_supi_tests::{answers, kind, registered, At};
use super::connection_end_tests::{rig, ASSOC};
use super::handler_tests::{dl_nas_message_type, registration_accept_of, Sent};
use super::integrity_failure_tests::ue_reads;
use super::slice_selection_tests::{register_a_ue, update, update_request, Before};
use super::unconfirmed_identity_tests::Rig;
use super::*;
use crate::gmm_build::registration_type::{EMERGENCY, INITIAL, MOBILITY_UPDATING};
use serde_json::{json, Value};

const REQUEST: u8 = message_type::DEREGISTRATION_REQUEST_TO_UE;

/// A subscription to SST 1 with the bar `value`.
fn barred(value: &str) -> Value {
    json!({ "defaultSingleNssais": [{ "sst": 1 }], "amData": { "odbPacketServices": value } })
}

type Updates = Arc<std::sync::Mutex<Vec<(String, Value)>>>;

/// An SMF that records the paths and the bodies it gets.
async fn smf() -> (nextgcore_sbi::server::SbiServer, u16, Updates) {
    let seen = Updates::default();
    let sink = seen.clone();
    let (server, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(
        move |request: nextgcore_sbi::SbiRequest| {
            let body = request.http.content.as_deref().unwrap_or("null");
            let body = serde_json::from_str(body).unwrap_or_default();
            sink.lock()
                .expect("seen")
                .push((request.header.uri.clone(), body));
            async { nextgcore_sbi::SbiResponse::with_status(204) }
        },
    )
    .await;
    (server, addr.port(), seen)
}

/// The sessions that the SMF was asked to release because of the subscription.
async fn released(seen: &Updates, n: usize) -> Vec<String> {
    for _ in 0..250 {
        if seen.lock().expect("seen").len() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A window for one too many.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let asked = json!({ "release": true, "cause": "REL_DUE_TO_SUBSCRIPTION_CHANGE" });
    let mut paths: Vec<_> = std::mem::take(&mut *seen.lock().expect("seen"))
        .into_iter()
        .map(|(path, body)| {
            assert_eq!(body, asked, "{path}");
            path
        })
        .collect();
    paths.sort();
    paths
}

fn modify(psi: u8) -> String {
    format!("/nsmf-pdusession/v1/sm-contexts/sm-x-{psi}/modify")
}

/// What the notification of a bar queues for `ue`.
async fn is_barred(rig: &mut Rig, ue: u64, sessions_only: bool) {
    crate::context::amf_self()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .network_dereg_add(crate::context::PendingNetworkDereg {
            amf_ue_ngap_id: ue,
            reregistration_required: false,
            gmm_cause: Some(11),
            local: false,
            to_eps: false,
            sessions_only,
            moved: None,
        });
    rig.server.process_network_deregs().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_barred_subscriber_is_not_registered_2973() {
    let s1 = [SNssai { sst: 1, sd: None }];
    for (n, (bar, kind, refused)) in (7_297_300u64..).zip([
        ("ALL_PACKET_SERVICES", INITIAL, true),
        ("ALL_PACKET_SERVICES", EMERGENCY, false),
        ("ROAMER_ACCESS_VPLMN_AP", INITIAL, false),
        ("ROAMER_ACCESS_HPLMN_AP", INITIAL, false),
    ]) {
        let (allowed, sent, _) = register_a_ue(false, kind, n, &s1, barred(bar), None).await;
        assert_eq!(allowed.is_none(), refused, "{bar}, type {kind}");
        let reject = [0x7E, 0, message_type::REGISTRATION_REJECT, 15];
        let told = sent.windows(4).any(|w| w == reject);
        assert_eq!(told, refused, "{bar}, type {kind}");
    }
}

/// The update of a barred UE ends its registration. With an emergency PDU session it is
/// accepted for emergency services alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_of_a_barred_subscriber_is_refused_2973() {
    let request = || update_request(MOBILITY_UPDATING, None, None, None);
    let bar = || barred("ALL_PACKET_SERVICES");
    let got = update(7_297_310, request(), bar(), Before::default()).await;
    let nas = got.sent.iter().find_map(|s| match s {
        Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
        _ => None,
    });
    let nas = nas.expect("an answer");
    let reject = Some(message_type::REGISTRATION_REJECT);
    assert_eq!((dl_nas_message_type(nas), nas[10]), (reject, 15));
    assert!(got.sent.contains(&Sent::Other(Some(41))), "released");
    assert!(got.allowed.is_empty() && got.sessions.is_empty());

    let before = Before {
        emergency: true,
        ..Default::default()
    };
    let got = update(7_297_311, request(), bar(), before).await;
    let accept = registration_accept_of(got.accept());
    assert!(accept.registration_result.emergency_registered);
    assert_eq!(got.sessions, [2]);
}

/// A bar that comes while the UE is registered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bar_ends_the_registration_or_the_sessions_2973() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    let (server, port, seen) = smf().await;
    for (n, (how, at, deregistered, releases)) in (2_973u32..).zip([
        ("no emergency", At::Connected, true, vec![]),
        ("emergency session", At::Connected, false, vec![modify(5)]),
        ("emergency session", At::Idle, false, vec![modify(5)]),
        (
            "emergency registration",
            At::Connected,
            false,
            vec![modify(5), modify(6)],
        ),
        (
            "sessions only",
            At::Connected,
            false,
            vec![modify(5), modify(6)],
        ),
        ("sessions only", At::Idle, false, vec![modify(5), modify(6)]),
    ]) {
        let what = format!("{how}, idle={}", at == At::Idle);
        let x = registered(&mut rig, n, at, &[5, 6], port);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.initial_context_setup_response_received = true;
        });
        if how == "emergency session" {
            let dnn = rig.server.emergency.emergency_dnn().to_string();
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            let mut session = ctx.sess_find_by_psi(x.id, 6).expect("held");
            session.dnn = Some(dnn);
            assert!(ctx.sess_update(&session));
        }
        if how == "emergency registration" {
            let handler = &mut rig.server.emergency;
            handler.handle_emergency_registration(x.id, true);
        }
        is_barred(&mut rig, x.id, how == "sessions only").await;
        let (nas, _) = answers(&mut rig);
        assert_eq!(released(&seen, releases.len()).await, releases, "{what}");
        let record = rig.server.ue_auth_state.get(x.id).expect("held");
        if deregistered {
            assert_eq!(kind(&nas[0]), REQUEST, "{what}");
            // The IEI and the 5GMM cause.
            let told = ue_reads(&record.amf_ue, &nas[0]);
            assert!(told.ends_with(&[0x58, 11]), "{what}: {told:02x?}");
        } else {
            assert_eq!(nas, [[0u8; 0]; 0], "{what}: nothing is sent");
        }
        assert_eq!(record.network_deregistration_pending, deregistered);
        // It waits for the end of the emergency (#3524), and nothing pages the UE.
        let waits = usize::from(how.starts_with("emergency"));
        assert_eq!(rig.server.held_deregistrations.len(), waits, "{what}");
        assert!(!rig.server.deregistration_is_held(x.id), "{what}");
        rig.server.forget_ue(x.id);
        rig.server.process_network_deregs().await;
    }
    server.stop().await.expect("stop");
}

/// A UE that comes back registering for emergency services, while it is paged for its
/// deregistration, is not deregistered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paged_ue_that_comes_back_for_an_emergency_stays_2973() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    let (server, port, seen) = smf().await;
    let x = registered(&mut rig, 2_983, At::Idle, &[5], port);
    is_barred(&mut rig, x.id, false).await;
    assert_eq!(rig.server.held_deregistrations.len(), 1, "it is paged");
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.cm_idle = false;
        s.amf_ue.registration_type = EMERGENCY;
    });
    rig.server.process_network_deregs().await;
    assert!(!rig.server.deregistration_is_held(x.id));
    assert_eq!(released(&seen, 1).await, [modify(5)]);
    let (nas, _) = answers(&mut rig);
    assert!(nas.is_empty(), "{nas:02x?}");
    rig.server.forget_ue(x.id);
    server.stop().await.expect("stop");
}

/// A UE that was paged for a deregistration, and then has an emergency session, is paged
/// anew when that has ended: it is not taken for a UE that does not answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_is_paged_anew_after_its_emergency_session_3524() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    let (server, port, _seen) = smf().await;
    let x = registered(&mut rig, 3_530, At::Idle, &[5, 6], port);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.am_data = Some(barred("ALL_PACKET_SERVICES")["amData"].clone());
    });
    let paged = || {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.paging_remove(x.id).is_some()
    };
    let dnn = rig.server.emergency.emergency_dnn().to_string();
    let session_has = |dnn: &str| {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let mut session = ctx.sess_find_by_psi(x.id, 6).expect("held");
        session.dnn = Some(dnn.to_string());
        assert!(ctx.sess_update(&session));
    };
    is_barred(&mut rig, x.id, false).await;
    // It answers the page for an emergency session, and is to be deregistered once more.
    assert!(paged());
    session_has(&dnn);
    is_barred(&mut rig, x.id, false).await;
    assert!(!paged());
    // Its emergency session ends, and it is in CM-IDLE again.
    session_has("internet");
    rig.server.process_network_deregs().await;
    assert!(paged());
    assert!(rig.server.deregistration_is_held(x.id));
    rig.server.forget_ue(x.id);
    rig.server.process_network_deregs().await;
    server.stop().await.expect("stop");
}

/// #3524: a UE is deregistered when its emergency session has ended, if it still may not be
/// registered. One that has registered anew is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_barred_ue_is_deregistered_after_its_emergency_session_3524() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    let (server, port, seen) = smf().await;
    for (n, (what, at, deregistered)) in (3_524u32..).zip([
        ("barred", At::Connected, true),
        ("barred", At::Idle, true),
        ("bar lifted", At::Connected, false),
        ("asked for by the UDM", At::Connected, true),
        // It is the last one, as the steps of the registration can go on.
        ("registered anew", At::Connected, false),
    ]) {
        let x = registered(&mut rig, n, at, &[5, 6], port);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.initial_context_setup_response_received = true;
            s.amf_ue.am_data = Some(barred("ALL_PACKET_SERVICES")["amData"].clone());
        });
        let dnn = rig.server.emergency.emergency_dnn().to_string();
        let emergency = |psi, dnn: &str| {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            let mut session = ctx.sess_find_by_psi(x.id, psi).expect("held");
            session.dnn = Some(dnn.to_string());
            assert!(ctx.sess_update(&session));
        };
        emergency(6, &dnn);
        match what {
            "asked for by the UDM" => {
                rig.server
                    .ue_auth_state
                    .with_mut(x.id, |s| s.amf_ue.am_data = None);
                super::deregistration_tests::is_to_be_deregistered(&mut rig, x.id, true).await;
            }
            _ => is_barred(&mut rig, x.id, false).await,
        }
        for _ in 0..3 {
            rig.server.process_network_deregs().await;
        }
        let (nas, _) = answers(&mut rig);
        assert!(nas.is_empty(), "{what}: {nas:02x?}");
        assert_eq!(released(&seen, 1).await, [modify(5)], "{what}: once");

        match what {
            "bar lifted" => {
                rig.server
                    .ue_auth_state
                    .with_mut(x.id, |s| s.amf_ue.am_data = None);
            }
            "registered anew" => {
                let done = rig.server.complete_registration(ASSOC, x.id, x.ran).await;
                assert!(done.is_ok() && rig.server.held_deregistrations.is_empty());
                rig.server.forget_ue(x.id);
                rig.sent();
                continue;
            }
            _ => {}
        }
        // Another UE registers.
        rig.server.registers_anew(x.id + 700);
        // The emergency session ends.
        emergency(6, "internet");
        rig.server.process_network_deregs().await;
        let (nas, _) = answers(&mut rig);
        let paged = rig.server.deregistration_is_held(x.id);
        assert_eq!(paged, at == At::Idle, "{what}");
        let asked = nas.first().map(|nas| kind(nas));
        assert_eq!(asked, (deregistered && !paged).then_some(REQUEST), "{what}");
        if let Some(nas) = nas.first() {
            let ue = rig
                .server
                .ue_auth_state
                .get(x.id)
                .expect("held")
                .amf_ue
                .clone();
            let told = ue_reads(&ue, nas);
            // The 5GMM cause of the subscription as it is now, or "re-registration required".
            let end: &[u8] = match what {
                "barred" => &[0x01, 0x58, 15],
                _ => &[REQUEST, 0x05],
            };
            assert!(told.ends_with(end), "{what}: {told:02x?}");
        }
        rig.server.forget_ue(x.id);
        rig.server.process_network_deregs().await;
        assert!(rig.server.held_deregistrations.is_empty(), "{what}");
    }
    server.stop().await.expect("stop");
}
