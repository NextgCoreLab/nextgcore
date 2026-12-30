//! A UE gets a new 5G-GUTI in every registration procedure and after it answered a page
//! (TS 33.501 §6.12.3, #2801), and is known by both until it is known which one it has.

use super::authenticated_supi_tests::{
    protected, registered, with_a_wrong_mac, At, Method, Subscriber, X,
};
use super::authentication_result_tests::{complete_with, is_authenticated};
use super::connection_end_tests::{end, peers, rig, uplink, ASSOC};
use super::eap_authentication_tests::Ausf;
use super::handler_tests::{decode_ics, decode_sent, Sent};
use super::integrity_failure_tests::{service_request_for, ue_reads};
use super::plain_5gmm_gate_tests::security_mode_complete;
use super::unconfirmed_identity_tests::Rig;
use super::*;
use crate::gmm_build::registration_type::{MOBILITY_UPDATING, PERIODIC_UPDATING};

const COMPLETE: [u8; 3] = [0x7E, 0, message_type::REGISTRATION_COMPLETE];
const UPDATED: [u8; 3] = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMPLETE];
const ACCEPT: u8 = message_type::REGISTRATION_ACCEPT;
const COMMAND: u8 = message_type::CONFIGURATION_UPDATE_COMMAND;

/// The 5GMM messages sent to UE `id`: type and the 5G-TMSI of the 5G-GUTI IE (0x77), if any.
fn told(rig: &mut Rig, id: u64) -> Vec<(u8, Option<u32>)> {
    let ue = rig.server.ue_auth_state.get(id).expect("the UE").amf_ue;
    let nas = take_sent_ngap(&mut rig.server)
        .into_iter()
        .filter_map(|(_, pdu)| match decode_ics(&pdu) {
            Some(ics) => ics.nas_pdu,
            None => match decode_sent(&pdu) {
                Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
                _ => None,
            },
        });
    nas.map(|nas| {
        let plain = ue_reads(&ue, &nas);
        let ie = plain.windows(4).position(|w| w == [0x77, 0x00, 0x0B, 0xF2]);
        let tmsi = ie.map(|at| {
            let octets = plain[at + 10..at + 14].try_into().expect("four octets");
            u32::from_be_bytes(octets)
        });
        (plain[2], tmsi)
    })
    .collect()
}

/// The one message told is of type `kind`, with a 5G-GUTI: its 5G-TMSI.
fn told_a_guti(rig: &mut Rig, id: u64, kind: u8, what: &str) -> u32 {
    match told(rig, id)[..] {
        [(k, Some(tmsi))] if k == kind => tmsi,
        ref other => panic!("{what}: {other:x?}"),
    }
}

/// The 5G-TMSIs of the current and of the newest 5G-GUTI.
fn tmsis(rig: &Rig, id: u64) -> (u32, u32) {
    let ue = rig.server.ue_auth_state.get(id).expect("the UE").amf_ue;
    (ue.current_guti.tmsi, ue.next_guti.tmsi)
}

fn timer(rig: &Rig, id: u64) -> Option<NasProcTimer> {
    let s = rig.server.ue_auth_state.get(id).expect("the UE");
    s.retx.as_ref().map(|r| r.timer)
}

pub(super) fn update(kind: u8, tmsi: u32) -> Vec<u8> {
    let guti = super::guti_from(&super::local_guami(), tmsi);
    let mut nas = registration_request_with_guti(&guti, kind);
    nas.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0]);
    nas
}

fn deregistration(tmsi: u32) -> Vec<u8> {
    let request = super::handler_tests::switch_off_deregistration_request();
    let guti = &update(MOBILITY_UPDATING, tmsi)[4..17];
    [&request[..4], guti].concat()
}

async fn is_set_up(rig: &mut Rig, id: u64, ran: u32) {
    let response = crate::ngap_asn1::tests::ics_response_pdu(id, ran);
    let handled = rig
        .server
        .handle_initial_context_setup_response(ASSOC, &response);
    handled.await.expect("handled");
}

/// The NAS timer of UE `id` runs out, for good when `last`.
async fn runs_out(rig: &mut Rig, id: u64, last: bool) {
    rig.server.ue_auth_state.with_mut(id, |s| {
        let retx = s.retx.as_mut().expect("a timer");
        retx.retries = if last { 100 } else { 0 };
        retx.deadline = Instant::now() - Duration::from_secs(1);
    });
    rig.server.process_nas_timers().await.expect("timers");
    super::handler_tests::keep_sent_to(&mut rig.server, id);
}

fn is_paged(x: &Subscriber) {
    let page = super::handler_tests::page_for(x.id, x.tmsi, 5);
    let guami = super::local_guami();
    let page = crate::context::PagingContext {
        amf_set_id: guami.amf_id.set,
        amf_pointer: guami.amf_id.pointer,
        plmn_id: guami.plmn_id,
        pdu_session_id: None,
        location_only: true,
        ..page
    };
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.paging_add(page);
}

/// Mobility and periodic, connected and from CM-IDLE: the Accept has a new 5G-GUTI, which
/// is the UE's once it says so. T3550 supervises that, also after the gNB's answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_registration_update_gives_a_new_guti_2801() {
    let mut rig = rig().await;
    let cases = [
        (MOBILITY_UPDATING, At::Connected),
        (PERIODIC_UPDATING, At::Connected),
        (MOBILITY_UPDATING, At::Idle),
        (PERIODIC_UPDATING, At::Idle),
    ];
    for (n, (kind, at)) in (2801u32..).zip(cases) {
        let what = format!("type {kind}, idle={}", at == At::Idle);
        let x = registered(&mut rig, n, at, &[], 1);
        let request = protected(&x, &update(kind, x.tmsi), 5);
        let (id, ran) = if at == At::Idle {
            rig.connect(ASSOC, n, request).await
        } else {
            uplink(&mut rig.server, x.id, x.ran, &request).await;
            (x.id, x.ran)
        };
        let new = told_a_guti(&mut rig, id, ACCEPT, &what);
        assert_ne!(new, x.tmsi, "{what}");
        assert_eq!(tmsis(&rig, id), (x.tmsi, new), "{what}");
        assert_eq!(timer(&rig, id), Some(NasProcTimer::T3550), "{what}");
        if at == At::Idle {
            is_set_up(&mut rig, id, ran).await;
            assert_eq!(timer(&rig, id), Some(NasProcTimer::T3550), "{what}");
        }
        runs_out(&mut rig, id, false).await;
        assert_eq!(told_a_guti(&mut rig, id, ACCEPT, &what), new, "{what}");

        uplink(&mut rig.server, id, ran, &protected(&x, &COMPLETE, 6)).await;
        assert_eq!(tmsis(&rig, id), (new, new), "{what}");
        assert_eq!(timer(&rig, id), None, "{what}");
        rig.sent();
        if at == At::Connected {
            // And another one in the next update.
            let request = protected(&x, &update(kind, new), 7);
            uplink(&mut rig.server, id, ran, &request).await;
            let third = told_a_guti(&mut rig, id, ACCEPT, &what);
            assert!(third != new && third != x.tmsi, "{what}");
        }
        rig.server.forget_ue(id);
    }
}

/// The UE never says that it has the new 5G-GUTI: it is served with either one, and what it
/// uses is the valid one. With the old one it is sent the same new one again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_gutis_are_valid_until_one_is_used_2801() {
    let mut rig = rig().await;
    let ends = ["T3550", "release"];
    let messages = ["update", "service request", "deregistration"];
    let cases = ends.into_iter().flat_map(|e| messages.map(|m| (e, m)));
    let cases = cases.flat_map(|(e, m)| [(e, m, true), (e, m, false)]);
    for (n, (how, message, uses_new)) in (2820u32..).zip(cases) {
        let what = format!("{how}, {message}, new={uses_new}");
        let (_nf, _, _) = peers(&mut rig, "").await;
        let x = registered(&mut rig, n, At::Connected, &[], 1);
        let request = protected(&x, &update(MOBILITY_UPDATING, x.tmsi), 5);
        uplink(&mut rig.server, x.id, x.ran, &request).await;
        let new = told_a_guti(&mut rig, x.id, ACCEPT, &what);
        if how == "T3550" {
            runs_out(&mut rig, x.id, true).await;
            assert_eq!(timer(&rig, x.id), None, "{what}");
        }
        end(&mut rig.server, "complete", x.id, x.ran).await;
        assert_eq!(tmsis(&rig, x.id), (x.tmsi, new), "{what}");
        rig.sent();

        let used = if uses_new { new } else { x.tmsi };
        let plain = match message {
            "update" => update(MOBILITY_UPDATING, used),
            "service request" => service_request_for(used, &[]),
            _ => deregistration(used),
        };
        let (id, _) = rig.connect(ASSOC, n, protected(&x, &plain, 6)).await;
        rig.server.settle_steps().await;
        assert!(!rig.server.ue_auth_state.contains(x.id), "{what}: found");
        match message {
            "update" => {
                let third = told_a_guti(&mut rig, id, ACCEPT, &what);
                assert_eq!(third != new, uses_new, "{what}");
                assert_eq!(tmsis(&rig, id), (used, third), "{what}");
            }
            "service request" => {
                assert_eq!(tmsis(&rig, id), (used, new), "{what}");
                assert!(rig.server.ue_auth_state.get(id).expect(&what).registered);
            }
            _ => assert!(!rig.server.ue_auth_state.contains(id), "{what}"),
        }
        rig.server.forget_ue(id);
    }
}

/// On its own connection too, and another AMF finds the UE by either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connected_ue_can_use_the_new_guti_2801() {
    let mut rig = Rig::new().await;
    let x = registered(&mut rig, 2850, At::Connected, &[], 1);
    let new = x.tmsi + 0x100;
    let pending = |s: &mut UeNasContext| s.amf_ue.next_guti.tmsi = new;
    rig.server.ue_auth_state.with_mut(x.id, pending);

    for tmsi in [x.tmsi, new] {
        let g = super::guti_from(&super::local_guami(), tmsi);
        let (p, set) = (&g.plmn_id, g.amf_set_id);
        let amf = format!("{:02x}{:02x}{:02x}", g.amf_region_id, set >> 2, {
            ((set & 3) << 6) | u16::from(g.amf_pointer)
        });
        let name = format!("5g-guti-{}{}{amf}{tmsi:08x}", p.mcc(), p.mnc());
        let found = crate::namf_server::find_ue_by_context_id(&name);
        assert_eq!(found.expect(&name).id, x.id);
    }

    // Not proven to be the UE's: nothing is valid or invalid by that. A plain message is
    // processed before the secure exchange only.
    let y = registered(&mut rig, 2851, At::Connected, &[], 1);
    rig.server.ue_auth_state.with_mut(y.id, |s| {
        s.amf_ue.next_guti.tmsi = y.tmsi + 0x100;
        s.secure_exchange = false;
    });
    let request = update(MOBILITY_UPDATING, y.tmsi + 0x100);
    uplink(&mut rig.server, y.id, y.ran, &request).await;
    assert_eq!(rig.sent().len(), 1, "it was processed");
    assert_eq!(tmsis(&rig, y.id), (y.tmsi, y.tmsi + 0x100));
    rig.server.forget_ue(y.id);

    let request = protected(&x, &update(MOBILITY_UPDATING, new), 5);
    uplink(&mut rig.server, x.id, x.ran, &request).await;
    let third = told_a_guti(&mut rig, x.id, ACCEPT, "accepted without an authentication");
    assert!(third != new && third != x.tmsi);
    assert_eq!(tmsis(&rig, x.id), (new, third));
    rig.server.forget_ue(x.id);
}

/// A registered UE with a pending 5G-GUTI, whose 5G-TMSI is 0x100 higher.
fn with_a_pending_guti(rig: &mut Rig, n: u32, at: At) -> (Subscriber, u32) {
    let x = registered(rig, n, at, &[], 1);
    let new = x.tmsi + 0x100;
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.next_guti.tmsi = new;
        s.amf_ue.pei = Some("imeisv-1".to_string());
        s.secure_exchange = false;
    });
    (x, new)
}

/// The UE names the pending 5G-GUTI, in clear, in an update that is not verified. Once it is
/// authenticated that one is its 5G-GUTI, and the Accept has a third one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guti_that_was_sent_in_clear_is_not_given_again_2801() {
    let mut rig = Rig::new().await;
    let cases = [At::Connected, At::Idle].map(|at| [(at, true), (at, false)]);
    for (n, (at, replayed)) in (2890u32..).zip(cases.concat()) {
        let what = format!("idle={}, replayed={replayed}", at == At::Idle);
        let (_nf, _, _) = peers(&mut rig, "").await;
        let (x, new) = with_a_pending_guti(&mut rig, n, at);
        let method = Method::Aka;
        let _ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(Some(X))]).await;
        let request = update(MOBILITY_UPDATING, new);
        let first = with_a_wrong_mac(&x, &request);
        let ue = if at == At::Idle {
            rig.connect(ASSOC, n, first).await
        } else {
            uplink(&mut rig.server, x.id, x.ran, &first).await;
            (x.id, x.ran)
        };
        assert_eq!(tmsis(&rig, x.id), (x.tmsi, new), "{what}: not verified");
        let keys = is_authenticated(&mut rig, ue, method).await;
        let complete = if replayed {
            complete_with(&keys, &request)
        } else {
            security_mode_complete(&keys)
        };
        uplink(&mut rig.server, ue.0, ue.1, &complete).await;
        rig.server.settle_steps().await;
        let third = told_a_guti(&mut rig, ue.0, ACCEPT, &what);
        assert!(third != new && third != x.tmsi, "{what}");
        assert_eq!(tmsis(&rig, ue.0), (new, third), "{what}");
        rig.server.udm_override = None;
        rig.server.forget_ue(ue.0);
    }
}

/// A message that is never verified leaves both valid. The pending one is not given to the
/// UE any more, though.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guti_that_anyone_sent_in_clear_is_not_given_again_2801() {
    let mut rig = Rig::new().await;
    let cases = [
        "update",
        "service request",
        "deregistration",
        "no answer",
        "old",
    ];
    for (n, message) in (2900u32..).zip(cases) {
        let (_nf, _, _) = peers(&mut rig, "").await;
        let connected = message == "no answer";
        let at = if connected { At::Connected } else { At::Idle };
        let (x, new) = with_a_pending_guti(&mut rig, n, at);
        let method = Method::Aka;
        let _ausf = Ausf::of(&rig, vec![method.starts()]).await;
        let plain = match message {
            "service request" => service_request_for(new, &[]),
            "deregistration" => deregistration(new),
            "old" => update(MOBILITY_UPDATING, x.tmsi),
            _ => update(MOBILITY_UPDATING, new),
        };
        let first = with_a_wrong_mac(&x, &plain);
        let ue = if connected {
            uplink(&mut rig.server, x.id, x.ran, &first).await;
            (x.id, x.ran)
        } else {
            rig.connect(ASSOC, n, first).await
        };
        if connected {
            // The context of before the authentication is put back.
            runs_out(&mut rig, ue.0, true).await;
        } else {
            end(&mut rig.server, "complete", ue.0, ue.1).await;
        }
        assert_eq!(tmsis(&rig, x.id), (x.tmsi, new), "{message}");
        rig.sent();

        let request = protected(&x, &update(MOBILITY_UPDATING, x.tmsi), 6);
        let (id, _) = rig.connect(ASSOC, n + 50, request).await;
        let third = told_a_guti(&mut rig, id, ACCEPT, message);
        assert_eq!(third == new, message == "old", "{message}");
        assert_eq!(tmsis(&rig, id), (x.tmsi, third), "{message}");
        rig.server.udm_override = None;
        rig.server.forget_ue(id);
    }
}

/// The same for an update that is refused before the AMF looks for its UE, verified or not:
/// both 5G-GUTIs stay valid, and the UE gets a third one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guti_of_a_refused_request_is_not_given_again_3458() {
    let _posture = crate::congestion::congestion_test_guard().await;
    let mut rig = Rig::new().await;
    let reject = message_type::REGISTRATION_REJECT;
    let refusals = [
        GmmCause::Congestion,
        GmmCause::NoSuitableCellsInTrackingArea,
    ];
    let cases = refusals
        .into_iter()
        .flat_map(|c| [At::Connected, At::Idle].map(|at| [(c, at, true), (c, at, false)]));
    for (n, (cause, at, verified)) in (2920u32..).zip(cases.flatten()) {
        // The UE's own request ends its registration when the network is not served.
        let congested = cause == GmmCause::Congestion;
        if !congested && verified {
            continue;
        }
        let what = format!("{cause:?}, idle={}, verified={verified}", at == At::Idle);
        let (x, new) = with_a_pending_guti(&mut rig, n, at);
        let ue = rig.server.ue_auth_state.get(x.id).expect("the UE").amf_ue;
        let request = update(MOBILITY_UPDATING, new);
        let request = if verified {
            protected(&x, &request, 5)
        } else {
            with_a_wrong_mac(&x, &request)
        };
        crate::congestion::set_forced(congested);
        if !congested {
            rig.server.served_nids = vec!["00000000001".to_string()];
        }
        let (id, ran) = if at == At::Idle {
            rig.connect(ASSOC, n, request).await
        } else {
            uplink(&mut rig.server, x.id, x.ran, &request).await;
            (x.id, x.ran)
        };
        crate::congestion::set_forced(false);
        rig.server.served_nids = Vec::new();
        let sent = rig.sent();
        let refused = sent.iter().any(|m| match m {
            Sent::DownlinkNas { nas_pdu, .. } => {
                ue_reads(&ue, nas_pdu)[..4] == [0x7E, 0, reject, cause as u8]
            }
            _ => false,
        });
        assert!(refused, "{what}: {sent:02x?}");
        end(&mut rig.server, "complete", id, ran).await;
        rig.sent();
        let left = if verified && at == At::Idle { id } else { x.id };
        assert_eq!(tmsis(&rig, left), (x.tmsi, new), "{what}: both are valid");

        let request = protected(&x, &update(MOBILITY_UPDATING, x.tmsi), 6);
        let (id, _) = rig.connect(ASSOC, n + 50, request).await;
        let third = told_a_guti(&mut rig, id, ACCEPT, &what);
        assert!(third != new && third != x.tmsi, "{what}");
        rig.server.forget_ue(id);
    }
}

/// The UE answers a page: once its context is set up it gets a new 5G-GUTI, without the
/// switch, and is paged with that one from then on. Not after another Service Request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_answers_a_page_gets_a_new_guti_2801() {
    let mut rig = rig().await;
    assert!(!guti_reallocation_enabled());
    for (n, paged) in [(2860u32, true), (2861, false)] {
        let x = registered(&mut rig, n, At::Idle, &[], 1);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
        });
        if paged {
            is_paged(&x);
        }
        let request = protected(&x, &service_request_for(x.tmsi, &[]), 5);
        let (id, ran) = rig.connect(ASSOC, n, request).await;
        rig.server.settle_steps().await;
        let accept = (message_type::SERVICE_ACCEPT, None);
        assert_eq!(told(&mut rig, id), [accept], "paged={paged}");
        is_set_up(&mut rig, id, ran).await;
        if !paged {
            assert_eq!(told(&mut rig, id), []);
            continue;
        }
        let new = told_a_guti(&mut rig, id, COMMAND, "after the page");
        assert_ne!(new, x.tmsi);
        assert_eq!(tmsis(&rig, id), (x.tmsi, new));
        assert_eq!(timer(&rig, id), Some(NasProcTimer::T3555));
        uplink(&mut rig.server, id, ran, &protected(&x, &UPDATED, 6)).await;
        assert_eq!(tmsis(&rig, id), (new, new));
        assert_eq!(told(&mut rig, id), [], "once");

        end(&mut rig.server, "complete", id, ran).await;
        let ue = rig.server.ue_auth_state.get(id).expect("the UE").amf_ue;
        crate::namf_server::page_for_first_location(&ue, "sub-2801");
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let page = ctx.paging_remove(id).expect("a page");
        assert_eq!(page.tmsi, new, "the next page");
    }
}

/// While another procedure waits for the UE's answer the new 5G-GUTI waits, and takes
/// nothing from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_new_guti_waits_for_another_procedure_2801() {
    let mut rig = rig().await;
    let _racs = crate::racs::tests::guard();
    let x = registered(&mut rig, 2870, At::Connected, &[], 1);
    let retx = |timer| NasRetx {
        timer,
        deadline: Instant::now() + Duration::from_secs(60),
        retries: 0,
        ngap_pdu: vec![1],
        nas: RetxNas::Plain,
    };
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.guti_reallocation_owed = true;
        s.retx = Some(retx(NasProcTimer::T3522));
    });
    is_set_up(&mut rig, x.id, x.ran).await;
    assert_eq!(told(&mut rig, x.id), []);
    assert_eq!(timer(&rig, x.id), Some(NasProcTimer::T3522));

    // A configuration update without a 5G-GUTI, and its end.
    let other = |s: &mut UeNasContext| s.retx = Some(retx(NasProcTimer::T3555));
    rig.server.ue_auth_state.with_mut(x.id, other);
    uplink(&mut rig.server, x.id, x.ran, &protected(&x, &UPDATED, 5)).await;
    let new = told_a_guti(&mut rig, x.id, COMMAND, "after it");
    assert_eq!(tmsis(&rig, x.id), (x.tmsi, new));

    // It is not answered. A later command has the pending 5G-GUTI with it, as its
    // COMPLETE makes that one valid.
    runs_out(&mut rig, x.id, true).await;
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.racs_supported = true;
        s.amf_ue.ue_radio_capability_id = Some(vec![0x10, 0x32]);
        s.amf_ue.ue_radio_capability_id_known_to_ue = false;
    });
    let sent = rig
        .server
        .send_racs_configuration_update(ASSOC, x.id, x.ran);
    sent.await.expect("sent");
    assert_eq!(told_a_guti(&mut rig, x.id, COMMAND, "RACS"), new);
}

/// An update from CM-IDLE that asks for nothing more: the connection is released when the
/// UE does not acknowledge the Accept either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unacknowledged_update_releases_the_connection_2801() {
    let mut rig = rig().await;
    let x = registered(&mut rig, 2880, At::Idle, &[], 1);
    let request = protected(&x, &update(PERIODIC_UPDATING, x.tmsi), 5);
    let (id, ran) = rig.connect(ASSOC, 2880, request).await;
    is_set_up(&mut rig, id, ran).await;
    let released = |rig: &mut Rig| rig.sent().contains(&Sent::Other(Some(41)));
    assert!(
        !released(&mut rig),
        "it waits for the REGISTRATION COMPLETE"
    );
    runs_out(&mut rig, id, true).await;
    assert!(released(&mut rig));
    assert_eq!(tmsis(&rig, id).0, x.tmsi);
}

#[test]
fn which_gutis_are_kept_and_whose_guami_they_have_2801() {
    let ours = super::local_guami();
    let (mine, set) = (super::guti_from(&ours, 1), ours.amf_id.set);
    let served = (
        ours.plmn_id.clone(),
        ours.amf_id.region,
        set,
        ours.amf_id.pointer,
    );
    let theirs = Guti5gs {
        amf_set_id: set + 1,
        ..mine.clone()
    };
    let with = |current: &Guti5gs, next: &Guti5gs| {
        let mut s = UeNasContext::new(1, 1, ASSOC, false);
        s.amf_ue.current_guti = current.clone();
        s.amf_ue.next_guti = next.clone();
        s
    };
    let new = Guti5gs {
        tmsi: 2,
        ..mine.clone()
    };
    // The registration was not acknowledged: the old one stays, if there is one of ours.
    let none = Guti5gs::default();
    for (old, kept) in [(&mine, &mine), (&theirs, &new), (&none, &new)] {
        let mut s = with(old, &new);
        s.registration_is_not_acknowledged();
        assert!(s.registered);
        assert_eq!((&s.amf_ue.current_guti, &s.amf_ue.next_guti), (kept, &new));
    }

    // Another GUAMI that is served stays; the one of a failed AMF does not.
    let other = (served.0.clone(), served.1, set + 1, served.3);
    let of = |s: &UeNasContext| s.amf_ue.next_guti.amf_set_id;
    for (list, expected) in [
        (vec![served.clone()], set),
        (vec![served.clone(), other], set + 1),
        (vec![], set + 1),
    ] {
        for pending in [
            &theirs,
            &Guti5gs {
                tmsi: 9,
                ..theirs.clone()
            },
        ] {
            let mut s = with(&theirs, pending);
            s.guti_reallocation_owed = true;
            s.prepare_new_guti(&list);
            assert_eq!(of(&s), expected);
            assert!(s.guti_is_pending() && !s.guti_reallocation_owed);
        }
    }

    // Nothing pending, nothing used: a restored UE has no newest one.
    let mut s = with(&mine, &none);
    assert!(!s.guti_is_pending() && !s.has_guti(&none));
    s.guti_is_accepted();
    assert_eq!(s.amf_ue.current_guti, mine);
}

/// #2656: from its authentication on, a UE has one name in the log, that of its SUPI: also one
/// that registers with its SUCI, and one that never sent a SUCI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_has_one_name_in_the_log_2656() {
    use nextgcore_core::test_log::{captured, init};
    use nextgcore_sbi::log_redact::log_ue;
    init();
    let mut rig = Rig::new().await;
    let shown_as = |line: &str| assert!(!captured(line).is_empty(), "{line}");
    let shown = |supi: &str, line: &str| shown_as(&format!("[{}] {line}", log_ue(supi)));

    let (_nf, _, _) = peers(&mut rig, "").await;
    let supi = super::authenticated_supi_tests::supi_of(56);
    let method = Method::Aka;
    let _ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(Some(&supi))]).await;
    let request = super::unconfirmed_identity_tests::as_itself(56);
    let ue = rig.connect(ASSOC, 2656, request).await;
    let keys = is_authenticated(&mut rig, ue, method).await;
    uplink(&mut rig.server, ue.0, ue.1, &security_mode_complete(&keys)).await;
    rig.server.settle_steps().await;
    let sht = security_header::INTEGRITY_PROTECTED;
    let complete = super::integrity_failure_tests::protect_uplink(&keys, &COMPLETE, sht, 1);
    uplink(&mut rig.server, ue.0, ue.1, &complete).await;
    shown(&supi, "keys derived");
    shown(&supi, "Registration Complete");
    rig.server.udm_override = None;
    rig.server.forget_ue(ue.0);

    for n in [2657, 2658] {
        let supi = format!("imsi-99970000265{n}");
        let x = registered(&mut rig, n, At::Connected, &[], 1);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.suci.clear();
            s.amf_ue.suci = None;
            s.amf_ue.supi = Some(supi.clone());
        });
        let request = protected(&x, &update(MOBILITY_UPDATING, x.tmsi), 5);
        uplink(&mut rig.server, x.id, x.ran, &request).await;
        uplink(&mut rig.server, x.id, x.ran, &protected(&x, &COMPLETE, 6)).await;
        shown(&supi, "Registration Complete");

        let owed = |s: &mut UeNasContext| s.guti_reallocation_owed = true;
        rig.server.ue_auth_state.with_mut(x.id, owed);
        let command = rig
            .server
            .reallocate_guti_via_configuration_update(ASSOC, x.id, x.ran);
        command.await.expect("sent");
        uplink(&mut rig.server, x.id, x.ran, &protected(&x, &UPDATED, 7)).await;
        shown(&supi, "Configuration Update Complete: 5G-GUTI reallocated");
        let none = crate::ngap_path::RetxNas::Plain;
        let t3555 = NasProcTimer::T3555;
        rig.server.arm_retx(x.id, t3555, Vec::new(), none);
        uplink(&mut rig.server, x.id, x.ran, &protected(&x, &UPDATED, 8)).await;
        shown(&supi, "Configuration Update Complete: T3555 stopped");
        rig.server.forget_ue(x.id);
    }

    // The AUSF does not answer for a UE that is known by its 5G-GUTI only. That is a claim: its
    // record has no SUPI yet.
    let supi = "imsi-999700002652659";
    let (id, ran) = (30_002_659, 3_002_659);
    let mut s = UeNasContext::new(id, ran, ASSOC, false);
    s.claimed_identity = Some(Box::new(ClaimedIdentity {
        supi: supi.to_string(),
        suci: None,
        pei: None,
        guti: super::guti_from(&super::local_guami(), 0x2659),
        issued_here: true,
        keys_of: None,
    }));
    rig.server.ue_auth_state.insert(id, s);
    let _ausf = Ausf::of(&rig, vec![(500, serde_json::json!({}))]).await;
    rig.server.start_authentication(id, None);
    rig.server.settle_steps().await;
    shown_as(&format!("AUSF authentication failed for {}:", log_ue(supi)));
    rig.server.forget_ue(id);
}
