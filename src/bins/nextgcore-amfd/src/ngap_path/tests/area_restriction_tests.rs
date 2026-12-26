//! What a UE is refused where it is, through the handlers (#2805).

use super::authenticated_supi_tests::{answers, protected, registered, At};
use super::connection_end_tests::{rig, uplink, ASSOC};
use super::handler_tests::{dl_nas_message_type, registration_accept_of, Sent};
use super::integrity_failure_tests::{service_request_for, ue_reads};
use super::slice_selection_tests::{establishment, register_a_ue, update, update_request, Before};
use super::*;
use crate::gmm_build::registration_type::{
    EMERGENCY, INITIAL, MOBILITY_UPDATING, PERIODIC_UPDATING,
};
use serde_json::{json, Value};

const REJECT: u8 = message_type::REGISTRATION_REJECT;

/// A subscription to SST 1 with `am_data` in its Access and Mobility data.
fn with(am_data: Value) -> Value {
    json!({ "defaultSingleNssais": [{ "sst": 1 }], "amData": am_data })
}

fn area(kind: &str, tacs: &[&str]) -> Value {
    let areas = if tacs.is_empty() {
        json!([])
    } else {
        json!([{ "tacs": tacs }])
    };
    json!({ "serviceAreaRestriction": { "restrictionType": kind, "areas": areas } })
}

fn has(octets: &[u8], part: &[u8]) -> bool {
    octets.windows(part.len()).any(|w| w == part)
}

/// An initial registration in tracking area 1, over NR, of a new UE and of one that the AMF
/// still has as registered: refused, neither is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_is_refused_where_the_subscription_forbids_it_2805() {
    let s1 = [SNssai { sst: 1, sd: None }];
    let forbidden = json!({ "forbiddenAreas": [{ "tacs": ["000001"] }] });
    let cases = [
        (forbidden.clone(), INITIAL, Some(15)),
        (
            json!({ "forbiddenAreas": [{ "tacs": ["000002"] }] }),
            INITIAL,
            None,
        ),
        (json!({ "ratRestrictions": ["NR"] }), INITIAL, Some(15)),
        (json!({ "ratRestrictions": ["EUTRA"] }), INITIAL, None),
        (
            json!({ "ratRestrictions": ["NR", "EUTRA"] }),
            INITIAL,
            Some(27),
        ),
        (
            json!({ "coreNetworkTypeRestrictions": ["5GC"] }),
            INITIAL,
            None,
        ),
        // Registered, but without services.
        (area("ALLOWED_AREAS", &[]), INITIAL, None),
        (forbidden, EMERGENCY, None),
        (
            json!({ "ratRestrictions": ["NR", "EUTRA"] }),
            EMERGENCY,
            None,
        ),
    ];
    let cases = cases.iter().flat_map(|case| [(false, case), (true, case)]);
    for (n, (held, (data, kind, cause))) in (7_280_500u64..).zip(cases) {
        let subscription = with(data.clone());
        let (allowed, sent, _) = register_a_ue(held, *kind, n, &s1, subscription, None).await;
        let what = format!("{data}, type {kind}, registered: {held}");
        assert_eq!(allowed.is_none(), cause.is_some(), "{what}");
        match cause {
            Some(cause) => assert!(has(&sent, &[0x7E, 0, REJECT, *cause]), "{what}"),
            None => assert!(!has(&sent, &[0x7E, 0, REJECT]), "{what}"),
        }
    }
}

/// An update of a registered UE with PDU session 1, in tracking area 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_is_refused_where_the_subscription_forbids_it_2805() {
    let forbidden = json!({ "forbiddenAreas": [{ "tacs": ["000001"] }] });
    let no_5gs = json!({ "ratRestrictions": ["NR", "EUTRA"] });
    let cases = [
        (MOBILITY_UPDATING, &forbidden, 15u8),
        (PERIODIC_UPDATING, &forbidden, 15),
        (MOBILITY_UPDATING, &no_5gs, 27),
    ];
    for (n, (kind, data, cause)) in (7_280_520u64..).zip(cases) {
        let what = format!("{data}, type {kind}");
        let request = update_request(kind, None, None, None);
        let got = update(n, request, with(data.clone()), Before::default()).await;
        let nas = got.sent.iter().find_map(|s| match s {
            Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
            _ => None,
        });
        let nas = nas.expect("an answer");
        assert_eq!(dl_nas_message_type(nas), Some(REJECT), "{what}");
        assert_ne!(
            nas[1],
            security_header::PLAIN_NAS_MESSAGE,
            "{what}: protected"
        );
        assert_eq!(nas[10], cause, "{what}");
        assert!(
            got.sent.contains(&Sent::Other(Some(41))),
            "{what}: released"
        );
        // After #15 it is still registered, with its session.
        let kept = cause == 15;
        assert_eq!(!got.allowed.is_empty(), kept, "{what}");
        assert_eq!(got.sessions.contains(&1), kept, "{what}");
    }

    // With an emergency PDU session it is accepted for emergency services alone.
    let before = Before {
        emergency: true,
        ..Default::default()
    };
    let request = update_request(MOBILITY_UPDATING, None, None, None);
    let got = update(7_280_530, request, with(forbidden), before).await;
    let accept = registration_accept_of(got.accept());
    assert!(accept.registration_result.emergency_registered);
    assert_eq!(got.status(), Some(1 << 2));
    assert_eq!(got.sessions, [2]);
}

/// The UE is told where it may use services, and gets no user plane where it may not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_tells_the_service_area_2805() {
    let list = |first: u8, tac: u8| vec![first, 0x00, 0xF1, 0x10, 0, 0, tac];
    let cases = [
        (json!({}), None, false),
        (
            area("ALLOWED_AREAS", &["000001"]),
            Some(list(0x00, 1)),
            false,
        ),
        (
            area("ALLOWED_AREAS", &["000002"]),
            Some(list(0x00, 2)),
            true,
        ),
        (
            area("NOT_ALLOWED_AREAS", &["000001"]),
            Some(list(0x80, 1)),
            true,
        ),
        (
            area("NOT_ALLOWED_AREAS", &["000002"]),
            Some(list(0x80, 2)),
            false,
        ),
    ];
    let before = Before {
        user_plane_down: true,
        ..Default::default()
    };
    for (n, (data, listed, restricted)) in (7_280_540u64..).zip(cases) {
        let request = update_request(MOBILITY_UPDATING, None, None, Some(1 << 1));
        let got = update(n, request, with(data.clone()), before).await;
        let accept = match got.sent.iter().find_map(|s| match s {
            Sent::SetupRequest { nas_pdu, .. } => nas_pdu.as_deref(),
            _ => None,
        }) {
            Some(nas) => registration_accept_of(nas),
            None => registration_accept_of(got.accept()),
        };
        assert_eq!(accept.service_area_list, listed, "{data}");
        let set_up = got
            .sent
            .iter()
            .any(|s| matches!(s, Sent::SetupRequest { .. }));
        assert_eq!(set_up, !restricted, "{data}");
        let failed = u16::from(restricted) << 1;
        assert_eq!(
            accept.pdu_session_reactivation_result,
            Some(failed),
            "{data}"
        );
        let cause = accept.pdu_session_reactivation_result_error_cause;
        assert_eq!(cause, restricted.then(|| vec![1, 28]), "{data}");
        assert_eq!(got.sessions, [1], "{data}: the session stays");
    }
}

/// A SERVICE REQUEST from where no service is allowed, by its service type, from CM-IDLE and
/// on the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_request_from_a_non_allowed_area_is_refused_2805() {
    let mut rig = rig().await;
    let nowhere = area("ALLOWED_AREAS", &[]);
    let everywhere = area("NOT_ALLOWED_AREAS", &[]);
    // Where [`Rig::connect`] comes from: the UE is not there before.
    let there = area("NOT_ALLOWED_AREAS", &["000074"]);
    let refused = [0u8, 1, 7, 8, 9, 10, 11];
    let mut cases: Vec<(u8, &Value, bool, bool)> = (0..=11)
        .map(|kind| (kind, &nowhere, false, refused.contains(&kind)))
        .collect();
    cases.extend([
        (1, &everywhere, false, false),
        (1, &nowhere, true, false),
        (1, &there, false, true),
    ]);
    let cases = cases
        .into_iter()
        .flat_map(|c| [(c, At::Idle), (c, At::Connected)])
        .filter(|((_, data, ..), at)| *at == At::Idle || *data != &there);
    for (n, ((kind, data, priority, refused), at)) in (2_805u32..).zip(cases) {
        let what = format!(
            "type {kind}, {data}, priority={priority}, idle={}",
            at == At::Idle
        );
        let x = registered(&mut rig, n, at, &[], 1);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
            s.amf_ue.am_data = Some(data.clone());
            s.amf_ue.priority_subscription = priority;
        });
        let mut request = service_request_for(x.tmsi, &[0x50, 0x02, 0x00, 0x00]);
        request[3] = kind << 4;
        let request = protected(&x, &request, 5);
        let (id, _) = if at == At::Idle {
            rig.connect(ASSOC, n, request).await
        } else {
            uplink(&mut rig.server, x.id, x.ran, &request).await;
            (x.id, x.ran)
        };
        rig.server.settle_steps().await;
        let record = rig.server.ue_auth_state.get(id).expect("still held");
        assert!(record.registered, "{what}");
        let (nas, released) = answers(&mut rig);
        assert_eq!(released, refused, "{what}");
        let reject = [0x7E, 0, message_type::SERVICE_REJECT, 28, 0x50, 0x02, 0, 0];
        let told: Vec<_> = nas
            .iter()
            .map(|nas| ue_reads(&record.amf_ue, nas))
            .collect();
        assert_eq!(
            told.contains(&reject.to_vec()),
            refused,
            "{what}: {told:02x?}"
        );
        if refused {
            assert_ne!(
                nas[0][1],
                security_header::PLAIN_NAS_MESSAGE,
                "{what}: protected"
            );
        }
        rig.server.forget_ue(id);
    }
}

/// A refused SERVICE REQUEST is verified too: the 5G-GUTI in it is the one of the UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_service_request_takes_the_new_guti_2805() {
    let mut rig = rig().await;
    for (n, uses_new) in [(2_825u32, true), (2_826, false)] {
        let x = registered(&mut rig, n, At::Idle, &[], 1);
        let new = x.tmsi + 0x100;
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
            s.amf_ue.am_data = Some(area("ALLOWED_AREAS", &[]));
            s.amf_ue.next_guti.tmsi = new;
        });
        let used = if uses_new { new } else { x.tmsi };
        let request = protected(&x, &service_request_for(used, &[]), 5);
        let (id, _) = rig.connect(ASSOC, n, request).await;
        rig.server.settle_steps().await;
        let (_, released) = answers(&mut rig);
        assert!(released, "refused");
        let ue = rig.server.ue_auth_state.get(id).expect("still held").amf_ue;
        assert_eq!((ue.current_guti.tmsi, ue.next_guti.tmsi), (used, new));
        rig.server.forget_ue(id);
    }
}

/// A 5GSM message with a Request type goes back to the UE with #28, and no SMF gets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_request_from_a_non_allowed_area_goes_back_2805() {
    // The one of `secured_registered_ue`.
    use super::handler_tests::ASSOC;
    let mut server = capturing_ngap_server().await;
    let nowhere = area("ALLOWED_AREAS", &[]);
    for (n, (request_type, priority, back)) in (0u32..).zip([
        (1u8, false, true),
        (2, false, true),
        (5, false, true),
        (6, false, true),
        (3, false, false),
        (4, false, false),
        (1, true, false),
    ]) {
        let (ue, ran) = (7_280_560 + u64::from(n), 8_560 + n);
        super::handler_tests::secured_registered_ue(&mut server, ue, ran);
        server.ue_auth_state.with_mut(ue, |s| {
            s.initial_context_setup_response_received = true;
            s.amf_ue.am_data = Some(nowhere.clone());
            s.amf_ue.priority_subscription = priority;
        });
        let sm = [0x2E, 0x05, 0x01, 0xC1, 0xFF, 0xFF];
        let refused = server
            .refuse_session_request_here(ASSOC, ue, ran, &sm, Some(request_type))
            .await;
        let what = format!("request type {request_type}, priority={priority}");
        assert_eq!(refused.expect(&what), back, "{what}");
        super::handler_tests::sent_to(&mut server, ue);
        let none = server.refuse_session_request_here(ASSOC, ue, ran, &sm, None);
        assert!(!none.await.expect(&what), "{what}: without a Request type");
        server.forget_ue(ue);
    }

    // Through the handler.
    let (ue, ran) = (7_280_570, 8_570);
    super::handler_tests::secured_registered_ue(&mut server, ue, ran);
    server.ue_auth_state.with_mut(ue, |s| {
        s.initial_context_setup_response_received = true;
        s.amf_ue.am_data = Some(nowhere);
    });
    let message = super::handler_tests::uplink_nas_transport(ue, ran, &establishment(None, 0));
    let handled = server.handle_uplink_nas_transport(ASSOC, &message).await;
    handled.expect("handled");
    let sent = super::handler_tests::sent_to(&mut server, ue);
    assert!(
        matches!(&sent[..], [Sent::DownlinkNas { nas_pdu, .. }] if has(nas_pdu, &[0x58, 28])),
        "{sent:02x?}"
    );
    assert!(server.pending_establishments.is_empty());
    server.forget_ue(ue);
}
