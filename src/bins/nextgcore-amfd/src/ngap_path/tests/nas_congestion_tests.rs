use super::authenticated_supi_tests::{
    answers, as_suci, as_x, kind, protected, registered, with_a_wrong_mac, At, Subscriber, Y,
};
use super::connection_end_tests::{rig, uplink, ASSOC};
use super::handler_tests::page_for;
use super::unconfirmed_identity_tests::Rig;
use super::*;
use crate::gmm_build::registration_type::{
    EMERGENCY, INITIAL, MOBILITY_UPDATING, PERIODIC_UPDATING,
};
use crate::ngap_types::RrcEstablishmentCause as Cause;

/// What the AMF sends to a UE that connects with `cause` and `nas`: the types of the NAS
/// messages, and the 5GMM cause and T3346 of a REGISTRATION REJECT.
async fn answered(rig: &mut Rig, ran: u32, cause: Cause, nas: Vec<u8>) -> (Vec<u8>, Option<u8>) {
    let pdu = crate::gnb_pdus::initial_ue_message(&crate::ngap_types::InitialUeMessage {
        ran_ue_ngap_id: ran,
        nas_pdu: nas,
        user_location_info: super::test_user_location(0x74, 0x0005_1200),
        rrc_establishment_cause: cause,
        ue_context_request: None,
        allowed_nssai: Vec::new(),
    });
    let handled = rig.server.handle_initial_ue_message(ASSOC, &pdu).await;
    handled.expect("handled");
    rig.server.settle_steps().await;
    told(rig)
}

fn told(rig: &mut Rig) -> (Vec<u8>, Option<u8>) {
    let mut refused_with = None;
    let (nas, _) = answers(rig);
    let kinds = nas.iter().map(|nas| {
        let kind = kind(nas);
        if kind == message_type::REGISTRATION_REJECT {
            let plain = if nas[1] == 0 { &nas[..] } else { &nas[7..] };
            refused_with = Some(plain[3]);
        }
        kind
    });
    (kinds.collect(), refused_with)
}

fn is_congestion(answer: &(Vec<u8>, Option<u8>)) -> bool {
    *answer
        == (
            vec![message_type::REGISTRATION_REJECT],
            Some(GmmCause::Congestion as u8),
        )
}

fn paged(x: &Subscriber) {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().expect("ctx");
    let guti = super::guti_from(&super::local_guami(), x.tmsi);
    let mut page = page_for(x.id, x.tmsi, 5);
    (page.amf_set_id, page.amf_pointer) = (guti.amf_set_id, guti.amf_pointer);
    assert!(ctx.paging_add(page));
}

fn page_ends(x: &Subscriber) {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().expect("ctx");
    ctx.paging_remove(x.id);
}

/// The first registration of a UE under congestion: it goes on by its type or by its
/// establishment cause.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_establishment_cause_exempts_a_registration_2809() {
    let _posture = crate::congestion::congestion_test_guard().await;
    let mut rig = rig().await;
    crate::congestion::set_forced(true);
    let cases = [
        (Cause::MoSignalling, INITIAL, false),
        (Cause::MoData, MOBILITY_UPDATING, false),
        (Cause::NotAvailable, INITIAL, false),
        (Cause::Emergency, INITIAL, true),
        (Cause::Emergency, MOBILITY_UPDATING, true),
        (Cause::HighPriorityAccess, INITIAL, true),
        (Cause::MpsPriorityAccess, INITIAL, true),
        (Cause::McsPriorityAccess, INITIAL, true),
        (Cause::MtAccess, MOBILITY_UPDATING, true),
        (Cause::MoSignalling, EMERGENCY, true),
    ];
    for (ran, (cause, kind, goes_on)) in (28_090u32..).zip(cases) {
        let what = format!("{cause:?}, type {kind}");
        let answer = answered(&mut rig, ran, cause, as_suci(Y, kind)).await;
        if goes_on {
            let expected = (vec![message_type::AUTHENTICATION_REQUEST], None);
            assert_eq!(answer, expected, "{what}");
        } else {
            assert!(is_congestion(&answer), "{what}: {answer:02x?}");
        }
        for (id, _) in rig.server.ue_auth_state.snapshot() {
            rig.server.forget_ue(id);
        }
    }
}

/// #3864: as many registered UEs as the threshold are congestion, and one less is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_registered_ues_reach_the_threshold_3864() {
    let _posture = crate::congestion::congestion_test_guard().await;
    std::env::set_var("AMF_NAS_CONGESTION_THRESHOLD", "1");
    let mut rig = rig().await;
    // One that is registering does not count.
    let answer = answered(&mut rig, 38_640, Cause::MoSignalling, as_suci(Y, INITIAL)).await;
    assert_eq!(answer, (vec![message_type::AUTHENTICATION_REQUEST], None));
    let answer = answered(&mut rig, 38_641, Cause::MoSignalling, as_suci(Y, INITIAL)).await;
    assert_eq!(answer, (vec![message_type::AUTHENTICATION_REQUEST], None));
    assert!(!rig.server.is_nas_congested());

    let x = registered(&mut rig, 3864, At::Idle, &[], 1);
    assert!(rig.server.is_nas_congested());
    let answer = answered(&mut rig, 38_642, Cause::MoSignalling, as_suci(Y, INITIAL)).await;
    assert!(is_congestion(&answer), "{answer:02x?}");

    rig.server.forget_ue(x.id);
    let answer = answered(&mut rig, 38_643, Cause::MoSignalling, as_suci(Y, INITIAL)).await;
    assert_eq!(answer, (vec![message_type::AUTHENTICATION_REQUEST], None));
}

/// An update of a registered UE under congestion. It goes on when the UE has a priority
/// subscription and the request is verified, or when the UE is paged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_ue_is_exempt_by_subscription_or_page_2809() {
    let _posture = crate::congestion::congestion_test_guard().await;
    let mut rig = rig().await;
    crate::congestion::set_forced(true);
    let cases = [
        // (subscribed to a priority service, paged, verified, goes on)
        (false, false, true, false),
        (true, false, true, true),
        (true, false, false, false),
        (false, true, true, true),
        (false, true, false, true),
    ];
    let cases = [At::Idle, At::Connected]
        .into_iter()
        .flat_map(|at| cases.map(|case| (at, case)));
    for (n, (at, case)) in (2830u32..).zip(cases) {
        let (subscribed, is_paged, verified, goes_on) = case;
        let is_idle = at == At::Idle;
        // A page is for a UE in idle mode, and what a connected UE sends unverified is discarded.
        if !is_idle && (is_paged || !verified) {
            continue;
        }
        let what = format!("idle={is_idle} {case:?}");
        let x = registered(&mut rig, n, at, &[], 1);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.amf_ue.priority_subscription = subscribed;
        });
        if is_paged {
            paged(&x);
        }
        let request = as_x(&x, PERIODIC_UPDATING);
        let request = if verified {
            protected(&x, &request, 5)
        } else {
            with_a_wrong_mac(&x, &request)
        };
        let answer = if is_idle {
            answered(&mut rig, n, Cause::MoSignalling, request).await
        } else {
            uplink(&mut rig.server, x.id, x.ran, &request).await;
            rig.server.settle_steps().await;
            told(&mut rig)
        };
        assert_eq!(is_congestion(&answer), !goes_on, "{what}: {answer:02x?}");
        assert!(!answer.0.is_empty(), "{what}: the UE gets an answer");
        assert!(answer.1.is_none() || !goes_on, "{what}: {answer:02x?}");
        page_ends(&x);
        for (id, _) in rig.server.ue_auth_state.snapshot() {
            rig.server.forget_ue(id);
        }
    }
}

/// The GPRS timer 2 in the REGISTRATION REJECT of a UE, in seconds (TS 24.008 §10.5.7.4).
async fn t3346(rig: &mut Rig, ran: u32) -> Option<u64> {
    let (id, _) = rig.connect(ASSOC, ran, as_suci(Y, INITIAL)).await;
    let (nas, _) = answers(rig);
    rig.server.forget_ue(id);
    assert_eq!(nas.len(), 1, "{nas:02x?}");
    let head = [0x7E, 0, message_type::REGISTRATION_REJECT, 22];
    assert_eq!(nas[0][..4], head);
    match nas[0][4..] {
        [] => None,
        [0x5F, 1, octet] => {
            let unit = [2, 60, 360][usize::from(octet >> 5)];
            Some(unit * u64::from(octet & 0x1F))
        }
        _ => panic!("another IE: {nas:02x?}"),
    }
}

/// The refused UEs come back at different times, all of them within the configured range.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_ues_get_different_back_offs_2812() {
    let _posture = crate::congestion::congestion_test_guard().await;
    let mut rig = rig().await;
    crate::congestion::set_forced(true);
    let mut ran = 28_120;
    let cases = [
        // (AMF_T3346_SECS, AMF_T3346_SPREAD_PERCENT, the range)
        (None, None, 45..=75),
        (Some("600"), Some("50"), 300..=900),
        (Some("600"), Some("0"), 600..=600),
    ];
    for (secs, percent, range) in cases {
        for (name, value) in [
            ("AMF_T3346_SECS", secs),
            ("AMF_T3346_SPREAD_PERCENT", percent),
        ] {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        let mut got = std::collections::BTreeSet::new();
        for _ in 0..40 {
            ran += 1;
            let value = t3346(&mut rig, ran).await.expect("a back-off");
            assert!(range.contains(&value), "{value} is not in {range:?}");
            got.insert(value);
        }
        // 40 UEs with one value: 1 in 9^39.
        assert_eq!(got.len() > 1, range.start() != range.end(), "{got:?}");
    }
    std::env::remove_var("AMF_T3346_SECS");
    std::env::remove_var("AMF_T3346_SPREAD_PERCENT");
}
