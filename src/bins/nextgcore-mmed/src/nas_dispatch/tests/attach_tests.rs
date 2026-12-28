//! An attach has a UE context of its own, and an older one stays until the UE is authenticated
//! (TS 24.301 §5.4.2, §5.5.1.2.7).

use super::*;

const S_TMSI: (u8, u32) = (1, 0xc0ff_ee01);

/// A registered UE with [`TEST_IMSI`], [`S_TMSI`] and a session, and its connection.
fn registered(ctx: &MmeContext) -> (u64, MmeUe) {
    let enb_ue_id = enb_with_connection(ctx);
    nas_eps_handle_uplink(
        ctx,
        uplink(enb_ue_id, &attach_request(&imsi_identity(), &[])),
    );
    authenticate_ue(ctx, enb_ue_id);
    let id = context_of(ctx, enb_ue_id).id;
    let sess_id = ctx.sess_add(id, 1);
    if let Some(ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&id) {
        ue.t3460.stop();
        (ue.ul_count, ue.ul_count_established) = (5, true);
        ue.attach_completed = true;
        ue.num_of_session = 1;
        ue.sess_list.push(sess_id);
        ue.current.m_tmsi = Some(S_TMSI.1);
        ue.current.guti.mme_code = S_TMSI.0;
    }
    (enb_ue_id, ctx.mme_ue_find_by_id(id).unwrap())
}

fn another_connection(ctx: &MmeContext, enb_ue_id: u64) -> u64 {
    ctx.enb_ue_add(ctx.enb_ue_find_by_id(enb_ue_id).unwrap().enb_id, 101)
}

fn other_imsi() -> Vec<u8> {
    let mut identity = imsi_identity();
    *identity.last_mut().unwrap() ^= 0x10;
    identity
}

fn identity_response(identity: &[u8]) -> Vec<u8> {
    let mut pdu = vec![
        NAS_PROTOCOL_DISCRIMINATOR_EMM,
        NasEpsMessageType::IdentityResponse as u8,
        identity.len() as u8,
    ];
    pdu.extend_from_slice(identity);
    pdu
}

fn authentication_failure(cause: u8, auts: Option<u8>) -> Vec<u8> {
    let message_type = NasEpsMessageType::AuthenticationFailure as u8;
    let mut pdu = vec![NAS_PROTOCOL_DISCRIMINATOR_EMM, message_type, cause];
    if let Some(octet) = auts {
        pdu.extend_from_slice(&[0x30, 14]);
        pdu.extend_from_slice(&[octet; 14]);
    }
    pdu
}

fn wrong_response() -> Vec<u8> {
    let mut pdu = authentication_response();
    *pdu.last_mut().unwrap() ^= 1;
    pdu
}

/// The eNB has released the connection.
fn released(ctx: &MmeContext, enb_ue_id: u64) {
    let enb_ue = ctx.enb_ue_find_by_id(enb_ue_id).unwrap();
    let complete = crate::s1ap_gen::ReleaseComplete {
        mme_ue_s1ap_id: Some(enb_ue.mme_ue_s1ap_id),
        enb_ue_s1ap_id: Some(enb_ue.enb_ue_s1ap_id),
    };
    crate::s1ap_handler::handle_release_complete(ctx, enb_ue.enb_id, &complete);
}

fn contexts(ctx: &MmeContext) -> (usize, usize) {
    let ues = ctx.mme_ue_pool.read().unwrap().len();
    (ues, ctx.sgw_ue_pool.read().unwrap().len())
}

/// The older context of a UE is as it was, but for its connection.
fn assert_unchanged(ctx: &MmeContext, older: &MmeUe, what: &str) {
    let ue = ctx.mme_ue_find_by_id(older.id).expect(what);
    assert_eq!(ctx.mme_ue_find_by_imsi(TEST_IMSI), Some(older.id), "{what}");
    assert_eq!(
        ctx.mme_ue_find_by_s_tmsi(S_TMSI.0, S_TMSI.1),
        Some(older.id),
        "{what}"
    );
    let state = |ue: &MmeUe| {
        let keys = (ue.kasme, ue.knas_int, ue.nas_eps.mme_ksi.ksi);
        let registration = (ue.imsi_bcd.clone(), ue.num_of_session, ue.sess_list.clone());
        (keys, ue.ul_count, ue.imsi_authenticated, registration)
    };
    assert_eq!(state(&ue), state(older), "{what}");
    assert!(ctx.sess_find_by_id(older.sess_list[0]).is_some(), "{what}");
}

/// §5.5.1.2.7 f, however the UE identifies itself: the older context ends with the right
/// AUTHENTICATION RESPONSE, and it stays when the attach ends without one.
#[test]
fn the_older_context_stays_until_the_authentication() {
    let _guard = crate::gtp_path::lock_s11();
    let by_imsi = attach_request(&imsi_identity(), &[]);
    let by_guti = attach_request(&guti_identity(2, S_TMSI.0, S_TMSI.1), &[]);
    for (what, attach, s_tmsi, protected, same_connection) in [
        ("IMSI", &by_imsi, None, false, false),
        ("IMSI, same connection", &by_imsi, None, false, true),
        ("GUTI", &by_guti, None, false, false),
        ("GUTI and S-TMSI", &by_guti, Some(S_TMSI), false, false),
        ("GUTI, protected", &by_guti, Some(S_TMSI), true, false),
        (
            "GUTI, protected, same connection",
            &by_guti,
            None,
            true,
            true,
        ),
    ] {
        for is_right in [false, true] {
            let what = format!("{what}, {is_right}");
            let ctx = test_ctx();
            let (first, older) = registered(&ctx);
            let before = contexts(&ctx);
            let connection = match same_connection {
                true => first,
                false => another_connection(&ctx, first),
            };
            let nas_pdu = &match protected {
                true => protect_uplink(&older, 6, attach),
                false => attach.clone(),
            };
            let mut older = older;
            if protected && same_connection {
                older.ul_count = 6;
            }
            let uplink_nas = UplinkNas {
                enb_ue_id: connection,
                nas_pdu,
                s_tmsi,
            };
            nas_eps_handle_uplink(&ctx, uplink_nas);
            let new = context_of(&ctx, connection);
            assert_ne!(new.id, older.id, "{what}");
            assert!(!new.imsi_authenticated && new.num_of_session == 0, "{what}");
            assert_unchanged(&ctx, &older, &what);
            let owner = ctx.mme_ue_find_by_id(older.id).unwrap().enb_ue_id;
            assert_eq!(owner == first, !same_connection, "{what}");
            if new.imsi_bcd.is_empty() {
                assert!(new.t3470.is_running(), "{what}");
                nas_eps_handle_uplink(
                    &ctx,
                    uplink(connection, &identity_response(&imsi_identity())),
                );
            }
            let new = context_of(&ctx, connection);
            assert_eq!(new.imsi_bcd, TEST_IMSI, "{what}");
            answer_air(&ctx, new.id, new.s6a_request);
            assert_unchanged(&ctx, &older, &what);

            if is_right {
                nas_eps_handle_uplink(&ctx, uplink(connection, &authentication_response()));
                assert_eq!(ctx.mme_ue_find_by_imsi(TEST_IMSI), Some(new.id), "{what}");
                assert!(ctx.mme_ue_is_gone(older.id), "{what}");
                assert!(ctx.sess_find_by_id(older.sess_list[0]).is_none(), "{what}");
                assert_eq!(context_of(&ctx, connection).id, new.id, "{what}");
                let of = |id| ctx.enb_ue_find_by_id(id).unwrap().ue_ctx_rel_action;
                let first_goes = of(first) == UeCtxRelAction::UeContextRemove;
                assert_eq!(first_goes, !same_connection, "{what}");
                assert_ne!(of(connection), UeCtxRelAction::UeContextRemove, "{what}");
            } else {
                nas_eps_handle_uplink(&ctx, uplink(connection, &wrong_response()));
                assert_unchanged(&ctx, &older, &what);
                let ended = ctx.enb_ue_find_by_id(connection).unwrap();
                let action = ended.ue_ctx_rel_action;
                assert_eq!(action, UeCtxRelAction::UeContextRemove, "{what}");
                assert!(!context_of(&ctx, connection).t3460.is_running(), "{what}");
                released(&ctx, connection);
                assert_unchanged(&ctx, &older, &what);
                assert_eq!(
                    contexts(&ctx),
                    before,
                    "{what}: nothing is left of the attach"
                );
            }
        }
    }
}

/// Another IMSI on the connection of a UE: nothing of that UE is in the context of the attach.
#[test]
fn an_attach_with_another_imsi_has_its_own_context() {
    let _guard = crate::gtp_path::lock_s11();
    let ctx = test_ctx();
    let (connection, older) = registered(&ctx);
    nas_eps_handle_uplink(
        &ctx,
        uplink(connection, &attach_request(&other_imsi(), &[])),
    );
    let new = context_of(&ctx, connection);
    assert_ne!((new.id, new.imsi_bcd.as_str()), (older.id, TEST_IMSI));
    assert_eq!((new.xres_len, new.num_of_session), (0, 0));
    assert!(!new.imsi_authenticated && !new.security_context_available);
    assert_eq!((new.kasme, new.knas_int), ([0; 32], [0; 16]));
    assert!(new.sess_list.is_empty());
    assert_unchanged(&ctx, &older, "another IMSI");
    authenticate_ue(&ctx, connection);
    assert_unchanged(&ctx, &older, "another UE");
    assert_eq!(ctx.mme_ue_find_by_imsi(&new.imsi_bcd), Some(new.id));
}

/// §5.5.1.2.7 e: a repeated ATTACH REQUEST is ignored, and one with other IEs aborts the attach.
#[test]
fn a_repeated_attach_request_has_the_same_challenge() {
    let _guard = crate::gtp_path::lock_s11();
    let ctx = test_ctx();
    let connection = enb_with_connection(&ctx);
    let attach = attach_request(&imsi_identity(), &pdn_connectivity_request(1, false));
    nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
    let asked = context_of(&ctx, connection);
    nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
    let state = |ue: &MmeUe| (ue.id, ue.s6a_request, ue.t3460.pkbuf.clone());
    assert_eq!(state(&context_of(&ctx, connection)), state(&asked));
    answer_air(&ctx, asked.id, asked.s6a_request);
    let challenged = context_of(&ctx, connection);
    assert!(challenged.t3460.is_running());
    nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
    assert_eq!(state(&context_of(&ctx, connection)), state(&challenged));

    let attach = attach_request(&imsi_identity(), &pdn_connectivity_request(2, false));
    nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
    let new = context_of(&ctx, connection);
    assert_ne!(new.id, asked.id);
    assert!(ctx.mme_ue_is_gone(asked.id));
    // The answer to the older attach, and the response to its challenge.
    answer_air(&ctx, asked.id, asked.s6a_request);
    nas_eps_handle_uplink(&ctx, uplink(connection, &authentication_response()));
    let new = context_of(&ctx, connection);
    assert!(new.xres_len == 0 && !new.imsi_authenticated);
    authenticate_ue(&ctx, connection);
}

/// §5.5.1.2.7 d: the ATTACH ACCEPT is sent again, and T3450 starts anew without a count.
#[test]
fn a_repeated_attach_request_gets_the_attach_accept_again() {
    let ctx = test_ctx();
    let connection = enb_with_connection(&ctx);
    let attach = attach_request(&imsi_identity(), &[]);
    nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
    authenticate_ue(&ctx, connection);
    let ue = context_of(&ctx, connection);
    let accept = vec![0x27, 1, 2, 3, 4, 5, 6, 7];
    if let Some(ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&ue.id) {
        ue.t3450.pkbuf = Some(accept.clone());
        ue.t3450.retry_count = 2;
        ue.t3450.start(std::time::Duration::ZERO);
    }
    let enb_id = ctx.enb_ue_find_by_id(connection).unwrap().enb_id;
    crate::s1ap_path::tap_enb_for_test(enb_id);
    nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
    let sent = crate::s1ap_path::take_tapped_for_test(enb_id);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].windows(accept.len()).any(|octets| octets == accept));
    let again = context_of(&ctx, connection);
    assert_eq!((again.id, again.t3450.retry_count), (ue.id, 2));
    assert!(!again.t3450.is_expired(std::time::Instant::now()));
}

/// A vector is for one challenge, whatever the UE answers.
#[test]
fn a_vector_is_for_one_challenge() {
    for first in [
        authentication_response(),
        wrong_response(),
        authentication_failure(20, None),
        authentication_failure(21, Some(0x5a)),
        authentication_failure(21, None),
        authentication_failure(26, None),
    ] {
        let ctx = test_ctx();
        let connection = enb_with_connection(&ctx);
        nas_eps_handle_uplink(
            &ctx,
            uplink(connection, &attach_request(&imsi_identity(), &[])),
        );
        let ue = context_of(&ctx, connection);
        answer_air(&ctx, ue.id, ue.s6a_request);
        nas_eps_handle_uplink(&ctx, uplink(connection, &first));
        let after = context_of(&ctx, connection);
        assert_eq!((after.xres_len, after.xres), (0, Default::default()));
        for second in [
            authentication_response(),
            wrong_response(),
            authentication_failure(20, None),
            authentication_failure(21, Some(0x77)),
        ] {
            nas_eps_handle_uplink(&ctx, uplink(connection, &second));
            let ue = context_of(&ctx, connection);
            let state = |ue: &MmeUe| {
                let timers = (ue.t3460.pkbuf.clone(), ue.t3470.pkbuf.clone());
                let counts = (ue.dl_count, ue.s6a_request);
                (timers, counts, ue.resync_auts, ue.imsi_authenticated)
            };
            assert_eq!(state(&ue), state(&after), "{first:02x?} {second:02x?}");
        }
    }
}

/// §5.4.2.7 e: once the UE is authenticated, a synch failure in its next authentication is the
/// first one again.
#[test]
fn a_right_response_ends_the_count_of_synch_failures() {
    let ctx = test_ctx();
    let connection = enb_with_connection(&ctx);
    let attach = attach_request(&imsi_identity(), &[]);
    nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
    let ue = context_of(&ctx, connection);
    answer_air(&ctx, ue.id, ue.s6a_request);
    let failure = authentication_failure(21, Some(0x5a));
    nas_eps_handle_uplink(&ctx, uplink(connection, &failure));
    assert!(context_of(&ctx, connection).synch_failure);
    answer_air(&ctx, ue.id, ue.s6a_request + 1);
    nas_eps_handle_uplink(&ctx, uplink(connection, &authentication_response()));
    let ue = context_of(&ctx, connection);
    assert!(ue.imsi_authenticated && !ue.synch_failure);
}

/// §5.4.2.7 e: the AUTS of the UE goes to the HSS, whose new vector is the next challenge.
#[test]
fn a_synch_failure_asks_the_hss_again() {
    let ctx = test_ctx();
    let connection = enb_with_connection(&ctx);
    nas_eps_handle_uplink(
        &ctx,
        uplink(connection, &attach_request(&imsi_identity(), &[])),
    );
    let first = context_of(&ctx, connection);
    answer_air(&ctx, first.id, first.s6a_request);
    let failure = authentication_failure(21, Some(0x5a));
    nas_eps_handle_uplink(&ctx, uplink(connection, &failure));
    let ue = context_of(&ctx, connection);
    assert_eq!((ue.resync_auts, ue.rand), (Some([0x5a; 14]), [0x11; 16]));
    assert_eq!(ue.s6a_request, first.s6a_request + 1);
    // The answer to the first request comes twice.
    answer_air(&ctx, ue.id, first.s6a_request);
    assert_eq!(context_of(&ctx, connection).xres_len, 0);
    // After a MAC failure it is the first one again.
    answer_air(&ctx, ue.id, ue.s6a_request);
    nas_eps_handle_uplink(&ctx, uplink(connection, &authentication_failure(20, None)));
    let identity = identity_response(&imsi_identity());
    nas_eps_handle_uplink(&ctx, uplink(connection, &identity));
    let number = context_of(&ctx, connection).s6a_request;
    answer_air(&ctx, ue.id, number);
    nas_eps_handle_uplink(&ctx, uplink(connection, &failure));
    assert_eq!(context_of(&ctx, connection).s6a_request, number + 1);
    // The UE takes the next one, or it is rejected at the second one in a row.
    answer_air(&ctx, ue.id, number + 1);
    let second = another_connection(&ctx, connection);
    nas_eps_handle_uplink(&ctx, uplink(connection, &failure));
    let rejected = context_of(&ctx, connection);
    assert_eq!(rejected.s6a_request, number + 1, "the HSS is not asked");
    released(&ctx, connection);
    assert!(ctx.mme_ue_is_gone(ue.id));

    nas_eps_handle_uplink(&ctx, uplink(second, &attach_request(&imsi_identity(), &[])));
    let ue = context_of(&ctx, second);
    answer_air(&ctx, ue.id, ue.s6a_request);
    nas_eps_handle_uplink(&ctx, uplink(second, &failure));
    authenticate_ue(&ctx, second);
    assert_eq!(context_of(&ctx, second).resync_auts, None);
}

/// It ends with its connection too when the UE has sent another request since, and so does what
/// such a request alone has made. An attach after that request is a new one.
#[test]
fn another_request_does_not_keep_an_attach() {
    let ctx = test_ctx();
    let enb_ue_id = enb_with_connection(&ctx);
    let mut tau = vec![0x07, NasEpsMessageType::TauRequest as u8, 0x70];
    tau.extend_from_slice(&[11, 0xf6, 0x00, 0xf1, 0x10, 0x00, 0x02, 1, 0, 0, 0, 9]);
    let mut detach = vec![0x07, NasEpsMessageType::DetachRequest as u8, 0x79];
    detach.extend_from_slice(&tau[3..]);
    let extended = vec![0x07, NasEpsMessageType::ExtendedServiceRequest as u8, 0x71];
    let attach = attach_request(&imsi_identity(), &[]);
    for request in [tau, detach, extended] {
        for (attaches_first, attaches_again) in [(true, false), (false, false), (true, true)] {
            let what = format!("{:#x} {attaches_first} {attaches_again}", request[1]);
            let connection = another_connection(&ctx, enb_ue_id);
            let mut first = None;
            if attaches_first {
                nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
                first = Some(context_of(&ctx, connection).id);
            }
            nas_eps_handle_uplink(&ctx, uplink(connection, &request));
            if attaches_again {
                nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
                let ue = context_of(&ctx, connection);
                assert_eq!(ue.nas_eps.type_, MmeEpsType::AttachRequest, "{what}");
                // The MME does not take a plain EXTENDED SERVICE REQUEST: the attach goes on.
                let is_taken = request[1] != NasEpsMessageType::ExtendedServiceRequest as u8;
                assert_eq!(first != Some(ue.id), is_taken, "{what}");
            }
            if ctx.enb_ue_find_by_id(connection).is_some() {
                released(&ctx, connection);
            }
            assert_eq!(contexts(&ctx), (0, 0), "{what}");
        }
    }
}

/// §5.4.2.7 c: after a MAC failure the UE may name another IMSI. The answers of the HSS for the
/// first one are not used.
#[test]
fn an_answer_of_the_hss_is_for_the_imsi_it_was_asked_for() {
    let ctx = test_ctx();
    let connection = enb_with_connection(&ctx);
    nas_eps_handle_uplink(
        &ctx,
        uplink(connection, &attach_request(&imsi_identity(), &[])),
    );
    let first = context_of(&ctx, connection);
    answer_air(&ctx, first.id, first.s6a_request);
    nas_eps_handle_uplink(&ctx, uplink(connection, &authentication_failure(20, None)));
    // An IMEI is no answer.
    nas_eps_handle_uplink(
        &ctx,
        uplink(connection, &identity_response(&[0x0a, 0x10, 0x10])),
    );
    let ue = context_of(&ctx, connection);
    assert!(ue.t3470.is_running() && ue.s6a_request == first.s6a_request);
    nas_eps_handle_uplink(&ctx, uplink(connection, &identity_response(&other_imsi())));
    let other = context_of(&ctx, connection);
    assert_eq!(other.id, first.id);
    assert_ne!(other.imsi_bcd, TEST_IMSI);
    answer_air(&ctx, first.id, first.s6a_request);
    assert_eq!(context_of(&ctx, connection).xres_len, 0);
    authenticate_ue(&ctx, connection);
    assert_eq!(ctx.mme_ue_find_by_imsi(TEST_IMSI), None);
    assert_eq!(ctx.mme_ue_find_by_imsi(&other.imsi_bcd), Some(other.id));

    // Also when the IMSI comes from the old AMF while the HSS is asked.
    let connection = another_connection(&ctx, connection);
    let attach = attach_request(&imsi_identity(), &[]);
    nas_eps_handle_uplink(&ctx, uplink(connection, &attach));
    let ue = context_of(&ctx, connection);
    ctx.mme_ue_set_imsi(ue.id, "001010000000009");
    answer_air(&ctx, ue.id, ue.s6a_request);
    assert_eq!(context_of(&ctx, connection).xres_len, 0);
    let connection = ctx.mme_ue_find_by_id(other.id).unwrap().enb_ue_id;

    // The subscription data too.
    request_subscription_data(&ctx, other.id);
    let number = context_of(&ctx, connection).s6a_request;
    for (number, sessions) in [(number - 1, 0), (number, 1)] {
        let answer = crate::fd_path::UlaMessage {
            result_code: 2001,
            subscription_data: crate::fd_path::SubscriptionData {
                apn_configs: vec![crate::fd_path::ApnConfiguration::default()],
                ..Default::default()
            },
            ..Default::default()
        };
        crate::fd_path::on_update_location_answer(&ctx, other.id, number, Ok(answer));
        assert_eq!(context_of(&ctx, connection).num_of_session, sessions);
    }
}

/// An IDENTITY RESPONSE that nobody asked for changes nothing.
#[test]
fn an_identity_response_needs_a_request() {
    let ctx = test_ctx();
    let (connection, ue) = registered(&ctx);
    nas_eps_handle_uplink(&ctx, uplink(connection, &identity_response(&other_imsi())));
    assert_unchanged(&ctx, &ue, "identity response");
    assert_eq!(context_of(&ctx, connection).s6a_request, ue.s6a_request);
}

/// §5.4.2.7 a and b: the attach ends with its connection, and with T3460.
#[test]
fn an_attach_without_an_authentication_ends() {
    let ctx = test_ctx();
    let enb_ue_id = enb_with_connection(&ctx);
    for has_challenge in [false, true] {
        let connection = another_connection(&ctx, enb_ue_id);
        nas_eps_handle_uplink(
            &ctx,
            uplink(connection, &attach_request(&imsi_identity(), &[])),
        );
        let ue = context_of(&ctx, connection);
        if has_challenge {
            answer_air(&ctx, ue.id, ue.s6a_request);
            for _ in 0..=crate::nas_timer::MAX_RETRANSMISSIONS {
                if let Some(ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&ue.id) {
                    ue.t3460.start(std::time::Duration::ZERO);
                }
                crate::nas_timer::expire_nas_timers(&ctx, std::time::Instant::now());
            }
            nas_eps_handle_uplink(&ctx, uplink(connection, &authentication_response()));
            assert!(!context_of(&ctx, connection).imsi_authenticated, "too late");
        }
        released(&ctx, connection);
        assert_eq!(contexts(&ctx), (0, 0));
        // The answer of the HSS finds nobody.
        answer_air(&ctx, ue.id, ue.s6a_request);
        assert_eq!(contexts(&ctx), (0, 0));
    }
}

/// A handover to 5GS is for an authenticated UE (#3746).
#[test]
fn a_ue_that_attaches_with_its_guti_is_handed_over_3746() {
    use crate::s1ap_build::radio_network_cause::{
        INTERACTION_WITH_OTHER_PROCEDURE, UNKNOWN_E_RAB_ID,
    };
    let _guard = crate::gtp_path::lock_s11();
    let attach = attach_request(&guti_identity(2, S_TMSI.0, S_TMSI.1), &[]);
    for is_protected in [false, true] {
        let ctx = test_ctx();
        let (first, older) = registered(&ctx);
        let connection = another_connection(&ctx, first);
        let nas_pdu = &match is_protected {
            true => protect_uplink(&older, 6, &attach),
            false => attach.clone(),
        };
        let uplink_nas = UplinkNas {
            enb_ue_id: connection,
            nas_pdu,
            s_tmsi: Some(S_TMSI),
        };
        nas_eps_handle_uplink(&ctx, uplink_nas);
        let handover = || refused_handover_to_5gs(&ctx, connection);
        assert_eq!(handover(), INTERACTION_WITH_OTHER_PROCEDURE);
        nas_eps_handle_uplink(
            &ctx,
            uplink(connection, &identity_response(&imsi_identity())),
        );
        assert_eq!(handover(), INTERACTION_WITH_OTHER_PROCEDURE);
        authenticate_ue(&ctx, connection);
        assert_eq!(handover(), UNKNOWN_E_RAB_ID);
    }

    // With a SERVICE REQUEST the UE goes on with its context.
    for (count, wrong, expected) in [
        (6, 0, UNKNOWN_E_RAB_ID),
        (6, 1, INTERACTION_WITH_OTHER_PROCEDURE),
        (5, 0, INTERACTION_WITH_OTHER_PROCEDURE),
    ] {
        let ctx = test_ctx();
        let (first, ue) = registered(&ctx);
        let connection = another_connection(&ctx, first);
        let mut nas_pdu = vec![0xc7, count];
        let mac = nas_security::nas_mac_calculate(
            ue.selected_int_algorithm,
            &ue.knas_int,
            u32::from(count),
            nas_security::NAS_SECURITY_BEARER,
            nas_security::NAS_SECURITY_UPLINK_DIRECTION,
            &nas_pdu,
        );
        nas_pdu.extend_from_slice(&[mac[2], mac[3] ^ wrong]);
        let uplink_nas = UplinkNas {
            enb_ue_id: connection,
            nas_pdu: &nas_pdu,
            s_tmsi: Some(S_TMSI),
        };
        nas_eps_handle_uplink(&ctx, uplink_nas);
        assert_eq!(refused_handover_to_5gs(&ctx, connection), expected);
    }
}
