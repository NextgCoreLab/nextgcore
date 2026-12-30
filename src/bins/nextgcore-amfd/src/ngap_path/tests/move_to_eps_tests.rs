//! What the SMF is asked for when a UE moves to the EPS.

use super::handler_tests::*;
use super::handover_restriction_tests::retrieving_smf;
use super::*;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};

/// The SMF that has the SM context gives the PDN connection, also when another SMF would be
/// selected (#3405). That one is asked for a session without a record of its SMF only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_of_the_session_is_asked_3405() {
    const UE: u64 = 3_405_001;
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let asked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&asked);
    let (_selected, selected_at) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            sink.lock().unwrap().push(request.header.uri);
            async { SbiResponse::with_status(404) }
        })
        .await;
    let _env = SmfEnvGuard::acquire(selected_at.port()).await;
    crate::test_support::init_context();
    let (_serving, serving_port) = retrieving_smf().await;
    let mut server = test_ngap_server().await;

    let mut ue = crate::context::AmfUe::default();
    ue.id = UE;
    for (psi, smf_port) in [(1, Some(serving_port)), (2, None)] {
        let sm_ref = format!("ref-3405-{psi}");
        record_session(&mut server, UE, psi, &sm_ref, smf_port);
        ue.assigned_ebis.push(crate::context::AssignedEbi {
            revocation: None,
            ebi: 5 + psi,
            pdu_session_id: psi,
            arp: crate::context::EbiArp {
                priority_level: 8,
                preempt_cap: "NOT_PREEMPT".into(),
                preempt_vuln: "PREEMPTABLE".into(),
            },
        });
    }
    let n26 = crate::n26_path::N26Server::open(
        "127.0.0.1:0".parse().unwrap(),
        1,
        "127.0.0.1".parse().unwrap(),
    )
    .await;
    let (psis, given) = n26.expect("N26").retrieve_pdn_connections(&ue).await;
    assert_eq!((psis, given.len()), (vec![1], 1));
    let asked = asked.lock().unwrap();
    assert_eq!(
        *asked,
        ["/nsmf-pdusession/v1/sm-contexts/ref-3405-2/retrieve"]
    );
}

/// The TRACKING AREA UPDATE REQUEST of `eps_request_tests`, with the type octet of the Complete
/// Request Message, and K_ASME' of its COUNT 0x0106; both calculated by other programs.
#[rustfmt::skip]
const TAU: [u8; 25] = [
    1, 0x17, 0x42, 0x5f, 0x93, 0x01, 0x06,
    0x07, 0x48, 0x48,
    0x0b, 0xf6, 0x00, 0xf1, 0x10, 0x00, 0x02, 0x01, 0xc0, 0x35, 0x08, 0x52,
    0x6d, 0x01, 0x02,
];
#[rustfmt::skip]
const KASME: [u8; 32] = [
    0x79, 0x7d, 0x35, 0xd2, 0xeb, 0xac, 0xd1, 0xee, 0xe3, 0xa8, 0xcc, 0x23, 0x1c, 0xfd, 0xf2, 0x5e,
    0xa3, 0x56, 0x5d, 0xb3, 0xc9, 0x72, 0xa9, 0xa4, 0x6f, 0x6d, 0x77, 0xae, 0x1d, 0x24, 0x5b, 0xe0,
];

/// TS 33.501 §8.5.2: the context leaves the AMF only for a request that the UE protected with it,
/// also when the MME says that it validated the UE. K_ASME' and the uplink COUNT of the answer are
/// of that request, and the request is good once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_context_goes_to_the_mme_for_the_ues_own_request() {
    use nextgcore_gtp::v2 as gtp;
    const UE: u64 = 3_508_520;
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::test_support::init_context();
    let (_smf, smf_port) = retrieving_smf().await;
    let _env = SmfEnvGuard::acquire(smf_port).await;
    let mut server = test_ngap_server().await;
    record_session(&mut server, UE, 1, "ref-8520", Some(smf_port));
    // Without an EPS bearer, so it does not go to the EPS.
    record_session(&mut server, UE, 2, "ref-8520-2", Some(smf_port));

    let mut ue = crate::context::AmfUe::new(UE, 1);
    ue.supi = Some("imsi-001010000008520".into());
    ue.current_guti = crate::context::Guti5gs {
        // 001/01: the MNC has two digits.
        plmn_id: crate::context::PlmnId {
            mcc3: 1,
            mnc2: 1,
            mnc3: 0x0f,
            ..Default::default()
        },
        amf_region_id: 2,
        amf_set_id: 1,
        amf_pointer: 1,
        tmsi: 0x0035_0852,
    };
    ue.kamf = [0x5a; 32];
    ue.knas_int = nextgcore_crypt::kdf::nextgcore_kdf_nas_5gs(2, 2, &ue.kamf);
    ue.selected_int_algorithm = 2;
    ue.security_context_available = true;
    ue.nas_ksi = 4;
    ue.ul_count = 0x0105;
    ue.ul_count_established = true;
    ue.assigned_ebis.push(crate::context::AssignedEbi {
        revocation: None,
        ebi: 6,
        pdu_session_id: 1,
        arp: crate::context::EbiArp {
            priority_level: 8,
            preempt_cap: "NOT_PREEMPT".into(),
            preempt_vuln: "PREEMPTABLE".into(),
        },
    });
    let ctx = crate::context::amf_self();
    ctx.read().unwrap().amf_ue_publish(&ue, 1, 1);
    let count = || {
        let guard = ctx.read().unwrap();
        guard.amf_ue_with_mut(UE, |ue| ue.ul_count).unwrap()
    };
    let guti = nextgcore_nas::interworking::five_g_guti_to_eps_guti(
        &nextgcore_nas::fiveg::types::FiveGGuti {
            plmn_id: crate::gmm_build::to_nextgcore_plmn(&ue.current_guti.plmn_id),
            amf_region_id: 2,
            amf_set_id: 1,
            amf_pointer: 1,
            tmsi: 0x0035_0852,
        },
    );
    let mut guti_ie = bytes::BytesMut::new();
    guti.plmn_id.put_nas_octets(&mut guti_ie);
    guti_ie.extend_from_slice(&guti.mme_gid.to_be_bytes());
    guti_ie.extend_from_slice(&[guti.mme_code]);
    guti_ie.extend_from_slice(&guti.m_tmsi.to_be_bytes());

    let n26 = crate::n26_path::N26Server::open(
        "127.0.0.1:0".parse().unwrap(),
        1,
        "127.0.0.1".parse().unwrap(),
    )
    .await
    .expect("N26");
    let mme = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ask = |seq: u32, request: Option<&[u8]>| {
        let header = gtp::Gtp2Header::new(gtp::Gtp2MessageType::ContextRequest as u8, 0, seq);
        let mut msg = gtp::Gtp2Message::new(header);
        msg.add_ie(gtp::Gtp2Ie::from_slice(
            gtp::Gtp2IeType::Guti as u8,
            0,
            &guti_ie,
        ));
        if let Some(request) = request {
            let complete = gtp::Gtp2IeType::CompleteRequestMessage as u8;
            msg.add_ie(gtp::Gtp2Ie::from_slice(complete, 0, request));
        }
        // MSV: "the new MME has successfully authenticated the UE" (TS 29.274 §8.12).
        let indication = gtp::Gtp2IeType::Indication as u8;
        msg.add_ie(gtp::Gtp2Ie::from_slice(indication, 0, &[0, 0, 1]));
        let (mme, n26) = (&mme, &n26);
        async move {
            mme.send_to(&msg.encode(), n26.local_addr()).await.unwrap();
            let mut buf = [0u8; 2048];
            let len = tokio::time::timeout(Duration::from_secs(10), mme.recv(&mut buf))
                .await
                .expect("a Context Response")
                .unwrap();
            let answer = bytes::Bytes::copy_from_slice(&buf[..len]);
            gtp::Gtp2Message::decode(&mut answer.clone()).unwrap()
        }
    };
    let cause = |msg: &gtp::Gtp2Message| {
        msg.get_ie(gtp::Gtp2IeType::Cause as u8, 0)
            .map(|ie| ie.value[0])
    };
    let mut other_key = TAU;
    other_key[9] = 0x38;
    let mut wrong_mac = TAU;
    wrong_mac[2] ^= 1;
    let plain = [&TAU[..1], &TAU[7..]].concat();
    let refusals = [None, Some(&plain[..]), Some(&other_key), Some(&wrong_mac)];
    for (seq, request) in (1..).zip(refusals) {
        let answer = ask(seq, request).await;
        assert_eq!(cause(&answer), Some(92), "User authentication failed");
        assert_eq!(answer.ies.len(), 1, "nothing but the cause");
        assert_eq!(count(), 0x0105);
    }

    let answer = ask(10, Some(&TAU)).await;
    assert_eq!(cause(&answer), Some(16));
    let mm = answer
        .get_ie(gtp::Gtp2IeType::MmContext as u8, 0)
        .expect("the MM Context");
    let mm = gtp::Gtp2MmContextIe::decode(&mm.value).unwrap();
    assert_eq!((mm.kasme, mm.nas_uplink_count), (KASME, 0x0106));
    assert_eq!((mm.ksi_asme, mm.used_nas_integrity_algorithm), (4, 2));
    assert_eq!(count(), 0x0106);

    // The MME takes the UE: the message goes to the TEID that the answer gave. Session 1 is in the
    // EPS then (#3746).
    let is_now = |psi: u8| {
        let ctx = ctx.read().unwrap();
        ctx.sess_find_by_psi(UE, psi).unwrap().eps_move
    };
    assert_eq!((is_now(1), is_now(2)), (EpsMove::Offered, EpsMove::No));
    let fteid = answer.get_ie(gtp::Gtp2IeType::FTeid as u8, 0).unwrap();
    let teid = gtp::Gtp2FTeidIe::decode(&fteid.value).unwrap().teid;
    let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let acknowledge_from = |mme: &tokio::net::UdpSocket, teid: u32, cause: u8| {
        let kind = gtp::Gtp2MessageType::ContextAcknowledge as u8;
        let mut msg = gtp::Gtp2Message::new(gtp::Gtp2Header::new(kind, teid, 10));
        msg.add_ie(gtp::Gtp2Ie::from_slice(
            gtp::Gtp2IeType::Cause as u8,
            0,
            &[cause, 0],
        ));
        mme.try_send_to(&msg.encode(), n26.local_addr()).unwrap();
    };
    let acknowledge = |teid: u32, cause: u8| acknowledge_from(&mme, teid, cause);
    const DATA_FORWARDING_NOT_SUPPORTED: u8 = 78;
    acknowledge(teid, DATA_FORWARDING_NOT_SUPPORTED);
    acknowledge(teid + 1, 16);
    // Not the answer of the one that was given the context (#3837).
    stranger.writable().await.unwrap();
    acknowledge_from(&stranger, teid, 16);
    // All are handled when the next request is answered.
    let echo = gtp::Gtp2Header::new(gtp::Gtp2MessageType::EchoRequest as u8, 0, 12);
    let echo = gtp::Gtp2Message::new(echo).encode();
    let handled = || async {
        mme.send_to(&echo, n26.local_addr()).await.unwrap();
        let mut buf = [0u8; 64];
        let answer = tokio::time::timeout(Duration::from_secs(10), mme.recv(&mut buf));
        answer.await.expect("an Echo Response").unwrap();
    };
    handled().await;
    assert_eq!(is_now(1), EpsMove::Offered);
    acknowledge(teid, 16);
    for _ in 0..200 {
        if is_now(1) == EpsMove::Moved {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!((is_now(1), is_now(2)), (EpsMove::Moved, EpsMove::No));

    let again = ask(11, Some(&TAU)).await;
    assert_eq!((cause(&again), again.ies.len()), (Some(92), 1));
    assert_eq!(count(), 0x0106);
}

/// What the UE does after the MME was given its session 1.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Then {
    /// It is not heard any more, and the MME has not said that it has it.
    NotTaken,
    /// It is in the EPS, and not heard here any more.
    Gone,
    /// It registers anew, on another connection.
    RegistersAnew,
    /// It is back with one of these, and then not heard any more.
    ServiceRequest,
    Update,
    /// It is back, and de-registers.
    Deregisters,
}

/// The AMF releases a session at the SMF when the UE's registration ends, but not one that is in
/// the EPS: that would end the PDN connection. When the UE is back it is this AMF's again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_in_the_eps_is_not_released_3746() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = crate::test_support::SMF_ENV_LOCK.lock().await;
    let _ausf = crate::test_support::AUSF_ENV_LOCK.lock().await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    crate::test_support::init_context();
    let _guami = ServeFixtureGuami::install();
    let (_smf, port, calls) = activating_smf().await;
    let mut server = capturing_ngap_server().await;
    let both = vec!["ref-3746-1", "ref-3746-2"];
    let one = vec!["ref-3746-2"];
    for (index, (then, expected)) in (0..).zip([
        (Then::NotTaken, both.clone()),
        (Then::Gone, one.clone()),
        (Then::RegistersAnew, one),
        (Then::ServiceRequest, both.clone()),
        (Then::Update, both.clone()),
        (Then::Deregisters, both),
    ]) {
        let old = 3_746_001 + 10 * index;
        let new = old + 1;
        let tmsi = old as u32;
        let supi = format!("imsi-00101{old:010}");
        let mut ue = idle_ue_for_update(old, tmsi);
        ue.amf_ue.supi = Some(supi.clone());
        let keys = ue.amf_ue.clone();
        server.ue_auth_state.insert(old, ue);
        hold_session(&mut server, old, 1, "ref-3746-1", port);
        hold_session(&mut server, old, 2, "ref-3746-2", port);
        crate::n26_moved::offer(old, &[1]);
        if then != Then::NotTaken {
            crate::n26_moved::has_moved(old, None);
        }
        calls.lock().unwrap().clear();

        server.forced_amf_ue_ngap_id = Some(new);
        // Both sessions are active at the UE.
        let status = [0x50, 0x02, 0b110, 0x00];
        let back = match then {
            Then::NotTaken | Then::Gone | Then::RegistersAnew => None,
            Then::ServiceRequest => {
                let request = super::protected_service_request([0; 4], tmsi)[7..].to_vec();
                let request = [&request[..], &status].concat();
                let protected = security_header::INTEGRITY_PROTECTED;
                Some(super::integrity_failure_tests::protect_uplink(
                    &keys, &request, protected, 5,
                ))
            }
            Then::Update => {
                let update = crate::gmm_build::registration_type::MOBILITY_UPDATING;
                let cleartext = super::guti_registration_request(update, tmsi);
                let full = [&cleartext[..], &status].concat();
                Some(super::protected_initial_registration(
                    &keys, &cleartext, &full, 5,
                ))
            }
            Then::Deregisters => Some(protected_idle_deregistration(&keys, tmsi, true, 5)),
        };
        if let Some(nas) = back {
            let message = super::service_request_initial_ue(nas);
            let handled = server.handle_initial_ue_message(ASSOC, &message).await;
            handled.expect("handled");
            drive_sbi(&mut server).await;
        }
        let released = || {
            let calls = calls.lock().unwrap();
            let refs = calls.iter().filter_map(|(uri, _)| {
                let uri = uri.strip_suffix("/release")?;
                Some(uri.rsplit('/').next()?.to_string())
            });
            let mut refs: Vec<String> = refs.collect();
            refs.sort();
            refs
        };
        match then {
            Then::NotTaken | Then::Gone => server.implicit_deregistration(old).await,
            Then::RegistersAnew => {
                (server.supersede_earlier_registration(ASSOC, new, 1, &supi)).await
            }
            Then::ServiceRequest | Then::Update => {
                assert!(server.ue_auth_state.contains(new), "{then:?}: it is back");
                assert!(released().is_empty(), "{then:?}");
                if then == Then::Update {
                    // The registration ends well, after another authentication.
                    let accept = server.send_registration_accept(ASSOC, new, 1).await;
                    accept.expect("accepted");
                }
                server.implicit_deregistration(new).await;
            }
            Then::Deregisters => {}
        }
        server.sbi_offload.settle().await;
        assert_eq!(released(), expected, "{then:?}");
        assert!(!server.ue_auth_state.contains(old) && !server.ue_auth_state.contains(new));
        take_sent_ngap(&mut server);
    }

    // A session that is established anew under the same ID is not the one in the EPS.
    let ue = 3_746_901;
    hold_session(&mut server, ue, 1, "ref-3746-1", port);
    crate::n26_moved::offer(ue, &[1]);
    crate::n26_moved::has_moved(ue, None);
    record_amf_session(ue, 1, "ref-3746-anew", 1, None, None);
    let ctx = crate::context::amf_self();
    let session = ctx.read().unwrap().sess_find_by_psi(ue, 1).unwrap();
    assert_eq!(session.eps_move, EpsMove::No);
    server.forget_ue(ue);
}

/// How this AMF ends the sessions of a UE that it has no use for any more.
#[derive(Debug, Clone, Copy)]
enum Ends {
    /// The procedure that the UE came back with is aborted.
    Abort,
    /// The UDM ends the sessions, as the subscription does not allow them any more.
    Subscription,
    /// The gNB releases the connection before the UE is registered again.
    AnRelease,
    /// The gNB resets the connection in a de-registration by the network.
    Reset,
}

/// None of these ends a session that is in the EPS, and each ends the other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_end_releases_a_session_in_the_eps_3746() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::test_support::init_context();
    let (_smf, port, calls) = activating_smf().await;
    let mut server = capturing_ngap_server().await;
    let ends = [
        Ends::Abort,
        Ends::Subscription,
        Ends::AnRelease,
        Ends::Reset,
    ];
    for (index, end) in (0..).zip(ends) {
        let ue = 3_746_801 + index;
        let ran = 60 + index as u32;
        secured_registered_ue(&mut server, ue, ran);
        hold_session(&mut server, ue, 1, "ref-3746-moved", port);
        hold_session(&mut server, ue, 2, "ref-3746-here", port);
        crate::n26_moved::offer(ue, &[1]);
        crate::n26_moved::has_moved(ue, None);
        calls.lock().unwrap().clear();
        match end {
            Ends::Abort => server.offload_release_held_sessions(ue),
            Ends::Subscription => server.release_sessions_by_subscription(ue),
            Ends::AnRelease => {
                server.ue_auth_state.with_mut(ue, |s| s.registered = false);
                use crate::ngap_types as t;
                let request =
                    crate::gnb_pdus::ue_context_release_request(&t::UeContextReleaseRequest {
                        amf_ue_ngap_id: ue,
                        ran_ue_ngap_id: ran,
                        cause: t::Cause::RadioNetwork(t::CauseRadioNetwork::UserInactivity),
                    });
                let handled = server.handle_ue_context_release(ASSOC, &request).await;
                handled.expect("handled");
            }
            Ends::Reset => {
                server.ue_auth_state.with_mut(ue, |s| {
                    s.retx = Some(NasRetx {
                        timer: NasProcTimer::T3522,
                        deadline: Instant::now() + Duration::from_secs(60),
                        retries: 0,
                        ngap_pdu: vec![0x00],
                        nas: RetxNas::Plain,
                    });
                });
                let (_, work) = server.release_ng_connections(vec![ue]).await;
                assert!(!server.ue_auth_state.contains(ue), "it is de-registered");
                for call in work {
                    server.offload_ng_reset_smf_call(call);
                }
            }
        }
        server.sbi_offload.settle().await;
        let asked: Vec<String> = {
            let calls = calls.lock().unwrap();
            calls.iter().map(|(uri, _)| uri.clone()).collect()
        };
        assert_eq!(asked.len(), 1, "{end:?}: {asked:?}");
        assert!(asked[0].contains("/ref-3746-here/"), "{end:?}: {asked:?}");
        server.forget_ue(ue);
        take_sent_ngap(&mut server);
    }
}
