//! When the NG-RAN node of a UE gets the UE-AMBR (#3501): with the first session of an NG
//! connection (TS 38.413 §8.2.1.2, §9.2.2.1), and when it changes after that.

use super::handler_tests::*;
use super::*;
use nextgcore_ngap_gen::generated as g;

const INITIAL_CONTEXT_SETUP: u8 = 14;
const SESSION_SETUP: u8 = 29;
const CONTEXT_MODIFICATION: u8 = 40;

const AMBR: (u64, u64) = (2_000_000, 1_000_000);
const TRANSFER: [u8; 2] = [0xAB, 0xCD];

/// The UE-AMBR in each INITIAL CONTEXT SETUP, PDU SESSION RESOURCE SETUP and UE CONTEXT
/// MODIFICATION REQUEST since the last call, by the procedure code.
fn told(server: &mut NgapServer) -> Vec<(u8, Option<(u64, u64)>)> {
    let ambr = |pdu: &[u8]| {
        let Ok(g::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(pdu) else {
            return None;
        };
        let rates = |v: g::UEAggregateMaximumBitRate| {
            let (dl, ul) = (
                v.ue_aggregate_maximum_bit_rate_dl,
                v.ue_aggregate_maximum_bit_rate_ul,
            );
            (dl.0, ul.0)
        };
        use g::InitialContextSetupRequestProtocolIEs_EntryValue as Context;
        use g::PDUSessionResourceSetupRequestProtocolIEs_EntryValue as Session;
        use g::UEContextModificationRequestProtocolIEs_EntryValue as Modification;
        let found = match m.value {
            g::InitiatingMessageValue::Id_InitialContextSetup(r) => {
                r.protocol_i_es.0.into_iter().find_map(|ie| match ie.value {
                    Context::Id_UEAggregateMaximumBitRate(v) => Some(rates(v)),
                    _ => None,
                })
            }
            g::InitiatingMessageValue::Id_PDUSessionResourceSetup(r) => {
                r.protocol_i_es.0.into_iter().find_map(|ie| match ie.value {
                    Session::Id_UEAggregateMaximumBitRate(v) => Some(rates(v)),
                    _ => None,
                })
            }
            g::InitiatingMessageValue::Id_UEContextModification(r) => {
                r.protocol_i_es.0.into_iter().find_map(|ie| match ie.value {
                    Modification::Id_UEAggregateMaximumBitRate(v) => Some(rates(v)),
                    _ => None,
                })
            }
            _ => return None,
        };
        Some((m.procedure_code.0, found))
    };
    let sent = take_sent_ngap(server);
    sent.iter().filter_map(|(_, pdu)| ambr(pdu)).collect()
}

fn set_ambr(server: &NgapServer, ue: u64, (downlink, uplink): (u64, u64)) {
    let ambr = crate::context::Bitrate { downlink, uplink };
    server
        .ue_auth_state
        .with_mut(ue, |s| s.amf_ue.ue_ambr = ambr);
}

/// A UE that is set up without a session.
fn connected(server: &mut NgapServer, ue: u64, ran: u32, supi: &str) {
    ue_ready_for_sessions(server, ue, ran);
    with_supi(server, ue, supi);
    set_ambr(server, ue, AMBR);
}

/// The user plane of two sessions is set up at once, each in a message of its own: the
/// first one has the UE-AMBR. A change goes to the node after that and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_session_of_a_connection_brings_the_ue_ambr_3501() {
    let (_smf, port, _) = activating_smf().await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (7_350_101u64, 61);
    connected(&mut server, ue, ran, "imsi-001010007350101");
    hold_session(&mut server, ue, 1, "ambr-3501-1", port);
    hold_session(&mut server, ue, 2, "ambr-3501-2", port);

    server.send_ue_ambr_modification(ue).await.expect("handled");
    assert_eq!(told(&mut server), [], "the node has none to replace");

    let request = ue_protect(&service_request(Some(0b110)), 0);
    server
        .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(ue, ran, &request))
        .await
        .expect("handled");
    settle_offloaded_sbi(&mut server).await;
    let setups = [(SESSION_SETUP, Some(AMBR)), (SESSION_SETUP, None)];
    assert_eq!(told(&mut server), setups);

    let changed = (9_000_000, 8_000_000);
    set_ambr(&server, ue, changed);
    server.send_ue_ambr_modification(ue).await.expect("sent");
    assert_eq!(told(&mut server), [(CONTEXT_MODIFICATION, Some(changed))]);
    forget_sessions(ue);
    server.forget_ue(ue);
}

/// Every message that sets a session up on a connection has the UE-AMBR when it is the
/// first, and not when it is the second. A UE without a UE-AMBR has no limit, and one past
/// the bound of the IE has the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the environment of the SMF
async fn each_way_to_set_a_session_up_brings_the_ue_ambr_3501() {
    use crate::ngap_asn1::{CxtReqSession, MAX_BIT_RATE, NO_UE_AMBR};
    let (_releasing, port, _) = releasing_smf().await;
    let _q = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _pages = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let (_smf, activating, _) = activating_smf().await;
    let mut server = capturing_ngap_server().await;
    let limits = [
        (AMBR, AMBR),
        ((0, 0), NO_UE_AMBR),
        ((MAX_BIT_RATE + 1, 5), (MAX_BIT_RATE, 5)),
    ];
    let ways = ["transfer", "activation", "update", "establishment"];
    let cases = limits.map(|l| (ways[0], l)).into_iter();
    let cases = cases.chain(ways[1..].iter().map(|way| (*way, limits[0])));
    for (n, (way, (held, wanted))) in cases.enumerate() {
        let (ue, ran) = (7_350_111 + n as u64, 62);
        let supi = format!("imsi-00101000{ue}");
        connected(&mut server, ue, ran, &supi);
        set_ambr(&server, ue, held);
        if way == "establishment" {
            establish_psi5_with_initial_request(&mut server, ue, ran).await;
            assert_eq!(told(&mut server), [(SESSION_SETUP, Some(wanted))], "{way}");
            server.forget_ue(ue);
            continue;
        }
        for (psi, wanted) in [(1, Some(wanted)), (2, None)] {
            hold_session(
                &mut server,
                ue,
                psi,
                &format!("ambr-{ue}-{psi}"),
                activating,
            );
            if way == "update" {
                let session = CxtReqSession {
                    pdu_session_id: psi,
                    s_nssai: crate::context::SNssai { sst: 1, sd: None },
                    transfer: TRANSFER.to_vec(),
                };
                assert!(
                    server
                        .send_setup_requests_carrying(ASSOC, ue, ran, &[session], None)
                        .await
                );
            } else {
                let n2 = (way == "transfer").then_some(&TRANSFER[..]);
                let answer = n1n2_transfer(&supi, psi, Some(("PDU_RES_SETUP_REQ", n2)), None);
                assert_eq!(answer.await.status, 200, "{way}");
                server.process_connected_downlinks().await;
                settle_offloaded_sbi(&mut server).await;
            }
            assert_eq!(told(&mut server), [(SESSION_SETUP, wanted)], "{way} {psi}");
        }
        forget_sessions(ue);
        server.forget_ue(ue);
    }
}

/// The node of a new connection has none.
#[test]
fn a_move_to_a_new_connection_leaves_it_behind_3501() {
    let pdu = service_request_initial_ue(vec![0x7E, 0x00, 0x4C]);
    let crate::ngap_asn1::NasTransportDecode::Proceed { message, .. } =
        crate::ngap_asn1::decode_initial_ue_message_asn1(&pdu)
    else {
        panic!("decodes");
    };
    let mut ue = idle_registered_ue(7_350_151);
    ue.gnb_has_ue_ambr = true;
    NgapServer::put_on_connection(&mut ue, ASSOC, 7_350_152, &message);
    assert!(!ue.gnb_has_ue_ambr);
}

/// A copy of the UE on another connection that is confirmed brings what its node has.
#[test]
fn a_confirmed_connection_says_what_its_node_has_3501() {
    for has in [true, false] {
        let mut live = UeNasContext::new(7_350_141, 63, ASSOC, false);
        live.gnb_has_ue_ambr = !has;
        let mut copy = live.clone();
        copy.gnb_has_ue_ambr = has;
        take_connection_and_security(&mut live, copy);
        assert_eq!(live.gnb_has_ue_ambr, has);
    }
}

/// A Service Request from CM-IDLE is a new connection: its INITIAL CONTEXT SETUP REQUEST
/// has the UE-AMBR when it sets up a session, and else the first session after it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_connection_gets_the_ue_ambr_again_3501() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, port, _) = activating_smf().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    seed_gnb_session(&server, ASSOC).await;
    for (n, uplink_data) in [true, false].into_iter().enumerate() {
        let (old, new) = (7_350_121 + n as u64, 7_350_131 + n as u64);
        let mut ue = idle_registered_ue(old);
        let slice = crate::context::SNssai {
            sst: SLICE.0,
            sd: SLICE.1,
        };
        ue.amf_ue.allowed_nssai = vec![slice];
        ue.gnb_has_ue_ambr = true; // the node of the last connection
        server.ue_auth_state.insert(old, ue);
        set_ambr(&server, old, AMBR);
        hold_session(&mut server, old, 5, &format!("ambr-{old}-5"), port);
        hold_session(&mut server, old, 6, &format!("ambr-{old}-6"), port);
        server.forced_amf_ue_ngap_id = Some(new);
        let tmsi = old as u32;
        let mut inner = vec![0x7E, 0x00, 0x4C, 0x10, 0x00, 0x07, 0xF4, 0x55, 0x6A];
        inner.extend(tmsi.to_be_bytes());
        if uplink_data {
            inner.extend([0x40, 0x02, 0x20, 0x00]);
        }
        inner.extend([0x50, 0x02, 0x60, 0x00]);
        let mut nas = protected_service_request([0; 4], tmsi);
        nas.extend([0x71, 0x00, inner.len() as u8]);
        nas.extend(&inner);
        server
            .handle_initial_ue_message(ASSOC, &service_request_initial_ue(nas))
            .await
            .expect("handled");
        if uplink_data {
            // The setup waits for the SMF.
            server.send_ue_ambr_modification(new).await.expect("held");
            assert_eq!(told(&mut server), []);
        }
        settle_offloaded_sbi(&mut server).await;
        let in_setup = uplink_data.then_some(AMBR);
        assert_eq!(told(&mut server), [(INITIAL_CONTEXT_SETUP, in_setup)]);

        let ran = server.ue_auth_state.get(new).expect("held").ran_ue_ngap_id;
        server
            .send_pdu_session_setup(ASSOC, new, ran, 6, None, Some(TRANSFER.to_vec()))
            .await
            .expect("sent");
        let after = (!uplink_data).then_some(AMBR);
        assert_eq!(told(&mut server), [(SESSION_SETUP, after)]);
        forget_sessions(new);
        server.forget_ue(new);
    }
}
