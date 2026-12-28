//! The NG interface itself: nothing before NG Setup (#2678), what the gNBs are told about
//! overload (#2680) and about the end of the AMF (#2685), and SON Configuration Transfers
//! from one gNB to another (#2686).

use super::association_loss_tests::{server_from, turn, Gnb};
use super::*;
use nextgcore_ngap_gen::generated as g;

/// A new association on which nothing has come yet.
pub(super) async fn associated(server: &NgapServer, association_id: u64) {
    let addr = "127.0.0.1:38412".parse().expect("address");
    let new = server.handle_new_association(association_id, addr);
    new.await.expect("session");
}

/// The gNB `gnb_id` of PLMN 001-01 on a new association, set up.
async fn set_up(server: &NgapServer, association_id: u64, gnb_id: u32, gnb_id_len: u8) {
    associated(server, association_id).await;
    let mut sessions = server.sessions.write().await;
    let gnb = &mut sessions.get_mut(&association_id).expect("session").gnb;
    gnb.gnb_id = gnb_id;
    gnb.gnb_id_len = gnb_id_len;
    gnb.gnb_id_presence = true;
    gnb.plmn_id = PlmnId::new("001", "01");
    gnb.state.ng_setup_success = true;
}

pub(super) async fn receive(server: &mut NgapServer, association_id: u64, pdu: &[u8]) {
    let handled = server.handle_data_received(association_id, pdu);
    handled.await.expect("handled");
}

fn not_compatible() -> g::Cause {
    g::Cause::Protocol(g::CauseProtocol(
        g::CauseProtocol::MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE,
    ))
}

/// The cause of the ERROR INDICATION `pdu`.
fn error_cause(pdu: &[u8]) -> Option<g::Cause> {
    let g::NGAP_PDU::InitiatingMessage(m) = nextgcore_ngap_gen::decode(pdu).ok()? else {
        return None;
    };
    let g::InitiatingMessageValue::Id_ErrorIndication(indication) = m.value else {
        return None;
    };
    let ies = indication.protocol_i_es.0.into_iter();
    ies.map(|ie| ie.value).find_map(|v| match v {
        g::ErrorIndicationProtocolIEs_EntryValue::Id_Cause(cause) => Some(cause),
        _ => None,
    })
}

/// An NG SETUP REQUEST of gNB 1 of PLMN 999-70 for the tracking area `tac`.
pub(super) fn setup_request(tac: u8) -> Vec<u8> {
    let mut ies = ngap_asn1::tests::baseline_request_ies();
    ies.supported_ta_list[0].tac = [0, 0, tac];
    crate::gnb_pdus::ng_setup_request(&ies)
}

/// Before NG Setup and after a refused one no message of a UE is processed, and each gets its
/// answer. After the NG Setup that succeeds they are.
// CONTEXT_GUARD serialises the tests of the global context, across the awaits on purpose.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_processed_before_ng_setup_2678() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    serve_tai_999_70_tac_1();
    let mut server = capturing_ngap_server().await;
    let id = 26_781;
    associated(&server, id).await;
    let on_it = |server: &NgapServer| {
        let on_it = server
            .ue_auth_state
            .ids_matching(|s| s.association_id == id);
        on_it.len()
    };
    let nas = sample_registration_request();
    let initial = super::integrity_failure_tests::initial_ue_message(5, nas);
    let plmn = PlmnId::new("001", "01");
    for refused in [false, true] {
        if refused {
            receive(&mut server, id, &setup_request(99)).await;
            let sent = take_sent_ngap(&mut server);
            assert_eq!(sent[0].1[..2], [0x40, 21], "NG SETUP FAILURE");
            let sessions = server.sessions.read().await;
            let gnb = &sessions[&id].gnb;
            assert!(!gnb.state.ng_setup_success);
            assert!(!gnb.gnb_id_presence && gnb.gnb_id == 0, "no identity");
            assert_eq!(gnb.plmn_id, PlmnId::default());
        }
        receive(&mut server, id, &initial).await;
        assert_eq!(on_it(&server), 0, "no UE context");
        settle_offloaded_sbi(&mut server).await;
        assert_eq!(server.contextless_ue_ids.len(), 0);
        let sent = take_sent_ngap(&mut server);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(error_cause(&sent[0].1), Some(not_compatible()));

        // The procedures with a message for it answer with that.
        receive(
            &mut server,
            id,
            &handover_required_pdu_to(7, 5, &plmn, 1, 32),
        )
        .await;
        let sent = take_sent_ngap(&mut server);
        let failure = nextgcore_ngap_gen::decode(&sent[0].1).expect("decodes");
        let g::NGAP_PDU::UnsuccessfulOutcome(o) = failure else {
            panic!("HANDOVER PREPARATION FAILURE");
        };
        let g::UnsuccessfulOutcomeValue::Id_HandoverPreparation(failure) = o.value else {
            panic!("HANDOVER PREPARATION FAILURE");
        };
        assert!(failure.protocol_i_es.0.iter().any(|ie| matches!(
            &ie.value,
            g::HandoverPreparationFailureProtocolIEs_EntryValue::Id_Cause(c)
                if *c == not_compatible()
        )));
        receive(&mut server, id, &path_switch_request_pdu(7, 5, &[1])).await;
        let sent = take_sent_ngap(&mut server);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1[..2], [0x40, 25], "PATH SWITCH REQUEST FAILURE");

        // A response and an ERROR INDICATION are not answered.
        receive(&mut server, id, &[0x20, 41, 0x00, 0x00]).await;
        let cause = not_compatible();
        let error = ngap_asn1::build_error_indication_generated(None, None, cause);
        receive(&mut server, id, &error.expect("encodes")).await;
        assert_eq!(take_sent_ngap(&mut server), vec![]);
    }

    {
        let mut sessions = server.sessions.write().await;
        let gnb = &mut sessions.get_mut(&id).expect("session").gnb;
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let ngap_asn1::NgSetupRequestDecode::Proceed { request, .. } =
            ngap_asn1::decode_ng_setup_request_asn1(&setup_request(1))
        else {
            panic!("decodes");
        };
        ngap_handler::handle_ng_setup_request(gnb, &ctx, &request);
        assert_eq!((gnb.gnb_id, gnb.gnb_id_len), (1, 32));
    }
    receive(&mut server, id, &initial).await;
    settle_offloaded_sbi(&mut server).await;
    let sent = take_sent_ngap(&mut server);
    let nas = sent.iter().any(|(_, pdu)| {
        let sent = super::handler_tests::decode_sent(pdu);
        matches!(sent, super::handler_tests::Sent::DownlinkNas { .. })
    });
    assert!(nas, "after NG Setup the UE gets an answer: {sent:?}");
}

/// A repeated NG Setup that is refused leaves the gNB as its last accepted one made it.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_repetition_keeps_the_first_ng_setup_2678() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    serve_tai_999_70_tac_1();
    let mut server = capturing_ngap_server().await;
    let id = 26_782;
    set_up(&server, id, 0x77, 24).await;
    receive(&mut server, id, &setup_request(99)).await;
    let sessions = server.sessions.read().await;
    let gnb = &sessions[&id].gnb;
    assert_eq!((gnb.gnb_id, gnb.gnb_id_len), (0x77, 24));
    assert_eq!(gnb.plmn_id, PlmnId::new("001", "01"));
}

/// Only a gNB that is set up is a target, whatever its session holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gnb_that_is_not_set_up_is_no_target_2678() {
    let server = capturing_ngap_server().await;
    let id = 26_783;
    set_up(&server, id, 0x2678, 24).await;
    let plmn = PlmnId::new("001", "01");
    server
        .sessions
        .write()
        .await
        .get_mut(&id)
        .unwrap()
        .gnb
        .supported_ta_list = vec![crate::context::SupportedTa {
        tac: 0x2678,
        num_of_bplmn_list: 1,
        bplmn_list: vec![crate::context::BplmnEntry {
            plmn_id: plmn.clone(),
            num_of_s_nssai: 0,
            s_nssai: vec![],
            slice_groups: vec![],
        }],
    }];
    let bytes = handover_required_pdu_to(1, 1, &plmn, 0x2678, 24);
    let ngap_asn1::NasTransportDecode::Proceed { message, .. } =
        ngap_asn1::decode_handover_required_asn1(&bytes)
    else {
        panic!("decodes");
    };
    let from_eps = crate::n26_eps_to_5gs::TargetGnb {
        plmn_bcd: plmn.to_nas_octets(),
        gnb_id: 0x2678,
        gnb_id_len: 24,
        tac: 0x2678,
    };
    for (set_up, found) in [(true, Some(id)), (false, None)] {
        let mut sessions = server.sessions.write().await;
        sessions.get_mut(&id).unwrap().gnb.state.ng_setup_success = set_up;
        assert_eq!(eps_handover_target_association(&sessions, &from_eps), found);
        drop(sessions);
        let target = server.find_association_for_target(&message.target_id).await;
        assert_eq!(target, found);
        let area = [(plmn.clone(), 0x2678)];
        let paged = server.paging_target_associations(&area);
        assert_eq!(paged.await, Vec::from_iter(found));
    }
}

fn overload_messages(server: &mut NgapServer) -> Vec<(u64, u8)> {
    let sent = take_sent_ngap(server).into_iter();
    sent.map(|(association_id, pdu)| (association_id, pdu[1]))
        .collect()
}

/// The first of three sends fails: the other two gNBs are told, and the first one a second
/// later. The same for the end of the overload. An association that is not set up is not told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_gnb_is_told_about_overload_2680() {
    let (start, stop) = (g::ID_OVERLOAD_START, g::ID_OVERLOAD_STOP);
    let mut server = capturing_ngap_server().await;
    let gnbs = [26_801, 26_802, 26_803];
    for (n, id) in gnbs.into_iter().enumerate() {
        set_up(&server, id, n as u32 + 1, 24).await;
    }
    associated(&server, 26_804).await;
    let mut now = Instant::now();
    server.clock_override = Some(now);
    server.tell_overload(false).await;
    assert_eq!(overload_messages(&mut server), vec![], "nothing to end");
    for (overloaded, message) in [(true, start), (false, stop)] {
        server.fail_next_sends = 1;
        server.tell_overload(overloaded).await;
        let others = vec![(gnbs[1], message), (gnbs[2], message)];
        assert_eq!(overload_messages(&mut server), others);
        server.tell_overload(overloaded).await;
        assert_eq!(overload_messages(&mut server), vec![], "not at once");
        now += Duration::from_secs(1);
        server.clock_override = Some(now);
        server.tell_overload(overloaded).await;
        assert_eq!(overload_messages(&mut server), vec![(gnbs[0], message)]);
        server.tell_overload(overloaded).await;
        assert_eq!(overload_messages(&mut server), vec![], "once");
    }
}

/// NG Setup clears the overload state at the gNB, so during an overload OVERLOAD START follows
/// each NG SETUP RESPONSE.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ng_setup_during_overload_is_followed_by_overload_start_2680() {
    let _congestion = crate::congestion::congestion_test_guard().await;
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    serve_tai_999_70_tac_1();
    let _guamis = TwoGuamis::serve();
    let _plmn = OnePlmn::support();
    let mut server = capturing_ngap_server().await;
    let id = 26_805;
    associated(&server, id).await;
    crate::congestion::set_forced(true);
    server.sync_ngap_overload().await;
    assert_eq!(overload_messages(&mut server), vec![], "not set up yet");
    for _ in 0..2 {
        receive(&mut server, id, &setup_request(1)).await;
        server.sync_ngap_overload().await;
        let sent = take_sent_ngap(&mut server);
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0].1[..2], [0x20, 21], "NG SETUP RESPONSE");
        assert_eq!(sent[1].1[..2], [0x00, g::ID_OVERLOAD_START]);
        server.sync_ngap_overload().await;
        assert_eq!(overload_messages(&mut server), vec![]);
    }
    crate::congestion::set_forced(false);
}

/// PLMN 999-70 with one slice in the global context, until it is dropped.
pub(super) struct OnePlmn(Vec<crate::context::PlmnSupport>, usize);

impl OnePlmn {
    pub(super) fn support() -> Self {
        let ctx = crate::context::amf_self();
        let mut c = ctx.write().unwrap_or_else(|e| e.into_inner());
        let one = vec![crate::context::PlmnSupport {
            plmn_id: PlmnId::new("999", "70"),
            num_of_s_nssai: 1,
            s_nssai: vec![crate::context::SNssai { sst: 1, sd: None }],
        }];
        let saved = Self(
            std::mem::replace(&mut c.plmn_support, one),
            c.num_of_plmn_support,
        );
        c.num_of_plmn_support = 1;
        saved
    }
}

impl Drop for OnePlmn {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        let mut c = ctx.write().unwrap_or_else(|e| e.into_inner());
        c.plmn_support = std::mem::take(&mut self.0);
        c.num_of_plmn_support = self.1;
    }
}

/// Two GUAMIs in the global context, until it is dropped.
pub(super) struct TwoGuamis(Vec<crate::context::Guami>, usize);

impl TwoGuamis {
    pub(super) fn serve() -> Self {
        let ctx = crate::context::amf_self();
        let mut c = ctx.write().unwrap_or_else(|e| e.into_inner());
        let guami = |region, set, pointer| crate::context::Guami {
            plmn_id: PlmnId::new("001", "01"),
            amf_id: crate::context::AmfId {
                region,
                set,
                pointer,
            },
        };
        let two = vec![guami(2, 0x155, 0x2A), guami(3, 1, 1)];
        let saved = Self(
            std::mem::replace(&mut c.served_guami, two),
            c.num_of_served_guami,
        );
        c.num_of_served_guami = 2;
        saved
    }
}

impl Drop for TwoGuamis {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        let mut c = ctx.write().unwrap_or_else(|e| e.into_inner());
        c.served_guami = std::mem::take(&mut self.0);
        c.num_of_served_guami = self.1;
    }
}

/// The (region, set, pointer) and backup of each GUAMI in an AMF STATUS INDICATION.
fn unavailable(pdu: &[u8]) -> Vec<((u64, u64, u64), Option<String>)> {
    let Ok(g::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(pdu) else {
        panic!("decodes");
    };
    let g::InitiatingMessageValue::Id_AMFStatusIndication(indication) = m.value else {
        panic!("AMF STATUS INDICATION");
    };
    let mut ies = indication.protocol_i_es.0;
    let g::AMFStatusIndicationProtocolIEs_EntryValue::Id_UnavailableGUAMIList(list) =
        ies.remove(0).value;
    let items = list.0.into_iter();
    items
        .map(|item| {
            assert_eq!(item.guami.plmn_identity.0, [0x00, 0xF1, 0x10]);
            let bits = |b: &bitvec::vec::BitVec<u8, bitvec::order::Msb0>| {
                b.iter().fold(0, |v, bit| (v << 1) | u64::from(*bit))
            };
            let id = (
                bits(&item.guami.amf_region_id.0),
                bits(&item.guami.amf_set_id.0),
                bits(&item.guami.amf_pointer.0),
            );
            (id, item.backup_amf_name.map(|n| n.0))
        })
        .collect()
}

/// On an orderly stop a gNB gets the AMF STATUS INDICATION before the SHUTDOWN, and one that
/// takes nothing any more holds the stop up only for the configured time.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_gnbs_learn_that_the_amf_stops_2685() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _guamis = TwoGuamis::serve();
    let first = 26_850;
    let mut server = server_from(first).await;
    let started = Instant::now();
    server
        .announce_removal(None, Duration::from_millis(400))
        .await;
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "without a gNB there is nothing to wait for"
    );
    let mut gnbs = Vec::new();
    for id in [first, first + 1] {
        let mut gnb = Gnb::start(server.local_addr()).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        while gnb.association.is_handshaking() || !server.sessions.read().await.contains_key(&id) {
            assert!(Instant::now() < deadline, "connected within 5 s");
            gnb.pump().await;
            turn(&mut server).await;
        }
        let mut sessions = server.sessions.write().await;
        let session = sessions.get_mut(&id).expect("session");
        session.gnb.state.ng_setup_success = true;
        drop(sessions);
        gnbs.push(gnb);
    }
    // The second one is gone without a word.
    let _gone = gnbs.pop();
    let mut gnb = gnbs.pop().expect("the first");

    let stop = async {
        let started = Instant::now();
        let wait = Duration::from_millis(400);
        server.announce_removal(Some("amf-b"), wait).await;
        let took = started.elapsed();
        assert!(took >= wait, "the gNBs have the time: {took:?}");
        assert!(took < Duration::from_secs(2), "and no more: {took:?}");
        server.transport.shutdown(Duration::from_secs(1)).await;
    };
    let read = async {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got = Vec::new();
        while got.is_empty() || !gnb.association.is_closed() {
            assert!(Instant::now() < deadline, "the message, then the end");
            gnb.pump().await;
            while gnb.association.accept_stream().is_some() {}
            if let Ok(mut stream) = gnb.association.stream(0) {
                while let Ok(Some(chunks)) = stream.read() {
                    let mut buf = vec![0; chunks.len()];
                    chunks.read(&mut buf).expect("read");
                    got.push(buf);
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        got
    };
    let ((), got) = tokio::join!(stop, read);
    assert_eq!(got.len(), 1);
    let backup = Some("amf-b".to_string());
    assert_eq!(
        unavailable(&got[0]),
        vec![
            ((2, 0x155, 0x2A), backup.clone()),
            ((3, 1, 1), backup.clone())
        ]
    );
}

/// A registration update that comes just before the end of the wait, and whose UE context its
/// handler has out of the store while it sends: with `limit` it is finished, and the UE is
/// still there. If it is given up, the UE context that was stored before is not deleted.
/// Returns whether the UE is in the store of the AMF, whether its record is stored, and
/// how many messages went out.
async fn stop_during_an_update(ue: u64, limit: Duration) -> (bool, bool, usize) {
    use super::handler_tests as h;
    use crate::ngap_path::ue_context_store::{MemoryBackend, UeContextBackend};
    let _pcf = crate::test_support::SMF_ENV_LOCK.lock().await;
    let (_smf, port, _calls) = h::activating_smf().await;
    let mut server = capturing_ngap_server().await;
    let backend = Arc::new(MemoryBackend::default());
    server.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    let supi = format!("imsi-00101{ue:010}");
    h::registered_ue_with_guti(&mut server, ue, 105);
    server
        .ue_auth_state
        .with_mut(ue, |s| s.amf_ue.supi = Some(supi.clone()));
    h::hold_session(&mut server, ue, 1, "stop-1", port);
    h::hold_session(&mut server, ue, 2, "stop-2", port);
    server.mark_up_active(ue, 2);
    set_up(&server, h::ASSOC, 1, 22).await;
    server.flush_ue_contexts(Duration::from_secs(2)).await;
    assert!(backend.get(&supi).is_some(), "stored while registered");

    // PSI 2 is inactive at the UE, so the gNB is told to release it before the Accept.
    let update = h::update_registration_request(
        crate::gmm_build::registration_type::MOBILITY_UPDATING,
        None,
        Some(1 << 1),
    );
    let update = h::uplink_nas_transport(ue, 105, &h::ue_protect(&update, 0));
    // This one would be answered with an ERROR INDICATION, but its turn comes too late.
    let of_no_ue = h::uplink_nas_transport(ue + 50, 106, &h::service_request(None));
    let (events, rx) = mpsc::unbounded_channel();
    server.server_event_rx = rx;
    for data in [update, of_no_ue] {
        let event = ServerEvent::DataReceived {
            association_id: h::ASSOC,
            message: nextgcore_sctp::ReceivedMessage {
                stream_id: 1,
                data: data.into(),
                ppid: 60,
            },
        };
        events.send(event).expect("queued");
    }
    server.send_takes = Duration::from_millis(500);
    server
        .serve_until(Instant::now() + Duration::from_millis(200), limit)
        .await;
    server.send_takes = Duration::ZERO;
    let sent = take_sent_ngap(&mut server).len();
    let held = server.ue_auth_state.get(ue).is_some();
    server.flush_ue_contexts(Duration::from_secs(2)).await;
    let stored = backend.get(&supi).is_some();
    server.forget_ue(ue);
    (held, stored, sent)
}

#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_message_in_hand_is_finished_when_the_amf_stops() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let finished = stop_during_an_update(26_850_001, Duration::from_secs(20)).await;
    assert_eq!(
        finished,
        (true, true, 2),
        "there, stored, and answered: the release at the gNB and the Accept"
    );
}

#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_given_up_when_the_amf_stops_deletes_no_ue() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let given_up = stop_during_an_update(26_850_002, Duration::from_millis(100)).await;
    assert_eq!(
        given_up,
        (false, true, 0),
        "out of the AMF, but still stored"
    );
}

fn tai() -> g::TAI {
    g::TAI {
        plmn_identity: g::PLMNIdentity(vec![0x00, 0xF1, 0x10]),
        tac: g::TAC(vec![0, 0, 1]),
        ie_extensions: None,
    }
}

fn bits(value: u64, n: usize) -> bitvec::vec::BitVec<u8, bitvec::order::Msb0> {
    (0..n).rev().map(|i| (value >> i) & 1 == 1).collect()
}

/// A SON Configuration Transfer to the gNB `to` (24 bits), or to the one of the NR cell `nci`,
/// with a member extension of a later release at its end.
fn son_transfer(to: u32, nci: Option<u64>) -> Vec<u8> {
    let gnb = |id: u32| {
        g::GlobalRANNodeID::GlobalGNB_ID(g::GlobalGNB_ID {
            plmn_identity: g::PLMNIdentity(vec![0x00, 0xF1, 0x10]),
            gnb_id: g::GNB_ID::GNB_ID(g::GNB_ID_gNB_ID(bits(u64::from(id), 24))),
            ie_extensions: None,
        })
    };
    let cell = nci.map(|nci| {
        use g::TargetRANNodeID_SONIE_Extensions_EntryExtensionValue::Id_NR_CGI;
        g::TargetRANNodeID_SONIE_Extensions(vec![g::TargetRANNodeID_SONIE_Extensions_Entry {
            id: g::ProtocolExtensionID(g::ID_NR_CGI),
            criticality: g::Criticality(g::Criticality::IGNORE),
            extension_value: Id_NR_CGI(g::NR_CGI {
                plmn_identity: g::PLMNIdentity(vec![0x00, 0xF1, 0x10]),
                nr_cell_identity: g::NRCellIdentity(bits(nci, 36)),
                ie_extensions: None,
            }),
        }])
    });
    let mut value = nextgcore_ngap_gen::encode_contained(&g::SONConfigurationTransfer {
        target_ran_node_id_son: g::TargetRANNodeID_SON {
            global_ran_node_id: gnb(to),
            selected_tai: tai(),
            ie_extensions: cell,
        },
        source_ran_node_id: g::SourceRANNodeID {
            global_ran_node_id: gnb(0x99),
            selected_tai: tai(),
            ie_extensions: None,
        },
        son_information: g::SONInformation::SONInformationRequest(g::SONInformationRequest(
            g::SONInformationRequest::XN_TNL_CONFIGURATION_INFO,
        )),
        xn_tnl_configuration_info: None,
        ie_extensions: None,
    })
    .expect("encodes");
    // iE-Extensions is there: one entry, id 0xFFEE, reject, one octet.
    value[0] |= 0x20;
    value.extend([0x00, 0x00, 0xFF, 0xEE, 0x00, 0x01, 0x2A]);
    value
}

/// An UPLINK RAN CONFIGURATION TRANSFER with these (id, criticality octet, value) IEs.
fn uplink_transfer(ies: &[(u16, u8, &[u8])]) -> Vec<u8> {
    let mut message = vec![0x00, 0x00, ies.len() as u8];
    for (id, criticality, value) in ies {
        message.extend(id.to_be_bytes());
        message.extend([*criticality, value.len() as u8]);
        message.extend(*value);
    }
    assert!(message.len() < 0x80);
    let mut pdu = vec![0x00, 48, 0x40, message.len() as u8];
    pdu.extend(message);
    pdu
}

/// The SON Configuration Transfer reaches the gNB it names, by its Global gNB ID or by an NR
/// cell, and only that one, octet for octet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_son_configuration_transfer_reaches_its_target_2686() {
    let mut server = capturing_ngap_server().await;
    let (source, target, other) = (26_861, 26_862, 26_863);
    set_up(&server, source, 0x99, 24).await;
    set_up(&server, target, 0x2686, 24).await;
    set_up(&server, other, 0x2687, 24).await;
    // The gNB ID of the third transfer is another one's: the cell decides.
    let of_target = (0x2686 << 12) | 0x001;
    for value in [
        son_transfer(0x2686, None),
        son_transfer(0x2686, Some(of_target)),
        son_transfer(0x2687, Some(of_target)),
    ] {
        receive(&mut server, source, &uplink_transfer(&[(99, 0x40, &value)])).await;
        let sent = take_sent_ngap_with_streams(&mut server);
        let [(to, stream, pdu)] = sent.as_slice() else {
            panic!("one message: {sent:?}");
        };
        assert_eq!((*to, *stream), (target, 0));
        let mut expected = uplink_transfer(&[(98, 0x40, &value)]);
        expected[1] = g::ID_DOWNLINK_RAN_CONFIGURATION_TRANSFER;
        assert_eq!(*pdu, expected);
        let (decoded, unknown) = nextgcore_ngap_gen::decode_with_unknown_ies(pdu).unwrap();
        assert!(matches!(
            decoded,
            g::NGAP_PDU::InitiatingMessage(g::InitiatingMessage {
                value: g::InitiatingMessageValue::Id_DownlinkRANConfigurationTransfer(_),
                ..
            })
        ));
        assert_eq!(unknown.len(), 1, "the extension of a later release");
    }

    // A value of more than 127 octets has a longer length field.
    let long = vec![0xAB; 5000];
    let pdu = ngap_asn1::build_downlink_ran_configuration_transfer(&long).expect("built");
    let raw = ngap_asn1::find_protocol_ie_value(&pdu, 98).expect("found");
    assert_eq!(raw, long);
    assert!(ngap_asn1::build_downlink_ran_configuration_transfer(&vec![0; 0x4000]).is_none());
}

/// Without a target that is set up, or without the IE, nothing is sent. An IE that is not
/// comprehended is treated by its criticality.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_son_configuration_transfer_without_a_target_is_counted_2686() {
    use crate::metrics::{global, GlobalMetric::SonTransferNoTarget};
    let mut server = capturing_ngap_server().await;
    let (source, target) = (26_864, 26_865);
    set_up(&server, source, 0x99, 24).await;
    set_up(&server, target, 0x2688, 24).await;
    let value = son_transfer(0x2688, None);
    let mut sessions = server.sessions.write().await;
    let gnb = &mut sessions.get_mut(&target).unwrap().gnb;
    gnb.state.ng_setup_success = false;
    drop(sessions);

    let before = global().get(SonTransferNoTarget);
    let garbage: &[u8] = &[0x00, 0x00];
    let of_cell = son_transfer(0x99, Some(0x2688 << 12));
    for value in [&value[..], &son_transfer(0x2689, None), &of_cell, garbage] {
        receive(&mut server, source, &uplink_transfer(&[(99, 0x40, value)])).await;
    }
    assert_eq!(take_sent_ngap(&mut server), vec![]);
    assert_eq!(global().get(SonTransferNoTarget), before + 4);
    for ies in [&[][..], &[(158, 0x40, &[0x01, 0x02][..])]] {
        receive(&mut server, source, &uplink_transfer(ies)).await;
    }
    assert_eq!(take_sent_ngap(&mut server), vec![]);
    assert_eq!(global().get(SonTransferNoTarget), before + 4);

    let mut sessions = server.sessions.write().await;
    let gnb = &mut sessions.get_mut(&target).unwrap().gnb;
    gnb.state.ng_setup_success = true;
    drop(sessions);
    let protocol = |value| Some(g::Cause::Protocol(g::CauseProtocol(value)));
    for (criticality, relayed, error) in [
        (0x40, true, None),
        (
            0x80,
            true,
            protocol(g::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY),
        ),
        (
            0x00,
            false,
            protocol(g::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT),
        ),
    ] {
        let ies = [(99, 0x40, &value[..]), (0xFFED, criticality, &[0x01][..])];
        receive(&mut server, source, &uplink_transfer(&ies)).await;
        let sent = take_sent_ngap(&mut server);
        assert_eq!(sent.iter().any(|(to, _)| *to == target), relayed);
        let answer = sent.iter().find(|(to, _)| *to == source);
        assert_eq!(answer.and_then(|(_, pdu)| error_cause(pdu)), error);
    }
    // The framing ends too early.
    let mut cut = uplink_transfer(&[(99, 0x40, &value)]);
    cut.truncate(20);
    receive(&mut server, source, &cut).await;
    let sent = take_sent_ngap(&mut server);
    assert_eq!(sent.len(), 1);
    let syntax = protocol(g::CauseProtocol::TRANSFER_SYNTAX_ERROR);
    assert_eq!(error_cause(&sent[0].1), syntax);
}
