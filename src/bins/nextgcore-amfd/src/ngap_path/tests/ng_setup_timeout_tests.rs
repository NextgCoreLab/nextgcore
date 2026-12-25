//! #3141: an association without a successful NG Setup ends after a time. The gNBs are SCTP
//! clients on UDP sockets; the time that passes is the server's test clock.

use super::association_loss_tests::{server_from, turn, Gnb};
use super::metrics_tests::scraped;
use super::*;

const NONE: &str = "amf_ng_setup_timeouts_total{setup=\"none\"}";
const REFUSED: &str = "amf_ng_setup_timeouts_total{setup=\"refused\"}";
const ADDITIONAL: &str = "amf_ng_setup_timeouts_total{setup=\"additional\"}";

/// An NG SETUP REQUEST that does not decode: it is answered with NG SETUP FAILURE.
async fn failing_ng_setup(server: &mut NgapServer, association_id: u64) {
    let undecodable = [0x00, 0x15, 0x00, 0x01, 0xff];
    let answered = server.handle_ng_setup_request(association_id, &undecodable);
    answered.await.expect("NG SETUP FAILURE sent");
}

/// A RAN CONFIGURATION UPDATE that names `node`, as a gNB sends it on another association.
async fn configuration_update(
    server: &mut NgapServer,
    association_id: u64,
    node: Option<crate::ngap_types::GlobalRanNodeId>,
) {
    let update = crate::ngap_types::RanConfigurationUpdate {
        ran_node_name: None,
        supported_ta_list: None,
        default_paging_drx: None,
        global_ran_node_id: node,
    };
    let pdu = crate::gnb_pdus::ran_configuration_update(&update);
    let answered = server.handle_ran_configuration_update(association_id, &pdu);
    answered.await.expect("answered");
}

async fn tried(server: &NgapServer, association_id: u64) -> NgSetupTried {
    server.sessions.read().await[&association_id]
        .setup_tried
        .clone()
}

/// An association on which the gNB has sent nothing yet.
async fn associate(server: &mut NgapServer, association_id: u64) -> Gnb {
    let mut gnb = Gnb::start(server.local_addr()).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while gnb.association.is_handshaking()
        || !server.sessions.read().await.contains_key(&association_id)
    {
        assert!(Instant::now() < deadline, "connected within 5 s");
        gnb.pump().await;
        turn(server).await;
    }
    gnb
}

async fn at(server: &mut NgapServer, time: Instant) {
    server.clock_override = Some(time);
    let checked = server.end_associations_without_ng_setup().await;
    checked.expect("checked");
}

async fn held(server: &NgapServer, association_id: u64) -> bool {
    server.sessions.read().await.contains_key(&association_id)
}

fn in_transport(server: &NgapServer) -> usize {
    match &server.transport {
        NgapTransport::Userspace(s) => s.num_associations(),
        #[cfg(feature = "kernel-sctp")]
        NgapTransport::Kernel(_) => unreachable!(),
    }
}

async fn set_up(server: &NgapServer, association_id: u64) {
    let mut sessions = server.sessions.write().await;
    let session = sessions.get_mut(&association_id).expect("session");
    session.gnb.state.ng_setup_success = true;
}

/// A peer that only connects is shut down when the time is over, not before, and one that is
/// set up stays, however late its NG Setup succeeded within the time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_association_without_ng_setup_ends_in_time() {
    // Reading the metrics reads the paging strategy.
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let (silent, slow) = (31_410, 31_411);
    let t0 = Instant::now();
    let mut server = server_from(silent).await;
    server.clock_override = Some(t0);
    let mut peer = associate(&mut server, silent).await;
    let mut gnb = associate(&mut server, slow).await;
    let before = scraped(NONE);

    at(&mut server, t0 + Duration::from_millis(29_000)).await;
    set_up(&server, slow).await;
    // Checked once a second at most.
    at(&mut server, t0 + Duration::from_millis(29_999)).await;
    assert!(held(&server, silent).await);
    at(&mut server, t0 + Duration::from_millis(30_000)).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while held(&server, silent).await || !peer.association.is_closed() {
        assert!(Instant::now() < deadline, "shut down within 5 s");
        peer.pump().await;
        gnb.pump().await;
        turn(&mut server).await;
    }
    assert_eq!(in_transport(&server), 1);
    assert!(scraped(NONE) >= before + 1.0);

    // The first success counts for good: a later NG Setup that fails starts nothing again.
    failing_ng_setup(&mut server, slow).await;
    for minutes in 1..10 {
        at(&mut server, t0 + Duration::from_secs(60 * minutes)).await;
    }
    turn(&mut server).await;
    assert!(held(&server, slow).await);
    assert_eq!(in_transport(&server), 1);
}

/// NG Setups that fail do not extend the time, and a peer that ignores the SHUTDOWN loses its
/// place too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_ng_setup_does_not_extend_the_time() {
    // Reading the metrics reads the paging strategy.
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let id = 31_420;
    let t0 = Instant::now();
    let mut server = server_from(id).await;
    server.clock_override = Some(t0);
    let mut peer = associate(&mut server, id).await;
    for seconds in [5, 15, 29] {
        at(&mut server, t0 + Duration::from_secs(seconds)).await;
        failing_ng_setup(&mut server, id).await;
        peer.pump().await;
        assert!(held(&server, id).await, "at {seconds} s");
    }
    // An update does not hide the refusal.
    configuration_update(&mut server, id, None).await;
    let NgSetupTried::Refused(group, value) = tried(&server, id).await else {
        panic!("refused");
    };
    assert!(ng_setup_failure_text(group, value).starts_with("Semantic Error"));
    let before = scraped(REFUSED);
    at(&mut server, t0 + Duration::from_secs(30)).await;
    assert!(scraped(REFUSED) >= before + 1.0);
    // The peer answers nothing from here on.
    at(&mut server, t0 + Duration::from_secs(34)).await;
    assert!(held(&server, id).await);
    at(&mut server, t0 + Duration::from_secs(35)).await;
    assert!(!held(&server, id).await);
    assert_eq!(in_transport(&server), 0);
}

/// An additional association of a gNB begins with a RAN CONFIGURATION UPDATE: it ends as well,
/// but is counted and named as what it is. The update means nothing on one that is set up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_additional_association_ends_under_its_own_name() {
    // The timers sweep the UE store.
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    // Reading the metrics reads the paging strategy.
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let (additional, first) = (31_430, 31_431);
    let node = crate::ngap_types::GlobalRanNodeId::GlobalGnbId {
        plmn_identity: [0x00, 0xf1, 0x10],
        gnb_id: 77,
        gnb_id_len: 24,
    };
    let t0 = Instant::now();
    let mut server = server_from(additional).await;
    server.clock_override = Some(t0);
    let mut peer = associate(&mut server, additional).await;
    let _gnb = associate(&mut server, first).await;
    set_up(&server, first).await;
    server.sent_ngap = Some(Vec::new());
    configuration_update(&mut server, additional, Some(node.clone())).await;
    assert_eq!(update_answer(&mut server), (additional, true), "refused");
    configuration_update(&mut server, first, Some(node.clone())).await;
    assert_eq!(update_answer(&mut server), (first, false));
    server.sent_ngap = None;
    assert_eq!(tried(&server, first).await, NgSetupTried::Nothing);
    assert_eq!(
        tried(&server, additional).await,
        NgSetupTried::Additional(Some(node.clone()))
    );
    assert_eq!(ran_node_text(Some(&node)), "gNB 77");

    let before = scraped(ADDITIONAL);
    // The timers of the N2 loop find it.
    server.clock_override = Some(t0 + Duration::from_secs(30));
    let deadline = Instant::now() + Duration::from_secs(5);
    while held(&server, additional).await {
        assert!(Instant::now() < deadline, "shut down within 5 s");
        peer.pump().await;
        server.process_local_timers().await.expect("timers");
        turn(&mut server).await;
    }
    // No other test ends an association of this kind.
    assert_eq!(scraped(ADDITIONAL), before + 1.0);
    assert!(held(&server, first).await);
}

/// The answer to a RAN CONFIGURATION UPDATE: its association, and whether it is the FAILURE
/// "message not compatible with receiver state".
fn update_answer(server: &mut NgapServer) -> (u64, bool) {
    use nextgcore_ngap_gen::generated as g;
    let sent = take_sent_ngap(server);
    let [(association_id, pdu)] = sent.as_slice() else {
        panic!("one answer: {sent:?}");
    };
    let refused = match nextgcore_ngap_gen::decode(pdu).expect("decodes") {
        g::NGAP_PDU::SuccessfulOutcome(_) => false,
        g::NGAP_PDU::UnsuccessfulOutcome(o) => {
            let g::UnsuccessfulOutcomeValue::Id_RANConfigurationUpdate(failure) = o.value else {
                panic!("RAN CONFIGURATION UPDATE FAILURE");
            };
            let cause = g::Cause::Protocol(g::CauseProtocol(
                g::CauseProtocol::MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE,
            ));
            assert!(failure.protocol_i_es.0.iter().any(|ie| matches!(
                &ie.value,
                g::RANConfigurationUpdateFailureProtocolIEs_EntryValue::Id_Cause(c) if *c == cause
            )));
            true
        }
        g::NGAP_PDU::InitiatingMessage(_) => panic!("an answer"),
    };
    (*association_id, refused)
}

/// #2689: a gNB that adds an association is told that this does not work, whether the AMF
/// knows its Global RAN Node ID or not. Nothing of the update is kept, and the association
/// that is set up stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_additional_association_is_refused_and_keeps_no_data() {
    let mut server = capturing_ngap_server().await;
    let (first, additional, none) = (26_890, 26_891, 26_892);
    super::seed_gnb_session_with_id(&server, first, 77).await;
    super::seed_gnb_session_with_id(&server, additional, 0).await;
    set_up(&server, first).await;
    let mut sessions = server.sessions.write().await;
    let session = sessions.get_mut(&additional).expect("session");
    session.gnb.state.ng_setup_success = false;
    session.gnb.supported_ta_list.clear();
    let areas = sessions[&first].gnb.supported_ta_list.len();
    drop(sessions);

    for gnb_id in [77, 78] {
        let update = crate::ngap_types::RanConfigurationUpdate {
            ran_node_name: Some("second".to_string()),
            supported_ta_list: Some(vec![crate::ngap_types::SupportedTaItem {
                tac: [0x00, 0x26, 0x89],
                broadcast_plmn_list: vec![crate::ngap_types::BroadcastPlmnItem {
                    plmn_identity: [0x00, 0xF1, 0x10],
                    tai_slice_support_list: vec![crate::ngap_types::SNssai { sst: 1, sd: None }],
                }],
            }]),
            default_paging_drx: None,
            global_ran_node_id: Some(crate::ngap_types::GlobalRanNodeId::GlobalGnbId {
                plmn_identity: [0x00, 0xF1, 0x10],
                gnb_id,
                gnb_id_len: 24,
            }),
        };
        let pdu = crate::gnb_pdus::ran_configuration_update(&update);
        // The last one ended in the meantime.
        for association_id in [additional, none] {
            let handled = server.handle_ran_configuration_update(association_id, &pdu);
            handled.await.expect("answered");
            assert_eq!(update_answer(&mut server), (association_id, true));
        }
        let sessions = server.sessions.read().await;
        assert!(sessions[&additional].gnb.supported_ta_list.is_empty());
        assert!(!sessions[&additional].gnb.state.ng_setup_success);
        assert_eq!(sessions[&first].gnb.supported_ta_list.len(), areas);
        assert!(!sessions.contains_key(&none));
    }
}

/// The causes the AMF sends in an NG SETUP FAILURE are named in the log.
#[test]
fn the_causes_of_a_refused_ng_setup_are_in_words() {
    use ngap_handler::{cause_group, misc_cause, protocol_cause};
    for (group, value, name) in [
        (
            cause_group::MISC,
            misc_cause::UNKNOWN_PLMN_OR_SNPN,
            "Unknown PLMN",
        ),
        (
            cause_group::PROTOCOL,
            protocol_cause::SEMANTIC_ERROR,
            "Semantic",
        ),
        (
            cause_group::PROTOCOL,
            protocol_cause::ABSTRACT_SYNTAX_ERROR_REJECT,
            "Abstract Syntax",
        ),
        (cause_group::NAS, 3, "cause group 2, value 3"),
    ] {
        assert!(ng_setup_failure_text(group, value).starts_with(name));
    }
}
