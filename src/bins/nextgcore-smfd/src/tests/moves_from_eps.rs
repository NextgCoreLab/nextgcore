//! PDN connections with IPv6 that began in EPS move to 5GS (#3542), and preparations for 5GS that
//! nobody completes or cancels. The last test has a real UPF and packets.

use super::ipv6_pdn_connections::{cause, teid_of, Sgw, SGW_U};
use super::ipv6_sessions::{
    from_gnb, in_use, is_advertisement, tunnel_to, udp, Configured, Gnb, RealUpf, BOTH, POOLS,
};
use super::iupf_e2e_tests::{bind_2152, has_net, n6_read};
use super::moves_back_to_5gs::{
    acknowledge, body_of, connection, ends, ids, prepare, CREATE_PDR, GNB, REMOVE_PDR,
};
use super::moves_to_eps::{ends_settled, establish, session_of, with_dedicated_bearer, Amf};
use super::session_release::{contexts_of, until};
use super::*;
use crate::eps_to_5gs::limit;
use crate::n2_transfer::{golden, test_view};
use crate::pfcp_path::stand_in;
use nextgcore_gtp::v2::{Gtp2ApnIe, Gtp2EbiIe, Gtp2FTeidIe, Gtp2Message, Gtp2PdnConnectionIe};
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use serde_json::json;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The UE gives the PDU session ID 7.
pub(super) const PCO: [u8; 5] = [0x80, 0x00, 0x1a, 0x01, 0x07];
const SHORT: Duration = Duration::from_millis(100);

/// The connection that `answer` accepts, as the MME gives it to the AMF, and its UE.
pub(super) fn of(answer: &Gtp2Message) -> (Vec<u8>, String) {
    assert_eq!(cause(answer), 16);
    let mut pdn = Gtp2PdnConnectionIe::new();
    pdn.add_ie(Gtp2ApnIe::from_string("internet").to_ie(0));
    pdn.add_ie(Gtp2EbiIe::new(5).to_ie(0));
    pdn.add_ie(Gtp2FTeidIe::new_ipv4(7, teid_of(answer), [127, 0, 0, 1]).to_ie(0));
    let mut octets = bytes::BytesMut::new();
    pdn.to_ie(0).encode(&mut octets);
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let ue = ctx.ue_find_by_id(at(answer).smf_ue_id).unwrap();
    (octets.to_vec(), format!("imsi-{}", ue.imsi_bcd))
}

pub(super) fn at(answer: &Gtp2Message) -> context::SmfSess {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    ctx.sess_find_by_teid(teid_of(answer)).unwrap()
}

/// The PDU Session Type of a PDUSessionResourceSetupRequestTransfer (TS 38.413 §9.3.1.52).
fn type_in(n2: &[u8]) -> u8 {
    let ie = n2.windows(5).find(|w| w[..4] == [0, 134, 0, 1]);
    (ie.expect("a PDU Session Type")[4] >> 4) + 1
}

/// The prefix and the tunnel for the router stay the same. The solicitations have a rule in the new
/// uplink tunnel from the preparation on, and the one in the old tunnel goes with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pdn_connection_with_a_prefix_goes_to_5gs_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOLS, BOTH);
    let tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    for (ue, asked) in [(0xa1, IPV4), (0xa2, IPV4V6), (0xa3, IPV6)] {
        let answer = sgw.create(ue, asked, true, SGW_U, &PCO).await;
        let (octets, supi) = of(&answer);
        let before = at(&answer);
        assert_eq!(before.router.is_some(), asked != IPV4);
        let (new, old) = match asked {
            IPV4 => (vec![3], vec![1]),
            _ => (vec![3, 0x12], vec![1, 0x10]),
        };
        for state in ["CANCELLED", "COMPLETED"] {
            stand_in.clear_seen();
            let mut references = vec![];
            for _ in 0..2 {
                let resp = prepare(&supi, &octets, json!({})).await;
                assert_eq!(resp.status, 201);
                assert_eq!(type_in(&resp.http.parts[0].data), asked);
                references.push(body_of(&resp)["smContextRef"].as_str().unwrap().to_string());
            }
            let reference = references.remove(0);
            assert_eq!(reference, references[0]);
            let bodies = stand_in.modification_bodies();
            assert_eq!(bodies.len(), 1, "a repeated preparation has what it needs");
            assert_eq!(ids(&bodies[0], CREATE_PDR), new);
            let (_, binding) = contexts_of(&supi).remove(0);
            assert_eq!(binding.ue_address(), before.address());
            assert_eq!(binding.pdu_session_type, asked);
            assert_eq!(acknowledge(&reference, GNB, &[(5, false)]).await, [5]);

            stand_in.clear_seen();
            assert_eq!(ends(&reference, state).await, 200);
            let removed = ids(&stand_in.modification_bodies()[0], REMOVE_PDR);
            let sess = at(&answer);
            assert_eq!(sess.address(), before.address());
            if state == "CANCELLED" {
                assert_eq!(removed, new);
                assert_eq!((sess.router, sess.in_eps()), (before.router, true));
                assert!(contexts_of(&supi).is_empty());
                continue;
            }
            assert_eq!(removed, old);
            assert_eq!((sess.router, sess.in_eps()), (None, false));
            let (_, binding) = contexts_of(&supi).remove(0);
            assert_eq!(binding.router, before.router);

            // To EPS and back like any other session.
            ends_settled().await;
            let (octets, teid) = connection(&reference);
            sgw.modify(teid, SGW_U).await;
            stand_in.clear_seen();
            assert_eq!(prepare(&supi, &octets, json!({})).await.status, 201);
            let qfi = contexts_of(&supi)[0].1.qfi;
            assert_eq!(acknowledge(&reference, GNB, &[(qfi, false)]).await, [5]);
            assert_eq!(ends(&reference, "COMPLETED").await, 200);
            for body in stand_in.modification_bodies() {
                assert!(ids(&body, CREATE_PDR).is_empty() && ids(&body, REMOVE_PDR).is_empty());
            }
            release_context(&reference, Release::ByAmf).await;
        }
        ends_settled().await;
        assert_eq!((in_use(), tunnel.open_for_test().1), ((0, vec![]), 0));
    }
}

/// A PDN connection that ends in EPS while it is prepared leaves neither its prefix nor its tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prepared_connection_that_ends_leaves_nothing_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOLS, BOTH);
    let tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let answer = sgw.create(0xa4, IPV4V6, true, SGW_U, &PCO).await;
    let (octets, supi) = of(&answer);
    assert_eq!(prepare(&supi, &octets, json!({})).await.status, 201);
    sgw.delete(teid_of(&answer)).await;
    ends_settled().await;
    assert_eq!((in_use(), tunnel.open_for_test().1), ((0, vec![]), 0));
}

/// Condition of a preparation without an end: it has a limit. Before it the move can be completed,
/// also when the preparation was repeated; after it the session is in EPS as before, and the next
/// preparation is a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_preparation_that_nobody_ends_has_a_limit_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let sgw = Sgw::new().await;
    // One that is in 5GS for the first time.
    let answer = sgw.create(0xa5, IPV4, false, SGW_U, &PCO).await;
    let (octets, supi) = of(&answer);
    let resp = prepare(&supi, &octets, json!({})).await;
    let reference = body_of(&resp)["smContextRef"].as_str().unwrap().to_string();
    limit::start_with(&reference, SHORT);
    // It is repeated, so it has its time again.
    assert_eq!(prepare(&supi, &octets, json!({})).await.status, 201);
    tokio::time::sleep(3 * SHORT).await;
    assert!(at(&answer).handover.eps_to_5gs);
    stand_in.clear_seen();
    limit::start_with(&reference, SHORT);
    until("the preparation ends", || contexts_of(&supi).is_empty()).await;
    until("the session is in EPS only", || {
        !at(&answer).handover.eps_to_5gs
    })
    .await;
    assert_eq!(ids(&stand_in.modification_bodies()[0], REMOVE_PDR), [3]);
    assert!(at(&answer).in_eps() && at(&answer).sm_context_ref.is_none());
    assert_eq!(ends(&reference, "COMPLETED").await, 404);

    let resp = prepare(&supi, &octets, json!({})).await;
    let reference = body_of(&resp)["smContextRef"].as_str().unwrap().to_string();
    acknowledge(&reference, GNB, &[(5, false)]).await;
    limit::start_with(&reference, SHORT);
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    stand_in.clear_seen();
    tokio::time::sleep(3 * SHORT).await;
    assert!(!at(&answer).in_eps());
    assert_eq!(contexts_of(&supi).len(), 1);
    assert!(stand_in.modification_bodies().is_empty());

    // One that was in 5GS: it keeps its SM context, for the AMF that had it.
    ends_settled().await;
    let (octets, teid) = connection(&reference);
    sgw.modify(teid, SGW_U).await;
    let uri = |sess: context::SmfSess| sess.sm_context_status_uri;
    let before = uri(at(&answer));
    let new = json!({ "smContextStatusUri": "http://127.0.0.1:9/new" });
    assert_eq!(prepare(&supi, &octets, new).await.status, 201);
    assert_ne!(uri(at(&answer)), before);
    limit::start_with(&reference, SHORT);
    until("the preparation ends", || !at(&answer).handover.eps_to_5gs).await;
    assert_eq!(uri(at(&answer)), before);
    assert!(at(&answer).in_eps());
    assert_eq!(contexts_of(&supi).len(), 1);
    release_context(&reference, Release::ByAmf).await;
    ends_settled().await;
}

/// The handover did not happen, and the UE comes to 5GS in idle mode. The preparation ends with its
/// rules; the next move from EPS has its own, and a cancel of it leaves the AMF of now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leftover_preparation_ends_when_the_ue_is_in_5gs_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let sgw = Sgw::new().await;
    let amf = Amf::new().await;
    let supi = "imsi-001010000035426";
    let (reference, _) = establish(supi, IPV4, amf.port).await;
    let (octets, teid) = connection(&reference);
    let qfi = contexts_of(supi)[0].1.qfi;
    let of_amf = |name: &str| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.get_mut(&reference).unwrap().serving_amf = Some(name.into());
    };
    of_amf("amf-a");
    sgw.modify(teid, (0x3542, Ipv4Addr::LOCALHOST)).await;
    with_dedicated_bearer(&reference, 7);
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let bearer = ctx.bearer_find_by_ebi(session_of(&reference).id, 7);
        ctx.bearer_modify(bearer.unwrap().id, |b| b.eps_rule_index = 1);
    }
    let forward = json!({ "indirectForwardingFlag": true });
    assert_eq!(prepare(supi, &octets, forward).await.status, 201);
    let taken = [(qfi, true), (7, false)];
    assert_eq!(acknowledge(&reference, GNB, &taken).await, [5, 7]);
    stand_in.clear_seen();

    // The UE is at another AMF.
    of_amf("amf-c");
    let setup = golden::setup_response_octets(GNB, &[qfi], &[]);
    let transfer = json!({
        "n2SmInfoType": "PDU_RES_SETUP_RSP",
        "n2SmInfo": { "contentId": "n2SmInfo" },
    });
    let request = ho_update(&reference, transfer, Some(setup));
    let resp = handle_sm_context_update(&reference, &request).await;
    assert_eq!(resp.status, 200);
    let sess = session_of(&reference);
    assert!(!sess.in_eps() && !sess.handover.eps_to_5gs);
    assert!(sess.handover.dedicated_ebis.is_empty() && sess.handover.amf_before.is_none());
    let bodies = stand_in.modification_bodies();
    let mut removed: Vec<u16> = bodies.iter().flat_map(|b| ids(b, REMOVE_PDR)).collect();
    removed.sort_unstable();
    assert_eq!(removed, [0x17, 0x105]);

    // In EPS again.
    ends_settled().await;
    sgw.modify(teid, (0x3543, Ipv4Addr::LOCALHOST)).await;
    stand_in.clear_seen();
    assert_eq!(prepare(supi, &octets, json!({})).await.status, 201);
    let bodies = stand_in.modification_bodies();
    assert_eq!(ids(&bodies[0], CREATE_PDR), [0x17]);
    of_amf("amf-d");
    assert_eq!(ends(&reference, "CANCELLED").await, 200);
    let serving = contexts_of(supi)[0].1.serving_amf.clone();
    assert_eq!(serving.as_deref(), Some("amf-c"));
    release_context(&reference, Release::ByAmf).await;
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// With a real UPF: the UE has its prefix in EPS and then at the gNB, asked and unasked, and its
/// packets go both ways there. A cancelled move changes nothing for it.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packets_follow_a_connection_to_5gs_through_a_real_upf_3542() {
    const TEST: &str = "packets_follow_a_connection_to_5gs_through_a_real_upf_3542";
    if ![41, 42, 43].into_iter().all(|net| has_net(net, TEST)) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    iupf::set(None);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOLS, BOTH);
    let real = RealUpf::start().await;
    let sgw = Sgw::new().await;
    let to = (real.upf.ip, 2152);
    let solicitation = ndp::packet(
        "fe80::2".parse().unwrap(),
        "ff02::2".parse().unwrap(),
        vec![133, 0, 0, 0, 0, 0, 0, 0],
    );
    for (ue, asked) in [(0xb1, IPV4V6), (0xb2, IPV6)] {
        let (socket, ip) = bind_2152(42).await;
        let sgw_u = Gnb(socket, ip, 0x700 + u32::from(ue));
        let answer = sgw.create(ue, asked, true, (sgw_u.2, sgw_u.1), &PCO).await;
        let (octets, supi) = of(&answer);
        let six = at(&answer).address().v6.unwrap();
        let advertised = |p: &[u8]| is_advertisement(p, six);
        let bearer = answer.bearer_context(0).unwrap().unwrap();
        let old = bearer.fteid(2).unwrap().unwrap().teid;
        let ask = nextgcore_upfd::data_plane::build_relay_gpdu(old, None, &solicitation);
        let ask = ask.unwrap();
        let (socket, ip) = bind_2152(42).await;
        let gnb = Gnb(socket, ip, 0x780 + u32::from(ue));
        let endpoint = (gnb.2, gnb.1.octets());
        let mut uplink = 0;
        for state in ["CANCELLED", "COMPLETED"] {
            let resp = prepare(&supi, &octets, json!({})).await;
            let reference = body_of(&resp)["smContextRef"].as_str().unwrap().to_string();
            uplink = test_view::setup_request(&resp.http.parts[0].data).ul.teid;
            assert_ne!(uplink, old);
            // Until the UE is at the gNB it asks in EPS.
            sgw_u.0.send_to(&ask, to).await.unwrap();
            sgw_u.gets("the prefix in EPS", advertised).await;
            assert_eq!(acknowledge(&reference, endpoint, &[(5, false)]).await, [5]);
            assert_eq!(ends(&reference, state).await, 200);
            if state == "CANCELLED" {
                sgw_u.0.send_to(&ask, to).await.unwrap();
                sgw_u.gets("the prefix after the cancel", advertised).await;
            }
        }
        gnb.gets("the prefix in 5GS, unasked", advertised).await;
        let ask = from_gnb(uplink, 5, &solicitation);
        gnb.0.send_to(&ask, to).await.unwrap();
        gnb.gets("the prefix in 5GS, asked for", advertised).await;

        let own = Ipv6Addr::from_bits(six.to_bits() | 0x1234_5678_9abc_def0);
        let server: Ipv6Addr = "2001:db8:99::1".parse().unwrap();
        let out = udp(own, server);
        gnb.0.send_to(&from_gnb(uplink, 5, &out), to).await.unwrap();
        let n6 = real.upf.n6.1;
        assert_eq!(n6_read(n6).await, Some(out));
        let back = udp(server, own);
        let written = unsafe { libc::write(n6, back.as_ptr().cast(), back.len()) };
        assert_eq!(written, back.len() as isize);
        gnb.gets("the server's packet", |p| p == back).await;

        let (reference, _) = contexts_of(&supi).remove(0);
        release_context(&reference, Release::ByAmf).await;
        ends_settled().await;
        assert_eq!((in_use(), real.tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    drop(sgw);
    real.stop().await;
}
