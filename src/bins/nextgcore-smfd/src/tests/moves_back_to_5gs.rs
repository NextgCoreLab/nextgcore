//! Sessions that moved from 5GS to EPS go back (#3698), and end with their SGW-C (#3701).

use super::eps_transfer::{container, PGW_C};
use super::ipv6_pdn_connections::{cause, teid_of, Sgw, SGW_U};
use super::ipv6_sessions::{in_use, tunnel_to, Configured, BOTH, POOLS};
use super::moves_to_eps::{
    ends_settled, establish, goes_to, session_of, with_dedicated_bearer, Amf,
};
use super::session_release::{contexts_of, sent, until};
use super::*;
use crate::eps_transfer::Asked;
use crate::n2_transfer::{golden, test_view};
use crate::pfcp_path::stand_in;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use nextgcore_gtp::v2::{
    Gtp2ApnIe, Gtp2BearerContextIe, Gtp2EbiIe, Gtp2FTeidIe, Gtp2PdnConnectionIe,
};
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

/// The downlink endpoint of the target gNB.
pub(super) const GNB: (u32, [u8; 4]) = (0x3698, [127, 0, 0, 8]);

/// The PDN connection as the MME has it, from the AMF, and the PGW-C's TEID in it.
pub(super) fn connection(reference: &str) -> (Vec<u8>, u32) {
    let octets = container(&retrieve_sm_context(reference, &Asked::default(), PGW_C));
    let ie = Gtp2PdnConnectionIe::from_container(&octets).unwrap();
    let pdn = Gtp2PdnConnectionIe::decode(&ie.value).unwrap();
    (octets, pdn.pgw_s5s8_control_fteid().unwrap().teid)
}

/// The AMF's create for a handover from EPS.
pub(super) async fn prepare(supi: &str, connection: &[u8], more: Value) -> SbiResponse {
    let mut body = json!({
        "supi": supi,
        "hoState": "PREPARING",
        "ueEpsPdnConnection": STANDARD.encode(connection),
    });
    let more = more.as_object().unwrap().clone();
    body.as_object_mut().unwrap().extend(more);
    let request = SbiRequest::post("/nsmf-pdusession/v1/sm-contexts")
        .with_body(body.to_string(), "application/json");
    handle_sm_context_create(&request).await
}

pub(super) fn body_of(resp: &SbiResponse) -> Value {
    serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap()
}

/// The EPS bearers that the MME is told of when the target has taken `flows`.
pub(super) async fn acknowledge(
    reference: &str,
    endpoint: (u32, [u8; 4]),
    flows: &[(u8, bool)],
) -> Vec<u8> {
    let forwards = flows.iter().any(|f| f.1).then_some((0x3699, GNB.1));
    let n2 = golden::handover_request_acknowledge_octets(endpoint, forwards, flows);
    let body = json!({
        "hoState": "PREPARED",
        "n2SmInfoType": "HANDOVER_REQ_ACK",
        "n2SmInfo": { "contentId": "n2SmInfo" },
    });
    let resp = handle_sm_context_update(reference, &ho_update(reference, body, Some(n2))).await;
    assert_eq!(resp.status, 200);
    let bearers = body_of(&resp)["epsBearerSetup"].as_array().unwrap().clone();
    let ebi = |b: Value| {
        let octets = STANDARD.decode(b.as_str().unwrap()).unwrap();
        let bearer = Gtp2BearerContextIe::decode(&bytes::Bytes::copy_from_slice(&octets[4..]));
        bearer.unwrap().ebi().unwrap()
    };
    bearers.into_iter().map(ebi).collect()
}

pub(super) async fn ends(reference: &str, state: &str) -> u16 {
    let update = ho_update(reference, json!({ "hoState": state }), None);
    handle_sm_context_update(reference, &update).await.status
}

/// The target has no resources for the session.
async fn refuse(reference: &str) {
    let body = json!({
        "n2SmInfoType": "HANDOVER_RES_ALLOC_FAIL",
        "n2SmInfo": { "contentId": "n2SmInfo" },
    });
    let update = ho_update(reference, body, Some(vec![]));
    let resp = handle_sm_context_update(reference, &update).await;
    assert_eq!(resp.status, 403);
}

/// The rule IDs in the IEs `ie` (grouped, with the ID first) of a modification.
pub(super) fn ids(body: &[u8], ie: u16) -> Vec<u16> {
    let (mut at, mut found) = (body, vec![]);
    while at.len() >= 4 {
        let kind = u16::from_be_bytes([at[0], at[1]]);
        let len = usize::from(u16::from_be_bytes([at[2], at[3]]));
        if kind == ie {
            let id = &at[8..4 + len.min(4 + usize::from(at[7]))];
            found.push(id.iter().fold(0, |n, b| (n << 8) | u16::from(*b)));
        }
        at = &at[4 + len..];
    }
    found
}
pub(super) const CREATE_PDR: u16 = 1;
pub(super) const REMOVE_PDR: u16 = 15;

/// A session goes to EPS and back, twice: it keeps its SM context, its ID and its addresses, and
/// the UPF only moves the downlink.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_goes_back_to_5gs_3698() {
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
    let amf = Amf::new().await;
    for (n, requested) in (1..).zip([IPV4, IPV4V6, IPV6]) {
        let supi = format!("imsi-00101000003698{n}");
        let (reference, _) = establish(&supi, requested, amf.port).await;
        let (_, before) = contexts_of(&supi).remove(0);
        let uplink = lookup_upf_ul_endpoint(&reference).unwrap();
        let (octets, teid) = connection(&reference);
        let uri = json!({ "smContextStatusUri": format!("http://127.0.0.1:{}/new", amf.port) });

        // It is in 5GS: the MME cannot give it back.
        let resp = prepare(&supi, &octets, uri.clone()).await;
        assert_eq!(resp.status, 404);
        // Without the PGW-C's TEID, the UE and its bearer identity are enough.
        let ie = Gtp2PdnConnectionIe::from_container(&octets).unwrap();
        let pdn = Gtp2PdnConnectionIe::decode(&ie.value).unwrap();
        let mut unnamed = Gtp2PdnConnectionIe::new();
        unnamed.add_ie(Gtp2ApnIe::from_string("internet").to_ie(0));
        unnamed.add_ie(Gtp2EbiIe::new(pdn.linked_ebi().unwrap()).to_ie(0));
        let mut by_bearer = bytes::BytesMut::new();
        unnamed.to_ie(0).encode(&mut by_bearer);

        for round in 1..=2u32 {
            sgw.modify(teid, (0x100 + round, Ipv4Addr::LOCALHOST)).await;
            stand_in.clear_seen();
            // The MME asks again when it has no answer.
            for asked in [&octets[..], &by_bearer[..]] {
                let resp = prepare(&supi, asked, uri.clone()).await;
                assert_eq!(resp.status, 201, "{requested}, round {round}");
                let location = resp.http.get_header("Location").unwrap();
                assert!(location.ends_with(&reference));
                let body = body_of(&resp);
                assert_eq!(
                    (&body["pduSessionId"], &body["hoState"]),
                    (&json!(5), &json!("PREPARING"))
                );
                assert_eq!(body["allocatedEbiList"][0]["epsBearerId"], 5);
                let n2 = test_view::setup_request(&resp.http.parts[0].data);
                let flows: Vec<_> = n2.flows.iter().map(|f| (f.0, f.2)).collect();
                assert_eq!(flows, [(before.qfi, Some(5))]);
                assert_eq!((n2.ul.teid, n2.ul.address), (uplink.0, uplink.1.to_vec()));
            }
            assert_ne!(before.qfi, 5, "the case with another QFI than the EBI");
            assert_eq!(
                acknowledge(&reference, GNB, &[(before.qfi, false)]).await,
                [5]
            );
            assert!(stand_in.modification_bodies().is_empty());

            assert_eq!(ends(&reference, "COMPLETED").await, 200);
            let bodies = stand_in.modification_bodies();
            assert!(goes_to(&bodies[0], GNB.0, GNB.1.into()));
            assert!(ids(&bodies[0], REMOVE_PDR).is_empty(), "the uplink stays");
            let sess = session_of(&reference);
            assert!(!sess.in_eps() && !sess.handover.eps_to_5gs);
            assert_eq!(sess.up_cnx_state, context::UpCnxState::Activated);
            ends_settled().await;
            let (_, after) = contexts_of(&supi).remove(0);
            assert_eq!(contexts_of(&supi).len(), 1);
            assert_eq!(after.ue_address(), before.ue_address());
            assert_eq!((after.psi, after.router), (5, before.router));
            assert_eq!(connection(&reference).0, octets, "it can go to EPS again");
        }
        release_context(&reference, Release::ByNetwork).await;
        until("the new AMF is told", || {
            sent(&amf.posts, "/new").len() == n
        })
        .await;
        ends_settled().await;
        assert_eq!((in_use(), tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    assert!(sent(&amf.posts, "/status").is_empty());
    amf.server.stop().await.ok();
}

/// A bearer that was activated in EPS gets a QoS flow. The move is cancelled first: the session
/// works on in EPS, for the AMF that had it, and can go back later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_way_back_leaves_the_session_in_eps_3698() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let sgw = Sgw::new().await;
    let amf = Amf::new().await;
    let supi = "imsi-001010000036984";
    let (reference, _) = establish(supi, IPV4, amf.port).await;
    let (octets, teid) = connection(&reference);
    let set = |f: &dyn Fn(&mut context::PolicyBinding)| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        f(bindings.get_mut(&reference).unwrap());
    };
    set(&|b| b.serving_amf = Some("amf-a".into()));
    let qfi = contexts_of(supi)[0].1.qfi;
    sgw.modify(teid, (0x3698, Ipv4Addr::LOCALHOST)).await;
    with_dedicated_bearer(&reference, 7);
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let bearer = ctx
            .bearer_find_by_ebi(session_of(&reference).id, 7)
            .unwrap();
        ctx.bearer_modify(bearer.id, |b| b.eps_rule_index = 1);
    }
    let (ul, dl) = eps_bearer::rule_ids(1);
    let state = || {
        let (_, b) = contexts_of(supi).remove(0);
        let sess = session_of(&reference);
        let uris = (b.sm_context_status_uri, sess.sm_context_status_uri.clone());
        (b.serving_amf, uris, sess.in_eps(), sess.handover.eps_to_5gs)
    };
    let before = state();
    let new = json!({ "smContextStatusUri": "http://127.0.0.1:9/new" });
    for (is_refused, state_at_end) in [
        (false, "CANCELLED"),
        (true, "CANCELLED"),
        (true, "COMPLETED"),
    ] {
        stand_in.clear_seen();
        if is_refused {
            // Then the MME asks for another cell.
            assert_eq!(prepare(supi, &octets, new.clone()).await.status, 201);
            refuse(&reference).await;
        }
        let resp = prepare(supi, &octets, new.clone()).await;
        assert_eq!(resp.status, 201);
        // The answer binds it to the AMF that asked.
        bind_created_sm_context(&resp, Some("amf-b".into()));
        let n2 = test_view::setup_request(&resp.http.parts[0].data);
        let flows: Vec<_> = n2.flows.iter().map(|f| (f.0, f.2)).collect();
        assert_eq!(flows, [(qfi, Some(5)), (7, Some(7))]);
        let bodies = stand_in.modification_bodies();
        assert_eq!((bodies.len(), ids(&bodies[0], CREATE_PDR)), (1, vec![0x17]));
        let taken = [(qfi, false), (7, false)];
        if (is_refused, state_at_end) == (true, "CANCELLED") {
            refuse(&reference).await;
        } else {
            assert_eq!(acknowledge(&reference, GNB, &taken).await, [5, 7]);
        }
        stand_in.clear_seen();
        assert_eq!(ends(&reference, state_at_end).await, 200);
        let bodies = stand_in.modification_bodies();
        assert_eq!(bodies.len(), 1);
        if state_at_end == "CANCELLED" {
            assert_eq!(state(), before);
            assert_eq!(ids(&bodies[0], REMOVE_PDR), [0x17]);
            assert!(ids(&bodies[0], CREATE_PDR).is_empty());
        } else {
            assert_eq!(ids(&bodies[0], REMOVE_PDR), [ul, dl]);
            assert_eq!(ids(&bodies[0], CREATE_PDR), [0x37]);
        }
    }
    let new = Some("http://127.0.0.1:9/new".to_string());
    assert_eq!(
        state(),
        (Some("amf-b".into()), (new.clone(), new), false, false)
    );
    assert_eq!(session_of(&reference).dedicated_dl_ebis, [7]);

    // The next time it has rules in 5GS already.
    sgw.modify(teid, (0x3699, Ipv4Addr::LOCALHOST)).await;
    stand_in.clear_seen();
    assert_eq!(prepare(supi, &octets, json!({})).await.status, 201);
    // The target takes the default flow only, and none for the other bearer.
    assert_eq!(acknowledge(&reference, GNB, &[(qfi, false)]).await, [5]);
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    let bodies = stand_in.modification_bodies();
    assert_eq!(bodies.len(), 1);
    assert!(ids(&bodies[0], CREATE_PDR).is_empty());
    assert_eq!(session_of(&reference).dedicated_dl_ebis, [7]);
    release_context(&reference, Release::ByAmf).await;
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// A QoS flow without an EPS bearer has not gone to EPS with the UE. It is not offered to the
/// target, and ends when the UE is in 5GS again, not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_without_an_eps_bearer_does_not_come_back_3698() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _rules = pcc_sdf::EnforcementForTest::on();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let sgw = Sgw::new().await;
    let amf = Amf::new().await;
    let supi = "imsi-001010000036985";
    let (reference, _) = establish(supi, IPV4, amf.port).await;
    mark_up_cnx_state(&reference, context::UpCnxState::Activated);
    let set = |f: &dyn Fn(&mut context::PolicyBinding)| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        f(bindings.get_mut(&reference).unwrap());
    };
    let token = format!("smp-{reference}");
    set(&|b| b.sm_policy_notify_token = Some(test_callback_token(&token)));
    let rule = super::qos_flows::own("A", 101, "DOWNLINK", 7, json!({}));
    let resp = smf_sbi_request_handler(policy_notify_1387(&reference, rule)).await;
    assert!(resp.status < 300, "{}", resp.status);
    let flows = || contexts_of(supi)[0].1.qos_flows.len();
    until("the rule has its flow", || flows() == 1).await;
    // The NG-RAN and the UE have it.
    set(&|b| b.qos_unsynced = Default::default());
    let qfi = contexts_of(supi)[0].1.qfi;
    let (octets, teid) = connection(&reference);
    sgw.modify(teid, (0x3698, Ipv4Addr::LOCALHOST)).await;
    let forward = json!({ "indirectForwardingFlag": true });
    let resp = prepare(supi, &octets, forward).await;
    let offered = test_view::setup_request(&resp.http.parts[0].data).qfis();
    assert_eq!(offered, [qfi]);
    stand_in.clear_seen();
    assert_eq!(acknowledge(&reference, GNB, &[(qfi, true)]).await, [5]);
    // The forwarded packets of bearer 5 are marked with the QFI (TS 29.244 §8.2.89).
    let bodies = stand_in.modification_bodies();
    assert_eq!(ids(&bodies[0], CREATE_PDR), [0x105]);
    assert_ne!(qfi, 5);
    assert!(bodies[0].windows(5).any(|w| w == [0, 124, 0, 1, qfi]));
    assert_eq!(flows(), 1, "the move can still be cancelled");
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    until("the flow has ended", || flows() == 0).await;
    release_context(&reference, Release::ByAmf).await;
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// A PDN connection that began in EPS: a repeated preparation has the SM context and the tunnel of
/// the first one, also after a refusal. After its time in 5GS it goes to EPS and back like any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pdn_connection_goes_to_5gs_more_than_once_3698() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let sgw = Sgw::new().await;
    let pco = [0x80, 0x00, 0x1a, 0x01, 0x07];
    let answer = sgw.create(0xf1, IPV4, false, SGW_U, &pco).await;
    assert_eq!(cause(&answer), 16);
    let teid = teid_of(&answer);
    let sess = || {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let sess = ctx.sess_find_by_teid(teid).unwrap();
        let imsi = ctx.ue_find_by_id(sess.smf_ue_id).unwrap().imsi_bcd;
        (sess, format!("imsi-{imsi}"))
    };
    let (first, supi) = sess();
    let mut pdn = Gtp2PdnConnectionIe::new();
    pdn.add_ie(Gtp2ApnIe::from_string("internet").to_ie(0));
    pdn.add_ie(Gtp2EbiIe::new(5).to_ie(0));
    let own = Gtp2FTeidIe::new_ipv4(7, teid, [127, 0, 0, 1]);
    pdn.add_ie(own.to_ie(0));
    let mut octets = bytes::BytesMut::new();
    pdn.to_ie(0).encode(&mut octets);

    stand_in.clear_seen();
    let mut references = vec![];
    for _ in 0..2 {
        let resp = prepare(&supi, &octets, json!({})).await;
        assert_eq!(resp.status, 201);
        references.push(body_of(&resp)["smContextRef"].as_str().unwrap().to_string());
        let n2 = test_view::setup_request(&resp.http.parts[0].data);
        references.push(format!("{:x}", n2.ul.teid));
        if references.len() == 2 {
            refuse(&references[0]).await;
        }
    }
    assert_eq!(references[..2], references[2..]);
    assert_eq!(stand_in.modification_bodies().len(), 1, "one uplink tunnel");
    let reference = references.remove(0);
    assert_eq!(acknowledge(&reference, GNB, &[(5, false)]).await, [5]);
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    ends_settled().await;

    let (octets, _) = connection(&reference);
    sgw.modify(teid, SGW_U).await;
    let resp = prepare(&supi, &octets, json!({ "indirectForwardingFlag": true })).await;
    let body = body_of(&resp);
    assert_eq!(
        (resp.status, &body["smContextRef"]),
        (201, &json!(reference))
    );
    assert_eq!(body["pduSessionId"], 7);
    stand_in.clear_seen();
    let qfi = contexts_of(&supi)[0].1.qfi;
    assert_eq!(acknowledge(&reference, GNB, &[(qfi, true)]).await, [5]);
    let bodies = stand_in.modification_bodies();
    assert_eq!(ids(&bodies[0], CREATE_PDR), [0x105]);
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    let (now, _) = sess();
    assert_eq!((now.id, now.ipv4_addr), (first.id, first.ipv4_addr));
    assert!(!now.in_eps());
    release_context(&reference, Release::ByAmf).await;
    ends_settled().await;
}

/// A session from 5GS ends as a PDN connection does when its SGW-C has restarted, or when the UE's
/// next PDN connection has its bearer identity: with its SM context, everywhere. In 5GS neither of
/// the two touches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_session_ends_with_its_sgw_3701() {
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
    let amf = Amf::new().await;
    let restarted = || async {
        let now = std::time::Instant::now();
        let restart = gtp_path::SgwRestart {
            previous: 1,
            current: 2,
            old_seen_at: now,
        };
        let sgw = Ipv4Addr::LOCALHOST.into();
        gtp_handler::delete_pdn_connections_of_sgw(sgw, restart, "a test").await
    };
    // The UE of `Sgw::create`.
    let supi = "imsi-901970000045321";
    for (n, (requested, collides)) in
        (1..).zip([(IPV4, false), (IPV4V6, true), (IPV6, false), (IPV4, true)])
    {
        let (reference, _) = establish(supi, requested, amf.port).await;
        let (octets, teid) = connection(&reference);
        sgw.takes_over.set(Some(0x3701));
        sgw.modify(teid, SGW_U).await;
        // Back in 5GS it is none of the SGW-C's business.
        assert_eq!(prepare(supi, &octets, json!({})).await.status, 201);
        let qfi = contexts_of(supi)[0].1.qfi;
        acknowledge(&reference, GNB, &[(qfi, false)]).await;
        assert_eq!(ends(&reference, "COMPLETED").await, 200);
        assert_eq!(restarted().await.unwrap(), 0);
        assert_eq!(contexts_of(supi).len(), 1);

        sgw.modify(teid, SGW_U).await;
        let held = in_use();
        if collides {
            // The UE has a record from an earlier attach too.
            let ctx = smf_self();
            let imsi = [0x09, 0x91, 0x07, 0, 0, 0x54, 0x23, 0xf1];
            ctx.read().unwrap().ue_add_by_imsi(&imsi).unwrap();
        }
        if collides {
            // The UPF is slow: the new connection does not wait for the end of the old one.
            stand_in.delay_deletions(1_000);
            let started = std::time::Instant::now();
            let answer = sgw.create(0xf1, IPV4, false, SGW_U, &[]).await;
            assert_eq!(cause(&answer), 16);
            assert!(started.elapsed() < std::time::Duration::from_millis(900));
            assert!(contexts_of(supi).is_empty(), "{requested}");
            ends_settled().await;
            stand_in.delay_deletions(0);
            sgw.delete(teid_of(&answer)).await;
        } else {
            assert_eq!(restarted().await.unwrap(), 1);
            assert!(contexts_of(supi).is_empty(), "{requested}");
        }
        assert_ne!(held, (0, vec![]));
        until("the AMF is told", || sent(&amf.posts, "/status").len() == n).await;
        ends_settled().await;
        assert_eq!(lookup_upf_seid(&reference), None);
        assert_eq!((in_use(), tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    amf.server.stop().await.ok();
}
