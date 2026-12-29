//! PDU sessions that their UE takes from EPS to 5GS without N26 (#3777, TS 23.502 §4.11.2.3), over
//! the Nsmf interface and the S5/S8 socket.

use super::bearers_without_n26::in_eps;
use super::eps_flows::{binding, described, fars, mapped, release, voice, with, Net};
use super::ipv6_pdn_connections::{teid_of, Sgw};
use super::ipv6_sessions::create;
use super::moves_to_eps::{ends_settled, establish, goes_to, session_of, Amf};
use super::moves_without_n26::{pco, supi};
use super::session_modification::part;
use super::session_release::{sent, until};
use super::*;
use crate::eps_takeover::Takeover;
use crate::gtp_path::{set_sgw_port_for_test, S5S8_SERVER_FOR_TEST};
use crate::n2_transfer::test_view;
use crate::pfcp_path::stand_in;
use n4_build::pfcp_ie as ie;
use nextgcore_gtp::v2::{cause::EPS_TO_5GS_MOBILITY, Gtp2IeType, Gtp2Message};
use policy::pdu_session_type::IPV4;
use serde_json::json;
use std::net::Ipv4Addr;

const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;
const DELETE_BEARER_REQUEST: u8 = 99;

/// The S5/S8 server for the requests of the PGW-C, for the time of a test.
struct S5S8;

impl S5S8 {
    fn new(sgw: &Sgw) -> Self {
        set_sgw_port_for_test(Some(sgw.port()));
        *S5S8_SERVER_FOR_TEST.lock().unwrap() = Some(sgw.pgw.clone());
        Self
    }
}

impl Drop for S5S8 {
    fn drop(&mut self) {
        set_sgw_port_for_test(None);
        *S5S8_SERVER_FOR_TEST.lock().unwrap() = None;
    }
}

macro_rules! rig {
    ($upf:ident, $sgw:ident, $amf:ident) => {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        let _seeded = crate::context::SeededState::track();
        let $upf = stand_in::associated_upf().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        eps_iwk::set_for_test(false);
        let $sgw = Sgw::new().await;
        let _s5s8 = S5S8::new(&$sgw);
        let $amf = Amf::new().await;
    };
}

async fn gnb(reference: &str, kind: &str, transfer: Vec<u8>) -> u16 {
    let body = json!({ "n2SmInfoType": kind, "n2SmInfo": { "contentId": "n2SmInfo" } });
    let request = ho_update(reference, body, Some(transfer));
    handle_sm_context_update(reference, &request).await.status
}

fn setup(teid: u32) -> Vec<u8> {
    n2_transfer::golden::setup_response_octets((teid, HERE.octets()), &[1], &[])
}

/// A session of 5GS that the UE `ue` has taken to EPS, and the PGW-C's TEID for it.
async fn moved(sgw: &Sgw, amf: &Amf, ue: u8) -> (String, u32) {
    let (reference, _) = establish(&supi(ue), IPV4, amf.port).await;
    assert_eq!(
        gnb(&reference, "PDU_RES_SETUP_RSP", setup(0x501)).await,
        200
    );
    sgw.handover.set((true, false));
    let answer = sgw.create(ue, IPV4, false, (0x600, HERE), &pco(5)).await;
    let teid = teid_of(&answer);
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 16);
    ends_settled().await;
    assert!(session_of(&reference).in_eps());
    (reference, teid)
}

/// The UE asks for the session with "existing PDU session", over the AMF `amf`.
async fn back(supi: &str, amf: u16) -> SbiResponse {
    let mut request = create(supi, 5, Some(IPV4), "EXISTING_PDU_SESSION");
    let body = request.http.content.as_deref().unwrap();
    let mut body: serde_json::Value = serde_json::from_str(body).unwrap();
    body["smContextStatusUri"] = format!("http://127.0.0.1:{amf}/back").into();
    request.http.content = Some(body.to_string());
    handle_sm_context_create(&request).await
}

fn octet(message: &Gtp2Message, kind: Gtp2IeType) -> Option<u8> {
    let ie = message.get_ie(kind as u8, 0)?;
    ie.value.first().copied()
}

/// The SGW-C is asked to release the PDN connection, since its UE is in 5GS.
async fn is_released(sgw: &Sgw) {
    let asked = sgw.is_asked().await;
    assert_eq!(asked.header.message_type, DELETE_BEARER_REQUEST);
    assert_eq!(octet(&asked, Gtp2IeType::Cause), Some(EPS_TO_5GS_MOBILITY));
    assert_eq!(octet(&asked, Gtp2IeType::Ebi), Some(5));
}

fn buffers(body: &[u8]) -> bool {
    // Apply Action BUFF and NOCP.
    body.windows(5).any(|w| w == [0, 44, 0, 2, 0x0C])
        || body.windows(5).any(|w| w == [0, 44, 0, 1, 0x0C])
}

/// The MME is asked to release the bearers once the downlink is at the NG-RAN, and not before
/// (steps 9 and 10). The SGW does not answer: the session goes on, and can move again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_comes_back_leaves_eps_3777() {
    rig!(upf, sgw, amf);
    let (reference, _) = moved(&sgw, &amf, 0x10).await;
    let address = session_of(&reference).ipv4_addr;
    upf.clear_seen();
    assert_eq!(back(&supi(0x10), amf.port).await.status, 201);
    assert!(sgw.has_no_request().await);
    assert!(upf.modification_bodies().is_empty());
    let sess = session_of(&reference);
    assert!(sess.in_eps() && crate::release_in_eps::is_moving(&sess));

    let status = gnb(&reference, "PDU_RES_SETUP_RSP", setup(0x502)).await;
    assert_eq!(status, 200);
    let last = upf.modification_bodies().pop().unwrap();
    assert!(goes_to(&last, 0x502, HERE));
    let sess = session_of(&reference);
    assert!(!sess.in_eps() && sess.ipv4_addr == address);
    assert!(!crate::release_in_eps::is_moving(&sess));
    assert_eq!(binding(&reference).mapped_eps_bearer_id, None);
    is_released(&sgw).await;
    assert!(sent(&amf.posts, "/back").is_empty());

    let answer = sgw.create(0x10, IPV4, false, (0x608, HERE), &pco(5)).await;
    let teid = teid_of(&answer);
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 16);
    assert!(session_of(&reference).in_eps());
    assert_eq!(binding(&reference).mapped_eps_bearer_id, Some(5));
    ends_settled().await;
}

/// Without N26 the UE gets no mapped EPS bearer contexts (TS 24.501 §6.1.4.2), and the NG-RAN no
/// E-RAB IDs: neither for the default bearer nor for the flows that the MME gave one. The downlink
/// of those goes to the NG-RAN with the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_comes_back_has_no_mapped_bearer_3777() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(30)])).await;
    let _s5s8 = S5S8::new(&net.sgw);
    let supi = supi(0x50);
    let (reference, teid) = in_eps(&net, &supi).await;
    let asked = net.sgw.is_asked().await;
    net.sgw.accepts(&asked, teid, 7, (0x3807, HERE)).await;
    until("the flow has its bearer", || {
        binding(&reference).eps_bearer_ids() == [5, 7]
    })
    .await;

    let response = back(&supi, net.amf.port).await;
    assert_eq!(response.status, 201);
    let n1 = part(&response, "n1SmMsg").unwrap();
    assert!(mapped(&n1).is_empty());
    assert!(described(&n1).values().all(Option::is_none));
    let n2 = test_view::setup_request(&part(&response, "n2SmInfo").unwrap());
    assert_eq!(n2.flows.len(), 2);
    assert!(n2.flows.iter().all(|f| f.2.is_none()));
    // Until the NG-RAN has answered they are in use in EPS.
    assert_eq!(binding(&reference).eps_bearer_ids(), [5, 7]);

    net.upf.clear_seen();
    let status = gnb(&reference, "PDU_RES_SETUP_RSP", setup(0x502)).await;
    assert_eq!(status, 200);
    assert_eq!(
        fars(&net.upf.modification_bodies()[0], ie::REMOVE_FAR),
        [0xA7]
    );
    assert!(binding(&reference).eps_bearer_ids().is_empty());
    is_released(&net.sgw).await;
    release(&reference).await;
    net.end().await;
}

/// The NG-RAN does not set it up, what it says cannot be read, or the UPF refuses: the session goes on in EPS, with
/// its downlink, and the AMF has it no more. The UE can ask again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_the_gnb_refuses_stays_in_eps_3777() {
    rig!(upf, sgw, amf);
    let (reference, teid) = moved(&sgw, &amf, 0x10).await;
    let answers = [
        ("PDU_RES_SETUP_FAIL", vec![0, 0], 200),
        ("PDU_RES_SETUP_RSP", vec![0xFF], 403),
        ("PDU_RES_SETUP_RSP", setup(0x502), 504),
    ];
    for (n, (kind, transfer, expected)) in (1..).zip(answers) {
        upf.clear_seen();
        assert_eq!(back(&supi(0x10), amf.port).await.status, 201);
        if expected == 504 {
            upf.reject_modification(1);
        }
        assert_eq!(gnb(&reference, kind, transfer).await, expected, "{kind}");
        let sess = session_of(&reference);
        assert!(sess.in_eps() && matches!(sess.takeover, Takeover::Done));
        assert_eq!(
            upf.modification_bodies().is_empty(),
            expected != 504,
            "{kind}"
        );
        until("the AMF is told", || sent(&amf.posts, "/back").len() == n).await;
        let told = sent(&amf.posts, "/back").pop().unwrap();
        assert_eq!(told["statusInfo"]["resourceStatus"], "RELEASED");
        assert_eq!(binding(&reference).mapped_eps_bearer_id, Some(5));
        assert!(sgw.has_no_request().await);
    }
    sgw.modify(teid, (0x607, HERE)).await;

    assert_eq!(back(&supi(0x10), amf.port).await.status, 201);
    let status = gnb(&reference, "PDU_RES_SETUP_RSP", setup(0x502)).await;
    assert_eq!(status, 200);
    is_released(&sgw).await;
}

/// The AMF has given up on the request: the session goes on in EPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abandoned_request_leaves_the_session_in_eps_3777() {
    rig!(upf, sgw, amf);
    let _ = &upf;
    let (reference, teid) = moved(&sgw, &amf, 0x10).await;
    assert_eq!(back(&supi(0x10), amf.port).await.status, 201);
    spawn_abandoned_create_release(reference.clone());
    ends_settled().await;
    assert!(matches!(session_of(&reference).takeover, Takeover::Done));
    sgw.modify(teid, (0x607, HERE)).await;
}

/// The UE is idle again before the NG-RAN has answered: the downlink stays at the SGW, and moves
/// when the UE is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deactivation_on_the_way_leaves_the_downlink_3777() {
    rig!(upf, sgw, amf);
    let (reference, _) = moved(&sgw, &amf, 0x10).await;
    assert_eq!(back(&supi(0x10), amf.port).await.status, 201);
    upf.clear_seen();
    for state in ["DEACTIVATED", "ACTIVATING"] {
        let request = ho_update(&reference, json!({ "upCnxState": state }), None);
        let answer = handle_sm_context_update(&reference, &request).await;
        assert_eq!(answer.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(answer.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["upCnxState"], state);
        assert!(upf.modification_bodies().is_empty(), "{state}");
        assert!(session_of(&reference).in_eps());
    }
    let status = gnb(&reference, "PDU_RES_SETUP_RSP", setup(0x502)).await;
    assert_eq!(status, 200);
    assert!(!session_of(&reference).in_eps());
    is_released(&sgw).await;
}

/// The MME ends the PDN connection before the NG-RAN has answered: the session stays, and the UPF
/// buffers. Then the NG-RAN takes it or not. Nobody is asked to release a connection that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_whose_connection_ends_on_the_way_stays_3777() {
    rig!(upf, sgw, amf);
    for (ue, accepted) in [(0x10, true), (0x20, false)] {
        let (reference, teid) = moved(&sgw, &amf, ue).await;
        assert_eq!(back(&supi(ue), amf.port).await.status, 201);
        upf.clear_seen();
        if accepted {
            sgw.delete(teid).await;
        } else {
            // The SGW has restarted, or does not answer any more.
            let sess = session_of(&reference);
            crate::gtp_handler::delete_pdn_connection_locally(&sess, "a test").await;
        }
        until("the UPF buffers", || {
            upf.modification_bodies().iter().any(|b| buffers(b))
        })
        .await;
        until("the identity is forgotten", || {
            binding(&reference).mapped_eps_bearer_id.is_none()
        })
        .await;
        assert!(!session_of(&reference).in_eps());

        let (kind, transfer) = match accepted {
            true => ("PDU_RES_SETUP_RSP", setup(0x502)),
            false => ("PDU_RES_SETUP_FAIL", vec![0, 0]),
        };
        assert_eq!(gnb(&reference, kind, transfer).await, 200);
        let last = upf.modification_bodies().pop().unwrap();
        assert_eq!(goes_to(&last, 0x502, HERE), accepted);
        assert_eq!(buffers(&last), !accepted);
        let sess = session_of(&reference);
        assert!(!sess.in_eps() && matches!(sess.takeover, Takeover::No));
        assert!(sgw.has_no_request().await);
        release(&reference).await;
    }
}
