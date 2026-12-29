//! PDU sessions that their UE takes from EPS to 5GS without N26 (#3777, TS 23.502 §4.11.2.3), over
//! the Nsmf interface and the S5/S8 socket.

use super::ipv6_pdn_connections::{cause, teid_of, Sgw};
use super::ipv6_sessions::create;
use super::moves_to_eps::{ends_settled, establish, goes_to, session_of, Amf};
use super::moves_without_n26::{pco, supi};
use super::session_modification::part;
use super::*;
use crate::gtp_path::{set_sgw_port_for_test, S5S8_SERVER_FOR_TEST};
use crate::pfcp_path::stand_in;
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

/// The UE asks for the session with "existing PDU session".
async fn back(ue: u8) -> SbiResponse {
    let request = create(&supi(ue), 5, Some(IPV4), "EXISTING_PDU_SESSION");
    handle_sm_context_create(&request).await
}

/// The MME is asked to release the bearers once the downlink is at the NG-RAN, and not before
/// (steps 9 and 10).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_comes_back_leaves_eps_3777() {
    rig!(upf, sgw, amf);
    let (reference, _) = moved(&sgw, &amf, 0x10).await;
    let address = session_of(&reference).ipv4_addr;
    assert_eq!(back(0x10).await.status, 201);
    assert!(sgw.has_no_request().await);
    assert_eq!(
        gnb(&reference, "PDU_RES_SETUP_RSP", setup(0x502)).await,
        200
    );
    assert!(goes_to(
        upf.modification_bodies().last().unwrap(),
        0x502,
        HERE
    ));
    let sess = session_of(&reference);
    assert!(!sess.in_eps() && sess.ipv4_addr == address);
    let asked = sgw.is_asked().await;
    assert_eq!(asked.header.message_type, DELETE_BEARER_REQUEST);
}

/// Without N26 the UE gets no mapped EPS bearer contexts (TS 24.501 §6.1.4.2), also after the MME
/// gave the session an EPS bearer identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_comes_back_has_no_mapped_bearer_3777() {
    rig!(upf, sgw, amf);
    let _ = &upf;
    let _ = moved(&sgw, &amf, 0x10).await;
    let response = back(0x10).await;
    assert_eq!(response.status, 201);
    let mapped = lookup_policy_binding(&session_of_ref(&response))
        .unwrap()
        .mapped_eps_bearer_id;
    let n1 = part(&response, "n1SmMsg").unwrap();
    eprintln!("mapped EBI {mapped:?}, accept {n1:02x?}");
    assert_eq!(mapped, None);
}

fn session_of_ref(response: &SbiResponse) -> String {
    created_sm_context_ref(response).unwrap()
}

/// The NG-RAN has no resources for it: the session goes on in EPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_the_gnb_refuses_stays_in_eps_3777() {
    rig!(upf, sgw, amf);
    let (reference, teid) = moved(&sgw, &amf, 0x10).await;
    assert_eq!(back(0x10).await.status, 201);
    upf.clear_seen();
    let refused = vec![0x00];
    let status = gnb(&reference, "PDU_RES_SETUP_FAIL", refused).await;
    let sess = session_of(&reference);
    eprintln!(
        "status {status}, in EPS {}, takeover {:?}, downlink requests {}",
        sess.in_eps(),
        sess.takeover,
        upf.modification_bodies().len()
    );
    let again = sgw.create(0x10, IPV4, false, (0x606, HERE), &pco(5)).await;
    eprintln!("a further takeover: cause {}", cause(&again));
    let of_old = sgw.asked_to_modify(teid, (0x607, HERE)).await;
    eprintln!("Modify Bearer Request of the old SGW: cause {of_old}");
    assert!(sess.in_eps() && upf.modification_bodies().is_empty());
}

/// A PDN connection that began in EPS, whose UE gave it a PDU session ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_began_in_eps_comes_to_5gs_3777() {
    rig!(upf, sgw, amf);
    let _ = (&upf, &amf);
    let answer = sgw.create(0x10, IPV4, false, (0x600, HERE), &pco(5)).await;
    assert_eq!(cause(&answer), 16);
    let response = back(0x10).await;
    let n1 = part(&response, "n1SmMsg");
    eprintln!("status {}, N1 {n1:02x?}", response.status);
    assert_eq!(response.status, 201);
}
