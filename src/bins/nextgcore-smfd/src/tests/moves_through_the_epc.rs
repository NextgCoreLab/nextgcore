//! #3703: a PDU session moves to EPS through the handlers of the MME, the SGW-C and this PGW-C,
//! each on its own sockets. The AMF, the SGW-U and the UPF are stand-ins; the AMF's Context
//! Response comes from the AMF's own builder.

use super::eps_transfer::container;
use super::moves_to_eps::{
    ends_settled, establish, goes_to, session_of, with_dedicated_bearer, Amf,
};
use super::session_release::until;
use super::*;
use crate::eps_transfer::Asked;
use crate::pfcp_path::stand_in;
use nextgcore_gtp::v2::xact::Gtp2XactConfig;
use nextgcore_gtp::v2::{Gtp2FTeidIe, Gtp2IeType, Gtp2Message, Gtp2PdnConnectionIe};
use nextgcore_mmed::context as mme;
use nextgcore_pfcp::header::{PfcpHeader, PfcpMessageType};
use nextgcore_pfcp::message::{
    AssociationSetupResponse, SessionEstablishmentRequest, SessionEstablishmentResponse,
};
use nextgcore_pfcp::types::{FSeid, NodeId, PfcpCause, SourceInterface};
use policy::pdu_session_type::IPV4;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;

const SGW_U: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 9);

/// An SGW-U that accepts the association and every session, and keeps the establishments.
async fn sgw_u() -> (SocketAddr, Arc<Mutex<Vec<SessionEstablishmentRequest>>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let kept: Arc<Mutex<Vec<_>>> = Default::default();
    let sink = kept.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            let mut body = bytes::Bytes::copy_from_slice(&buf[..len]);
            let Ok(asked) = PfcpHeader::decode(&mut body) else {
                continue;
            };
            let node = NodeId::new_ipv4(SGW_U.octets());
            let mut answer = bytes::BytesMut::new();
            let sequence = asked.sequence_number;
            let mut header = match asked.message_type {
                PfcpMessageType::AssociationSetupRequest => {
                    AssociationSetupResponse::new(node, PfcpCause::RequestAccepted, 1)
                        .encode(&mut answer);
                    PfcpHeader::new(PfcpMessageType::AssociationSetupResponse, sequence)
                }
                PfcpMessageType::SessionEstablishmentRequest => {
                    let request = SessionEstablishmentRequest::decode(&mut body).unwrap();
                    let seid = request.cp_f_seid.seid;
                    sink.lock().unwrap().push(request);
                    let mut accepted =
                        SessionEstablishmentResponse::new(PfcpCause::RequestAccepted);
                    accepted.node_id = Some(node);
                    accepted.up_f_seid = Some(FSeid::new_ipv4(0x3703, SGW_U.octets()));
                    accepted.encode(&mut answer);
                    let kind = PfcpMessageType::SessionEstablishmentResponse;
                    PfcpHeader::new_with_seid(kind, seid, sequence)
                }
                _ => continue,
            };
            let rest = if header.seid.is_some() { 12 } else { 4 };
            header.length = (rest + answer.len()) as u16;
            let mut out = bytes::BytesMut::new();
            header.encode(&mut out);
            out.extend_from_slice(&answer);
            socket.send_to(&out, from).await.unwrap();
        }
    });
    (address, kept)
}

/// The SGW-C with that SGW-U; `pgw_c` is this SMF. Returns its S11 address.
async fn sgw_c(sgw_u: SocketAddr, pgw_c: SocketAddr) -> SocketAddr {
    let settings = [
        ("SGWC_S11_BIND", "127.0.0.1:0".to_string()),
        ("SGWC_RESTART_COUNTER", "1".into()),
        ("SGWC_GTPU_ADVERTISE", SGW_U.to_string()),
        ("SGWC_PGW_S5C", pgw_c.to_string()),
    ];
    for (name, value) in &settings {
        std::env::set_var(name, value);
    }
    nextgcore_sgwcd::gtp_path::gtp_open().unwrap();
    for (name, _) in &settings {
        std::env::remove_var(name);
    }
    nextgcore_sgwcd::context::sgwc_self().set_sgwu_peers(vec![sgw_u]);
    let any = "127.0.0.1:0".parse().unwrap();
    let node = nextgcore_sgwcd::pfcp_path::SxaNode::open(any, Ipv4Addr::LOCALHOST)
        .await
        .unwrap();
    tokio::spawn(async move {
        let (_running, shutdown) = tokio::sync::watch::channel(false);
        node.run(shutdown).await;
    });
    let node = nextgcore_sgwcd::pfcp_path::sxa_node().unwrap();
    node.associate(sgw_u).await.unwrap();
    nextgcore_sgwcd::gtp_path::s11_server()
        .unwrap()
        .local_addr()
}

/// The MME, whose peers are fixed once its context exists.
fn mme(sgw_c: SocketAddr, amf: SocketAddr) {
    let file = std::env::temp_dir().join(format!("smfd-3703-mme-{}.yaml", std::process::id()));
    let config = format!(
        "mme:\n  gtpc:\n    client:\n      sgwc:\n        - address: {}\n          port: {}\n  \
         n26:\n    client:\n      amf:\n        - address: {}\n          port: {}\n",
        sgw_c.ip(),
        sgw_c.port(),
        amf.ip(),
        amf.port()
    );
    std::fs::write(&file, config).unwrap();
    let configured = mme::mme_context_init_with_config(file.to_str().unwrap());
    std::fs::remove_file(&file).unwrap();
    assert_eq!(configured, Ok(true));
    let any = "127.0.0.1:0";
    let s11 = nextgcore_mmed::gtp_path::GtpcServer::open(any, Gtp2XactConfig::default(), 1);
    assert!(nextgcore_mmed::gtp_path::install_server(s11.unwrap()));
    let n26 = nextgcore_mmed::n26_path::N26Server::open(
        any.parse().unwrap(),
        Gtp2XactConfig::default(),
        1,
        "127.0.0.1".parse().unwrap(),
    );
    assert!(nextgcore_mmed::n26_path::install_server(n26.unwrap()));
    std::env::set_var(nextgcore_mmed::n26_path::N26_ENV_VAR, "1");
    assert!(nextgcore_mmed::n26_path::init_from_env());
    std::env::remove_var(nextgcore_mmed::n26_path::N26_ENV_VAR);
}

/// A TAU Request of a UE from 5GS came: the MME asks the AMF for its context.
fn tau_request() -> u64 {
    let ctx = mme::mme_self();
    let enb = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
    let enb_ue_id = ctx.enb_ue_add(enb, 0x3703);
    let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
    ctx.enb_ue_associate_mme_ue(enb_ue_id, mme_ue_id);
    let plmn_id = mme::PlmnId::new("001", "01");
    if let Some(ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&mme_ue_id) {
        ue.tai = mme::EpsTai {
            plmn_id: plmn_id.clone(),
            tac: 1,
        };
    }
    let guti = mme::EpsGuti {
        plmn_id,
        mme_gid: 2,
        mme_code: 1,
        m_tmsi: 0x3703,
    };
    let tau = nextgcore_mmed::moved_ue::MovedTau {
        enb_ue_id,
        received: std::time::Instant::now(),
        active_flag: false,
        bearer_status: None,
    };
    nextgcore_mmed::n26_path::send_context_request(ctx, mme_ue_id, tau, &guti, &[], false).unwrap();
    mme_ue_id
}

/// The issue, end to end: after the TAU the UPF sends the downlink to the SGW-U, not to the gNB,
/// and the MME has the SGW-U's tunnel for the eNB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_downlink_goes_to_the_sgw_u_after_the_move_3703() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let pgw_c = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 1)
        .await
        .unwrap();
    let (sgw_u, rules) = sgw_u().await;
    let sgw_c = sgw_c(sgw_u, pgw_c.local_addr()).await;
    let n26 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    mme(sgw_c, n26.local_addr().unwrap());

    let amf = Amf::new().await;
    let supi = "imsi-001010000037031";
    let (reference, _) = establish(supi, IPV4, amf.port).await;
    with_dedicated_bearer(&reference, 7);
    upf.clear_seen();
    let mme_ue_id = tau_request();

    // The AMF answers with what this SMF gave it for the session.
    let mut buf = [0u8; 4096];
    let wait = std::time::Duration::from_secs(10);
    let got = tokio::time::timeout(wait, n26.recv_from(&mut buf)).await;
    let (len, at) = got.expect("a Context Request").unwrap();
    let request = Gtp2Message::decode(&mut bytes::Bytes::copy_from_slice(&buf[..len])).unwrap();
    let sender = request.get_ie(Gtp2IeType::FTeid as u8, 0).unwrap();
    let sender = Gtp2FTeidIe::decode(&sender.value).unwrap();
    let here = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let octets = container(&retrieve_sm_context(&reference, &Asked::default(), here));
    let pdn = Gtp2PdnConnectionIe::from_container(&octets).unwrap();
    let mut ue = nextgcore_amfd::context::AmfUe::new(0x3703, 1);
    ue.supi = Some(supi.into());
    ue.kamf = [0x37; 32];
    let response = nextgcore_amfd::n26_path::build_context_response(
        request.header.sequence_number,
        sender.teid,
        &ue,
        n26.local_addr().unwrap(),
        &[pdn],
    );
    n26.send_to(&response.encode(), at).await.unwrap();

    let ctx = mme::mme_self();
    until("the TAU is answered", || {
        let ue = ctx.mme_ue_find_by_id(mme_ue_id);
        let moved = ue.is_some_and(|ue| !ue.sess_list.is_empty());
        moved && !nextgcore_mmed::moved_ue::waits(mme_ue_id)
    })
    .await;

    // What the SGW-U was given: a tunnel toward the PGW-U and one toward the eNB per bearer.
    let rules = rules.lock().unwrap().clone();
    assert_eq!(rules.len(), 1);
    let own = |side: SourceInterface| -> Vec<u32> {
        let pdrs = rules[0].create_pdrs.iter();
        pdrs.filter(|p| p.pdi.source_interface == side)
            .map(|p| p.pdi.local_f_teid.as_ref().unwrap().teid)
            .collect()
    };
    let (from_pgw_u, from_enb) = (own(SourceInterface::Core), own(SourceInterface::Access));
    assert_eq!((from_pgw_u.len(), from_enb.len()), (2, 2));

    // The default bearer's is the downlink at the UPF, and this SMF has both.
    let bodies = upf.modification_bodies();
    assert_eq!(bodies.len(), 1);
    assert!(goes_to(&bodies[0], from_pgw_u[0], SGW_U));
    let bearers = eps_to_5gs::session_bearers(&session_of(&reference));
    let stored: Vec<_> = bearers
        .iter()
        .map(|b| (b.ebi, b.sgw_s5u_teid, b.sgw_s5u_ip.ipv4))
        .collect();
    let at_sgw_u = |ebi, teid| (ebi, teid, Some(SGW_U));
    assert_eq!(
        stored,
        [at_sgw_u(5, from_pgw_u[0]), at_sgw_u(7, from_pgw_u[1])]
    );

    // And the MME has the eNB's side.
    for (ebi, teid) in [5, 7].into_iter().zip(from_enb) {
        let bearer = ctx.bearer_of_ue_by_ebi(mme_ue_id, ebi).unwrap();
        assert_eq!(ctx.bearer_find_by_id(bearer).unwrap().sgw_s1u_teid, teid);
    }

    let released = handle_sm_context_release(&reference, None).await;
    assert_eq!(released.status, 204);
    ends_settled().await;
    nextgcore_mmed::gtp_path::server().unwrap().close();
    nextgcore_mmed::n26_path::server().unwrap().close();
    nextgcore_sgwcd::gtp_path::gtp_close();
    nextgcore_sgwcd::context::sgwc_self().set_pgw_s5c_peer(None);
    pgw_c.close();
    amf.server.stop().await.ok();
}
