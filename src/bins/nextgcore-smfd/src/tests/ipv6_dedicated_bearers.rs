//! Dedicated EPS bearers for the IPv6 packets of a UE, and their QoS flows after a move to 5GS
//! (#3542). The last test has a real UPF and packets.

use super::ipv6_pdn_connections::{cause, teid_of, Sgw, SGW_U};
use super::ipv6_sessions::{tunnel_to, udp, Configured, Gnb, RealUpf, BOTH, POOLS};
use super::iupf_e2e_tests::{bind_2152, has_net};
use super::moves_back_to_5gs::{acknowledge, body_of, ends, ids, prepare, CREATE_PDR, GNB};
use super::moves_from_eps::{at, of, PCO};
use super::moves_to_eps::ends_settled;
use super::session_release::until;
use super::*;
use crate::context::FlowDirection;
use crate::eps_bearer::{BitRates, Direction, LocalFlow, LocalPccRule};
use crate::eps_tft::{self, op, PacketFilter};
use crate::gtp_build::gtp2_message_type as kind;
use crate::pfcp_path::stand_in;
use nextgcore_gtp::v2::ie::Gtp2Ie;
use nextgcore_gtp::v2::{Gtp2IeType, Gtp2Message};
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use serde_json::json;
use std::net::{Ipv4Addr, Ipv6Addr};

const UPDATE_PDR: u16 = 9;
pub(super) const SGW_U_OF_6: (u32, Ipv4Addr) = (0x3546, Ipv4Addr::LOCALHOST);
const FROM_V6: &str = "permit out 17 from 2001:db8:99::1 5004 to assigned";
const FROM_V4: &str = "permit out 17 from 198.51.100.7 5004 to assigned";
pub(super) const FROM_ANY: &str = "permit out 17 from any 5004 to assigned";

pub(super) fn rule(flows: &[&str]) -> LocalPccRule {
    let rates = BitRates {
        uplink: 128_000,
        downlink: 128_000,
    };
    let flow = |description: &&str| LocalFlow {
        direction: Direction::Bidirectional,
        description: description.to_string(),
    };
    LocalPccRule {
        name: "media".into(),
        apn: None,
        qci: 1,
        arp: Default::default(),
        mbr: rates,
        gbr: rates,
        flows: flows.iter().map(flow).collect(),
    }
}

/// The PGW-C sends its own requests to the SGW-C of a test, until this is dropped.
pub(super) struct SgwPort;

impl SgwPort {
    pub(super) fn of(sgw: &Sgw) -> Self {
        gtp_path::set_sgw_port_for_test(Some(sgw.port()));
        Self
    }
}

impl Drop for SgwPort {
    fn drop(&mut self) {
        gtp_path::set_sgw_port_for_test(None);
    }
}

/// The SGW-C gives the bearer that the PGW-C asks for the identity 6.
async fn gets_bearer_6(sgw: &Sgw, answer: &Gtp2Message, sgw_u: (u32, Ipv4Addr)) {
    let asked = sgw.is_asked().await;
    assert_eq!(asked.header.message_type, kind::CREATE_BEARER_REQUEST);
    sgw.accepts(&asked, teid_of(answer), 6, sgw_u).await;
    until("bearer 6 is active", || flow_of_6(answer) == Some(QFI_OF_6)).await;
}

/// The highest QFI: the UE has it before the bearer has an identity.
pub(super) const QFI_OF_6: u8 = 63;

fn flow_of_6(answer: &Gtp2Message) -> Option<u8> {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    ctx.bearer_find_by_ebi(at(answer).id, 6).map(|b| b.qfi)
}

/// The value of the first `ie` in the grouped IE `octets`.
fn value(octets: &[u8], ie: u16) -> Option<&[u8]> {
    let mut at = octets;
    while at.len() >= 4 {
        let len = usize::from(u16::from_be_bytes([at[2], at[3]]));
        if at[..2] == ie.to_be_bytes() {
            return Some(&at[4..4 + len]);
        }
        at = &at[4 + len..];
    }
    None
}

/// The UE IP Address in the PDI of PDR `id`, which `bodies` create or update (`group`).
#[track_caller]
fn address_in(bodies: &[Vec<u8>], group: u16, id: u16) -> Vec<u8> {
    let mut found = vec![];
    for body in bodies {
        let mut at = &body[..];
        while at.len() >= 4 {
            let len = usize::from(u16::from_be_bytes([at[2], at[3]]));
            let pdr = &at[4..4 + len];
            if at[..2] == group.to_be_bytes() && value(pdr, 56) == Some(&id.to_be_bytes()) {
                let pdi = value(pdr, 2).expect("a PDI");
                found.push(value(pdi, 93).expect("a UE IP Address").to_vec());
            }
            at = &at[4 + len..];
        }
    }
    assert_eq!(found.len(), 1, "PDR {id:#x}");
    found.remove(0)
}

/// UE IP Address (TS 29.244 §8.2.62) of a destination.
fn as_destination(address: session_address::SessionAddress) -> Vec<u8> {
    let flags = 4 | u8::from(address.v6.is_some()) | u8::from(address.v4.is_some()) << 1;
    let mut value = vec![flags];
    value.extend(address.v4.iter().flat_map(|a| a.octets()));
    value.extend(address.v6.iter().flat_map(|a| a.octets()));
    value
}

pub(super) fn command(msg: &mut Gtp2Message, ebi: Option<u8>, operation: u8, flow: &str) {
    command_at(msg, ebi, operation, flow, 7);
}

pub(super) fn command_at(
    msg: &mut Gtp2Message,
    ebi: Option<u8>,
    operation: u8,
    flow: &str,
    precedence: u8,
) {
    let filter = PacketFilter {
        direction: FlowDirection::Bidirectional,
        identifier: 0,
        precedence,
        flow_description: flow.into(),
    };
    let tad = eps_tft::encode(operation, &[filter]).unwrap();
    let mut add = |t: Gtp2IeType, n, v: &[u8]| msg.add_ie(Gtp2Ie::from_slice(t as u8, n, v));
    add(Gtp2IeType::Ebi, 0, &[5]);
    if let Some(ebi) = ebi {
        add(Gtp2IeType::Ebi, 1, &[ebi]);
    }
    add(Gtp2IeType::Pti, 0, &[9]);
    add(Gtp2IeType::Tad, 0, &tad);
    // QCI 1, and four rates of 128 kbit/s.
    let mut qos = vec![1];
    qos.extend([0, 0, 0, 0, 128].repeat(4));
    add(Gtp2IeType::FlowQos, 0, &qos);
}

/// The downlink rule of a dedicated bearer has every address of the UE: when the bearer is
/// activated, when the UE changes its filters, as a QoS flow in 5GS, and there with two tunnels.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dedicated_bearer_has_every_address_of_the_ue_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let _port = SgwPort::of(&sgw);
    sgw.pgw.set_local_pcc_rules(vec![rule(&[FROM_ANY])]);
    for (ue, asked) in [(0xc1, IPV4), (0xc2, IPV4V6), (0xc3, IPV6)] {
        stand_in.clear_seen();
        let answer = sgw.create(ue, asked, true, SGW_U, &PCO).await;
        assert_eq!(cause(&answer), 16);
        gets_bearer_6(&sgw, &answer, SGW_U_OF_6).await;
        let address = at(&answer).address();
        assert_eq!(address.pdu_session_type(), asked);
        let expected = as_destination(address);
        let created = stand_in.modification_bodies();
        assert_eq!(address_in(&created, CREATE_PDR, 0x81), expected);

        stand_in.clear_seen();
        let own = if asked == IPV4 { FROM_V4 } else { FROM_V6 };
        let fill = |msg: &mut Gtp2Message| command(msg, Some(6), op::ADD_PACKET_FILTERS, own);
        let teid = teid_of(&answer);
        let update = sgw.ask(kind::BEARER_RESOURCE_COMMAND, teid, fill).await;
        assert_eq!(update.header.message_type, kind::UPDATE_BEARER_REQUEST);
        sgw.accepts(&update, teid, 6, SGW_U_OF_6).await;
        until("the UPF has the filters", || {
            !stand_in.modification_bodies().is_empty()
        })
        .await;
        let updated = stand_in.modification_bodies();
        assert_eq!(address_in(&updated, UPDATE_PDR, 0x81), expected);

        let (octets, supi) = of(&answer);
        let resp = prepare(&supi, &octets, json!({})).await;
        assert_eq!(resp.status, 201);
        let reference = body_of(&resp)["smContextRef"].as_str().unwrap().to_string();
        let taken = [(5, false), (QFI_OF_6, false)];
        assert_eq!(acknowledge(&reference, GNB, &taken).await, [5, 6]);
        stand_in.clear_seen();
        assert_eq!(ends(&reference, "COMPLETED").await, 200);
        let moved = stand_in.modification_bodies();
        assert_eq!(ids(&moved[0], CREATE_PDR), [0x36]);
        assert_eq!(address_in(&moved, CREATE_PDR, 0x36), expected);

        // Two tunnels at the gNB become one, by its indication, and by another move of the downlink.
        ends_settled().await;
        smf_self()
            .read()
            .unwrap()
            .sess_modify_by_sm_context_ref(&reference, |s| {
                s.dc_tunnel_fars = vec![DC_TUNNEL_FAR_BASE + 1];
            });
        let mut params = n4_build::SessionModificationParams::default();
        split_collapse(&at(&answer), &mut params);
        assert_eq!(params.replace_pdrs.len(), 1);
        assert_eq!(params.replace_pdrs[0].ue_ip_address, address.pdi(false));
        stand_in.clear_seen();
        let one = n2_transfer::golden::modify_indication_octets(GNB, &[5, QFI_OF_6], &[]);
        let resp = an_initiated_modification(&reference, &one).await;
        assert_eq!(resp.status, 200);
        let updated = stand_in.modification_bodies();
        assert_eq!(address_in(&updated, UPDATE_PDR, 0x36), expected);
        release_context(&reference, Release::ByAmf).await;
        ends_settled().await;
    }
}

/// Filters that no packet of the UE can match make no bearer, from a rule or from the UE. One that
/// can match is enough.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bearer_that_no_packet_can_match_is_refused_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let _port = SgwPort::of(&sgw);
    for (ue, asked, other) in [(0xd1, IPV4, FROM_V6), (0xd2, IPV6, FROM_V4)] {
        sgw.pgw.set_local_pcc_rules(vec![rule(&[other])]);
        let answer = sgw.create(ue, asked, true, SGW_U, &PCO).await;
        assert_eq!(cause(&answer), 16);
        assert!(sgw.has_no_request().await);
        stand_in.clear_seen();
        let fill = |msg: &mut Gtp2Message| command(msg, None, op::CREATE_NEW_TFT, other);
        let teid = teid_of(&answer);
        let refused = sgw.ask(kind::BEARER_RESOURCE_COMMAND, teid, fill).await;
        let failure = kind::BEARER_RESOURCE_FAILURE_INDICATION;
        assert_eq!(refused.header.message_type, failure);
        // "Semantic errors in packet filter(s)" (TS 29.274 §8.4).
        assert_eq!(cause(&refused), 76);
        assert_eq!(at(&answer).bearer_ids.len(), 1);
        assert!(stand_in.modification_bodies().is_empty());
        sgw.delete(teid).await;

        sgw.pgw.set_local_pcc_rules(vec![rule(&[FROM_V4, FROM_V6])]);
        let answer = sgw.create(ue, asked, true, SGW_U, &PCO).await;
        gets_bearer_6(&sgw, &answer, SGW_U_OF_6).await;
        sgw.delete(teid_of(&answer)).await;
    }
}

/// With a real UPF: a packet to the UE's prefix that matches the filter is in the tunnel of the
/// dedicated bearer, and another one in that of the default bearer. In 5GS both are in the gNB's.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_packets_use_their_bearer_through_a_real_upf_3542() {
    const TEST: &str = "ipv6_packets_use_their_bearer_through_a_real_upf_3542";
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
    let _port = SgwPort::of(&sgw);
    sgw.pgw.set_local_pcc_rules(vec![rule(&[FROM_V6])]);
    let n6 = real.upf.n6.1;
    let sends = |packet: &[u8]| {
        let written = unsafe { libc::write(n6, packet.as_ptr().cast(), packet.len()) };
        assert_eq!(written, packet.len() as isize);
    };
    for (ue, asked) in [(0xe1, IPV4V6), (0xe2, IPV6)] {
        let (socket, ip) = bind_2152(42).await;
        let default = Gnb(socket, ip, 0x700 + u32::from(ue));
        let (socket, ip) = bind_2152(42).await;
        let dedicated = Gnb(socket, ip, 0x780 + u32::from(ue));
        let answer = sgw
            .create(ue, asked, true, (default.2, default.1), &PCO)
            .await;
        assert_eq!(cause(&answer), 16);
        gets_bearer_6(&sgw, &answer, (dedicated.2, dedicated.1)).await;
        let six = at(&answer).address().v6.unwrap();
        let own = Ipv6Addr::from_bits(six.to_bits() | 0x1234_5678_9abc_def0);
        let media = udp("2001:db8:99::1".parse().unwrap(), own);
        let other = udp("2001:db8:99::2".parse().unwrap(), own);
        sends(&media);
        dedicated.gets("the media in EPS", |p| p == media).await;
        sends(&other);
        default.gets("the rest in EPS", |p| p == other).await;

        let (octets, supi) = of(&answer);
        let resp = prepare(&supi, &octets, json!({})).await;
        let reference = body_of(&resp)["smContextRef"].as_str().unwrap().to_string();
        let (socket, ip) = bind_2152(42).await;
        let gnb = Gnb(socket, ip, 0x800 + u32::from(ue));
        let taken = [(5, false), (QFI_OF_6, false)];
        acknowledge(&reference, (gnb.2, gnb.1.octets()), &taken).await;
        assert_eq!(ends(&reference, "COMPLETED").await, 200);
        for (packet, qfi) in [(&media, QFI_OF_6), (&other, 5)] {
            sends(packet);
            assert_eq!(gnb.gets_on_flow(packet).await, qfi);
        }
        release_context(&reference, Release::ByAmf).await;
        ends_settled().await;
    }
    drop(sgw);
    real.stop().await;
}

#[path = "options_in_bearer_responses.rs"]
mod options_in_bearer_responses;
