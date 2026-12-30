//! The QoS flows of a session that its UE takes to EPS without N26 get their bearers there (#3801).

use super::eps_flows::{
    binding, ebis, established, far_of, fars, release, rule, video, voice, with, without_bearer,
    Net,
};
use super::ipv6_pdn_connections::teid_of;
use super::ipv6_sessions::{tunnel_to, Configured, BOTH, POOLS};
use super::moves_back_to_5gs::{acknowledge, connection, ends, prepare, GNB};
use super::moves_to_eps::{ends_settled, establish, goes_to, session_of};
use super::session_release::until;
use super::*;
use crate::gtp_path::{set_sgw_port_for_test, S5S8_SERVER_FOR_TEST};
use crate::n2_transfer::test_view;
use n4_build::pfcp_ie as ie;
use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2CauseIe, Gtp2Header, Gtp2IeType, Gtp2Message};
use policy::pdu_session_type::{IPV4, IPV4V6};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// The SUPI of the UE 0x50 of `Sgw::create`.
pub(super) const SUPI: &str = "imsi-9019700000453205";
const CREATE_BEARER: u8 = 95;
const DELETE_BEARER: u8 = 99;

/// A session with the PCF's `rules` that its UE has just taken to EPS: its reference and the
/// PGW-C's control TEID.
pub(super) async fn in_eps(net: &Net, supi: &str) -> (String, u32) {
    net.sgw.handover.set((true, false));
    set_sgw_port_for_test(Some(net.sgw.port()));
    *S5S8_SERVER_FOR_TEST.lock().unwrap() = Some(net.sgw.pgw.clone());
    let (reference, ..) = established(supi, &net.amf).await;
    net.amf.asked();
    let pco = [0x80, 0x00, 0x1A, 1, 5];
    let to = (0x3805, HERE);
    let teid = teid_of(&net.sgw.create(0x50, IPV4, false, to, &pco).await);
    net.sgw.modify(teid, to).await;
    (reference, teid)
}

async fn end(net: Net) {
    set_sgw_port_for_test(None);
    *S5S8_SERVER_FOR_TEST.lock().unwrap() = None;
    net.end().await;
}

fn context(asked: &Gtp2Message) -> Gtp2BearerContextIe {
    asked.bearer_context(0).unwrap().unwrap()
}

/// Refuse what the PGW-C has `asked`.
async fn refuse(net: &Net, asked: &Gtp2Message, teid: u32) {
    let (kind, sequence) = (asked.header.message_type + 1, asked.header.sequence_number);
    let mut msg = Gtp2Message::new(Gtp2Header::new(kind, teid, sequence));
    msg.add_ie(Gtp2CauseIe::new(94).to_ie(0));
    let mut bearer = Gtp2BearerContextIe::new();
    bearer.set_ebi(0);
    bearer.set_cause(&Gtp2CauseIe::new(94));
    msg.add_bearer_context(0, &bearer);
    net.sgw.send(&msg).await;
}

fn listed(reference: &str) -> Vec<u8> {
    let bearers = eps_to_5gs::session_bearers(&session_of(reference));
    bearers.iter().map(|b| b.ebi).collect()
}

/// The PDR of the downlink of rule `id`, and the QFI of its flow.
fn of_rule(reference: &str, id: &str) -> (u16, u8) {
    let rules = binding(reference).pcc_sdf;
    let rule = rules.iter().find(|r| r.rule_id == id).unwrap();
    (rule.dl_pdr_ids[0], rule.flow.unwrap().qfi)
}

/// Each flow gets a bearer, the GBR one first. The MME refuses one: its packets go over the
/// default bearer. The other one comes back to 5GS with the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_flows_get_their_bearers_from_the_mme_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[video(20), voice(30)])).await;
    let refused = without_bearer("mme");
    let (reference, teid) = in_eps(&net, SUPI).await;
    let (pdr, voice) = of_rule(&reference, "voice");
    let uplink = lookup_upf_ul_endpoint(&reference).unwrap();

    let asked = net.sgw.is_asked().await;
    assert_eq!(asked.header.message_type, CREATE_BEARER);
    assert_eq!(asked.header.teid, Some(0x150));
    let linked = asked.get_ie(Gtp2IeType::Ebi as u8, 0).unwrap();
    assert_eq!(linked.value[0], 5);
    let bearer = context(&asked);
    assert_eq!(bearer.ebi().unwrap(), 0, "the MME assigns it");
    let own = bearer.fteid(1).unwrap().unwrap();
    assert_eq!((own.teid, own.ipv4_addr), (uplink.0, Some(uplink.1)));
    let qos = bearer.get_ie(Gtp2IeType::BearerQos as u8, 0).unwrap();
    // ARP, QCI 1, and the four rates in kbit/s.
    assert_eq!(qos.value[1], 1);
    let rates: Vec<u64> = (qos.value[2..].chunks(5))
        .map(|r| r.iter().fold(0, |n, b| (n << 8) | u64::from(*b)))
        .collect();
    assert_eq!(rates, [128, 300_000, 64, 2_000]);
    let tft = bearer.get_ie(Gtp2IeType::BearerTft as u8, 0).unwrap();
    assert!(tft.value.windows(2).any(|w| w == 5000u16.to_be_bytes()));

    net.upf.clear_seen();
    net.sgw.accepts(&asked, teid, 7, (0x3807, HERE)).await;
    let asked = net.sgw.is_asked().await;
    let bodies = net.upf.modification_bodies();
    assert_eq!(bodies.len(), 1);
    assert!(goes_to(&bodies[0], 0x3807, HERE));
    assert_eq!(fars(&bodies[0], ie::CREATE_FAR), [0xA7]);
    let moved = std::collections::BTreeMap::from([(pdr, 0xA7)]);
    assert_eq!(far_of(&bodies[0], ie::UPDATE_PDR), moved);
    assert_eq!(
        listed(&reference),
        [5, 7, 0],
        "the last one is not there yet"
    );

    let tft = context(&asked);
    let tft = tft.get_ie(Gtp2IeType::BearerTft as u8, 0).unwrap();
    assert!(tft.value.windows(2).any(|w| w == 5002u16.to_be_bytes()));
    net.upf.clear_seen();
    refuse(&net, &asked, teid).await;
    until("the refusal is counted", || {
        without_bearer("mme") == refused + 1
    })
    .await;
    assert!(net.sgw.has_no_request().await);
    assert!(net.upf.modification_bodies().is_empty());
    assert_eq!(listed(&reference), [5, 7]);
    assert_eq!(binding(&reference).eps_bearer_ids(), [5, 7]);
    // Those are the MME's.
    assert!(net.amf.asked().is_empty());

    // The SGW gives the bearer another endpoint.
    net.sgw.handover.set((false, false));
    let all = [(5, 0x3815, HERE), (7, 0x3817, HERE)];
    let (cause, outcome) = net.sgw.asked_to_modify_bearers(teid, &all).await;
    assert_eq!((cause, outcome), (16, vec![(5, 16), (7, 16)]));

    let (octets, _) = connection(&reference);
    let resp = prepare(SUPI, &octets, json!({})).await;
    assert_eq!(resp.status, 201);
    let n2 = test_view::setup_request(&resp.http.parts[0].data);
    let qfi = binding(&reference).qfi;
    let e_rabs: Vec<_> = n2.flows.iter().map(|f| (f.0, f.2)).collect();
    assert_eq!(e_rabs, [(qfi, Some(5)), (voice, Some(7))]);
    let taken = [(qfi, false), (voice, false)];
    assert_eq!(acknowledge(&reference, GNB, &taken).await, [5, 7]);
    net.upf.clear_seen();
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    let bodies = net.upf.modification_bodies();
    assert_eq!(fars(&bodies[0], ie::REMOVE_FAR), [0xA7]);
    release_context(&reference, Release::ByAmf).await;
    ends_settled().await;
    end(net).await;
}

/// The SGW-C has accepted a bearer that this PGW-C cannot keep: it is deleted there, and the flow
/// goes on over the default bearer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bearer_that_is_not_kept_ends_at_the_sgw_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    let refused = without_bearer("mme");
    let (reference, teid) = in_eps(&net, SUPI).await;
    let is_deleted = |asked: &Gtp2Message, ebi: u8| {
        assert_eq!(asked.header.message_type, DELETE_BEARER);
        // The bearer (instance 1), and not the whole connection (instance 0).
        let ebis = asked.get_ie(Gtp2IeType::Ebi as u8, 1).unwrap();
        assert_eq!(ebis.value[0], ebi);
        assert!(asked.get_ie(Gtp2IeType::Ebi as u8, 0).is_none());
    };

    // The UPF does not take the downlink of the first one.
    let asked = net.sgw.is_asked().await;
    net.upf.reject_modification(1);
    net.sgw.accepts(&asked, teid, 7, (0x3807, HERE)).await;
    let deleted = net.sgw.is_asked().await;
    is_deleted(&deleted, 7);
    assert_eq!(binding(&reference).eps_bearer_ids(), [5]);
    assert!(!listed(&reference).contains(&7));
    net.sgw.accepts(&deleted, teid, 7, (0, HERE)).await;

    // The PCF takes the rule of the second one away while the MME asks the UE.
    let asked = net.sgw.is_asked().await;
    assert_eq!(asked.header.message_type, CREATE_BEARER);
    assert_eq!(without_bearer("mme"), refused + 1);
    let gone = json!({ "pccRules": { "video": null } });
    net.notify(&reference, gone).await;
    assert_eq!(listed(&reference), [5]);
    net.upf.clear_seen();
    net.sgw.accepts(&asked, teid, 8, (0x3808, HERE)).await;
    let deleted = net.sgw.is_asked().await;
    is_deleted(&deleted, 8);
    net.sgw.accepts(&deleted, teid, 8, (0, HERE)).await;
    assert!(net.sgw.has_no_request().await);
    assert!(net.upf.modification_bodies().is_empty());
    assert_eq!(without_bearer("mme"), refused + 1, "no flow is without one");
    assert_eq!(binding(&reference).eps_bearer_ids(), [5]);
    release_context(&reference, Release::ByAmf).await;
    ends_settled().await;
    end(net).await;
}

/// The session ends while the MME asks the UE for its first bearer. Nobody is asked for the
/// second one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_ends_gets_no_more_bearers_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    let refused = without_bearer("mme");
    let (reference, teid) = in_eps(&net, SUPI).await;
    let asked = net.sgw.is_asked().await;
    net.sgw.delete(teid).await;
    ends_settled().await;
    assert!(lookup_policy_binding(&reference).is_none());
    net.upf.clear_seen();
    net.sgw.accepts(&asked, teid, 7, (0x3807, HERE)).await;
    let deleted = net.sgw.is_asked().await;
    assert_eq!(deleted.header.message_type, DELETE_BEARER);
    net.sgw.accepts(&deleted, teid, 7, (0, HERE)).await;
    assert!(net.sgw.has_no_request().await);
    assert!(net.upf.modification_bodies().is_empty());
    assert_eq!(without_bearer("mme"), refused);
    end(net).await;
}

/// The limit of a session counts here too, and a flow that EPS cannot have is asked for nowhere.
/// The network has no N26, so the AMF was never asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limit_counts_without_n26_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let rates = json!({ "gbrUl": "1 Mbps", "gbrDl": "1 Mbps", "maxbrUl": "1 Mbps",
        "maxbrDl": "1 Mbps" });
    let no_qci: Value = rule("no-qci", 40, 5010, (86, 1), rates);
    let net = Net::new(with(&[voice(20), video(30), no_qci])).await;
    eps_iwk::set_for_test(false);
    crate::eps_flows::configure(2);
    let before = (without_bearer("limit"), without_bearer("no_equivalent"));
    let (reference, teid) = in_eps(&net, SUPI).await;
    let asked = net.sgw.is_asked().await;
    net.sgw.accepts(&asked, teid, 6, (0x3806, HERE)).await;
    until("the flow has it", || ebis(&reference).contains(&Some(6))).await;
    assert!(net.sgw.has_no_request().await);
    let now = (without_bearer("limit"), without_bearer("no_equivalent"));
    assert_eq!(now, (before.0 + 1, before.1 + 1));
    crate::eps_flows::configure(crate::eps_flows::DEFAULT_PER_SESSION);
    release(&reference).await;
    end(net).await;
}

/// What a session or its flow is when the answer of the MME comes, so that the bearer has no use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_bearer_has_no_use_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20)])).await;
    let refused = without_bearer("mme");
    type Change = (fn(&mut context::SmfSess), fn(&mut context::PolicyBinding));
    let cases: [(&str, Change); 5] = [
        ("back in 5GS", (|s| s.is_in_5gs(), |_| ())),
        (
            "on its way back",
            (|s| s.handover.eps_to_5gs = true, |_| ()),
        ),
        ("another SGW", (|s| s.sgw_s5c_teid += 1, |_| ())),
        (
            "being released",
            (|_| (), |b| b.release_command = Some(vec![])),
        ),
        ("has one", (|_| (), |b| b.qos_flows[0].ebi = Some(9))),
    ];
    for (what, (session, policy)) in cases {
        let (reference, teid) = in_eps(&net, SUPI).await;
        let asked = net.sgw.is_asked().await;
        let id = session_of(&reference).id;
        let ctx = smf_self();
        ctx.read().unwrap().sess_modify(id, session);
        crate::session_modification::update_binding(&reference, policy);
        let before = ebis(&reference);
        net.upf.clear_seen();
        net.sgw.accepts(&asked, teid, 7, (0x3807, HERE)).await;
        let deleted = net.sgw.is_asked().await;
        assert_eq!(deleted.header.message_type, DELETE_BEARER, "{what}");
        net.sgw.accepts(&deleted, teid, 7, (0, HERE)).await;
        assert!(net.upf.modification_bodies().is_empty(), "{what}");
        assert_eq!(ebis(&reference), before, "{what}");
        assert_eq!(listed(&reference), [5], "{what}");
        release_context(&reference, Release::ByAmf).await;
        ends_settled().await;
        net.sgw.pgw.abandon_outstanding_for_test().await;
        while !net.sgw.has_no_request().await {}
    }
    assert_eq!(without_bearer("mme"), refused, "nothing was refused");
    end(net).await;
}

/// An MME that assigns an identity twice: the second bearer goes. With that of the default bearer
/// nothing may be deleted, since that would end the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_that_is_in_use_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let third = rule("third", 40, 5010, (6, 9), json!({}));
    let net = Net::new(with(&[voice(20), video(30), third])).await;
    let refused = without_bearer("mme");
    let (reference, teid) = in_eps(&net, SUPI).await;
    let asked = net.sgw.is_asked().await;
    net.sgw.accepts(&asked, teid, 7, (0x3807, HERE)).await;
    let asked = net.sgw.is_asked().await;
    net.sgw.accepts(&asked, teid, 5, (0x3808, HERE)).await;
    let asked = net.sgw.is_asked().await;
    assert_eq!(asked.header.message_type, CREATE_BEARER);
    net.sgw.accepts(&asked, teid, 7, (0x3809, HERE)).await;
    let deleted = net.sgw.is_asked().await;
    assert_eq!(deleted.header.message_type, DELETE_BEARER);
    net.sgw.accepts(&deleted, teid, 7, (0, HERE)).await;
    until("both are counted", || without_bearer("mme") == refused + 2).await;
    assert_eq!(listed(&reference), [5, 7]);
    release_context(&reference, Release::ByAmf).await;
    ends_settled().await;
    end(net).await;
}

/// A flow with IPv6 filters gets its bearer from the MME too (#3818).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_with_ipv6_filters_gets_its_bearer_3818() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let mut flow = voice(20);
    let server: std::net::Ipv6Addr = "2001:db8:99::1".parse().unwrap();
    let description = format!("permit out 17 from {server} 5000 to assigned");
    flow["pccRules"]["voice"]["flowInfos"][0]["flowDescription"] = description.into();
    let net = Net::new(with(&[flow])).await;
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&net.upf.client, true).await;
    net.sgw.handover.set((true, false));
    set_sgw_port_for_test(Some(net.sgw.port()));
    *S5S8_SERVER_FOR_TEST.lock().unwrap() = Some(net.sgw.pgw.clone());
    let (reference, _) = establish(SUPI, IPV4V6, net.amf.port).await;
    let pco = [0x80, 0x00, 0x1A, 1, 5];
    let to = (0x3805, HERE);
    let teid = teid_of(&net.sgw.create(0x50, IPV4V6, true, to, &pco).await);
    net.sgw.modify(teid, to).await;

    let asked = net.sgw.is_asked().await;
    assert_eq!(asked.header.message_type, CREATE_BEARER);
    let bearer = context(&asked);
    let tft = bearer.get_ie(Gtp2IeType::BearerTft as u8, 0).unwrap();
    // IPv6 remote address/prefix length (TS 24.008 Table 10.5.162).
    let remote = [&[0x21][..], &server.octets(), &[128]].concat();
    assert!(tft.value.windows(remote.len()).any(|w| w == remote));
    net.upf.clear_seen();
    net.sgw.accepts(&asked, teid, 7, (0x3807, HERE)).await;
    until("its downlink", || !net.upf.modification_bodies().is_empty()).await;
    assert!(goes_to(&net.upf.modification_bodies()[0], 0x3807, HERE));
    until("the bearer", || listed(&reference) == [5, 7]).await;
    net.sgw.delete(teid).await;
    ends_settled().await;
    end(net).await;
}
