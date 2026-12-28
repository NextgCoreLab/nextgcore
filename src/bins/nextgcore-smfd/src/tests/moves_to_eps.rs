//! PDU sessions that move to EPS over N26 (#3700), also with IPv6 (#3542). The last test has a real UPF and
//! packets.

use super::eps_transfer::{container, refusal, PGW_C};
use super::ipv6_pdn_connections::Sgw;
use super::ipv6_sessions::{
    create, from_gnb, in_use, is_advertisement, tunnel_to, udp, Configured, Gnb, RealUpf, BOTH,
    POOLS,
};
use super::iupf_e2e_tests::{bind_2152, has_net, n6_read};
use super::moves_back_to_5gs::{acknowledge, connection, ends, prepare};
use super::session_modification::part;
use super::session_release::{contexts_of, sent, until, Posts};
use super::*;
use crate::eps_transfer::Asked;
use crate::pfcp_path::stand_in;
use nextgcore_gtp::v2::Gtp2PdnConnectionIe;
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use serde_json::json;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU16, AtomicU8};
use std::sync::Arc;
use std::time::Duration;

/// Wait for the releases, then for the policy deletions that they start: those count apart.
pub(super) async fn ends_settled() {
    side_effects_settled().await;
    settle_sm_policy_deletes_for_test().await;
}

/// An AMF that records its requests.
pub(super) struct Amf {
    pub(super) server: nextgcore_sbi::server::SbiServer,
    pub(super) port: u16,
    pub(super) posts: Posts,
    /// The EPS bearer identity it gives the next session.
    gives: Arc<AtomicU8>,
    /// The status of its other answers; 0 for none at all.
    answers: Arc<AtomicU16>,
}

impl Amf {
    pub(super) async fn new() -> Self {
        let posts: Posts = Default::default();
        let gives = Arc::new(AtomicU8::new(5));
        let answers = Arc::new(AtomicU16::new(204));
        let shared = (posts.clone(), gives.clone(), answers.clone());
        let answer = move |req: SbiRequest| {
            let (sink, gives, answers) = shared.clone();
            async move {
                let body = req.http.content.as_deref().unwrap_or("null");
                let body: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
                let asks = body["arpList"].is_array();
                sink.lock().unwrap().push((req.header.uri, body));
                if asks {
                    let ebi = gives.load(Ordering::SeqCst);
                    let given = json!({ "assignedEbiList": [{ "epsBearerId": ebi }] });
                    return SbiResponse::with_status(200)
                        .with_body(given.to_string(), "application/json");
                }
                match answers.load(Ordering::SeqCst) {
                    0 => std::future::pending().await,
                    status => SbiResponse::with_status(status),
                }
            }
        };
        let (server, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(answer).await;
        Self {
            server,
            port: at.port(),
            posts,
            gives,
            answers,
        }
    }

    pub(super) fn gives(&self, ebi: u8) {
        self.gives.store(ebi, Ordering::SeqCst);
    }

    /// The EPS bearer identities that it got back.
    fn got_back(&self) -> Vec<serde_json::Value> {
        let lists = sent(&self.posts, "/assign-ebi").into_iter();
        lists
            .filter_map(|mut b| b["releasedEbiList"].as_array_mut().map(std::mem::take))
            .flatten()
            .collect()
    }
}

/// An AMF's request for a new session 5 of the type `requested`.
fn request(supi: &str, requested: u8, amf: u16, path: &str) -> SbiRequest {
    let mut request = create(supi, 5, Some(requested), "INITIAL_REQUEST");
    let body = request.http.content.as_deref().unwrap();
    let mut body: serde_json::Value = serde_json::from_str(body).unwrap();
    body["smContextStatusUri"] = format!("http://127.0.0.1:{amf}{path}").into();
    request.http.content = Some(body.to_string());
    request
}

/// A new session of the type `requested`, and the N1 message that accepts it.
pub(super) async fn establish(supi: &str, requested: u8, amf: u16) -> (String, Vec<u8>) {
    let resp = handle_sm_context_create(&request(supi, requested, amf, "/status")).await;
    assert_eq!(resp.status, 201);
    ends_settled().await;
    let (reference, _) = contexts_of(supi).remove(0);
    (reference, part(&resp, "n1SmMsg").unwrap().to_vec())
}

pub(super) fn session_of(reference: &str) -> context::SmfSess {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    ctx.sess_find_by_sm_context_ref(reference).unwrap()
}

/// What the MME gets for the session, over the AMF.
fn moved(reference: &str) -> Gtp2PdnConnectionIe {
    let octets = container(&retrieve_sm_context(reference, &Asked::default(), PGW_C));
    let ie = Gtp2PdnConnectionIe::from_container(&octets).unwrap();
    Gtp2PdnConnectionIe::decode(&ie.value).unwrap()
}

/// Each IP session gets an EPS bearer identity, and the MME its addresses. A move that is
/// refused, or that the MME does not finish, changes nothing: neither here nor at the UPF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_a_prefix_can_move_to_eps_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOLS, BOTH);
    let tunnel = tunnel_to(&stand_in.client, true).await;
    let amf = Amf::new().await;
    for (n, (requested, v4, v6)) in (1..).zip([
        (IPV4, true, false),
        (IPV4V6, true, true),
        (IPV6, false, true),
    ]) {
        let supi = format!("imsi-00101000003542{n}");
        let (reference, accept) = establish(&supi, requested, amf.port).await;
        // The mapped EPS bearer context: IEI, length, bearer 5 (TS 24.501 §9.11.4.8).
        let mapped = |w: &[u8]| w[..2] == [0x75, 0] && w[3] == 0x50;
        assert!(accept.windows(4).any(mapped), "{requested}");
        let state = || {
            let (_, b) = contexts_of(&supi).remove(0);
            let uplink = lookup_upf_ul_endpoint(&reference);
            let tunnels = tunnel.open_for_test().0;
            (b.ue_address(), b.router, uplink, tunnels, in_use())
        };
        let before = state();
        assert_eq!((before.0.v4.is_some(), before.0.v6.is_some()), (v4, v6));
        stand_in.clear_seen();

        let kept_back = Asked::of(Some(r#"{"notToTransferEbiList":[5]}"#));
        let refused = refusal(&retrieve_sm_context(&reference, &kept_back, PGW_C));
        assert_eq!(refused, (403, "DEFAULT_EBI_NOT_TRANSFERRED".into()));
        let pdn = moved(&reference);
        assert_eq!(pdn.linked_ebi().unwrap(), 5);
        assert_eq!(pdn.ipv4_address(), before.0.v4.map(|a| a.octets()));
        // The interface identifier is the one of the accept.
        let six = (before.0.v6).map(|p| Ipv6Addr::from_bits(p.to_bits() | 2).octets());
        assert_eq!(pdn.ipv6_address(), six);

        assert_eq!(state(), before);
        assert!(stand_in.modification_bodies().is_empty());
        let released = handle_sm_context_release(&reference, None).await;
        assert_eq!(released.status, 204);
        ends_settled().await;
        assert_eq!((in_use(), tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    assert!(sent(&amf.posts, "/status").is_empty());
    amf.server.stop().await.ok();
}

/// The MME ends a PDN connection that came from 5GS: the SM context goes with it, and the AMF
/// is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_session_that_ends_in_eps_leaves_nothing_3700() {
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
        let supi = format!("imsi-00101000003543{n}");
        let (reference, _) = establish(&supi, requested, amf.port).await;
        let teid = moved(&reference).pgw_s5s8_control_fteid().unwrap().teid;
        sgw.modify(teid, (0x3542, Ipv4Addr::LOCALHOST)).await;
        assert_eq!(contexts_of(&supi).len(), 1);
        // The UPF was asked under its own SEID.
        let upf = lookup_upf_seid(&reference);
        let sess = session_of(&reference);
        assert_eq!((upf.is_some(), Some(sess.upf_n4_seid)), (true, upf));
        sgw.delete(teid).await;
        assert!(contexts_of(&supi).is_empty(), "{requested}");
        until("the AMF is told", || sent(&amf.posts, "/status").len() == n).await;
        ends_settled().await;
        assert_eq!(lookup_upf_seid(&reference), None);
        assert_eq!((in_use(), tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    for told in sent(&amf.posts, "/status") {
        assert_eq!(told["statusInfo"]["resourceStatus"], "RELEASED");
    }
    amf.server.stop().await.ok();
}

/// A UPF that refuses the new downlink or does not answer: the SMF refuses it too, and the session
/// stays as it was until the SGW-C asks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_downlink_that_the_upf_does_not_take_is_not_accepted_3700() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf_timed(Duration::from_millis(500), 1).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let sgw = Sgw::new().await;
    let amf = Amf::new().await;
    let (reference, _) = establish("imsi-001010000037001", IPV4, amf.port).await;
    let teid = moved(&reference).pgw_s5s8_control_fteid().unwrap().teid;
    let downlink = || eps_to_5gs::session_bearers(&session_of(&reference))[0].sgw_s5u_teid;
    stand_in.reject_modification(1);
    let to = (0x3700, Ipv4Addr::LOCALHOST);
    assert_eq!(sgw.asked_to_modify(teid, to).await, 72);
    assert_eq!(downlink(), 0);
    stand_in.delay_modifications(2_000);
    assert_eq!(sgw.asked_to_modify(teid, to).await, 72);
    assert_eq!(downlink(), 0);
    stand_in.delay_modifications(0);
    // Its association is down after that, so until it is back nothing is sent at all.
    let sent = stand_in.modification_bodies().len();
    assert_eq!(sgw.asked_to_modify(teid, to).await, 72);
    assert_eq!(
        (stand_in.modification_bodies().len(), downlink()),
        (sent, 0)
    );
    stand_in.client.associate().await.unwrap();
    sgw.modify(teid, to).await;
    assert_eq!(downlink(), 0x3700);
    assert_eq!(
        handle_sm_context_release(&reference, None).await.status,
        204
    );
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// Give the session of `reference` a dedicated bearer `ebi` with a TFT.
pub(super) fn with_dedicated_bearer(reference: &str, ebi: u8) {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let sess = ctx.sess_find_by_sm_context_ref(reference).unwrap();
    let bearer = ctx.bearer_add(sess.id).unwrap();
    ctx.bearer_modify(bearer.id, |b| {
        (b.ebi, b.qfi) = (ebi, ebi);
        b.qos.index = 1;
        b.qos.arp_priority_level = 2;
        (b.qos.mbr_uplink, b.qos.mbr_downlink) = (128_000, 256_000);
        (b.qos.gbr_uplink, b.qos.gbr_downlink) = (64_000, 96_000);
    });
    let mut filter = ctx.pf_add(bearer.id).unwrap();
    filter.identifier = 1;
    filter.flow_description = Some("permit out 17 from 192.0.2.1 5000 to assigned".into());
    assert!(ctx.pf_update(&filter));
}

/// The Outer Header Creation of a FAR that sends to `teid` at `address`.
pub(super) fn goes_to(body: &[u8], teid: u32, address: Ipv4Addr) -> bool {
    let mut ie = vec![0, 84, 0, 10, 1, 0];
    ie.extend(teid.to_be_bytes());
    ie.extend(address.octets());
    body.windows(ie.len()).any(|w| w == ie)
}

/// The SGW-C names all bearers in one request. The downlink follows the default one, wherever it
/// stands, and each bearer gets its own cause.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_bearer_of_a_moved_session_is_modified_3703() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let sgw = Sgw::new().await;
    let amf = Amf::new().await;
    let (reference, _) = establish("imsi-001010000037032", IPV4, amf.port).await;
    with_dedicated_bearer(&reference, 7);
    let teid = moved(&reference).pgw_s5s8_control_fteid().unwrap().teid;
    let endpoints = || {
        let bearers = eps_to_5gs::session_bearers(&session_of(&reference)).into_iter();
        bearers.map(|b| (b.ebi, b.sgw_s5u_teid)).collect::<Vec<_>>()
    };
    let to = Ipv4Addr::LOCALHOST;
    stand_in.clear_seen();

    // Bearer 9 does not exist.
    let asked = [(7, 0x3707, to), (9, 0x3709, to), (5, 0x3705, to)];
    let (cause, outcome) = sgw.asked_to_modify_bearers(teid, &asked).await;
    assert_eq!((cause, outcome), (17, vec![(7, 16), (9, 64), (5, 16)]));
    assert_eq!(endpoints(), [(5, 0x3705), (7, 0x3707)]);
    let bodies = stand_in.modification_bodies();
    assert_eq!(bodies.len(), 1);
    assert!(goes_to(&bodies[0], 0x3705, to), "the default bearer's");

    // A dedicated bearer alone does not take the downlink of the session with it.
    let (cause, _) = sgw.asked_to_modify_bearers(teid, &[(7, 0x3717, to)]).await;
    assert_eq!((cause, stand_in.modification_bodies().len()), (16, 1));
    assert_eq!(endpoints(), [(5, 0x3705), (7, 0x3717)]);

    let (cause, outcome) = sgw.asked_to_modify_bearers(teid, &[(9, 1, to)]).await;
    assert_eq!((cause, outcome), (64, vec![(9, 64)]));
    let released = handle_sm_context_release(&reference, None).await;
    assert_eq!(released.status, 204);
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// The UE is back in 5GS, with a new session of the same ID, while the old one still ends. Neither
/// the AMF, the PCF nor the UDM hears anything that would end the new one. In the second case the
/// AMF knows the sessions apart, by the URI and by the EPS bearer identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_in_eps_spares_a_new_session_in_5gs_3700() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let amf = Amf::new().await;
    let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    for (n, path, ebi) in [(1, "/status", 5), (2, "/new", 6)] {
        eps_iwk::set_for_test(true);
        amf.posts.lock().unwrap().clear();
        amf.gives.store(5, Ordering::SeqCst);
        seen.lock().unwrap().clear();
        stand_in.clear_seen();
        let supi = format!("imsi-00101000003545{n}");
        let (old, _) = establish(&supi, IPV4V6, amf.port).await;
        let teid = moved(&old).pgw_s5s8_control_fteid().unwrap().teid;
        sgw.modify(teid, (0x3542, Ipv4Addr::LOCALHOST)).await;

        amf.gives.store(ebi, Ordering::SeqCst);
        stand_in.delay_deletions(500);
        sgw.delete(teid).await;
        assert!(contexts_of(&supi).is_empty());
        let resp = handle_sm_context_create(&request(&supi, IPV4V6, amf.port, path)).await;
        assert_eq!(resp.status, 201);
        ends_settled().await;
        stand_in.delay_deletions(0);

        let (new, binding) = contexts_of(&supi).remove(0);
        assert_ne!(new, old);
        assert_eq!(binding.mapped_eps_bearer_id, Some(ebi));
        let left = Leftovers1874::read(&seen, &stand_in, &supi);
        assert_eq!(
            (left.n4, left.sm_policy, left.uecm),
            ((2, 1), (2, 1), (2, 0))
        );
        let told = sent(&amf.posts, path).len();
        let old_told = sent(&amf.posts, "/status").len();
        assert_eq!((told, old_told), (0, n - 1));
        let back = amf.got_back();
        assert_eq!(back, vec![json!(5); n - 1]);
        // It works on, in both.
        assert!(lookup_upf_seid(&new).is_some());
        assert_eq!(moved(&new).linked_ebi().unwrap(), ebi);
        assert_eq!(handle_sm_context_release(&new, None).await.status, 204);
        ends_settled().await;
        let left = Leftovers1874::read(&seen, &stand_in, &supi);
        assert_eq!(
            (left.n4, left.sm_policy, left.uecm),
            ((2, 2), (2, 2), (2, 1))
        );
    }
    peers.stop().await.ok();
    amf.server.stop().await.ok();
}

/// An AMF that has dropped the UE answers 404, or not at all: the SGW-C has its answer at once, the
/// rest is over soon, and nothing is sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_amf_without_the_ue_does_not_hold_the_end_in_eps_3700() {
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
    for (n, status) in [(1, 404), (2, 0)] {
        let supi = format!("imsi-00101000003546{n}");
        amf.answers.store(204, Ordering::SeqCst);
        let (reference, _) = establish(&supi, IPV4V6, amf.port).await;
        let teid = moved(&reference).pgw_s5s8_control_fteid().unwrap().teid;
        sgw.modify(teid, (0x3542, Ipv4Addr::LOCALHOST)).await;
        amf.answers.store(status, Ordering::SeqCst);
        amf.posts.lock().unwrap().clear();
        let started = std::time::Instant::now();
        sgw.delete(teid).await;
        assert!(started.elapsed() < Duration::from_secs(2));
        // Two requests, connected at once: at most 3 s each for the answer.
        drain_release_side_effects(Duration::from_secs(9)).await;
        assert_eq!(RELEASE_SIDE_EFFECTS_RUNNING.load(Ordering::SeqCst), 0);
        assert!(contexts_of(&supi).is_empty());
        assert_eq!((in_use(), tunnel.open_for_test().1), ((0, vec![]), 0));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(sent(&amf.posts, "/status").len(), 1);
        assert_eq!(amf.got_back(), [json!(5)]);
        assert_eq!(amf.posts.lock().unwrap().len(), 2);
    }
    amf.server.stop().await.ok();
}

/// With a real UPF: the MME asks for the session and does not go on, and the UE keeps its prefix
/// at the gNB. Then it moves, once connected and once idle: the prefix is the same, the UE is
/// told it at the SGW-U, asked and unasked, and its packets go both ways.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packets_follow_a_session_to_eps_through_a_real_upf_3542() {
    const TEST: &str = "packets_follow_a_session_to_eps_through_a_real_upf_3542";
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
    let amf = Amf::new().await;
    let to = (real.upf.ip, 2152);
    let solicitation = ndp::packet(
        "fe80::2".parse().unwrap(),
        "ff02::2".parse().unwrap(),
        vec![133, 0, 0, 0, 0, 0, 0, 0],
    );
    for (n, requested, idle) in [(1, IPV4V6, false), (2, IPV6, true)] {
        let supi = format!("imsi-00101000003544{n}");
        let (reference, _) = establish(&supi, requested, amf.port).await;
        let (_, binding) = contexts_of(&supi).remove(0);
        let six = binding.ue_ipv6.unwrap();
        let advertised = |p: &[u8]| is_advertisement(p, six);
        let (socket, ip) = bind_2152(42).await;
        let gnb = Gnb(socket, ip, 0x700 + n);
        let endpoint = (gnb.2, gnb.1.octets());
        let setup = n2_transfer::golden::setup_response_octets(endpoint, &[binding.qfi], &[]);
        let transfer = json!({
            "n2SmInfoType": "PDU_RES_SETUP_RSP",
            "n2SmInfo": { "contentId": "n2SmInfo" },
        });
        let request = ho_update(&reference, transfer, Some(setup));
        let resp = handle_sm_context_update(&reference, &request).await;
        assert_eq!(resp.status, 200);
        gnb.gets("the prefix in 5GS", advertised).await;

        let pdn = moved(&reference);
        assert_eq!(pdn.ipv6_address().unwrap()[..8], six.octets()[..8]);
        let (n3, _) = lookup_upf_ul_endpoint(&reference).unwrap();
        let ask = from_gnb(n3, binding.qfi, &solicitation);
        gnb.0.send_to(&ask, to).await.unwrap();
        gnb.gets("the prefix, still in 5GS", advertised).await;
        if idle {
            let request = ho_update(&reference, json!({ "upCnxState": "DEACTIVATED" }), None);
            let resp = handle_sm_context_update(&reference, &request).await;
            assert_eq!(resp.status, 200);
        }

        let (socket, ip) = bind_2152(42).await;
        let sgw_u = Gnb(socket, ip, 0x780 + n);
        let control = pdn.pgw_s5s8_control_fteid().unwrap().teid;
        sgw.modify(control, (sgw_u.2, sgw_u.1)).await;
        sgw_u.gets("the prefix in EPS, unasked", advertised).await;
        // The uplink tunnel that the MME was given. No PDU Session Container in EPS.
        let bearer = pdn.bearer_contexts().unwrap().remove(0);
        let uplink = bearer.fteid(1).unwrap().unwrap().teid;
        let from_sgw = |packet: &[u8]| {
            nextgcore_upfd::data_plane::build_relay_gpdu(uplink, None, packet).unwrap()
        };
        let ask = from_sgw(&solicitation);
        sgw_u.0.send_to(&ask, to).await.unwrap();
        sgw_u.gets("the prefix in EPS, asked for", advertised).await;

        let own = Ipv6Addr::from_bits(six.to_bits() | 0x1234_5678_9abc_def0);
        let server: Ipv6Addr = "2001:db8:99::1".parse().unwrap();
        let out = udp(own, server);
        sgw_u.0.send_to(&from_sgw(&out), to).await.unwrap();
        assert_eq!(n6_read(real.upf.n6.1).await, Some(out.clone()));
        let back = udp(server, own);
        let n6 = real.upf.n6.1;
        let written = unsafe { libc::write(n6, back.as_ptr().cast(), back.len()) };
        assert_eq!(written, back.len() as isize);
        sgw_u.gets("the server's packet", |p| p == back).await;

        // Back to 5GS (#3698), at another gNB.
        let (octets, _) = connection(&reference);
        let resp = prepare(&supi, &octets, json!({})).await;
        assert_eq!(resp.status, 201);
        let (socket, ip) = bind_2152(42).await;
        let gnb = Gnb(socket, ip, 0x7c0 + n);
        let endpoint = (gnb.2, gnb.1.octets());
        assert_eq!(
            acknowledge(&reference, endpoint, &[(binding.qfi, false)]).await,
            [5]
        );
        assert_eq!(ends(&reference, "COMPLETED").await, 200);
        gnb.gets("the prefix, back in 5GS", advertised).await;
        let given = n2_transfer::test_view::setup_request(&resp.http.parts[0].data);
        let up = from_gnb(given.ul.teid, binding.qfi, &out);
        gnb.0.send_to(&up, to).await.unwrap();
        assert_eq!(n6_read(n6).await, Some(out));
        let written = unsafe { libc::write(n6, back.as_ptr().cast(), back.len()) };
        assert_eq!(written, back.len() as isize);
        gnb.gets("the server's packet in 5GS", |p| p == back).await;

        let seid = lookup_upf_seid(&reference).unwrap();
        if idle {
            release_context(&reference, Release::ByAmf).await;
        } else {
            sgw.modify(control, (sgw_u.2, sgw_u.1)).await;
            sgw_u.gets("the prefix, in EPS again", advertised).await;
            sgw.delete(control).await;
        }
        until("the UPF has no session", || {
            real.upf.dp.sessions.find_by_seid(seid).is_none()
        })
        .await;
        ends_settled().await;
        assert_eq!((in_use(), real.tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    amf.server.stop().await.ok();
    drop(sgw);
    real.stop().await;
}
