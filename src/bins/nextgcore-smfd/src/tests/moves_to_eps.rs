//! PDU sessions that move to EPS over N26 (#3700).

use super::eps_transfer::{container, PGW_C};
use super::ipv6_pdn_connections::Sgw;
use super::ipv6_sessions::{create, in_use, tunnel_to, Configured, BOTH, POOLS};
use super::session_modification::part;
use super::session_release::{contexts_of, sent, until, Posts};
use super::*;
use crate::eps_transfer::Asked;
use crate::pfcp_path::stand_in;
use nextgcore_gtp::v2::Gtp2PdnConnectionIe;
use policy::pdu_session_type::IPV4;
use serde_json::json;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, AtomicU8};
use std::sync::Arc;
use std::time::Duration;

/// Wait for the releases, then for the policy deletions that they start: those count apart.
async fn ends_settled() {
    side_effects_settled().await;
    settle_sm_policy_deletes_for_test().await;
}

/// An AMF that records its requests.
struct Amf {
    server: nextgcore_sbi::server::SbiServer,
    port: u16,
    posts: Posts,
    /// The EPS bearer identity it gives the next session.
    gives: Arc<AtomicU8>,
    /// The status of its other answers; 0 for none at all.
    answers: Arc<AtomicU16>,
}

impl Amf {
    async fn new() -> Self {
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
async fn establish(supi: &str, requested: u8, amf: u16) -> (String, Vec<u8>) {
    let resp = handle_sm_context_create(&request(supi, requested, amf, "/status")).await;
    assert_eq!(resp.status, 201);
    ends_settled().await;
    let (reference, _) = contexts_of(supi).remove(0);
    (reference, part(&resp, "n1SmMsg").unwrap().to_vec())
}

fn session_of(reference: &str) -> context::SmfSess {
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
    for (n, requested) in (1..).zip([IPV4]) {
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
        let (old, _) = establish(&supi, IPV4, amf.port).await;
        let teid = moved(&old).pgw_s5s8_control_fteid().unwrap().teid;
        sgw.modify(teid, (0x3542, Ipv4Addr::LOCALHOST)).await;

        amf.gives.store(ebi, Ordering::SeqCst);
        stand_in.delay_deletions(500);
        sgw.delete(teid).await;
        assert!(contexts_of(&supi).is_empty());
        let resp = handle_sm_context_create(&request(&supi, IPV4, amf.port, path)).await;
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
        let (reference, _) = establish(&supi, IPV4, amf.port).await;
        let teid = moved(&reference).pgw_s5s8_control_fteid().unwrap().teid;
        sgw.modify(teid, (0x3542, Ipv4Addr::LOCALHOST)).await;
        amf.answers.store(status, Ordering::SeqCst);
        amf.posts.lock().unwrap().clear();
        let started = std::time::Instant::now();
        sgw.delete(teid).await;
        assert!(started.elapsed() < Duration::from_secs(2));
        // Two requests of at most 3 s each.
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
