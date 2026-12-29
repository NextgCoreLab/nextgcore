//! The network ends a session that is in EPS, or on its way (#3760).

use super::ipv6_pdn_connections::{cause, teid_of, Sgw, SGW_U};
use super::ipv6_sessions::{in_use, tunnel_to, Configured, BOTH, POOLS};
use super::moves_back_to_5gs::{acknowledge, body_of, connection, ends, prepare};
use super::moves_to_eps::{ends_settled, establish, session_of, with_dedicated_bearer, Amf};
use super::session_release::{contexts_of, sent, until};
use super::*;
use crate::gtp_path::{set_sgw_port_for_test, S5S8_SERVER_FOR_TEST};
use crate::pfcp_path::stand_in;
use crate::release_in_eps::MOVE_LIMIT_FOR_TEST;
use nextgcore_gtp::v2::{Gtp2ApnIe, Gtp2EbiIe, Gtp2FTeidIe, Gtp2IeType, Gtp2PdnConnectionIe};
use policy::pdu_session_type::{IPV4, IPV4V6};
use serde_json::json;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

/// The TEID of the SGW-C for the connection.
pub(super) const SGW_C: u32 = 0x3760;
pub(super) const TARGET: (u32, [u8; 4]) = (0x3761, [127, 0, 0, 8]);
/// The cause "Reactivation requested" (TS 29.274 Table 8.4-1).
const REACTIVATION: Option<u8> = Some(8);

/// An SMF with an AMF, a PCF, a UDM, a UPF and an SGW-C. No request of the SMF to the SGW-C has an
/// answer, unless a test gives one.
pub(super) struct Net {
    pub(super) sgw: Sgw,
    pub(super) amf: Amf,
    peers: nextgcore_sbi::server::SbiServer,
    seen: Seen1874,
    pub(super) upf: stand_in::StandInUpf,
    tunnel: Arc<cp_tunnel::CpTunnel>,
    _config: Configured,
}

impl Net {
    pub(super) async fn new() -> Self {
        let upf = stand_in::associated_upf().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        eps_iwk::set_for_test(true);
        let config = Configured::new(POOLS, BOTH);
        let tunnel = tunnel_to(&upf.client, true).await;
        let sgw = Sgw::new().await;
        sgw.takes_over.set(Some(SGW_C));
        set_sgw_port_for_test(Some(sgw.port()));
        *S5S8_SERVER_FOR_TEST.lock().unwrap() = Some(sgw.pgw.clone());
        let amf = Amf::new().await;
        let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;
        eps_iwk::set_for_test(true);
        Self {
            sgw,
            amf,
            peers,
            seen,
            upf,
            tunnel,
            _config: config,
        }
    }

    /// A session in 5GS, and the PGW-C's TEID for it.
    pub(super) async fn session(&self, supi: &str) -> (String, u32) {
        let (reference, _) = establish(supi, IPV4V6, self.amf.port).await;
        self.forget();
        let teid = session_of(&reference).smf_n4_teid;
        (reference, teid)
    }

    pub(super) async fn moves_to_eps(&self, reference: &str, teid: u32) {
        assert!(!connection(reference).0.is_empty());
        self.sgw.modify(teid, SGW_U).await;
        assert!(session_of(reference).in_eps());
    }

    /// A PDN connection that began in EPS: its UE, and what the MME has of it.
    pub(super) async fn begun_in_eps(&self, ue: u8) -> (String, Vec<u8>, u32) {
        let pco = [0x80, 0x00, 0x1a, 0x01, 0x05];
        let answer = self.sgw.create(ue, IPV4, false, SGW_U, &pco).await;
        assert_eq!(cause(&answer), 16);
        let teid = teid_of(&answer);
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let sess = ctx.sess_find_by_teid(teid).unwrap();
        let imsi = ctx.ue_find_by_id(sess.smf_ue_id).unwrap().imsi_bcd;
        let mut pdn = Gtp2PdnConnectionIe::new();
        pdn.add_ie(Gtp2ApnIe::from_string("internet").to_ie(0));
        pdn.add_ie(Gtp2EbiIe::new(5).to_ie(0));
        pdn.add_ie(Gtp2FTeidIe::new_ipv4(7, teid, [127, 0, 0, 1]).to_ie(0));
        let mut octets = bytes::BytesMut::new();
        pdn.to_ie(0).encode(&mut octets);
        self.forget();
        (format!("imsi-{imsi}"), octets.to_vec(), teid)
    }

    pub(super) fn forget(&self) {
        self.upf.clear_seen();
        self.seen.lock().unwrap().clear();
        self.amf.posts.lock().unwrap().clear();
    }

    /// The PCF ends the session.
    fn pcf_ends(&self, reference: &str, cause: &str) {
        let body = json!({ "resourceUri": "http://pcf/x", "cause": cause });
        let request = SbiRequest::post("/").with_json_body(&body).unwrap();
        assert_eq!(handle_sm_policy_terminate(reference, &request).status, 204);
    }

    /// The commands to the UE.
    pub(super) fn commands(&self) -> usize {
        sent(&self.amf.posts, "/n1-n2-messages").len()
    }

    /// The SGW-C is told once, with this cause, and everything has ended once.
    async fn is_over_in_eps(&self, supi: &str, cause: Option<u8>, what: &str) {
        let asked = self.sgw.is_asked().await;
        assert_eq!(asked.header.message_type, 99, "{what}");
        assert_eq!(asked.header.teid, Some(SGW_C), "{what}");
        let octet = |kind: Gtp2IeType, n| asked.get_ie(kind as u8, n).map(|ie| ie.value[0]);
        assert_eq!(octet(Gtp2IeType::Ebi, 0), Some(5), "{what}: the linked one");
        assert_eq!(octet(Gtp2IeType::Ebi, 1), None, "{what}");
        assert_eq!(octet(Gtp2IeType::Cause, 0), cause, "{what}");
        self.is_over(supi, what).await;
        assert_eq!(self.commands(), 0, "{what}: the UE is not in 5GS");
        self.sgw.pgw.abandon_outstanding_for_test().await;
        assert!(self.sgw.has_no_request().await, "{what}: once");
    }

    /// The UE gets its command, and no SGW-C a request.
    async fn is_over_in_5gs(&self, supi: &str, reference: &str, what: &str) {
        until("the UE is told", || self.commands() == 1).await;
        abandon_gsm_procedure_for_test(reference).await;
        self.is_over(supi, what).await;
        assert_eq!(self.commands(), 1, "{what}");
        assert!(self.sgw.has_no_request().await, "{what}");
    }

    async fn is_over(&self, supi: &str, what: &str) {
        until(what, || contexts_of(supi).is_empty()).await;
        let told = || sent(&self.amf.posts, "/status").len();
        until("the AMF is told", || told() == 1).await;
        ends_settled().await;
        assert_eq!(told(), 1, "{what}");
        let left = Leftovers1874::read(&self.seen, &self.upf, supi);
        let ended = (left.n4.1, left.sm_policy.1, left.uecm.1);
        assert_eq!(ended, (1, 1, 1), "{what}: N4, policy, UDM");
        assert_eq!(in_use(), (0, vec![]), "{what}: addresses");
        assert_eq!(self.tunnel.open_for_test().1, 0, "{what}");
    }

    pub(super) async fn stop(self) {
        self.peers.stop().await.ok();
        self.amf.server.stop().await.ok();
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        set_sgw_port_for_test(None);
        *S5S8_SERVER_FOR_TEST.lock().unwrap() = None;
        *MOVE_LIMIT_FOR_TEST.lock().unwrap() = None;
        *crate::qos_in_eps::GUARD_FOR_TEST.lock().unwrap() = None;
    }
}

/// Locks and restores what these tests share.
macro_rules! alone {
    ($state:ident) => {
        let $state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&$state);
        let _seeded = crate::context::SeededState::track();
    };
}
pub(super) use alone;

/// Whoever of the network ends a session that has moved to EPS: the SGW-C gets the Delete Bearer
/// Request, also when it does not answer, and the UE no command in 5GS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_network_ends_a_moved_session_at_its_sgw_3760() {
    alone!(_state);
    let net = Net::new().await;
    let whoever = [
        ("the PCF", None),
        ("the PCF, reactivation", REACTIVATION),
        ("the AMF", None),
        ("the AMF, without a command", None),
        ("the UDM, reactivation", REACTIVATION),
        ("the UDM, another SMF", None),
        ("a P-CSCF failure", REACTIVATION),
        ("a path failure", REACTIVATION),
        ("the DN-AAA server", None),
        ("newer framed routes", None),
    ];
    // The first request of a release is the one to the SGW-C.
    let (upf, late) = (net.upf.seen.clone(), Arc::new(AtomicUsize::new(0)));
    let count = late.clone();
    let _order = context::set_interleave("sgw_told", move || {
        let deletion = pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST;
        let is_late = upf.lock().unwrap().contains(&deletion);
        count.fetch_add(is_late.into(), Ordering::SeqCst);
    });
    for (n, (who, cause)) in (1..).zip(whoever) {
        let supi = format!("imsi-0010100003760{n:02}");
        let (reference, teid) = net.session(&supi).await;
        net.moves_to_eps(&reference, teid).await;
        let binding = contexts_of(&supi).remove(0).1;
        let udm = |reason: &str| {
            let body = json!({ "deregReason": reason, "accessType": "3GPP_ACCESS" });
            let request = SbiRequest::post("/").with_json_body(&body).unwrap();
            let answer = crate::serving_smf_change::handle_dereg_notification(&reference, &request);
            assert_eq!(answer.status, 204);
        };
        match who {
            "the PCF" => {
                net.pcf_ends(&reference, "UE_SUBSCRIPTION");
                // Once.
                net.pcf_ends(&reference, "UE_SUBSCRIPTION");
            }
            "the PCF, reactivation" => net.pcf_ends(&reference, "REACTIVATION_REQUESTED"),
            "the DN-AAA server" => crate::dn_aaa::end(&reference, &binding),
            "the AMF" => assert_eq!(release_for_amf(&reference, None).status, 204),
            "the AMF, without a command" => {
                let resp = handle_sm_context_release(&reference, None).await;
                assert_eq!(resp.status, 204);
            }
            "the UDM, reactivation" => udm("PDU_SESSION_REACTIVATION_REQUIRED"),
            "the UDM, another SMF" => udm("DUPLICATE_PDU_SESSION"),
            "a P-CSCF failure" => assert!(restore_pcscf(&reference, &binding)),
            "a path failure" => {
                let affected = up_path::Affected {
                    reference: Some(reference.clone()),
                    epc_sess_id: None,
                    smf_seid: 0,
                    upf_seid: 0,
                    fars: vec![],
                    access: true,
                };
                assert!(release_after_path_failure(&affected, "test").await);
            }
            _ => {
                let config = json!({ "ipv4FrameRouteList": [{ "ipv4Mask": "198.51.100.0/24" }] });
                let (routes, _) = crate::framed_routes::FramedRoutes::of(&config);
                {
                    let ctx = smf_self();
                    let ctx = ctx.read().unwrap();
                    let mut bindings = ctx.policy_bindings.write().unwrap();
                    let binding = bindings.get_mut(&reference).unwrap();
                    binding.framed_routes.at_upf = routes.clone();
                }
                end_older_sessions_with(&routes, &supi, "a new one").await;
            }
        }
        if matches!(who, "the AMF, without a command" | "the UDM, another SMF") {
            // The AMF is not told of these.
            let asked = net.sgw.is_asked().await;
            assert_eq!(asked.header.message_type, 99, "{who}");
            until(who, || contexts_of(&supi).is_empty()).await;
            ends_settled().await;
            let left = Leftovers1874::read(&net.seen, &net.upf, &supi);
            assert_eq!((left.n4.1, left.sm_policy.1), (1, 1), "{who}");
            assert_eq!(in_use(), (0, vec![]), "{who}");
            net.sgw.pgw.abandon_outstanding_for_test().await;
            assert!(net.sgw.has_no_request().await, "{who}: once");
            continue;
        }
        net.is_over_in_eps(&supi, cause, who).await;
    }
    assert_eq!(late.load(Ordering::SeqCst), 0, "before the UPF");
    net.stop().await;
}

/// The DN-AAA server changes the Session-AMBR of a session that has moved to EPS (#3682): the
/// UPF and the MME have it, and the UE gets no command in 5GS, as one that is there does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_session_gets_no_modification_command_3682() {
    use super::dn_authorization::{ambr, asked, enforced};
    alone!(_state);
    let net = Net::new().await;
    std::env::remove_var("PCF_URI");
    let rates = ambr("30 Mbps", "60 Mbps");
    for (n, moves) in (1u8..).zip([true, false]) {
        let supi = format!("imsi-00101000036828{n}");
        let (reference, teid) = net.session(&supi).await;
        crate::session_modification::update_binding(&reference, |b| {
            b.dn_aaa = Some(crate::dn_aaa::Authenticated {
                id: crate::dn_aaa::SessionId::new(),
                server: [127, 0, 0, 1].into(),
                user_name: vec![],
                authorization: Default::default(),
            });
        });
        let _set = super::secondary_auth::Set::revoking();
        if moves {
            net.moves_to_eps(&reference, teid).await;
        }
        assert_eq!(asked(&reference, n, &[(26, &rates)]).await, (44, None));
        let has_it = || enforced(&reference) == (30_000_000, 60_000_000);
        until("the Session-AMBR", has_it).await;
        // One after the other: the change is done with now.
        assert!(follow_authorization(&reference).await);
        let runs = gsm_timer_armed(&reference, timer::SmfTimerId::T3591);
        assert_eq!(runs, !moves, "moved to EPS: {moves}");
        if moves {
            assert_eq!(net.sgw.is_asked().await.header.message_type, 97);
            side_effects_settled().await;
            assert_eq!(net.commands(), 0);
            net.sgw.pgw.abandon_outstanding_for_test().await;
        } else {
            until("the command", || net.commands() == 1).await;
        }
        crate::dn_aaa::end(&reference, &contexts_of(&supi).remove(0).1);
        if moves {
            assert_eq!(net.sgw.is_asked().await.header.message_type, 99);
        } else {
            until("the release", || net.commands() == 2).await;
            abandon_gsm_procedure_for_test(&reference).await;
        }
        until("it ends", || contexts_of(&supi).is_empty()).await;
        ends_settled().await;
        net.sgw.pgw.abandon_outstanding_for_test().await;
    }
    net.stop().await;
}

/// The UPF has lost the session, alone or with all others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_session_that_the_upf_lost_ends_at_its_sgw_3760() {
    alone!(_state);
    let net = Net::new().await;
    for (n, all) in [(1, false), (2, true)] {
        let supi = format!("imsi-00101000037601{n}");
        let (reference, teid) = net.session(&supi).await;
        net.moves_to_eps(&reference, teid).await;
        if all {
            let (count, fan_out) = restoration::begin_unrecoverable_release("test", None, None);
            pfcp_path::clear_pfcp_sessions();
            fan_out.await.unwrap();
            assert_eq!(count, 1);
        } else {
            let seid = lookup_upf_seid(&reference).unwrap();
            assert!(restoration::reconcile_session_not_found(seid).await);
        }
        let asked = net.sgw.is_asked().await;
        let cause = asked
            .get_ie(Gtp2IeType::Cause as u8, 0)
            .map(|ie| ie.value[0]);
        assert_eq!(cause, if all { REACTIVATION } else { None });
        until("it ends", || contexts_of(&supi).is_empty()).await;
        ends_settled().await;
        assert_eq!(sent(&net.amf.posts, "/status").len(), 1);
        assert_eq!((net.commands(), in_use()), (0, (0, vec![])));
        net.sgw.pgw.abandon_outstanding_for_test().await;
        assert!(net.sgw.has_no_request().await);
    }

    // A PDN connection that is on its way to 5GS has an SM context already: told once.
    let (supi, octets, _) = net.begun_in_eps(0xf7).await;
    let uri = format!("http://127.0.0.1:{}/status", net.amf.port);
    let resp = prepare(&supi, &octets, json!({ "smContextStatusUri": uri })).await;
    assert_eq!(resp.status, 201);
    let told =
        restoration::release_epc_pdn_connections_via(&net.sgw.pgw, net.sgw.port(), "test").await;
    let (count, fan_out) = restoration::begin_unrecoverable_release("test", None, None);
    pfcp_path::clear_pfcp_sessions();
    fan_out.await.unwrap();
    assert_eq!((told, count), (0, 1));
    assert_eq!(net.sgw.is_asked().await.header.message_type, 99);
    until("it ends", || contexts_of(&supi).is_empty()).await;
    ends_settled().await;
    assert_eq!((net.commands(), in_use()), (0, (0, vec![])));
    net.sgw.pgw.abandon_outstanding_for_test().await;
    assert!(net.sgw.has_no_request().await);
    net.stop().await;
}

/// Back in 5GS, the UE gets its command there. So does one that did not go to EPS: the move was
/// called off, or nobody spoke of it again, or a Modify Bearer Request left the default bearer out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_is_back_is_released_in_5gs_3760() {
    alone!(_state);
    let net = Net::new().await;
    for (n, what) in (1..).zip([
        "back",
        "back, asked twice",
        "cancelled",
        "stale",
        "no default",
    ]) {
        let supi = format!("imsi-00101000037602{n}");
        let (reference, teid) = net.session(&supi).await;
        let (octets, _) = connection(&reference);
        if what.starts_with("back") {
            net.moves_to_eps(&reference, teid).await;
            if what.ends_with("twice") {
                connection(&reference);
            }
            assert_eq!(prepare(&supi, &octets, json!({})).await.status, 201);
            let qfi = contexts_of(&supi)[0].1.qfi;
            acknowledge(&reference, TARGET, &[(qfi, false)]).await;
            assert_eq!(ends(&reference, "COMPLETED").await, 200);
        } else if what == "cancelled" {
            assert_eq!(ends(&reference, "CANCELLED").await, 200);
        } else {
            if what == "no default" {
                with_dedicated_bearer(&reference, 7);
                let to = (7, SGW_U.0, SGW_U.1);
                assert_eq!(net.sgw.asked_to_modify_bearers(teid, &[to]).await.0, 16);
                assert!(session_of(&reference).sgw_s5c_ip.ipv4.is_some());
            }
            let long_ago = std::time::Instant::now().checked_sub(Duration::from_secs(11));
            let id = session_of(&reference).id;
            let ctx = smf_self();
            let set = |s: &mut context::SmfSess| s.asked_for_eps_at = long_ago;
            ctx.read().unwrap().sess_modify(id, set).unwrap();
        }
        // Well within the limit for a move.
        net.pcf_ends(&reference, "UNSPECIFIED");
        net.is_over_in_5gs(&supi, &reference, what).await;
    }
    net.stop().await;
}

/// The release comes while an MME already has the PDN connection. It waits: the session arrives in
/// EPS, or the UE shows that it has stayed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_waits_for_the_move_to_eps_3760() {
    alone!(_state);
    let net = Net::new().await;
    for (n, end) in (1..).zip(["arrives", "cancelled", "active in 5GS"]) {
        let supi = format!("imsi-00101000037603{n}");
        let (reference, teid) = net.session(&supi).await;
        connection(&reference);
        net.pcf_ends(&reference, "UNSPECIFIED");
        // It does not start another move.
        let again = retrieve_sm_context(
            &reference,
            &crate::eps_transfer::Asked::default(),
            super::eps_transfer::PGW_C,
        );
        assert_eq!(body_of(&again)["ueEpsPdnConnection"], "");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let left = Leftovers1874::read(&net.seen, &net.upf, &supi);
        assert_eq!((left.n4.1, left.sm_policy.1, net.commands()), (0, 0, 0));
        match end {
            "arrives" => {
                net.sgw.modify(teid, SGW_U).await;
                net.is_over_in_eps(&supi, None, end).await;
                continue;
            }
            "cancelled" => assert_eq!(ends(&reference, "CANCELLED").await, 200),
            _ => mark_up_cnx_state(&reference, context::UpCnxState::Activated),
        }
        net.is_over_in_5gs(&supi, &reference, end).await;
    }
    net.stop().await;
}

/// The release comes while the target NG-RAN is prepared, for a session that was in 5GS before and
/// for a PDN connection that began in EPS. It waits for the end of the move.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_waits_for_the_move_to_5gs_3760() {
    alone!(_state);
    let net = Net::new().await;
    for (n, began_in_eps, arrives) in [
        (1, false, true),
        (2, false, false),
        (3, true, true),
        (4, true, false),
    ] {
        let what = format!("began in EPS: {began_in_eps}, arrives: {arrives}");
        let (supi, octets) = if began_in_eps {
            let (supi, octets, _) = net.begun_in_eps(0xf0 + n).await;
            (supi, octets)
        } else {
            let supi = format!("imsi-00101000037604{n}");
            let (reference, teid) = net.session(&supi).await;
            let (octets, _) = connection(&reference);
            net.moves_to_eps(&reference, teid).await;
            (supi, octets)
        };
        let uri = format!("http://127.0.0.1:{}/status", net.amf.port);
        let resp = prepare(&supi, &octets, json!({ "smContextStatusUri": uri })).await;
        assert_eq!(resp.status, 201, "{what}");
        let (reference, binding) = contexts_of(&supi).remove(0);
        let id = session_of(&reference).id;
        acknowledge(&reference, TARGET, &[(binding.qfi, false)]).await;
        // A PDN connection has no policy association; the AMF can end it.
        assert_eq!(release_for_amf(&reference, None).status, 204);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let n4 = Leftovers1874::read(&net.seen, &net.upf, &supi).n4;
        assert_eq!((n4.1, net.commands()), (0, 0), "{what}");
        assert!(net.sgw.has_no_request().await, "{what}");
        let end = if arrives { "COMPLETED" } else { "CANCELLED" };
        assert_eq!(ends(&reference, end).await, 200, "{what}");
        if arrives {
            until("the UE is told", || net.commands() == 1).await;
            abandon_gsm_procedure_for_test(&reference).await;
        } else {
            let asked = net.sgw.is_asked().await;
            assert_eq!(asked.header.message_type, 99, "{what}");
            net.sgw.pgw.abandon_outstanding_for_test().await;
        }
        let ctx = smf_self();
        let gone = || ctx.read().unwrap().sess_find_by_id(id).is_none();
        until(&what, gone).await;
        ends_settled().await;
        assert!(contexts_of(&supi).is_empty(), "{what}");
        let n4 = Leftovers1874::read(&net.seen, &net.upf, &supi).n4;
        assert_eq!((n4.1, in_use()), (1, (0, vec![])), "{what}");
        assert_eq!(net.commands(), usize::from(arrives), "{what}");
        assert!(net.sgw.has_no_request().await, "{what}: once");
    }
    net.stop().await;
}

/// A session that began in EPS, was in 5GS and is in EPS again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_began_in_eps_ends_at_its_sgw_3760() {
    alone!(_state);
    let net = Net::new().await;
    let (supi, octets, teid) = net.begun_in_eps(0xf6).await;
    let uri = format!("http://127.0.0.1:{}/status", net.amf.port);
    let resp = prepare(&supi, &octets, json!({ "smContextStatusUri": uri })).await;
    assert_eq!(resp.status, 201);
    let (reference, _) = contexts_of(&supi).remove(0);
    acknowledge(&reference, TARGET, &[(5, false)]).await;
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    net.moves_to_eps(&reference, teid).await;
    ends_settled().await;
    net.forget();
    assert_eq!(release_for_amf(&reference, None).status, 204);
    let asked = net.sgw.is_asked().await;
    assert_eq!(
        (asked.header.message_type, asked.header.teid),
        (99, Some(SGW_C))
    );
    until("it ends", || contexts_of(&supi).is_empty()).await;
    ends_settled().await;
    let n4 = Leftovers1874::read(&net.seen, &net.upf, &supi).n4;
    assert_eq!((n4.1, net.commands(), in_use()), (1, 0, (0, vec![])));
    net.sgw.pgw.abandon_outstanding_for_test().await;
    net.stop().await;
}

/// Nobody ends the move: the session is released where it is, after the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_that_nobody_ends_does_not_keep_the_session_3760() {
    alone!(_state);
    let net = Net::new().await;
    *MOVE_LIMIT_FOR_TEST.lock().unwrap() = Some(Duration::from_millis(300));
    let supi = "imsi-001010000376051";
    let (reference, _) = net.session(supi).await;
    connection(&reference);
    net.pcf_ends(&reference, "UNSPECIFIED");
    net.is_over_in_5gs(supi, &reference, "stays in 5GS").await;

    let supi = "imsi-001010000376052";
    let (reference, teid) = net.session(supi).await;
    let (octets, _) = connection(&reference);
    net.moves_to_eps(&reference, teid).await;
    let uri = format!("http://127.0.0.1:{}/status", net.amf.port);
    let resp = prepare(supi, &octets, json!({ "smContextStatusUri": uri })).await;
    assert_eq!(resp.status, 201);
    net.pcf_ends(&reference, "UNSPECIFIED");
    net.is_over_in_eps(supi, None, "stays in EPS").await;
    net.stop().await;
}

/// The SGW-C ends the connection, so it gets no request for it. One that is told, and answers, does
/// not get the request again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sgw_that_knows_is_not_told_3760() {
    alone!(_state);
    let net = Net::new().await;
    let supi = "imsi-001010000376061";
    let (reference, teid) = net.session(supi).await;
    net.moves_to_eps(&reference, teid).await;
    net.sgw.delete(teid).await;
    net.is_over(supi, "the SGW-C ends it").await;
    assert!(net.sgw.has_no_request().await);

    // It restarted, or a Create Session Request of it replaces the connection.
    let supi = "imsi-001010000376063";
    let (reference, teid) = net.session(supi).await;
    net.moves_to_eps(&reference, teid).await;
    let sess = session_of(&reference);
    crate::gtp_handler::delete_pdn_connection_locally(&sess, "test").await;
    net.is_over(supi, "the SGW-C has lost it").await;
    assert!(net.sgw.has_no_request().await);

    // Of this one, the SGW-C has only the address that its Modify Bearer Request came from.
    let supi = "imsi-001010000376062";
    let (reference, teid) = net.session(supi).await;
    net.sgw.takes_over.set(None);
    net.moves_to_eps(&reference, teid).await;
    net.pcf_ends(&reference, "UNSPECIFIED");
    net.is_over(supi, "an SGW-C without an address").await;
    net.stop().await;
}

/// The charging session ends once, with the last usage of the UPF.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_charging_of_a_session_in_eps_ends_once_3760() {
    use super::charged_sessions::{all_traffic, limits, Chf};
    use super::usage_monitoring::{Net, OTHER};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let chf = Chf::start(limits(0)).await;
    let net = Net::new(13, all_traffic()).await;
    chf.until("the Initial", |g| g.requests.len() == 1).await;
    net.uplink(OTHER, 3).await;
    net.until_counted(3000).await;
    let reference = net.reference.clone();
    let id = session_of(&reference).id;
    let ctx = smf_self();
    let set = |s: &mut context::SmfSess| s.moved_to_eps = true;
    ctx.read().unwrap().sess_modify(id, set).unwrap();
    assert_eq!(release_for_amf(&reference, None).status, 204);
    chf.until("the Termination", |g| g.done()).await;
    ends_settled().await;
    assert_eq!(chf.got().octets(10), 3000);
    let releases = (chf.got().requests.iter())
        .filter(|r| r.0 == "release")
        .count();
    assert_eq!(releases, 1);
    assert!(lookup_policy_binding(&reference).is_none());
    net.stop().await;
    chf.stop().await;
}
