//! PDU sessions that their UE takes to EPS without N26 (#3707), over the S5/S8 socket.

use super::charged_sessions::{limits, Chf};
use super::ipv6_pdn_connections::{cause, teid_of, Sgw};
use super::ipv6_sessions::{
    all_of, create, from_gnb, in_use, is_advertisement, tunnel_to, udp, Configured, Gnb, RealUpf,
    BOTH, EITHER, POOLS,
};
use super::iupf_e2e_tests::{bind_2152, has_net, n6_read};
use super::moves_back_to_5gs::{acknowledge, connection, ends, ids, prepare, REMOVE_PDR};
use super::moves_to_eps::{
    ends_settled, establish, goes_to, session_of, with_dedicated_bearer, Amf,
};
use super::secondary_auth::Set;
use super::session_release::{amf as amf_that_answers, contexts_of, sent, until};
use super::*;
use crate::eps_takeover::{withdraw, Takeover};
use crate::pfcp_path::stand_in;
use crate::session_modification::update_binding;
use crate::up_security::{Enforcement, Protection, UpSecurity};
use nextgcore_gtp::v2::{
    Gtp2AmbrIe, Gtp2BearerContextIe, Gtp2IeType, Gtp2Message, Gtp2PaaIe, ProtocolOptions,
};
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use serde_json::json;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;
const NOT_FOUND: u8 = 64;
const NOT_SUPPORTED: u8 = 68;

/// The SUPI of the UE `ue` of [`Sgw::create`], whose two digits are swapped in the IMSI IE.
pub(super) fn supi(ue: u8) -> String {
    format!("imsi-90197000004532{}{}", ue & 15, ue >> 4)
}

/// The PCO of a UE that has given the session the ID `psi`.
pub(super) fn pco(psi: u8) -> [u8; 5] {
    [0x80, 0x00, 0x1A, 1, psi]
}

/// A session has everything of this and nothing else after a request that changes nothing.
fn state(reference: &str) -> (String, String) {
    let mut sess = session_of(reference);
    sess.takeover = Takeover::No;
    let binding = lookup_policy_binding(reference).unwrap();
    (format!("{sess:?}"), format!("{binding:?}"))
}

/// The user plane is set up at the gNB, with the endpoint `teid`: the status of the answer.
async fn gnb_answers(reference: &str, teid: u32) -> u16 {
    let setup = n2_transfer::golden::setup_response_octets((teid, HERE.octets()), &[1], &[]);
    let transfer = json!({
        "n2SmInfoType": "PDU_RES_SETUP_RSP",
        "n2SmInfo": { "contentId": "n2SmInfo" },
    });
    updated(reference, transfer, Some(setup)).await
}

async fn updated(reference: &str, body: serde_json::Value, n2: Option<Vec<u8>>) -> u16 {
    let request = ho_update(reference, body, n2);
    handle_sm_context_update(reference, &request).await.status
}

fn is_prepared(reference: &str) -> bool {
    matches!(session_of(reference).takeover, Takeover::Prepared(_))
}

fn change(reference: &str, change: impl FnOnce(&mut context::SmfSess)) {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    ctx.sess_modify_by_sm_context_ref(reference, change);
}

/// The UPF has dropped the downlink of a UE that did not answer.
fn unreachable() -> context::UeUnreachable {
    context::UeUnreachable {
        ue_wide: true,
        regulatory_only: false,
        since: Instant::now(),
        notify_token: nextgcore_sbi::callback_auth::CallbackToken::mint(),
        amf_uri: String::new(),
        subscription_id: None,
        upf_action: Some(1),
        wait: None,
        is_extended: false,
        ended: Default::default(),
    }
}

/// The bearer in the answer to a Create Session Request.
fn bearer_of(answer: &Gtp2Message) -> Gtp2BearerContextIe {
    let ie = answer.get_ie(Gtp2IeType::BearerContext as u8, 0).unwrap();
    Gtp2BearerContextIe::decode(&ie.value).unwrap()
}

macro_rules! rig {
    ($upf:ident, $sgw:ident, $amf:ident) => {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        let _seeded = crate::context::SeededState::track();
        let $upf = stand_in::associated_upf().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        let $sgw = Sgw::new().await;
        $sgw.handover.set((true, false));
        let $amf = Amf::new().await;
    };
}

/// The SGW gets the session as it is, and nothing changes until its Modify Bearer Request. Then the
/// downlink goes to it, the gNB is asked for its resources only if it has some, and the AMF loses the
/// SM context. With and without an EPS bearer identity of the AMF, which is another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_goes_to_eps_with_its_address_3707() {
    rig!(upf, sgw, amf);
    for (ue, interworking, is_active, names_bearer, asked, want) in [
        (0x10, false, true, false, IPV4, 16),
        (0x20, true, true, true, IPV4V6, 18),
        (0x30, true, false, false, IPV4, 16),
        (0x40, false, false, true, IPV4, 16),
    ] {
        eps_iwk::set_for_test(interworking);
        amf.gives(7);
        let supi = supi(ue);
        let (reference, _) = establish(&supi, IPV4, amf.port).await;
        assert_eq!(gnb_answers(&reference, 0x501).await, 200);
        if interworking {
            with_dedicated_bearer(&reference, 5);
        }
        if !is_active {
            let idle = json!({ "upCnxState": "DEACTIVATED" });
            assert_eq!(updated(&reference, idle, None).await, 200);
        }
        // The PCF has changed it since the establishment.
        update_binding(&reference, |b| b.ambr_ul_bps = 3_000_000).unwrap();
        ends_settled().await;
        upf.clear_seen();
        amf.posts.lock().unwrap().clear();
        let (before, held) = (state(&reference), in_use());
        // #3819: the record names the N4 session, and so its UPF and the lock of its downlink.
        let seid = session_of(&reference).smf_n4_seid;
        assert_eq!(seid, smf_n4_seid_for(&reference));
        assert!(pfcp_path::recorded_client_for_session(seid).is_some());
        let (_, binding) = contexts_of(&supi).remove(0);

        let user = (0x600 + u32::from(ue), HERE);
        let answer = sgw.create(ue, asked, false, user, &pco(5)).await;
        assert_eq!(cause(&answer), want);
        let teid = teid_of(&answer);
        assert_eq!(teid, session_of(&reference).smf_n4_teid);
        let paa = answer.get_ie(Gtp2IeType::Paa as u8, 0).unwrap();
        let paa = Gtp2PaaIe::decode(&paa.value).unwrap();
        assert_eq!(paa.ipv4_addr, Some(binding.ue_ip));
        let ambr = answer.get_ie(Gtp2IeType::Ambr as u8, 0).unwrap();
        let ambr = Gtp2AmbrIe::decode(&ambr.value).unwrap();
        let bps = |kbps: u32| u64::from(kbps) * 1000;
        assert_eq!(bps(ambr.uplink), binding.ambr_ul_bps);
        assert_eq!(bps(ambr.downlink), binding.ambr_dl_bps);
        let bearer = bearer_of(&answer);
        assert_eq!(bearer.ebi().unwrap(), 5);
        let qos = bearer.bearer_qos().unwrap().unwrap();
        assert_eq!(
            (qos.qci, qos.pl),
            (binding.five_qi, binding.arp_priority_level)
        );
        let uplink = bearer.fteid(2).unwrap().unwrap();
        let of_upf = lookup_upf_ul_endpoint(&reference).unwrap();
        assert_eq!((uplink.teid, uplink.ipv4_addr), (of_upf.0, Some(of_upf.1)));
        // The session's S-NSSAI (container 001BH) for its way back.
        let options = ProtocolOptions::of(&answer).unwrap();
        let slice = [0x00, 0x1B];
        assert!(options.contents().windows(2).any(|w| w == slice));

        assert_eq!(state(&reference), before);
        assert!(is_prepared(&reference) && upf.seen().is_empty());
        assert!(amf.posts.lock().unwrap().is_empty());

        let moved_to = if names_bearer { 0x777 } else { user.0 };
        let named = [(5, moved_to, HERE)];
        let named = if names_bearer { &named[..] } else { &[] };
        let (cause, outcome) = sgw.asked_to_modify_bearers(teid, named).await;
        assert_eq!(cause, 16);
        assert_eq!(outcome, named.iter().map(|b| (b.0, 16)).collect::<Vec<_>>());
        ends_settled().await;
        // The flow of the other bearer ends, and its rules go (#3807).
        let requests = 1 + usize::from(interworking);
        until("the requests", || {
            upf.modification_bodies().len() == requests
        })
        .await;
        let bodies = upf.modification_bodies();
        assert!(goes_to(&bodies[0], moved_to, HERE));
        assert!(!bodies[1..].iter().any(|b| goes_to(b, moved_to, HERE)));
        let sess = session_of(&reference);
        assert!(sess.in_eps() && sess.sgw_s5c_teid == 0x100 + u32::from(ue));
        assert_eq!(sess.ipv4_addr, Some(binding.ue_ip.into()));
        assert_eq!(in_use(), held);
        let bearers = eps_to_5gs::session_bearers(&sess);
        let ebis: Vec<_> = bearers.iter().filter_map(|b| b.assigned_ebi()).collect();
        assert_eq!((ebis, bearers[0].sgw_s5u_teid), (vec![5], moved_to));

        let released = sent(&amf.posts, "/n1-n2-messages");
        assert_eq!(released.len(), usize::from(is_active));
        for request in released {
            assert!(request["n1MessageContainer"].is_null());
            let content = &request["n2InfoContainer"]["smInfo"]["n2InfoContent"];
            assert_eq!(content["ngapIeType"], "PDU_RES_REL_CMD");
        }
        let told = sent(&amf.posts, "/status");
        let info = json!({ "resourceStatus": "RELEASED", "cause": "PDU_SESSION_HANDED_OVER" });
        assert_eq!(told, [json!({ "statusInfo": info })]);

        // What is still on its way in 5GS finds no SM context, and takes nothing back.
        assert_eq!(gnb_answers(&reference, 0x502).await, 404);
        let release = SbiRequest::post(format!(
            "/nsmf-pdusession/v1/sm-contexts/{reference}/release"
        ));
        let release = handle_sm_context_release(&reference, Some(&release)).await;
        assert_eq!(release.status, 404);
        assert_eq!(upf.modification_bodies().len(), requests);
        assert!(session_of(&reference).in_eps());

        // It ends like any PDN connection. The AMF has nothing to do with it any more.
        amf.posts.lock().unwrap().clear();
        assert_eq!(sgw.asked_to_delete(teid).await, 16);
        ends_settled().await;
        assert!(contexts_of(&supi).is_empty() && in_use().0 == 0);
        assert!(amf.posts.lock().unwrap().is_empty());
    }
    amf.server.stop().await.ok();
}

/// A session that is not the UE's, or cannot be a PDN connection: refused before anything happens
/// to it. The cause is "Context Not Found" when there is none, and when the UE is to ask for a new
/// connection instead; it is "Service not supported" when it would not get that one either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_cannot_go_stays_as_it_is_3707() {
    rig!(upf, sgw, amf);
    eps_iwk::set_for_test(false);
    let (reference, _) = establish(&supi(0x10), IPV4, amf.port).await;
    assert_eq!(gnb_answers(&reference, 0x501).await, 200);
    ends_settled().await;
    let untouched = session_of(&reference);
    let binding = lookup_policy_binding(&reference).unwrap();
    let create = |ue, pdn_type, options: Vec<u8>| {
        let sgw = &sgw;
        async move {
            cause(
                &sgw.create(ue, pdn_type, false, (0x600, HERE), &options)
                    .await,
            )
        }
    };
    let own = || pco(5).to_vec();
    let is_unchanged = |what: &str, before: &(String, String)| {
        assert_eq!(&state(&reference), before, "{what}");
        assert!(!is_prepared(&reference), "{what}");
        assert!(upf.seen().is_empty(), "{what}");
        assert!(amf.posts.lock().unwrap().is_empty(), "{what}");
    };
    upf.clear_seen();
    amf.posts.lock().unwrap().clear();

    let before = state(&reference);
    for (what, ue, pdn_type, options, want) in [
        ("another subscriber", 0x20, IPV4, own(), NOT_FOUND),
        ("another session", 0x10, IPV4, pco(6).to_vec(), NOT_FOUND),
        ("no session ID", 0x10, IPV4, vec![0x80], NOT_FOUND),
        ("no options", 0x10, IPV4, vec![], NOT_FOUND),
        ("no IP type", 0x10, 5, own(), 83),
        ("another type", 0x10, IPV6, own(), NOT_FOUND),
    ] {
        assert_eq!(create(ue, pdn_type, options).await, want, "{what}");
        // Only then the UE asks for a new connection instead.
        let is_refused = matches!(session_of(&reference).takeover, Takeover::Refused);
        assert_eq!(is_refused, what == "another type", "{what}");
        is_unchanged(what, &before);
    }
    sgw.handover.set((true, true));
    assert_eq!(create(0x10, IPV4, own()).await, 92);
    is_unchanged("not authenticated", &before);
    sgw.handover.set((true, false));
    {
        let _set = Set::new("always", "127.0.0.1:9".parse().unwrap());
        assert_eq!(create(0x10, IPV4, own()).await, 92);
        is_unchanged("secondary authentication", &before);
    }

    let integrity = UpSecurity {
        up_integr: Protection::Required,
        up_confid: Protection::Preferred,
    };
    type Change = Box<dyn Fn(&mut context::SmfSess, &mut context::PolicyBinding)>;
    let cases: Vec<(&str, u8, Change)> = vec![
        (
            "another DNN",
            NOT_FOUND,
            Box::new(|_, b| b.dnn = "ims".into()),
        ),
        ("emergency", NOT_FOUND, Box::new(|_, b| b.emergency = true)),
        (
            "ends",
            NOT_FOUND,
            Box::new(|_, b| b.release_command = Some(vec![1])),
        ),
        ("in EPS", NOT_FOUND, Box::new(|s, _| s.moved_to_eps = true)),
        ("SSC mode 2", NOT_FOUND, Box::new(|_, b| b.ssc_mode = 2)),
        ("SSC mode 3", NOT_FOUND, Box::new(|_, b| b.ssc_mode = 3)),
        (
            "integrity",
            NOT_SUPPORTED,
            Box::new(move |_, b| b.up_security = Enforcement::new(integrity, None).ok()),
        ),
        (
            "integrity, and no other reason counts",
            NOT_SUPPORTED,
            Box::new(move |s, b| {
                s.session_type = context::PduSessionType::Ipv6;
                b.ssc_mode = 2;
                b.up_security = Enforcement::new(integrity, None).ok();
            }),
        ),
        (
            "a GBR default flow",
            NOT_FOUND,
            Box::new(|_, b| b.five_qi = 1),
        ),
        (
            "a 5QI without a QCI",
            NOT_FOUND,
            Box::new(|_, b| b.five_qi = 200),
        ),
        (
            "IPv6",
            NOT_FOUND,
            Box::new(|s, _| s.session_type = context::PduSessionType::Ipv6),
        ),
        (
            "IPv4v6",
            NOT_FOUND,
            Box::new(|s, _| s.session_type = context::PduSessionType::Ipv4v6),
        ),
    ];
    for (what, want, alter) in cases {
        let (mut sess, mut altered) = (untouched.clone(), binding.clone());
        alter(&mut sess, &mut altered);
        change(&reference, |s| *s = sess);
        update_binding(&reference, |b| *b = altered);
        let before = state(&reference);
        assert_eq!(create(0x10, IPV4, own()).await, want, "{what}");
        is_unchanged(what, &before);
    }
    change(&reference, |s| *s = untouched);
    update_binding(&reference, |b| *b = binding);
    assert_eq!(create(0x10, IPV4, own()).await, 16);
    amf.server.stop().await.ok();
}

/// A takeover that does not come to its end leaves the session in 5GS as it was, whatever goes
/// wrong, and another one can follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_that_fails_leaves_the_session_in_5gs_3707() {
    rig!(upf, sgw, amf);
    eps_iwk::set_for_test(false);
    let (reference, _) = establish(&supi(0x10), IPV4, amf.port).await;
    assert_eq!(gnb_answers(&reference, 0x501).await, 200);
    ends_settled().await;
    amf.posts.lock().unwrap().clear();
    let before = state(&reference);
    let id = session_of(&reference).id;
    let ask = || async {
        let answer = sgw.create(0x10, IPV4, false, (0x600, HERE), &pco(5)).await;
        assert_eq!(cause(&answer), 16);
        upf.clear_seen();
        teid_of(&answer)
    };
    let is_as_before = |what: &str| {
        assert_eq!(state(&reference), before, "{what}");
        assert!(amf.posts.lock().unwrap().is_empty(), "{what}");
    };

    // Not the connection that was asked for.
    let teid = ask().await;
    let (cause, _) = sgw.asked_to_modify_bearers(teid, &[(6, 0x600, HERE)]).await;
    assert_eq!(cause, NOT_FOUND);
    sgw.takes_over.set(Some(0x999));
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, NOT_FOUND);
    sgw.takes_over.set(None);
    sgw.handover.set((false, false));
    assert_eq!(sgw.asked_to_modify(teid, (0x600, HERE)).await, NOT_FOUND);
    sgw.handover.set((true, false));
    assert!(withdraw(id, "192.0.2.1:2123".parse().unwrap()).is_none());
    assert!(is_prepared(&reference) && upf.seen().is_empty());
    is_as_before("another connection");

    // The UPF refuses: the SGW can ask again.
    upf.reject_modification(1);
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 72);
    assert!(is_prepared(&reference));
    is_as_before("the UPF refuses");

    // The SGW gives it up: only its wish ends.
    upf.clear_seen();
    assert_eq!(sgw.asked_to_delete(teid).await, 16);
    assert!(!is_prepared(&reference));
    assert_eq!(sgw.asked_to_delete(teid).await, NOT_FOUND);
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, NOT_FOUND);
    assert!(upf.seen().is_empty());
    is_as_before("the SGW gives it up");

    // Too late.
    let teid = ask().await;
    let is_moving = || {
        session_of(&reference)
            .takeover
            .is_moving(Duration::from_secs(10))
    };
    assert!(is_moving());
    change(&reference, |s| {
        let Takeover::Prepared(p) = &mut s.takeover else {
            panic!("not prepared")
        };
        p.at = Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
    });
    assert!(!is_moving());
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, NOT_FOUND);
    assert!(upf.seen().is_empty());
    is_as_before("too late");

    // Another session with the same bearer takes its place, so there is one for each bearer.
    let request = create(&supi(0x10), 6, Some(IPV4), "INITIAL_REQUEST");
    assert_eq!(handle_sm_context_create(&request).await.status, 201);
    ends_settled().await;
    let teid = ask().await;
    let other = sgw.create(0x10, IPV4, false, (0x601, HERE), &pco(6)).await;
    assert_eq!(super::ipv6_pdn_connections::cause(&other), 16);
    assert!(!is_prepared(&reference));
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, NOT_FOUND);

    // The UE is in 5GS again before the request comes.
    let teid = ask().await;
    let active = json!({ "upCnxState": "ACTIVATING" });
    assert_eq!(updated(&reference, active, None).await, 200);
    assert!(!is_prepared(&reference));
    assert_eq!(gnb_answers(&reference, 0x503).await, 200);
    upf.clear_seen();
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, NOT_FOUND);
    assert!(upf.seen().is_empty() && !session_of(&reference).in_eps());

    // And then it goes.
    let teid = ask().await;
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 16);
    assert!(session_of(&reference).in_eps());
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// The gNB answers while the UPF is moving the downlink to the SGW: it does not get it back. The UE
/// can take the session to 5GS again all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_answer_of_the_gnb_does_not_take_the_downlink_back_3707() {
    rig!(upf, sgw, amf);
    eps_iwk::set_for_test(false);
    let supi = supi(0x10);
    let (reference, _) = establish(&supi, IPV4, amf.port).await;
    ends_settled().await;
    let answer = sgw.create(0x10, IPV4, false, (0x600, HERE), &pco(5)).await;
    let teid = teid_of(&answer);
    upf.clear_seen();
    upf.delay_modifications(400);
    let late = async {
        let is_switching = || matches!(session_of(&reference).takeover, Takeover::Switching);
        super::session_release::until("the switch", is_switching).await;
        gnb_answers(&reference, 0x504).await
    };
    let (switched, late) = tokio::join!(sgw.asked_to_modify_bearers(teid, &[]), late);
    upf.delay_modifications(0);
    assert_eq!((switched.0, late), (16, 504));
    ends_settled().await;
    let bodies = upf.modification_bodies();
    assert_eq!(bodies.len(), 1);
    assert!(goes_to(&bodies[0], 0x600, HERE));
    assert!(session_of(&reference).in_eps());
    // An SGW cannot ask for it once more.
    let again = sgw.create(0x10, IPV4, false, (0x606, HERE), &pco(5)).await;
    assert_eq!(cause(&again), NOT_FOUND);
    assert!(session_of(&reference).in_eps());
    // The gNB had begun to set its resources up.
    assert_eq!(sent(&amf.posts, "/n1-n2-messages").len(), 1);

    let back = create(&supi, 5, Some(IPV4), "EXISTING_PDU_SESSION");
    assert_eq!(handle_sm_context_create(&back).await.status, 201);
    assert_eq!(gnb_answers(&reference, 0x505).await, 200);
    let sess = session_of(&reference);
    assert!(!sess.in_eps() && matches!(sess.takeover, Takeover::No));
    assert!(goes_to(
        upf.modification_bodies().last().unwrap(),
        0x505,
        HERE
    ));
    // The old SGW ends its connection only now.
    upf.clear_seen();
    let before = state(&reference);
    assert_eq!(sgw.asked_to_delete(teid).await, NOT_FOUND);
    assert_eq!(state(&reference), before);
    assert!(upf.seen().is_empty());
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// With N26 as well: the MME that gets the session from the AMF needs no Handover Indication, even
/// after an SGW has asked for the session, and a session that has left 5GS without N26 can come back
/// over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n26_works_beside_it_3707() {
    rig!(upf, sgw, amf);
    eps_iwk::set_for_test(true);
    let (first, second) = (supi(0x10), supi(0x20));
    let (reference, _) = establish(&first, IPV4, amf.port).await;
    let answer = sgw.create(0x10, IPV4, false, (0x600, HERE), &pco(5)).await;
    assert!(cause(&answer) == 16 && is_prepared(&reference));
    let (_, teid) = connection(&reference);
    assert!(!is_prepared(&reference));
    sgw.handover.set((false, false));
    sgw.modify(teid, (0x601, HERE)).await;
    let sess = session_of(&reference);
    assert!(sess.in_eps() && matches!(sess.takeover, Takeover::No));
    assert!(sent(&amf.posts, "/status").is_empty());

    let (reference, _) = establish(&second, IPV4, amf.port).await;
    let (octets, _) = connection(&reference);
    sgw.handover.set((true, false));
    let answer = sgw.create(0x20, IPV4, false, (0x602, HERE), &pco(5)).await;
    let teid = teid_of(&answer);
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 16);
    ends_settled().await;
    upf.clear_seen();
    // The end of an unreachability of before does not touch the downlink.
    ue_reachability::undo(reference.clone(), unreachable()).await;
    assert!(upf.seen().is_empty());

    let resp = prepare(&second, &octets, json!({})).await;
    assert_eq!(resp.status, 201);
    let taken = acknowledge(&reference, (0x603, HERE.octets()), &[(1, false)]).await;
    assert_eq!(ends(&reference, "COMPLETED").await, 200, "{taken:?}");
    assert!(!session_of(&reference).in_eps());
    assert!(goes_to(
        upf.modification_bodies().last().unwrap(),
        0x603,
        HERE
    ));
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// A release by the network waits for a takeover that is under way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_waits_for_the_takeover_3707() {
    rig!(upf, sgw, amf);
    eps_iwk::set_for_test(false);
    let (reference, _) = establish(&supi(0x10), IPV4, amf.port).await;
    ends_settled().await;
    let after_move = || release_in_eps::after_move(&reference);
    assert!(after_move().await.is_some());
    let answer = sgw.create(0x10, IPV4, false, (0x600, HERE), &pco(5)).await;
    let short = Duration::from_millis(300);
    assert!(tokio::time::timeout(short, after_move()).await.is_err());
    let teid = teid_of(&answer);
    let (id, (cause, _)) = tokio::join!(after_move(), sgw.asked_to_modify_bearers(teid, &[]));
    assert_eq!((id, cause), (Some(session_of(&reference).id), 16));
    assert!(!upf.modification_bodies().is_empty());
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// The UPF does not answer the request for the downlink to the SGW, and may have taken it (#3817).
/// The session is in 5GS, and once the UPF answers again it buffers the downlink. The gNB releases
/// its resources, if it has any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_downlink_that_may_be_at_the_sgw_comes_back_3817() {
    use crate::n4_build::apply_action::{BUFF, DROP, NOCP};
    use context::UpCnxState::{Activated, Activating, Deactivated};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = stand_in::associated_upf_timed(Duration::from_millis(200), 1).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let sgw = Sgw::new().await;
    sgw.handover.set((true, false));
    let amf = Amf::new().await;
    eps_iwk::set_for_test(false);
    let is_unknown = |r: &str| lookup_policy_binding(r).unwrap().downlink_unknown;
    let up = |r: &str| session_of(r).up_cnx_state;
    for (ue, state, is_reachable, action) in [
        (0x10, Activated, true, BUFF | NOCP),
        (0x20, Deactivated, true, BUFF | NOCP),
        (0x30, Deactivated, false, DROP),
        (0x40, Activating, true, BUFF | NOCP),
    ] {
        let (reference, _) = establish(&supi(ue), IPV4, amf.port).await;
        assert_eq!(gnb_answers(&reference, 0x501).await, 200);
        change(&reference, |s| s.up_cnx_state = state);
        if !is_reachable {
            update_binding(&reference, |b| b.ue_unreachable = Some(unreachable()));
        }
        ends_settled().await;
        amf.posts.lock().unwrap().clear();
        let user = (0x600, HERE);
        let teid = teid_of(&sgw.create(ue, IPV4, false, user, &pco(5)).await);

        // A refusal changes nothing.
        upf.reject_modification(1);
        assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 72);
        assert!(!is_unknown(&reference));

        upf.clear_seen();
        upf.delay_modifications(1_000);
        assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 72);
        assert!(goes_to(&upf.modification_bodies()[0], 0x600, HERE));
        assert!(is_unknown(&reference));
        upf.delay_modifications(0);
        // Not sent, as the association is down: it is still not known.
        assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 72);
        assert!(is_unknown(&reference) && up(&reference) == state);
        // And one that was known stays so.
        update_binding(&reference, |b| b.downlink_unknown = false);
        assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 72);
        assert!(!is_unknown(&reference));
        update_binding(&reference, |b| b.downlink_unknown = true);
        assert_eq!(sgw.asked_to_delete(teid).await, 16);

        // The first request, sent a second time, has reached the UPF by then too.
        let resent = || upf.modification_bodies().len() == 2;
        super::session_release::until("both are there", resent).await;
        upf.clear_seen();
        upf.client.associate().await.unwrap();
        super::session_release::until("it is known", || !is_unknown(&reference)).await;
        let bodies = upf.modification_bodies();
        assert_eq!(bodies.len(), 1);
        let far = pfcp_path::find_ie(&bodies[0], 10).unwrap();
        let sent = pfcp_path::find_ie(far, 44).map(n4_build::decode_apply_action);
        assert_eq!(sent, Some(action));
        assert!(!goes_to(&bodies[0], 0x600, HERE));

        let releases = || sent_n2(&amf);
        if state == Activated {
            super::session_release::until("the gNB releases it", || releases() == 1).await;
        }
        let want = if state == Activating {
            state
        } else {
            Deactivated
        };
        super::session_release::until("its state", || up(&reference) == want).await;
        assert!(!session_of(&reference).in_eps());

        // The UE sets it up again, and nothing is sent once more.
        upf.clear_seen();
        assert_eq!(gnb_answers(&reference, 0x507).await, 200);
        unknown_downlink::spawn_retry(&upf.client);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(upf.modification_bodies().len(), 1);
        assert_eq!(releases(), usize::from(state == Activated));
        assert_eq!(up(&reference), Activated);
        assert_eq!(
            handle_sm_context_release(&reference, None).await.status,
            204
        );
        ends_settled().await;
    }
    amf.server.stop().await.ok();
}

fn sent_n2(amf: &Amf) -> usize {
    sent(&amf.posts, "/n1-n2-messages").len()
}

/// The UE sets its user plane up, or goes to EPS, before the SMF has asked: the UPF has confirmed
/// that downlink, and it stays. The record is in the state file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_downlink_that_the_upf_has_confirmed_stays_3817() {
    rig!(upf, sgw, amf);
    eps_iwk::set_for_test(false);
    let (reference, _) = establish(&supi(0x10), IPV4, amf.port).await;
    ends_settled().await;
    let is_unknown = || lookup_policy_binding(&reference).unwrap().downlink_unknown;
    assert!(!unknown_downlink::begin(&reference) && is_unknown());
    let stored = serde_json::to_value(lookup_policy_binding(&reference).unwrap()).unwrap();
    let restored: context::PolicyBinding = serde_json::from_value(stored).unwrap();
    assert!(restored.downlink_unknown);
    // #3819: one that was split over two tunnels is no longer.
    change(&reference, |s| s.dc_tunnel_fars = vec![0x71]);
    upf.clear_seen();
    assert_eq!(gnb_answers(&reference, 0x501).await, 200);
    let removed = pfcp_path::find_ie(&upf.modification_bodies()[0], 16).map(<[u8]>::to_vec);
    assert_eq!(removed, Some(vec![0, 108, 0, 4, 0, 0, 0, 0x71]));
    assert!(session_of(&reference).dc_tunnel_fars.is_empty());
    assert!(!is_unknown());

    // The SMF does not touch a downlink that is on its way to the SGW.
    unknown_downlink::begin(&reference);
    change(&reference, |s| s.takeover = Takeover::Switching);
    upf.clear_seen();
    unknown_downlink::spawn_retry(&upf.client);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(upf.seen().is_empty() && is_unknown());
    change(&reference, |s| s.takeover = Takeover::No);

    let answer = sgw.create(0x10, IPV4, false, (0x600, HERE), &pco(5)).await;
    let teid = teid_of(&answer);
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 16);
    assert!(session_of(&reference).in_eps() && !is_unknown());
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// A session does not go to a connection that cannot have all its addresses, and its UE asks for a new
/// one instead. With that one the session ends in 5GS, everywhere, and the new connection does not
/// notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_the_ue_replaces_in_eps_ends_3818() {
    rig!(upf, sgw, unused);
    unused.server.stop().await.ok();
    eps_iwk::set_for_test(false);
    let chf = Chf::start(charging::Settings {
        default_rating_group: Some(99),
        ..limits(0)
    })
    .await;
    let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    // The UE is idle in 5GS, as far as the AMF knows.
    let (amf, port, posts) = amf_that_answers((200, "N1_MSG_NOT_TRANSFERRED")).await;
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&upf.client, true).await;
    for (ue, held, asked, dual, psi) in [
        (0x10, IPV4V6, IPV6, true, 5),
        (0x20, IPV6, IPV4, true, 6),
        (0x40, IPV4V6, IPV4V6, false, 5),
    ] {
        super::ipv6_sessions::types(if held == IPV6 { EITHER } else { BOTH });
        let supi = supi(ue);
        let (reference, _) = establish(&supi, held, port).await;
        let is_charged = || state(&reference).1.contains("/chargingdata/");
        until("the CHF's answer is stored", is_charged).await;
        let (before, held) = (state(&reference), in_use());
        assert_eq!(held.1.len(), 1);
        let deletions = || {
            let deletion = pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST;
            upf.seen().iter().filter(|t| **t == deletion).count()
        };
        let deleted = deletions();
        posts.lock().unwrap().clear();

        sgw.handover.set((true, false));
        let user = (0x600, HERE);
        let answer = sgw.create(ue, asked, dual, user, &pco(5)).await;
        assert_eq!(cause(&answer), NOT_FOUND);
        sgw.handover.set((false, false));
        // Neither another UE, nor a request that is refused.
        let other = sgw.create(0x30, asked, dual, user, &pco(5)).await;
        assert!(cause(&other) < 64);
        assert_eq!(sgw.asked_to_delete(teid_of(&other)).await, 16);
        let refused = sgw.create(ue, 5, false, user, &pco(5)).await;
        assert_eq!(cause(&refused), 83);
        ends_settled().await;
        assert_eq!((state(&reference), in_use()), (before, held));
        assert_eq!(deletions(), deleted + 1);
        assert!(posts.lock().unwrap().is_empty());

        // The UE may give the new connection the ID of the session, or another one.
        let answer = sgw.create(ue, asked, dual, user, &pco(psi)).await;
        assert_eq!(cause(&answer), if dual { 16 } else { 19 });
        until("the session has ended", || contexts_of(&supi).is_empty()).await;
        ends_settled().await;
        chf.until("the Termination", |g| g.done()).await;
        assert_eq!(chf.all().requests.len(), 2);
        assert_eq!(deletions(), deleted + 2);
        let told = sent(&posts, "/status");
        assert_eq!(told.len(), 1);
        assert_eq!(told[0]["statusInfo"]["resourceStatus"], "RELEASED");
        let left = Leftovers1874::read(&seen, &upf, &supi);
        assert_eq!((left.uecm, left.sm_policy.0), ((1, 1), left.sm_policy.1));
        assert_eq!((left.sdm.0, left.nsac.0), (left.sdm.1, left.nsac.1));

        // The new connection has its own address, and goes on.
        let paa = answer.get_ie(Gtp2IeType::Paa as u8, 0).unwrap();
        let paa = Gtp2PaaIe::decode(&paa.value).unwrap();
        let prefix = paa.ipv6_addr.map(|a| Ipv6Addr::from(a).segments());
        let (v4, v6) = in_use();
        assert_eq!(v4, u32::from(asked != IPV6));
        let given: Vec<_> = prefix.iter().map(|p| p[..4].to_vec()).collect();
        let held: Vec<_> = v6.iter().map(|p| p.segments()[..4].to_vec()).collect();
        assert_eq!((given, v6.len()), (held, usize::from(asked == IPV6)));
        let teid = teid_of(&answer);
        assert_eq!(sgw.asked_to_modify(teid, (0x601, HERE)).await, 16);
        assert!(goes_to(
            upf.modification_bodies().last().unwrap(),
            0x601,
            HERE
        ));
        assert_eq!(sgw.asked_to_delete(teid).await, 16);
        ends_settled().await;
        assert_eq!(in_use(), (0, vec![]));
        assert!(Leftovers1874::read(&seen, &upf, &supi).balanced());
    }
    amf.stop().await.ok();
    peers.stop().await.ok();
    chf.stop().await;
}

/// The same for an IPv4 session whose address does not go with it, or whose default QoS flow cannot
/// be an EPS bearer. One that needs integrity protection is not replaced: the UE is told to stop
/// asking, and a connection that it has all the same does not end the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv4_session_that_cannot_go_is_replaced_as_well_3818() {
    rig!(upf, sgw, unused);
    unused.server.stop().await.ok();
    eps_iwk::set_for_test(false);
    let (amf, port, posts) = amf_that_answers((200, "N1_MSG_NOT_TRANSFERRED")).await;
    let integrity = UpSecurity {
        up_integr: Protection::Required,
        up_confid: Protection::Preferred,
    };
    type Change = Box<dyn Fn(&mut context::PolicyBinding)>;
    let cases: Vec<(&str, u8, Change)> = vec![
        ("SSC mode 2", NOT_FOUND, Box::new(|b| b.ssc_mode = 2)),
        ("SSC mode 3", NOT_FOUND, Box::new(|b| b.ssc_mode = 3)),
        ("a GBR 5QI", NOT_FOUND, Box::new(|b| b.five_qi = 1)),
        ("no QCI", NOT_FOUND, Box::new(|b| b.five_qi = 200)),
        (
            "integrity",
            NOT_SUPPORTED,
            Box::new(move |b| b.up_security = Enforcement::new(integrity, None).ok()),
        ),
    ];
    for (ue, (what, want, alter)) in [0x10, 0x20, 0x30, 0x40, 0x50].into_iter().zip(cases) {
        let supi = supi(ue);
        let (reference, _) = establish(&supi, IPV4, port).await;
        update_binding(&reference, |b| alter(b));
        let before = state(&reference);
        posts.lock().unwrap().clear();
        let user = (0x600, HERE);

        sgw.handover.set((true, false));
        let answer = sgw.create(ue, IPV4, false, user, &pco(5)).await;
        assert_eq!(cause(&answer), want, "{what}");
        ends_settled().await;
        assert_eq!(state(&reference), before, "{what}");

        sgw.handover.set((false, false));
        let answer = sgw.create(ue, IPV4, false, user, &pco(5)).await;
        assert_eq!(cause(&answer), 16, "{what}");
        if want == NOT_FOUND {
            until(what, || contexts_of(&supi).is_empty()).await;
            ends_settled().await;
            let told = sent(&posts, "/status");
            assert_eq!(told.len(), 1, "{what}");
            assert_eq!(told[0]["statusInfo"]["resourceStatus"], "RELEASED");
        } else {
            ends_settled().await;
            assert_eq!(state(&reference), before, "{what}");
            assert!(posts.lock().unwrap().is_empty(), "{what}");
        }
        // The new connection is one of its own.
        let teid = teid_of(&answer);
        assert_eq!(sgw.asked_to_modify(teid, (0x601, HERE)).await, 16);
        let last = upf.modification_bodies().pop().unwrap();
        assert!(goes_to(&last, 0x601, HERE), "{what}");
        assert_eq!(sgw.asked_to_delete(teid).await, 16, "{what}");
        ends_settled().await;
    }
    assert_eq!(in_use().0, 1, "only the session that was not replaced");
    amf.stop().await.ok();
}

/// A session goes on in 5GS beside a new connection to the same DNN when the UE has not asked to
/// take it to EPS, uses it in 5GS again, or when the request is not from the UE for certain; and
/// beside one to another DNN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_the_ue_still_has_in_5gs_stays_3818() {
    rig!(upf, sgw, amf);
    eps_iwk::set_for_test(false);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&upf.client, true).await;
    for (ue, what) in [
        (0x10, "not asked"),
        (0x20, "used again"),
        (0x30, "not authenticated"),
        (0x40, "another DNN"),
    ] {
        let (reference, _) = establish(&supi(ue), IPV4V6, amf.port).await;
        let user = (0x600, HERE);
        if what != "not asked" {
            sgw.handover.set((true, false));
            let answer = sgw.create(ue, IPV4, true, user, &pco(5)).await;
            assert_eq!(cause(&answer), NOT_FOUND, "{what}");
        }
        match what {
            "used again" => {
                let active = json!({ "upCnxState": "ACTIVATING" });
                assert_eq!(updated(&reference, active, None).await, 200);
            }
            "another DNN" => drop(update_binding(&reference, |b| b.dnn = "ims".into())),
            _ => {}
        }
        let before = state(&reference);
        amf.posts.lock().unwrap().clear();
        sgw.handover.set((false, what == "not authenticated"));
        let answer = sgw.create(ue, IPV4V6, true, user, &pco(5)).await;
        assert_eq!(cause(&answer), 16, "{what}");
        ends_settled().await;
        assert_eq!(state(&reference), before, "{what}");
        assert!(amf.posts.lock().unwrap().is_empty(), "{what}");
        assert_eq!(sgw.asked_to_delete(teid_of(&answer)).await, 16);
    }
    amf.server.stop().await.ok();
}

/// The UPF moves the downlink and does not answer. The session is in 5GS with the flows that it has
/// from EPS, and the UPF still has their rules, which the next downlink of a session with two
/// tunnels updates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_move_leaves_the_rules_of_flows_from_eps_3807() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = stand_in::associated_upf_timed(Duration::from_millis(200), 1).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let sgw = Sgw::new().await;
    sgw.handover.set((true, false));
    let amf = Amf::new().await;
    eps_iwk::set_for_test(true);
    let (reference, _) = establish(&supi(0x10), IPV4, amf.port).await;
    with_dedicated_bearer(&reference, 8);
    change(&reference, |s| {
        (s.dedicated_dl_ebis, s.dc_tunnel_fars) = (vec![8], vec![0x71]);
    });
    ends_settled().await;
    let teid = teid_of(&sgw.create(0x10, IPV4, false, (0x600, HERE), &pco(5)).await);
    upf.clear_seen();
    upf.delay_modifications(1_000);
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 72);
    upf.delay_modifications(0);
    let resent = || upf.modification_bodies().len() == 2;
    until("both are there", resent).await;
    let bodies = upf.modification_bodies();
    assert!(bodies.iter().all(|b| ids(b, REMOVE_PDR).is_empty()));
    let sess = session_of(&reference);
    let bearers = eps_to_5gs::session_bearers(&sess);
    assert_eq!(bearers.last().unwrap().ebi, 8);
    assert!(!sess.in_eps() && sess.rules_of_ended_flows.is_empty());
    assert_eq!(sess.dedicated_dl_ebis, [8]);

    upf.client.associate().await.unwrap();
    let is_unknown = || lookup_policy_binding(&reference).unwrap().downlink_unknown;
    until("the downlink is known", || !is_unknown()).await;
    upf.clear_seen();
    assert_eq!(gnb_answers(&reference, 0x501).await, 200);
    let bodies = upf.modification_bodies();
    assert_eq!(ids(&bodies[0], 9), [0x38], "Update PDR");
    assert!(ids(&bodies[0], REMOVE_PDR).is_empty());

    // In EPS the rules go. When the UPF does not answer that, the way back waits for it, since
    // new flows can get the IDs.
    let left = || session_of(&reference).rules_of_ended_flows;
    let teid = teid_of(&sgw.create(0x10, IPV4, false, (0x601, HERE), &pco(5)).await);
    assert_eq!(sgw.asked_to_modify_bearers(teid, &[]).await.0, 16);
    let has_removed = || {
        upf.modification_bodies()
            .iter()
            .any(|b| ids(b, REMOVE_PDR) == [0x18, 0x38])
    };
    until("the removal", || has_removed() && left().is_empty()).await;
    ends_settled().await;
    let (octets, _) = connection(&reference);
    let rules = vec![(8, true)];
    change(&reference, |s| s.rules_of_ended_flows = rules.clone());
    upf.clear_seen();
    upf.delay_modifications(1_000);
    let status = || async { prepare(&supi(0x10), &octets, json!({})).await.status };
    assert_eq!(status().await, 504);
    assert!(has_removed());
    upf.delay_modifications(0);
    assert_eq!(status().await, 504, "no association");
    let sess = session_of(&reference);
    assert_eq!(sess.rules_of_ended_flows, rules);
    assert!(sess.in_eps() && !sess.handover.eps_to_5gs);
    until("both are there", resent).await;
    upf.client.associate().await.unwrap();
    upf.clear_seen();
    assert_eq!(status().await, 201);
    assert!(has_removed() && left().is_empty());
    ends_settled().await;
    amf.server.stop().await.ok();
}

/// An IPv6 or IPv4v6 session keeps what it has: its addresses, its charging, and its rules at the UPF
/// but for the downlink. The UE is told its prefix there, once the UPF has moved the downlink. It
/// comes back to 5GS, goes to EPS again, and its addresses are free when it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_a_prefix_goes_to_eps_3818() {
    rig!(upf, sgw, amf);
    eps_iwk::set_for_test(false);
    let chf = Chf::start(charging::Settings {
        default_rating_group: Some(99),
        ..limits(0)
    })
    .await;
    let _config = Configured::new(POOLS, BOTH);
    // Where this test reads what the UPF would get from the SMF.
    let from_smf = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = from_smf.local_addr().unwrap().port();
    let any = "127.0.0.1:0".parse().unwrap();
    let tunnel = cp_tunnel::CpTunnel::bind_toward(any, HERE, port).await;
    let tunnel = tunnel.unwrap();
    tunnel.works_for_test(&upf.client, true).await;
    cp_tunnel::set_global(Some(tunnel.clone()));
    let mut buf = [0u8; 2048];
    for (ue, held, types, asked, want) in [
        (0x10, IPV4V6, BOTH, IPV4V6, 16),
        (0x20, IPV6, BOTH, IPV6, 16),
        (0x30, IPV6, "[{allowed: [IPV6]}]", IPV4V6, 18),
        (0x40, IPV6, EITHER, IPV4V6, 19),
    ] {
        super::ipv6_sessions::types(types);
        let supi = supi(ue);
        let (reference, _) = establish(&supi, held, amf.port).await;
        let is_charged = || state(&reference).1.contains("/chargingdata/");
        until("the CHF's answer is stored", is_charged).await;
        let binding = lookup_policy_binding(&reference).unwrap();
        let six = binding.ue_ipv6.unwrap();
        let router = cp_tunnel::Ends {
            upf: HERE,
            ..binding.router.unwrap()
        };
        tunnel.restore(router, router_of(six, Default::default()));
        assert_eq!(gnb_answers(&reference, 0x501).await, 200);
        let len = tokio::time::timeout(Duration::from_secs(10), from_smf.recv(&mut buf)).await;
        assert!(is_advertisement(&buf[8..len.unwrap().unwrap()], six));
        ends_settled().await;
        let (before, taken) = (state(&reference), in_use());
        upf.clear_seen();

        sgw.handover.set((true, false));
        let user = (0x600 + u32::from(ue), HERE);
        let answer = sgw.create(ue, asked, true, user, &pco(5)).await;
        assert_eq!(cause(&answer), want);
        let paa = answer.get_ie(Gtp2IeType::Paa as u8, 0).unwrap();
        let paa = Gtp2PaaIe::decode(&paa.value).unwrap();
        let v4 = (held == IPV4V6).then_some(binding.ue_ip);
        // The interface identifier is the one of the accept.
        let own = Ipv6Addr::from_bits(six.to_bits() | 2).octets();
        assert_eq!((paa.pdn_type, paa.ipv4_addr), (held, v4));
        assert_eq!((paa.ipv6_prefix_len, paa.ipv6_addr), (Some(64), Some(own)));
        assert_eq!(
            (state(&reference), in_use()),
            (before.clone(), taken.clone())
        );
        assert!(upf.seen().is_empty());

        // The UPF refuses: nothing has changed, and the UE is told nothing.
        let teid = teid_of(&answer);
        upf.reject_modification(1);
        assert_eq!(sgw.asked_to_modify(teid, user).await, 72);
        assert_eq!((state(&reference), in_use()), (before, taken.clone()));
        assert!(from_smf.try_recv(&mut buf).is_err());
        upf.clear_seen();

        sgw.modify(teid, user).await;
        let len = tokio::time::timeout(Duration::from_secs(10), from_smf.recv(&mut buf)).await;
        assert!(is_advertisement(&buf[8..len.unwrap().unwrap()], six));
        ends_settled().await;
        let bodies = upf.modification_bodies();
        assert_eq!(bodies.len(), 1);
        assert!(goes_to(&bodies[0], user.0, HERE));
        for rule in [
            n4_build::pfcp_ie::CREATE_PDR,
            n4_build::pfcp_ie::UPDATE_PDR,
            n4_build::pfcp_ie::REMOVE_PDR,
        ] {
            assert!(all_of(&bodies[0], rule).is_empty(), "{rule}");
        }
        let sess = session_of(&reference);
        assert!(sess.in_eps());
        assert_eq!(
            (sess.address(), in_use()),
            (binding.ue_address(), taken.clone())
        );

        // Back, without N26 too.
        let back = create(&supi, 5, Some(held), "EXISTING_PDU_SESSION");
        assert_eq!(handle_sm_context_create(&back).await.status, 201);
        assert_eq!(gnb_answers(&reference, 0x505).await, 200);
        let len = tokio::time::timeout(Duration::from_secs(10), from_smf.recv(&mut buf)).await;
        assert!(is_advertisement(&buf[8..len.unwrap().unwrap()], six));
        assert!(!session_of(&reference).in_eps());
        assert_eq!(in_use(), taken);

        // And to EPS again.
        let answer = sgw.create(ue, asked, true, user, &pco(5)).await;
        assert_eq!(cause(&answer), want);
        let teid = teid_of(&answer);
        sgw.modify(teid, user).await;
        let len = tokio::time::timeout(Duration::from_secs(10), from_smf.recv(&mut buf)).await;
        assert!(is_advertisement(&buf[8..len.unwrap().unwrap()], six));
        assert_eq!(chf.got().requests.len(), 1, "one charging session");
        assert_eq!(sgw.asked_to_delete(teid).await, 16);
        ends_settled().await;
        chf.until("the Termination", |g| g.done()).await;
        assert_eq!(chf.all().requests.len(), 2);
        assert!(contexts_of(&supi).is_empty());
        assert_eq!((in_use(), tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    amf.server.stop().await.ok();
    chf.stop().await;
}

/// With a real UPF: the UE has its prefix at the gNB until the SGW's Modify Bearer Request, then at the
/// SGW-U, asked and unasked, and its packets go both ways there.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packets_follow_a_session_without_n26_through_a_real_upf_3818() {
    const TEST: &str = "packets_follow_a_session_without_n26_through_a_real_upf_3818";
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
    eps_iwk::set_for_test(false);
    let _config = Configured::new(POOLS, BOTH);
    let real = RealUpf::start().await;
    let sgw = Sgw::new().await;
    sgw.handover.set((true, false));
    let amf = Amf::new().await;
    let to = (real.upf.ip, 2152);
    let solicitation = ndp::packet(
        "fe80::2".parse().unwrap(),
        "ff02::2".parse().unwrap(),
        vec![133, 0, 0, 0, 0, 0, 0, 0],
    );
    for (ue, held) in [(0x10, IPV4V6), (0x20, IPV6)] {
        let supi = supi(ue);
        let (reference, _) = establish(&supi, held, amf.port).await;
        let binding = lookup_policy_binding(&reference).unwrap();
        let six = binding.ue_ipv6.unwrap();
        let advertised = |p: &[u8]| is_advertisement(p, six);
        let (socket, ip) = bind_2152(42).await;
        let gnb = Gnb(socket, ip, 0x700 + u32::from(ue));
        let endpoint = (gnb.2, gnb.1.octets());
        let setup = n2_transfer::golden::setup_response_octets(endpoint, &[binding.qfi], &[]);
        let transfer = json!({
            "n2SmInfoType": "PDU_RES_SETUP_RSP",
            "n2SmInfo": { "contentId": "n2SmInfo" },
        });
        assert_eq!(updated(&reference, transfer, Some(setup)).await, 200);
        gnb.gets("the prefix in 5GS", advertised).await;

        let (socket, ip) = bind_2152(42).await;
        let sgw_u = Gnb(socket, ip, 0x780 + u32::from(ue));
        let user = (sgw_u.2, sgw_u.1);
        let answer = sgw.create(ue, held, true, user, &pco(5)).await;
        assert_eq!(cause(&answer), 16);
        let (n3, _) = lookup_upf_ul_endpoint(&reference).unwrap();
        let ask = from_gnb(n3, binding.qfi, &solicitation);
        gnb.0.send_to(&ask, to).await.unwrap();
        gnb.gets("the prefix, still in 5GS", advertised).await;

        let teid = teid_of(&answer);
        sgw.modify(teid, user).await;
        sgw_u.gets("the prefix in EPS, unasked", advertised).await;
        let uplink = bearer_of(&answer).fteid(2).unwrap().unwrap().teid;
        // No PDU Session Container in EPS.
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
        let n6 = real.upf.n6.1;
        assert_eq!(n6_read(n6).await, Some(out));
        let back = udp(server, own);
        let written = unsafe { libc::write(n6, back.as_ptr().cast(), back.len()) };
        assert_eq!(written, back.len() as isize);
        sgw_u.gets("the server's packet", |p| p == back).await;

        sgw.delete(teid).await;
        ends_settled().await;
        assert_eq!((in_use(), real.tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    amf.server.stop().await.ok();
    drop(sgw);
    real.stop().await;
}
