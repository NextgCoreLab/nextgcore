//! The ways a UE is deregistered (TS 23.502 §4.2.2.3): each ends the same at the other NFs
//! (#2807), and a UE in CM-IDLE is paged first (#2806). And the REGISTRATION REQUEST in the
//! SECURITY MODE COMPLETE is taken as a whole (#2795).

use super::authenticated_supi_tests::{
    answers, as_x, kind, protected, registered, with_a_wrong_mac, At, Method, Subscriber, X,
};
use super::authentication_result_tests::{complete_with, is_authenticated};
use super::connection_end_tests::{end, ended, peers, rig, uplink, ASSOC};
use super::eap_authentication_tests::Ausf;
use super::handler_tests::{decode_ics, registration_accept_of_plain, sent_to};
use super::integrity_failure_tests::{protect_uplink, service_request_for, ue_reads};
use super::no_security_context_tests::{identity_response, IMEISV};
use super::unconfirmed_identity_tests::{as_itself, Rig};
use super::*;
use crate::gmm_build::registration_type::MOBILITY_UPDATING;

const REQUEST: u8 = message_type::DEREGISTRATION_REQUEST_TO_UE;
const ACCEPT: [u8; 3] = [0x7E, 0x00, message_type::DEREGISTRATION_ACCEPT_TO_UE];

/// X with a registration at the peers on `port`.
fn registered_everywhere(rig: &mut Rig, n: u32, at: At, port: u16) -> Subscriber {
    let x = registered(rig, n, at, &[5], port);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.uecm_dereg_token = Some("token".to_string());
        s.initial_context_setup_response_received = true;
        s.authentication_result = Some(Box::new(AuthenticationResult {
            ausf: ("127.0.0.1".to_string(), port),
            auth_ctx_id: "auth-x".to_string(),
            eap: false,
            secured: true,
        }));
    });
    crate::nsac::record(crate::nsac::Admission {
        supi: X.to_string(),
        access_type: "3GPP_ACCESS".to_string(),
        snssai: crate::nsac::tests::snssai(1),
        nf_id: "amf-2807".to_string(),
        nsacf_host: "127.0.0.1".to_string(),
        nsacf_port: rig.nsacf_port,
    });
    x
}

const POLICIES_AND_SESSION: [&str; 3] = [
    "DELETE /npcf-am-policy-control/v1/policies/am-x",
    "DELETE /npcf-ue-policy-control/v1/policies/ue-x",
    "POST /nsmf-pdusession/v1/sm-contexts/sm-x-5/release",
];
const RESULT: &str = "DELETE /nausf-auth/v1/ue-authentications/auth-x/5g-aka-confirmation";
const UNSUBSCRIBE: &str = "DELETE /nudm-sdm/v2/imsi-999700000030001/sdm-subscriptions/sub-x";
const PURGE: &str = "PATCH /nudm-uecm/v1/imsi-999700000030001/registrations/amf-3gpp-access";

fn everything() -> Vec<&'static str> {
    let mut all = [&POLICIES_AND_SESSION[..], &[RESULT, UNSUBSCRIBE, PURGE]].concat();
    all.sort_unstable();
    all
}

/// The UDM asks for the deregistration of `ue`.
pub(super) async fn is_to_be_deregistered(rig: &mut Rig, ue: u64, again: bool) {
    crate::context::amf_self()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .network_dereg_add(crate::context::PendingNetworkDereg {
            amf_ue_ngap_id: ue,
            reregistration_required: again,
            gmm_cause: None,
            local: false,
            to_eps: false,
            sessions_only: false,
            moved: None,
        });
    rig.server.process_network_deregs().await;
}

fn page_of(ue: u64) -> Option<crate::context::PagingContext> {
    crate::context::amf_self()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .paging_find(ue)
}

/// The NAS messages sent, as `kind`s, and whether a connection was released.
fn kinds(rig: &mut Rig) -> (Vec<u8>, bool) {
    let (nas, released) = answers(rig);
    (nas.iter().map(|n| kind(n)).collect(), released)
}

/// Whoever starts it and however it ends, the SMF, the PCF, the UDM, the AUSF, the NSACF and
/// the subscribers of events hear the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_deregistration_ends_the_registration_2807() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    let ways = [
        "request",
        "switch off",
        "accept",
        "T3522",
        "implicit",
        "complete",
        "no complete",
        "association loss",
    ];
    for (n, how) in (0u32..).zip(ways) {
        let (_nf, port, seen) = peers(&mut rig, "").await;
        let at = if how == "implicit" {
            At::Idle
        } else {
            At::Connected
        };
        let x = registered_everywhere(&mut rig, 2807 + n, at, port);
        {
            let pool = crate::context::amf_self();
            let pool = pool.read().unwrap_or_else(|e| e.into_inner());
            let mut entry = pool.ran_ue_add(ASSOC, u64::from(x.ran)).expect("an entry");
            (entry.amf_ue_ngap_id, entry.amf_ue_id) = (x.id, x.id);
            assert!(pool.ran_ue_update(&entry));
        }
        let subscription = format!("sub-2807-{n}");
        let events = ["REGISTRATION_STATE_REPORT", "LOSS_OF_CONNECTIVITY"];
        let (_sink, mut reports) = event_sink_for(&subscription, X, &events).await;
        if !matches!(how, "request" | "switch off" | "implicit") {
            is_to_be_deregistered(&mut rig, x.id, false).await;
            assert_eq!(kinds(&mut rig), (vec![REQUEST], false), "{how}");
            assert_eq!(ended(&seen, 0).await, [""; 0], "{how}: not before its end");
        }
        match how {
            "request" | "switch off" => {
                let mut request = super::handler_tests::switch_off_deregistration_request();
                if how == "request" {
                    request[3] = 0x01;
                }
                uplink(&mut rig.server, x.id, x.ran, &protected(&x, &request, 5)).await;
            }
            "accept" => uplink(&mut rig.server, x.id, x.ran, &protected(&x, &ACCEPT, 5)).await,
            "T3522" => {
                rig.server.ue_auth_state.with_mut(x.id, |s| {
                    let retx = s.retx.as_mut().expect("T3522 runs");
                    retx.retries = 100;
                    retx.deadline = Instant::now() - Duration::from_secs(1);
                });
                rig.server.process_nas_timers().await.expect("timers");
            }
            "implicit" => {
                rig.server.ue_auth_state.with_mut(x.id, |s| {
                    s.mobile_reachable_expired = true;
                    s.reachability = Some(Reachability {
                        phase: ReachabilityPhase::ImplicitDeregistration,
                        deadline: Instant::now(),
                    });
                });
                let timers = rig.server.process_reachability_timers().await;
                timers.expect("timers");
            }
            _ => end(&mut rig.server, how, x.id, x.ran).await,
        }
        assert!(!rig.server.ue_auth_state.contains(x.id), "{how}");
        if how == "implicit" {
            // The other ways leave it to the release of the connection.
            let pool = crate::context::amf_self();
            let pool = pool.read().unwrap_or_else(|e| e.into_inner());
            assert!(pool.ran_ue_find_by_amf_ue_ngap_id(x.id).is_none(), "{how}");
        }
        assert_eq!(ended(&seen, 6).await, everything(), "{how}");
        let counted = crate::nsac::tests::decreases(&rig.counted, n as usize + 1).await;
        assert_eq!(counted, vec![1; n as usize + 1], "{how}");
        // The loss of an unreachable UE was reported when its timer expired.
        let expected = if how == "implicit" { 1 } else { 2 };
        let got = collect_reports(&mut reports, expected, how).await;
        let state = &got["REGISTRATION_STATE_REPORT"]["rmInfoList"][0]["rmState"];
        assert_eq!(state, "DEREGISTERED", "{how}");
        assert!(reports.try_recv().is_err(), "{how}: reported once");
        crate::context::amf_self()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .event_subscription_remove(&subscription);
        rig.sent();
    }
}

/// What is not this record's stays: the UE is served by another AMF, or by another record
/// here, or this record has not registered it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deregistration_ends_nothing_of_another_2807() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    let cases = [
        "another AMF",
        "another record",
        "another record, authentication not completed",
        "nobody",
    ];
    for (n, whose) in (20u32..).zip(cases) {
        let (_nf, port, seen) = peers(&mut rig, "").await;
        let x = registered_everywhere(&mut rig, 2807 + n, At::Connected, port);
        let mut expected = POLICIES_AND_SESSION.to_vec();
        match whose {
            "another AMF" => {
                rig.server.local_deregistration(x.id).await.expect("known");
            }
            _ => {
                if whose == "nobody" {
                    let none = |s: &mut UeNasContext| s.amf_ue.uecm_dereg_token = None;
                    rig.server.ue_auth_state.with_mut(x.id, none);
                    expected.push(RESULT);
                } else {
                    let mut other = UeNasContext::new(x.id + 500, 9, ASSOC + 1, false);
                    other.amf_ue.supi = Some(X.to_string());
                    other.amf_ue.uecm_dereg_token = Some("other".to_string());
                    rig.server.ue_auth_state.insert(x.id + 500, other);
                    expected.push(UNSUBSCRIBE);
                    if whose != "another record" {
                        // The result of this record's own authentication, not the subscriber's.
                        rig.server.ue_auth_state.with_mut(x.id, |s| {
                            s.authentication_result.as_mut().expect("one").secured = false;
                        });
                        expected.push(RESULT);
                    }
                }
                let request = super::handler_tests::switch_off_deregistration_request();
                uplink(&mut rig.server, x.id, x.ran, &protected(&x, &request, 5)).await;
            }
        }
        assert!(!rig.server.ue_auth_state.contains(x.id), "{whose}");
        expected.sort_unstable();
        assert_eq!(ended(&seen, expected.len()).await, expected, "{whose}");
        rig.server.ue_auth_state.remove(x.id + 500);
    }
}

/// An idle UE is paged, and gets the DEREGISTRATION REQUEST on the connection it comes back
/// on, after the procedure it comes back with. Nothing is sent on its old connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_ue_is_paged_to_be_deregistered_2806() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    for (n, by) in (2860u32..).zip(["service request", "update"]) {
        let (_nf, port, seen) = peers(&mut rig, "").await;
        let x = registered_everywhere(&mut rig, n, At::Idle, port);
        is_to_be_deregistered(&mut rig, x.id, false).await;
        assert_eq!(page_of(x.id).expect("a page").tmsi, x.tmsi, "{by}");
        // Asked for once more, while the page runs.
        is_to_be_deregistered(&mut rig, x.id, true).await;
        rig.server.process_network_deregs().await;
        // It waits for the UE, not for the end of an emergency (#3524).
        rig.server.registers_anew(x.id);
        assert_eq!(rig.server.held_deregistrations.len(), 1, "{by}");
        assert_eq!(kinds(&mut rig), (vec![], false), "{by}: only paged");

        let nas = match by {
            "update" => as_x(&x, MOBILITY_UPDATING),
            _ => service_request_for(x.tmsi, &[]),
        };
        let (id, ran) = rig.connect(ASSOC, n, protected(&x, &nas, 5)).await;
        rig.server.process_network_deregs().await;
        rig.server.settle_steps().await;
        rig.server
            .ue_auth_state
            .with_mut(id, |s| s.initial_context_setup_response_received = false);
        let setup = rig.server.ue_auth_state.get(id).expect("X");
        assert!(setup.registered && !setup.is_cm_idle(), "{by}");
        let (sent, released) = kinds(&mut rig);
        assert!(!sent.contains(&REQUEST) && !released, "{by}: {sent:02x?}");
        if setup.initial_context_setup_request_sent {
            rig.server.process_network_deregs().await;
            assert_eq!(kinds(&mut rig), (vec![], false), "{by}: before the setup");
        }
        rig.server.ue_auth_state.with_mut(id, |s| {
            s.initial_context_setup_response_received = true;
            s.retx = None;
        });
        rig.server.process_network_deregs().await;
        let nas: Vec<_> = sent_to(&mut rig.server, id);
        assert_eq!(nas.len(), 1, "{by}: {nas:?}");
        let s = rig.server.ue_auth_state.get(id).expect("X");
        assert!(s.network_deregistration_pending, "{by}");
        let retx = s.retx.as_ref().expect("T3522 runs");
        assert_eq!(retx.timer, NasProcTimer::T3522, "{by}");
        let RetxNas::Protected { plain, .. } = &retx.nas else {
            panic!("{by}: it is protected");
        };
        assert_eq!(plain[2..4], [REQUEST, 0x05], "{by}: to register again");
        assert!(rig.server.held_deregistrations.is_empty(), "{by}");
        assert_eq!(page_of(x.id).map(|p| p.tmsi), None, "{by}");

        let count = s.amf_ue.ul_count + 1;
        uplink(&mut rig.server, id, ran, &protected(&x, &ACCEPT, count)).await;
        assert!(!rig.server.ue_auth_state.contains(id), "{by}");
        let ends = ended(&seen, 6).await;
        assert!(ends.iter().any(|r| r == PURGE), "{by}: {ends:?}");
        rig.sent();
    }
}

/// A UE that does not answer the page is deregistered here, and so is one that is not paged
/// any more. No NGAP message has its old identifiers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_ue_is_deregistered_here_2806() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    for (n, why) in (2870u32..).zip(["no answer", "not reachable"]) {
        let (_nf, port, seen) = peers(&mut rig, "").await;
        let x = registered_everywhere(&mut rig, n, At::Idle, port);
        if why == "not reachable" {
            let expired = |s: &mut UeNasContext| s.mobile_reachable_expired = true;
            rig.server.ue_auth_state.with_mut(x.id, expired);
        }
        is_to_be_deregistered(&mut rig, x.id, false).await;
        if why == "no answer" {
            let mut pages = 0;
            while page_of(x.id).is_some() {
                assert!(rig.server.ue_auth_state.contains(x.id), "while T3513 runs");
                rig.server.process_paging_with(Duration::ZERO).await;
                rig.server.process_network_deregs().await;
                pages += 1;
                assert!(pages < 20, "the page ends");
            }
        }
        assert!(page_of(x.id).is_none(), "{why}");
        assert!(!rig.server.ue_auth_state.contains(x.id), "{why}");
        assert!(rig.server.held_deregistrations.is_empty(), "{why}");
        assert_eq!(ended(&seen, 6).await, everything(), "{why}");
        assert_eq!(kinds(&mut rig), (vec![], false), "{why}");
    }
}

/// A UE that comes back and is lost before it got the request is paged again. One that is
/// gone meanwhile is forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_deregistration_follows_its_ue_2806() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    let (_nf, port, _) = peers(&mut rig, "").await;
    let x = registered_everywhere(&mut rig, 2880, At::Idle, port);
    is_to_be_deregistered(&mut rig, x.id, false).await;
    let nas = protected(&x, &service_request_for(x.tmsi, &[]), 5);
    let (id, ran) = rig.connect(ASSOC, 2880, nas).await;
    rig.server.settle_steps().await;
    rig.server.process_network_deregs().await;
    assert!(page_of(id).is_none(), "it is connected");
    end(&mut rig.server, "complete", id, ran).await;
    rig.server.process_network_deregs().await;
    assert!(page_of(id).is_some(), "it is idle again");
    assert!(rig.server.ue_auth_state.contains(id));

    rig.server.forget_ue(id);
    rig.server.process_network_deregs().await;
    assert!(rig.server.held_deregistrations.is_empty());
}

/// The request is sent when nothing else runs for the UE, and until then the connection it
/// came back on is not released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_deregistration_waits_for_other_procedures_2806() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    let (_nf, port, _) = peers(&mut rig, "").await;
    let runs = [
        "handover",
        "SMF answers",
        "registration step",
        "purge",
        "registration",
        "setup",
    ];
    for (n, what) in (2890u32..).zip(runs) {
        let x = registered_everywhere(&mut rig, n, At::Connected, port);
        rig.server.hold_deregistration(x.id, false, None);
        for running in [true, false] {
            let server = &mut rig.server;
            match what {
                "handover" if running => {
                    server.handover_pending_target.insert(x.id, ASSOC + 1);
                }
                "handover" => {
                    server.handover_pending_target.remove(&x.id);
                }
                "SMF answers" if running => {
                    let then = JoinThen::ConnectedServiceRequest {
                        association_id: ASSOC,
                        ran_ue_ngap_id: x.ran,
                        sessions: Vec::new(),
                        accept: ConnectedAccept::default(),
                    };
                    server.open_smf_join(x.id, &[5], then);
                }
                "SMF answers" => server.smf_joins.clear(),
                _ => {
                    server.ue_auth_state.with_mut(x.id, |s| match what {
                        "registration step" => s.procedure.step = running.then_some(1),
                        "purge" => s.waits_for_udm_purge = running,
                        "registration" => s.registered = !running,
                        _ => {
                            s.initial_context_setup_request_sent = true;
                            s.initial_context_setup_response_received = !running;
                        }
                    });
                }
            }
            if running {
                let release = |s: &mut UeNasContext| s.release_after_registration = true;
                rig.server.ue_auth_state.with_mut(x.id, release);
                let released = rig
                    .server
                    .release_after_registration_update(ASSOC, x.id, x.ran);
                released.await.expect("nothing to send");
            }
            rig.server.process_network_deregs().await;
            let expected = if running { vec![] } else { vec![REQUEST] };
            assert_eq!(kinds(&mut rig), (expected, false), "{what}: {running}");
        }
        assert!(rig.server.held_deregistrations.is_empty(), "{what}");
        rig.server.forget_ue(x.id);
    }
}

/// 5GMM capability with `octets`, and a UE policy container.
fn with_ies(mut nas: Vec<u8>, capability: &[u8], policy: Option<&[u8]>) -> Vec<u8> {
    if !capability.is_empty() {
        nas.extend_from_slice(&[0x10, capability.len() as u8]);
        nas.extend_from_slice(capability);
    }
    if let Some(policy) = policy {
        nas.push(0x80 | payload_container_type::UE_POLICY_CONTAINER);
        nas.push(0x7B);
        nas.extend_from_slice(&(policy.len() as u16).to_be_bytes());
        nas.extend_from_slice(policy);
    }
    nas
}

/// The REGISTRATION REQUEST in the SECURITY MODE COMPLETE replaces the one that came first,
/// also where it says less.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_replayed_request_is_the_one_that_counts_2795() {
    let mut rig = rig().await;
    let (s1, racs) = ([0x01u8, 0x00], [0x00u8, 0x80]);
    let policy: &[u8] = &[0x01, 0x04, 0xAB];
    // Of an aerial UE: a service-level-AA container with its CAA level ID.
    let aerial = [0x72u8, 0x00, 0x05, 0x10, 0x03, b'U', b'A', b'V'];
    for (n, more_first) in [(27u8, false), (28, true)] {
        let first = as_itself(n);
        let (mut little, mut whole) = (first.clone(), with_ies(first, &s1, Some(policy)));
        whole.extend_from_slice(&aerial);
        whole[3] &= !0x08;
        if more_first {
            std::mem::swap(&mut little, &mut whole);
        }
        let method = Method::Aka;
        let _ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(None)]).await;
        let (id, ran) = rig.connect(ASSOC, 2795 + u32::from(n), little).await;
        let keys = is_authenticated(&mut rig, (id, ran), method).await;
        let (_nf, _, _) = peers(&mut rig, "nothing").await;
        let complete = complete_with(&keys, &whole);
        uplink(&mut rig.server, id, ran, &complete).await;
        let s = rig.server.ue_auth_state.get(id).expect("the UE");
        assert_eq!(s.amf_ue.gmm_capability.s1_mode, !more_first);
        assert_eq!(s.ue_policy_container.is_some(), !more_first);
        assert_eq!(s.registration_follow_on, more_first);
        assert!(more_first || s.amf_ue.uav_auth.is_some());

        let ciphered = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;
        let imeisv = protect_uplink(&keys, &identity_response(&IMEISV), ciphered, 1);
        rig.sent();
        uplink(&mut rig.server, id, ran, &imeisv).await;
        rig.server.settle_steps().await;
        let accept = take_sent_ngap(&mut rig.server)
            .iter()
            .find_map(|(_, pdu)| decode_ics(pdu)?.nas_pdu)
            .expect("the Accept");
        let accept = registration_accept_of_plain(&ue_reads(&keys, &accept));
        assert_eq!(accept.network_feature_support.is_some(), !more_first);
        rig.server.udm_override = None;
    }

    // RACS likewise: the bit is not a sum of both.
    let mut state = UeNasContext::new(1, 1, 1, false);
    for (capability, expected) in [(&racs[..], true), (&s1[..], false), (&[], false)] {
        let request = with_ies(as_itself(1), capability, None);
        let request = parse_registration_request_pdu(&request).expect("a request");
        request.store_ies(&mut state);
        assert_eq!(state.amf_ue.racs_supported, expected, "{capability:02x?}");
    }
}

/// A UE that is authenticated again: what the whole request says about its PDU sessions is
/// done, and the rest of it is stored in the context the UE has already, on its connection
/// or on a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_authentication_takes_the_whole_request_2795() {
    let mut rig = Rig::new().await;
    for (n, at) in [(2797u32, At::Connected), (2798, At::Idle)] {
        let idle = at == At::Idle;
        let (_nf, port, seen) = peers(&mut rig, "").await;
        let x = registered(&mut rig, n, at, &[5, 6], port);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.secure_exchange = false;
            s.amf_ue.pei = Some("imeisv-1".to_string());
        });
        let method = Method::Aka;
        let _ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(Some(X))]).await;
        let request = as_x(&x, MOBILITY_UPDATING);
        let first = with_a_wrong_mac(&x, &request);
        let ue = if idle {
            rig.connect(ASSOC, n, first).await
        } else {
            uplink(&mut rig.server, x.id, x.ran, &first).await;
            (x.id, x.ran)
        };
        let keys = is_authenticated(&mut rig, ue, method).await;
        // Uplink data of PSI 5; PSI 6 is not active in the UE.
        let mut whole = with_ies(request, &[0x01, 0x80], None);
        whole.extend_from_slice(&[0x40, 0x02, 1 << 5, 0x00, 0x50, 0x02, 1 << 5, 0x00]);
        uplink(&mut rig.server, ue.0, ue.1, &complete_with(&keys, &whole)).await;
        rig.server.settle_steps().await;
        drive_sbi(&mut rig.server).await;
        let s = rig.server.ue_auth_state.get(ue.0).expect("X");
        assert!(s.amf_ue.gmm_capability.s1_mode, "idle {idle}");
        assert!(s.amf_ue.racs_supported, "idle {idle}");
        for asked in ["sm-x-6/release", "sm-x-5/modify"] {
            let asked = format!("POST /nsmf-pdusession/v1/sm-contexts/{asked}");
            assert!(
                nf_saw(&seen, &asked).await,
                "idle {idle}: {asked}, {seen:?}"
            );
        }
        rig.server.udm_override = None;
        rig.server.forget_ue(ue.0);
    }
}

/// The Interop E2E job of nextgsim, `docker/rust/ue-flow-check.sh` and two demos look for
/// this text.
#[test]
fn the_log_line_of_a_deregistration_accept() {
    assert_eq!(
        deregistration_accept_log_line(3),
        "Deregistration Accept sent to UE 3"
    );
}

/// The line of a DEREGISTRATION ACCEPT is written only for one that went out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nas_message_that_cannot_be_sent_is_not_reported_as_sent() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut server = capturing_ngap_server().await;
    for fails in [1, 0] {
        server.fail_next_sends = fails;
        let sent = server
            .deliver_nas_best_effort(ASSOC, 3, 4, &ACCEPT, "the Deregistration Accept")
            .await;
        assert_eq!(sent, fails == 0);
        assert_eq!(take_sent_ngap(&mut server).len(), usize::from(sent));
    }
}
