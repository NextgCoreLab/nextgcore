//! #3281: the `3gpp-Sbi-Message-Priority` (TS 29.500 §6.8.4) of the requests to the AUSF,
//! UDM, PCF and SMF in the procedures of a priority UE and of an emergency.

use super::handler_tests::{
    hold_session, idle_ue_for_update, protected_idle_deregistration, secured_registered_ue,
    settle_establishments, ue_ready_for_sessions, ul_nas_transport_with_request_type,
    uplink_nas_transport, ASSOC,
};
use super::initial_registration_tests::AusfEnvGuard;
use super::integrity_failure_tests::PcfEnv;
use super::unconfirmed_identity_tests::as_itself;
use super::*;
use crate::ngap_types::RrcEstablishmentCause as Cause;
use crate::sbi_path::{
    DEFAULT_EMERGENCY_MESSAGE_PRIORITY as EMERGENCY, DEFAULT_PRIORITY_MESSAGE_PRIORITY as PRIORITY,
};

/// `METHOD service` of each request with its priority header.
type Requests = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;

/// A stand-in for every peer, whose UDM marks the subscriber for MPS when `mps`. Its AUSF
/// answers 503: the request to it is what counts.
async fn stand_in(mps: bool) -> (nextgcore_sbi::server::SbiServer, u16, Requests) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let seen = Requests::default();
    let sink = Arc::clone(&seen);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    server
        .start(move |req: SReq| {
            let sink = Arc::clone(&sink);
            async move {
                let (method, uri) = (req.header.method.to_string(), req.header.uri.clone());
                let mut parts = uri.split('/').filter(|p| !p.is_empty());
                let service = parts.next().unwrap_or_default();
                let last = parts.next_back().unwrap_or_default();
                let priority = req
                    .http
                    .get_header(nextgcore_sbi::constants::custom_header::MESSAGE_PRIORITY)
                    .cloned();
                sink.lock()
                    .expect("sink")
                    .push((format!("{method} {service} {last}"), priority));
                if service == "nausf-auth" {
                    return SResp::with_status(503);
                }
                if last == "am-data" {
                    let data = serde_json::json!({
                        "nssai": { "defaultSingleNssais": [{ "sst": 1 }] },
                        "mpsPriority": mps,
                    });
                    return SResp::with_status(200).with_body(data.to_string(), "application/json");
                }
                match method.as_str() {
                    "POST" if last == "release" => SResp::no_content(),
                    "POST" => SResp::with_status(201).with_header("Location", format!("{uri}/new")),
                    "PUT" => SResp::with_status(201),
                    _ => SResp::no_content(),
                }
            }
        })
        .await
        .expect("stand-in starts");
    (server, addr.port(), seen)
}

/// The requests since the last call.
fn take(seen: &Requests) -> Vec<(String, Option<String>)> {
    std::mem::take(&mut *seen.lock().expect("seen"))
}

/// Wait until a request `name` arrived, and return all since the last call.
async fn take_with(seen: &Requests, names: &[&str]) -> Vec<(String, Option<String>)> {
    for _ in 0..500 {
        let all = {
            let seen = seen.lock().expect("seen");
            names.iter().all(|n| seen.iter().any(|(r, _)| r == n))
        };
        if all {
            return take(seen);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not all of {names:?} in {:?}", take(seen));
}

fn priority_of(requests: &[(String, Option<String>)], name: &str) -> Option<u8> {
    let (_, priority) = requests
        .iter()
        .find(|(r, _)| r == name)
        .unwrap_or_else(|| panic!("no {name} in {requests:?}"));
    priority.as_ref().map(|p| p.parse().expect("a number"))
}

const UECM: &str = "PUT nudm-uecm amf-3gpp-access";
const AM_DATA: &str = "GET nudm-sdm am-data";
const SUBSCRIBE: &str = "POST nudm-sdm sdm-subscriptions";
const UE_POLICY: &str = "POST npcf-ue-policy-control policies";
const AM_POLICY: &str = "POST npcf-am-policy-control policies";

/// The request to the AUSF has the priority of the connection and of the registration type.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_authentication_has_the_priority_of_the_ue() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_nf, port, seen) = stand_in(false).await;
    let _ausf = AusfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    let mut emergency = as_itself(3);
    // 5GS registration type: emergency registration (TS 24.501 §9.11.3.7).
    emergency[3] = (emergency[3] & 0xF8) | crate::gmm_build::registration_type::EMERGENCY;
    for (n, cause, nas, expected) in [
        (0u32, Cause::MoSignalling, as_itself(1), None),
        (1, Cause::MpsPriorityAccess, as_itself(2), Some(PRIORITY)),
        (2, Cause::MoSignalling, emergency.clone(), Some(EMERGENCY)),
        (3, Cause::Emergency, as_itself(4), Some(EMERGENCY)),
        (4, Cause::McsPriorityAccess, emergency, Some(PRIORITY)),
    ] {
        let pdu = crate::gnb_pdus::initial_ue_message(&crate::ngap_types::InitialUeMessage {
            ran_ue_ngap_id: 3_281_100 + n,
            nas_pdu: nas,
            user_location_info: super::test_user_location(0x74, 0x10),
            rrc_establishment_cause: cause,
            ue_context_request: Some(true),
            allowed_nssai: Vec::new(),
        });
        let _ = server.handle_initial_ue_message(ASSOC, &pdu).await;
        server.settle_steps().await;
        let requests = take(&seen);
        assert_eq!(
            priority_of(&requests, "POST nausf-auth ue-authentications"),
            expected,
            "case {n}"
        );
    }
    for id in server.ue_auth_state.ids_matching(|_| true) {
        server.forget_ue(id);
    }
}

/// So have the calls that complete a registration, and those that end it again. The
/// subscription of the UE decides from the answer of the UDM on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_and_its_end_have_the_priority_of_the_ue() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    for (n, cause, emergency, mps, before, after) in [
        (1u64, Cause::MoSignalling, false, false, None, None),
        (
            2,
            Cause::MpsPriorityAccess,
            false,
            false,
            Some(PRIORITY),
            Some(PRIORITY),
        ),
        (
            3,
            Cause::MoSignalling,
            true,
            false,
            Some(EMERGENCY),
            Some(EMERGENCY),
        ),
        (4, Cause::MoSignalling, false, true, None, Some(PRIORITY)),
    ] {
        let (_nf, port, seen) = stand_in(mps).await;
        let _env = super::SmfEnvGuard::acquire(port).await;
        let _pcf = PcfEnv::set(port);
        let mut server = capturing_ngap_server().await;
        server.udm_override = Some(("127.0.0.1".to_string(), port));
        let (id, ran) = (3_281_200 + n, 3_281_200 + n as u32);
        secured_registered_ue(&mut server, id, ran);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.supi = Some(format!("imsi-0010100{id:08}"));
            if emergency {
                s.amf_ue.registration_type = crate::gmm_build::registration_type::EMERGENCY;
            }
        });
        server.note_establishment_cause(id, cause as u8);
        server
            .complete_registration(ASSOC, id, ran)
            .await
            .expect("handled");
        server.settle_steps().await;
        let requests = take(&seen);
        for (name, expected) in [(UECM, before), (AM_DATA, before), (SUBSCRIBE, after)] {
            assert_eq!(priority_of(&requests, name), expected, "case {n}: {name}");
        }
        // "AM and UE policy for the UE are not required for Emergency Registration"
        // (TS 23.502 §4.12.2.3).
        for name in [AM_POLICY, UE_POLICY] {
            if emergency {
                assert!(requests.iter().all(|(r, _)| r != name), "case {n}: {name}");
            } else {
                assert_eq!(priority_of(&requests, name), after, "case {n}: {name}");
            }
        }

        hold_session(&mut server, id, 5, "sm-1", port);
        server.forget_unregistered_ue(id);
        let mut ends = vec![
            "PATCH nudm-uecm amf-3gpp-access",
            "DELETE nudm-sdm new",
            "POST nsmf-pdusession release",
        ];
        if !emergency {
            ends.push("DELETE npcf-am-policy-control new");
            ends.push("DELETE npcf-ue-policy-control new");
        }
        let requests = take_with(&seen, &ends).await;
        for name in ends {
            assert_eq!(priority_of(&requests, name), after, "case {n}: {name}");
        }
    }
}

/// An ordinary UE's emergency session has the priority of an emergency from its create to
/// its release; its other session has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_session_has_its_priority() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_nf, port, seen) = stand_in(false).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (id, ran) = (3_281_301u64, 3_281_301u32);
    ue_ready_for_sessions(&mut server, id, ran);
    // Request type (TS 24.501 §9.11.3.47): initial request, initial emergency request.
    for (count, request_type, expected) in [(0u8, 1u8, None), (1, 3, Some(EMERGENCY))] {
        let request = [0x2E, 8 + count, 0x01, 0xC1, 0xFF, 0xFF];
        let nas = ul_nas_transport_with_request_type(&request, request_type, count);
        server
            .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(id, ran, &nas))
            .await
            .expect("handled");
        settle_establishments(&mut server).await;
        let create = "POST nsmf-pdusession sm-contexts";
        assert_eq!(priority_of(&take(&seen), create), expected);
    }

    let emergency_dnn = server.emergency.emergency_dnn().to_string();
    for (psi, dnn, expected) in [
        (6u8, "internet".to_string(), None),
        (7, emergency_dnn, Some(EMERGENCY)),
    ] {
        hold_session(&mut server, id, psi, "sm-1", port);
        let ctx = crate::context::amf_self();
        {
            let ctx = ctx.read().expect("context");
            let mut session = ctx.sess_find_by_psi(id, psi).expect("recorded");
            session.dnn = Some(dnn);
            ctx.sess_update(&session);
        }
        let priority = server.sbi_offload.priority_for((id, psi));
        assert_eq!(priority, expected, "PSI {psi}");
    }
    server.offload_release_held_sessions(id);
    server.forget_ue(id);
    let release = "POST nsmf-pdusession release";
    for _ in 0..500 {
        if seen.lock().expect("seen").len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut released: Vec<_> = take(&seen)
        .into_iter()
        .filter(|(r, _)| r == release)
        .map(|(_, p)| p)
        .collect();
    released.sort();
    assert_eq!(released, vec![None, Some(EMERGENCY.to_string())]);
}

/// A UE that comes back from CM-IDLE only to deregister has the priority of that
/// connection, not of its last one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deregistration_from_idle_has_the_priority_of_its_connection() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let (_nf, port, seen) = stand_in(false).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    for (n, before, cause, expected) in [
        (
            0u32,
            Cause::MoSignalling,
            Cause::MpsPriorityAccess,
            Some(PRIORITY),
        ),
        (1, Cause::MpsPriorityAccess, Cause::MoSignalling, None),
    ] {
        let (old_id, new_id) = (3_281_401 + 10 * u64::from(n), 3_281_402 + 10 * u64::from(n));
        let tmsi = 0x3281_0001 + n;
        let mut stored = idle_ue_for_update(old_id, tmsi);
        set_establishment_cause(&mut stored.amf_ue, before as u8);
        let nas = protected_idle_deregistration(&stored.amf_ue, tmsi, true, 5);
        server.ue_auth_state.insert(old_id, stored);
        hold_session(&mut server, old_id, 5, "sm-1", port);
        server.forced_amf_ue_ngap_id = Some(new_id);
        let pdu = crate::gnb_pdus::initial_ue_message(&crate::ngap_types::InitialUeMessage {
            ran_ue_ngap_id: 3_281_400 + n,
            nas_pdu: nas,
            user_location_info: super::test_user_location(0x74, 0x10),
            rrc_establishment_cause: cause,
            ue_context_request: None,
            allowed_nssai: Vec::new(),
        });
        server
            .handle_initial_ue_message(ASSOC, &pdu)
            .await
            .expect("handled");
        let release = "POST nsmf-pdusession release";
        let requests = take_with(&seen, &[release]).await;
        assert_eq!(priority_of(&requests, release), expected, "{cause:?}");
    }
}

/// So has the release that follows an NG Reset, which is sent when the UE is forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_after_an_ng_reset_has_the_priority_of_the_ue() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_nf, port, seen) = stand_in(false).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    for (id, cause, expected) in [
        (3_281_501u64, Cause::MoSignalling, None),
        (3_281_502, Cause::McsPriorityAccess, Some(PRIORITY)),
    ] {
        secured_registered_ue(&mut server, id, id as u32);
        server.note_establishment_cause(id, cause as u8);
        hold_session(&mut server, id, 5, "sm-1", port);
        // A network-initiated de-registration is running.
        server.ue_auth_state.with_mut(id, |s| {
            s.retx = super::connection_end_tests::retransmitting(NasProcTimer::T3522);
        });
        let (_, owed) = server.release_ng_connections(vec![id]).await;
        assert!(!server.ue_auth_state.contains(id), "deregistered");
        for call in owed {
            server.offload_ng_reset_smf_call(call);
        }
        let release = "POST nsmf-pdusession release";
        let requests = take_with(&seen, &[release]).await;
        assert_eq!(priority_of(&requests, release), expected, "{cause:?}");
    }
}

/// Each new connection decides again, also one that brings a UE back from CM-IDLE.
#[test]
fn the_establishment_cause_of_the_latest_connection_counts() {
    let mut ue = UeNasContext::new(1, 1, ASSOC, false);
    for (cause, expected) in [
        (Cause::Emergency, Some(EMERGENCY)),
        (Cause::HighPriorityAccess, Some(PRIORITY)),
        (Cause::MtAccess, None),
    ] {
        set_establishment_cause(&mut ue.amf_ue, cause as u8);
        assert_eq!(ue.sbi_priority(), expected, "{cause:?}");
    }
    ue.procedure.fallback = true;
    assert_eq!(ue.sbi_priority(), Some(EMERGENCY));
    ue.amf_ue.priority_subscription = true;
    assert_eq!(ue.sbi_priority(), Some(PRIORITY), "the higher one");
}
