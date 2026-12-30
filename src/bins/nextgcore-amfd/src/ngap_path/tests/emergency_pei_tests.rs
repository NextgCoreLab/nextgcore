//! The emergency services of a UE that has no SUPI: its registration by PEI (#2803), and
//! what the SMF gets and sends back for its PDU session (#2730).

use super::handler_tests::{
    decode_sent, secured_registered_ue, settle_establishments, transfer_for, uplink_nas_transport,
    Sent, ServeOneGuami, ASSOC,
};
use super::ia0_emergency_tests::under_ia0;
use super::*;
use crate::gmm_build::registration_type;
use crate::namf_server::test_namf_request_handler as namf;
use base64::Engine as _;
use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
use serde_json::{json, Value};

/// IMEI 490154203237518 and IMEISV 3123456789012345 (TS 24.501 §9.11.3.4).
const IMEI: [u8; 8] = [0x4B, 0x09, 0x51, 0x24, 0x30, 0x32, 0x57, 0x81];
const IMEISV: [u8; 9] = [0x35, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0xF5];

fn registration(kind: u8, identity: &[u8]) -> Vec<u8> {
    let mut nas = vec![0x7E, 0x00, message_type::REGISTRATION_REQUEST, kind];
    nas.extend_from_slice(&(identity.len() as u16).to_be_bytes());
    nas.extend_from_slice(identity);
    nas
}

fn sent(server: &mut NgapServer) -> Vec<Sent> {
    let pdus = take_sent_ngap(server);
    pdus.iter().map(|(_, pdu)| decode_sent(pdu)).collect()
}

/// The messages of the DOWNLINK NAS TRANSPORTs in `sent`.
fn nas_of(sent: &[Sent]) -> Vec<&[u8]> {
    sent.iter()
        .filter_map(|s| match s {
            Sent::DownlinkNas { nas_pdu, .. } => Some(&nas_pdu[..]),
            _ => None,
        })
        .collect()
}

/// `request` from a UE on a new NG connection.
async fn request(server: &mut NgapServer, id: u64, ran: u32, request: &[u8]) -> Vec<Sent> {
    let mut ue = UeNasContext::new(id, ran, ASSOC, false);
    ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
    server.ue_auth_state.insert(id, ue);
    server
        .handle_registration_request_nas(ASSOC, id, ran, request, false)
        .await
        .expect("handled");
    assert!(!server.step_runs(id), "nobody is asked about the UE");
    sent(server)
}

async fn uplink(server: &mut NgapServer, id: u64, ran: u32, sht: u8, sqn: u8, plain: &[u8]) {
    let nas = under_ia0(sht, sqn, plain);
    server
        .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(id, ran, &nas))
        .await
        .expect("handled");
}

/// Registers the UE for emergency services by its PEI and sets up the emergency session of
/// PSI 5.
async fn emergency_call(server: &mut NgapServer, id: u64, ran: u32, identity: &[u8]) {
    let smc = request(
        server,
        id,
        ran,
        &registration(registration_type::EMERGENCY, identity),
    )
    .await;
    // The SECURITY MODE COMMAND, with 5G-EA0 and 5G-IA0.
    let wanted = [0x7E, 0x00, message_type::SECURITY_MODE_COMMAND, 0x00];
    assert!(
        matches!(&nas_of(&smc)[..], [nas] if nas[7..11] == wanted),
        "{smc:02x?}"
    );

    const NEW: u8 =
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT;
    const PROTECTED: u8 = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;
    // It names no IMEISV: the PEI is known already, so it is not asked for.
    let complete = [0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE];
    uplink(server, id, ran, NEW, 0, &complete).await;
    let accept = sent(server);
    assert!(
        accept.contains(&Sent::Other(Some(14))),
        "the INITIAL CONTEXT SETUP REQUEST with the ACCEPT: {accept:02x?}"
    );
    let complete = [0x7E, 0x00, message_type::REGISTRATION_COMPLETE];
    uplink(server, id, ran, PROTECTED, 1, &complete).await;
    server.ue_auth_state.with_mut(id, |s| {
        assert!(s.registered);
        s.initial_context_setup_response_received = true;
    });

    // PDU SESSION ESTABLISHMENT REQUEST of PSI 5, request type "initial emergency request".
    let sm = [0x2E, 0x05, 0x01, 0xC1, 0xFF, 0xFF];
    let mut transport = vec![0x7E, 0x00, message_type::UL_NAS_TRANSPORT, 0x01, 0, 6];
    transport.extend_from_slice(&sm);
    transport.extend_from_slice(&[0x12, 5, 0x83]);
    uplink(server, id, ran, PROTECTED, 2, &transport).await;
    settle_establishments(server).await;
    let setup = sent(server);
    assert!(
        matches!(setup.last(), Some(Sent::SetupRequest { items, .. }) if items[0].psi == 5),
        "{setup:02x?}"
    );
}

/// An SMF that keeps the SmContextCreateData it gets.
async fn smf() -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Vec<Value>>>,
) {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let creates: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let sink = Arc::clone(&creates);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    server
        .start(move |req: SReq| {
            let sink = Arc::clone(&sink);
            async move {
                if !req.header.uri.ends_with("/nsmf-pdusession/v1/sm-contexts") {
                    return SResp::no_content();
                }
                let body = req.http.content.as_deref().unwrap_or_default();
                let mut creates = sink.lock().expect("sink");
                creates.push(serde_json::from_str(body).expect("SmContextCreateData"));
                let sm_ref = format!("sos-{}", creates.len());
                let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
                let body = json!({
                    "smContextRef": sm_ref,
                    "n1SmMsg": b64(&[0x2E, 0x05, 0x01, 0xC2]),
                    "n2SmInfo": b64(&transfer_for(&sm_ref)),
                });
                SResp::with_status(201).with_body(body.to_string(), "application/json")
            }
        })
        .await
        .expect("SMF starts");
    (server, addr.port(), creates)
}

async fn post(uri: &str, body: Value) -> (u16, Option<String>) {
    let request = SReq::post(uri).with_json_body(&body).expect("json");
    let answer = namf(request).await;
    let body = answer.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    let cause = body["cause"].as_str().map(str::to_string);
    (answer.status, cause)
}

/// The emergency call of a phone without a USIM. The registration by IMEI or IMEISV goes on
/// under the null algorithms, and the SMF gets the PEI and a `smContextStatusUri`, and no
/// SUPI. The SMF then reaches the UE by the PEI and the session, and by the token of the
/// session when two UEs claim one PEI. An authenticated UE with that PEI is not reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_without_a_usim_gets_its_emergency_session_2803_2730() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = ServeOneGuami::install();
    let (_smf, port, creates) = smf().await;
    let _queue = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let _env = SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (first, second, third, subscriber) = (28_030_001, 28_030_002, 28_030_003, 28_030_004);

    emergency_call(&mut server, first, 301, &IMEISV).await;
    emergency_call(&mut server, second, 302, &IMEI).await;
    emergency_call(&mut server, third, 303, &IMEI).await;
    let creates = creates.lock().expect("creates").clone();
    let peis: Vec<_> = creates.iter().map(|c| c["pei"].as_str()).collect();
    let imei = "imei-490154203237518";
    assert_eq!(
        peis,
        [Some("imeisv-3123456789012345"), Some(imei), Some(imei)]
    );
    let mut paths = Vec::new();
    for create in &creates {
        assert_eq!(create.get("supi"), None);
        assert_eq!(create["requestType"], "INITIAL_EMERGENCY_REQUEST");
        assert_eq!(create["dnn"], "sos", "the UE names no DNN");
        let uri = create["smContextStatusUri"].as_str().expect("a status URI");
        let path = &uri[uri.find("/namf-callback").expect("the callback path")..];
        paths.push(path.to_string());
    }

    // A subscriber's phone has the same PEI, and PDU session 6.
    secured_registered_ue(&mut server, subscriber, 304);
    server.ue_auth_state.with_mut(subscriber, |s| {
        s.amf_ue.pei = Some(imei.to_string());
    });
    assert!(record_amf_session(subscriber, 6, "sub-1", 1, None, None));

    let has_session = |id: u64, psi: u8| {
        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        guard.sess_find_by_psi(id, psi).is_some()
    };
    let by_pei = crate::context::amf_self()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .amf_ue_find_by_pei(imei);
    assert_eq!(by_pei.map(|ue| ue.id), Some(subscriber));
    let not_found = (404, Some("CONTEXT_NOT_FOUND".to_string()));
    for (pei, psi, wanted) in [
        (imei, 5, (200, None)),
        (imei, 6, not_found.clone()),
        (imei, 4, not_found.clone()),
        ("imei-490154203237526", 5, not_found.clone()),
    ] {
        let uri = format!("/namf-comm/v1/ue-contexts/{pei}/assign-ebi");
        let ask = json!({ "pduSessionId": psi, "arpList": [
            {"priorityLevel": 1, "preemptCap": "NOT_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE"}
        ]});
        assert_eq!(post(&uri, ask).await, wanted, "assign-ebi {pei} {psi}");
        let uri = format!("/namf-comm/v1/ue-contexts/{pei}/n1-n2-messages");
        let transfer = json!({ "n2InfoContainer": { "n2InformationClass": "SM", "smInfo": {
            "pduSessionId": psi,
            "n2InfoContent": { "ngapIeType": "PDU_RES_REL_CMD" },
        }}});
        let answer = post(&uri, transfer).await;
        if wanted.0 == 200 {
            assert_eq!(answer.0, 200, "N1N2 {pei} {psi}: {answer:?}");
        } else {
            assert_eq!(answer, wanted, "N1N2 {pei} {psi}");
        }
    }
    server.process_connected_downlinks().await;
    let released = sent(&mut server);
    assert!(
        matches!(&released[..], [Sent::ReleaseCommand { amf_ue_ngap_id, psis }]
            if (*amf_ue_ngap_id, &psis[..]) == (third, &[5])),
        "the newer of the two UEs gets it: {released:02x?}"
    );
    // Without a PDU session a PEI names nobody.
    let uri = format!("/namf-comm/v1/ue-contexts/{imei}/assign-ebi");
    assert_eq!(post(&uri, json!({})).await, not_found);

    let released = json!({"statusInfo": {"resourceStatus": "RELEASED"}});
    let (start, last) = paths[1].split_at(paths[1].len() - 1);
    let forged = format!("{start}{}", if last == "0" { 1 } else { 0 });
    let other = paths[1].replace(imei, "imeisv-3123456789012345");
    for (uri, status) in [(&forged, 404), (&other, 404), (&paths[1], 204)] {
        assert_eq!(post(uri, released.clone()).await.0, status, "{uri}");
    }
    assert_eq!(
        [first, second, third].map(|id| has_session(id, 5)),
        [true, false, true],
        "the token says which of the two UEs is meant"
    );
    assert!(has_session(subscriber, 6));
    for id in [first, second, third, subscriber] {
        server.forget_ue(id);
        super::handler_tests::forget_amf_sessions(id);
    }
}

/// Refused with the cause that fits, and nothing of the UE is kept: a PEI when the operator
/// does not permit unauthenticated emergency services (5GMM #5, TS 24.501 §5.5.1.2.6), one
/// that cannot be read, and one in a registration that is not for emergency services.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_by_pei_is_refused_2803() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let mut server = capturing_ngap_server().await;
    let emergency = registration_type::EMERGENCY;
    let initial = registration_type::INITIAL;
    let short = &IMEI[..7];
    let digit_a = [&IMEI[..7], &[0x8A]].concat();
    let cases: [(bool, u8, &[u8], GmmCause); 7] = [
        (false, emergency, &IMEI, GmmCause::PeiNotAccepted),
        (false, emergency, &IMEISV, GmmCause::PeiNotAccepted),
        (
            true,
            emergency,
            short,
            GmmCause::InvalidMandatoryInformation,
        ),
        (
            true,
            emergency,
            &digit_a,
            GmmCause::InvalidMandatoryInformation,
        ),
        (
            true,
            emergency,
            &IMEI[..1],
            GmmCause::InvalidMandatoryInformation,
        ),
        (true, initial, &IMEI, GmmCause::InvalidMandatoryInformation),
        (
            true,
            initial,
            &IMEISV,
            GmmCause::InvalidMandatoryInformation,
        ),
    ];
    for (n, (permitted, kind, identity, cause)) in cases.into_iter().enumerate() {
        server
            .emergency
            .set_policy(crate::emergency::EmergencyPolicy {
                allow_unauthenticated: permitted,
            });
        let id = 28_030_101 + n as u64;
        let answer = request(
            &mut server,
            id,
            311 + n as u32,
            &registration(kind, identity),
        )
        .await;
        let reject = [0x7E, 0x00, message_type::REGISTRATION_REJECT, cause as u8];
        assert!(
            matches!(&nas_of(&answer)[..], [nas] if *nas == reject),
            "case {n}: {answer:02x?}"
        );
        assert!(!server.ue_auth_state.contains(id), "case {n}");
        assert!(server.emergency.emergency_context(id).is_none(), "case {n}");
    }
}

/// On the connection of a registered subscriber, a request by PEI is not theirs for all that
/// is known: it is rejected and their registration stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pei_does_not_take_over_a_subscribers_record_2803() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut server = capturing_ngap_server().await;
    let (id, ran) = (28_030_201, 321);
    secured_registered_ue(&mut server, id, ran);
    let supi = Some("imsi-999700000002803".to_string());
    server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.supi.clone_from(&supi);
        s.amf_ue.registration_type = registration_type::INITIAL;
    });
    let nas = registration(registration_type::EMERGENCY, &IMEI);
    server
        .handle_registration_request_nas(ASSOC, id, ran, &nas, false)
        .await
        .expect("handled");
    let answer = sent(&mut server);
    let cause = GmmCause::ProtocolErrorUnspecified as u8;
    assert!(
        matches!(&nas_of(&answer)[..], [nas] if nas[2..] == [message_type::REGISTRATION_REJECT, cause]),
        "{answer:02x?}"
    );
    let state = server.ue_auth_state.get(id).expect("the subscriber");
    assert!(state.registered && !state.amf_ue.unauthenticated_emergency);
    assert_eq!((&state.amf_ue.supi, &state.amf_ue.pei), (&supi, &None));
    assert_eq!(state.amf_ue.registration_type, registration_type::INITIAL);
    assert!(server.emergency.emergency_context(id).is_none());
    server.forget_ue(id);
}
