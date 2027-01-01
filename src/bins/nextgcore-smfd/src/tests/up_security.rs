//! User plane security of a PDU session (#2666, TS 23.501 §5.10.3): where the policy comes
//! from, that each setup transfer carries it, and what follows when the NG-RAN cannot do it.

use super::session_modification::{part, Rig};
use super::session_release::create;
use super::subscription::{configured, outcome, udm_answering, udm_at};
use super::*;
use crate::up_security::{Enforcement, Protection, UpSecurity};
use nextgcore_ngap_gen::generated as g;
use Protection::{NotNeeded, Preferred, Required};

/// Integrity, confidentiality, and the UL and DL rate as TS 38.413 §9.3.1.27 numbers them.
type Indication = (u8, u8, Option<u8>, Option<u8>);

const fn policy(up_integr: Protection, up_confid: Protection) -> UpSecurity {
    UpSecurity {
        up_integr,
        up_confid,
    }
}

fn indication(transfer: &[u8]) -> Option<Indication> {
    n2_transfer::test_view::setup_request(transfer).security
}

/// `smf.up_security`, until it drops.
pub(crate) struct Configured;

impl Configured {
    pub(crate) fn new(yaml: &str) -> Self {
        let policies = crate::up_security::parse(serde_yaml::from_str(yaml).unwrap()).unwrap();
        smf_self().write().unwrap().up_security = policies;
        Configured
    }
}

impl Drop for Configured {
    fn drop(&mut self) {
        if let Ok(mut ctx) = smf_self().write() {
            ctx.up_security.clear();
        }
    }
}

/// The closest entry decides; what cannot be used stops the start.
#[test]
fn the_configured_policy_names_a_dnn_and_a_slice_2666() {
    let parsed = |yaml: &str| {
        serde_yaml::from_str(yaml)
            .map_err(|e: serde_yaml::Error| e.to_string())
            .and_then(crate::up_security::parse)
    };
    let policies = parsed(
        "[{integrity: preferred, confidentiality: preferred},
          {s_nssai: {sst: 1}, integrity: not_needed, confidentiality: required},
          {dnn: ims, integrity: required, confidentiality: required},
          {dnn: ims, s_nssai: {sst: 1, sd: '00000a'}, integrity: not_needed, confidentiality: not_needed}]",
    )
    .unwrap();
    for (dnn, slice, integrity, confidentiality) in [
        ("internet", Some((2, None)), Preferred, Preferred),
        ("internet", Some((1, Some("000001"))), NotNeeded, Required),
        ("IMS", Some((1, None)), Required, Required),
        ("ims", Some((1, Some("00000A"))), NotNeeded, NotNeeded),
        ("ims", None, Required, Required),
    ] {
        assert_eq!(
            crate::up_security::local(&policies, dnn, slice),
            Some(policy(integrity, confidentiality)),
            "{dnn} {slice:?}"
        );
    }
    assert_eq!(crate::up_security::local(&[], "ims", None), None);

    for (yaml, why) in [
        ("[{dnn: ims, integrity: required}]", "confidentiality"),
        ("[{integrity: always, confidentiality: required}]", "always"),
        (
            "[{integrity: required, confidentiality: required, rate: 1}]",
            "unknown field",
        ),
        (
            "[{dnn: ' ', integrity: required, confidentiality: required}]",
            "DNN is empty",
        ),
        (
            "[{s_nssai: {sst: 1, sd: '1'}, integrity: required, confidentiality: required}]",
            "six hex",
        ),
        (
            "[{integrity: required, confidentiality: required},
              {integrity: preferred, confidentiality: required}]",
            "entry 2",
        ),
    ] {
        let error = parsed(yaml).expect_err(yaml);
        assert!(error.contains(why), "{yaml}: {error}");
    }
}

/// The rates go with an integrity protection that is required or preferred.
#[test]
fn the_ues_rate_goes_with_the_policy_2666() {
    let rates = |p, rate| Enforcement::new(policy(p, Required), rate).map(|e| e.full_rate());
    assert_eq!(rates(Required, Some((0xFF, 0x00))), Ok(Some((true, false))));
    assert_eq!(rates(Required, Some((0xFF, 0x01))), Err(()), "NULL");
    assert_eq!(
        rates(Preferred, Some((0x01, 0xFF))),
        Ok(Some((false, true)))
    );
    assert_eq!(rates(Required, None), Ok(Some((false, false))));
    assert_eq!(rates(NotNeeded, Some((0xFF, 0xFF))), Ok(None));

    let request = |ies: &[u8]| {
        policy::modification_integrity_rate(&n1(
            5,
            5,
            gsm_build::message_type::PDU_SESSION_MODIFICATION_REQUEST,
            ies,
        ))
    };
    assert_eq!(request(&[0x13, 0xFF, 0x00]), Some((0xFF, 0x00)));
    let after_others = [0x28, 1, 0, 0x59, 36, 0x55, 0, 16, 0xB1, 0x13, 0x00, 0xFF];
    assert_eq!(request(&after_others), Some((0x00, 0xFF)));
    for without in [
        &[][..],
        &[0x13, 0xFF],
        &[0x7A, 0, 1, 0x13],
        &[0x28, 9, 0x13],
    ] {
        assert_eq!(request(without), None, "{without:02x?}");
    }
}

/// The subscribed policy, else the configured one, else none; and the UE without integrity
/// protection where it is required.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_tells_the_ng_ran_the_policy_2666() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (srv, port, answer, _calls) = udm_answering().await;
    udm_at(Some(port));
    let subscribed = |integrity: &str, confidentiality: &str| {
        let up = serde_json::json!({ "upIntegr": integrity, "upConfid": confidentiality });
        configured("internet", serde_json::json!({ "upSecurity": up }))
    };
    let without = || configured("internet", serde_json::json!({}));
    let own = "[{dnn: internet, integrity: required, confidentiality: preferred}]";
    let (initial, emergency) = ("INITIAL_REQUEST", "INITIAL_EMERGENCY_REQUEST");
    let full = Some(1);
    let cases = [
        // (subscription, configuration, request type, unauthenticated, what the NG-RAN gets)
        (without(), "[]", initial, false, None),
        (
            subscribed("REQUIRED", "NOT_NEEDED"),
            "[]",
            initial,
            false,
            Some((0, 2, full, full)),
        ),
        (
            subscribed("NOT_NEEDED", "REQUIRED"),
            own,
            initial,
            false,
            Some((2, 0, None, None)),
        ),
        (without(), own, initial, false, Some((0, 1, full, full))),
        (without(), own, emergency, false, Some((1, 1, full, full))),
        (without(), "[]", emergency, true, Some((2, 2, None, None))),
    ];
    let supi = "imsi-001010000026660";
    for (psi, (subscription, config, kind, unauthenticated, expected)) in (5..).zip(cases) {
        let case = format!("{subscription:?} {config} {kind} {unauthenticated}");
        *answer.lock().unwrap() = subscription;
        let _configured = Configured::new(config);
        let mut request = create(supi, psi, 1, 1, "s", kind);
        let mut body: serde_json::Value =
            serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
        body["unauthenticatedSupi"] = unauthenticated.into();
        // Who the UE is without an authenticated SUPI (#2730).
        body["pei"] = "imei-350000000026660".into();
        request.http.content = Some(body.to_string());
        let resp = handle_sm_context_create(&request).await;
        assert_eq!(resp.status, 201, "{case}");
        let transfer = part(&resp, "n2SmInfo").expect("the N2 part");
        assert_eq!(indication(&transfer), expected, "{case}");
    }

    // The UE has no integrity protection on NR (rate NULL).
    let null_rate = |psi: u8| {
        let mut request = create(supi, psi, 1, 1, "s", initial);
        let n1 = n1(
            psi,
            1,
            gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST,
            &[0x01, 0x01, 0x91],
        );
        for p in &mut request.http.parts {
            if p.content_id.as_deref() == Some("n1SmMsg") {
                p.data = bytes::Bytes::from(n1.clone());
            }
        }
        request
    };
    *answer.lock().unwrap() = subscribed("REQUIRED", "REQUIRED");
    let refused = handle_sm_context_create(&null_rate(12)).await;
    let cause = "INTEGRITY_PROTECTED_MDR_NOT_ACCEPTABLE".to_string();
    assert_eq!(outcome(&refused), (403, cause, Some(82)));
    *answer.lock().unwrap() = subscribed("PREFERRED", "REQUIRED");
    let resp = handle_sm_context_create(&null_rate(12)).await;
    assert_eq!(resp.status, 201);

    // A policy that cannot be read is not left out.
    *answer.lock().unwrap() = subscribed("ALWAYS", "REQUIRED");
    let resp = handle_sm_context_create(&create(supi, 13, 1, 1, "s", initial)).await;
    assert_eq!(
        outcome(&resp),
        (500, "SYSTEM_FAILURE".to_string(), Some(38))
    );
    side_effects_settled().await;
    stop_udm_leg();
    srv.stop().await.ok();
}

fn enforce(r: &str, p: UpSecurity) {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let mut bindings = ctx.policy_bindings.write().unwrap();
    bindings.get_mut(r).unwrap().up_security =
        Some(Enforcement::new(p, Some((0xFF, 0xFF))).unwrap());
}

fn radio(cause: u8) -> g::Cause {
    g::Cause::RadioNetwork(g::CauseRadioNetwork(cause))
}

/// A setup, a path switch and a handover the NG-RAN refuses with `cause`.
fn refusals(cause: u8) -> [(&'static str, Vec<u8>); 3] {
    let encoded =
        |r: Result<Vec<u8>, _>| r.unwrap_or_else(|_: asn1_codecs::PerCodecError| panic!());
    [
        (
            "PDU_RES_SETUP_FAIL",
            encoded(nextgcore_ngap_gen::encode_contained(
                &g::PDUSessionResourceSetupUnsuccessfulTransfer {
                    cause: radio(cause),
                    criticality_diagnostics: None,
                    ie_extensions: None,
                },
            )),
        ),
        (
            "PATH_SWITCH_SETUP_FAIL",
            encoded(nextgcore_ngap_gen::encode_contained(
                &g::PathSwitchRequestSetupFailedTransfer {
                    cause: radio(cause),
                    ie_extensions: None,
                },
            )),
        ),
        (
            "HANDOVER_RES_ALLOC_FAIL",
            encoded(nextgcore_ngap_gen::encode_contained(
                &g::HandoverResourceAllocationUnsuccessfulTransfer {
                    cause: radio(cause),
                    criticality_diagnostics: None,
                    ie_extensions: None,
                },
            )),
        ),
    ]
}

fn released(r: &str) -> bool {
    lookup_policy_binding(r).is_none_or(|b| b.release_command.is_some())
}

/// "In this case the SMF releases the PDU Session": for a protection that is required, and
/// for no other cause.
#[tokio::test]
async fn a_session_the_ran_cannot_protect_as_required_is_released_2666() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    use g::CauseRadioNetwork as Radio;
    let integrity = Radio::UP_INTEGRITY_PROTECTION_NOT_POSSIBLE;
    let confidentiality = Radio::UP_CONFIDENTIALITY_PROTECTION_NOT_POSSIBLE;
    let rate = Radio::UE_MAX_INTEGRITY_PROTECTED_DATA_RATE_REASON;
    let other = Radio::RADIO_RESOURCES_NOT_AVAILABLE;
    let both = policy(Required, Required);
    let mut psi = 5;
    for (cause, p, gsm) in [
        (integrity, both, Some(36)),
        (confidentiality, both, Some(36)),
        (rate, both, Some(82)),
        (other, both, None),
        (integrity, policy(Preferred, Required), None),
        (confidentiality, policy(Required, NotNeeded), None),
    ] {
        for (kind, transfer) in refusals(cause) {
            let rig = Rig::new(psi).await;
            psi = 5 + (psi + 1) % 10;
            enforce(&rig.r, p);
            let (status, _) = rig.ran_sends(kind, &transfer).await;
            let expected = if kind == "HANDOVER_RES_ALLOC_FAIL" {
                403
            } else {
                200
            };
            assert_eq!(status, expected, "{kind} {cause}");
            let command = lookup_policy_binding(&rig.r).and_then(|b| b.release_command);
            assert_eq!(command.map(|c| c[4]), gsm, "{kind} {cause} {p:?}");
        }
    }
}

/// A PDN connection whose target NG-RAN refuses it stays in EPS.
#[tokio::test]
async fn a_refused_move_from_eps_does_not_end_the_pdn_connection_2666() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(5).await;
    enforce(&rig.r, policy(Required, Required));
    if let Ok(ctx) = smf_self().read() {
        let sess = ctx.sess_find_by_sm_context_ref(&rig.r).unwrap();
        ctx.sess_modify(sess.id, |s| s.handover.eps_to_5gs = true);
    }
    let cause = g::CauseRadioNetwork::UP_INTEGRITY_PROTECTION_NOT_POSSIBLE;
    let [_, _, (kind, transfer)] = refusals(cause);
    assert_eq!(rig.ran_sends(kind, &transfer).await.0, 403);
    assert!(!released(&rig.r));
}

fn result(integrity: u8, confidentiality: u8) -> g::SecurityResult {
    g::SecurityResult {
        integrity_protection_result: g::IntegrityProtectionResult(integrity),
        confidentiality_protection_result: g::ConfidentialityProtectionResult(confidentiality),
        ie_extensions: None,
    }
}

fn path_switch(security: Option<(g::SecurityResult, UpSecurity)>) -> Vec<u8> {
    let plain = n2_transfer::golden::path_switch_request_octets((7, [10, 46, 0, 9]), &[1], false);
    let mut t =
        nextgcore_ngap_gen::decode_contained::<g::PathSwitchRequestTransfer>(&plain).unwrap();
    let index = |p| match p {
        Required => 0,
        Preferred => 1,
        NotNeeded => 2,
    };
    t.user_plane_security_information =
        security.map(|(security_result, p)| g::UserPlaneSecurityInformation {
            security_result,
            security_indication: g::SecurityIndication {
                integrity_protection_indication: g::IntegrityProtectionIndication(index(
                    p.up_integr,
                )),
                confidentiality_protection_indication: g::ConfidentialityProtectionIndication(
                    index(p.up_confid),
                ),
                maximum_integrity_protected_data_rate_ul: None,
                ie_extensions: None,
            },
            ie_extensions: None,
        });
    nextgcore_ngap_gen::encode_contained(&t).unwrap()
}

/// A target NG-RAN with another policy than the session's is told the session's (TS 33.501
/// §6.6.1); one that does not perform what is required does not get the session.
#[tokio::test]
async fn a_path_switch_keeps_the_sessions_policy_2666() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(5).await;
    let own = policy(Required, Preferred);
    let performed = || result(0, 0);
    let update = |transfer: Vec<u8>| {
        let request = ho_update(
            &rig.r,
            serde_json::json!({
                "n2SmInfoType": "PATH_SWITCH_REQ",
                "n2SmInfo": { "contentId": "n2SmInfo" },
            }),
            Some(transfer),
        );
        let r = rig.r.clone();
        async move { handle_sm_context_update(&r, &request).await }
    };
    let told = |resp: &SbiResponse| {
        assert_eq!(resp.status, 200);
        let bytes = part(resp, "n2SmInfo").expect("the acknowledge");
        nextgcore_ngap_gen::decode_contained::<g::PathSwitchRequestAcknowledgeTransfer>(&bytes)
            .unwrap()
            .security_indication
            .map(|s| {
                (
                    s.integrity_protection_indication.0,
                    s.confidentiality_protection_indication.0,
                )
            })
    };
    // No policy: nothing is said.
    let resp = update(path_switch(Some((performed(), own)))).await;
    assert_eq!(told(&resp), None);
    enforce(&rig.r, own);
    let resp = update(path_switch(Some((performed(), own)))).await;
    assert_eq!(told(&resp), None, "the same");
    let other = policy(NotNeeded, Preferred);
    let resp = update(path_switch(Some((performed(), other)))).await;
    assert_eq!(told(&resp), Some((0, 1)));
    let resp = update(path_switch(None)).await;
    assert_eq!(told(&resp), Some((0, 1)), "none came from the target");

    // Confidentiality is preferred here, integrity required.
    let resp = update(path_switch(Some((result(0, 1), own)))).await;
    assert_eq!(resp.status, 200);
    assert!(!released(&rig.r));
    let resp = update(path_switch(Some((result(1, 0), own)))).await;
    assert_eq!(resp.status, 403);
    assert!(released(&rig.r));
}

/// An activation and an N2 handover carry the policy, and the rate the UE told last; a
/// session set up without a required protection is released.
#[tokio::test]
async fn each_setup_transfer_carries_the_policy_2666() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(5).await;
    if let Ok(ctx) = smf_self().read() {
        let mut endpoints = ctx.upf_ul_endpoints.write().unwrap();
        endpoints.insert(rig.r.clone(), (7, [10, 45, 0, 7]));
    }
    enforce(&rig.r, policy(Required, Preferred));
    let request = n1(
        5,
        5,
        gsm_build::message_type::PDU_SESSION_MODIFICATION_REQUEST,
        &[0x13, 0x00, 0xFF],
    );
    handle_n1_sm_message(&rig.r, &request).await;
    let expected = Some((0, 1, Some(0), Some(1)));

    let activation = activation_response(&rig.r);
    assert_eq!(
        indication(&part(&activation, "n2SmInfo").unwrap()),
        expected
    );
    let handover = handover_preparing_response(&rig.r, None, None);
    assert_eq!(indication(&part(&handover, "n2SmInfo").unwrap()), expected);

    let mut t = nextgcore_ngap_gen::decode_contained::<g::PDUSessionResourceSetupResponseTransfer>(
        &GNB_SETUP_RESPONSE_TRANSFER,
    )
    .unwrap();
    t.security_result = Some(result(1, 0));
    let transfer = nextgcore_ngap_gen::encode_contained(&t).unwrap();
    let (status, body) = rig.ran_sends("PDU_RES_SETUP_RSP", &transfer).await;
    assert_eq!((status, &body["upCnxState"]), (403, &"DEACTIVATED".into()));
    assert!(released(&rig.r));
}

/// A UE that turns out to have no integrity protection (rate NULL, after a move from EPS)
/// loses a session that requires it, and keeps one that prefers it.
#[tokio::test]
async fn a_ue_without_integrity_protection_loses_a_session_that_requires_it_2666() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let request = n1(
        5,
        5,
        gsm_build::message_type::PDU_SESSION_MODIFICATION_REQUEST,
        &[0x13, 0x01, 0x01],
    );
    for (integrity, status, release) in [(Preferred, 200, None), (Required, 204, Some(82))] {
        let rig = Rig::new(5).await;
        let unknown_rate = Enforcement::new(policy(integrity, Required), None).unwrap();
        if let Ok(ctx) = smf_self().read() {
            let mut bindings = ctx.policy_bindings.write().unwrap();
            bindings.get_mut(&rig.r).unwrap().up_security = Some(unknown_rate);
        }
        let resp = handle_n1_sm_message(&rig.r, &request).await;
        assert_eq!(resp.status, status, "{integrity:?}");
        let command = lookup_policy_binding(&rig.r).and_then(|b| b.release_command);
        assert_eq!(command.map(|c| c[4]), release, "{integrity:?}");
    }
}

/// A session whose integrity protection is required has no EPS bearer for an MME.
#[tokio::test]
async fn a_session_with_required_integrity_stays_in_5gs_2666() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(5).await;
    if let Ok(ctx) = smf_self().read() {
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.get_mut(&rig.r).unwrap().mapped_eps_bearer_id = Some(6);
    }
    let pgw_c = super::eps_transfer::PGW_C;
    if let Ok(ctx) = smf_self().read() {
        let mut uplinks = ctx.upf_ul_endpoints.write().unwrap();
        uplinks.insert(rig.r.clone(), (1, [10, 0, 0, 8]));
    }
    let retrieved = || retrieve_sm_context(&rig.r, &Default::default(), pgw_c);
    enforce(&rig.r, policy(Preferred, Required));
    assert!(!super::eps_transfer::container(&retrieved()).is_empty());
    enforce(&rig.r, policy(Required, Required));
    let refused = super::eps_transfer::refusal(&retrieved());
    assert_eq!(refused, (403, "TARGET_MME_CAPABILITY".to_string()));
}
