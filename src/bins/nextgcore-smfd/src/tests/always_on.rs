//! Always-on PDU sessions (#2664): what `smf.always_on` decides, and what the UE is told in
//! the accept and in the command that answers its modification request.

use super::qos_flows::Session;
use super::session_modification::part;
use super::session_release::{contexts_of, create};
use super::subscription::outcome;
use super::ue_qos_request::{create as create_rule, flow_ie, granted, VOICE};
use super::*;
use crate::always_on::{parse, policy, Policy};
use gsm_build::message_type as mt;

/// `smf.always_on`, until it drops.
struct Configured;

impl Configured {
    fn new(yaml: &str) -> Self {
        let entries = parse(serde_yaml::from_str(yaml).unwrap()).unwrap();
        smf_self().write().unwrap().always_on = entries;
        Configured
    }
}

impl Drop for Configured {
    fn drop(&mut self) {
        if let Ok(mut ctx) = smf_self().write() {
            ctx.always_on.clear();
        }
    }
}

const ALLOWED: &str = "[{dnn: internet, policy: allowed}]";
const REQUIRED: &str = "[{dnn: internet, policy: required}]";

/// The closest entry decides; what cannot be used stops the start.
#[test]
fn the_policy_is_by_dnn_and_slice_2664() {
    let parsed = |yaml: &str| {
        serde_yaml::from_str(yaml)
            .map_err(|e: serde_yaml::Error| e.to_string())
            .and_then(parse)
    };
    let entries = parsed(
        "[{s_nssai: {sst: 2}, policy: allowed}, {dnn: tsn, policy: required},
          {dnn: tsn, s_nssai: {sst: 1, sd: '00000a'}, policy: not_allowed}]",
    )
    .unwrap();
    for (dnn, slice, expected) in [
        ("internet", (1, None), Policy::NotAllowed),
        ("internet", (2, Some("000001")), Policy::Allowed),
        ("TSN", (2, None), Policy::Required),
        ("tsn", (1, Some("00000A")), Policy::NotAllowed),
    ] {
        assert_eq!(policy(&entries, dnn, Some(slice)), expected, "{dnn}");
    }
    for (yaml, why) in [
        ("[{dnn: tsn}]", "policy"),
        ("[{policy: always}]", "always"),
        ("[{policy: allowed, sst: 1}]", "unknown field"),
        ("[{dnn: ' ', policy: allowed}]", "DNN is empty"),
        ("[{s_nssai: {sst: 1, sd: '1'}, policy: allowed}]", "six hex"),
        ("[{policy: allowed}, {policy: required}]", "entry 2"),
    ] {
        let error = parsed(yaml).unwrap_err();
        assert!(error.contains(why), "{yaml}: {error}");
    }
}

/// `smf.always_on` is read with the configuration, and off without it.
#[test]
fn the_configuration_is_read_2664() {
    let path = std::env::temp_dir().join(format!("smf-2664-{}.yaml", std::process::id()));
    let load = |section: &str| {
        std::fs::write(&path, format!("smf:\n  mtu: 1400\n{section}")).unwrap();
        let config = load_config(path.to_str().unwrap());
        std::fs::remove_file(&path).unwrap();
        config
    };
    assert!(load("").unwrap().always_on.is_empty());
    let one = load("  always_on:\n    - policy: allowed\n").unwrap();
    assert_eq!(one.always_on.len(), 1);
    let wrong = load("  always_on:\n    - policy: allowed\n    - policy: required\n");
    let error = wrong.err().unwrap().to_string();
    assert!(error.contains("smf.always_on entry 2"), "{error}");
}

/// A create of PSI 5 whose request has the optional IEs `ies`.
async fn asks(supi: &str, ies: &[u8], kind: &str) -> SbiResponse {
    let mut request = create(supi, 5, 1, 1, "s", kind);
    let ies = [&[0xFF, 0xFF][..], ies].concat();
    let message = n1(5, 1, mt::PDU_SESSION_ESTABLISHMENT_REQUEST, &ies);
    for p in &mut request.http.parts {
        if p.content_id.as_deref() == Some("n1SmMsg") {
            p.data = bytes::Bytes::from(message.clone());
        }
    }
    let answer = handle_sm_context_create(&request).await;
    side_effects_settled().await;
    answer
}

/// The octet after the S-NSSAI of an accept, if it is an Always-on PDU session indication.
fn told(answer: &SbiResponse) -> Option<u8> {
    assert_eq!(answer.status, 201);
    let accept = part(answer, "n1SmMsg").unwrap();
    assert_eq!(accept[3], mt::PDU_SESSION_ESTABLISHMENT_ACCEPT);
    const S_NSSAI: [u8; 6] = [0x22, 4, 1, 1, 2, 3];
    let at = accept.windows(6).position(|w| w == S_NSSAI).unwrap();
    accept.get(at + 6).copied().filter(|o| o >> 4 == 8)
}

/// Each policy, for a UE that asks, one that says it does not, and one that says nothing: at
/// the establishment, and when the UE takes the session over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_accept_has_the_indication_2664() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let supi = "imsi-001010000026640";
    let (yes, no) = (Some(0x81), Some(0x80));
    for (config, expected) in [
        ("[]", [no, no, None]),
        ("[{dnn: ims, policy: required}]", [no, no, None]),
        (ALLOWED, [yes, no, None]),
        (REQUIRED, [yes, yes, yes]),
    ] {
        let _configured = Configured::new(config);
        let requests: [&[u8]; 3] = [&[0x91, 0xB1], &[0x91, 0xB0], &[0x91]];
        for (ies, expected) in requests.into_iter().zip(expected) {
            for kind in ["INITIAL_REQUEST", "EXISTING_PDU_SESSION"] {
                let answer = asks(supi, ies, kind).await;
                assert_eq!(told(&answer), expected, "{config} {ies:02x?} {kind}");
            }
            assert_eq!(contexts_of(supi).len(), 1);
        }
    }
}

/// #3519: SSC mode 4 is mode 1, which the UE gets, and 5 is mode 2, which this SMF refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_with_an_unused_ssc_mode_is_served_3519() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let supi = "imsi-001010000035190";
    for reserved_or_one in [0xA0, 0xA1, 0xA4, 0xA7] {
        let answer = asks(supi, &[0x91, reserved_or_one], "INITIAL_REQUEST").await;
        assert_eq!(answer.status, 201, "{reserved_or_one:02x}");
        let accept = part(&answer, "n1SmMsg").unwrap();
        assert_eq!(accept[4], 0x11, "SSC mode 1, IPv4");
    }
    let refused = asks(supi, &[0x91, 0xA5], "INITIAL_REQUEST").await;
    assert_eq!(outcome(&refused).2, Some(68));
}

/// The first modification that a UE asks for after its session has come from EPS, until one
/// is completed; and no other session's.
#[tokio::test]
async fn the_command_has_the_indication_for_a_session_from_eps_2664() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(64).await;
    // The octet after the Session-AMBR IE of the command, which `completed` or not.
    let told = async |pti: u8, ies: &[u8], completed: bool| {
        let (status, command) = s.asks(pti, ies).await;
        assert_eq!(status, 200);
        assert_eq!(command[2..4], [pti, mt::PDU_SESSION_MODIFICATION_COMMAND]);
        assert_eq!(command[4..6], [0x2A, 6]);
        match completed {
            true => s.confirmed().await,
            false => assert!(cancel_gsm_timer_for_test(&s.rig.reference)),
        }
        command.get(12).copied()
    };
    let _configured = Configured::new(ALLOWED);
    assert_eq!(told(7, &[0xB1], true).await, None);

    let from_eps = |b: &mut context::PolicyBinding| b.first_ue_modification_pending = true;
    crate::session_modification::update_binding(&s.rig.reference, from_eps);
    assert_eq!(told(8, &[0x13, 0xFF, 0xFF], false).await, None);
    assert_eq!(told(9, &[0x55, 0, 16, 0xB0], false).await, Some(0x80));
    let ies = [0x74, 0, 1, 0xB0, 0xB1];
    assert_eq!(told(10, &ies, false).await, Some(0x81));
    {
        let _configured = Configured::new("[]");
        assert_eq!(told(11, &[0xB1], false).await, Some(0x80));
    }
    let _configured = Configured::new(REQUIRED);
    assert!(s.rig.binding().first_ue_modification_pending);
    assert_eq!(told(12, &[], true).await, Some(0x81));
    assert!(!s.rig.binding().first_ue_modification_pending);
    assert_eq!(told(13, &[0xB1], true).await, None);

    // With a QoS rule in the same command, which comes after it.
    crate::session_modification::update_binding(&s.rig.reference, from_eps);
    s.rig.answer(200, granted());
    let ies = [create_rule(0), flow_ie(&VOICE), vec![0xB1]].concat();
    let (status, command) = s.asks(14, &ies).await;
    assert_eq!((status, &command[12..14]), (200, &[0x81, 0x7A][..]));
    s.confirmed().await;
    s.end().await;
}
