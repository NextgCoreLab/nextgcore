//! #2810, TS 33.501 §6.9.4.4: a UE that is authenticated again on a connection whose gNB has
//! its context. The gNB gets a K_gNB of the new K_AMF, and the {NH, NCC} chain changes with
//! it, not before.

use super::handler_tests::{path_switch_smf, ASSOC};
use super::initial_registration_tests::AusfEnvGuard;
use super::integrity_failure_tests::{
    authenticating_ausf, authentication_response, downlink_nas, kgnb_from,
    local_guti_registration_request, protect_uplink, seed_secured_ue, uplink,
};
use super::ue_context_modification_tests::gnb_answer;
use super::*;
use crate::gmm_build::registration_type::{INITIAL, MOBILITY_UPDATING};
use nextgcore_crypt::kdf::nextgcore_kdf_nh_gnb;
use nextgcore_ngap_gen::generated as g;

const OLD_KAMF: [u8; 32] = [0xA0; 32];
const OLD_KGNB: [u8; 32] = [0xA1; 32];
const NEW_GNB: u64 = 28_102;

fn old_nh() -> [u8; 32] {
    nextgcore_kdf_nh_gnb(&OLD_KAMF, &OLD_KGNB)
}

/// A registered UE whose gNB has its context, on the keys above. The first NH is unused.
pub(super) fn connected_ue(server: &mut NgapServer, id: u64, ran: u32, tmsi: u32) {
    crate::context::amf_context_init(64, 1024, 4096);
    seed_secured_ue(server, id, ran, tmsi, 81, false, true);
    server.ue_auth_state.with_mut(id, |s| {
        s.initial_context_setup_request_sent = true;
        s.initial_context_setup_response_received = true;
        s.gnb_has_ue_ambr = true;
        s.amf_ue.kamf = OLD_KAMF;
        s.amf_ue.kgnb = OLD_KGNB;
        s.amf_ue.init_next_hop_chain();
        s.amf_ue.ue_ambr = crate::context::Bitrate {
            downlink: 2_000_000,
            uplink: 1_000_000,
        };
    });
}

/// The keys of a UE CONTEXT MODIFICATION REQUEST as the gNB reads them: Security Key and the
/// NR algorithms of the UE Security Capabilities.
pub(super) fn sent_keys(server: &mut NgapServer, id: u64) -> Vec<(u64, Option<Vec<u8>>, bool)> {
    let mut found = Vec::new();
    for (association, pdu) in take_sent_ngap(server) {
        let Ok(g::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(&pdu) else {
            continue;
        };
        let g::InitiatingMessageValue::Id_UEContextModification(request) = m.value else {
            continue;
        };
        assert_eq!(crate::ngap_asn1::extract_amf_ue_ngap_id(&pdu), Some(id));
        let (mut key, mut capabilities) = (None, false);
        for ie in request.protocol_i_es.0 {
            use g::UEContextModificationRequestProtocolIEs_EntryValue as Ie;
            match ie.value {
                Ie::Id_SecurityKey(k) => key = Some(k.0.into_vec()),
                Ie::Id_UESecurityCapabilities(c) => {
                    capabilities = c.n_rencryption_algorithms.0.any();
                }
                _ => {}
            }
        }
        found.push((association, key, capabilities));
    }
    found
}

/// The UE is authenticated again on its connection, up to the SECURITY MODE COMMAND.
async fn authenticated_again(server: &mut NgapServer, id: u64, ran: u32, tmsi: u32, kind: u8) {
    has_authenticated(server, id, ran, tmsi, kind).await;
    assert_eq!(commands(server).len(), 1);
}

/// The UE is authenticated again on its connection: its AUTHENTICATION RESPONSE is right.
async fn has_authenticated(server: &mut NgapServer, id: u64, ran: u32, tmsi: u32, kind: u8) {
    let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
    let request = local_guti_registration_request(kind, tmsi);
    let protected = |plain: &[u8], count| {
        protect_uplink(&ue, plain, security_header::INTEGRITY_PROTECTED, count)
    };
    let mut nas = protected(&request, ue.ul_count + 1);
    if kind != INITIAL {
        // A failed integrity check.
        nas[2] ^= 0xFF;
    }
    uplink(server, id, ran, &nas).await;
    let asked = downlink_nas(server);
    assert_eq!(asked.len(), 1, "{asked:02x?}");
    let response = protected(&authentication_response(), ue.ul_count + 2);
    uplink(server, id, ran, &response).await;
}

/// The messages sent for UE `id`. The NAS timers of the UEs of other tests, in the store that
/// all share, run out too.
fn sent_for(server: &mut NgapServer, id: u64) -> Vec<Vec<u8>> {
    let ue = Some(crate::ngap_asn1::UeAssociation::Amf(id));
    let sent = take_sent_ngap(server).into_iter().map(|(_, pdu)| pdu);
    sent.filter(|pdu| crate::ngap_asn1::ue_association_key(pdu) == ue)
        .collect()
}

/// The SECURITY MODE COMMANDs sent, and no other NAS message.
fn commands(server: &mut NgapServer) -> Vec<Vec<u8>> {
    let sent = downlink_nas(server);
    let is_command = |nas: &Vec<u8>| nas[9] == message_type::SECURITY_MODE_COMMAND;
    assert!(sent.iter().all(is_command), "{sent:02x?}");
    sent
}

/// The SECURITY MODE COMPLETE at uplink NAS COUNT `count`; the K_gNB that belongs to it.
async fn security_mode_complete(
    server: &mut NgapServer,
    id: u64,
    ran: u32,
    count: u32,
) -> [u8; 32] {
    let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
    let complete = protect_uplink(
        &ue,
        &[0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE],
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
        count,
    );
    uplink(server, id, ran, &complete).await;
    kgnb_from(&ue.kamf, count)
}

async fn gnb_answers(server: &mut NgapServer, association: u64, id: u64, ran: u32, no: Option<u8>) {
    server
        .handle_ue_context_modification_outcome(association, &gnb_answer(id, ran, no))
        .await
        .expect("handled");
}

fn keys(server: &NgapServer, id: u64) -> ([u8; 32], [u8; 32], u8) {
    let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
    (ue.kgnb, ue.nh, ue.nhcc)
}

/// The {NH, NCC} a handover would give the target now.
fn next_hop(server: &NgapServer, id: u64) -> (u8, [u8; 32]) {
    server
        .ue_auth_state
        .get(id)
        .expect("UE")
        .amf_ue
        .next_hop_preview()
}

pub(super) struct Rig {
    pub(super) server: NgapServer,
    _ausf: nextgcore_sbi::server::SbiServer,
    _env: AusfEnvGuard,
}

pub(super) async fn rig() -> Rig {
    let (ausf, port) = authenticating_ausf().await;
    let env = AusfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    Rig {
        server: capturing_ngap_server().await,
        _ausf: ausf,
        _env: env,
    }
}

/// The case of the issue. The gNB gets the K_gNB of the SECURITY MODE COMPLETE's COUNT with
/// the UE security capabilities. A handover before its answer is still on the old chain, one
/// after it on the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_authentication_on_a_connection_gives_the_gnb_a_new_key() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut rig = rig().await;
    let _guamis = super::serve_only_local_guami();
    let server = &mut rig.server;
    let (id, ran, tmsi) = (28_100_001, 2_810_001, 0x2810_0001);
    connected_ue(server, id, ran, tmsi);
    let on_old_chain = (2, nextgcore_kdf_nh_gnb(&OLD_KAMF, &old_nh()));
    assert_eq!(next_hop(server, id), on_old_chain);

    authenticated_again(server, id, ran, tmsi, INITIAL).await;
    assert_ne!(server.ue_auth_state.get(id).unwrap().amf_ue.kamf, OLD_KAMF);
    assert_eq!(next_hop(server, id), on_old_chain, "before the new key");
    let new = security_mode_complete(server, id, ran, 3).await;
    assert_eq!(sent_keys(server, id), [(ASSOC, Some(new.to_vec()), true)]);
    assert_eq!(keys(server, id), (OLD_KGNB, old_nh(), 1), "not confirmed");
    assert_eq!(next_hop(server, id), on_old_chain, "not confirmed");

    // Another gNB does not answer for this one.
    gnb_answers(server, NEW_GNB, id, ran, None).await;
    assert_eq!(keys(server, id).0, OLD_KGNB);

    gnb_answers(server, ASSOC, id, ran, None).await;
    let kamf = server.ue_auth_state.get(id).unwrap().amf_ue.kamf;
    let nh = nextgcore_kdf_nh_gnb(&kamf, &new);
    assert_eq!(keys(server, id), (new, nh, 1));
    assert_eq!(
        next_hop(server, id),
        (2, nextgcore_kdf_nh_gnb(&kamf, &nh)),
        "on the new chain"
    );
    // A second answer changes nothing.
    gnb_answers(server, ASSOC, id, ran, None).await;
    assert_eq!(keys(server, id), (new, nh, 1));
    server.forget_ue(id);
}

/// A gNB that refuses the key keeps the old one, and so does the AMF. A UE-AMBR change that
/// is answered in between is not taken for the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_key_leaves_the_old_chain() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut rig = rig().await;
    let _guamis = super::serve_only_local_guami();
    let server = &mut rig.server;
    let (id, ran, tmsi) = (28_100_002, 2_810_002, 0x2810_0002);
    connected_ue(server, id, ran, tmsi);
    authenticated_again(server, id, ran, tmsi, INITIAL).await;
    let ambr = server.send_ue_ambr_modification(id).await;
    ambr.expect("sent");
    assert_eq!(sent_keys(server, id), [(ASSOC, None, false)], "a UE-AMBR");
    let new = security_mode_complete(server, id, ran, 0).await;
    assert_eq!(sent_keys(server, id).len(), 1);

    gnb_answers(server, ASSOC, id, ran, None).await;
    assert_eq!(keys(server, id).0, OLD_KGNB, "that was the UE-AMBR");
    gnb_answers(server, ASSOC, id, ran, Some(0)).await;
    assert_eq!(keys(server, id), (OLD_KGNB, old_nh(), 1));
    assert_eq!(
        next_hop(server, id),
        (2, nextgcore_kdf_nh_gnb(&OLD_KAMF, &old_nh()))
    );
    server.process_waiting_as_keys().await;
    assert!(sent_keys(server, id).is_empty(), "not again to this gNB");
    // The next security mode control brings another COUNT, and another key.
    server
        .ue_auth_state
        .with_mut(id, |s| s.smc_complete_ul_count = Some(7));
    server.as_key_after_security_mode(id).await;
    let again = kgnb_from(&server.ue_auth_state.get(id).unwrap().amf_ue.kamf, 7);
    assert_ne!(again, new);
    assert_eq!(sent_keys(server, id), [(ASSOC, Some(again.to_vec()), true)]);
    server.forget_ue(id);
}

/// Nothing is sent where there is no new key: a security mode control on the K_AMF in use,
/// and a connection whose gNB gets its key in the INITIAL CONTEXT SETUP REQUEST.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_key_is_sent_without_a_new_kamf_or_a_ue_context_at_the_gnb() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut server = capturing_ngap_server().await;
    let (id, ran) = (28_100_003, 2_810_003);
    connected_ue(&mut server, id, ran, 0x2810_0003);
    server.as_key_after_security_mode(id).await;
    assert!(sent_keys(&mut server, id).is_empty(), "same K_AMF");

    server.ue_auth_state.with_mut(id, |s| {
        s.initial_context_setup_request_sent = false;
        s.amf_ue.replace_kamf([0xB0; 32]);
    });
    server.as_key_after_security_mode(id).await;
    server.process_waiting_as_keys().await;
    assert!(sent_keys(&mut server, id).is_empty(), "no UE context");

    // It went idle before the key was sent.
    server.ue_auth_state.with_mut(id, |s| {
        s.initial_context_setup_request_sent = true;
        s.cm_idle = true;
    });
    server.as_key_after_security_mode(id).await;
    assert!(sent_keys(&mut server, id).is_empty(), "CM-IDLE");
    server.forget_ue(id);
}

/// While the UE is handed over, or its context is being set up, the key waits. The target
/// gets it after the HANDOVER NOTIFY.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_key_waits_for_a_running_procedure() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut server = capturing_ngap_server().await;
    let (id, ran) = (28_100_004, 2_810_004);
    connected_ue(&mut server, id, ran, 0x2810_0004);
    server.ue_auth_state.with_mut(id, |s| {
        s.initial_context_setup_response_received = false;
        s.amf_ue.replace_kamf([0xB0; 32]);
        s.amf_ue.ul_count = 9;
    });
    server.as_key_after_security_mode(id).await;
    server.process_waiting_as_keys().await;
    assert!(sent_keys(&mut server, id).is_empty(), "being set up");

    server.ue_auth_state.with_mut(id, |s| {
        s.initial_context_setup_response_received = true;
    });
    server.handover_target_assoc.insert(id, (NEW_GNB, 9));
    server.process_waiting_as_keys().await;
    assert!(sent_keys(&mut server, id).is_empty(), "being handed over");

    let notify = super::handover_notify_pdu(id, 9);
    let arrived = server.handle_handover_notify(NEW_GNB, &notify).await;
    arrived.expect("handled");
    server.process_waiting_as_keys().await;
    let new = kgnb_from(&[0xB0; 32], 9).to_vec();
    assert_eq!(sent_keys(&mut server, id), [(NEW_GNB, Some(new), true)]);
    server.process_waiting_as_keys().await;
    assert!(sent_keys(&mut server, id).is_empty(), "once");
    server.forget_ue(id);
}

/// Where the key of the new K_AMF is when the UE goes to another gNB.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Key {
    /// The gNB was not sent it yet.
    Due,
    Unanswered,
    Refused,
    /// A further authentication: its SECURITY MODE COMMAND is unanswered.
    Commanded,
    /// There is no new K_AMF.
    None,
}

const ALL_KEYS: [Key; 5] = [
    Key::Due,
    Key::Unanswered,
    Key::Refused,
    Key::Commanded,
    Key::None,
];

/// The {NCC, NH} of a gNB, and whether it is a K_gNB of a new K_AMF.
type Hop = (u8, Vec<u8>, bool);

/// A UE with a session at the SMF on `port`, whose `key` is as named, and what the next gNB
/// has to get.
async fn ue_with(server: &mut NgapServer, id: u64, ran: u32, key: Key, port: u16) -> Hop {
    connected_ue(server, id, ran, 0x3469_0000 + ran);
    let smf = ("127.0.0.1".to_string(), port).into();
    server
        .sm_context_refs
        .insert((id, 1), format!("sm3469-{id}"));
    server.sm_context_smfs.insert((id, 1), smf);
    let count = server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.allowed_nssai = vec![crate::context::SNssai { sst: 1, sd: None }];
        if key != Key::None {
            s.amf_ue.replace_kamf([0xB0; 32]);
        }
        s.amf_ue.ul_count
    });
    match key {
        Key::Due => {
            server
                .ue_auth_state
                .with_mut(id, |s| s.as_rekeying.due = count);
        }
        Key::Unanswered | Key::Refused => {
            server.as_key_after_security_mode(id).await;
            assert_eq!(sent_keys(server, id).len(), 1);
        }
        Key::Commanded | Key::None => {}
    }
    if key == Key::Refused {
        let xn = g::CauseRadioNetwork::XN_HANDOVER_TRIGGERED;
        gnb_answers(server, ASSOC, id, ran, Some(xn)).await;
    }
    if key == Key::Commanded {
        server
            .ue_auth_state
            .with_mut(id, |s| s.as_rekeying.due = count);
        let plain = vec![0x7E, 0, message_type::SECURITY_MODE_COMMAND];
        let sht = security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT;
        let nas = RetxNas::Protected { plain, sht };
        server.arm_retx(id, NasProcTimer::T3560, vec![0], nas);
    }
    match key {
        Key::Commanded | Key::None => {
            let nh = nextgcore_kdf_nh_gnb(&OLD_KAMF, &old_nh());
            (2, nh.to_vec(), false)
        }
        _ => (0, kgnb_from(&[0xB0; 32], count.expect("UE")).to_vec(), true),
    }
}

/// The Security Context that `association` got in a PATH SWITCH REQUEST ACKNOWLEDGE or a
/// HANDOVER REQUEST.
fn hop_at(server: &mut NgapServer, association: u64, what: &str) -> Hop {
    let sent = take_sent_ngap(server);
    let to_it: Vec<_> = sent.iter().filter(|(to, _)| *to == association).collect();
    assert_eq!(to_it.len(), 1, "{what}");
    let (mut hop, mut is_new) = (None, false);
    match nextgcore_ngap_gen::decode(&to_it[0].1).expect("decodes") {
        g::NGAP_PDU::SuccessfulOutcome(m) => {
            let g::SuccessfulOutcomeValue::Id_PathSwitchRequest(ack) = m.value else {
                panic!("{what}: no acknowledge");
            };
            for ie in ack.protocol_i_es.0 {
                use g::PathSwitchRequestAcknowledgeProtocolIEs_EntryValue as Ie;
                match ie.value {
                    Ie::Id_SecurityContext(c) => hop = Some(c),
                    Ie::Id_NewSecurityContextInd(_) => is_new = true,
                    _ => {}
                }
            }
        }
        g::NGAP_PDU::InitiatingMessage(m) => {
            let g::InitiatingMessageValue::Id_HandoverResourceAllocation(request) = m.value else {
                panic!("{what}: no request");
            };
            for ie in request.protocol_i_es.0 {
                use g::HandoverRequestProtocolIEs_EntryValue as Ie;
                match ie.value {
                    Ie::Id_SecurityContext(c) => hop = Some(c),
                    Ie::Id_NewSecurityContextInd(_) => is_new = true,
                    _ => {}
                }
            }
        }
        _ => panic!("{what}: a failure"),
    }
    let hop = hop.expect("mandatory");
    let ncc = hop.next_hop_chaining_count.0;
    (ncc, hop.next_hop_nh.0.into_vec(), is_new)
}

/// The UE is at `gnb`, which was given `given`. With the key of the new K_AMF in it the chain
/// starts from that key, and no UE CONTEXT MODIFICATION REQUEST brings it a second time.
async fn chain_after(server: &mut NgapServer, id: u64, given: &Hop, key: Key, gnb: u64) {
    if given.2 {
        let kgnb: [u8; 32] = given.1.clone().try_into().expect("256 bits");
        let nh = nextgcore_kdf_nh_gnb(&[0xB0; 32], &kgnb);
        assert_eq!(keys(server, id), (kgnb, nh, 1), "{key:?}");
        let next = (2, nextgcore_kdf_nh_gnb(&[0xB0; 32], &nh));
        assert_eq!(next_hop(server, id), next, "{key:?}");
    } else {
        let nh = given.1.clone().try_into().expect("256 bits");
        assert_eq!(keys(server, id), (OLD_KGNB, nh, given.0), "{key:?}");
    }
    let _ = take_sent_ngap(server);
    server.waiting_as_keys.insert(id);
    server.process_waiting_as_keys().await;
    assert_eq!(sent_keys(server, id), [], "{key:?}");
    if key == Key::Commanded {
        // It follows the security mode control.
        server.ue_auth_state.with_mut(id, |s| s.retx = None);
        server.process_waiting_as_keys().await;
        let sent = sent_keys(server, id);
        assert_eq!((sent.len(), sent[0].0), (1, gnb), "{key:?}");
    }
}

/// #3469, §6.9.2.3.2: a PATH SWITCH REQUEST ACKNOWLEDGE has the K_gNB of a new K_AMF that no
/// gNB has confirmed, with NCC 0 and a New Security Context Indicator. While a security mode
/// control runs it has the next hop (§6.9.5.1 rule 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_switch_brings_the_key_of_a_new_kamf_3469() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, port, _calls) = path_switch_smf().await;
    for (n, key) in (0u32..).zip(ALL_KEYS) {
        let mut server = capturing_ngap_server().await;
        let (id, ran) = (34_690_000 + u64::from(n), 34_690 + n);
        let wanted = ue_with(&mut server, id, ran, key, port).await;
        let before = keys(&server, id);
        let switch = super::path_switch_request_pdu(id, 88, &[1]);
        let handled = server.handle_path_switch_request(NEW_GNB, &switch).await;
        handled.expect("handled");
        // Its SMF has not answered: no key goes to the gNB of before.
        server.waiting_as_keys.insert(id);
        server.process_waiting_as_keys().await;
        assert!(take_sent_ngap(&mut server).is_empty(), "{key:?}");
        assert_eq!(keys(&server, id), before, "{key:?}");
        drive_sbi(&mut server).await;
        let given = hop_at(&mut server, NEW_GNB, "the acknowledge");
        assert_eq!(given, wanted, "{key:?}");
        // The gNB of before answers late.
        gnb_answers(&mut server, ASSOC, id, ran, Some(0)).await;
        chain_after(&mut server, id, &given, key, NEW_GNB).await;
        server.forget_ue(id);
    }
}

/// A path switch that fails leaves the UE and the key where they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_path_switch_leaves_the_key_due_3469() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut server = capturing_ngap_server().await;
    let (id, ran) = (34_690_010, 34_700);
    let down = nextgcore_sbi::test_support::down_port();
    let wanted = ue_with(&mut server, id, ran, Key::Due, down.port()).await;
    let switch = super::path_switch_request_pdu(id, 88, &[1]);
    let handled = server.handle_path_switch_request(NEW_GNB, &switch).await;
    handled.expect("handled");
    drive_sbi(&mut server).await;
    let _ = take_sent_ngap(&mut server);
    assert_eq!(keys(&server, id), (OLD_KGNB, old_nh(), 1));
    server.waiting_as_keys.insert(id);
    server.process_waiting_as_keys().await;
    assert_eq!(sent_keys(&mut server, id), [(ASSOC, Some(wanted.1), true)]);
    server.forget_ue(id);
}

/// A SECURITY MODE COMMAND waits for the end of a path switch (§6.9.5.1 rule 2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_security_mode_command_waits_for_a_path_switch_3469() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut rig = rig().await;
    let _guamis = super::serve_only_local_guami();
    let server = &mut rig.server;
    let (_smf, port, _calls) = path_switch_smf().await;
    let (id, ran) = (34_690_020, 34_710);
    let tmsi = 0x3469_0000 + ran;
    ue_with(server, id, ran, Key::None, port).await;
    let switch = super::path_switch_request_pdu(id, 88, &[1]);
    let handled = server.handle_path_switch_request(NEW_GNB, &switch).await;
    handled.expect("handled");
    has_authenticated(server, id, ran, tmsi, INITIAL).await;
    server.process_waiting_as_keys().await;
    assert_eq!(commands(server), [[0u8; 0]; 0], "it waits");
    drive_sbi(server).await;
    let _ = take_sent_ngap(server);
    server.waiting_as_keys.insert(id);
    server.process_waiting_as_keys().await;
    let s = server.ue_auth_state.get(id).expect("UE");
    assert!(s.awaits_security_mode_complete(), "sent");
    server.forget_ue(id);
}

/// #3469, §6.9.2.3.3: the same for the target gNB of an N2 handover. Until the UE is there the
/// keys stay; a handover that fails leaves the key to be given again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_request_brings_the_key_of_a_new_kamf_3469() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, port, _seen) = handover_smf().await;
    for (n, key) in (0u32..).zip(ALL_KEYS) {
        let mut server = capturing_ngap_server().await;
        let (source_gnb, target_gnb) = (0x7_3469, 0x7_3470);
        seed_gnb_session_with_id(&server, ASSOC, source_gnb).await;
        seed_gnb_session_with_id(&server, NEW_GNB, target_gnb).await;
        let (id, ran) = (34_690_030 + u64::from(n), 34_720 + n);
        let mut wanted = ue_with(&mut server, id, ran, key, port).await;
        let _ = take_sent_ngap(&mut server);
        for fails in [true, false] {
            let what = format!("{key:?}, fails={fails}");
            let before = keys(&server, id);
            let required = handover_required_pdu(id, ran, target_gnb, &[1]);
            let handled = server.handle_handover_required(ASSOC, &required).await;
            handled.expect("handled");
            drive_sbi(&mut server).await;
            let given = hop_at(&mut server, NEW_GNB, &what);
            assert_eq!(given, wanted, "{what}");
            if given.2 {
                assert_eq!(keys(&server, id), before, "{what}: not there yet");
            }
            if fails {
                let failure =
                    crate::gnb_pdus::handover_failure(&crate::ngap_types::HandoverFailure {
                        amf_ue_ngap_id: id,
                        cause: crate::ngap_types::Cause::RadioNetwork(
                            crate::ngap_types::CauseRadioNetwork::CellNotAvailable,
                        ),
                        criticality_diagnostics: None,
                        failure_container: None,
                    });
                let handled = server.handle_handover_failure(NEW_GNB, &failure).await;
                handled.expect("handled");
                drive_sbi(&mut server).await;
                if given.2 {
                    assert_eq!(keys(&server, id), before, "{what}");
                } else {
                    // An NH is not given twice.
                    let nh = given.1.try_into().expect("256 bits");
                    let nh = nextgcore_kdf_nh_gnb(&OLD_KAMF, &nh);
                    wanted = (given.0 + 1, nh.to_vec(), false);
                }
                let _ = take_sent_ngap(&mut server);
                continue;
            }
            let ack = handover_ack_pdu(id, 9, &[(1, vec![0xA1])]);
            let handled = server.handle_handover_request_acknowledge(NEW_GNB, &ack);
            handled.await.expect("handled");
            drive_sbi(&mut server).await;
            let notify = super::handover_notify_pdu(id, 9);
            let arrived = server.handle_handover_notify(NEW_GNB, &notify).await;
            arrived.expect("handled");
            chain_after(&mut server, id, &given, key, NEW_GNB).await;
        }
        server.forget_ue(id);
    }
}

/// An authentication whose security mode control fails puts the K_AMF of before back; the
/// chain never left it. A key of another authentication that is confirmed late counts for the
/// chain only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rollback_and_a_late_answer_keep_key_and_chain_together() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut rig = rig().await;
    let _guamis = super::serve_only_local_guami();
    let server = &mut rig.server;
    let (id, ran, tmsi) = (28_100_006, 2_810_006, 0x2810_0006);
    connected_ue(server, id, ran, tmsi);
    server
        .ue_auth_state
        .with_mut(id, |s| s.secure_exchange = false);
    authenticated_again(server, id, ran, tmsi, MOBILITY_UPDATING).await;
    assert!(server.restore_reauth_rollback(id));
    let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
    assert_eq!((ue.kamf, ue.as_kamf), (OLD_KAMF, None));
    assert_eq!(keys(server, id), (OLD_KGNB, old_nh(), 1));

    server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.replace_kamf([0xB0; 32]);
    });
    server.as_key_after_security_mode(id).await;
    let count = server.ue_auth_state.get(id).expect("UE").amf_ue.ul_count;
    let sent = kgnb_from(&[0xB0; 32], count);
    server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.replace_kamf([0xC0; 32]);
        s.as_rekeying.new_kamf();
    });
    gnb_answers(server, ASSOC, id, ran, None).await;
    let nh = nextgcore_kdf_nh_gnb(&[0xB0; 32], &sent);
    assert_eq!(keys(server, id), (sent, nh, 1));
    assert_eq!(
        next_hop(server, id),
        (2, nextgcore_kdf_nh_gnb(&[0xB0; 32], &nh)),
        "the chain of the key the gNB has"
    );
    server.forget_ue(id);
}

/// What the SECURITY MODE COMMAND of a second authentication has to wait for.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Runs {
    /// The UE CONTEXT MODIFICATION with the key of the authentication before.
    Modification,
    ContextSetup,
    Handover,
}

/// A UE that has authenticated while `runs`, and the K_AMF of that authentication.
async fn authenticated_while(server: &mut NgapServer, id: u64, ran: u32, runs: Runs) -> [u8; 32] {
    let tmsi = 0x3458_0000 + ran;
    connected_ue(server, id, ran, tmsi);
    match runs {
        Runs::Modification => {
            let new_kamf = |s: &mut UeNasContext| s.amf_ue.replace_kamf([0xB0; 32]);
            server.ue_auth_state.with_mut(id, new_kamf);
            // One without a key before it, whose answer is not the one to wait for.
            server.send_ue_ambr_modification(id).await.expect("sent");
            server.as_key_after_security_mode(id).await;
            assert_eq!(sent_keys(server, id).len(), 2);
        }
        Runs::ContextSetup => {
            let open = |s: &mut UeNasContext| s.initial_context_setup_response_received = false;
            server.ue_auth_state.with_mut(id, open);
        }
        Runs::Handover => {
            server.handover_target_assoc.insert(id, (NEW_GNB, 9));
        }
    }
    has_authenticated(server, id, ran, tmsi, INITIAL).await;
    server.process_waiting_as_keys().await;
    assert_eq!(commands(server), [[0u8; 0]; 0], "{runs:?}: it waits");
    let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
    assert_ne!(ue.kamf, [0xB0; 32]);
    ue.kamf
}

/// #3458, §6.9.5.1 rule 2: the SECURITY MODE COMMAND waits until the N2 procedure with a key
/// has ended, however it ends, and is sent once then. A new T3560 supervises it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_security_mode_command_waits_for_the_key_at_the_gnb_3458() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut rig = rig().await;
    let _guamis = super::serve_only_local_guami();
    let server = &mut rig.server;
    let ends = [
        (Runs::Modification, None),
        (Runs::Modification, Some(0)),
        (Runs::ContextSetup, None),
        (Runs::Handover, None),
    ];
    for (n, (runs, refused)) in (0u32..).zip(ends) {
        let (id, ran) = (34_580_000 + u64::from(n), 34_580 + n);
        let kamf = authenticated_while(server, id, ran, runs).await;
        let mut at = (ASSOC, ran);
        match runs {
            Runs::Modification => {
                gnb_answers(server, NEW_GNB, id, ran, None).await;
                gnb_answers(server, ASSOC, id, ran, None).await;
                server.process_waiting_as_keys().await;
                assert!(commands(server).is_empty(), "not the answer to the key");
                gnb_answers(server, ASSOC, id, ran, refused).await;
                let as_key = keys(server, id).0;
                assert_eq!(as_key == OLD_KGNB, refused.is_some(), "of the first one");
            }
            Runs::ContextSetup => {
                let response = crate::ngap_asn1::tests::ics_response_pdu(id, ran);
                let handled = server.handle_initial_context_setup_response(ASSOC, &response);
                handled.await.expect("handled");
            }
            Runs::Handover => {
                let notify = super::handover_notify_pdu(id, 9);
                let arrived = server.handle_handover_notify(NEW_GNB, &notify).await;
                arrived.expect("handled");
                at = (NEW_GNB, 9);
            }
        }
        // A reject of a command that was not sent answers nothing.
        let _ = take_sent_ngap(server);
        let plain_is_processed = |s: &mut UeNasContext| s.secure_exchange = false;
        server.ue_auth_state.with_mut(id, plain_is_processed);
        let reject = [0x7E, 0, message_type::SECURITY_MODE_REJECT, 24];
        let pdu = super::handler_tests::uplink_nas_transport(id, at.1, &reject);
        let _ = server.handle_uplink_nas_transport(at.0, &pdu).await;
        assert!(take_sent_ngap(server).is_empty(), "{runs:?}: discarded");
        assert!(server.ue_auth_state.contains(id), "{runs:?}");

        server.process_waiting_as_keys().await;
        let sent = take_sent_ngap(server);
        assert_eq!(sent.len(), 1, "{runs:?}");
        assert_eq!(sent[0].0, at.0, "{runs:?}: where the UE is");
        let s = server.ue_auth_state.get(id).expect("UE");
        assert_eq!(s.amf_ue.kamf, kamf);
        assert!(s.awaits_security_mode_complete(), "{runs:?}");
        let retx = s.retx.expect("T3560");
        assert_eq!((retx.retries, &retx.ngap_pdu), (0, &sent[0].1), "{runs:?}");
        server.waiting_as_keys.insert(id);
        server.process_waiting_as_keys().await;
        assert!(take_sent_ngap(server).is_empty(), "{runs:?}: once");

        // The gNB gets the key of this authentication after the COMPLETE.
        if at.0 == ASSOC {
            let new = security_mode_complete(server, id, ran, 0).await;
            assert_eq!(sent_keys(server, id), [(ASSOC, Some(new.to_vec()), true)]);
        }
        server.forget_ue(id);
    }
}

/// A UE CONTEXT MODIFICATION without a key holds nothing up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_security_mode_command_does_not_wait_for_a_ue_ambr_3458() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut rig = rig().await;
    let _guamis = super::serve_only_local_guami();
    let server = &mut rig.server;
    let (id, ran, tmsi) = (34_580_020, 34_600, 0x3458_0020);
    connected_ue(server, id, ran, tmsi);
    server.send_ue_ambr_modification(id).await.expect("sent");
    let _ = take_sent_ngap(server);
    authenticated_again(server, id, ran, tmsi, INITIAL).await;
    server.forget_ue(id);
}

/// The wait has a limit, all runs of T3560: a gNB that answers after more than one of them
/// still gets the command to send, and one that does not answer loses the UE's connection.
/// A connection that ends, or an authentication that is started again, ends the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gnb_that_does_not_answer_does_not_hold_the_ue_3458() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut rig = rig().await;
    let _paging = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let _guamis = super::serve_only_local_guami();
    let server = &mut rig.server;

    let (id, ran) = (34_580_010, 34_590);
    authenticated_while(server, id, ran, Runs::Modification).await;
    let (retransmissions, one_run) = NasProcTimer::T3560.config(&server.timer_configs);
    let limit = one_run * (retransmissions + 1);
    let left = |server: &NgapServer| {
        let retx = server.ue_auth_state.get(id).expect("UE").retx;
        retx.expect("T3560").deadline - Instant::now()
    };
    assert!(left(server) <= limit && left(server) > limit - one_run / 2);
    let passes = |server: &NgapServer, time: Duration| {
        server.ue_auth_state.with_mut(id, |s| {
            s.retx.as_mut().expect("T3560").deadline -= time;
        });
    };
    passes(server, one_run * retransmissions);
    server.process_nas_timers().await.expect("timers");
    assert!(sent_for(server, id).is_empty(), "not before the limit");
    gnb_answers(server, ASSOC, id, ran, None).await;
    gnb_answers(server, ASSOC, id, ran, None).await;
    server.process_waiting_as_keys().await;
    assert_eq!(commands(server).len(), 1, "a late answer");
    assert!(left(server) <= one_run, "of the command itself");
    server.forget_ue(id);

    authenticated_while(server, id, ran, Runs::Modification).await;
    server.ue_auth_state.with_mut(id, |s| {
        s.retx.as_mut().expect("T3560").deadline = Instant::now();
    });
    server.process_nas_timers().await.expect("timers");
    let sent: Vec<_> = sent_for(server, id)
        .iter()
        .map(|pdu| super::handler_tests::decode_sent(pdu))
        .collect();
    let release = super::handler_tests::Sent::Other(Some(g::ID_UE_CONTEXT_RELEASE as u16));
    assert_eq!(sent, [release], "no command");
    server.process_waiting_as_keys().await;
    gnb_answers(server, ASSOC, id, ran, None).await;
    server.process_waiting_as_keys().await;
    assert!(take_sent_ngap(server).is_empty());
    server.forget_ue(id);

    // The association of the gNB is lost: nothing is sent on another one.
    let (id, ran) = (34_580_011, 34_591);
    authenticated_while(server, id, ran, Runs::Modification).await;
    super::connection_end_tests::end(server, "complete", id, ran).await;
    server.process_waiting_as_keys().await;
    assert!(commands(server).is_empty());
    server.forget_ue(id);
}
