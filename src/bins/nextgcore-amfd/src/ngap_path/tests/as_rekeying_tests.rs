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
fn connected_ue(server: &mut NgapServer, id: u64, ran: u32, tmsi: u32) {
    crate::context::amf_context_init(64, 1024, 4096);
    seed_secured_ue(server, id, ran, tmsi, 81, false, true);
    server.ue_auth_state.with_mut(id, |s| {
        s.initial_context_setup_request_sent = true;
        s.initial_context_setup_response_received = true;
        s.amf_ue.kamf = OLD_KAMF;
        s.amf_ue.kgnb = OLD_KGNB;
        s.amf_ue.init_next_hop_chain();
    });
}

/// The keys of a UE CONTEXT MODIFICATION REQUEST as the gNB reads them: Security Key and the
/// NR algorithms of the UE Security Capabilities.
fn sent_keys(server: &mut NgapServer, id: u64) -> Vec<(u64, Option<Vec<u8>>, bool)> {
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
    let command = downlink_nas(server);
    assert_eq!(command.len(), 1, "{command:02x?}");
    assert_eq!(command[0][9], message_type::SECURITY_MODE_COMMAND);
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

struct Rig {
    server: NgapServer,
    _ausf: nextgcore_sbi::server::SbiServer,
    _env: AusfEnvGuard,
}

async fn rig() -> Rig {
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

/// The UE moves with an Xn handover while the key is at the old gNB. The new gNB gets the next
/// hop of the chain the UE is on, and then the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_switch_before_the_answer_keeps_the_old_chain_and_the_key_follows() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    for refused in [false, true] {
        let mut server = capturing_ngap_server().await;
        let (id, ran) = (28_100_005, 2_810_005);
        connected_ue(&mut server, id, ran, 0x2810_0005);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.replace_kamf([0xB0; 32]);
        });
        server.as_key_after_security_mode(id).await;
        let key = sent_keys(&mut server, id);
        assert_eq!(key.len(), 1);
        if refused {
            let xn = g::CauseRadioNetwork::XN_HANDOVER_TRIGGERED;
            gnb_answers(&mut server, ASSOC, id, ran, Some(xn)).await;
        }

        let (_smf, port, _calls) = path_switch_smf().await;
        let session = (id, 1);
        let smf = ("127.0.0.1".to_string(), port).into();
        server.sm_context_refs.insert(session, "ps2810".to_string());
        server.sm_context_smfs.insert(session, smf);
        let switch = super::path_switch_request_pdu(id, 88, &[1]);
        let handled = server.handle_path_switch_request(NEW_GNB, &switch).await;
        handled.expect("handled");
        drive_sbi(&mut server).await;
        let nh = nextgcore_kdf_nh_gnb(&OLD_KAMF, &old_nh());
        assert_eq!(keys(&server, id), (OLD_KGNB, nh, 2), "refused={refused}");

        let _ = take_sent_ngap(&mut server);
        server.waiting_as_keys.insert(id);
        server.process_waiting_as_keys().await;
        // drive_sbi may have sent it already; then it waits for its answer.
        gnb_answers(&mut server, NEW_GNB, id, 88, None).await;
        let new = kgnb_from(&[0xB0; 32], 4);
        assert_eq!(key[0].1.as_deref(), Some(&new[..]));
        let new_nh = nextgcore_kdf_nh_gnb(&[0xB0; 32], &new);
        assert_eq!(keys(&server, id), (new, new_nh, 1), "refused={refused}");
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
