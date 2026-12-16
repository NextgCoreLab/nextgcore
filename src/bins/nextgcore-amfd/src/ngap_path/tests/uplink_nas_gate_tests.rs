//! What an UPLINK NAS TRANSPORT may carry.
//!
//! - #2382: a NAS-PDU whose first octet is the 5GSM EPD (0x2E) is not a message TS
//!   24.501 defines on N1 from the UE: 5GSM travels inside a 5GMM UL NAS TRANSPORT
//!   (§8.3.1, §9.11.3.39), under the 5GMM security of the connection (§4.4.4.3). Such a
//!   PDU is discarded at every stage. Before, it went straight to the SMF with no
//!   integrity check, even before authentication.
//!
//! Every test drives `process_ngap_message`, the entry point for each NGAP PDU from a
//! gNB, so nothing here relies on a handler being called directly.

use super::handler_tests::{
    activating_smf, decode_sent, secured_registered_ue, settle_establishments,
    ul_nas_transport_initial_request, uplink_nas_transport, Sent, SmfCall, ASSOC,
};
use super::*;

/// A bare 5GSM PDU SESSION ESTABLISHMENT REQUEST for `psi` (EPD 0x2E first), PTI 1,
/// integrity protection maximum data rate full: what a UE would send if it skipped
/// the UL NAS TRANSPORT.
fn bare_establishment_request(psi: u8) -> Vec<u8> {
    vec![0x2E, psi, 0x01, 0xC1, 0xFF, 0xFF]
}

/// The CreateSMContext requests the stand-in SMF saw.
fn creates(calls: &std::sync::Mutex<Vec<SmfCall>>) -> usize {
    calls
        .lock()
        .expect("calls")
        .iter()
        .filter(|(uri, _)| uri.ends_with("/nsmf-pdusession/v1/sm-contexts"))
        .count()
}

/// Send `nas` in an UPLINK NAS TRANSPORT for (`ue`, `ran`) on `assoc` through the NGAP
/// entry point, let any establishment it started settle, and return what was sent.
async fn deliver(server: &mut NgapServer, assoc: u64, ue: u64, ran: u32, nas: &[u8]) -> Vec<Sent> {
    server
        .process_ngap_message(assoc, &uplink_nas_transport(ue, ran, nas))
        .await
        .expect("handled");
    settle_establishments(server).await;
    server.sbi_offload.settle().await;
    take_sent_ngap(server)
        .into_iter()
        .map(|(_, p)| decode_sent(&p))
        .collect()
}

/// #2382, abuse case. A bare 5GSM message reaches no SMF, whatever the security
/// state of the UE that names it:
/// - a UE that has not authenticated (a fresh context, no NAS security);
/// - a UE with a NAS security context whose secure exchange is not yet established;
/// - a UE with the secure exchange established.
///
/// Nothing is sent back either: the PDU is discarded (TS 24.501 §4.4.4.3), not
/// answered. The same request in a protected UL NAS TRANSPORT does reach the SMF, so
/// the stand-in would have seen the bare one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_bare_5gsm_message_reaches_no_smf_at_any_stage() {
    let (_smf, port, calls) = activating_smf().await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    // Last, after any other lock (`PAGING_STRATEGY_LOCK`'s rule).
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let mut server = capturing_ngap_server().await;

    // Before authentication: a context with no NAS security at all.
    let (fresh, fresh_ran) = (7_238_201u64, 201u32);
    server
        .ue_auth_state
        .insert(fresh, UeNasContext::new(fresh, fresh_ran, ASSOC, false));
    // Secured, but the secure exchange is not established on this connection.
    let (secured, secured_ran) = (7_238_202u64, 202u32);
    secured_registered_ue(&mut server, secured, secured_ran);
    // Secured, and the secure exchange established.
    let (established, established_ran) = (7_238_203u64, 203u32);
    secured_registered_ue(&mut server, established, established_ran);
    server.ue_auth_state.with_mut(established, |s| {
        s.secure_exchange = true;
        s.initial_context_setup_response_received = true;
    });

    for (ue, ran) in [
        (fresh, fresh_ran),
        (secured, secured_ran),
        (established, established_ran),
    ] {
        let sent = deliver(&mut server, ASSOC, ue, ran, &bare_establishment_request(5)).await;
        assert_eq!(
            creates(&calls),
            0,
            "UE {ue}: a bare 5GSM message reached the SMF"
        );
        assert!(sent.is_empty(), "UE {ue}: nothing is answered: {sent:?}");
        assert!(
            server.ue_auth_state.contains(ue),
            "UE {ue}: the discard leaves the context alone"
        );
    }

    // The control: the same request, protected in a UL NAS TRANSPORT, is relayed.
    let wrapped = ul_nas_transport_initial_request(&bare_establishment_request(5), 1);
    deliver(&mut server, ASSOC, established, established_ran, &wrapped).await;
    assert_eq!(creates(&calls), 1, "the wrapped request reaches the SMF");

    for ue in [fresh, secured, established] {
        server.forget_ue(ue);
    }
}

/// #2382. Any NAS-PDU whose first octet is not the 5GMM EPD is discarded, short ones
/// and the 5GSM EPD with an otherwise valid-looking 5GMM body included, and the UE's
/// context is untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_nas_pdu_not_starting_with_the_5gmm_epd_is_discarded() {
    let (_smf, port, calls) = activating_smf().await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    // Last, after any other lock (`PAGING_STRATEGY_LOCK`'s rule).
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (7_238_211u64, 211u32);
    secured_registered_ue(&mut server, ue, ran);
    for nas in [
        vec![0x2E],
        vec![0x2E, 0x05],
        vec![0x2E, 0x05, 0x01],
        // 5GSM EPD in front of a plain REGISTRATION COMPLETE body.
        vec![0x2E, 0x00, message_type::REGISTRATION_COMPLETE],
        // 5GSM PDU SESSION RELEASE REQUEST for PSI 5.
        vec![0x2E, 0x05, 0x01, 0xD1],
        vec![0x0F, 0x00, 0x00, 0x00],
    ] {
        let sent = deliver(&mut server, ASSOC, ue, ran, &nas).await;
        assert!(sent.is_empty(), "{nas:02x?}: {sent:?}");
        let registered = server.ue_auth_state.get(ue).map(|s| s.registered);
        assert_eq!(registered, Some(true), "{nas:02x?}");
    }
    assert!(
        calls.lock().expect("calls").is_empty(),
        "no SMF request at all"
    );
    server.forget_ue(ue);
}
