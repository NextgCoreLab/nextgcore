//! The UE context transfer from the old AMF, seen from the new AMF (TS 29.518 §5.2.2.2.1).

use super::integrity_failure_tests::{initial_ue_message, protect_uplink};
use super::*;

/// #2818: the old AMF checks the MAC of the REGISTRATION REQUEST, so it gets the message
/// as the UE sent it, with its security header.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_old_amf_gets_the_registration_request_as_sent_2818() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

    let got: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Arc::default();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let old_amf = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    let seen = Arc::clone(&got);
    old_amf
        .start(move |req: nextgcore_sbi::message::SbiRequest| {
            let seen = Arc::clone(&seen);
            async move {
                if req.header.uri.ends_with("/transfer") {
                    let mut seen = seen.lock().expect("seen");
                    seen.extend(req.http.parts.iter().map(|p| p.data.to_vec()));
                }
                nextgcore_sbi::message::SbiResponse::with_status(403)
            }
        })
        .await
        .expect("old AMF");
    std::env::set_var("AMF_PEER_SBI_ADDR", "127.0.0.1");
    std::env::set_var("AMF_PEER_SBI_PORT", addr.port().to_string());

    let mut ngap = super::capturing_ngap_server().await;
    let foreign = crate::context::Guti5gs {
        amf_pointer: super::local_guami().amf_id.pointer + 1,
        ..super::guti_from(&super::local_guami(), 0x2818_0002)
    };
    let mut ue = UeNasContext::new(1, 1, 1, false).amf_ue;
    ue.access_type = 1;
    ue.security_context_available = true;
    ue.selected_int_algorithm = 2;
    ue.knas_int = [0x28; 16];
    let plain = super::registration_request_with_guti(
        &foreign,
        crate::gmm_build::registration_type::MOBILITY_UPDATING,
    );
    let sent = protect_uplink(&ue, &plain, 1, 9);
    let _ = ngap
        .handle_initial_ue_message(1, &initial_ue_message(2_818_002, sent.clone()))
        .await;

    std::env::remove_var("AMF_PEER_SBI_ADDR");
    std::env::remove_var("AMF_PEER_SBI_PORT");
    assert_eq!(*got.lock().expect("got"), vec![sent]);
}
