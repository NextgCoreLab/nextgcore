//! `NEXTGCORE_SBI_SCP_DISCOVERY=scp` leaves the discovery to the SCP, and under `production`
//! an NF needs a key for it. The setting is read once in a process, so this is the only test
//! here.

use std::sync::{Arc, Mutex};

use nextgcore_sbi::delegated::{delegates, Producer, Wanted};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::nf_instance_id::{nf_instance_id, own_nf_type};
use nextgcore_sbi::oauth::set_cca_signing_key;
use nextgcore_sbi::security::{apply_sbi_security_profile, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::bound_listener;
use nextgcore_sbi::types::{NfType, SbiServiceType};

#[tokio::test]
async fn the_scp_is_asked_and_the_start_needs_a_key_2931() {
    let (listener, addr) = bound_listener().into_parts();
    let scp = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let got = Arc::new(Mutex::new(Vec::new()));
    let kept = got.clone();
    scp.start(move |request: SbiRequest| {
        kept.lock().unwrap().push(request);
        async { SbiResponse::ok() }
    })
    .await
    .expect("start");
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var("NEXTGCORE_SBI_SCP", format!("http://{addr}"));
    std::env::set_var("NEXTGCORE_SBI_SCP_DISCOVERY", "scp");

    assert!(delegates());
    let start = |nf_type, profile| {
        let config = SbiServerConfig::new(addr);
        apply_sbi_security_profile(config, profile, nf_type, "https://nrf:1")
            .map(|_| ())
            .map_err(|why| why.to_string())
    };
    // The start tells the type of this NF: without an NRF nothing else may.
    assert_eq!(own_nf_type(), None);
    assert_eq!(start(NfType::Amf, SbiProfile::Dev), Ok(()));
    let wanted = Wanted::new(NfType::Ausf, SbiServiceType::NausfAuth);
    let client = Producer::Delegated(wanted).client();
    let request = SbiRequest::post("/nausf-auth/v1/ue-authentications");
    assert_eq!(client.send_request(request).await.unwrap().status, 200);
    {
        let got = got.lock().unwrap();
        let header = |name: &str| got[0].http.get_header(name).cloned();
        let requester = header("3gpp-Sbi-Discovery-requester-nf-instance-id");
        assert_eq!(requester.as_deref(), Some(nf_instance_id(NfType::Amf)));
        let requester = header("3gpp-Sbi-Discovery-requester-nf-type");
        assert_eq!(requester.as_deref(), Some("AMF"));
        let target = header("3gpp-Sbi-Discovery-target-nf-type");
        assert_eq!(target.as_deref(), Some("AUSF"));
    }

    let for_the_key = |started: Result<(), String>| {
        started.is_err_and(|why| why.contains("NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE"))
    };
    assert!(for_the_key(start(NfType::Amf, SbiProfile::Production)));
    // They delegate nothing.
    assert!(!for_the_key(start(NfType::Scp, SbiProfile::Production)));
    let key = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
    set_cca_signing_key(Arc::new(key));
    assert!(!for_the_key(start(NfType::Amf, SbiProfile::Production)));
}
