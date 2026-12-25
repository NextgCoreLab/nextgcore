//! A `NEXTGCORE_SBI_SCP` that cannot be used stops the start of an NF, and nothing goes to a
//! producer directly. The setting is read once in a process, so this is the only test here.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{apply_sbi_security_profile, sbi_peer_client_config, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::bound_listener;
use nextgcore_sbi::types::NfType;

#[tokio::test]
async fn a_value_that_cannot_be_used_is_not_no_scp_2931() {
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var("NEXTGCORE_SBI_SCP", "scp1:7777");
    let (listener, addr) = bound_listener().into_parts();
    let producer = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = requests.clone();
    producer
        .start(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            async { SbiResponse::ok() }
        })
        .await
        .expect("start");

    let client = SbiClient::new(sbi_peer_client_config("127.0.0.1", addr.port()));
    let answer = client.send_request(SbiRequest::get("/x/v1/y")).await;
    assert!(matches!(answer, Err(SbiError::ScpUnreachable(_))));
    assert_eq!(requests.load(Ordering::SeqCst), 0);

    let config = SbiServerConfig::new(addr);
    let start = apply_sbi_security_profile(config, SbiProfile::Dev, NfType::Amf, "http://nrf:1");
    let why = start.expect_err("the NF does not start").to_string();
    assert!(why.contains("NEXTGCORE_SBI_SCP"), "{why}");
}
