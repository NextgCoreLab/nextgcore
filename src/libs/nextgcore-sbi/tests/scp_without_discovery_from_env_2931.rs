//! An NF that finds its producers itself starts without a key for assertions, as before, also
//! when its requests go through an SCP. The settings are read once in a process, so this is the
//! only test here.

use nextgcore_sbi::delegated::delegates;
use nextgcore_sbi::oauth::cca_signing_key_default;
use nextgcore_sbi::security::{apply_sbi_security_profile, SbiProfile};
use nextgcore_sbi::server::SbiServerConfig;
use nextgcore_sbi::types::NfType;

#[test]
fn an_nf_that_discovers_itself_needs_no_key_2931() {
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var("NEXTGCORE_SBI_SCP", "http://scp.invalid:7777");
    std::env::remove_var("NEXTGCORE_SBI_SCP_DISCOVERY");
    std::env::remove_var("NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE");
    assert!(!delegates());
    assert!(cca_signing_key_default().is_none());
    let start = |profile| {
        let config = SbiServerConfig::new("127.0.0.1:0".parse().unwrap());
        apply_sbi_security_profile(config, profile, NfType::Amf, "http://nrf:1")
            .map(|_| ())
            .map_err(|why| why.to_string())
    };
    assert_eq!(start(SbiProfile::Dev), Ok(()));
    // Here the certificates are missing, not that key.
    let why = start(SbiProfile::Production).unwrap_err();
    assert!(!why.contains("CCA_SIGNING_KEY"), "{why}");
}
