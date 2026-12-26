//! `NEXTGCORE_SBI_SCP_DISCOVERY` without an SCP stops the start of an NF. The setting is read
//! once in a process, so this is the only test here.

use nextgcore_sbi::delegated::delegates;
use nextgcore_sbi::security::{apply_sbi_security_profile, SbiProfile};
use nextgcore_sbi::server::SbiServerConfig;
use nextgcore_sbi::types::NfType;

#[test]
fn delegation_without_an_scp_stops_the_start_2931() {
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::remove_var("NEXTGCORE_SBI_SCP");
    std::env::set_var("NEXTGCORE_SBI_SCP_DISCOVERY", "scp");
    assert!(!delegates());
    let config = SbiServerConfig::new("127.0.0.1:0".parse().unwrap());
    let start = apply_sbi_security_profile(config, SbiProfile::Dev, NfType::Amf, "http://nrf:1");
    let why = start.expect_err("the NF does not start").to_string();
    assert!(why.contains("NEXTGCORE_SBI_SCP_DISCOVERY"), "{why}");
}
