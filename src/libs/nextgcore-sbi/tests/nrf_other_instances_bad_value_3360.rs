//! A `NEXTGCORE_NRF_OTHER_INSTANCES` that cannot be used stops the start of an NF (#3360).
//! The setting is read once in a process, so this is the only test here.

use nextgcore_sbi::other_nrfs::OTHER_NRFS_ENV;
use nextgcore_sbi::security::{apply_sbi_security_profile, SbiProfile};
use nextgcore_sbi::server::SbiServerConfig;
use nextgcore_sbi::types::NfType;

#[test]
fn an_instance_without_https_stops_the_start_3360() {
    std::env::set_var(OTHER_NRFS_ENV, "https://nrf2:7777,http://nrf3:7777");
    let config = SbiServerConfig::new(([127, 0, 0, 1], 0).into());
    let start = apply_sbi_security_profile(config, SbiProfile::Dev, NfType::Amf, "http://nrf:1");
    let why = start.expect_err("the NF does not start").to_string();
    assert!(
        why.contains(OTHER_NRFS_ENV) && why.contains("http://nrf3:7777"),
        "{why}"
    );
}
