//! #4145: a PCF that advertises an IP address. TS 29.501 §4.6.1.1.1.2 and §4.6.1.1.1.3: with
//! https the `Location` shall not have one, so it is the path there. Alone in its file, as the
//! identity of a process is set once.

mod created;

use created::{assert_all_at, one_of_each};
use nextgcore_pcfd::sbi_path::set_sbi_tls_active;
use nextgcore_pcfd::{pcf_self_info_set, PcfSelfInfo};

#[tokio::test]
async fn an_https_location_has_no_ip_address_4145() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    nextgcore_pcfd::test_support::init_context();
    assert!(pcf_self_info_set(PcfSelfInfo {
        sbi_addr: "192.0.2.14".into(),
        sbi_port: 7777,
        fqdn: None,
        nf_instance_id: "0d2c5f1e-0000-4000-8000-000000000042".into(),
    }));
    assert_all_at("http://192.0.2.14:7777", &one_of_each(4).await);

    set_sbi_tls_active(true);
    assert_all_at("", &one_of_each(5).await);
    // The bodies have the whole URI as before.
    let uri = nextgcore_pcfd::sbi_path::pcf_resource_uri("/npcf-smpolicycontrol/v1/sm-policies/1");
    assert!(uri.starts_with("https://192.0.2.14:7777/"), "{uri}");
}
