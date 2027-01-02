//! #4145: the `Location` of each resource that the PCF creates is the whole URI of it,
//! `{apiRoot}/<apiName>/<apiVersion>/...`, at the address that the PCF advertises. TS 29.507,
//! TS 29.512, TS 29.514, TS 29.523 and TS 29.525, table 5.3.2.3.1-4 of each, and TS 29.514
//! table 5.3.4.3.1-4 for the events subscription.

mod created;

use created::{assert_all_at, one_of_each};
use nextgcore_pcfd::sbi_path::set_sbi_tls_active;
use nextgcore_pcfd::{pcf_self_info_set, PcfSelfInfo};

/// The identity of a process is set once, so its three states are one test, in their order.
#[tokio::test]
async fn each_created_resource_is_named_by_its_whole_uri() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    nextgcore_pcfd::test_support::init_context();

    // A PCF that listens on a wildcard address and was given none to advertise.
    assert_all_at("", &one_of_each(1).await);

    assert!(pcf_self_info_set(PcfSelfInfo {
        sbi_addr: "192.0.2.13".into(),
        sbi_port: 7777,
        fqdn: Some("pcf.example.org".into()),
        nf_instance_id: "0d2c5f1e-0000-4000-8000-000000000041".into(),
    }));
    assert_all_at("http://pcf.example.org:7777", &one_of_each(2).await);

    set_sbi_tls_active(true);
    assert_all_at("https://pcf.example.org:7777", &one_of_each(3).await);
}
