//! `NEXTGCORE_SBI_TLS_CRL` reaches every SBI listener and client, the one of the
//! NRF included (#2928). One test in a process of its own: the variables are
//! read once.

use nextgcore_sbi::client::SbiClientConfig;
use nextgcore_sbi::nrf_tls::NrfClientTls;
use nextgcore_sbi::revocation::{Revocation, TLS_CRL_ENV};
use nextgcore_sbi::server::SbiServerConfig;

#[test]
fn the_environment_sets_the_lists_of_every_sbi_connection() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let ca = rcgen::generate_simple_self_signed(vec!["ca".to_string()]).unwrap();
    std::fs::write(path("ca.crt"), ca.cert.pem()).unwrap();
    std::env::set_var(TLS_CRL_ENV, path("missing.crl"));

    let set = Revocation {
        path: Some(path("missing.crl")),
        lenient: false,
        fetcher: None,
    };
    assert_eq!(SbiServerConfig::default().revocation, set);
    assert_eq!(SbiClientConfig::default().revocation, set);
    let nrf = NrfClientTls {
        ca_cert: path("ca.crt"),
        client_cert: None,
        client_key: None,
        server_name: None,
        error: None,
    };
    let refused = match nrf.connector() {
        Ok(_) => panic!("a connector without the list"),
        Err(e) => e.to_string(),
    };
    assert!(refused.contains("missing.crl"), "{refused}");
}
