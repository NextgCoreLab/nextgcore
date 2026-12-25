//! #2918 and #2919: which producer a consumer takes, and under which name it dials
//! it, from the NFProfile as the NRF returns it to an answer of that producer.
//!
//! TS 29.510 Table 6.2.6.2.4-1 NOTE 1: "If TLS is used, the FQDN present in the NF
//! Service Profile, if any; otherwise, the FQDN present in the NF Profile"; NOTE 2 for
//! `priority` and `capacity`.
//!
//! An integration test (own process) because it sets the SBI profile and the TLS
//! paths, which are process-wide. The profile is switched, so it is one test.

use std::collections::HashMap;
use std::net::SocketAddr;

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::context::{NfInstance, NfService, SbiContext};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::nf_addressing::{
    profile_host, read_instance_addresses, read_service_addresses, service_host, service_port,
};
use nextgcore_sbi::security::{
    sbi_peer_client_config, set_sbi_profile_override, SbiProfile, TlsPaths,
};
use nextgcore_sbi::selection::Among;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port_with;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use serde_json::{json, Value};

const SERVICE: SbiServiceType = SbiServiceType::NsmfPdusession;
/// `.invalid` never resolves (RFC 6761), so only the profile's address leads there.
const SERVICE_NAME: &str = "pdusession.smf.invalid";
const NF_NAME: &str = "smf.invalid";

/// A producer whose certificate names only `name`, from a CA this process trusts. It
/// answers with the authority the request named.
async fn producer_named(name: &str) -> (SbiServer, SocketAddr) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    let dir = tempfile::tempdir().expect("a directory").keep();
    let mut ca = CertificateParams::new(Vec::new()).expect("parameters");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().expect("key");
    let ca_cert = ca.self_signed(&ca_key).expect("CA");
    let key = KeyPair::generate().expect("key");
    let cert = CertificateParams::new(vec![name.to_string()])
        .expect("parameters")
        .signed_by(&key, &ca_cert, &ca_key)
        .expect("certificate");
    let write = |name: &str, pem: String| {
        let path = dir.join(name);
        std::fs::write(&path, pem).expect("write");
        path.to_string_lossy().into_owned()
    };
    std::env::set_var(TlsPaths::CA_ENV, write("ca.crt", ca_cert.pem()));
    let (key, cert) = (
        write("smf.key", key.serialize_pem()),
        write("smf.crt", cert.pem()),
    );
    // The consumer has to present one; the producer does not ask for it.
    std::env::set_var(TlsPaths::CLIENT_CERT_ENV, &cert);
    std::env::set_var(TlsPaths::CLIENT_KEY_ENV, &key);
    sbi_server_on_free_port_with(
        move |addr| nextgcore_sbi::server::SbiServerConfig::new(addr).with_tls(key, cert),
        |req: SbiRequest| async move {
            let authority = req.header.authority.unwrap_or_default();
            SbiResponse::with_status(200).with_body(json!(authority).to_string(), "text/plain")
        },
    )
    .await
}

fn profile(id: &str, port: u16, scheme: &str) -> Value {
    json!({
        "nfInstanceId": id,
        "nfType": "SMF",
        "nfStatus": "REGISTERED",
        "fqdn": NF_NAME,
        "ipv4Addresses": ["192.0.2.1"],
        "nfServices": [{
            "serviceInstanceId": "1",
            "serviceName": "nsmf-pdusession",
            "scheme": scheme,
            "fqdn": SERVICE_NAME,
            "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]
        }]
    })
}

/// The instance a consumer makes of `profile`.
fn instance(profile: &Value) -> NfInstance {
    let id = profile["nfInstanceId"].as_str().expect("an ID");
    let mut instance = NfInstance::new(id, NfType::Smf);
    read_instance_addresses(&mut instance, profile);
    let mut service = NfService::new("nsmf-pdusession", SERVICE);
    read_service_addresses(&mut service, &profile["nfServices"][0]);
    instance.add_service(service);
    instance
}

/// How the producer of `profile` is dialled, read as an instance and as JSON.
fn dialled(profile: &Value) -> String {
    let (host, port) = instance(profile).endpoint_for(SERVICE).expect("reachable");
    let service = &profile["nfServices"][0];
    assert_eq!(service_host(profile, Some(service)), Some(host.clone()));
    assert_eq!(service_port(Some(service)), Some(port));
    host
}

async fn a_profile_s_name_is_dialled_over_tls() {
    let (server, addr) = producer_named(SERVICE_NAME).await;
    let port = addr.port();

    // Every peer is dialled over TLS, whatever scheme the profile states.
    set_sbi_profile_override(SbiProfile::Production);
    for scheme in ["https", "http"] {
        let host = dialled(&profile("smf", port, scheme));
        assert_eq!(host, SERVICE_NAME);
        let answer = SbiClient::new(sbi_peer_client_config(&host, port))
            .get("/nsmf-pdusession/v1/x")
            .await
            .expect("reached at the profile's address, verified as the name");
        assert_eq!(
            answer.http.content.as_deref(),
            Some(json!(format!("{SERVICE_NAME}:{port}")).to_string().as_str()),
            "the authority is the name"
        );
    }
    // By its address the certificate does not fit, as before this order.
    let by_address = SbiClient::new(sbi_peer_client_config("127.0.0.1", port))
        .get("/nsmf-pdusession/v1/x")
        .await;
    assert!(by_address.is_err(), "premise: {by_address:?}");

    // The service's name, else the NF's, else an address.
    let mut only = profile("smf", port, "https");
    only["nfServices"][0]["fqdn"] = json!("");
    assert_eq!(dialled(&only), NF_NAME);
    assert_eq!(profile_host(&only).as_deref(), Some(NF_NAME));
    assert_eq!(instance(&only).host().map(String::as_str), Some(NF_NAME));
    only.as_object_mut().expect("an object").remove("fqdn");
    assert_eq!(dialled(&only), "127.0.0.1");
    assert_eq!(profile_host(&only).as_deref(), Some("192.0.2.1"));

    // Without TLS the address, as before; a service that states https is a name.
    set_sbi_profile_override(SbiProfile::Dev);
    let cleartext = profile("smf", port, "http");
    assert_eq!(dialled(&cleartext), "127.0.0.1");
    assert_eq!(profile_host(&cleartext).as_deref(), Some("192.0.2.1"));
    assert_eq!(dialled(&profile("smf", port, "https")), SERVICE_NAME);
    server.stop().await.expect("stop");
}

async fn the_first_of_the_lookup_follows_priority_and_capacity() {
    let context = SbiContext::new_isolated();
    let add = |id: &str, port: u16, priority: Value, capacity: Value| {
        let mut profile = profile(id, port, "http");
        profile["priority"] = priority;
        profile["capacity"] = capacity;
        instance(&profile)
    };
    let instances = [
        add("big", 7001, json!(1), json!(90)),
        add("small", 7002, json!(1), json!(10)),
        add("standby", 7003, json!(2), json!(65_535)),
    ];
    for instance in instances {
        context.add_nf_instance(instance).await;
    }
    let context = &context;
    let firsts = |among| async move {
        let mut count: HashMap<String, u32> = HashMap::new();
        for _ in 0..2_000 {
            let found = context
                .find_nf_instances_by_service_among(SERVICE, among)
                .await;
            assert_eq!(found.len(), 3);
            assert_eq!(found[2].id, "standby");
            *count.entry(found[0].id.clone()).or_default() += 1;
        }
        count
    };
    let count = firsts(Among::ByCapacity).await;
    assert!((1_700..1_900).contains(&count["big"]), "{count:?}");
    assert_eq!(count["big"] + count["small"], 2_000);
    assert_eq!(firsts(Among::Fixed).await["big"], 2_000);

    // Failed ones are passed over, the last one left is still given. The two lookups draw
    // separately, so they agree only when one producer is left.
    let both_firsts = || async {
        let by_type = context.find_nf_instances_by_type(NfType::Smf).await;
        let by_service = context.find_nf_instances_by_service(SERVICE).await;
        [by_type[0].id.clone(), by_service[0].id.clone()]
    };
    context.note_endpoint_failure("127.0.0.1", 7001, true);
    assert_eq!(both_firsts().await, ["small", "small"]);
    context.note_endpoint_failure("127.0.0.1", 7002, true);
    assert_eq!(both_firsts().await, ["standby", "standby"]);
    context.note_endpoint_failure("127.0.0.1", 7003, true);
    assert!(
        !both_firsts().await.contains(&"standby".to_string()),
        "all failed: priority counts again"
    );
}

/// With TLS a wrong address of a profile reaches nobody else: the certificate there
/// does not name the FQDN.
async fn the_name_is_verified_at_the_noted_address() {
    let (other, addr) = producer_named("amf.invalid").await;
    set_sbi_profile_override(SbiProfile::Production);
    let host = dialled(&profile("smf", addr.port(), "https"));
    let answer = SbiClient::new(sbi_peer_client_config(&host, addr.port()))
        .get("/nsmf-pdusession/v1/x")
        .await;
    assert!(matches!(answer, Err(SbiError::TlsError(_))), "{answer:?}");
    other.stop().await.expect("stop");
}

#[tokio::test]
async fn a_producer_is_taken_and_dialled_as_its_profile_says() {
    set_sbi_profile_override(SbiProfile::Dev);
    a_profile_s_name_is_dialled_over_tls().await;
    the_name_is_verified_at_the_noted_address().await;
    set_sbi_profile_override(SbiProfile::Dev);
    the_first_of_the_lookup_follows_priority_and_capacity().await;
}
