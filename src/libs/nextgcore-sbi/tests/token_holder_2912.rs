//! #2912, TS 33.501 §13.4.1.1.2: over mutual TLS the server takes an access token only from
//! the NF instance it was issued to, on a route whose handler checks no identity.
//!
//! The server, the certificates (the shipped generator's) and the signed tokens are real. An
//! integration test (own process), as it sets the SBI profile.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::SbiServerConfig;
use nextgcore_sbi::test_support::sbi_server_on_free_port_with;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};

const UDM_ID: &str = "6b1d7e3c-0000-4000-8000-0000000000d0";
const AMF_ID: &str = "6b1d7e3c-0000-4000-8000-000000000af0";
const SMF_ID: &str = "6b1d7e3c-0000-4000-8000-0000000005f0";
const SCP_ID: &str = "6b1d7e3c-0000-4000-8000-0000000005c0";
const PATH: &str = "/nudm-sdm/v2/imsi-001010000000001/am-data";

fn pki() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = dir.path().join("ids.txt");
    let row = |(n, (name, id)): (usize, (&str, &str))| {
        format!("{name} {} {id} 172.23.0.{}\n", name.to_uppercase(), n + 5)
    };
    let nfs = [
        ("udm", UDM_ID),
        ("amf", AMF_ID),
        ("smf", SMF_ID),
        ("scp", SCP_ID),
    ];
    std::fs::write(
        &ids,
        nfs.into_iter().enumerate().map(row).collect::<String>(),
    )
    .unwrap();
    let out = std::process::Command::new("bash")
        .arg(root.join("docker/rust/certs/generate-dev-certs.sh"))
        .arg("--out")
        .arg(dir.path())
        .arg("--ids")
        .arg(&ids)
        .output()
        .expect("run generate-dev-certs.sh (needs bash and openssl)");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "generate-dev-certs.sh: {stderr}");
    dir
}

/// The NRF's key: its JWKS, and a token for `nudm-sdm` issued to `sub`.
struct Nrf(SigningKey);

impl Nrf {
    fn jwks(&self) -> serde_json::Value {
        let point = self.0.verifying_key().to_encoded_point(false);
        serde_json::json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "kid": "k", "alg": "ES256",
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }]})
    }

    fn bearer(&self, sub: &str) -> String {
        let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": "k" });
        let claims = serde_json::json!({
            "iss": "nrf", "sub": sub, "aud": "UDM", "scope": "nudm-sdm",
            "exp": 4_102_444_800u64,
        });
        let part = |v: serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let input = format!("{}.{}", part(header), part(claims));
        let signature: Signature = self.0.sign(input.as_bytes());
        format!(
            "Bearer {input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }
}

#[tokio::test]
async fn a_token_works_only_with_the_certificate_of_its_nf_2912() {
    set_sbi_profile_override(SbiProfile::Production);
    let pki = pki();
    let file = |name: &str| -> String {
        let path: PathBuf = pki.path().join(name);
        path.to_string_lossy().into_owned()
    };
    let nrf = Nrf(SigningKey::from_bytes(&[7u8; 32].into()).expect("a key"));
    let jwks = nrf.jwks();
    let (key, cert, ca) = (file("udm.key"), file("udm.crt"), file("ca.crt"));
    let reads = Arc::new(AtomicUsize::new(0));
    let read = reads.clone();
    let (server, addr) = sbi_server_on_free_port_with(
        move |addr| {
            let mut config = SbiServerConfig::new(addr).with_tls(key, cert);
            config.verify_client = true;
            config.verify_client_cacert = Some(ca);
            config.require_oauth2 = true;
            config.oauth2_jwks = Some(jwks);
            config.oauth2_expected_audience = Some("UDM".to_string());
            config
        },
        move |_: SbiRequest| {
            read.fetch_add(1, Ordering::SeqCst);
            async { SbiResponse::with_status(200).with_body("{}", "application/json") }
        },
    )
    .await;
    let get = |nf: &str, sub: &str| {
        let mut config = SbiClientConfig::new("127.0.0.1", addr.port())
            .with_https()
            .with_tls_server_name("udm");
        config.ca_cert = Some(file("ca.crt"));
        config.client_cert = Some(file(&format!("{nf}.crt")));
        config.client_key = Some(file(&format!("{nf}.key")));
        let request = SbiRequest::get(PATH).with_header("authorization", nrf.bearer(sub));
        async move {
            SbiClient::new(config)
                .send_request(request)
                .await
                .expect("an answer")
        }
    };

    // The AMF's token: from the AMF, and from an SCP that relays the AMF's request.
    assert_eq!(get("amf", AMF_ID).await.status, 200);
    assert_eq!(get("scp", AMF_ID).await.status, 200);
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    // From the SMF it is refused before the handler reads anything.
    let refused = get("smf", AMF_ID).await;
    let challenge = refused.http.get_header("www-authenticate").cloned();
    assert_eq!(refused.status, 401);
    assert!(challenge
        .unwrap_or_default()
        .contains("error=\"invalid_token\""));
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    // The SMF's own token works there.
    assert_eq!(get("smf", SMF_ID).await.status, 200);
    server.stop().await.ok();
}
