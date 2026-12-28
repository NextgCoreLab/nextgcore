//! #3619, TS 23.502 §4.3.2.2.3.2: the SMF of a new PDU session comes from the NRF that the NSSF
//! named for the network slice instance, when the operator lists that NRF. In a process of its
//! own, as the list is read once.

use nextgcore_amfd::context::{PlmnId, SNssai, Tai5gs};
use nextgcore_amfd::sbi_path::{amf_nrf_discover, SbiError};
use nextgcore_amfd::smf_selection::{select, SessionToServe};
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::nrf_tls::{set_nrf_client_tls_override, NrfClientTls};
use nextgcore_sbi::other_nrfs::OTHER_NRFS_ENV;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::sbi_server_on_free_port_with;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The configured name of the AMF's own NRF.
const OWN_NAME: &str = "nrf.example";

/// The CA of the test, in a folder of its own.
struct Pki {
    dir: PathBuf,
    ca: rcgen::Issuer<'static, rcgen::KeyPair>,
}

impl Pki {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("amfd-3619-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        std::fs::write(dir.join("ca.pem"), params.self_signed(&key).unwrap().pem()).unwrap();
        let ca = rcgen::Issuer::new(params, key);
        Self { dir, ca }
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_string_lossy().into_owned()
    }

    /// The files with the key and the certificate for `name`.
    fn issue(&self, name: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let certificate = params.signed_by(&key, &self.ca).unwrap();
        let files = (
            self.path(&format!("{name}.key")),
            self.path(&format!("{name}.pem")),
        );
        std::fs::write(&files.0, key.serialize_pem()).unwrap();
        std::fs::write(&files.1, certificate.pem()).unwrap();
        files
    }
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Nrf {
    _server: SbiServer,
    port: u16,
    smfs: Arc<Mutex<Vec<Value>>>,
    asked: Arc<Mutex<Vec<SbiRequest>>>,
}

impl Nrf {
    /// With this key and certificate.
    async fn start((key, certificate): (String, String)) -> Self {
        let smfs: Arc<Mutex<Vec<Value>>> = Arc::default();
        let asked: Arc<Mutex<Vec<SbiRequest>>> = Arc::default();
        let (answer, sink) = (smfs.clone(), asked.clone());
        let (server, addr) = sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, certificate),
            move |request: SbiRequest| {
                sink.lock().unwrap().push(request);
                let found = answer.lock().unwrap().clone();
                async move {
                    let result = json!({ "validityPeriod": 3600, "nfInstances": found });
                    SbiResponse::with_status(200).with_body(result.to_string(), "application/json")
                }
            },
        )
        .await;
        Self {
            _server: server,
            port: addr.port(),
            smfs,
            asked,
        }
    }

    fn has(&self, smfs: &[Value]) {
        *self.smfs.lock().unwrap() = smfs.to_vec();
    }

    fn api(&self) -> String {
        format!("https://127.0.0.1:{}/nnrf-disc/v1", self.port)
    }

    /// The requests since the last call.
    fn asked(&self) -> Vec<SbiRequest> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

/// An SMF for any DNN of the slice `sst`, at `port`.
fn smf(port: u16, sst: u8, nsi: &[&str]) -> Value {
    json!({
        "nfInstanceId": format!("smf-{port}"), "nfType": "SMF", "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"], "nsiList": nsi,
        "smfInfo": { "sNssaiSmfInfoList": [{
            "sNssai": { "sst": sst }, "dnnSmfInfoList": [{ "dnn": "*" }],
        }]},
        "nfServices": [{
            "serviceInstanceId": "1", "serviceName": "nsmf-pdusession",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    })
}

/// Where a session on the slice `sst` goes, whose instance is `id` at `nrf`.
async fn goes_to(sst: u8, id: &str, nrf: &str) -> Result<u16, SbiError> {
    goes(sst, id, nrf, false).await
}

async fn goes(sst: u8, id: &str, nrf: &str, emergency: bool) -> Result<u16, SbiError> {
    let session = SessionToServe {
        s_nssai: SNssai { sst, sd: None },
        dnn: Some("internet".to_string()),
        tai: Tai5gs {
            plmn_id: PlmnId::new("999", "70"),
            tac: 0x10,
        },
        non_3gpp: false,
        instances: [id]
            .into_iter()
            .filter(|id| !id.is_empty())
            .map(String::from)
            .collect(),
        nrfs: vec![nrf.to_string()],
    };
    let smf = select(session, emergency).await?;
    Ok(smf.endpoint().expect("found here").1)
}

#[tokio::test]
async fn the_smf_comes_from_the_nrf_that_the_nssf_named_3619() {
    let pki = Pki::new();
    let here = pki.issue("127.0.0.1");
    let named = Nrf::start(here.clone()).await;
    let unlisted = Nrf::start(here).await;
    // Its certificate names the own NRF and not the address it is at.
    let of_own_name = pki.issue(OWN_NAME);
    let wrong = Nrf::start(of_own_name.clone()).await;
    // So does the one of the own NRF, which has a configured name. The operator lists that too.
    let own = Nrf::start(of_own_name).await;
    let listed = [named.api(), wrong.api(), own.api()].join(",");
    std::env::set_var(OTHER_NRFS_ENV, listed);
    set_sbi_profile_override(SbiProfile::Dev);
    set_nrf_client_tls_override(Some(NrfClientTls {
        ca_cert: pki.path("ca.pem"),
        client_cert: None,
        client_key: None,
        server_name: Some(OWN_NAME.to_string()),
        error: None,
    }));
    let ctx = global_context();
    let own_uri = own.api();
    ctx.set_nrf_uri(format!("https://127.0.0.1:{}", own.port))
        .await;
    ctx.clear_nf_instances().await;

    // The SMF that only the named NRF has goes before one of the own NRF that serves any
    // instance. It is asked once, as the SMF is known then.
    own.has(&[smf(4001, 1, &[])]);
    named.has(&[smf(4002, 1, &[])]);
    assert_eq!(goes_to(1, "", &own_uri).await.ok(), Some(4001));
    own.asked();
    for _ in 0..2 {
        assert_eq!(goes_to(1, "a", &named.api()).await.ok(), Some(4002));
    }
    let asked = named.asked();
    let [question] = &asked[..] else {
        panic!("one question, not {asked:?}");
    };
    assert_eq!(question.header.uri, "/nnrf-disc/v1/nf-instances");
    let param = |name: &str| question.http.params.get(name).map(String::as_str);
    assert_eq!(param("target-nf-type"), Some("SMF"));
    assert_eq!(param("nsi-list"), Some("a"));
    assert_eq!(param("snssais"), Some(r#"[{"sst":1}]"#));
    assert!(own.asked().is_empty());
    // For an instance without an ID too.
    assert_eq!(goes_to(1, "", &named.api()).await.ok(), Some(4002));
    assert!(named.asked().is_empty());

    // It has none: the session goes to the SMF of the own NRF, and a second one asks nothing.
    own.has(&[smf(4003, 2, &["x"])]);
    named.has(&[]);
    assert_eq!(goes_to(2, "", &own_uri).await.ok(), Some(4003));
    own.asked();
    for asked in [1, 0] {
        assert_eq!(goes_to(2, "a", &named.api()).await.ok(), Some(4003));
        assert_eq!((named.asked().len(), own.asked().len()), (asked, asked));
    }

    // The SMF of the named NRF serves any instance by its profile. A session without that NRF
    // goes to the one of the own NRF all the same, and so do the next ones.
    assert_eq!(goes_to(1, "", &own_uri).await.ok(), Some(4001));
    // An SMF that both NRFs have, without an `nsiList`. What the own NRF gives serves any
    // session, also when the other one gave it too, whichever was first.
    named.has(&[smf(4007, 4, &[])]);
    own.has(&[smf(4007, 4, &[])]);
    let asked = || (named.asked().len(), own.asked().len());
    let without = || async { goes_to(4, "", &own.api()).await.ok() };
    let with = || async { goes_to(4, "a", &named.api()).await.ok() };
    asked();
    // The own NRF first, as at the start of the AMF, and in a search again.
    for _ in 0..2 {
        amf_nrf_discover("SMF", "nsmf-pdusession").await.unwrap();
        assert_eq!(asked(), (0, 1));
        assert_eq!(with().await, Some(4007));
        assert_eq!(asked().1, 0);
        assert_eq!(without().await, Some(4007));
        assert_eq!(asked(), (0, 0));
    }
    // The other one first: the own NRF is asked once whether it has one, and not for an
    // emergency session.
    ctx.clear_nf_instances().await;
    assert_eq!(with().await, Some(4007));
    assert_eq!(asked(), (1, 0));
    assert_eq!(goes(4, "", &own.api(), true).await.ok(), Some(4007));
    assert_eq!(asked(), (0, 0));
    for questions in [1, 0] {
        assert_eq!(without().await, Some(4007));
        assert_eq!(asked(), (0, questions));
    }
    own.has(&[smf(4001, 1, &[])]);
    amf_nrf_discover("SMF", "nsmf-pdusession").await.unwrap();
    asked();

    // One that is not listed, or only for https, is not asked.
    unlisted.has(&[smf(4005, 1, &["b"])]);
    let in_clear = named.api().replace("https", "http");
    for nrf in [unlisted.api(), in_clear, "nrf".to_string()] {
        assert_eq!(goes_to(1, "", &nrf).await.ok(), Some(4001), "{nrf}");
    }
    assert!(unlisted.asked().is_empty() && named.asked().is_empty());

    // One whose certificate names another host is not asked. When no SMF is known that is no
    // refusal: this NRF may have one.
    wrong.has(&[smf(4006, 1, &[])]);
    assert_eq!(goes_to(1, "", &wrong.api()).await.ok(), Some(4001));
    own.has(&[]);
    let error = goes_to(3, "", &wrong.api()).await;
    assert!(
        matches!(error, Err(SbiError::NfInstanceNotFound)),
        "{error:?}"
    );
    assert!(wrong.asked().is_empty());
    // The own NRF is no other one, though its URI has the path of the API.
    let error = goes_to(3, "", &own_uri).await;
    assert!(
        matches!(error, Err(SbiError::NoSmfServes { .. })),
        "{error:?}"
    );
    let error = goes_to(3, "", &named.api()).await;
    assert!(
        matches!(error, Err(SbiError::NoSmfServes { .. })),
        "{error:?}"
    );
}
