//! #2925: a client follows a redirect to a producer it knows, and later requests about
//! the same resource go there at once (TS 29.500 §6.5.3.3 steps 3 and 5, §6.10.9.1).
//!
//! An integration test (own process) because the discovery cache is process-wide. The
//! tests take turns and start with an empty one.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::{sbi_server_on_free_port, sbi_server_on_free_port_with};
use nextgcore_sbi::types::{NfType, SbiServiceType};

const CONTEXTS: &str = "/nsmf-pdusession/v1/sm-contexts";

/// This test's turn, with nothing discovered and no way to discover.
async fn turn() -> tokio::sync::MutexGuard<'static, ()> {
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let turn = TURN.lock().await;
    global_context().clear_nf_instances().await;
    global_context().set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    turn
}

type Answer = Arc<dyn Fn(&SbiRequest) -> SbiResponse + Send + Sync>;

/// A producer that keeps what it is asked and answers as the test says.
struct Smf {
    server: SbiServer,
    port: u16,
    seen: Arc<Mutex<Vec<SbiRequest>>>,
    answer: Arc<Mutex<Answer>>,
}

impl Smf {
    async fn start(answer: impl Fn(&SbiRequest) -> SbiResponse + Send + Sync + 'static) -> Self {
        set_sbi_profile_override(SbiProfile::Dev);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answer: Arc<Mutex<Answer>> = Arc::new(Mutex::new(Arc::new(answer)));
        let (record, say) = (seen.clone(), answer.clone());
        let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
            let say = say.lock().expect("answer").clone();
            let response = say(&req);
            record.lock().expect("seen").push(req);
            async move { response }
        })
        .await;
        Self {
            server,
            port: addr.port(),
            seen,
            answer,
        }
    }

    fn now(&self, answer: impl Fn(&SbiRequest) -> SbiResponse + Send + Sync + 'static) {
        *self.answer.lock().expect("answer") = Arc::new(answer);
    }

    /// `METHOD uri` of the requests since the last call.
    fn asked(&self) -> Vec<String> {
        let seen = std::mem::take(&mut *self.seen.lock().expect("seen"));
        seen.iter()
            .map(|r| format!("{} {}", r.header.method, r.header.uri))
            .collect()
    }

    /// Known from discovery as instance `id`, serving `service`.
    async fn known_as(&self, id: &str, service: SbiServiceType) {
        global_context()
            .add_nf_instance(instance(id, self.port, service))
            .await;
    }

    fn client(&self) -> SbiClient {
        SbiClient::with_host_port("127.0.0.1", self.port)
    }

    async fn stop(self) {
        self.server.stop().await.expect("stop");
    }
}

fn instance(id: &str, port: u16, service: SbiServiceType) -> NfInstance {
    let mut smf = NfInstance::new(id, NfType::Smf);
    smf.ipv4_addresses.push("127.0.0.1".to_string());
    let mut offered = NfService::new(service.to_name(), service);
    offered.port = port;
    smf.add_service(offered);
    smf
}

fn moved(port: u16, path: &str) -> SbiResponse {
    SbiResponse::with_status(307).with_header("Location", format!("http://127.0.0.1:{port}{path}"))
}

/// Redirects every request to the same path at `port`.
fn to_port(port: u16) -> impl Fn(&SbiRequest) -> SbiResponse + Send + Sync + 'static {
    move |req| moved(port, &req.header.uri)
}

fn modify(id: &str) -> SbiRequest {
    SbiRequest::post(format!("{CONTEXTS}/{id}/modify"))
        .with_body(r#"{"upCnxState":"ACTIVATING"}"#, "application/json")
}

#[tokio::test]
async fn a_moved_context_is_followed_and_then_asked_for_at_its_new_place() {
    let _turn = turn().await;
    let new = Smf::start(|_| SbiResponse::with_status(200)).await;
    let old = Smf::start(to_port(new.port)).await;
    new.known_as("smf-new", SbiServiceType::NsmfPdusession)
        .await;

    let answer = old.client().send_request(modify("7")).await.expect("sent");
    assert_eq!(answer.status, 200);
    {
        let seen = new.seen.lock().expect("seen");
        assert_eq!(seen[0].header.method, "POST");
        assert_eq!(
            seen[0].http.content.as_deref(),
            Some(r#"{"upCnxState":"ACTIVATING"}"#),
            "the body goes with it"
        );
    }
    assert_eq!(old.asked().len(), 1);
    assert_eq!(new.asked().len(), 1);

    // Later requests about it, of a client of their own, go to the new root at once.
    let mut read = SbiRequest::get(format!("{CONTEXTS}/7"));
    read.http.set_param("fields", "upCnxState");
    assert_eq!(old.client().send_request(read).await.unwrap().status, 200);
    let release = SbiRequest::post(format!("{CONTEXTS}/7/release"));
    old.client().send_request(release).await.expect("sent");
    assert_eq!(old.asked(), Vec::<String>::new());
    assert_eq!(new.asked().len(), 2);
    // Another context is asked for at the producer that has it.
    old.client().send_request(modify("8")).await.expect("sent");
    assert_eq!(old.asked(), [format!("POST {CONTEXTS}/8/modify")]);

    old.stop().await;
    new.stop().await;
}

/// The place remembered does not have the resource: the old one has the last word, with
/// the request as the caller made it.
#[tokio::test]
async fn a_resource_that_is_not_at_its_new_place_is_asked_for_at_the_old_one() {
    let _turn = turn().await;
    let new = Smf::start(|_| SbiResponse::with_status(200)).await;
    let old = Smf::start(to_port(new.port)).await;
    new.known_as("smf-new", SbiServiceType::NsmfPdusession)
        .await;
    let ask = || async { old.client().send_request(modify("7")).await.unwrap().status };
    for (not_there, at_old) in [(404, 204), (410, 404), (404, 503)] {
        new.now(|_| SbiResponse::with_status(200));
        old.now(to_port(new.port));
        assert_eq!(ask().await, 200);
        old.asked();
        new.asked();
        new.now(move |_| SbiResponse::with_status(not_there));
        old.now(move |_| SbiResponse::with_status(at_old));
        assert_eq!(ask().await, at_old);
        assert_eq!(new.asked().len(), 1);
        {
            let seen = old.seen.lock().expect("seen");
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].header.uri, format!("{CONTEXTS}/7/modify"));
            let body = seen[0].http.content.as_deref();
            assert_eq!(body, Some(r#"{"upCnxState":"ACTIVATING"}"#));
        }
        // The new place is forgotten.
        assert_eq!(ask().await, at_old);
        assert_eq!(new.asked(), Vec::<String>::new());
        old.asked();
    }

    // The old one leads there again: that answer counts, and there is no third round.
    new.now(|_| SbiResponse::with_status(200));
    old.now(to_port(new.port));
    assert_eq!(ask().await, 200);
    old.asked();
    new.asked();
    new.now(|_| SbiResponse::with_status(404));
    assert_eq!(ask().await, 404);
    assert_eq!((old.asked().len(), new.asked().len()), (1, 2));

    // The old one is out of service: the answer of the new one is all there is.
    new.now(|_| SbiResponse::with_status(200));
    assert_eq!(ask().await, 200);
    new.now(|_| SbiResponse::with_status(404));
    let (client, port) = (old.client(), old.port);
    old.stop().await;
    let answer = client.send_request(modify("7")).await.expect("an answer");
    assert_eq!(answer.status, 404);
    assert!(!global_context().endpoint_held_down("127.0.0.1", port));
    new.stop().await;
}

/// The old producer gives the ID of a context that moved and ended to a new one, which is
/// at the old producer.
#[tokio::test]
async fn an_id_that_the_old_producer_uses_again_is_asked_for_there() {
    let _turn = turn().await;
    let new = Smf::start(|_| SbiResponse::with_status(200)).await;
    let old = Smf::start(to_port(new.port)).await;
    new.known_as("smf-new", SbiServiceType::NsmfPdusession)
        .await;
    let send = |request: SbiRequest| {
        let client = old.client();
        async move { client.send_request(request).await.expect("sent").status }
    };
    let release = || SbiRequest::post(format!("{CONTEXTS}/1/release"));
    let create = || SbiRequest::post(CONTEXTS).with_body("{}", "application/json");
    let replace = || SbiRequest::put(format!("{CONTEXTS}/1")).with_body("{}", "application/json");
    let port = old.port;
    for (what, ends, creates) in [
        ("released", Some(release()), None),
        ("released, then created", Some(release()), Some(create())),
        ("created", None, Some(create())),
    ] {
        old.now(to_port(new.port));
        assert_eq!(send(modify("1")).await, 200);
        assert_eq!(send(modify("1")).await, 200);
        assert_eq!(old.asked().len(), 1, "{what}: it is remembered");
        if let Some(release) = ends {
            assert_eq!(send(release).await, 200);
            assert_eq!(old.asked(), Vec::<String>::new());
        }
        new.asked();
        old.now(move |req| match req.header.uri.as_str() {
            CONTEXTS => SbiResponse::with_status(201)
                .with_header("Location", format!("http://127.0.0.1:{port}{CONTEXTS}/1")),
            _ => SbiResponse::with_status(204),
        });
        if let Some(create) = creates {
            assert_eq!(send(create).await, 201);
        }
        assert_eq!(send(modify("1")).await, 204, "{what}");
        assert_eq!(new.asked(), Vec::<String>::new(), "{what}");
        old.asked();
    }

    // A release that is itself redirected leaves nothing to remember, a failed one does.
    old.now(to_port(new.port));
    assert_eq!(send(release()).await, 200);
    assert_eq!(send(modify("1")).await, 200);
    assert_eq!(old.asked().len(), 2);
    new.now(|_| SbiResponse::with_status(503));
    assert_eq!(send(release()).await, 503);
    new.now(|_| SbiResponse::with_status(200));
    assert_eq!(send(modify("1")).await, 200);
    assert_eq!(old.asked(), Vec::<String>::new());
    // Replaced at its new place: still there.
    new.now(|_| SbiResponse::with_status(201));
    assert_eq!(send(replace()).await, 201);
    assert_eq!(send(modify("1")).await, 201);
    assert_eq!(old.asked(), Vec::<String>::new());
    old.stop().await;
    new.stop().await;
}

#[tokio::test]
async fn a_new_path_and_a_created_context_are_remembered_too() {
    let _turn = turn().await;
    let new = Smf::start(|req| match req.header.uri.as_str() {
        CONTEXTS => SbiResponse::with_status(201).with_header("Location", format!("{CONTEXTS}/42")),
        _ => SbiResponse::with_status(200),
    })
    .await;
    let port = new.port;
    let old = Smf::start(move |req| match req.header.uri.as_str() {
        CONTEXTS => moved(port, CONTEXTS),
        _ => moved(port, "/set1/nsmf-pdusession/v1/sm-contexts/b-9/modify"),
    })
    .await;
    new.known_as("smf-set", SbiServiceType::NsmfPdusession)
        .await;

    old.client().send_request(modify("9")).await.expect("sent");
    old.client().send_request(modify("9")).await.expect("sent");
    let there = "POST /set1/nsmf-pdusession/v1/sm-contexts/b-9/modify";
    assert_eq!(new.asked(), [there, there]);
    assert_eq!(old.asked().len(), 1);

    let create = SbiRequest::post(CONTEXTS).with_body("{}", "application/json");
    assert_eq!(old.client().send_request(create).await.unwrap().status, 201);
    old.client().send_request(modify("42")).await.expect("sent");
    assert_eq!(old.asked(), [format!("POST {CONTEXTS}")]);
    assert_eq!(new.asked()[1], format!("POST {CONTEXTS}/42/modify"));
    old.stop().await;
    new.stop().await;
}

#[tokio::test]
async fn a_new_place_that_is_down_is_given_up_for_the_old_one() {
    let _turn = turn().await;
    let new = Smf::start(|_| SbiResponse::with_status(200)).await;
    let old = Smf::start(to_port(new.port)).await;
    new.known_as("smf-down", SbiServiceType::NsmfPdusession)
        .await;
    old.known_as("smf-origin", SbiServiceType::NsmfPdusession)
        .await;
    old.client().send_request(modify("3")).await.expect("sent");
    new.stop().await;
    old.now(|_| SbiResponse::with_status(200));
    old.asked();
    let answer = old.client().send_request(modify("3")).await.expect("sent");
    assert_eq!(answer.status, 200);
    assert_eq!(old.asked().len(), 1);
    old.stop().await;
}

/// A producer that a redirect leads to and that is down is the one that failed, not the
/// one that sent the redirect.
#[tokio::test]
async fn a_failure_behind_a_redirect_is_not_the_first_producers() {
    let _turn = turn().await;
    let new = Smf::start(|_| SbiResponse::with_status(200)).await;
    let (dead, old) = (new.port, Smf::start(to_port(new.port)).await);
    new.known_as("smf-dead", SbiServiceType::NsmfEventExposure)
        .await;
    new.stop().await;
    let request = SbiRequest::get("/nsmf-event-exposure/v1/subscriptions/1");
    let failed = old.client().send_request(request).await;
    assert!(
        matches!(failed, Err(SbiError::ConnectionError(_))),
        "{failed:?}"
    );
    let ctx = global_context();
    assert!(ctx.endpoint_held_down("127.0.0.1", dead));
    assert!(!ctx.endpoint_held_down("127.0.0.1", old.port));
    old.stop().await;
}

#[tokio::test]
async fn a_redirect_to_an_unknown_place_is_returned_and_nothing_goes_there() {
    let _turn = turn().await;
    let other = Smf::start(|_| SbiResponse::with_status(200)).await;
    let old = Smf::start(to_port(other.port)).await;
    let ask = || async { old.client().send_request(modify("5")).await.unwrap().status };
    assert_eq!(ask().await, 307, "nobody knows the host");
    // Known, but for another API.
    other
        .known_as("smf-other", SbiServiceType::NsmfEventExposure)
        .await;
    assert_eq!(ask().await, 307);
    // The redirect names another instance than the one known to be there.
    other
        .known_as("smf-5", SbiServiceType::NsmfPdusession)
        .await;
    let port = other.port;
    old.now(move |req| {
        moved(port, &req.header.uri).with_header("3gpp-Sbi-Target-Nf-Id", "nfinst=smf-6")
    });
    assert_eq!(ask().await, 307);
    // A callback, and a request through an SCP.
    old.now(to_port(other.port));
    let callback = SbiRequest::post("/callback/1");
    assert_eq!(
        old.client().send_request(callback).await.unwrap().status,
        307
    );
    let via_scp = modify("5").with_header("3gpp-Sbi-Target-apiRoot", "http://smf.example");
    assert_eq!(
        old.client().send_request(via_scp).await.unwrap().status,
        307
    );
    assert_eq!(other.asked(), Vec::<String>::new());
    // With the right instance named it is followed, so the zero above is the rule's.
    old.now(move |req| {
        moved(port, &req.header.uri).with_header("3gpp-Sbi-Target-Nf-Id", "nfinst=smf-5")
    });
    assert_eq!(ask().await, 200);
    old.stop().await;
    other.stop().await;
}

#[tokio::test]
async fn a_token_goes_only_to_a_producer_it_is_for() {
    let _turn = turn().await;
    let new = Smf::start(|_| SbiResponse::with_status(200)).await;
    let old = Smf::start(to_port(new.port)).await;
    new.known_as("smf-token", SbiServiceType::NsmfPdusession)
        .await;
    let token = |aud: serde_json::Value| {
        let part = |v: serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let claims = serde_json::json!({"aud": aud, "scope": "nsmf-pdusession"});
        format!(
            "Bearer {}.{}.c2ln",
            part(serde_json::json!({"alg": "ES256"})),
            part(claims)
        )
    };
    let ask = |auth: String| {
        let request = modify("1").with_header("Authorization", auth);
        let client = old.client();
        async move { client.send_request(request).await.expect("sent").status }
    };
    for not_for_it in [
        token("UDM".into()),
        token(serde_json::json!(["smf-old"])),
        token(serde_json::Value::Null),
        "Bearer opaque".to_string(),
        "Basic c21mOnNtZg==".to_string(),
    ] {
        assert_eq!(ask(not_for_it).await, 307);
    }
    assert_eq!(new.asked(), Vec::<String>::new());
    assert_eq!(ask(token("SMF".into())).await, 200);
    assert_eq!(
        ask(token(serde_json::json!(["smf-old", "SMF-TOKEN"]))).await,
        200
    );
    assert_eq!(new.asked().len(), 2);
    // Now that the new place is known, the rule is the same.
    old.asked();
    assert_eq!(ask(token(serde_json::json!(["smf-old"]))).await, 307);
    assert_eq!(new.asked(), Vec::<String>::new());
    assert_eq!(old.asked().len(), 1);
    old.stop().await;
    new.stop().await;
}

#[tokio::test]
async fn a_redirect_loop_between_known_producers_ends() {
    let _turn = turn().await;
    let a = Smf::start(|_| SbiResponse::with_status(500)).await;
    let b = Smf::start(to_port(a.port)).await;
    a.now(to_port(b.port));
    a.known_as("smf-a", SbiServiceType::NsmfPdusession).await;
    b.known_as("smf-b", SbiServiceType::NsmfPdusession).await;
    let end = tokio::time::timeout(
        Duration::from_secs(10),
        a.client().send_request(modify("6")),
    )
    .await
    .expect("it ends");
    assert!(end.unwrap_err().to_string().contains("redirect loop"));
    assert_eq!(a.asked().len() + b.asked().len(), 4);
    a.stop().await;
    b.stop().await;
}

/// The producer is not known yet, and the NRF knows it.
#[tokio::test]
async fn an_unknown_producer_is_looked_for_at_the_nrf_once() {
    let _turn = turn().await;
    let service = SbiServiceType::NudmSdm;
    let new = Smf::start(|_| SbiResponse::with_status(200)).await;
    let old = Smf::start(to_port(new.port)).await;
    old.known_as("sdm-old", service).await;
    let searches = Arc::new(Mutex::new(Vec::new()));
    let (record, port) = (searches.clone(), new.port);
    global_context().set_rediscovery_hook(Arc::new(move |nf_type, name| {
        record.lock().expect("searches").push((nf_type, name));
        Box::pin(async move {
            global_context()
                .add_nf_instance(instance("sdm-new", port, SbiServiceType::NudmSdm))
                .await;
            true
        })
    }));
    for _ in 0..2 {
        let request = SbiRequest::get("/nudm-sdm/v2/shared-data");
        assert_eq!(
            old.client().send_request(request).await.unwrap().status,
            200
        );
    }
    let searches = searches.lock().expect("searches").clone();
    let ours = searches.iter().filter(|(_, name)| name == "nudm-sdm");
    assert_eq!(ours.count(), 1);
    old.stop().await;
    new.stop().await;
}

/// A known producer is no reason to leave TLS.
#[tokio::test]
async fn a_redirect_from_https_to_a_known_http_producer_is_refused() {
    let _turn = turn().await;
    let plain = Smf::start(|_| SbiResponse::with_status(200)).await;
    plain
        .known_as("smf-plain", SbiServiceType::NsmfPdusession)
        .await;
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .expect("parameters")
        .self_signed(&key)
        .expect("certificate");
    let dir = tempfile::tempdir().expect("a directory");
    let write = |name: &str, pem: String| {
        let path = dir.path().join(name);
        std::fs::write(&path, pem).expect("write");
        path.to_string_lossy().into_owned()
    };
    let (key, cert) = (
        write("smf.key", key.serialize_pem()),
        write("smf.crt", cert.pem()),
    );
    let (ca, port) = (cert.clone(), plain.port);
    let (server, addr) = sbi_server_on_free_port_with(
        move |addr| SbiServerConfig::new(addr).with_tls(key, cert),
        move |req: SbiRequest| {
            let answer = moved(port, &req.header.uri);
            async move { answer }
        },
    )
    .await;
    let mut config = SbiClientConfig::new("localhost", addr.port()).with_https();
    config.ca_cert = Some(ca);
    let refused = SbiClient::new(config).send_request(modify("2")).await;
    assert!(refused.unwrap_err().to_string().contains("downgrade"));
    assert_eq!(plain.asked(), Vec::<String>::new());
    server.stop().await.expect("stop");
    plain.stop().await;
}
