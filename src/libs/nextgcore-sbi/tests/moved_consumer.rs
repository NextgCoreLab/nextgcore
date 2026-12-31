//! #4016: a notification finds its consumer when that one is at another address than its
//! callback URI says. One test, as the NRF of the process is global.

use nextgcore_sbi::callback::{Callback, CallbackUri};
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::error::{SbiError, SbiResult};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::moved_consumer::{notify_consumer, Consumer};
use nextgcore_sbi::scp::Scps;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::{down_port, sbi_server_on_free_port};
use nextgcore_sbi::types::NfType;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// A server, and what it was asked.
struct Peer {
    port: u16,
    got: Arc<Mutex<Vec<String>>>,
    _server: SbiServer,
}

impl Peer {
    async fn start(answer: impl Fn(&SbiRequest) -> SbiResponse + Send + Sync + 'static) -> Self {
        let got = Arc::<Mutex<Vec<String>>>::default();
        let kept = got.clone();
        let handler = move |request: SbiRequest| {
            let line = format!("{} {}", request.header.method, request.header.uri);
            kept.lock().unwrap().push(line);
            let answer = answer(&request);
            async move { answer }
        };
        let (_server, addr) = sbi_server_on_free_port(handler).await;
        let port = addr.port();
        Self { port, got, _server }
    }

    /// Since the last call.
    fn got(&self) -> Vec<String> {
        std::mem::take(&mut *self.got.lock().unwrap())
    }
}

fn profile_of(id: &str, nf_type: &str, port: u16) -> Value {
    json!({ "nfInstanceId": id, "nfType": nf_type, "nfServices": [{ "scheme": "http",
        "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }] }] })
}

async fn notify(port: u16, consumer: Option<&Consumer>) -> SbiResult<u16> {
    notify_at("127.0.0.1", port, consumer).await
}

async fn notify_at(host: &str, port: u16, consumer: Option<&Consumer>) -> SbiResult<u16> {
    let uri = CallbackUri::new(&format!("http://{host}:{port}/cb/token/update")).unwrap();
    let client = |to: &CallbackUri| SbiClient::new(to.client_config());
    let callback = Callback::NPCF_SM_POLICY_UPDATE;
    let sent = notify_consumer(&uri, consumer, callback, &json!({}), client).await;
    sent.map(|answer| answer.status)
}

#[tokio::test]
async fn a_notification_follows_its_consumer_4016() {
    set_sbi_profile_override(SbiProfile::Dev);
    let registered = Arc::<Mutex<Option<Value>>>::default();
    let profile = registered.clone();
    let nrf = Peer::start(move |_| match &*profile.lock().unwrap() {
        Some(profile) => SbiResponse::ok().with_json_body(profile).unwrap(),
        None => SbiResponse::with_status(404),
    })
    .await;
    let smf = Peer::start(|_| SbiResponse::with_status(204)).await;
    let register = |id: &str, nf_type: &str, at: &Peer| {
        *registered.lock().unwrap() = Some(profile_of(id, nf_type, at.port));
    };
    let old = down_port();
    let gone = |sent: SbiResult<u16>| assert!(matches!(sent, Err(SbiError::ConnectionError(_))));
    let update = ["POST /cb/token/update"];

    // Without an NRF, and without a consumer that is known, it stays as it was.
    let known = |id: &str| Consumer::verified(Some(id));
    register("smf-a", "SMF", &smf);
    gone(notify(old.port(), known("smf-a").as_ref()).await);
    global_context()
        .set_nrf_uri(format!("http://127.0.0.1:{}", nrf.port))
        .await;
    gone(notify(old.port(), None).await);
    assert!(nrf.got().is_empty());

    // To the new address, with the same path; the next one at once.
    let a = known("smf-a");
    for _ in 0..2 {
        assert_eq!(notify(old.port(), a.as_ref()).await.unwrap(), 204);
        assert_eq!(smf.got(), update);
    }
    assert_eq!(nrf.got(), ["GET /nnrf-nfm/v1/nf-instances/smf-a"]);

    // The address that was found is used, whoever has the old one in the meantime.
    register("smf-k", "SMF", &smf);
    let reused = down_port();
    let (port, k) = (reused.port(), known("smf-k"));
    assert_eq!(notify(port, k.as_ref()).await.unwrap(), 204);
    let config = SbiServerConfig::new(reused.addr());
    let stranger = SbiServer::on_listener(config, reused.listen());
    let refuses = |_| async { SbiResponse::with_status(404) };
    stranger.start(refuses).await.expect("start");
    assert_eq!(notify(port, k.as_ref()).await.unwrap(), 204);
    nrf.got();
    smf.got();

    // The answer of the consumer stands, whatever it is.
    for status in [404, 503] {
        let refuses = Peer::start(move |_| SbiResponse::with_status(status)).await;
        let sent = notify(refuses.port, a.as_ref()).await;
        assert_eq!(sent.unwrap(), status);
        assert_eq!(refuses.got(), update, "{status}");
    }
    assert!(nrf.got().is_empty() && smf.got().is_empty());

    // An ID that only the body stated has to be of the right type.
    for (id, nf_type, taken) in [("smf-b", "SMF", true), ("amf-b", "AMF", false)] {
        register(id, nf_type, &smf);
        let stated = Consumer::stated(Some(id), &[NfType::Smf]);
        let sent = notify(old.port(), stated.as_ref()).await;
        assert_eq!(sent.is_ok(), taken, "{id}");
        assert_eq!(smf.got().len(), usize::from(taken), "{id}");
    }
    // The profile of somebody else.
    register("smf-c", "SMF", &smf);
    gone(notify(old.port(), known("smf-d").as_ref()).await);
    // Not registered. Those that come at the same time ask once.
    *registered.lock().unwrap() = None;
    nrf.got();
    let e = known("smf-e");
    let (one, two) = tokio::join!(
        notify(old.port(), e.as_ref()),
        notify(old.port(), e.as_ref())
    );
    gone(one);
    gone(two);
    assert_eq!(nrf.got(), ["GET /nnrf-nfm/v1/nf-instances/smf-e"]);

    // The address of the profile is the one that does not answer: sent once.
    let still = down_port();
    *registered.lock().unwrap() = Some(profile_of("smf-f", "SMF", still.port()));
    gone(notify(still.port(), known("smf-f").as_ref()).await);

    // A name is the same for the new pod, so nobody is looked for.
    nrf.got();
    register("smf-g", "SMF", &smf);
    gone(notify_at("localhost", old.port(), known("smf-g").as_ref()).await);
    assert!(nrf.got().is_empty() && smf.got().is_empty());

    // Through an SCP. The target is in a header, and the SCP answers for a dead one.
    let dead = format!("http://127.0.0.1:{}", old.port());
    let to_dead = dead.clone();
    let scp = Peer::start(move |request| {
        if request.http.target_apiroot() != Some(&to_dead) {
            return SbiResponse::with_status(204);
        }
        SbiResponse::with_status(504)
            .with_header("Server", "SCP-scp.example")
            .with_json_body(&json!({ "status": 504, "cause": "TARGET_NF_NOT_REACHABLE" }))
            .unwrap()
    })
    .await;
    let scps = Scps::parse(&format!("http://127.0.0.1:{}", scp.port), SbiProfile::Dev).unwrap();
    let client = |to: &CallbackUri| {
        let mut config = to.client_config();
        config.scps = scps.clone();
        SbiClient::new(config)
    };
    for (id, at, sent) in [("smf-h", smf.port, 2), ("smf-i", old.port(), 1)] {
        *registered.lock().unwrap() = Some(profile_of(id, "SMF", at));
        let to = CallbackUri::new(&format!("{dead}/cb/token")).unwrap();
        let (consumer, callback) = (known(id), Callback::NPCF_SM_POLICY_UPDATE);
        let answer = notify_consumer(&to, consumer.as_ref(), callback, &json!({}), client).await;
        // Not again to the address that was tried.
        assert_eq!(
            (answer.is_ok(), scp.got().len()),
            (sent == 2, sent),
            "{id}: {answer:?}"
        );
    }
    assert!(smf.got().is_empty(), "only through the SCP");

    // No ID becomes another path.
    for id in ["", "../x", "a/b", "a?b"] {
        assert_eq!(known(id), None, "{id}");
    }
}
