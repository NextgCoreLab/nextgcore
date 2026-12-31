//! An NF that restarts without its contexts subscribes again, from another address and with
//! another token. Its older subscriptions end with the next change of the data (#4016).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::test_support::{down_port, sbi_server_on_free_port};
use nextgcore_udmd::context::udm_self;
use nextgcore_udmd::sdm_udr::{data_change_path, wait_idle};
use nextgcore_udmd::udm_sbi_request_handler;
use serde_json::{json, Value};

const AMF: &str = "6b1d7e3c-0000-4000-8000-0000000041a1";
const SMF: &str = "6b1d7e3c-0000-4000-8000-0000000041b1";

/// The UDR, the NRF, and the AMF and the SMF after their restarts, all at one port.
#[derive(Default)]
struct Peers {
    port: u16,
    /// The subscriptions of the UDM at the UDR, one for each UE.
    at_the_udr: Vec<Value>,
    /// The paths of the notifications to an NF.
    got: Vec<String>,
}

impl Peers {
    fn answer(&mut self, request: SbiRequest) -> SbiResponse {
        let path = request.header.uri.split('?').next().unwrap_or_default();
        if let Some(id) = path.strip_prefix("/nnrf-nfm/v1/nf-instances/") {
            let nf_type = match id {
                AMF => "AMF",
                SMF => "SMF",
                _ => return SbiResponse::with_status(404),
            };
            let profile = json!({ "nfInstanceId": id, "nfType": nf_type, "nfServices": [{
                "scheme": "http",
                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": self.port }] }] });
            return SbiResponse::ok().with_json_body(&profile).unwrap();
        }
        if path.starts_with("/cb/") {
            self.got.push(path.to_string());
            // A token that it does not know is that of a context it lost.
            return SbiResponse::with_status(if path.ends_with("/old") { 404 } else { 204 });
        }
        if request.header.method == "POST" {
            let body = request.http.content.as_deref().unwrap_or("null");
            let body: Value = serde_json::from_str(body).unwrap_or_default();
            self.at_the_udr.push(body);
            return SbiResponse::with_status(201)
                .with_header("Location", "/nudr-dr/v2/subscription-data/subs-to-notify/7");
        }
        SbiResponse::with_status(404)
    }
}

async fn post(path: &str, verified: Option<(&str, &str)>, body: Value) {
    let mut request = SbiRequest::post(path).with_json_body(&body).unwrap();
    if let Some((id, nf_type)) = verified {
        request.peer_cert_nf_instance_id = Some(id.to_string());
        request.peer_cert_nf_types = vec![nf_type.to_string()];
    }
    let answer = udm_sbi_request_handler(request).await;
    assert!(answer.is_success(), "{path}: {:?}", answer.http.content);
}

/// The callbacks of the subscriptions of `supi`.
fn held(supi: &str) -> Vec<String> {
    let context = udm_self();
    let context = context.read().unwrap();
    let held = context.sdm_subscriptions_for_supi(supi);
    held.into_iter()
        .filter_map(|sub| sub.callback_reference)
        .collect()
}

/// Whether no change waits for a consumer. [`wait_idle`] gives up after 5 s without a word.
async fn is_idle() -> bool {
    for _ in 0..4 {
        let began = Instant::now();
        wait_idle().await;
        if began.elapsed() < Duration::from_secs(5) {
            return true;
        }
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_subscription_of_a_restarted_nf_ends_with_the_next_change_4016() {
    set_sbi_profile_override(SbiProfile::Dev);
    nextgcore_udmd::test_support::init_context();
    let _ = env_logger::try_init();
    let peers = Arc::new(Mutex::new(Peers::default()));
    let at = peers.clone();
    let (_server, addr) = sbi_server_on_free_port(move |request| {
        let answer = at.lock().unwrap().answer(request);
        async move { answer }
    })
    .await;
    peers.lock().unwrap().port = addr.port();
    let base = format!("http://127.0.0.1:{}", addr.port());
    std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
    std::env::set_var("UDR_SBI_PORT", addr.port().to_string());
    nextgcore_udmd::ee_amf::set_notify_base(Some("http://127.0.0.1:9".to_string()));
    let gone = down_port();
    let gone = format!("http://127.0.0.1:{}", gone.port());

    // The AMF proves no identity, as in a deployment with the profile `dev`; the SMF does.
    let cases = [
        ("imsi-001010000041161", AMF, None, "am-data"),
        ("imsi-001010000041162", SMF, Some((SMF, "SMF")), "sm-data"),
    ];
    let uri = |base: &str, supi: &str, token: &str| format!("{base}/cb/{supi}/{token}");
    for (supi, nf, verified, data) in cases {
        for callback in [uri(&gone, supi, "old"), uri(&base, supi, "new")] {
            let body = json!({ "nfInstanceId": nf, "callbackReference": callback,
                "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/{data}")] });
            let path = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions");
            post(&path, verified, body).await;
        }
        assert_eq!(held(supi).len(), 2, "{data}");
    }
    wait_idle().await;
    // Only now is the NRF known, so that the UDR is the one of the environment.
    global_context().set_nrf_uri(base.clone()).await;

    for (supi, _, _, data) in cases {
        let of_the_ue = |body: &&Value| body["monitoredResourceUris"].to_string().contains(supi);
        let body = peers
            .lock()
            .unwrap()
            .at_the_udr
            .iter()
            .find(of_the_ue)
            .cloned();
        let body = body.expect("a subscription at the UDR");
        let callback = body["callbackReference"].as_str().unwrap();
        let token = callback.rsplit('/').next().unwrap();
        let resource = format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data/{data}");
        let change = json!({ "ueId": supi, "notifyItems": [{ "resourceId": resource,
            "changes": [{ "op": "REPLACE", "path": "/x", "newValue": 1 }] }] });
        post(&data_change_path(supi, token), None, change).await;
    }
    // A change that waits for a consumer would keep its queue here for ten minutes.
    assert!(is_idle().await, "a change still waits");
    let mut got = peers.lock().unwrap().got.clone();
    got.sort();
    let mut wanted = Vec::new();
    for (supi, _, _, data) in cases {
        assert_eq!(held(supi), [uri(&base, supi, "new")], "{data}");
        wanted.extend(["new", "old"].map(|token| uri("", supi, token)));
    }
    assert_eq!(got, wanted, "each once");
}
