//! #4016: an AMF and an SMF that keep their state over a restart are at other addresses
//! afterwards. What the UDM has to tell them has to arrive there.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::test_support::{down_port, poll_until, sbi_server_on_free_port};
use nextgcore_udmd::sdm_udr::{data_change_path, wait_idle};
use nextgcore_udmd::udm_sbi_request_handler;
use serde_json::{json, Value};

const AMF: &str = "6b1d7e3c-0000-4000-8000-0000000040a1";
const NEW_AMF: &str = "6b1d7e3c-0000-4000-8000-0000000040a2";
const SMF: &str = "6b1d7e3c-0000-4000-8000-0000000040b1";
const NEW_SMF: &str = "6b1d7e3c-0000-4000-8000-0000000040b2";
const NEF: &str = "6b1d7e3c-0000-4000-8000-0000000040c1";
const SUPI: &str = "imsi-001010000040161";

/// The UDR, the NRF, and the AMF, the SMF and the NEF after their restarts, all at one port.
#[derive(Default)]
struct Peers {
    port: u16,
    stored: HashMap<String, Value>,
    /// The callbacks of the UDM at the UDR.
    data_callbacks: Vec<String>,
    /// The paths of the notifications to an NF.
    got: Vec<String>,
}

impl Peers {
    fn answer(&mut self, request: SbiRequest) -> SbiResponse {
        let path = request.header.uri.split('?').next().unwrap_or_default();
        let body = request.http.content.as_deref().unwrap_or("null");
        let body: Value = serde_json::from_str(body).unwrap_or_default();
        let ok = |body: &Value| SbiResponse::ok().with_json_body(body).unwrap();
        if let Some(id) = path.strip_prefix("/nnrf-nfm/v1/nf-instances/") {
            let types = [(AMF, "AMF"), (SMF, "SMF"), (NEF, "NEF")];
            let known = types.iter().find(|(known, _)| *known == id);
            return match known {
                Some((_, nf_type)) => ok(&json!({ "nfInstanceId": id, "nfType": nf_type,
                    "nfServices": [{ "scheme": "http", "ipEndPoints": [
                        { "ipv4Address": "127.0.0.1", "port": self.port }] }] })),
                None => SbiResponse::with_status(404),
            };
        }
        if path.starts_with("/cb/") {
            self.got.push(path.to_string());
            return SbiResponse::with_status(204);
        }
        match request.header.method.as_str() {
            "PUT" => {
                self.stored.insert(path.to_string(), body);
                SbiResponse::with_status(204)
            }
            "POST" => {
                let uri = body["callbackReference"].as_str().unwrap_or_default();
                self.data_callbacks.push(uri.to_string());
                SbiResponse::with_status(201)
                    .with_header("Location", "/nudr-dr/v2/subscription-data/subs-to-notify/7")
            }
            _ => match self.stored.get(path) {
                Some(stored) => ok(stored),
                None => SbiResponse::with_status(404),
            },
        }
    }
}

/// Send `body` as the NF `id`, which its certificate names.
async fn ask(method: &str, path: &str, id: &str, nf_type: &str, body: Value) -> u16 {
    let request = match method {
        "PUT" => SbiRequest::put(path),
        _ => SbiRequest::post(path),
    };
    let mut request = request.with_json_body(&body).unwrap();
    request.peer_cert_nf_instance_id = Some(id.to_string());
    request.peer_cert_nf_types = vec![nf_type.to_string()];
    let answer = udm_sbi_request_handler(request).await;
    assert!(answer.is_success(), "{path}: {:?}", answer.http.content);
    answer.status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udm_reaches_an_amf_and_an_smf_that_came_back_elsewhere_4016() {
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
    let old = |path: &str| format!("http://127.0.0.1:{}{path}", gone.port());
    let arrives = |path: &'static str| {
        let peers = peers.clone();
        async move {
            let got = poll_until(
                Duration::from_secs(20),
                Duration::from_millis(20),
                || async {
                    let got = &mut peers.lock().unwrap().got;
                    let at = got.iter().position(|got| got == path)?;
                    Some(got.remove(at))
                },
            );
            assert_eq!(got.await.as_deref(), Some(path));
        }
    };

    let amf_3gpp = format!("/nudm-uecm/v1/{SUPI}/registrations/amf-3gpp-access");
    let registration = |amf: &str, callback: String| {
        json!({ "amfInstanceId": amf, "deregCallbackUri": callback, "ratType": "NR",
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "010041" },
            "initialRegistrationInd": true })
    };
    let first = registration(AMF, old("/cb/amf/dereg"));
    ask("PUT", &amf_3gpp, AMF, "AMF", first).await;

    // A change of the subscription data.
    let subscribe = json!({ "nfInstanceId": AMF, "callbackReference": old("/cb/amf/sdm"),
        "monitoredResourceUris": [format!("/nudm-sdm/v2/{SUPI}/am-data")] });
    let subscriptions = format!("/nudm-sdm/v2/{SUPI}/sdm-subscriptions");
    ask("POST", &subscriptions, AMF, "AMF", subscribe).await;
    wait_idle().await;
    let callback = peers.lock().unwrap().data_callbacks.pop().expect("a leg");
    let token = callback.rsplit('/').next().unwrap();
    let change = json!({ "ueId": SUPI, "notifyItems": [{
        "resourceId": format!("/nudr-dr/v2/subscription-data/{SUPI}/provisioned-data/am-data"),
        "changes": [{ "op": "REPLACE", "path": "/subscribedUeAmbr/uplink", "newValue": "2 Gbps" }] }] });
    // Only now is the NRF known, so that the UDR is the one of the environment.
    global_context().set_nrf_uri(base).await;
    ask("POST", &data_change_path(SUPI, token), "udr", "UDR", change).await;
    arrives("/cb/amf/sdm").await;

    // Another AMF has the UE.
    let next = registration(NEW_AMF, old("/cb/amf-2/dereg"));
    ask("PUT", &amf_3gpp, NEW_AMF, "AMF", next).await;
    arrives("/cb/amf/dereg").await;

    // An event for a NEF, and another SMF has the PDU session.
    let events = json!({ "callbackReference": old("/cb/nef/ee"), "monitoringConfigurations": {
        "1": { "eventType": "PDN_CONNECTIVITY_STATUS" } } });
    let subscriptions = format!("/nudm-ee/v1/{SUPI}/ee-subscriptions");
    ask("POST", &subscriptions, NEF, "NEF", events).await;
    let session = format!("/nudm-uecm/v1/{SUPI}/registrations/smf-registrations/5");
    for smf in [SMF, NEW_SMF] {
        let body = json!({ "smfInstanceId": smf, "pduSessionId": 5, "dnn": "internet",
            "singleNssai": { "sst": 1 }, "plmnId": { "mcc": "001", "mnc": "01" },
            "deregCallbackUri": old("/cb/smf/dereg") + if smf == SMF { "" } else { "-2" } });
        ask("PUT", &session, smf, "SMF", body).await;
        arrives("/cb/nef/ee").await;
    }
    arrives("/cb/smf/dereg").await;
    assert!(peers.lock().unwrap().got.is_empty(), "each once");
}
