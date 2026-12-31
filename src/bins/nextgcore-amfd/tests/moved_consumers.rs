//! #4016: an NF that keeps its subscriptions at the AMF over a restart is at another address
//! afterwards. The notifications of the AMF have to arrive there.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_amfd::namf_server::{
    fire_amf_event, namf_request_handler, send_n1_message_notify, send_n2_info_notify,
    send_non_ue_n2_info_notify, send_non_ue_nrppa_info_notify,
    take_over_transferred_event_subscriptions,
};
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::moved_consumer::Consumer;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::test_support::{down_port, poll_until, sbi_server_on_free_port};
use serde_json::{json, Value};

const NEF: &str = "6b1d7e3c-0000-4000-8000-0000000040d1";
const UDM: &str = "6b1d7e3c-0000-4000-8000-0000000040d2";
const SUPI: &str = "imsi-001010000040162";

/// Where the callbacks are: other requests than notifications arrive here as well.
const CALLBACKS: &str = "/cb-4016";

/// The NRF and, at the same port, the NFs after their restarts. `got` has the notifications, by
/// their path after [`CALLBACKS`].
async fn serve(request: SbiRequest, port: u16, got: Arc<Mutex<Vec<String>>>) -> SbiResponse {
    let path = request.header.uri.split('?').next().unwrap_or_default();
    if let Some(id) = path.strip_prefix("/nnrf-nfm/v1/nf-instances/") {
        let nf_type = if id == UDM { "UDM" } else { "NEF" };
        let profile = json!({ "nfInstanceId": id, "nfType": nf_type, "nfServices": [{
            "scheme": "http", "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }] }] });
        return SbiResponse::ok().with_json_body(&profile).unwrap();
    }
    let Some(callback) = path.strip_prefix(CALLBACKS) else {
        return SbiResponse::with_status(404);
    };
    got.lock().unwrap().push(callback.to_string());
    SbiResponse::with_status(204)
}

/// Subscribe to an event of the UE as the NF `id`; `more` is added to the subscription.
async fn subscribe(id: &str, nf_type: &str, callback: String, more: Value) {
    let mut subscription = json!({ "eventList": [{ "type": "REGISTRATION_STATE_REPORT" }],
        "eventNotifyUri": callback, "notifyCorrelationId": "1", "nfId": id, "supi": SUPI });
    let more = more.as_object().unwrap().clone();
    subscription.as_object_mut().unwrap().extend(more);
    let mut request = SbiRequest::post("/namf-evts/v1/subscriptions")
        .with_json_body(&json!({ "subscription": subscription }))
        .unwrap();
    request.peer_cert_nf_instance_id = Some(id.to_string());
    request.peer_cert_nf_types = vec![nf_type.to_string()];
    let answer = namf_request_handler(request).await;
    assert_eq!(answer.status, 201, "{:?}", answer.http.content);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_amf_reaches_consumers_that_came_back_elsewhere_4016() {
    set_sbi_profile_override(SbiProfile::Dev);
    let (got, port) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(0)));
    let (kept, at) = (got.clone(), port.clone());
    let (_server, addr) = sbi_server_on_free_port(move |request| {
        let port = *at.lock().unwrap();
        serve(request, port, kept.clone())
    })
    .await;
    *port.lock().unwrap() = addr.port();
    let nrf = format!("http://127.0.0.1:{}", addr.port());
    global_context().set_nrf_uri(nrf).await;
    let gone = down_port();
    let old = |path: &str| format!("http://127.0.0.1:{}{CALLBACKS}{path}", gone.port());
    let all = |number: usize| {
        let got = got.clone();
        async move {
            let _ = poll_until(
                Duration::from_secs(20),
                Duration::from_millis(20),
                || async { (got.lock().unwrap().len() >= number).then_some(()) },
            )
            .await;
            let mut got = std::mem::take(&mut *got.lock().unwrap());
            got.sort();
            got
        }
    };

    // An NF that subscribes for another one does not get the reports. It says so with a URI of
    // its own, and a UDM is always such an NF.
    let on_behalf = json!({ "subsChangeNotifyUri": old("/nef/change") });
    subscribe(NEF, "NEF", old("/of-another-nf/1"), on_behalf).await;
    subscribe(UDM, "UDM", old("/of-another-nf/2"), json!({})).await;
    subscribe(NEF, "NEF", old("/nef/event"), json!({})).await;
    fire_amf_event("REGISTRATION_STATE_REPORT", Some(SUPI), json!({}));
    assert_eq!(all(1).await, ["/nef/event"]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(all(0).await, [""; 0]);

    // The new ID of a subscription that came from another AMF goes to the NF that made it.
    let transferred = json!({ "eventSubscriptionList": [{
        "eventList": [{ "type": "LOCATION_REPORT" }], "eventNotifyUri": old("/of-another-nf/3"),
        "notifyCorrelationId": "2", "nfId": UDM, "supi": SUPI,
        "subsChangeNotifyUri": old("/udm/change") }] });
    let taken = take_over_transferred_event_subscriptions(SUPI, Some(SUPI), &transferred);
    assert_eq!(taken.len(), 1);
    assert_eq!(all(1).await, ["/udm/change"]);

    let nf = || Consumer::verified(Some(NEF));
    let (id, class) = (|| "1".to_string(), || "UPDP".to_string());
    send_n1_message_notify(old("/n1"), nf(), Some(id()), class(), None, None, vec![1]);
    send_n2_info_notify(old("/n2"), nf(), id(), None, None, vec![1]);
    send_non_ue_nrppa_info_notify(old("/nrppa"), nf(), id(), None, None, vec![1]);
    let (node, pws) = (json!({}), "PWS".to_string());
    send_non_ue_n2_info_notify(
        old("/pws"),
        nf(),
        id(),
        pws,
        1,
        1,
        node,
        false,
        None,
        None,
        vec![1],
    );
    assert_eq!(all(4).await, ["/n1", "/n2", "/nrppa", "/pws"]);
}
