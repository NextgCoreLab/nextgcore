//! #2931: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDR. The AUSF that has the
//! KAUSF of a UE is still named by the UDM. The setting is read once in a process, so this is
//! the only test here.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::bound_listener;
use nextgcore_sbi::types::NfType;
use nextgcore_udmd::app::handle_get_lcs_privacy_data;
use nextgcore_udmd::sbi_path::{udm_nudr_dr_send_context_get, udm_nudr_dr_send_context_put};
use nextgcore_udmd::udm_ausf_send_sor_protect;

const SUPI: &str = "imsi-001010000002931";
const AUSF: &str = "29310000-0000-4000-8000-00000000000a";

type Got = Arc<Mutex<Vec<SbiRequest>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A server that answers with what `next` has, and the requests it got.
async fn start(
    next: impl Fn(&SbiRequest) -> SbiResponse + Send + Sync + 'static,
) -> (SbiServer, String, Got) {
    let (listener, addr) = bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let got = Got::default();
    let kept = got.clone();
    server
        .start(move |request: SbiRequest| {
            let answer = next(&request);
            lock(&kept).push(request);
            async move { answer }
        })
        .await
        .expect("start");
    (server, format!("http://{addr}"), got)
}

fn header<'a>(request: &'a SbiRequest, name: &str) -> Option<&'a str> {
    request.http.get_header(name).map(String::as_str)
}

/// `request` leaves the choice of the UDR to the SCP.
fn assert_delegated(request: &SbiRequest, own_id: &str) {
    let discovery = |name: &str| header(request, &format!("3gpp-Sbi-Discovery-{name}"));
    assert_eq!(discovery("target-nf-type"), Some("UDR"));
    assert_eq!(discovery("service-names"), Some("nudr-dr"));
    assert_eq!(discovery("requester-nf-type"), Some("UDM"));
    assert_eq!(discovery("requester-nf-instance-id"), Some(own_id));
    assert_eq!(discovery("supi"), Some(SUPI), "#3511");
    assert_eq!(discovery("data-set"), Some("SUBSCRIPTION"), "#3599");
    assert_eq!(header(request, "3gpp-Sbi-Target-apiRoot"), None);
}

fn from_scp(status: u16, cause: &str) -> SbiResponse {
    let problem = serde_json::json!({ "status": status, "cause": cause });
    SbiResponse::with_status(status)
        .with_body(problem.to_string(), "application/problem+json")
        .with_header("Server", "SCP-scp1.5gc.local")
}

fn cause(response: &SbiResponse) -> String {
    let body = response.http.content.as_deref().unwrap_or("{}");
    let body: serde_json::Value = serde_json::from_str(body).expect("JSON");
    body["cause"].as_str().unwrap_or_default().to_string()
}

async fn the_scp_finds_the_udr() {
    let answer = Arc::new(Mutex::new(SbiResponse::with_status(204)));
    let next = answer.clone();
    let (_scp, scp_uri, scp) = start(move |_| lock(&next).clone()).await;
    let (_nrf, nrf_uri, nrf) = start(|_| {
        let found = serde_json::json!({"validityPeriod": 3600, "nfInstances": [{
            "nfInstanceId": AUSF, "nfType": "AUSF", "nfStatus": "REGISTERED",
            "ipv4Addresses": ["192.0.2.31"],
            "nfServices": [{"serviceName": "nausf-sorprotection", "scheme": "http",
                "ipEndPoints": [{"ipv4Address": "192.0.2.31", "port": 81}]}],
        }]});
        SbiResponse::ok().with_json_body(&found).unwrap()
    })
    .await;
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var("NEXTGCORE_SBI_SCP", scp_uri);
    std::env::set_var("NEXTGCORE_SBI_SCP_DISCOVERY", "scp");
    // Of the discovery by the NF itself: nothing here is used.
    std::env::set_var("UDR_SBI_ADDR", "udr-of-the-environment.invalid");
    nextgcore_sbi::context::global_context()
        .set_nrf_uri(nrf_uri)
        .await;
    let own_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Udm);

    let body = serde_json::json!({ "amfInstanceId": AUSF });
    let stored = udm_nudr_dr_send_context_put(SUPI, "amf-3gpp-access", &body).await;
    assert_eq!(stored.expect("an answer").status, 204);
    let read = udm_nudr_dr_send_context_get(SUPI, "amf-3gpp-access").await;
    assert_eq!(read.expect("an answer").status, 204);
    {
        let got = lock(&scp);
        let path = format!("/nudr-dr/v2/subscription-data/{SUPI}/context-data/amf-3gpp-access");
        let called: Vec<_> = got
            .iter()
            .map(|r| (r.header.method.as_str(), r.header.uri.as_str()))
            .collect();
        assert_eq!(called, [("PUT", path.as_str()), ("GET", path.as_str())]);
        got.iter().for_each(|r| assert_delegated(r, own_id));
    }

    // Only the UDR can say that there are no data.
    let of_udr = SbiResponse::with_status(404)
        .with_body(r#"{"cause":"DATA_NOT_FOUND"}"#, "application/problem+json");
    for (from, status) in [
        (from_scp(400, "NF_DISCOVERY_FAILURE"), 504),
        (from_scp(404, "DATA_NOT_FOUND"), 504),
        (from_scp(504, "TARGET_NF_NOT_REACHABLE"), 504),
        (of_udr, 404),
    ] {
        let why = cause(&from);
        *lock(&answer) = from;
        assert_eq!(
            handle_get_lcs_privacy_data(SUPI).await.status,
            status,
            "{why}"
        );
    }
    assert!(lock(&nrf).is_empty(), "the UDM discovers no UDR");

    // The AUSF is a certain one: the UDM asks the NRF for it and names it to the SCP.
    lock(&scp).clear();
    *lock(&answer) = SbiResponse::ok();
    let sor = serde_json::json!({ "ackInd": false });
    let protected = udm_ausf_send_sor_protect(SUPI, Some(AUSF), &sor).await;
    assert_eq!(protected.expect("an answer").status, 200);
    assert_eq!(lock(&nrf).len(), 1);
    let got = lock(&scp);
    let target = header(&got[0], "3gpp-Sbi-Target-apiRoot");
    assert_eq!(target, Some("http://192.0.2.31:81"));
    assert_eq!(header(&got[0], "3gpp-Sbi-Discovery-target-nf-type"), None);
}

#[tokio::test]
async fn the_scp_finds_the_udr_and_not_the_ausf_of_a_ue_2931() {
    let test = Box::pin(the_scp_finds_the_udr());
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("no hang");
}
