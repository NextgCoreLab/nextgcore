//! #4016: an SMF that keeps its sessions over a restart is at another address afterwards. The
//! change of a policy has to reach it there, and the callback URI that the PCF has does not say
//! where that is.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_pcfd::{pcf_sbi_request_handler, sbi_path};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::test_support::{down_port, poll_until, sbi_server_on_free_port};
use serde_json::{json, Value};

const SMF: &str = "6b1d7e3c-0000-4000-8000-0000000040a6";
const OTHER_SMF: &str = "6b1d7e3c-0000-4000-8000-0000000040b6";
const SUPI: &str = "imsi-001010000040150";

type Got = Arc<Mutex<Vec<String>>>;

/// The NRF, which has [`SMF`], and at the same port that SMF after its restart.
async fn serve(request: SbiRequest, port: u16, got: Got) -> SbiResponse {
    let path = request.header.uri.split('?').next().unwrap_or_default();
    let ok = |body: Value| SbiResponse::ok().with_json_body(&body).unwrap();
    if path == format!("/nnrf-nfm/v1/nf-instances/{SMF}") {
        // Without a UPF it is not to be discovered; its sessions are there all the same.
        return ok(
            json!({ "nfInstanceId": SMF, "nfType": "SMF", "nfStatus": "UNDISCOVERABLE",
            "nfServices": [{ "serviceName": "nsmf-pdusession", "scheme": "http",
                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }] }] }),
        );
    }
    if path == "/nnrf-disc/v1/nf-instances" {
        return ok(json!({ "nfInstances": [] }));
    }
    if path.starts_with("/nsmf-callback/") {
        got.lock().unwrap().push(path.to_string());
        return SbiResponse::with_status(204);
    }
    SbiResponse::with_status(404)
}

/// The `smPolicyId` of an association of `psi`, whose create names `smf` in its `smfId` and
/// shows the token of `owner`.
async fn create(psi: u8, uri: &str, smf: Option<&str>, owner: Option<&str>) -> u64 {
    let mut body = json!({ "supi": SUPI, "pduSessionId": psi, "pduSessionType": "IPV4",
        "dnn": "internet", "sliceInfo": { "sst": 1 }, "notificationUri": uri,
        "ipv4Address": format!("10.45.40.{psi}"), "suppFeat": "" });
    if let Some(smf) = smf {
        body["smfId"] = json!(smf);
    }
    let mut request = SbiRequest::post("/npcf-smpolicycontrol/v1/sm-policies")
        .with_json_body(&body)
        .unwrap();
    request.peer_cert_nf_instance_id = owner.map(str::to_string);
    request.peer_cert_nf_types = owner.map(|_| "SMF".to_string()).into_iter().collect();
    let answer = pcf_sbi_request_handler(request).await;
    assert_eq!(answer.status, 201, "{:?}", answer.http.content);
    let location = answer.http.get_header("Location").expect("Location");
    let id = location.rsplit('/').next().unwrap();
    let pcf = nextgcore_pcfd::context::pcf_self();
    let pcf = pcf.read().unwrap();
    pcf.sess_find_by_sm_policy_id(id).expect("the session").id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard of the process-global PCF context
async fn a_policy_change_reaches_an_smf_that_came_back_elsewhere_4016() {
    let _pcf = nextgcore_pcfd::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    set_sbi_profile_override(SbiProfile::Dev);
    nextgcore_pcfd::test_support::init_context();
    let got = Got::default();
    let (kept, port) = (got.clone(), Arc::new(Mutex::new(0)));
    let at = port.clone();
    let (_peer, addr) = sbi_server_on_free_port(move |request| {
        let port = *at.lock().unwrap();
        serve(request, port, kept.clone())
    })
    .await;
    *port.lock().unwrap() = addr.port();
    let nrf = format!("http://127.0.0.1:{}", addr.port());
    nextgcore_pcfd::test_support::point_nrf_at(nrf).await;

    let old = down_port();
    // Who the create names, and who it proves to be: the proof counts.
    let sessions = [
        (Some(SMF), None, true),
        (Some(OTHER_SMF), Some(SMF), true),
        (None, Some(SMF), true),
        (Some(SMF), Some(OTHER_SMF), false),
        (None, None, false),
    ];
    for (psi, (stated, owner, reached)) in (1..).zip(sessions) {
        let path = format!("/nsmf-callback/v1/{psi}/sm-policy-notify/token");
        let uri = format!("http://127.0.0.1:{}{path}", old.port());
        let session = create(psi, &uri, stated, owner).await;
        assert!(sbi_path::pcf_sbi_send_smpolicycontrol_update_notify(
            session
        ));
        let budget = Duration::from_secs(if reached { 20 } else { 2 });
        let arrived = poll_until(budget, Duration::from_millis(20), || async {
            got.lock().unwrap().pop()
        })
        .await;
        let wanted = reached.then(|| format!("{path}/update"));
        assert_eq!(arrived, wanted, "{stated:?} {owner:?}");
    }
}
