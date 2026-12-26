//! #2931: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDM. The setting is read
//! once in a process, so this is the only test here.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nextgcore_ausfd::{
    ausf_context_init, handle_5g_aka_confirmation, handle_auth_context_delete,
    handle_ue_authentication,
};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::bound_listener;
use nextgcore_sbi::types::NfType;

const SUPI: &str = "imsi-001010000002931";
const SUCI: &str = "suci-0-001-01-12-1-27-ab12";
const UDM: &str = "http://udm-a.invalid:81";
const EVENT: &str = "/nudm-ueau/v1/imsi-001010000002931/auth-events/e1";
const RES_STAR: &str = "0123456789abcdef0123456789abcdef";

/// Requests to an SCP or an NRF, and its next answers. Without one left it is 500.
#[derive(Clone, Default)]
struct Peer {
    got: Arc<Mutex<Vec<SbiRequest>>>,
    answers: Arc<Mutex<Vec<SbiResponse>>>,
}

impl Peer {
    async fn start(&self) -> (SbiServer, String) {
        let (listener, addr) = bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let peer = self.clone();
        server
            .start(move |request: SbiRequest| {
                lock(&peer.got).push(request);
                let mut answers = lock(&peer.answers);
                let answer = match answers.is_empty() {
                    true => SbiResponse::with_status(500),
                    false => answers.remove(0),
                };
                async move { answer }
            })
            .await
            .expect("start");
        (server, format!("http://{addr}"))
    }

    fn answers(&self, answers: Vec<SbiResponse>) {
        *lock(&self.answers) = answers;
        lock(&self.got).clear();
    }

    /// The first `n` requests, once they are there.
    async fn got(&self, n: usize) -> Vec<SbiRequest> {
        while lock(&self.got).len() < n {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        lock(&self.got).clone()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn header<'a>(request: &'a SbiRequest, name: &str) -> Option<&'a str> {
    request.http.get_header(name).map(String::as_str)
}

/// `request` leaves the choice of the UDM to the SCP.
fn assert_delegated(request: &SbiRequest, own_id: &str) {
    let discovery = |name: &str| header(request, &format!("3gpp-Sbi-Discovery-{name}"));
    assert_eq!(discovery("target-nf-type"), Some("UDM"));
    assert_eq!(discovery("service-names"), Some("nudm-ueau"));
    assert_eq!(discovery("requester-nf-type"), Some("AUSF"));
    assert_eq!(discovery("requester-nf-instance-id"), Some(own_id));
    assert_eq!(header(request, "3gpp-Sbi-Target-apiRoot"), None);
    let whom = (discovery("supi"), discovery("routing-indicator"));
    let of_a_suci = request.header.uri.contains(SUCI);
    let expected = if of_a_suci {
        (None, Some("12"))
    } else {
        (Some(SUPI), None)
    };
    assert_eq!(whom, expected);
}

fn from_udm(response: SbiResponse) -> SbiResponse {
    response.with_header("3gpp-Sbi-Target-apiRoot", UDM)
}

fn from_scp(status: u16, cause: &str) -> SbiResponse {
    let problem = serde_json::json!({ "status": status, "cause": cause });
    SbiResponse::with_status(status)
        .with_body(problem.to_string(), "application/problem+json")
        .with_header("Server", "SCP-scp1.5gc.local")
}

fn vector() -> SbiResponse {
    let result = serde_json::json!({
        "authType": "5G_AKA",
        "supi": SUPI,
        "authenticationVector": {
            "avType": "5G_HE_AKA",
            "rand": "00".repeat(16),
            "autn": "00000000000080000000000000000000",
            "xresStar": RES_STAR,
            "kausf": "11".repeat(32),
        },
    });
    from_udm(SbiResponse::ok().with_json_body(&result).unwrap())
}

async fn authenticate() -> SbiResponse {
    authenticate_as(SUPI).await
}

async fn authenticate_as(id: &str) -> SbiResponse {
    let body = serde_json::json!({
        "supiOrSuci": id,
        "servingNetworkName": "5G:mnc001.mcc001.3gppnetwork.org",
    });
    handle_ue_authentication(&SbiRequest::default().with_json_body(&body).unwrap()).await
}

fn cause(response: &SbiResponse) -> String {
    let body = response.http.content.as_deref().expect("a body");
    let body: serde_json::Value = serde_json::from_str(body).expect("JSON");
    body["cause"].as_str().unwrap_or_default().to_string()
}

async fn the_scp_finds_the_udm() {
    let (scp, nrf) = (Peer::default(), Peer::default());
    let (_scp_server, scp_uri) = scp.start().await;
    let (_nrf_server, nrf_uri) = nrf.start().await;
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var("NEXTGCORE_SBI_SCP", scp_uri);
    std::env::set_var("NEXTGCORE_SBI_SCP_DISCOVERY", "scp");
    // Of the discovery by the NF itself: nothing here is used.
    std::env::set_var("UDM_SBI_ADDR", "udm-of-the-environment.invalid");
    nextgcore_sbi::context::global_context()
        .set_nrf_uri(nrf_uri)
        .await;
    let own_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Ausf);
    ausf_context_init(8);

    // The vector, the result, and its removal at the UDM that has it. That one is gone, so
    // the removal then goes to any.
    scp.answers(vec![
        vector(),
        from_udm(SbiResponse::with_status(201).with_header("Location", format!("{UDM}{EVENT}"))),
        from_scp(504, "TARGET_NF_NOT_REACHABLE"),
        from_udm(SbiResponse::with_status(204)),
    ]);
    let started = authenticate().await;
    assert_eq!(started.status, 201, "{:?}", started.http.content);
    let location = started.http.get_header("Location").expect("Location");
    let ctx_id = location.rsplit('/').next().unwrap().to_string();
    let confirmation = serde_json::json!({ "resStar": RES_STAR });
    let confirmation = SbiRequest::default().with_json_body(&confirmation).unwrap();
    let confirmed = handle_5g_aka_confirmation(&ctx_id, &confirmation).await;
    assert_eq!(confirmed.status, 200, "{:?}", confirmed.http.content);
    scp.got(2).await;
    let deleted = handle_auth_context_delete(&ctx_id, &SbiRequest::default()).await;
    assert_eq!(deleted.status, 204);
    let got = scp.got(4).await;
    let called: Vec<_> = got
        .iter()
        .map(|r| (r.header.method.as_str(), r.header.uri.as_str()))
        .collect();
    let of_supi = format!("/nudm-ueau/v1/{SUPI}");
    let vector_uri = format!("{of_supi}/security-information/generate-auth-data");
    let events_uri = format!("{of_supi}/auth-events");
    assert_eq!(
        called,
        [
            ("POST", vector_uri.as_str()),
            ("POST", events_uri.as_str()),
            ("PUT", EVENT),
            ("PUT", EVENT),
        ]
    );
    for request in [&got[0], &got[1], &got[3]] {
        assert_delegated(request, own_id);
    }
    assert_eq!(header(&got[2], "3gpp-Sbi-Target-apiRoot"), Some(UDM));
    assert_eq!(
        header(&got[2], "3gpp-Sbi-Discovery-target-nf-type"),
        None,
        "the result is at one UDM"
    );

    // The SCP finds a UDM by the Routing Indicator of a SUCI (#3511).
    scp.answers(vec![vector()]);
    assert_eq!(authenticate_as(SUCI).await.status, 201);
    assert_delegated(&scp.got(1).await[0], own_id);

    // What the SCP says of the way to a UDM is no refusal of the subscriber.
    for (answer, status, why) in [
        (
            from_scp(400, "NF_DISCOVERY_FAILURE"),
            504,
            "UPSTREAM_SERVER_ERROR",
        ),
        (
            from_scp(404, "USER_NOT_FOUND"),
            504,
            "UPSTREAM_SERVER_ERROR",
        ),
        (
            from_scp(403, "ACCESS_TOKEN_DENIED"),
            504,
            "UPSTREAM_SERVER_ERROR",
        ),
        (
            from_udm(
                SbiResponse::with_status(404)
                    .with_body(r#"{"cause":"USER_NOT_FOUND"}"#, "application/problem+json"),
            ),
            404,
            "USER_NOT_FOUND",
        ),
    ] {
        scp.answers(vec![answer]);
        let refused = authenticate().await;
        assert_eq!((refused.status, cause(&refused).as_str()), (status, why));
        assert_delegated(&scp.got(1).await[0], own_id);
    }
    assert!(lock(&nrf.got).is_empty(), "the AUSF discovers no UDM");
}

#[tokio::test]
async fn the_scp_finds_the_udm_2931() {
    let test = Box::pin(the_scp_finds_the_udm());
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("no hang");
}
