//! #3569: a failure of the UDR is not answered as an overload of the UDM.

use super::*;

const SUPI: &str = "imsi-001010000035691";

/// A UDR, or an AMF, that gives every request the answer `status` with `body`.
async fn failing_udr(status: u16, body: &'static str) -> (SbiServer, String) {
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let answer = move |_| async move {
        SbiResponse::with_status(status).with_body(body, "application/json")
    };
    server.start(answer).await.expect("it listens");
    (server, format!("http://{addr}"))
}

/// The requests to the UDM that need the UDR.
fn requests() -> Vec<(&'static str, String, Value)> {
    let sdm = |rest: &str| ("GET", format!("/nudm-sdm/v2/{SUPI}{rest}"), Value::Null);
    let pp = |method, rest: &str, body| (method, format!("/nudm-pp/v1/{SUPI}{rest}"), body);
    let uecm = format!("/nudm-uecm/v1/{SUPI}/registrations");
    vec![
        sdm("/id-translation-result"),
        sdm("/am-data"),
        sdm("?dataset-names=AM"),
        sdm("/trace-data"),
        sdm("/lcs-privacy-data"),
        sdm("/uc-data"),
        sdm("/smf-select-data"),
        sdm("/sm-data"),
        sdm("/nssai"),
        sdm("/ue-context-in-amf-data"),
        pp("GET", "/pp-data", Value::Null),
        pp(
            "PATCH",
            "/pp-data",
            json!({"communicationCharacteristics": {}}),
        ),
        pp("PUT", "/pp-data-store/af-1", json!({})),
        pp("GET", "/pp-data-store/af-1", Value::Null),
        pp("DELETE", "/pp-data-store/af-1", Value::Null),
        ("GET", format!("{uecm}/amf-3gpp-access"), Value::Null),
        ("GET", format!("{uecm}/smf-registrations"), Value::Null),
        (
            "POST",
            format!("/nudm-ueau/v1/{SUPI}/security-information/generate-auth-data"),
            json!({"servingNetworkName": "5G:mnc001.mcc001.3gppnetwork.org", "ausfInstanceId": "ausf-1"}),
        ),
    ]
}

async fn told(udm: &str, (method, path, body): (&str, String, Value)) -> (u16, String) {
    let (status, body) = on_udm(udm, method, &path, body).await;
    (status, body["cause"].as_str().unwrap_or("").to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_failure_of_the_udr_is_told_as_one_3569() {
    let _locks = setup("http://127.0.0.1:1").await;
    let (_udm, udm) = udm_server().await;
    for (answered, status, cause) in [
        (None, 504, "TARGET_NF_NOT_REACHABLE"),
        (Some(503), 502, "INBOUND_SERVER_ERROR"),
        (Some(429), 502, "INBOUND_SERVER_ERROR"),
        (Some(403), 500, "SYSTEM_FAILURE"),
    ] {
        let udr = match answered {
            Some(answered) => {
                let (server, base) = failing_udr(answered, "{}").await;
                std::env::set_var("UDR_SBI_PORT", base.rsplit(':').next().expect("port"));
                Some(server)
            }
            None => None,
        };
        for request in requests() {
            let what = format!("{answered:?}: {} {}", request.0, request.1);
            let wanted = (status, cause.to_string());
            assert_eq!(told(&udm, request).await, wanted, "{what}");
        }
        // The subscription at the UDR that an SDM subscription needs.
        set_notify_base(Some("http://127.0.0.1:9".to_string()));
        let refused = subscribe_to(SUPI, "am-data").await;
        assert_eq!(refused.status, status, "{answered:?}: SDM subscription");
        wait_idle().await;
        drop(udr);
    }
}

/// An answer of the UDR that has no meaning is not one for the consumer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn an_unreadable_answer_of_the_udr_is_a_system_failure_3569() {
    let (_udr, base) = failing_udr(200, "no JSON").await;
    let _locks = setup(&base).await;
    let (_udm, udm) = udm_server().await;
    let readers = [
        "/id-translation-result",
        "?dataset-names=AM",
        "/sm-data",
        "/ue-context-in-amf-data",
        "/registrations/smf-registrations",
    ];
    for (method, path, body) in requests() {
        if readers.iter().any(|reader| path.ends_with(reader)) {
            let wanted = (500, "SYSTEM_FAILURE".to_string());
            let answer = told(&udm, (method, path.clone(), body)).await;
            assert_eq!(answer, wanted, "{path}");
        }
    }
}

/// 400 and 404 are about the request, and stay as they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_refusal_of_a_read_is_passed_on_3569() {
    for status in [400, 404] {
        let (_udr, base) = failing_udr(status, "{}").await;
        let _locks = setup(&base).await;
        let (_udm, udm) = udm_server().await;
        for data in ["am-data", "smf-select-data", "sm-data", "nssai"] {
            let read = ("GET", format!("/nudm-sdm/v2/{SUPI}/{data}"), Value::Null);
            assert_eq!(told(&udm, read).await.0, status, "{data}");
        }
    }
}

/// The AMF that is asked for `Nudm_MT` can fail the UDM as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_failure_of_the_amf_is_told_as_one_3569() {
    let (_udr, base) = failing_udr(200, r#"{"amfInstanceId": "amf-3569"}"#).await;
    let _locks = setup(&base).await;
    let (_udm, udm) = udm_server().await;
    std::env::set_var("AMF_SBI_ADDR", "127.0.0.1");
    for (answered, status, cause) in [
        (None, 504, "TARGET_NF_NOT_REACHABLE"),
        (Some(503), 502, "INBOUND_SERVER_ERROR"),
        (Some(403), 500, "SYSTEM_FAILURE"),
    ] {
        let mut port = "1".to_string();
        let mut amf = None;
        if let Some(answered) = answered {
            let (server, base) = failing_udr(answered, "{}").await;
            port = base.rsplit(':').next().expect("port").to_string();
            amf = Some(server);
        }
        std::env::set_var("AMF_SBI_PORT", port);
        let path = format!("/nudm-mt/v1/{SUPI}?fields=tadsInfo");
        let answer = told(&udm, ("GET", path, Value::Null)).await;
        assert_eq!(answer, (status, cause.to_string()), "{answered:?}");
        drop(amf);
    }
    std::env::remove_var("AMF_SBI_ADDR");
    std::env::remove_var("AMF_SBI_PORT");
}
