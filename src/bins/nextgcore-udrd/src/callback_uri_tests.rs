//! #3666: the callback URI of a consumer. Its scheme decides on TLS, and under the production
//! profile a subscription with an `http` one is refused.

use super::*;
use nextgcore_sbi::test_support::{run_in_production, the_scheme_decides_on_tls, use_dev_profile};
use serde_json::json;

#[tokio::test]
async fn the_scheme_of_the_callback_uri_decides_on_tls_3666() {
    the_scheme_decides_on_tls(|uri| async move {
        let kind = nextgcore_sbi::callback::Callback::NUDR_POLICY_DATA;
        let sent = data_store::deliver_notification(kind, &uri, &json!({})).await;
        assert!(sent.is_err(), "the consumer hangs up");
    })
    .await;
}

/// The six collections of subscriptions.
const COLLECTIONS: [&str; 6] = [
    "/nudr-group-id-map/v1/nf-group-ids/subscriptions",
    "/nudr-dr/v2/policy-data/subs-to-notify",
    "/nudr-dr/v2/subscription-data/subs-to-notify",
    "/nudr-dr/v2/exposure-data/subs-to-notify",
    "/nudr-dr/v2/application-data/influenceData/subs-to-notify",
    "/nudr-dr/v2/application-data/subs-to-notify",
];

async fn ask(method: &str, uri: &str, body: serde_json::Value) -> SbiResponse {
    let mut request = SbiRequest::post(uri).with_body(body.to_string(), "application/json");
    request.header.method = method.to_string();
    request.oauth2_subject = Some("aaaaaaaa-3666-4000-8000-000000000004".to_string());
    udr_sbi_request_handler(request).await
}

/// Subscribe, replace and modify, with `https` and with `http`.
async fn http_is_refused(refused: bool) {
    let in_clear = |answer: SbiResponse| {
        let text = answer.http.content.unwrap_or_default();
        answer.status == 400 && text.contains("not an https URI")
    };
    for collection in COLLECTIONS {
        let body = |scheme: &str| {
            let uri = format!("{scheme}://nf.example/cb");
            json!({
                "callbackReference": uri,
                "notificationUri": uri,
                "monitoredResourceUris": ["/nudr-dr/v2/policy-data"],
                "dnns": ["internet"],
            })
        };
        let http = ask("POST", collection, body("http")).await;
        assert_eq!(in_clear(http), refused, "{collection}");
        let created = ask("POST", collection, body("https")).await;
        assert_eq!(created.status, 201, "{collection}");
        let location = created.http.get_header("Location").expect("Location");
        let resource = &location[location.find("/nudr").expect("a path")..];
        let (method, change) = match collection.contains("subscription-data") {
            false => ("PUT", body("http")),
            true => (
                "PATCH",
                json!([{ "op": "replace", "path": "/callbackReference", "value": "http://nf/cb" }]),
            ),
        };
        let changed = ask(method, resource, change).await;
        assert_eq!(in_clear(changed), refused, "{method} {collection}");
        let https = ask("DELETE", resource, json!({})).await;
        assert_eq!(https.status, 204, "{collection}");
    }
}

#[tokio::test]
async fn a_callback_uri_in_clear_is_admitted_in_dev_3666() {
    use_dev_profile();
    http_is_refused(false).await;
}

#[test]
fn a_callback_uri_in_clear_is_refused_in_production_3666() {
    run_in_production("callback_uri_tests::in_production_3666");
}

#[tokio::test]
#[ignore = "a_callback_uri_in_clear_is_refused_in_production_3666 runs it"]
async fn in_production_3666() {
    http_is_refused(true).await;
}
