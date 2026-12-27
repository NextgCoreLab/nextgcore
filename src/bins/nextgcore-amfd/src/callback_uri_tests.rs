//! #3265: the callback URI of a consumer. Its scheme decides on TLS, and under the production
//! profile a subscription with an `http` one is refused.

use super::*;
use nextgcore_sbi::test_support::{run_in_production, FirstOctet};

/// A sender takes a [`CallbackUri`] and nothing else, so this holds for each of them.
#[tokio::test]
async fn the_scheme_of_the_callback_uri_decides_on_tls_3265() {
    nextgcore_sbi::test_support::use_dev_profile();
    for (scheme, tls) in [("https", true), ("http", false)] {
        let consumer = FirstOctet::listen().await;
        let to = CallbackUri::new(&consumer.uri(scheme)).expect("a callback URI");
        let kind = nextgcore_sbi::callback::Callback::NAMF_EVENT_EXPOSURE;
        let answer = notify_client(&to)
            .notify_json(kind, to.path(), &json!({}))
            .await;
        assert!(answer.is_err(), "the consumer hangs up");
        assert_eq!(consumer.was_tls().await, tls, "{scheme}");
    }
}

#[test]
fn a_callback_uri_in_clear_is_refused_in_production_3265() {
    run_in_production("namf_server::callback_uri_tests::in_production_3265");
    run_in_production(
        "deferred_location::tests::a_location_in_clear_is_refused_in_production_3265",
    );
}

#[tokio::test]
#[ignore = "a_callback_uri_in_clear_is_refused_in_production_3265 runs it"]
async fn in_production_3265() {
    const CONSUMER: &str = "aaaaaaaa-3265-4000-8000-0000000000a1";
    crate::context::amf_context_init(64, 1024, 4096);
    let supi = "imsi-001010000003265";
    let ctx = amf_self();
    {
        let ctx = ctx.read().unwrap();
        let ran_ue = ctx.ran_ue_add(903_265, 1).expect("a RAN UE");
        let mut ue = ctx.amf_ue_add(ran_ue.id).expect("a UE");
        ue.supi = Some(supi.to_string());
        ctx.amf_ue_publish(&ue, 1, 903_265);
    }
    let send = |request: SbiRequest| async {
        let mut request = request;
        request.oauth2_subject = Some(CONSUMER.to_string());
        let answer = namf_request_handler(request).await;
        let content = answer.http.content.clone().unwrap_or_default();
        (answer.status, content)
    };
    let events = json!({ "subscription": {
        "eventList": [{ "type": "REGISTRATION_STATE_REPORT" }],
        "eventNotifyUri": "https://nf/a", "subsChangeNotifyUri": "https://nf/b",
        "notifyCorrelationId": "c", "nfId": CONSUMER, "anyUE": true,
    }});
    let n1n2 = json!({
        "n1MessageClass": "LPP", "n1NotifyCallbackUri": "https://nf/n1",
        "n2InformationClass": "NRPPa", "n2NotifyCallbackUri": "https://nf/n2",
        "nfId": CONSUMER,
    });
    let of_the_ue = format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages/subscriptions");
    let non_ue = json!({ "n2InformationClass": "PWS", "n2NotifyCallbackUri": "https://nf/n2" });
    let status = json!({ "amfStatusUri": "https://nf/s" });
    let events_at = "/namf-evts/v1/subscriptions";
    let non_ue_at = "/namf-comm/v1/non-ue-n2-messages/subscriptions";
    for (path, body, members) in [
        (
            events_at,
            &events,
            &[
                "/subscription/eventNotifyUri",
                "/subscription/subsChangeNotifyUri",
            ][..],
        ),
        (
            &of_the_ue,
            &n1n2,
            &["/n1NotifyCallbackUri", "/n2NotifyCallbackUri"],
        ),
        (non_ue_at, &non_ue, &["/n2NotifyCallbackUri"]),
        ("/namf-comm/v1/subscriptions", &status, &["/amfStatusUri"]),
    ] {
        let post = |body: &Value| send(SbiRequest::post(path).with_json_body(body).unwrap());
        let (status, content) = post(body).await;
        assert_eq!(status, 201, "{path}: {content}");
        for member in members {
            let mut body = body.clone();
            *body.pointer_mut(member).unwrap() = json!("http://nf/cb");
            let (status, content) = post(&body).await;
            assert_eq!(status, 400, "{path} {member}: {content}");
            assert!(content.contains("https"), "{content}");
        }
    }

    let (_, content) = send(SbiRequest::post(events_at).with_json_body(&events).unwrap()).await;
    let made: Value = serde_json::from_str(&content).unwrap();
    let made = format!("{events_at}/{}", made["subscriptionId"].as_str().unwrap());
    for (uri, status) in [("http://nf/c", 400), ("https://nf/c", 200)] {
        let patch = json!([{
            "op": "replace", "path": "/subscription/eventNotifyUri", "value": uri,
        }]);
        let patch =
            SbiRequest::patch(&made).with_body(patch.to_string(), "application/json-patch+json");
        let (answer, content) = send(patch).await;
        assert_eq!(answer, status, "{uri}: {content}");
    }

    assert!(mbs_notify_uri(&json!("https://nf/m")).is_ok());
    assert_eq!(
        mbs_notify_uri(&json!("http://nf/m")).unwrap_err().status,
        400
    );
    assert_eq!(mbs_notify_uri(&json!(7)).unwrap_err().status, 400);
}
