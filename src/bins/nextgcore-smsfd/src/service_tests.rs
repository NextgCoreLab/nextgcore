use super::*;
use crate::stand_in::{StandIn, SUBSCRIBE};
use nextgcore_sbi::message::SbiPart;
use serde_json::json;

const SUPI: &str = "imsi-999700000000001";
const AMF: &str = "4d5f0000-0000-4000-8000-00000000a3f1";
const OTHER_AMF: &str = "4d5f0000-0000-4000-8000-00000000a3f2";

fn uri(rest: &str) -> String {
    format!("/nsmsf-sms/v2/ue-contexts/{SUPI}{rest}")
}

fn by(mut request: SbiRequest, nf_type: &str, id: &str) -> SbiRequest {
    request.peer_cert_nf_instance_id = Some(id.to_string());
    request.peer_cert_nf_types = vec![nf_type.to_string()];
    request
}

fn context() -> Value {
    json!({"supi": SUPI, "amfId": AMF, "accessType": "3GPP_ACCESS", "gpsi": "msisdn-491700000001"})
}

fn put(body: &Value) -> SbiRequest {
    let request = SbiRequest::put(uri("")).with_json_body(body).unwrap();
    by(request, "AMF", AMF)
}

fn record() -> Value {
    json!({"smsRecordId": "r1", "smsPayload": {"contentId": "sms"}})
}

fn part(id: &str, media_type: &str, data: &'static [u8]) -> SbiPart {
    SbiPart::with_content(id, media_type, Bytes::from_static(data))
}

fn sendsms(body: &Value, parts: Vec<SbiPart>) -> SbiRequest {
    let mut request = SbiRequest::post(uri("/sendsms"))
        .with_json_body(body)
        .unwrap();
    request.http.parts = parts;
    by(request, "AMF", AMF)
}

const CP_ACK: &[u8] = &[0x89, 0x04];

fn sms_part() -> Vec<SbiPart> {
    vec![part("sms", CONTENT_SMS, CP_ACK)]
}

/// The status and the cause of the answer, under the production rules for the caller.
async fn asked(request: SbiRequest) -> (u16, String) {
    let peer = StandIn::start().await;
    asked_of(&peer.smsf(None).await, request).await
}

async fn asked_of(smsf: &Arc<Smsf>, request: SbiRequest) -> (u16, String) {
    let response = match answer(smsf, &request, true).await {
        Ok(response) => response,
        Err(refused) => *refused,
    };
    let text = response.http.content.clone().unwrap_or_default();
    let names = text.contains("99970") || text.contains("49170");
    assert!(response.status < 400 || !names, "{text}");
    let problem: Value = serde_json::from_str(&text).unwrap_or_default();
    let cause = problem["cause"].as_str().unwrap_or_default().to_string();
    (response.status, cause)
}

fn is(status: u16, cause: &str) -> (u16, String) {
    (status, cause.to_string())
}

#[tokio::test]
async fn an_operation_that_is_not_there_answers_501() {
    let none = is(501, "NOT_IMPLEMENTED");
    for request in [
        SbiRequest::patch(uri("")),
        SbiRequest::post(uri("/send-mt-sms")),
    ] {
        assert_eq!(asked(by(request, "AMF", AMF)).await, none);
    }
    let mut body = context();
    body["accessType"] = json!("NON_3GPP_ACCESS");
    assert_eq!(asked(put(&body)).await, none);
    let mut body = record();
    body["accessType"] = json!("NON_3GPP_ACCESS");
    assert_eq!(asked(sendsms(&body, sms_part())).await, none);
}

#[tokio::test]
async fn an_uplink_message_is_accepted_for_a_context_with_its_record() {
    let peer = StandIn::start().await;
    let smsf = peer.smsf(None).await;
    let uplink = || sendsms(&record(), sms_part());
    assert_eq!(
        asked_of(&smsf, uplink()).await,
        is(404, "CONTEXT_NOT_FOUND")
    );
    assert_eq!(asked_of(&smsf, put(&context())).await.0, 201);
    let response = answer(&smsf, &uplink(), true).await.expect("taken");
    assert_eq!(response.status, 200);
    let body: Value = serde_json::from_str(&response.http.content.unwrap()).unwrap();
    let wanted = json!({"smsRecordId": "r1", "deliveryStatus": "SMS_DELIVERY_SMSF_ACCEPTED"});
    assert_eq!(body, wanted);
    let other = by(uplink(), "AMF", OTHER_AMF);
    assert_eq!(asked_of(&smsf, other).await, is(404, "CONTEXT_NOT_FOUND"));
}

#[tokio::test]
async fn the_resources_and_methods_are_those_of_ts_29_540() {
    let unknown = is(404, "RESOURCE_URI_NOT_FOUND");
    for path in [
        "/nsmsf-sms/v2/ue-contexts".to_string(),
        format!("/nsmsf-sms/v1/ue-contexts/{SUPI}"),
        format!("/nsmsf-sms/v2/ue-contexts/{SUPI}/other"),
        "/".to_string(),
    ] {
        let request = by(SbiRequest::put(path), "AMF", AMF);
        assert_eq!(asked(request).await, unknown);
    }
    let smsf = StandIn::start().await.smsf(None).await;
    for (request, allowed) in [
        (SbiRequest::get(uri("")), "PUT, PATCH, DELETE"),
        (SbiRequest::put(uri("/sendsms")), "POST"),
        (SbiRequest::get(uri("/send-mt-sms")), "POST"),
    ] {
        let refused = answer(&smsf, &request, true).await;
        let refused = refused.expect_err("refused");
        assert_eq!(refused.status, 405);
        assert_eq!(refused.http.get_header("Allow").unwrap(), allowed);
    }
}

#[tokio::test]
async fn the_path_must_have_a_supi() {
    for bad in [
        "imsi-1234",
        "imsi-12345x",
        "msisdn-491700000001",
        "nai-",
        "x",
    ] {
        let path = format!("/nsmsf-sms/v2/ue-contexts/{bad}");
        let request = by(SbiRequest::delete(path), "AMF", AMF);
        assert_eq!(asked(request).await, is(404, "USER_NOT_FOUND"), "{bad}");
    }
    let (_, supi) = route("DELETE", "/nsmsf-sms/v2/ue-contexts/nai-u%40example.org").unwrap();
    assert_eq!(supi, "nai-u@example.org");
}

#[tokio::test]
async fn an_activation_has_its_mandatory_members() {
    for name in ["supi", "amfId", "accessType"] {
        let mut body = context();
        body.as_object_mut().unwrap().remove(name);
        assert_eq!(asked(put(&body)).await, is(400, MISSING), "{name}");
        body[name] = json!(7);
        assert_eq!(asked(put(&body)).await, is(400, INCORRECT), "{name}");
    }
    for (name, value) in [("supi", "imsi-999700000000002"), ("accessType", "WLAN")] {
        let mut body = context();
        body[name] = json!(value);
        assert_eq!(asked(put(&body)).await, is(400, INCORRECT), "{name}");
    }
    let no_object = put(&json!([]));
    assert_eq!(asked(no_object).await, is(400, "INVALID_MSG_FORMAT"));
    let empty = by(SbiRequest::put(uri("")), "AMF", AMF);
    assert_eq!(asked(empty).await, is(400, "INVALID_MSG_FORMAT"));
}

#[tokio::test]
async fn an_optional_member_of_an_activation_must_be_right() {
    for (name, value) in [
        ("gpsi", json!("msisdn-12x45")),
        ("gpsi", json!(5)),
        ("additionalAccessType", json!("3GPP_ACCESS")),
        ("additionalAccessType", json!("WLAN")),
        ("additionalRatType", json!("WLAN")),
        ("ratType", json!(1)),
        ("guamis", json!([])),
        ("guamis", json!(["x"])),
    ] {
        let mut body = context();
        body[name] = value.clone();
        let answer = asked(put(&body)).await;
        assert_eq!(answer, is(400, OPTIONAL_INCORRECT), "{name} {value}");
    }
}

#[tokio::test]
async fn an_uplink_message_has_its_record_and_its_part() {
    for name in ["smsRecordId", "smsPayload"] {
        let mut body = record();
        body.as_object_mut().unwrap().remove(name);
        assert_eq!(asked(sendsms(&body, sms_part())).await, is(400, MISSING));
        body[name] = json!(7);
        assert_eq!(asked(sendsms(&body, sms_part())).await, is(400, INCORRECT));
    }
    for parts in [vec![], vec![part("other", CONTENT_SMS, CP_ACK)]] {
        let request = sendsms(&record(), parts);
        assert_eq!(asked(request).await, is(400, "SMS_PAYLOAD_MISSING"));
    }
    for wrong in [
        part("sms", CONTENT_SMS, &[]),
        part("sms", CONTENT_SMS, &[0x89]),
        part("sms", "application/vnd.3gpp.5gnas", CP_ACK),
    ] {
        let request = sendsms(&record(), vec![wrong]);
        assert_eq!(asked(request).await, is(400, "SMS_PAYLOAD_ERROR"));
    }
}

#[test]
fn an_uplink_message_is_read_with_its_octets() {
    let mut body = record();
    body["accessType"] = json!("3GPP_ACCESS");
    body["gpsi"] = json!("msisdn-491700000001");
    let parts = vec![
        part("other", CONTENT_SMS, &[1, 2, 3]),
        part("<sms>", "Application/vnd.3gpp.sms; x=y", CP_ACK),
    ];
    let request = sendsms(&body, parts);
    let sms = uplink_sms(SUPI.to_string(), &request).expect("read");
    assert_eq!(sms.message.as_ref(), CP_ACK);
    assert_eq!((sms.record_id.as_str(), sms.supi.as_str()), ("r1", SUPI));
    assert_eq!(sms.access, Some(Access::ThreeGpp));
    assert_eq!(sms.gpsi.as_deref(), Some("msisdn-491700000001"));
}

#[tokio::test]
async fn only_an_amf_is_served_and_an_activation_only_for_itself() {
    let delete = by(SbiRequest::delete(uri("")), "AMF", AMF);
    for request in [put(&context()), sendsms(&record(), sms_part()), delete] {
        assert_eq!(asked(by(request.clone(), "SMF", AMF)).await.0, 403);
        let mut nobody = request;
        nobody.peer_cert_nf_instance_id = None;
        nobody.peer_cert_nf_types = vec![];
        assert_eq!(asked(nobody).await.0, 403);
    }
    let other = by(put(&context()), "AMF", OTHER_AMF);
    assert_eq!(asked(other).await.0, 403);
    // The dev profile has callers that prove nothing.
    let peer = StandIn::start().await;
    let smsf = peer.smsf(None).await;
    let mut nobody = put(&context());
    nobody.peer_cert_nf_instance_id = None;
    nobody.peer_cert_nf_types = vec![];
    let served = answer(&smsf, &nobody, false).await.expect("served");
    assert_eq!(served.status, 201);
    let other = by(put(&context()), "AMF", OTHER_AMF);
    let refused = answer(&smsf, &other, false).await.expect_err("refused");
    assert_eq!(refused.status, 403);
}

/// TS 29.540 §6.1.3.3.3.
#[tokio::test]
async fn a_context_is_created_replaced_and_deleted() {
    let peer = StandIn::start().await;
    let smsf = peer.smsf(None).await;
    let created = answer(&smsf, &put(&context()), true).await.expect("made");
    assert_eq!(created.status, 201);
    let location = created.http.get_header("Location").expect("Location");
    assert_eq!(*location, format!("http://smsf.example:7777{}", uri("")));
    let body: Value = serde_json::from_str(created.http.content.as_deref().unwrap()).unwrap();
    assert_eq!(body, context());
    let old = created.http.get_header("ETag").expect("ETag").clone();

    let replaced = answer(&smsf, &put(&context()), true).await.expect("taken");
    assert_eq!((replaced.status, &replaced.http.content), (204, &None));
    let new = replaced.http.get_header("ETag").expect("ETag").clone();

    let delete = |tag: &str, sent: &str| {
        let request = SbiRequest::delete(uri("")).with_header("If-Match", tag);
        by(request.with_header(SENDER_TIMESTAMP, sent), "AMF", AMF)
    };
    let now = nextgcore_sbi::datetime::now_origination_timestamp();
    assert_eq!(asked_of(&smsf, delete(&old, &now)).await.0, 412);
    let other = by(delete(&new, &now), "AMF", OTHER_AMF);
    assert_eq!(asked_of(&smsf, other).await, is(404, "CONTEXT_NOT_FOUND"));
    assert_eq!(asked_of(&smsf, delete(&new, &now)).await.0, 204);
    let none = asked_of(&smsf, delete(&new, &now)).await;
    assert_eq!(none, is(404, "CONTEXT_NOT_FOUND"));
    // The time of the sender is read from the request.
    let late = put(&context()).with_header(SENDER_TIMESTAMP, "Sun, 06 Nov 1994 08:49:37.123 GMT");
    assert_eq!(asked_of(&smsf, late).await, is(504, "TIMED_OUT_REQUEST"));
}

#[tokio::test]
async fn a_refusal_of_the_udm_has_its_cause() {
    let peer = StandIn::start().await;
    let smsf = peer.smsf(None).await;
    peer.answers(SUBSCRIBE, 500, "X");
    let down = asked_of(&smsf, put(&context())).await;
    assert_eq!(down, is(503, "SERVICE_UNAVAILABLE"));
    peer.answers(crate::stand_in::REGISTER, 404, "USER_NOT_FOUND");
    let unknown = asked_of(&smsf, put(&context())).await;
    assert_eq!(unknown, is(404, "USER_NOT_FOUND"));
    peer.is_good_again();
    peer.has(json!({}));
    let not_allowed = asked_of(&smsf, put(&context())).await;
    assert_eq!(not_allowed, is(403, "SERVICE_NOT_ALLOWED"));
}

/// Nudm_SDM_Notification (TS 29.503 §5.2.2.5.2).
#[tokio::test]
async fn a_notification_is_taken_with_its_token_only() {
    let peer = StandIn::start().await;
    let smsf = peer.smsf(None).await;
    assert_eq!(asked_of(&smsf, put(&context())).await.0, 201);
    let made = smsf.store.get(SUPI).and_then(|ue| ue.subscription);
    let made = made.expect("a subscription");
    let notify = |token: &str, body: Value| {
        let path = callback::uri("", About::Data, &made.reference, token);
        SbiRequest::post(path).with_json_body(&body).unwrap()
    };
    let changed = json!({"notifyItems": [{"resourceId": "x", "changes": []}]});
    peer.has(json!({"moSmsSubscribed": true, "moSmsBarringAll": true}));
    let wrong = asked_of(&smsf, notify("0", changed.clone())).await;
    assert_eq!(wrong, is(404, "CONTEXT_NOT_FOUND"));
    let empty = asked_of(&smsf, notify(&made.token, json!({}))).await;
    assert_eq!(empty, is(400, MISSING));
    let barred = || smsf.store.get(SUPI).unwrap().management.mo_barred;
    assert!(!barred());
    let good = notify(&made.token, changed);
    assert_eq!(asked_of(&smsf, good.clone()).await.0, 204);
    assert!(barred());
    peer.answers(crate::stand_in::MANAGEMENT, 503, "X");
    assert_eq!(asked_of(&smsf, good.clone()).await.0, 503);
    let mut get = good;
    get.header.method = "GET".to_string();
    assert_eq!(asked_of(&smsf, get).await.0, 405);
}

/// TS 33.501 §13.4.1: without an access token a UDM with its certificate, and nobody else.
#[tokio::test]
async fn a_notification_needs_no_access_token_from_a_udm() {
    use nextgcore_sbi::callback_auth::{admits_without_bearer_from, VerifiedPeer};
    let peer = StandIn::start().await;
    let smsf = peer.smsf(None).await;
    assert_eq!(asked_of(&smsf, put(&context())).await.0, 201);
    let made = smsf.store.get(SUPI).and_then(|ue| ue.subscription);
    let made = made.expect("a subscription");
    let exemptions = callback::exemptions(&smsf);
    let admits = async |nf_type: &str, token: &str| {
        let path = callback::uri("", About::Data, &made.reference, token);
        let peer = VerifiedPeer {
            nf_instance_id: AMF.to_string(),
            nf_types: vec![nf_type.to_string()],
        };
        admits_without_bearer_from(&exemptions, "POST", &path, Some(&peer)).await
    };
    assert!(admits("UDM", &made.token).await);
    assert!(!admits("AMF", &made.token).await);
    assert!(!admits("UDM", "0").await);
}
