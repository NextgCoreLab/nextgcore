use super::*;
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
    let response = match answer(&request, true).await {
        Ok(response) => response,
        Err(refused) => *refused,
    };
    let text = response.http.content.clone().unwrap_or_default();
    assert!(!text.contains("99970") && !text.contains("49170"), "{text}");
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
    assert_eq!(asked(put(&context())).await, none);
    assert_eq!(asked(sendsms(&record(), sms_part())).await, none);
    for request in [
        SbiRequest::delete(uri("")),
        SbiRequest::patch(uri("")),
        SbiRequest::post(uri("/send-mt-sms")),
    ] {
        assert_eq!(asked(by(request, "AMF", AMF)).await, none);
    }
    let mut body = context();
    body["accessType"] = json!("NON_3GPP_ACCESS");
    assert_eq!(asked(put(&body)).await, none);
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
    for (request, allowed) in [
        (SbiRequest::get(uri("")), "PUT, PATCH, DELETE"),
        (SbiRequest::put(uri("/sendsms")), "POST"),
        (SbiRequest::get(uri("/send-mt-sms")), "POST"),
    ] {
        let refused = answer(&request, true).await.expect_err("refused");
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
    for request in [put(&context()), sendsms(&record(), sms_part())] {
        assert_eq!(asked(by(request.clone(), "SMF", AMF)).await.0, 403);
        let mut nobody = request;
        nobody.peer_cert_nf_instance_id = None;
        nobody.peer_cert_nf_types = vec![];
        assert_eq!(asked(nobody).await.0, 403);
    }
    let other = by(put(&context()), "AMF", OTHER_AMF);
    assert_eq!(asked(other).await.0, 403);
    // The dev profile has callers that prove nothing.
    let mut nobody = put(&context());
    nobody.peer_cert_nf_instance_id = None;
    nobody.peer_cert_nf_types = vec![];
    assert_eq!(answer(&nobody, false).await.expect("served").status, 501);
    let other = by(put(&context()), "AMF", OTHER_AMF);
    assert_eq!(
        answer(&other, false).await.expect_err("refused").status,
        403
    );
}
