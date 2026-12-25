//! Who sees an NF and gets a token for it, at the handlers.

use super::*;
use serde_json::{json, Value};

/// Store `profile` as a registered NF.
fn stored(id: &str, nf_type: &str, extra: Value) {
    let mut profile = json!({
        "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
        "ipv4Addresses": ["192.0.2.1"],
    });
    json_merge_patch(&mut profile, &extra);
    let profile = NfProfile::from_json(&profile).expect("a valid profile");
    nf_manager().register(profile).expect("registered");
}

fn gone(ids: &[&str]) {
    for id in ids {
        let _ = nf_manager().deregister(id);
    }
}

fn get(path: &str, caller: Option<&str>, params: &[(&str, String)]) -> SbiRequest {
    let mut request = SbiRequest::get(path);
    for (name, value) in params {
        request.http.set_param(*name, value.clone());
    }
    request.peer_cert_nf_instance_id = caller.map(String::from);
    request
}

async fn search(caller: Option<&str>, params: &[(&str, String)]) -> Value {
    let request = get("/nnrf-disc/v1/nf-instances", caller, params);
    let response = handle_nf_discover(&request).await;
    assert_eq!(response.status, 200, "{:?}", response.http.content);
    response.json_body().expect("SearchResult")
}

fn ids(result: &Value) -> Vec<&str> {
    let list = result["nfInstances"].as_array().expect("a list").iter();
    let mut ids: Vec<&str> = list
        .map(|p| p["nfInstanceId"].as_str().expect("an ID"))
        .collect();
    ids.sort_unstable();
    ids
}

/// #2709: an NF that allows one slice. Its consumer is known by its registered profile
/// first, by the request when it has none, and is refused when its slice is not known.
/// The same for discovery, a subscription and a token.
#[tokio::test]
async fn an_allowed_slice_decides_in_discovery_subscription_and_token() {
    let producer = "27090000-0000-4000-8000-000000000001";
    let [in_slice, other, silent] = [
        "27090000-0000-4000-8000-00000000000a",
        "27090000-0000-4000-8000-00000000000b",
        "27090000-0000-4000-8000-00000000000c",
    ];
    let service = json!({"serviceInstanceId": "s", "serviceName": "naf-2709"});
    let extra = json!({"allowedNssais": [{"sst": 27}], "nfServices": [service]});
    stored(producer, "AF", extra);
    stored(
        in_slice,
        "PCF",
        json!({"sNssais": [{"sst": 27}, {"sst": 28}]}),
    );
    stored(other, "PCF", json!({"sNssais": [{"sst": 28}]}));
    stored(silent, "PCF", json!({}));

    let policy = NrfPolicy::default();
    for (caller, said, allowed) in [
        (in_slice, None, true),
        (in_slice, Some(28), false),
        (other, None, false),
        (other, Some(27), false),
        (silent, None, false),
        (silent, Some(27), true),
    ] {
        let slices = said.map(|sst| json!([{ "sst": sst }]));
        let mut params = vec![
            ("target-nf-type", "AF".to_string()),
            ("requester-nf-type", "PCF".to_string()),
            ("target-nf-instance-id", producer.to_string()),
        ];
        let mut subscription = json!({
            "nfStatusNotificationUri": "https://consumer.invalid/notify",
            "reqNfType": "PCF", "subscrCond": {"nfInstanceId": producer},
        });
        let mut token = json!({
            "grant_type": "client_credentials", "nfInstanceId": caller, "nfType": "PCF",
            "targetNfInstanceId": producer, "scope": "naf-2709",
        });
        if let Some(slices) = slices {
            params.push(("requester-snssais", slices.to_string()));
            subscription["reqSnssais"] = slices.clone();
            token["requesterSnssaiList"] = slices;
        }

        let case = format!("{caller} says {said:?}");
        let found = search(Some(caller), &params).await;
        assert_eq!(!ids(&found).is_empty(), allowed, "discovery: {case}");

        let post = |path: &str, body: &Value| {
            let request = SbiRequest::post(path).with_body(body.to_string(), "application/json");
            SbiRequest {
                peer_cert_nf_instance_id: Some(caller.to_string()),
                ..request
            }
        };
        let request = post("/nnrf-nfm/v1/subscriptions", &subscription);
        let status = handle_subscription_create(&request).await.status;
        assert_eq!(status, if allowed { 201 } else { 403 }, "subscribe: {case}");

        let request = post("/oauth2/token", &token);
        let answer = handle_access_token_request_with_policy(&request, &policy).await;
        let body = answer.http.content.unwrap_or_default();
        assert_eq!(
            answer.status,
            if allowed { 200 } else { 400 },
            "{case}: {body}"
        );
        if !allowed {
            assert!(body.contains("unauthorized_client"), "{case}: {body}");
        }
    }
    gone(&[producer, in_slice, other, silent]);
}

/// #2709: an SCP asks for the consumer it names. By its own identity alone nothing is
/// known of the consumer, and another NF cannot name one.
#[tokio::test]
async fn a_search_of_an_scp_is_for_the_consumer_it_names() {
    let producer = "27090001-0000-4000-8000-000000000001";
    let consumer = "27090001-0000-4000-8000-00000000000a";
    let scp = "27090001-0000-4000-8000-00000000000b";
    let smf = "27090001-0000-4000-8000-00000000000c";
    let slices = json!({"sNssais": [{"sst": 27}]});
    stored(producer, "AF", json!({"allowedNssais": [{"sst": 27}]}));
    stored(consumer, "PCF", slices.clone());
    stored(scp, "SCP", slices);
    stored(smf, "SMF", json!({"sNssais": [{"sst": 1}]}));
    let params = |named: Option<&str>, nf_type: &str| {
        let mut params = vec![
            ("target-nf-type", "AF".to_string()),
            ("requester-nf-type", nf_type.to_string()),
            ("target-nf-instance-id", producer.to_string()),
        ];
        params.extend(named.map(|id| ("requester-nf-instance-id", id.to_string())));
        params
    };
    for (caller, named, nf_type, found) in [
        (scp, Some(consumer), "PCF", true),
        (scp, Some(smf), "SMF", false),
        (scp, None, "PCF", false),
        (scp, None, "SCP", true),
        (smf, Some(consumer), "SMF", false),
    ] {
        let result = search(Some(caller), &params(named, nf_type)).await;
        let found = if found { vec![producer] } else { vec![] };
        assert_eq!(ids(&result), found, "{caller} for {named:?} as {nf_type}");
    }
    gone(&[producer, consumer, scp, smf]);
}

/// #2709: `requesterPlmn`, the list it replaces, and the form encoding.
#[test]
fn a_token_request_says_where_its_consumer_is() {
    let plmn = json!({"mcc": "999", "mnc": "70"});
    let snpn = json!({"mcc": "999", "mnc": "70", "nid": "00000abcdef"});
    let body = json!({
        "requesterPlmn": plmn, "requesterSnpnList": [snpn],
        "requesterSnssaiList": [{"sst": 1}], "requesterFqdn": "amf.example.org",
    });
    let encode = nextgcore_sbi::uri_encode::encode_form_value;
    let form: Vec<String> = body.as_object().unwrap().iter().map(field).collect();
    fn field((name, value): (&String, &Value)) -> String {
        let text = value.as_str().map_or(value.to_string(), String::from);
        format!(
            "{name}={}",
            nextgcore_sbi::uri_encode::encode_form_value(&text)
        )
    }
    for body in [body.to_string(), form.join("&")] {
        let claims = parse_token_request(&body).claims;
        assert_eq!(claims.plmns, std::slice::from_ref(&plmn), "{body}");
        assert_eq!(claims.snpns, std::slice::from_ref(&snpn));
        assert_eq!(claims.slices, [json!({"sst": 1})]);
        assert_eq!(claims.fqdn.as_deref(), Some("amf.example.org"));
    }
    let list = json!([plmn, {"mcc": "999", "mnc": "71"}]);
    let form = format!("requesterPlmnList={}", encode(&list.to_string()));
    for body in [json!({"requesterPlmnList": list}).to_string(), form] {
        assert_eq!(json!(parse_token_request(&body).claims.plmns), list);
    }
}

/// #2709: a PLMN is read as it is written; a number is not guessed at.
#[test]
fn the_nrf_reads_its_plmns() {
    let yaml = |text: &str| serde_yaml::from_str::<serde_yaml::Value>(text).expect("YAML");
    let quoted = "- plmn_id: {mcc: '999', mnc: '070'}\n- plmn_id: {mcc: '001', mnc: '01'}";
    let plmns: Vec<String> = serving_plmns(&yaml(quoted)).into_iter().collect();
    assert_eq!(plmns, ["001-01", "999-070"]);
    for unreadable in ["- plmn_id: {mcc: 999, mnc: 70}", "- 5", "x"] {
        assert!(serving_plmns(&yaml(unreadable)).is_empty(), "{unreadable}");
    }
}
