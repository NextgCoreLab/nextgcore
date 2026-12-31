//! Who sees an NF and gets a token for it, and search results over more than one answer,
//! at the handlers.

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

/// #2709: a token request that names a PLMN its registered profile does not have is
/// refused (TS 33.501 §13.4.1.1.2), though the producer allows everyone. Other slices than
/// those of the profile only do not count, which matters to a producer with a list.
#[tokio::test]
async fn a_token_request_beyond_the_registered_profile_is_refused() {
    let producer = "27090002-0000-4000-8000-000000000001";
    let consumer = "27090002-0000-4000-8000-00000000000a";
    let service = json!({"serviceInstanceId": "s", "serviceName": "naf-2709b"});
    stored(producer, "AF", json!({"nfServices": [service]}));
    let plmn = |mnc: &str| json!({"mcc": "999", "mnc": mnc});
    let extra = json!({"plmnList": [plmn("70")], "sNssais": [{"sst": 27}]});
    stored(consumer, "PCF", extra);
    let policy = NrfPolicy::default();
    for (said, refusal) in [
        (json!({}), None),
        (json!({"requesterPlmn": plmn("70")}), None),
        (
            json!({"requesterPlmn": plmn("71")}),
            Some("invalid_request"),
        ),
        (
            json!({"requesterPlmnList": [plmn("70"), plmn("71")]}),
            Some("invalid_request"),
        ),
        (json!({"requesterSnssaiList": [{"sst": 28}]}), None),
    ] {
        let mut token = json!({
            "grant_type": "client_credentials", "nfInstanceId": consumer, "nfType": "PCF",
            "targetNfInstanceId": producer, "scope": "naf-2709b",
        });
        json_merge_patch(&mut token, &said);
        let request = SbiRequest {
            peer_cert_nf_instance_id: Some(consumer.to_string()),
            ..SbiRequest::post("/oauth2/token").with_body(token.to_string(), "application/json")
        };
        let answer = handle_access_token_request_with_policy(&request, &policy).await;
        let body: Value = answer.json_body().expect("JSON");
        assert_eq!(answer.status, if refusal.is_some() { 400 } else { 200 });
        assert_eq!(body["error"].as_str(), refusal, "{said}: {body}");
    }
    gone(&[producer, consumer]);
}

/// The answer to a token request for a type of NF, and the token's audience.
async fn token_for_type(consumer: &str, target: &str, scope: &str) -> (Value, Value) {
    use base64::Engine;
    let body = json!({
        "grant_type": "client_credentials", "nfInstanceId": consumer, "nfType": "PCF",
        "targetNfType": target, "scope": scope,
    });
    let request = SbiRequest {
        peer_cert_nf_instance_id: Some(consumer.to_string()),
        ..SbiRequest::post("/oauth2/token").with_body(body.to_string(), "application/json")
    };
    let answer = handle_access_token_request_with_policy(&request, &NrfPolicy::default()).await;
    let body: Value = answer.json_body().expect("JSON");
    let Some(token) = body["access_token"].as_str() else {
        return (body, Value::Null);
    };
    let claims = token.split('.').nth(1).expect("claims");
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(claims);
    let claims: Value = serde_json::from_slice(&claims.expect("base64url")).expect("JSON");
    let audience = claims["aud"].clone();
    (body, audience)
}

/// A token for a type of NF is for all of the type only while each that offers the service
/// allows it to the consumer, by its types, its slices or any other list.
#[tokio::test]
async fn a_token_for_a_type_names_the_producers_that_allow_it() {
    let id = |n: u32| format!("27090003-0000-4000-8000-{n:012}");
    let (consumer, all) = (id(100), (0..5).map(id).collect::<Vec<_>>());
    stored(&consumer, "PCF", json!({"sNssais": [{"sst": 27}]}));
    let offers = |restriction: Value| {
        let mut service = json!({"serviceInstanceId": "s", "serviceName": "nmfaf-x"});
        json_merge_patch(&mut service, &restriction);
        json!({"nfServices": [service]})
    };
    let ask = || token_for_type(&consumer, "MFAF", "nmfaf-x");

    stored(&all[0], "MFAF", offers(json!({"allowedNfTypes": ["SMF"]})));
    let (refused, _) = ask().await;
    assert_eq!(refused["error"], "unauthorized_client", "none allows");

    stored(&all[1], "MFAF", offers(json!({})));
    stored(
        &all[2],
        "MFAF",
        offers(json!({"allowedNssais": [{"sst": 28}]})),
    );
    stored(
        &all[3],
        "MFAF",
        offers(json!({"allowedNssais": [{"sst": 27}]})),
    );
    stored(&all[4], "MFAF", json!({}));
    let (_, audience) = ask().await;
    let mut named: Vec<&str> = audience
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    named.sort_unstable();
    assert_eq!(named, [&all[1], &all[3]], "some allow");

    // What does not offer the service has no say, a suspended NF has.
    gone(&[&all[0]]);
    let mut suspended = offers(json!({"allowedNssais": [{"sst": 28}]}));
    suspended["nfStatus"] = json!("SUSPENDED");
    stored(&all[2], "MFAF", suspended);
    assert!(ask().await.1.is_array(), "a suspended NF can resume");
    gone(&[&all[2]]);
    assert_eq!(ask().await.1, "MFAF", "all allow");
    gone(&all.iter().map(String::as_str).collect::<Vec<_>>());
    gone(&[&consumer]);
}

/// Of two services that no NF allows together, a token has the first: with both it would
/// be for an NF that refuses one of them, or for none.
#[tokio::test]
async fn a_token_has_no_service_that_its_audience_refuses() {
    let id = |n: u32| format!("27090004-0000-4000-8000-{n:012}");
    let (consumer, first, second) = (id(100), id(1), id(2));
    stored(&consumer, "PCF", json!({}));
    let offers = |a: &str, b: &str| {
        json!({"nfServices": [
            {"serviceInstanceId": "a", "serviceName": "ncef-a", "allowedNfTypes": [a]},
            {"serviceInstanceId": "b", "serviceName": "ncef-b", "allowedNfTypes": [b]},
        ]})
    };
    stored(&first, "GMLC", offers("PCF", "SMF"));
    stored(&second, "GMLC", offers("SMF", "PCF"));
    for (scope, granted, audience) in [
        ("ncef-a ncef-b", "ncef-a", &first),
        ("ncef-b ncef-a ncef-b", "ncef-b", &second),
        ("ncef-b", "ncef-b", &second),
    ] {
        let (answer, named) = token_for_type(&consumer, "GMLC", scope).await;
        assert_eq!(answer["scope"], granted, "{scope}");
        assert_eq!(named, json!([audience]), "{scope}");
    }
    gone(&[&consumer, &first, &second]);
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
    let plmns: Vec<String> = serving_plmns(&yaml(quoted)).unwrap().into_iter().collect();
    assert_eq!(plmns, ["001-01", "999-070"]);
    for unreadable in ["- plmn_id: {mcc: 999, mnc: 70}", "- 5", "x"] {
        assert!(serving_plmns(&yaml(unreadable)).is_err(), "{unreadable}");
    }
}

/// #2701: a filtered search over more than one answer. No page has an NF that fails the
/// filter, the answer says how many there are, and its consumer reads the rest.
#[tokio::test]
async fn a_cut_result_says_so_and_can_be_read_in_full() {
    let id = |n: u32| format!("27010000-0000-4000-8000-{n:012}");
    let all: Vec<String> = (0..7).map(id).collect();
    for (n, id) in all.iter().enumerate() {
        // Five serve the slice, two do not.
        let sst = if n % 3 == 1 { 9 } else { 27 };
        stored(
            id,
            "SMS_ROUTER",
            json!({"sNssais": [{ "sst": sst, "sd": "0000ab" }]}),
        );
    }
    let (consumer, other) = (id(100), id(101));
    let params = |limit: Option<usize>| {
        let mut params = vec![
            ("target-nf-type", "SMS_ROUTER".to_string()),
            ("requester-nf-type", "AMF".to_string()),
            ("snssais", r#"[{"sst":27,"sd":"0000AB"}]"#.to_string()),
            ("requester-features", "20".to_string()),
        ];
        params.extend(limit.map(|n| ("limit", n.to_string())));
        params
    };

    let whole = search(Some(&consumer), &params(None)).await;
    assert_eq!(ids(&whole), [&all[0], &all[2], &all[3], &all[5], &all[6]]);
    for absent in ["numNfInstComplete", "searchId", "nfInstanceListUri"] {
        assert!(whole.get(absent).is_none(), "{absent}: {whole}");
    }

    let first = search(Some(&consumer), &params(Some(2))).await;
    assert_eq!(first["numNfInstComplete"], 5);
    assert_eq!(ids(&first).len(), 2);

    // The link of our own, page by page, has every filter.
    let mut paged: Vec<String> = Vec::new();
    let mut page = first.clone();
    loop {
        paged.extend(ids(&page).iter().map(|id| id.to_string()));
        assert_eq!(page["numNfInstComplete"], 5);
        let Some(link) = page["nfInstanceListUri"].as_str() else {
            break;
        };
        let (_, query) = link.split_once('?').expect("a query");
        assert!(!query.contains(['"', '{', '[']), "not encoded: {query}");
        let decode = nextgcore_sbi::uri_encode::decode_query_value;
        let pairs: Vec<(String, String)> = query
            .split('&')
            .map(|p| p.split_once('=').expect("a pair"))
            .map(|(name, value)| (decode(name), decode(value)))
            .collect();
        let pairs: Vec<(&str, String)> =
            pairs.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
        page = search(Some(&consumer), &pairs).await;
        assert!(page.get("searchId").is_none(), "stored by the first page");
    }
    paged.sort_unstable();
    assert_eq!(paged, ids(&whole));

    // The standard way, by the router.
    let search_id = first["searchId"].as_str().expect("a searchId");
    let read = |part: &str, reader: Option<&str>| {
        let path = format!("/nnrf-disc/v1/searches/{search_id}{part}");
        let request = get(&path, reader, &[]);
        async move { nrf_sbi_request_handler(request).await }
    };
    let answered = read("", Some(&consumer)).await;
    assert_eq!(answered.status, 200);
    let age = answered.http.get_header("Cache-Control").expect("max-age");
    assert!(age.starts_with("max-age=3"), "{age}");
    let answered: Value = answered.json_body().expect("StoredSearchResult");
    assert_eq!(answered["nfInstances"], first["nfInstances"]);
    let complete = read("/complete", Some(&consumer)).await;
    let complete: Value = complete.json_body().expect("StoredSearchResult");
    assert_eq!(ids(&complete), ids(&whole));

    // Another NF, or one without a proven identity, is told what one is told that asks
    // for a search that is not there.
    let missing = get("/nnrf-disc/v1/searches/none/complete", Some(&consumer), &[]);
    let missing = nrf_sbi_request_handler(missing).await;
    for reader in [Some(other.as_str()), None] {
        let refused = read("/complete", reader).await;
        assert_eq!((refused.status, missing.status), (404, 404));
        assert_eq!(refused.http.content, missing.http.content);
    }
    let odd = nrf_sbi_request_handler(get("/nnrf-disc/v1/searches", None, &[])).await;
    assert_eq!(odd.status, 404);
    gone(&all.iter().map(String::as_str).collect::<Vec<_>>());
}

/// #3619: `nsi-list` is a list with commas, and a value without an ID is refused.
#[tokio::test]
async fn a_discovery_with_nsi_list_finds_the_nfs_of_these_instances() {
    let [one, two, any] = [
        "36190000-0000-4000-8000-000000000001",
        "36190000-0000-4000-8000-000000000002",
        "36190000-0000-4000-8000-000000000003",
    ];
    let service = json!({"serviceInstanceId": "s", "serviceName": "naf-3619"});
    let with = |mut extra: Value| {
        extra["nfServices"] = json!([service]);
        extra
    };
    stored(one, "AF", with(json!({"nsiList": ["nsi-1"]})));
    stored(two, "AF", with(json!({"nsiList": ["nsi-2", "nsi-3"]})));
    stored(any, "AF", with(json!({})));
    let params = |nsis: Option<&str>| {
        let mut params = vec![
            ("target-nf-type", "AF".to_string()),
            ("requester-nf-type", "PCF".to_string()),
            ("service-names", "naf-3619".to_string()),
        ];
        params.extend(nsis.map(|nsis| ("nsi-list", nsis.to_string())));
        params
    };
    for (nsis, expected) in [
        (None, vec![one, two, any]),
        (Some("nsi-1"), vec![one, any]),
        (Some("nsi-1,nsi-3"), vec![one, two, any]),
        (Some("nsi-9"), vec![any]),
    ] {
        let result = search(None, &params(nsis)).await;
        assert_eq!(ids(&result), expected, "{nsis:?}");
    }
    for invalid in ["", ",", "nsi-1,", ",nsi-1"] {
        let request = get("/nnrf-disc/v1/nf-instances", None, &params(Some(invalid)));
        let response = handle_nf_discover(&request).await;
        assert_eq!(response.status, 400, "{invalid:?}");
        let problem: Value = response.json_body().expect("ProblemDetails");
        assert_eq!(problem["cause"], "INVALID_QUERY_PARAM");
    }
    gone(&[one, two, any]);
}

/// #3008: the `nsac-sai` of a discovery, as an NSACF asks for its primary one, and wrong values.
#[tokio::test]
async fn a_discovery_with_nsac_sai_finds_the_nsacf_of_the_area() {
    let [north, south, primary] = [
        "30080000-0000-4000-8000-000000000001",
        "30080000-0000-4000-8000-000000000002",
        "30080000-0000-4000-8000-000000000003",
    ];
    let slice = json!([{"sst": 208, "sd": "003008"}]);
    let with = |info: Value| json!({"sNssais": slice, "nsacfInfo": info});
    stored(north, "NSACF", with(json!({"nsacSaiList": ["north"]})));
    stored(
        south,
        "NSACF",
        with(json!({"nsacSaiList": ["south & east"]})),
    );
    let info = json!({"nsacSaiList": ["ENTIRE_PLMN"], "snssaiListForEntirePlmn": slice});
    stored(primary, "NSACF", with(info));
    let params = |area: Option<&str>| {
        let mut params = vec![
            ("target-nf-type", "NSACF".to_string()),
            ("requester-nf-type", "NSACF".to_string()),
            ("snssais", slice.to_string()),
        ];
        params.extend(area.map(|area| ("nsac-sai", area.to_string())));
        params
    };
    for (area, expected) in [
        (None, vec![north, south, primary]),
        (Some("north"), vec![north]),
        (Some("south & east"), vec![south]),
        (Some("west"), vec![]),
        (Some("ENTIRE_PLMN"), vec![primary]),
    ] {
        let result = search(None, &params(area)).await;
        assert_eq!(ids(&result), expected, "{area:?}");
    }
    for invalid in ["", " "] {
        let request = get("/nnrf-disc/v1/nf-instances", None, &params(Some(invalid)));
        let response = handle_nf_discover(&request).await;
        assert_eq!(response.status, 400, "{invalid:?}");
        let problem: Value = response.json_body().expect("ProblemDetails");
        assert_eq!(problem["cause"], "INVALID_QUERY_PARAM");
    }
    gone(&[north, south, primary]);
}
