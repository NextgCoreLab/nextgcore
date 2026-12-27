//! #2981: entity tags and conditional requests, through the server.

use super::*;

fn with(
    method: &str,
    uri: &str,
    body: Option<&serde_json::Value>,
    header: (&str, &str),
) -> SbiRequest {
    let mut request = SbiRequest::get(uri);
    request.header.method = method.to_string();
    request.http.set_header(header.0, header.1);
    if let Some(body) = body {
        request.http.content = Some(body.to_string());
        request.http.set_header("content-type", "application/json");
    }
    request
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_needs_the_version_that_was_read_2981() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (udr, client, listener, cb, mut rx) = start_udr_and_listener().await;
    let uri = "/nudr-dr/v2/policy-data/bdt-data/b-2981";
    let doc = |id: u8| json!({ "aspId": "x", "transPolicy": { "transPolicyId": id }, "bdtRefId": "b-2981" });
    let send =
        |method: &'static str, body: Option<serde_json::Value>, header: (&'static str, String)| {
            let request = with(method, uri, body.as_ref(), (header.0, &header.1));
            let client = &client;
            async move { client.send_request(request).await.expect(method).status }
        };
    let read = || async {
        let resp = client.get(uri).await.expect("GET");
        let tag = resp.http.get_header("etag").cloned();
        (resp.status, json_of(&resp), tag)
    };

    // It is not there: nothing matches, and it can only be made.
    assert_eq!(
        send("PUT", Some(doc(1)), ("If-Match", "*".into())).await,
        412
    );
    assert_eq!(client.get(uri).await.expect("GET").status, 404);
    assert_eq!(
        send("PUT", Some(doc(1)), ("If-None-Match", "*".into())).await,
        201
    );
    assert_eq!(
        send("PUT", Some(doc(2)), ("If-None-Match", "*".into())).await,
        412
    );

    let (_, stored, tag) = read().await;
    assert_eq!(stored["transPolicy"]["transPolicyId"], 1);
    let first = tag.expect("a tag");
    assert!(
        first.starts_with('"') && first.ends_with('"'),
        "strong: {first}"
    );
    let same = send("GET", None, ("If-None-Match", first.clone())).await;
    assert_eq!(same, 304);

    let changed = send("PUT", Some(doc(2)), ("If-Match", first.clone())).await;
    assert!((200..300).contains(&changed), "{changed}");
    let (_, stored, tag) = read().await;
    let second = tag.expect("a tag");
    assert_ne!(first, second);
    assert_eq!(
        send("GET", None, ("If-None-Match", first.clone())).await,
        200
    );

    // With the old tag nothing changes, and nobody is told of a change.
    let sub = json!({
        "notificationUri": format!("http://127.0.0.1:{cb}/cb"),
        "monitoredResourceUris": [uri],
    });
    let subs = "/nudr-dr/v2/policy-data/subs-to-notify";
    let resp = client.post_json(subs, &sub).await.expect("POST");
    assert_eq!(resp.status, 201);
    let patch = json!({ "suppFeat": "1" });
    assert_eq!(
        send("PUT", Some(doc(3)), ("If-Match", first.clone())).await,
        412
    );
    assert_eq!(send("DELETE", None, ("If-Match", first.clone())).await, 412);
    let mut stale = with("PATCH", uri, Some(&patch), ("If-Match", &first));
    stale
        .http
        .set_header("content-type", "application/merge-patch+json");
    assert_eq!(client.send_request(stale).await.expect("PATCH").status, 412);
    assert_eq!(read().await, (200, stored, Some(second.clone())));
    let told = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
    assert!(told.is_err(), "{told:?}");

    // A weak tag names the version for If-None-Match, not for If-Match.
    for name in ["If-None-Match", "If-Match"] {
        let made = send("PUT", Some(doc(3)), (name, format!("W/{second}"))).await;
        assert_eq!(made, 412, "{name}");
    }

    // One of several tags is enough.
    let list = format!("{first}, {second}");
    let changed = send("PUT", Some(doc(5)), ("If-Match", list)).await;
    assert!((200..300).contains(&changed), "{changed}");
    recv_notification(&mut rx).await;

    // Without a condition it is as it was.
    assert!(client
        .put_json(uri, &doc(4))
        .await
        .expect("PUT")
        .is_success());
    let (_, _, tag) = read().await;
    assert_eq!(
        send("DELETE", None, ("If-Match", tag.expect("a tag"))).await,
        204
    );
    udr.stop().await.expect("stop");
    listener.stop().await.expect("stop");
}

/// Of many changes that were computed from one version, one is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_of_many_changes_of_a_version_is_made_2981() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (udr, client, listener, _cb, _rx) = start_udr_and_listener().await;
    let uri = "/nudr-dr/v2/policy-data/sponsor-connectivity-data/s-2981";
    for round in 0..10 {
        let first = json!({ "aspIds": [format!("r{round}")] });
        assert!(client
            .put_json(uri, &first)
            .await
            .expect("PUT")
            .is_success());
        let resp = client.get(uri).await.expect("GET");
        let tag = resp.http.get_header("etag").cloned().expect("a tag");
        let puts: Vec<_> = (0..16)
            .map(|n| {
                let body = json!({ "aspIds": [format!("r{round}-{n}")] });
                let request = with("PUT", uri, Some(&body), ("If-Match", &tag));
                tokio::spawn(udr_sbi_request_handler(request))
            })
            .collect();
        let mut made = 0;
        for put in puts {
            match put.await.expect("task").status {
                412 => {}
                status => {
                    assert!((200..300).contains(&status), "{status}");
                    made += 1;
                }
            }
        }
        assert_eq!(made, 1, "round {round}");
    }
    udr.stop().await.expect("stop");
    listener.stop().await.expect("stop");
}

/// A tag of the authentication data would be a hash of its keys: it has none.
#[tokio::test]
async fn the_authentication_data_has_no_tag_2981() {
    let _dbi = DbiTestStore::enable().await;
    let uri = "/nudr-dr/v2/subscription-data/imsi-001019900029810/authentication-data/authentication-subscription";
    let keys = json!({
        "authenticationMethod": "5G_AKA",
        "encPermanentKey": "465b5ce8b199b49faa5f0a2ee238a6bc",
        "encOpcKey": "e8ed289deba952e4283b54e88e6183ca",
        "authenticationManagementField": "8000",
        "sequenceNumber": { "sqnScheme": "NON_TIME_BASED", "sqn": "000000000020" }
    });
    let put = SbiRequest::put(uri).with_json_body(&keys).expect("JSON");
    assert_eq!(conditional::serve(put, udr_sbi_route).await.status, 201);
    let resp = conditional::serve(SbiRequest::get(uri), udr_sbi_route).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.http.get_header("etag"), None);
    // That it is there can be asked for, and which version it is cannot.
    for (condition, status) in [
        (("If-None-Match", "*"), 412),
        (("If-Match", "\"a\""), 412),
        (("If-Match", "*"), 204),
    ] {
        let put = with("PUT", uri, Some(&keys), condition);
        let resp = conditional::serve(put, udr_sbi_route).await;
        assert_eq!(resp.status, status, "{condition:?}");
    }
}

/// The owner of a subscription may be known by its certificate alone, or by its token behind
/// a relay. Its conditions are checked as its own, and another NF is refused as without them.
#[tokio::test]
async fn the_condition_of_an_owner_with_a_certificate_is_checked_2981() {
    nextgcore_sbi::test_support::use_dev_profile();
    type Caller = (&'static str, &'static [&'static str], Option<&'static str>);
    const RELAY: &str = "eeeeeeee-2981-4000-8000-0000000000e1";
    let direct = |id| -> Caller { (id, &["PCF"], None) };
    let relayed = |id| -> Caller { (RELAY, &["SCP"], Some(id)) };
    let policy = |n: u8| json!({ "notificationUri": format!("http://a/{n}"), "monitoredResourceUris": ["/x"] });
    let data = |n: u8| json!({ "ueId": "imsi-001019900029811", "callbackReference": format!("http://a/{n}"), "monitoredResourceUris": ["/x"] });
    let influence = |n: u8| json!({ "notificationUri": format!("http://a/{n}"), "dnns": ["d"] });
    let send = |caller: Caller,
                method: &'static str,
                uri: &str,
                body: Option<serde_json::Value>,
                condition: Option<(&str, &str)>| {
        let (cert, types, token) = caller;
        let mut request = as_nf_1861(method, uri, body, token);
        request.peer_cert_present = true;
        request.peer_cert_nf_instance_id = Some(cert.to_string());
        request.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
        if let Some((name, value)) = condition {
            request.http.set_header(name, value);
        }
        conditional::serve(request, udr_sbi_route)
    };
    let tag = |resp: &SbiResponse| resp.http.get_header("etag").cloned().expect("a tag");
    let kinds: [(&str, &str, &dyn Fn(u8) -> serde_json::Value); 3] = [
        ("policy-data/subs-to-notify", "PUT", &policy),
        ("subscription-data/subs-to-notify", "PATCH", &data),
        (
            "application-data/influenceData/subs-to-notify",
            "PUT",
            &influence,
        ),
    ];
    for (coll, method, doc) in kinds {
        for (owner, other) in [
            (direct(PCF_A_1861), direct(PCF_B_1861)),
            (relayed(PCF_A_1861), relayed(PCF_B_1861)),
        ] {
            let coll = format!("/nudr-dr/v2/{coll}");
            let made = send(owner, "POST", &coll, Some(doc(1)), None).await;
            assert_eq!(made.status, 201, "{coll} {:?}", made.http.content);
            let location = made.http.get_header("location").expect("Location");
            let uri = &location[location.find("/nudr-dr").expect("a path")..];
            let change = |n| match method {
                "PATCH" => {
                    json!([{ "op": "replace", "path": "/callbackReference", "value": format!("http://a/{n}") }])
                }
                _ => doc(n),
            };
            let first = tag(&send(owner, "GET", uri, None, None).await);
            let right = send(
                owner,
                method,
                uri,
                Some(change(2)),
                Some(("If-Match", &first)),
            )
            .await;
            assert!(right.is_success(), "{uri} {:?}", right.http.content);
            let now = send(owner, "GET", uri, None, None).await;
            assert_ne!(tag(&now), first, "{uri}: changed");
            for condition in [("If-Match", first.as_str()), ("If-None-Match", "*")] {
                let old = send(owner, method, uri, Some(change(3)), Some(condition)).await;
                assert_eq!(old.status, 412, "{uri} {condition:?}");
            }

            for (method, body) in [(method, Some(change(4))), ("DELETE", None)] {
                let plain = send(other, method, uri, body.clone(), None).await;
                assert_eq!(plain.status, 403, "{method} {uri}");
                for name in ["If-Match", "If-None-Match"] {
                    let refused = send(other, method, uri, body.clone(), Some((name, "*"))).await;
                    assert_eq!(refused.status, plain.status, "{method} {uri} {name}");
                }
            }
            let after = send(owner, "GET", uri, None, None).await;
            assert_eq!(after.http.content, now.http.content, "{uri}: as it was");
            let gone = send(owner, "DELETE", uri, None, Some(("If-Match", "*"))).await;
            assert_eq!(gone.status, 204, "{uri}");
        }
    }
}
