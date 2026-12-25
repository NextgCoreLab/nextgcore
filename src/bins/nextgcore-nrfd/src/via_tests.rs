//! Requests that come through an SCP or a SEPP, and the ones of an SCP or a SEPP itself.

use super::*;
use nextgcore_sbi::oauth::{generate_es256_key, mint_cca};
use serde_json::{json, Value};

/// How a request comes to the NRF: the NF types of the certificate, and `Via`.
#[derive(Clone, Copy, Debug)]
struct Way {
    cert: &'static str,
    via: Option<&'static str>,
}

const BY_SCP: Way = way("SCP", Some("2.0 SCP-scp.5gc.example"));
const BY_SEPP: Way = way("SEPP", Some("2.0 SEPP-sepp.5gc.example"));
const BY_SEPP_AND_SCP: Way = way(
    "SCP",
    Some("2.0 SEPP-sepp.5gc.example, 2.0 SCP-scp.5gc.example"),
);

const fn way(cert: &'static str, via: Option<&'static str>) -> Way {
    Way { cert, via }
}

/// The NF instances of one test, apart from those of the others by `n`.
struct Ids {
    relay: String,
    consumer: String,
    other: String,
    producers: [String; 2],
}

impl Ids {
    fn new(n: u8) -> Self {
        let id = |last: u8| format!("71a00000-0000-4000-8000-0000000{n:02x}0{last:02x}");
        Self {
            relay: id(1),
            consumer: id(2),
            other: id(3),
            producers: [id(4), id(5)],
        }
    }

    fn gone(&self) {
        for id in [&self.relay, &self.consumer, &self.other]
            .into_iter()
            .chain(&self.producers)
        {
            let _ = nf_manager().deregister(id);
        }
    }
}

fn profile(id: &str, nf_type: &str) -> Value {
    json!({
        "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
        "ipv4Addresses": ["192.0.2.1"],
    })
}

fn stored(id: &str, nf_type: &str, extra: Value) {
    let mut profile = profile(id, nf_type);
    json_merge_patch(&mut profile, &extra);
    let profile = NfProfile::from_json(&profile).expect("a valid profile");
    nf_manager().register(profile).expect("registered");
}

/// `request` as it comes over the connection of the relay `id`, with the verified token of
/// `token` if there is one.
fn over(way: Way, id: &str, token: Option<&str>, mut request: SbiRequest) -> SbiRequest {
    request.peer_cert_present = true;
    request.peer_cert_nf_instance_id = Some(id.to_string());
    request.peer_cert_nf_types = vec![way.cert.to_string()];
    request.oauth2_subject = token.map(String::from);
    if let Some(via) = way.via {
        request.http.set_header("Via", via);
    }
    request
}

fn put(id: &str, nf_type: &str) -> SbiRequest {
    SbiRequest::put(format!("/nnrf-nfm/v1/nf-instances/{id}"))
        .with_body(profile(id, nf_type).to_string(), "application/json")
}

fn heartbeat(id: &str) -> SbiRequest {
    let patch = json!([{"op": "replace", "path": "/nfStatus", "value": "REGISTERED"}]);
    SbiRequest::patch(format!("/nnrf-nfm/v1/nf-instances/{id}"))
        .with_body(patch.to_string(), "application/json-patch+json")
}

fn delete(id: &str) -> SbiRequest {
    SbiRequest::delete(format!("/nnrf-nfm/v1/nf-instances/{id}"))
}

fn token_for(id: &str, nf_type: &str, cca: Option<&str>) -> SbiRequest {
    let mut body = json!({
        "grant_type": "client_credentials", "nfInstanceId": id, "nfType": nf_type,
        "targetNfType": "NRF", "scope": "nnrf-disc",
    });
    if let Some(cca) = cca {
        body["cca"] = cca.into();
    }
    SbiRequest::post("/oauth2/token").with_body(body.to_string(), "application/json")
}

fn subscribe(named: &str) -> SbiRequest {
    let body = json!({
        "nfStatusNotificationUri": "https://consumer.invalid/notify",
        "reqNfInstanceId": named, "reqNfType": "AMF",
    });
    SbiRequest::post("/nnrf-nfm/v1/subscriptions").with_body(body.to_string(), "application/json")
}

fn subscription(method: &str, id: &str) -> SbiRequest {
    let uri = format!("/nnrf-nfm/v1/subscriptions/{id}");
    match method {
        "DELETE" => SbiRequest::delete(uri),
        _ => {
            let patch = json!([{
                "op": "replace", "path": "/validityTime", "value": "2099-01-01T00:00:00Z"
            }]);
            SbiRequest::patch(uri).with_body(patch.to_string(), "application/json-patch+json")
        }
    }
}

async fn status(request: SbiRequest) -> (u16, Value) {
    let response = nrf_sbi_request_handler(request).await;
    let body = response.http.content.as_deref().unwrap_or("null");
    (response.status, serde_json::from_str(body).expect("JSON"))
}

fn is_registered(id: &str) -> bool {
    nf_manager().get(id).is_some()
}

/// NFs register, update and deregister at the NRF directly: a relayed request is refused,
/// for the relay's own ID and for another, with the consumer's verified token and without.
#[tokio::test]
async fn a_relayed_management_request_is_refused() {
    let ids = Ids::new(1);
    let (relay, consumer) = (ids.relay.as_str(), ids.consumer.as_str());
    for way in [BY_SCP, BY_SEPP, BY_SEPP_AND_SCP] {
        for token in [None, Some(consumer), Some(relay)] {
            for (id, nf_type) in [(relay, way.cert), (consumer, "AMF")] {
                ids.gone();
                let (code, body) = status(over(way, relay, token, put(id, nf_type))).await;
                assert_eq!((code, &body["cause"]), (400, &json!("INVALID_CLIENT")));
                assert!(!is_registered(id), "{way:?} {token:?} {nf_type}");

                stored(id, nf_type, json!({}));
                for request in [heartbeat(id), delete(id)] {
                    let method = request.header.method.clone();
                    let (code, body) = status(over(way, relay, token, request)).await;
                    assert_eq!(code, 400, "{way:?} {token:?} {method} {nf_type}: {body}");
                }
                assert!(is_registered(id));
            }
        }
    }
    ids.gone();
}

/// An SCP and a SEPP manage their own registration, and no other one.
#[tokio::test]
async fn a_relay_manages_its_own_registration() {
    let ids = Ids::new(2);
    let relay = ids.relay.as_str();
    stored(&ids.consumer, "AMF", json!({}));
    for own in [way("SCP", None), way("SEPP", None)] {
        for (request, code) in [
            (put(relay, own.cert), 201),
            (heartbeat(relay), 204),
            (put(&ids.consumer, "AMF"), 400),
            (put(relay, "AMF"), 400),
            (heartbeat(&ids.consumer), 400),
            (delete(&ids.consumer), 400),
            (delete(relay), 204),
        ] {
            let what = format!("{own:?} {} {}", request.header.method, request.header.uri);
            let got = status(over(own, relay, None, request)).await;
            // A heartbeat that changes nothing is 204, or 200 with the profile.
            assert!(
                got.0 == code || (code == 204 && got.0 == 200),
                "{what}: {got:?}"
            );
        }
        assert!(!is_registered(relay));
        assert!(is_registered(&ids.consumer));
    }
    ids.gone();
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A token for a relayed request needs the consumer's assertion, whatever ID it names. The
/// relay itself gets its own by its certificate.
#[tokio::test]
async fn a_relayed_token_request_needs_the_consumers_assertion() {
    let ids = Ids::new(3);
    let (relay, consumer, other) = (&ids.relay, &ids.consumer, &ids.other);
    stored(consumer, "AMF", json!({}));
    let key = generate_es256_key();
    let policy = NrfPolicy {
        cca_trusted_keys: [consumer, other]
            .map(|id| (id.to_string(), *key.verifying_key()))
            .into(),
        ..NrfPolicy::default()
    };
    let lax = NrfPolicy {
        require_client_auth: false,
        cca_verify_signature: false,
        ..policy.clone()
    };
    let ask = |way: Way, policy: &NrfPolicy, id: &str, nf_type: &str, cca: Option<&str>| {
        let (request, policy) = (
            over(way, relay, None, token_for(id, nf_type, cca)),
            policy.clone(),
        );
        async move {
            let answer = handle_access_token_request_with_policy(&request, &policy).await;
            let body: Value = answer.json_body().expect("JSON");
            match body["access_token"].as_str() {
                Some(token) => Ok(cca_claims(token).expect("claims")["sub"].clone()),
                None => Err((answer.status, body["error"].clone())),
            }
        }
    };
    let refused = || Err((400, json!("invalid_client")));
    let cca = mint_cca(&key, consumer, "NRF", now(), 300, &[]);
    let of_other = mint_cca(&key, other, "NRF", now(), 300, &[]);

    for way in [BY_SCP, BY_SEPP, BY_SEPP_AND_SCP] {
        stored(relay, way.cert, json!({}));
        for (id, nf_type) in [(relay, way.cert), (consumer, "AMF")] {
            for (cca, policy) in [
                (None, &policy),
                (Some(of_other.as_str()), &policy),
                (None, &lax),
                (Some(cca.as_str()), &lax),
            ] {
                let got = ask(way, policy, id, nf_type, cca).await;
                assert_eq!(got, refused(), "{way:?} {nf_type} {}", cca.is_some());
            }
        }
        let got = ask(way, &policy, consumer, "AMF", Some(&cca)).await;
        // The certificate of a SEPP does not make its peer's assertion one of this PLMN.
        let expected = match way.cert {
            "SCP" => Ok(json!(consumer)),
            _ => refused(),
        };
        assert_eq!(got, expected, "{way:?}");
    }

    for own in [way("SCP", None), way("SEPP", None)] {
        stored(relay, own.cert, json!({}));
        let itself = ask(own, &policy, relay, own.cert, None).await;
        assert_eq!(itself, Ok(json!(relay)), "{own:?}");
        let another = ask(own, &policy, consumer, "AMF", None).await;
        assert_eq!(another, refused(), "{own:?}");
    }
    let for_consumer = ask(way("SCP", None), &policy, consumer, "AMF", Some(&cca)).await;
    assert_eq!(for_consumer, Ok(json!(consumer)), "delegated discovery");
    ids.gone();
}

/// A relayed subscription is one of the consumer that its verified token names. That
/// consumer manages it through any relay and directly, and no one else does.
#[tokio::test]
async fn a_relayed_subscription_belongs_to_the_token_subject() {
    let ids = Ids::new(4);
    let (relay, consumer, other) = (ids.relay.as_str(), ids.consumer.as_str(), &ids.other);
    let direct = way("AMF", None);
    for way in [BY_SCP, BY_SEPP, BY_SEPP_AND_SCP] {
        let (code, body) = status(over(way, relay, None, subscribe(consumer))).await;
        assert_eq!((code, &body["cause"]), (400, &json!("INVALID_CLIENT")));

        let (code, body) = status(over(way, relay, Some(consumer), subscribe(consumer))).await;
        assert_eq!(code, 201, "{way:?}: {body}");
        let id = body["subscriptionId"].as_str().expect("an ID");
        let held = nf_manager().find_subscription(id).expect("stored");
        assert_eq!(held.owner.as_deref(), Some(consumer), "{way:?}");

        for method in ["PATCH", "DELETE"] {
            for token in [None, Some(other.as_str()), Some(relay)] {
                let request = over(way, relay, token, subscription(method, id));
                assert_eq!(status(request).await.0, 403, "{way:?} {method} {token:?}");
            }
            let request = over(direct, other, None, subscription(method, id));
            assert_eq!(status(request).await.0, 403, "{way:?} {method} directly");
        }
        let extended = status(over(way, relay, Some(consumer), subscription("PATCH", id))).await;
        assert!([200, 204].contains(&extended.0), "{way:?}: {extended:?}");
        let ended = status(over(direct, consumer, None, subscription("DELETE", id))).await;
        assert_eq!(ended.0, 204, "{way:?}");
    }

    // The relay's own one.
    for own in [way("SCP", None), way("SEPP", None)] {
        let (code, body) = status(over(own, relay, None, subscribe(consumer))).await;
        assert_eq!(code, 201);
        let id = body["subscriptionId"].as_str().expect("an ID");
        let held = nf_manager().find_subscription(id).expect("stored");
        assert_eq!(held.owner.as_deref(), Some(relay), "whatever ID is named");
        let by_consumer = over(BY_SCP, relay, Some(consumer), subscription("DELETE", id));
        assert_eq!(status(by_consumer).await.0, 403);
        let by_relay = over(own, relay, None, subscription("DELETE", id));
        assert_eq!(status(by_relay).await.0, 204);
    }
}

fn discover(ids: &Ids, named: Option<&str>, nf_type: &str, limit: &str) -> SbiRequest {
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    let set_id = ids.producers[0].clone();
    for (name, value) in [
        ("target-nf-type", Some("UDM")),
        ("requester-nf-type", Some(nf_type)),
        ("requester-nf-instance-id", named),
        ("target-nf-set-id", Some(set_id.as_str())),
        ("limit", Some(limit)),
    ] {
        if let Some(value) = value {
            request.http.set_param(name, value);
        }
    }
    request
}

/// Discovery is answered. The verified consumer counts; without one, the ID that is named
/// says which profile counts, but not through a SEPP: its consumers are of other PLMNs.
#[tokio::test]
async fn discovery_is_for_the_verified_consumer_if_there_is_one() {
    let ids = Ids::new(5);
    let (relay, consumer, other) = (ids.relay.as_str(), &ids.consumer, &ids.other);
    let slice = |sst: u8| json!({"sNssais": [{"sst": sst}]});
    for id in &ids.producers {
        let extra = json!({"nfSetIdList": [ids.producers[0]], "allowedNssais": [{"sst": 71}]});
        stored(id, "UDM", extra);
    }
    stored(consumer, "AMF", slice(71));
    stored(other, "AMF", slice(1));
    let (known, unknown) = (Some(consumer.as_str()), Some(other.as_str()));
    for (way, token, named, nf_type, found) in [
        (BY_SCP, None, known, "AMF", 2),
        (BY_SCP, None, unknown, "AMF", 0),
        (BY_SCP, None, None, "AMF", 0),
        (BY_SCP, known, unknown, "AMF", 2),
        (BY_SCP, unknown, known, "AMF", 0),
        (BY_SEPP, None, known, "AMF", 0),
        (BY_SEPP_AND_SCP, None, known, "AMF", 0),
        // Delegated discovery, and the relay for itself.
        (way("SCP", None), None, known, "AMF", 2),
        (way("SCP", None), None, unknown, "AMF", 0),
        (way("SCP", None), None, None, "AMF", 0),
        (way("SCP", None), None, known, "SCP", 0),
        (way("SEPP", None), None, known, "AMF", 0),
    ] {
        stored(relay, way.cert, slice(2));
        let request = discover(&ids, named, nf_type, "10");
        let (code, body) = status(over(way, relay, token, request)).await;
        let what = format!("{way:?} {token:?} {named:?} {nf_type}");
        assert_eq!(code, 200, "{what}: {body}");
        let count = body["nfInstances"].as_array().map(Vec::len);
        assert_eq!(count, Some(found), "{what}");
    }
    ids.gone();
}

/// A stored search result is for the caller that made it: the subject of the token of a
/// relayed request, and the SCP itself with delegated discovery. To others it is not there.
#[tokio::test]
async fn a_stored_search_is_read_by_the_verified_caller_only() {
    let ids = Ids::new(6);
    let (relay, consumer, other) = (ids.relay.as_str(), &ids.consumer, &ids.other);
    for id in &ids.producers {
        stored(id, "UDM", json!({"nfSetIdList": [ids.producers[0]]}));
    }
    stored(consumer, "AMF", json!({}));
    let consumer = consumer.as_str();
    let named = Some(consumer);
    let read = |way: Way, cert: &str, token: Option<&str>, id: &str| {
        let mut request = SbiRequest::get(format!("/nnrf-disc/v1/searches/{id}/complete"));
        request.http.set_param("requester-nf-instance-id", consumer);
        let request = over(way, cert, token, request);
        async move { status(request).await.0 }
    };
    let direct = way("AMF", None);

    for way in [BY_SCP, BY_SEPP, BY_SEPP_AND_SCP] {
        let request = discover(&ids, named, "AMF", "1");
        let (_, body) = status(over(way, relay, None, request)).await;
        assert_eq!(body["numNfInstComplete"], 2, "{way:?}: {body}");
        assert!(body.get("searchId").is_none(), "nobody could read it");

        let request = discover(&ids, None, "AMF", "1");
        let (_, body) = status(over(way, relay, named, request)).await;
        let id = body["searchId"].as_str().expect("an ID");
        assert_eq!(read(way, relay, named, id).await, 200, "{way:?}");
        assert_eq!(read(direct, consumer, None, id).await, 200);
        assert_eq!(read(way, relay, None, id).await, 404, "a named ID");
        assert_eq!(read(way, relay, Some(other), id).await, 404);
        assert_eq!(read(direct, other, None, id).await, 404);
    }

    let own = way("SCP", None);
    let (_, body) = status(over(own, relay, None, discover(&ids, named, "AMF", "1"))).await;
    let id = body["searchId"].as_str().expect("an ID");
    assert_eq!(read(own, relay, None, id).await, 200);
    assert_eq!(read(BY_SCP, relay, None, id).await, 404, "relayed");
    let unknown = "71a00000-0000-4000-8000-00000000ffff";
    assert_eq!(read(BY_SCP, relay, None, unknown).await, 404);
    ids.gone();
}

/// `Via` counts in any case of its name, with any value, and with several.
#[test]
fn any_via_with_a_relays_certificate_says_relayed() {
    let relay = "71a00000-0000-4000-8000-000000000701";
    let sender = |types: &[&str], name: &str, via: Option<&str>| {
        let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
        request.peer_cert_present = true;
        request.peer_cert_nf_instance_id = Some(relay.to_string());
        request.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
        if let Some(via) = via {
            request.http.headers.insert(name.into(), via.into());
        }
        RegistrantIdentity::of(&request, &NrfPolicy::default()).sender
    };
    let relayed = |through_sepp| Sender::Relayed { through_sepp };
    for name in ["via", "Via", "VIA"] {
        for (via, through_sepp) in [
            ("2.0 SCP-a.example", false),
            ("", false),
            (" ", false),
            (",,;\u{fffd}(", false),
            ("2.0 SCP-a.example, HTTP/2.0 sepp-b.example (x)", true),
            ("2.0 SEPP", true),
            ("1.1 not-a-sepp.example", false),
        ] {
            assert_eq!(sender(&["SCP"], name, Some(via)), relayed(through_sepp));
            assert_eq!(
                sender(&["scp", "AMF"], name, Some(via)),
                relayed(through_sepp)
            );
            assert_eq!(sender(&["SEPP"], name, Some(via)), relayed(true), "{via}");
            // It cannot be told from a relay's.
            assert_eq!(sender(&[], name, Some(via)), relayed(through_sepp));
            assert_eq!(sender(&["AMF"], name, Some(via)), Sender::Nf, "{via}");
        }
    }
    // Registered as an SCP, with a certificate that says something else.
    stored(relay, "SCP", json!({}));
    assert_eq!(sender(&["AMF"], "via", Some("")), relayed(false));
    assert_eq!(sender(&["AMF"], "", None), Sender::Relay { scp: true });
    let _ = nf_manager().deregister(relay);
    // Nor are the NF types of the certificate the consumer's.
    let request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    let request = over(BY_SCP, relay, None, request);
    let identity = RegistrantIdentity::of(&request, &NrfPolicy::default());
    assert!(identity.nf_types.is_empty() && identity.instance_ids.is_empty());
    assert_eq!(sender(&["SCP"], "", None), Sender::Relay { scp: true });
    assert_eq!(sender(&["SEPP"], "", None), Sender::Relay { scp: false });
    assert_eq!(sender(&["AMF"], "", None), Sender::Nf);
}

/// Behind a trusted terminator the forwarded certificate says who the consumer is, unless
/// it is a relay's.
#[test]
fn a_forwarded_certificate_of_a_relay_is_not_the_consumers() {
    let ids = Ids::new(8);
    let consumer = ids.consumer.as_str();
    stored(consumer, "AMF", json!({}));
    let policy = NrfPolicy {
        trust_forwarded_client_cert: true,
        trusted_xfcc_terminators: vec![TEST_TERMINATOR.to_string()],
        ..NrfPolicy::default()
    };
    let request = |forwarded: Option<(&str, &str)>, via: &str, token: Option<&str>| {
        let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
        from_test_terminator(&mut request);
        request.peer_cert_nf_types = vec!["SCP".into()];
        request.http.set_header("Via", via);
        if let Some((id, nf_type)) = forwarded {
            let cert = test_xfcc(id, &[nf_type]);
            request.http.set_header(XFCC_HEADER, cert);
        }
        request.oauth2_subject = token.map(String::from);
        request
    };
    let one = "2.0 SCP-scp.5gc.example";
    let token = |request: &SbiRequest, id: &str| {
        authenticate_token_client(&policy, request, id, "", now()).map(|auth| auth.identity)
    };

    let by_cert = request(Some((consumer, "AMF")), one, None);
    let identity = RegistrantIdentity::of(&by_cert, &policy);
    assert_eq!(identity.certificate_identity(), Some(consumer));
    assert_eq!(identity.nf_types, ["AMF"]);
    let requester = identity.requester(Some(&ids.other), "AMF");
    assert_eq!(requester.caller.as_deref(), Some(consumer));
    assert_eq!(
        token(&by_cert, consumer).unwrap().as_deref(),
        Some(consumer)
    );

    for (forwarded, via, by_name) in [
        (Some((ids.relay.as_str(), "SCP")), one, true),
        (Some((ids.relay.as_str(), "SEPP")), one, false),
        (None, one, true),
        (None, "2.0 SEPP-sepp.5gc.example, 2.0 SCP-b", false),
    ] {
        let bare = request(forwarded, via, None);
        let identity = RegistrantIdentity::of(&bare, &policy);
        assert!(identity
            .require_certificate("NFUpdate", &ids.relay, true)
            .is_some());
        assert!(identity.subscription_owner(true).is_err());
        assert!(!identity.may_have_stored_searches());
        let requester = identity.requester(Some(consumer), "AMF");
        assert_eq!(requester.caller, None);
        assert_eq!(requester.profile.is_some(), by_name, "{forwarded:?} {via}");
        if forwarded.is_some() {
            assert_eq!(token(&bare, &ids.relay).unwrap_err().0, "invalid_client");
        }

        let with_token = request(forwarded, via, Some(consumer));
        let identity = RegistrantIdentity::of(&with_token, &policy);
        let owner = identity.subscription_owner(true).ok().flatten();
        assert_eq!(owner.as_deref(), Some(consumer), "{forwarded:?}");
    }
    ids.gone();
}
