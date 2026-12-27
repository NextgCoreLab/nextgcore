//! Access tokens for producers in another PLMN (`targetPlmn`), as the NRF of the consumer
//! and as the one of the producer (TS 33.501 §13.4.1.2).

use super::*;
use nextgcore_sbi::oauth::{generate_es256_key, mint_cca};
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use std::sync::Mutex;

const OWN: &str = "999-70";
const OWN_TOO: &str = "999-71";

fn id(test: u8, n: u8) -> String {
    format!("72a00000-0000-4000-8000-0000000{test:02x}0{n:02x}")
}

fn plmn(key: &str) -> Value {
    plmn_of_key(key).expect("a PLMN")
}

fn others(sepp: Option<&str>, nrfs: &[(&str, &str)]) -> OtherPlmns {
    let own = [OWN, OWN_TOO].map(String::from).into();
    let nrfs = nrfs.iter().map(|(p, u)| (p.to_string(), u.to_string()));
    OtherPlmns::new(SbiProfile::Dev, own, sepp, nrfs).expect("settings")
}

fn policy(other_plmns: OtherPlmns) -> NrfPolicy {
    NrfPolicy {
        other_plmns,
        ..NrfPolicy::default()
    }
}

struct Registered(Vec<String>);

impl Registered {
    fn add(&mut self, id: &str, nf_type: &str, plmns: &[&str]) {
        let mut profile = json!({
            "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
            "ipv4Addresses": ["192.0.2.1"],
            "nfServices": [{
                "serviceInstanceId": "1", "serviceName": "nausf-auth", "scheme": "http",
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                "nfServiceStatus": "REGISTERED",
            }],
        });
        if !plmns.is_empty() {
            profile["plmnList"] = plmns.iter().map(|p| plmn(p)).collect();
        }
        let profile = NfProfile::from_json(&profile).expect("a profile");
        nf_manager().register(profile).expect("registered");
        self.0.push(id.to_string());
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        for id in &self.0 {
            let _ = nf_manager().deregister(id);
        }
    }
}

/// A token request for the service of an AUSF, with `more` over it, by the NF of `cert`.
fn ask(cert: (&str, &str), id: &str, more: Value) -> SbiRequest {
    let mut body = json!({
        "grant_type": "client_credentials", "nfInstanceId": id, "nfType": "AMF",
        "targetNfType": "AUSF", "scope": "nausf-auth",
    });
    json_merge_patch(&mut body, &more);
    let mut request =
        SbiRequest::post("/oauth2/token").with_body(body.to_string(), "application/json");
    request.peer_cert_present = true;
    request.peer_cert_nf_instance_id = Some(cert.0.to_string());
    request.peer_cert_nf_types = vec![cert.1.to_string()];
    request
}

/// The claims of the token, or the error and the status.
async fn answer(request: &SbiRequest, policy: &NrfPolicy) -> Result<Value, (u16, String)> {
    let answer = handle_access_token_request_with_policy(request, policy).await;
    let body: Value = answer.json_body().unwrap_or_default();
    match body["access_token"].as_str() {
        Some(token) => Ok(cca_claims(token).expect("claims")),
        None => {
            let why = body["error"].as_str().or(body["cause"].as_str());
            Err((answer.status, why.unwrap_or_default().to_string()))
        }
    }
}

fn refused(error: &str) -> Result<Value, (u16, String)> {
    Err((400, error.to_string()))
}

/// Only producers of the PLMN or SNPN that the request names count.
#[tokio::test]
async fn target_plmn_selects_the_producers() {
    let (amf, of_70, of_71) = (id(1, 1), id(1, 2), id(1, 3));
    let mut nfs = Registered(Vec::new());
    nfs.add(&amf, "AMF", &[OWN, OWN_TOO]);
    nfs.add(&of_70, "AUSF", &[]);
    nfs.add(&of_71, "AUSF", &[OWN_TOO]);
    let policy = policy(others(None, &[]));
    let ask = |more| ask((&amf, "AMF"), &amf, more);
    let pinned =
        |id: &str, target: &str| ask(json!({"targetNfInstanceId": id, "targetPlmn": plmn(target)}));

    let claims = answer(&pinned(&of_71, OWN_TOO), &policy).await.unwrap();
    assert_eq!(claims["aud"], json!([of_71]));
    assert_eq!(claims["producerPlmnId"], plmn(OWN_TOO));
    assert_eq!(claims["consumerPlmnId"], plmn(OWN));
    let other_plmn = answer(&pinned(&of_71, OWN), &policy).await;
    assert_eq!(other_plmn, refused("invalid_scope"));
    // A profile without a PLMN is of each PLMN of this NRF (TS 29.510 Table 6.1.6.2.2-1).
    let claims = answer(&pinned(&of_70, OWN_TOO), &policy).await.unwrap();
    assert_eq!(claims["producerPlmnId"], plmn(OWN_TOO));

    // For the type, with the PLMN that the consumer asks for.
    let named = json!({"targetPlmn": plmn(OWN_TOO), "requesterPlmn": plmn(OWN_TOO)});
    let claims = answer(&ask(named), &policy).await.unwrap();
    assert_eq!(claims["aud"], "AUSF");
    assert_eq!(claims["producerPlmnId"], plmn(OWN_TOO));
    assert_eq!(claims["consumerPlmnId"], plmn(OWN_TOO));
    let claims = answer(&ask(json!({})), &policy).await.unwrap();
    assert!(claims.get("producerPlmnId").is_none(), "{claims}");

    let snpn = json!({"mcc": "999", "mnc": "70", "nid": "00000000001"});
    for (more, error) in [
        (json!({"targetSnpn": snpn}), "invalid_scope"),
        (json!({"targetSnpn": plmn(OWN)}), "invalid_request"),
        (
            json!({"targetSnpn": snpn, "targetPlmn": plmn(OWN)}),
            "invalid_request",
        ),
        (json!({"targetPlmn": "999-70"}), "invalid_request"),
        (
            json!({"targetPlmn": {"mcc": "999", "mnc": "7&x"}}),
            "invalid_request",
        ),
        (json!({"targetPlmn": {"mcc": "999"}}), "invalid_request"),
        // No NRF of that one is configured: no token of this one.
        (json!({"targetPlmn": plmn("001-01")}), "invalid_request"),
    ] {
        assert_eq!(
            answer(&ask(more.clone()), &policy).await,
            refused(error),
            "{more}"
        );
    }
}

/// #3286: the token names the network that its consumer asks for, one of its profile.
#[tokio::test]
async fn the_token_names_the_network_that_the_consumer_asks_for() {
    let (both, snpn_only) = (id(9, 1), id(9, 2));
    let snpn = |nid: &str| json!({"mcc": "999", "mnc": "70", "nid": nid});
    let (first, second) = (snpn("000000000b1"), snpn("000000000b2"));
    let mut nfs = Registered(Vec::new());
    let ausf = id(9, 3);
    for (id, nf_type, plmns) in [
        (&ausf, "AUSF", &[OWN, OWN_TOO][..]),
        (&both, "AMF", &[OWN, OWN_TOO]),
        (&snpn_only, "AMF", &[]),
    ] {
        nfs.add(id, nf_type, plmns);
        let mut profile = nf_manager().get(id).expect("registered").to_json();
        profile["snpnList"] = json!([first, second]);
        let profile = NfProfile::from_json(&profile).expect("a profile");
        nf_manager().register(profile).expect("registered");
    }
    let policy = policy(others(None, &[]));
    let none = Value::Null;
    for (consumer, more, of_plmn, of_snpn) in [
        (&both, json!({}), plmn(OWN), none.clone()),
        (
            &both,
            json!({"requesterPlmn": plmn(OWN)}),
            plmn(OWN),
            none.clone(),
        ),
        (
            &both,
            json!({"requesterPlmn": plmn(OWN_TOO)}),
            plmn(OWN_TOO),
            none.clone(),
        ),
        // Not the first PLMN beside it: that one was not asked for.
        (
            &both,
            json!({"requesterSnpnList": [second]}),
            none.clone(),
            second.clone(),
        ),
        (
            &both,
            json!({"requesterPlmn": plmn(OWN_TOO), "requesterSnpnList": [first]}),
            plmn(OWN_TOO),
            first.clone(),
        ),
        (&snpn_only, json!({}), none.clone(), first.clone()),
        (
            &snpn_only,
            json!({"requesterSnpnList": [second]}),
            none.clone(),
            second.clone(),
        ),
    ] {
        let request = ask((consumer, "AMF"), consumer, more.clone());
        let claims = answer(&request, &policy).await.expect("a token");
        assert_eq!(claims["consumerPlmnId"], of_plmn, "{more}");
        assert_eq!(claims["consumerSnpnId"], of_snpn, "{more}");
    }
    for (consumer, more) in [
        (&both, json!({"requesterPlmn": plmn("001-01")})),
        (&both, json!({"requesterSnpnList": [snpn("000000000b3")]})),
        (&snpn_only, json!({"requesterPlmn": plmn(OWN)})),
    ] {
        let request = ask((consumer, "AMF"), consumer, more.clone());
        assert_eq!(
            answer(&request, &policy).await,
            refused("invalid_request"),
            "{more}"
        );
    }
}

type Seen = Arc<Mutex<Vec<SbiRequest>>>;

/// Another NRF, or the SEPP before it, which gives `answer`.
async fn other_nrf(answer: SbiResponse) -> (SbiServer, String, Seen) {
    let seen = Seen::default();
    let sink = seen.clone();
    let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        sink.lock().unwrap().push(request);
        let answer = answer.clone();
        async move { answer }
    })
    .await;
    (server, format!("http://{addr}"), seen)
}

fn json_answer(status: u16, body: Value) -> SbiResponse {
    SbiResponse::with_status(status).with_body(body.to_string(), "application/json")
}

/// The NRF of the other PLMN gets the parameters of the consumer, and its token goes back.
#[tokio::test]
async fn the_nrf_of_the_other_plmn_is_asked() {
    let amf = id(2, 1);
    let mut nfs = Registered(Vec::new());
    nfs.add(&amf, "AMF", &[OWN_TOO]);
    // A producer here of that type is not what the consumer asks for.
    nfs.add(&id(2, 2), "AUSF", &[]);
    let token = json!({"access_token": "a.b.c", "token_type": "Bearer", "expires_in": 60});
    let (server, uri, seen) = other_nrf(json_answer(200, token.clone())).await;
    let key = generate_es256_key();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cca = mint_cca(&key, &amf, "NRF", now_secs, 300, &[]);
    let slices = json!([{"sst": 1, "sd": "A08923"}]);
    let more = json!({
        "targetPlmn": plmn("001-01"), "targetNsiList": ["Slice A, 1", "Slice&B"],
        "requesterSnssaiList": slices, "cca": cca, "requesterFqdn": "amf.internal",
    });

    for (others, target) in [
        (others(None, &[("001-01", &uri)]), None),
        (
            others(Some(&uri), &[]),
            Some("https://nrf.5gc.mnc001.mcc001.3gppnetwork.org:443"),
        ),
    ] {
        let request = ask((&amf, "AMF"), &amf, more.clone());
        let mut policy = policy(others);
        policy.cca_verify_signature = false;
        let response = handle_access_token_request_with_policy(&request, &policy).await;
        assert_eq!(response.status, 200, "{:?}", response.http.content);
        assert_eq!(response.json_body::<Value>().unwrap(), token);
        let caching = response.http.get_header("cache-control");
        assert_eq!(caching.map(String::as_str), Some("no-store"));

        let got = seen.lock().unwrap().pop().expect("asked");
        assert_eq!(
            (got.header.method.as_str(), got.header.uri.as_str()),
            ("POST", "/oauth2/token")
        );
        let header = |name: &str| got.http.get_header(name).map(String::as_str);
        assert_eq!(header("3gpp-sbi-target-apiroot"), target);
        assert_eq!(header("3gpp-sbi-originating-network-id"), Some(OWN_TOO));
        assert_eq!(
            header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        let form = got.http.content.expect("a form");
        assert!(
            !form.contains("cca=") && !form.contains("internal"),
            "{form}"
        );
        let read = parse_token_request(&form);
        assert_eq!((&read.nf_instance_id, read.nf_type.as_str()), (&amf, "AMF"));
        assert_eq!(
            (read.scope.as_str(), read.target_nf_type.as_str()),
            ("nausf-auth", "AUSF")
        );
        assert_eq!(read.claims.plmns, [plmn(OWN_TOO)]);
        assert_eq!(read.claims.slices, *slices.as_array().unwrap());
        assert_eq!(read.target_plmn, Some(plmn("001-01")));
        let nsi: Vec<_> = read
            .others
            .iter()
            .filter(|(n, _)| n == "targetNsiList")
            .collect();
        let values: Vec<_> = nsi.iter().map(|(_, v)| v.as_str()).collect();
        assert_eq!(values, ["Slice A, 1", "Slice&B"]);
    }
    server.stop().await.expect("stop");
}

/// A refusal of the other NRF goes back to the consumer. An answer that is none does not.
#[tokio::test]
async fn an_answer_without_a_token_is_no_token() {
    let amf = id(3, 1);
    let mut nfs = Registered(Vec::new());
    nfs.add(&amf, "AMF", &[OWN]);
    let request = ask((&amf, "AMF"), &amf, json!({"targetPlmn": plmn("001-01")}));
    let not_reachable = "TARGET_NF_NOT_REACHABLE";
    for (answered, status, why) in [
        (
            json_answer(400, json!({"error": "invalid_scope"})),
            400,
            "invalid_scope",
        ),
        (json_answer(404, json!({"cause": "X"})), 404, "X"),
        (SbiResponse::with_status(503), 503, ""),
        (
            json_answer(200, json!({"token_type": "Bearer"})),
            502,
            not_reachable,
        ),
        (SbiResponse::with_status(200), 502, not_reachable),
        (
            SbiResponse::with_status(307)
                .with_header("Location", "http://127.0.0.1:1/oauth2/token"),
            502,
            not_reachable,
        ),
    ] {
        let (server, uri, _) = other_nrf(answered).await;
        let policy = policy(others(None, &[("001-01", &uri)]));
        let got = answer(&request, &policy).await;
        assert_eq!(got, Err((status, why.to_string())));
        server.stop().await.expect("stop");
    }
    let policy = policy(others(None, &[("001-01", "http://127.0.0.1:1")]));
    let got = answer(&request, &policy).await;
    assert_eq!(got, Err((504, not_reachable.to_string())));
}

/// Nothing goes to the other NRF for a consumer that this one has not verified.
#[tokio::test]
async fn only_a_verified_consumer_is_passed_on() {
    let (amf, smf, unknown) = (id(4, 1), id(4, 2), id(4, 3));
    let mut nfs = Registered(Vec::new());
    nfs.add(&amf, "AMF", &[OWN]);
    nfs.add(&smf, "SMF", &[OWN]);
    let (server, uri, seen) = other_nrf(json_answer(200, json!({}))).await;
    let policy = policy(others(None, &[("001-01", &uri)]));
    let with = |more: Value| {
        let mut target = json!({"targetPlmn": plmn("001-01")});
        json_merge_patch(&mut target, &more);
        target
    };
    let nrf_api = json!({"targetNfType": "NRF", "scope": "nnrf-disc"});
    let mut no_proof = ask((&amf, "AMF"), &amf, with(json!({})));
    no_proof.peer_cert_present = false;
    no_proof.peer_cert_nf_instance_id = None;
    for (request, error) in [
        (no_proof, "invalid_client"),
        (ask((&smf, "SMF"), &amf, with(json!({}))), "invalid_client"),
        (
            ask((&unknown, "AMF"), &unknown, with(json!({}))),
            "invalid_client",
        ),
        (
            ask((&unknown, "AMF"), &unknown, with(nrf_api)),
            "invalid_client",
        ),
        (ask((&smf, "SMF"), &smf, with(json!({}))), "invalid_request"),
        (
            ask(
                (&amf, "AMF"),
                &amf,
                with(json!({"requesterPlmn": plmn("001-02")})),
            ),
            "invalid_request",
        ),
    ] {
        assert_eq!(answer(&request, &policy).await, refused(error));
    }
    assert!(seen.lock().unwrap().is_empty());
    server.stop().await.expect("stop");
}

/// As the NRF of the producer: a consumer of the PLMN that the SEPP names gets a token with
/// both PLMNs. No NF of this PLMN gets one so, and none without what the SEPP checks.
#[tokio::test]
async fn a_consumer_of_another_plmn_gets_a_token_by_the_sepp() {
    let (sepp, consumer, local) = (id(5, 1), id(5, 2), id(5, 3));
    let mut nfs = Registered(Vec::new());
    nfs.add(&id(5, 4), "AUSF", &[OWN]);
    nfs.add(&local, "AMF", &[OWN]);
    let policy = policy(others(None, &[]));
    let by = |cert: &str, id: &str, network: Option<&str>, via: Option<&str>, more: Value| {
        let mut body = json!({"requesterPlmn": plmn("001-01"), "targetPlmn": plmn(OWN)});
        json_merge_patch(&mut body, &more);
        let mut request = ask((&sepp, cert), id, body);
        if let Some(network) = network {
            request
                .http
                .set_header("3gpp-Sbi-Originating-Network-Id", network);
        }
        if let Some(via) = via {
            request.http.set_header("Via", via);
        }
        request
    };
    let via = Some("2.0 SEPP-sepp.visited, 2.0 SEPP-sepp.home");
    let from = Some("001-01");

    for network in ["001-01", "001-01; src: SEPP-sepp.visited"] {
        let request = by("SEPP", &consumer, Some(network), via, json!({}));
        let claims = answer(&request, &policy).await.unwrap();
        assert_eq!(claims["sub"], json!(consumer));
        assert_eq!(claims["consumerPlmnId"], plmn("001-01"));
        assert_eq!(claims["producerPlmnId"], plmn(OWN));
    }
    let bare = by("SEPP", &consumer, from, via, json!({"requesterPlmn": null}));
    let claims = answer(&bare, &policy).await.unwrap();
    assert_eq!(claims["consumerPlmnId"], plmn("001-01"));

    let none = json!({});
    for (what, request, error) in [
        (
            "an SCP",
            by("SCP", &consumer, from, via, none.clone()),
            "invalid_client",
        ),
        (
            "an AMF",
            by("AMF", &consumer, from, via, none.clone()),
            "invalid_client",
        ),
        (
            "the SEPP itself",
            by("SEPP", &consumer, from, None, none.clone()),
            "invalid_client",
        ),
        (
            "no network",
            by("SEPP", &consumer, None, via, none.clone()),
            "invalid_client",
        ),
        (
            "own network",
            by("SEPP", &consumer, Some(OWN), via, none.clone()),
            "invalid_client",
        ),
        (
            "an SNPN",
            by(
                "SEPP",
                &consumer,
                Some("001-01-00000000001"),
                via,
                none.clone(),
            ),
            "invalid_client",
        ),
        (
            "two networks",
            by("SEPP", &consumer, Some("001-01, 001-02"), via, none.clone()),
            "invalid_client",
        ),
        (
            "an NF here",
            by("SEPP", &local, from, via, none.clone()),
            "invalid_client",
        ),
        (
            "the SEPP's ID",
            by("SEPP", &sepp, from, via, none.clone()),
            "invalid_client",
        ),
        (
            "this NRF's ID",
            by("SEPP", nrf_instance_id(), from, via, none.clone()),
            "invalid_client",
        ),
        (
            "no UUID",
            by("SEPP", "amf", from, via, none),
            "invalid_request",
        ),
        (
            "another requesterPlmn",
            by(
                "SEPP",
                &consumer,
                from,
                via,
                json!({"requesterPlmn": plmn(OWN)}),
            ),
            "invalid_request",
        ),
        (
            "an SNPN of the PLMN",
            by(
                "SEPP",
                &consumer,
                from,
                via,
                json!({"requesterPlmn": null,
                       "requesterSnpnList": [{"mcc": "001", "mnc": "01", "nid": "00000000001"}]}),
            ),
            "invalid_request",
        ),
        (
            "a third PLMN",
            by(
                "SEPP",
                &consumer,
                from,
                via,
                json!({"targetPlmn": plmn("001-02")}),
            ),
            "invalid_request",
        ),
        (
            "an unknown type",
            by("SEPP", &consumer, from, via, json!({"nfType": "X"})),
            "invalid_request",
        ),
        (
            "another service",
            by("SEPP", &consumer, from, via, json!({"scope": "nudm-sdm"})),
            "invalid_scope",
        ),
    ] {
        assert_eq!(answer(&request, &policy).await, refused(error), "{what}");
    }
    // Without nrf.serving no PLMN is known to be another one.
    let request = by("SEPP", &consumer, from, via, json!({"targetPlmn": null}));
    let unset = NrfPolicy::default();
    assert_eq!(answer(&request, &unset).await, refused("invalid_client"));
}

#[test]
fn the_settings_are_read() {
    let own: access::Networks = [OWN.to_string()].into();
    let read = |yaml: &str| {
        let yaml: NrfYaml = serde_yaml::from_str(yaml).expect("YAML");
        other_plmns(yaml.nrf.as_ref(), &own, SbiProfile::Production)
    };
    let entry = |mnc: &str, uri: &str| {
        format!("nrf:\n  other_nrf:\n    - plmn_id: {{mcc: '001', mnc: {mnc}}}\n      uri: {uri}\n")
    };
    let form = [];
    let good = read(&entry("'01'", "https://nrf.example")).expect("good");
    assert!(good.token_request("001-01", OWN, &form).is_some());
    assert!(good.token_request("001-02", OWN, &form).is_none());
    let by_sepp = read("nrf:\n  sepp_uri: https://sepp.example\n").expect("good");
    assert!(by_sepp.token_request("001-02", OWN, &form).is_some());
    for (yaml, why) in [
        (
            entry("1", "https://nrf.example"),
            "nrf.other_nrf[0].plmn_id.mnc",
        ),
        (entry("'01'", "http://nrf.example"), "not https"),
        (
            "nrf:\n  sepp_uri: sepp.example\n".to_string(),
            "nrf.sepp_uri",
        ),
    ] {
        let error = read(&yaml).unwrap_err();
        assert!(error.contains(why), "{error}");
    }
}

/// What a producer allows counts with the PLMN of the visited consumer, its type and the
/// slices it names.
#[tokio::test]
async fn a_consumer_of_another_plmn_gets_what_the_producer_allows_it() {
    let (sepp, consumer) = (id(6, 1), id(6, 2));
    let policy = policy(others(None, &[]));
    let slice = |sst: u8| json!([{"sst": sst}]);
    let visited = json!([plmn("001-01")]);
    let own = json!([plmn(OWN)]);
    // (allowed by the profile, allowed by the service, slices of the request, granted)
    let cases = [
        (json!({}), json!({}), Value::Null, true),
        (
            json!({"allowedPlmns": visited}),
            json!({}),
            Value::Null,
            true,
        ),
        (json!({"allowedPlmns": own}), json!({}), Value::Null, false),
        (json!({}), json!({"allowedPlmns": own}), Value::Null, false),
        (
            json!({"allowedPlmns": visited}),
            json!({"allowedPlmns": own}),
            Value::Null,
            false,
        ),
        (
            json!({"allowedNfTypes": ["AMF"]}),
            json!({}),
            Value::Null,
            true,
        ),
        (
            json!({"allowedNfTypes": ["SMF"]}),
            json!({}),
            Value::Null,
            false,
        ),
        (
            json!({"allowedNssais": slice(1)}),
            json!({}),
            slice(1),
            true,
        ),
        (
            json!({"allowedNssais": slice(1)}),
            json!({}),
            slice(2),
            false,
        ),
        (
            json!({"allowedNssais": slice(1)}),
            json!({}),
            Value::Null,
            false,
        ),
    ];
    for (of_profile, of_service, slices, granted) in cases {
        let mut nfs = Registered(Vec::new());
        let producer = id(6, 3);
        nfs.add(&producer, "AUSF", &[OWN]);
        let mut profile = nf_manager().get(&producer).unwrap().to_json();
        json_merge_patch(&mut profile["nfServices"][0], &of_service);
        json_merge_patch(&mut profile, &of_profile);
        let profile = NfProfile::from_json(&profile).expect("a profile");
        nf_manager().register(profile).expect("registered");

        // Pinned, as other tests register producers of the type too.
        let mut request = ask(
            (&sepp, "SEPP"),
            &consumer,
            json!({"targetNfInstanceId": producer, "requesterSnssaiList": slices}),
        );
        request.http.set_header("Via", "2.0 SEPP-sepp.home");
        request
            .http
            .set_header("3gpp-Sbi-Originating-Network-Id", "001-01");
        let got = answer(&request, &policy).await;
        assert_eq!(
            got.is_ok(),
            granted,
            "{of_profile} {of_service} {slices}: {got:?}"
        );
    }
}

/// The log names the setting that is missing, and the answer does not.
#[test]
fn a_refusal_names_the_missing_setting_in_the_log() {
    let (amf, sepp, visitor) = (id(7, 1), id(7, 2), id(7, 3));
    let mut nfs = Registered(Vec::new());
    nfs.add(&amf, "AMF", &[OWN]);
    let to_other = ask((&amf, "AMF"), &amf, json!({"targetPlmn": plmn("001-01")}));
    let mut by_sepp = ask((&sepp, "SEPP"), &visitor, json!({}));
    by_sepp.http.set_header("Via", "2.0 SEPP-sepp.home");
    by_sepp
        .http
        .set_header("3gpp-Sbi-Originating-Network-Id", "001-01");
    let unset = NrfPolicy::default;
    let no_way = || policy(others(None, &[]));
    for (request, policy, named) in [
        (&to_other, unset(), Some("not set: nrf.serving")),
        (
            &to_other,
            no_way(),
            Some("not set: nrf.sepp_uri, or nrf.other_nrf"),
        ),
        (&by_sepp, unset(), Some("not set: nrf.serving")),
        (&by_sepp, no_way(), None),
    ] {
        let log = TokenRefusalLog::default();
        let (response, line) = answer_access_token_request(request, &policy, &log, Instant::now());
        let body = response.of_this_nrf().http.content.unwrap_or_default();
        assert!(!body.contains("nrf.s") && !body.contains("nrf.o"), "{body}");
        match (line, named) {
            (Some(line), Some(named)) => assert!(line.contains(named), "{line}"),
            (line, _) => assert!(!line.unwrap_or_default().contains("not set"), "{named:?}"),
        }
    }
}
