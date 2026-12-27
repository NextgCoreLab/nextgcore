//! #3317: the access token for a producer of another PLMN. Its request names both PLMNs
//! (TS 29.510 Table 6.3.5.2.2-1), and it is kept apart from the tokens of the own PLMN and
//! of a third one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use nextgcore_sbi::context::SbiContext;
use nextgcore_sbi::message::{PlmnId, SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::{AccessTokenRequest, OAuth2Client, TokenPlmns};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::uri_encode::decode_form_value;
use serde_json::json;

type Forms = Arc<Mutex<Vec<HashMap<String, String>>>>;

fn plmn(mcc: &str, mnc: &str) -> PlmnId {
    serde_json::from_value(json!({"mcc": mcc, "mnc": mnc})).expect("a PLMN")
}

fn from_own_to(target: PlmnId) -> Option<TokenPlmns> {
    TokenPlmns::between(Some(plmn("999", "70")), target)
}

/// An NRF that numbers its tokens, and a producer that says which token it got. The
/// producer refuses `refused`.
async fn nrf_and_producer(refused: &'static str) -> (SbiServer, u16, Forms) {
    set_sbi_profile_override(SbiProfile::Dev);
    let forms = Forms::default();
    let sink = forms.clone();
    let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
        let sink = sink.clone();
        async move {
            if req.header.uri.contains("/oauth2/token") {
                let body = req.http.content.unwrap_or_default();
                let form = body
                    .split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .map(|(k, v)| (decode_form_value(k), decode_form_value(v)))
                    .collect();
                let mut forms = sink.lock().unwrap();
                forms.push(form);
                let answer = json!({
                    "access_token": format!("token-{}", forms.len()),
                    "token_type": "Bearer", "expires_in": 3600,
                });
                return SbiResponse::with_status(200)
                    .with_json_body(&answer)
                    .unwrap();
            }
            let bearer = req.http.get_header("authorization").cloned();
            let token = bearer.unwrap_or_default().replace("Bearer ", "");
            if token == refused {
                return SbiResponse::with_status(401)
                    .with_header("WWW-Authenticate", "Bearer error=\"invalid_token\"");
            }
            SbiResponse::with_status(200)
                .with_json_body(&json!({ "token": token }))
                .unwrap()
        }
    })
    .await;
    (server, addr.port(), forms)
}

/// The token that a request into `plmns` arrived with.
async fn token_at_producer(
    ctx: &SbiContext,
    port: u16,
    oauth2: &Arc<OAuth2Client>,
    plmns: Option<TokenPlmns>,
) -> String {
    let client = ctx
        .get_tokened_client_in("127.0.0.1", port, NfType::Nssf, oauth2.clone(), plmns)
        .await;
    let path = "/nnssf-nsselection/v2/network-slice-information";
    let answer = client.get(path).await.expect("an answer");
    assert_eq!(answer.status, 200);
    let body: serde_json::Value = answer.json_body().expect("JSON");
    body["token"].as_str().expect("a token").to_string()
}

fn oauth2(port: u16) -> Arc<OAuth2Client> {
    let nrf = format!("http://127.0.0.1:{port}");
    Arc::new(OAuth2Client::new(nrf, "nssf-3317", NfType::Nssf))
}

#[tokio::test]
async fn each_plmn_has_its_own_token() {
    let (server, port, forms) = nrf_and_producer("").await;
    let (ctx, oauth2) = (SbiContext::new(), oauth2(port));
    let (home, third) = (plmn("001", "01"), plmn("001", "010"));

    for round in ["asked", "cached"] {
        for (target, token) in [
            (None, "token-1"),
            (from_own_to(home.clone()), "token-2"),
            (from_own_to(third.clone()), "token-3"),
            // The same home PLMN for a consumer of another serving PLMN, and of an unknown one.
            (
                TokenPlmns::between(Some(plmn("999", "71")), home.clone()),
                "token-4",
            ),
            (TokenPlmns::between(None, home.clone()), "token-5"),
            // The PLMN of a consumer of several, with a producer of its own network.
            (Some(TokenPlmns::on_behalf_of(home.clone())), "token-6"),
            (Some(TokenPlmns::on_behalf_of(third.clone())), "token-7"),
        ] {
            let got = token_at_producer(&ctx, port, &oauth2, target.clone()).await;
            assert_eq!(got, token, "{round}: {target:?}");
        }
    }

    let forms = forms.lock().unwrap().clone();
    let named = |n: usize| {
        let json = |name: &str| {
            let value = forms[n].get(name)?;
            Some(serde_json::from_str::<serde_json::Value>(value).expect("JSON"))
        };
        (json("requesterPlmn"), json("targetPlmn"))
    };
    let id = |mcc: &str, mnc: &str| Some(json!({"mcc": mcc, "mnc": mnc}));
    assert_eq!(forms.len(), 7, "one token request each");
    assert_eq!(named(0), (None, None), "the own PLMN");
    assert_eq!(named(1), (id("999", "70"), id("001", "01")));
    assert_eq!(named(2), (id("999", "70"), id("001", "010")));
    assert_eq!(named(3), (id("999", "71"), id("001", "01")));
    assert_eq!(named(4), (None, id("001", "01")));
    assert_eq!(named(5), (id("001", "01"), None));
    assert_eq!(named(6), (id("001", "010"), None));
    server.stop().await.expect("stop");
}

/// A refused token of one PLMN is replaced by a new one of that PLMN. The token of the own
/// PLMN stays.
#[tokio::test]
async fn a_refused_token_is_replaced_for_its_plmn_only() {
    let (server, port, forms) = nrf_and_producer("token-2").await;
    let (ctx, oauth2) = (SbiContext::new(), oauth2(port));
    let home = || from_own_to(plmn("001", "01"));

    assert_eq!(
        token_at_producer(&ctx, port, &oauth2, None).await,
        "token-1"
    );
    for _ in 0..2 {
        assert_eq!(
            token_at_producer(&ctx, port, &oauth2, home()).await,
            "token-3"
        );
    }
    assert_eq!(
        token_at_producer(&ctx, port, &oauth2, None).await,
        "token-1"
    );
    let forms = forms.lock().unwrap().clone();
    assert_eq!(forms.len(), 3);
    assert!(
        forms[2].contains_key("targetPlmn"),
        "the new one is for the home PLMN too"
    );
    server.stop().await.expect("stop");
}

#[test]
fn nothing_is_named_inside_one_plmn() {
    assert_eq!(from_own_to(plmn("999", "70")), None);
    // MNC 70 and MNC 070 are two networks.
    assert!(from_own_to(plmn("999", "070")).is_some());

    let plain = AccessTokenRequest::new("a", NfType::Nssf, NfType::Nssf, "s");
    assert!(!plain.to_form_body().contains("Plmn"));
    // `ProblemDetails.accessTokenRequest` has the request as JSON, also from an older peer.
    let json = serde_json::to_value(&plain).expect("JSON");
    assert!(json.get("requesterPlmn").is_none() && json.get("targetPlmn").is_none());
    let read: AccessTokenRequest = serde_json::from_value(json).expect("without the PLMNs");
    assert_eq!((read.requester_plmn, read.target_plmn), (None, None));
}
