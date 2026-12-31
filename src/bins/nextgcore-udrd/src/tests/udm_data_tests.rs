//! The provisioned parameters and the authentication subscription of a UE are the UDM's.

use super::*;
use nextgcore_sbi::owner_binding::seed_nf_type_for_test;
use nextgcore_sbi::resource_scope::{
    NUDR_DR_AUTH_SUBSCRIPTION_MODIFY as MODIFY, NUDR_DR_AUTH_SUBSCRIPTION_READ as READ,
    NUDR_DR_SUBSCRIPTION_DATA as DATA,
};
use nextgcore_sbi::test_support::oauth2 as stand_in;
use nextgcore_sbi::NfType;
use serde_json::Value;

const AUTH: &str = "authentication-data/authentication-subscription";

/// The accesses that only the UDM has: method, resource of the UE, body.
fn accesses() -> Vec<(&'static str, &'static str, Option<Value>)> {
    let sqn = json!([{"op": "replace", "path": "/sequenceNumber/sqn", "value": "000000000040"}]);
    let key = json!({
        "authenticationMethod": "5G_AKA", "encPermanentKey": "0".repeat(32),
        "encOpcKey": "1".repeat(32),
    });
    let new = json!({"communicationCharacteristics": {"ppDlPacketCount": 9}});
    let member = json!([{"op": "add", "path": "/other", "value": 1}]);
    vec![
        ("PUT", "pp-data", Some(new.clone())),
        ("PATCH", "pp-data", Some(member)),
        ("DELETE", "pp-data", None),
        ("PUT", "pp-data-store/af-1", Some(new.clone())),
        ("PUT", "pp-data-store/af-2", Some(new)),
        ("DELETE", "pp-data-store/af-1", None),
        ("GET", AUTH, None),
        ("PATCH", AUTH, Some(sqn)),
        ("PUT", AUTH, Some(key)),
    ]
}

fn access(method: &str, path: &str, body: Option<Value>) -> SbiRequest {
    match method {
        "GET" => SbiRequest::get(path),
        _ => ctx_write_2079(method, path, body),
    }
}

/// Behind the UDR's OAuth2 listener: a token with the service scope only, and any token of
/// another NF, get 403 and change nothing. The UDM's token does all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udm_writes_parameters_and_the_authentication_subscription() {
    let sk = nextgcore_sbi::oauth::generate_es256_key();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let mut cfg = udr_oauth2_listener(NextgcoreSbiServerConfig::new(addr));
    cfg.oauth2_jwks = Some(stand_in::jwks_for(&sk, stand_in::TEST_NRF_KID));
    let udr = SbiServer::on_listener(cfg, listener);
    udr.start(udr_sbi_request_handler).await.expect("UDR");
    let client = SbiClient::with_host_port("127.0.0.1", addr.port());
    let _dbi = DbiTestStore::enable().await;
    let supi = "imsi-001019900041001";
    let record = ambr_document(&supi[5..], 1, 2);
    nextgcore_dbi::test_store::provision_subscriber_document(supi, record);
    let ue = format!("/nudr-dr/v2/subscription-data/{supi}");
    let (udm, pcf) = ("udm-of-the-data", "pcf-of-the-data");
    seed_nf_type_for_test(udm, NfType::Udm);
    seed_nf_type_for_test(pcf, NfType::Pcf);
    let every = format!("nudr-dr {DATA} {READ} {MODIFY}");
    let send = |request: SbiRequest, subject: &str, scope: &str| {
        let kid = stand_in::TEST_NRF_KID;
        let token = stand_in::es256_access_token_for(&sk, kid, "UDR", scope, subject);
        let request = request.with_header("authorization", format!("Bearer {token}"));
        let client = &client;
        async move { client.send_request(request).await.expect("an answer") }
    };

    // What the UDM has stored. The key is set by the UDM too.
    let held = json!({"communicationCharacteristics": {"ppDlPacketCount": 1}});
    for resource in ["pp-data", "pp-data-store/af-1"] {
        let put = access("PUT", &format!("{ue}/{resource}"), Some(held.clone()));
        assert_eq!(send(put, udm, &every).await.status, 201, "{resource}");
    }
    let key = json!({
        "authenticationMethod": "5G_AKA", "encPermanentKey": "a".repeat(32),
        "encOpcKey": "b".repeat(32), "sequenceNumber": {"sqn": "000000000020"},
    });
    let put = access("PUT", &format!("{ue}/{AUTH}"), Some(key));
    assert!(send(put, udm, &every).await.status < 300);
    let reads = ["pp-data", "pp-data-store/af-1", "pp-data-store/af-2", AUTH];
    let mut before = Vec::new();
    for resource in reads {
        let read = send(SbiRequest::get(format!("{ue}/{resource}")), udm, &every).await;
        before.push((read.status, read.http.content));
    }
    let statuses: Vec<u16> = before.iter().map(|(status, _)| *status).collect();
    assert_eq!(statuses, [200, 200, 404, 200]);

    for (subject, scope) in [(udm, "nudr-dr"), (pcf, "nudr-dr"), (pcf, &every)] {
        for (method, resource, body) in accesses() {
            let request = access(method, &format!("{ue}/{resource}"), body);
            let answer = send(request, subject, scope).await;
            assert_eq!(
                answer.status, 403,
                "{method} {resource} by {subject}: {scope}"
            );
            let content = answer.http.content.unwrap_or_default();
            assert!(!content.contains("encPermanentKey"), "{method} {resource}");
        }
    }
    for (resource, (status, content)) in reads.iter().zip(before) {
        let read = send(SbiRequest::get(format!("{ue}/{resource}")), udm, &every).await;
        assert_eq!((read.status, read.http.content), (status, content));
    }

    // The provisioned parameters are read with the service scope, as before.
    let read = SbiRequest::get(format!("{ue}/pp-data"));
    assert_eq!(send(read, pcf, "nudr-dr").await.status, 200);

    for (method, resource, body) in accesses() {
        let scope = match (method, resource) {
            ("GET", AUTH) => format!("nudr-dr {READ}"),
            (_, AUTH) => format!("nudr-dr {MODIFY}"),
            _ => format!("nudr-dr {DATA}"),
        };
        let request = access(method, &format!("{ue}/{resource}"), body);
        let answer = send(request, udm, &scope).await;
        assert!(
            answer.status < 300,
            "{method} {resource} by the UDM: {} {:?}",
            answer.status,
            answer.http.content
        );
    }
    udr.stop().await.expect("stop");
}

/// The NF type of the caller, by its certificate or by its token behind an SCP, with and
/// without a token.
#[tokio::test]
async fn the_nf_type_decides_for_parameters_and_the_authentication_subscription() {
    let (udm, pcf, scp) = ("udm-by-type", "pcf-by-type", "scp-by-type");
    seed_nf_type_for_test(udm, NfType::Udm);
    seed_nf_type_for_test(pcf, NfType::Pcf);
    let every = format!("nudr-dr {DATA} {READ} {MODIFY}");
    for (method, resource, body) in accesses() {
        let path = format!("/nudr-dr/v2/subscription-data/imsi-001019900041002/{resource}");
        for (cert, token, production, refused) in [
            (Some((udm, "UDM")), None, true, false),
            (Some((udm, "UDM")), Some(udm), true, false),
            (Some((pcf, "PCF")), None, true, true),
            (Some((pcf, "PCF")), None, false, true),
            (Some((pcf, "PCF")), Some(pcf), true, true),
            (Some((pcf, "AUSF")), Some(pcf), true, true),
            (Some((scp, "SCP")), Some(udm), true, false),
            (Some((scp, "SCP")), Some(pcf), true, true),
            (Some((scp, "SCP")), None, true, true),
            // No identity: only where nothing is checked.
            (None, None, true, true),
            (None, None, false, false),
        ] {
            let mut request = access(method, &path, body.clone());
            if let Some((id, nf_type)) = cert {
                request.peer_cert_nf_instance_id = Some(id.to_string());
                request.peer_cert_nf_types = vec![nf_type.to_string()];
            }
            if let Some(subject) = token {
                request.oauth2_subject = Some(subject.to_string());
                request.oauth2_scope = Some(every.clone());
            }
            let answer = data_access_refusal(&request, production).await;
            let wanted = refused.then_some(403);
            assert_eq!(
                answer.map(|r| r.status),
                wanted,
                "{method} {resource}: {cert:?} {token:?} {production}"
            );
        }
    }
}
