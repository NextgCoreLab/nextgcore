//! #2931: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the AUSF, the UDM, the NSSF
//! and the PCF. The setting is read once in a process, so [`in_a_process_of_its_own_2931`] runs
//! alone in one. The SCP is in [`the_scp_finds_the_ausf_the_udm_and_the_nssf_2931`].

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::NfType;

use super::connection_end_tests::{rig, uplink, ASSOC};
use super::plain_5gmm_gate_tests::{authentication_response, hxres_star, RAND};
use super::slice_selection_tests::Serves;
use super::unconfirmed_identity_tests::{as_itself, Rig};
use super::*;
use crate::ngap_path::ue_context_takeover::takeover_sdm_resubscribe;
use crate::sbi_path::{call_udm_sdm_get_am_data, call_udm_sdm_unsubscribe, SbiServiceType};

const AUSF: &str = "http://ausf-a.invalid:80";
const UDM: &str = "http://udm-a.invalid:81";
const PCF: &str = "http://pcf-a.invalid:82";
/// Of the registration, and those whose AM data is refused by the SCP and by the UDM.
const SUPI: &str = "imsi-001010000029321";
const REFUSED_BY_SCP: &str = "imsi-001010000029322";
const REFUSED_BY_UDM: &str = "imsi-001010000029323";

fn at_a(host: &str, port: u16) -> Option<(String, u16)> {
    Some((format!("{host}-a.invalid"), port))
}

pub(super) fn from_scp(status: u16, body: serde_json::Value) -> SbiResponse {
    SbiResponse::with_status(status)
        .with_body(body.to_string(), "application/problem+json")
        .with_header("Server", "SCP-scp1.5gc.local")
}

/// What an SCP gives with a producer of each kind behind it. `sent_before`: how often it got
/// a request for the same.
fn answer(request: &SbiRequest, sent_before: usize) -> SbiResponse {
    let uri = request.header.uri.split('?').next().unwrap();
    let named = request.http.get_header("3gpp-Sbi-Target-apiRoot").is_some();
    let json = |status, body| {
        SbiResponse::with_status(status)
            .with_json_body(&body)
            .unwrap()
    };
    let created =
        |location: String| SbiResponse::with_status(201).with_header("Location", location);
    let of_ausf = |r: SbiResponse| r.with_header("3gpp-Sbi-Target-apiRoot", AUSF);
    let of_udm = |r: SbiResponse| r.with_header("3gpp-Sbi-Target-apiRoot", UDM);
    match (request.header.method.as_str(), uri) {
        ("POST", "/nausf-auth/v1/ue-authentications") => {
            let started = json(
                201,
                serde_json::json!({
                    "authType": "5G_AKA",
                    "5gAuthData": {
                        "rand": hex::encode(RAND),
                        "autn": hex::encode([0x11u8; 16]),
                        "hxresStar": hex::encode(hxres_star()),
                    },
                }),
            )
            .with_header("Location", format!("{uri}/ctx-2931"));
            // The second one is of an AUSF that is not told.
            match sent_before {
                0 => of_ausf(started),
                _ => started,
            }
        }
        ("PUT", u) if u.ends_with("/5g-aka-confirmation") => of_ausf(json(
            200,
            serde_json::json!({
                "authResult": "AUTHENTICATION_SUCCESS",
                "supi": SUPI,
                "kseaf": "77".repeat(32),
            }),
        )),
        ("GET", u) if u.ends_with("/am-data") && u.contains(REFUSED_BY_SCP) => from_scp(
            404,
            serde_json::json!({ "status": 404, "cause": "USER_NOT_FOUND" }),
        ),
        ("GET", u) if u.ends_with("/am-data") && u.contains(REFUSED_BY_UDM) => {
            of_udm(json(404, serde_json::json!({ "cause": "USER_NOT_FOUND" })))
        }
        ("GET", u) if u.ends_with("/am-data") => of_udm(json(
            200,
            serde_json::json!({
                "nssai": {
                    "defaultSingleNssais": [{ "sst": 1 }],
                    "singleNssais": [{ "sst": 3 }],
                },
            }),
        )),
        ("GET", "/nnssf-nsselection/v2/network-slice-information") => json(
            200,
            serde_json::json!({
                "allowedNssaiList": [{
                    "allowedSnssaiList": [{ "allowedSnssai": { "sst": 1 } }],
                    "accessType": "3GPP_ACCESS",
                }],
                "rejectedNssaiInPlmn": [{ "sst": 3 }],
            }),
        ),
        ("POST", u) if u.ends_with("/sdm-subscriptions") => {
            of_udm(created(format!("{UDM}{u}/sub-gone")))
        }
        ("POST", "/npcf-am-policy-control/v1/policies") => {
            created(format!("{uri}/am-1")).with_header("3gpp-Sbi-Target-apiRoot", PCF)
        }
        ("POST", u) => created(format!("{u}/created")),
        ("DELETE", u) if named && u.ends_with("/sub-gone") => from_scp(
            504,
            serde_json::json!({ "status": 504, "cause": "TARGET_NF_NOT_REACHABLE" }),
        ),
        // It got the request and did not answer.
        ("DELETE", u) if u.ends_with("/sub-lost") => {
            from_scp(504, serde_json::json!({ "status": 504 }))
        }
        ("GET", _) => of_udm(SbiResponse::with_status(404)),
        _ => SbiResponse::with_status(204),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scp_finds_the_ausf_the_udm_and_the_nssf_2931() {
    let seen: Arc<std::sync::Mutex<Vec<SbiRequest>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let (scp, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            let mut seen = sink.lock().unwrap();
            let same = |r: &&SbiRequest| r.header.uri == request.header.uri;
            let answer = answer(&request, seen.iter().filter(same).count());
            seen.push(request);
            async move { answer }
        })
        .await;
    let run = tokio::task::spawn_blocking(move || {
        let test = "ngap_path::tests::scp_discovery_tests::in_a_process_of_its_own_2931";
        std::process::Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .env(
                "NEXTGCORE_SBI_SCP",
                format!("http://127.0.0.1:{}", addr.port()),
            )
            .env("NEXTGCORE_SBI_SCP_DISCOVERY", "scp")
            .env("NSSF_SBI_ADDR", "nssf-of-the-environment.invalid")
            .output()
            .expect("it runs")
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
    scp.stop().await.expect("stop");

    let seen = seen.lock().unwrap();
    let header = |r: &SbiRequest, name: &str| r.http.get_header(name).cloned();
    let mut calls: Vec<_> = seen
        .iter()
        .filter(|r| {
            ["/nausf-", "/nudm-", "/nnssf-", "/npcf-"]
                .iter()
                .any(|service| r.header.uri.starts_with(service))
        })
        .map(|r| {
            let uri = r.header.uri.split('?').next().unwrap();
            let to = match header(r, "3gpp-Sbi-Discovery-target-nf-type") {
                Some(nf) => {
                    assert_eq!(header(r, "3gpp-Sbi-Target-apiRoot"), None);
                    let requester = header(r, "3gpp-Sbi-Discovery-requester-nf-type");
                    assert_eq!(requester.as_deref(), Some("AMF"));
                    let service = header(r, "3gpp-Sbi-Discovery-service-names");
                    // #3511: whom it is for.
                    let supi = header(r, "3gpp-Sbi-Discovery-supi");
                    let indicator = header(r, "3gpp-Sbi-Discovery-routing-indicator");
                    let of_ue = (nf == "UDM").then(|| uri.split('/').nth(3).unwrap());
                    assert_eq!(supi.as_deref(), of_ue, "{uri}");
                    assert_eq!(indicator, None, "any AUSF serves the default one");
                    format!("{nf} {}", service.unwrap_or_default())
                }
                None => header(r, "3gpp-Sbi-Target-apiRoot").unwrap_or_default(),
            };
            format!("{} {uri} {to}", r.header.method)
        })
        .collect();
    // Some are sent at the same time.
    calls.sort();
    let authentications = "/nausf-auth/v1/ue-authentications";
    let uecm = |supi| format!("/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access");
    let sdm = |supi| format!("/nudm-sdm/v2/{supi}");
    let mut expected = vec![
        format!("POST {authentications} AUSF nausf-auth"),
        format!("POST {authentications} AUSF nausf-auth"),
        // At the AUSF that has the vector.
        format!("PUT {authentications}/ctx-2931/5g-aka-confirmation {AUSF}"),
        format!("DELETE {authentications}/ctx-2931/5g-aka-confirmation {AUSF}"),
        format!("PUT {} UDM nudm-uecm", uecm(SUPI)),
        format!("GET {}/am-data UDM nudm-sdm", sdm(SUPI)),
        format!("GET {}/smf-select-data UDM nudm-sdm", sdm(SUPI)),
        format!("POST {}/sdm-subscriptions UDM nudm-sdm", sdm(SUPI)),
        "GET /nnssf-nsselection/v2/network-slice-information NSSF nnssf-nsselection".to_string(),
        "POST /npcf-am-policy-control/v1/policies PCF npcf-am-policy-control".to_string(),
        // At the PCF that has the first one.
        format!("POST /npcf-ue-policy-control/v1/policies {PCF}"),
        format!("DELETE /npcf-am-policy-control/v1/policies/am-1 {PCF}"),
        format!("DELETE /npcf-ue-policy-control/v1/policies/created {PCF}"),
        // At the UDM that has it. That one is gone, so then at any.
        format!("DELETE {}/sdm-subscriptions/sub-gone {UDM}", sdm(SUPI)),
        format!(
            "DELETE {}/sdm-subscriptions/sub-gone UDM nudm-sdm",
            sdm(SUPI)
        ),
        format!("PATCH {} UDM nudm-uecm", uecm(SUPI)),
        // No answer does not say that it is gone.
        format!("DELETE {}/sdm-subscriptions/sub-lost {UDM}", sdm(SUPI)),
        format!("GET {}/am-data UDM nudm-sdm", sdm(REFUSED_BY_SCP)),
        format!("GET {}/am-data UDM nudm-sdm", sdm(REFUSED_BY_UDM)),
        // A takeover: the new subscription at any UDM, the old one at its own.
        format!("POST {}/sdm-subscriptions UDM nudm-sdm", sdm(SUPI)),
        format!(
            "DELETE {}/sdm-subscriptions/sub-old http://udm-b.invalid:82",
            sdm(SUPI)
        ),
    ];
    expected.sort();
    assert_eq!(calls, expected);
    let discovered = |nf: &str| {
        seen.iter()
            .any(|r| r.http.get_param("target-nf-type").is_some_and(|t| t == nf))
    };
    assert!(!["AUSF", "UDM", "NSSF", "PCF"]
        .iter()
        .any(|nf| discovered(nf)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the_scp_finds_the_ausf_the_udm_and_the_nssf_2931 runs it"]
async fn in_a_process_of_its_own_2931() {
    let mut rig = rig().await;
    authentication(&mut rig).await;
    registration_and_its_end(&mut rig).await;

    let udm_a = Producer::At("udm-a.invalid".to_string(), 81);
    let lost = call_udm_sdm_unsubscribe(&udm_a, SUPI, "sub-lost").await;
    assert!(lost.is_err(), "it may still be there");

    // What the SCP says of the way to a UDM is no answer about the subscriber.
    let producer = |supi| crate::sbi_path::producer_for(SbiServiceType::NudmSdm, supi);
    let udm = producer(SUPI).await.expect("a UDM");
    let client = crate::sbi_path::producer_client(&udm, NfType::Udm);
    let cap = crate::sbi_path::max_response_body_for(NfType::Udm);
    assert_eq!(client.config().max_response_body, Some(cap));
    for (supi, cause) in [
        (REFUSED_BY_SCP, GmmCause::PayloadWasNotForwarded),
        (
            REFUSED_BY_UDM,
            GmmCause::UeIdentityCannotBeDerivedByTheNetwork,
        ),
    ] {
        let udm = producer(supi).await.expect("a UDM");
        let refused = call_udm_sdm_get_am_data(&udm, supi).await;
        let refused = refused.expect_err("refused");
        assert_eq!(gmm_cause_from_sbi_error(&refused), cause, "{supi}");
    }

    let places = Arc::new(tokio::sync::Semaphore::new(1));
    let old = (
        "sub-old".to_string(),
        Some(("udm-b.invalid".to_string(), 82)),
    );
    let made = takeover_sdm_resubscribe(&udm, SUPI, "amf", Some(old), Arc::clone(&places)).await;
    let made = made.expect("subscribed");
    assert_eq!((made.id.as_str(), made.udm), ("sub-gone", at_a("udm", 81)));
    // The SCP of this test counts its requests when all of them have ended.
    while Arc::strong_count(&places) > 1 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The rest of an authentication is at the AUSF that started it, so one that the SCP does not
/// name is of no use.
async fn authentication(rig: &mut Rig) {
    let (id, ran) = rig.connect(ASSOC, 931, as_itself(31)).await;
    let ue = rig.server.ue_auth_state.get(id).expect("UE");
    let running = ue.procedure.authentication.expect("it runs");
    assert_eq!(Some(running.ausf), at_a("ausf", 80));
    uplink(&mut rig.server, id, ran, &authentication_response()).await;
    let ue = rig.server.ue_auth_state.get(id).expect("UE");
    assert_eq!(ue.amf_ue.supi.as_deref(), Some(SUPI));
    rig.server.forget_ue(id);

    let suci = "suci-0-001-01-0-0-0-1";
    let ausf = crate::sbi_path::producer_for(SbiServiceType::NausfAuth, suci)
        .await
        .expect("an AUSF");
    let unnamed = crate::sbi_path::call_ausf_authenticate_with_resync(
        &ausf,
        suci,
        "5G:mnc001.mcc001.3gppnetwork.org",
        &PlmnId::new("001", "01"),
        None,
    )
    .await;
    assert!(matches!(
        unnamed,
        Err(crate::sbi_path::SbiError::ResponseParseError(_))
    ));
}

async fn registration_and_its_end(rig: &mut Rig) {
    let slice = |sst| SNssai { sst, sd: None };
    let _serves = Serves::set(&[slice(1)]);
    let (id, ran) = (29_310_001, 2_931_001);
    let mut ue = UeNasContext::new(id, ran, ASSOC, false);
    ue.amf_ue.supi = Some(SUPI.to_string());
    ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
    ue.amf_ue.requested_nssai = vec![slice(1), slice(3)];
    rig.server.ue_auth_state.insert(id, ue);
    rig.server
        .complete_registration(ASSOC, id, ran)
        .await
        .expect("handled");
    rig.server.settle_steps().await;
    let ue = rig.server.ue_auth_state.get(id).expect("UE");
    assert_eq!(ue.amf_ue.allowed_nssai, [slice(1)]);
    assert_eq!(ue.sdm_subscription_id.as_deref(), Some("sub-gone"));
    assert_eq!(ue.sdm_subscription_udm, at_a("udm", 81));
    let policy = &ue.amf_ue.policy_association;
    assert_eq!(policy.id.as_deref(), Some("am-1"));
    assert_eq!(policy.pcf, at_a("pcf", 82));

    // Each request that ends something has a reference to the permits until it is answered.
    rig.server.end_registration(id);
    let ended = tokio::time::timeout(Duration::from_secs(20), async {
        while Arc::strong_count(&rig.server.udm_purge_permits) > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    ended.await.expect("answered");
}
