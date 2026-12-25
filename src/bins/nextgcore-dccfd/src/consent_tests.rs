//! #2906: data about a user is collected only with the user's consent.

use super::*;
use crate::consent;
use nextgcore_sbi::test_support::user_consent::ConsentUdm;

/// Run `test` with consent required, over one NWDAF, AMF and SMF each.
fn with_consent<F, Fut>(test: F)
where
    F: FnOnce(Network, Arc<ConsentUdm>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let nfs = [("nwdaf-1", "NWDAF"), ("amf-1", "AMF"), ("smf-1", "SMF")];
    with_network(&nfs, |network| async move {
        let udm = Arc::new(ConsentUdm::start().await);
        udm.set(
            "imsi-1",
            json!({"ANALYTICS": "CONSENT_GIVEN", "MODEL_TRAINING": "CONSENT_GIVEN"}),
        );
        udm.set("imsi-2", json!({"ANALYTICS": "CONSENT_GIVEN"}));
        udm.set("imsi-3", json!({"ANALYTICS": "CONSENT_NOT_GIVEN"}));
        udm.name("msisdn-1", "imsi-1");
        udm.name("msisdn-3", "imsi-3");
        consent::require(&coordination::CoordinationConfig {
            nrf_uri: udm.uri.clone(),
            own_api_root: "http://dccf".to_string(),
            nf_instance_id: DCCF.to_string(),
        });
        test(network, udm.clone()).await;
    });
}

/// The location of `user` (`"supi"` or `"gpsi"`), for these purposes.
fn location(uri: &str, user: (&str, &str), purposes: &[&str]) -> Value {
    let mut amf = json!({"eventList": [{"type": "LOCATION_REPORT"}]});
    amf[user.0] = json!(user.1);
    json!({
        "dataNotifCorrId": "c", "dataNotifUri": uri, "dataSub": {"amfDataSub": amf},
        "dataCollectPurposes": purposes, "suppFeat": "9",
    })
}

const NOWHERE: &str = "http://127.0.0.1:9/cb";
const ANALYTICS: &[&str] = &["ANALYTICS_GENERATION"];

fn refused(resp: &SbiResponse, status: u16, why: Option<&str>) {
    assert_eq!(resp.status, status, "{:?}", resp.http.content);
    assert_eq!(cause(resp).as_deref(), why);
}

const NOT_GRANTED: Option<&str> = Some("USER_CONSENT_NOT_GRANTED");

#[test]
fn data_is_collected_only_with_consent_2906() {
    with_consent(|network, _udm| async move {
        for (user, purposes) in [
            (("supi", "imsi-3"), ANALYTICS),
            (("supi", "imsi-9"), ANALYTICS),
            (("gpsi", "msisdn-3"), ANALYTICS),
            (("gpsi", "msisdn-9"), ANALYTICS),
            // Not for all of the purposes.
            (
                ("supi", "imsi-2"),
                &["ANALYTICS_GENERATION", "MODEL_TRAINING"],
            ),
            (("supi", "imsi-1"), &["SOMETHING_NEW"]),
        ] {
            let resp = subscribe(location(NOWHERE, user, purposes)).await;
            refused(&resp, 403, NOT_GRANTED);
        }
        // The purpose is needed.
        let mut body = location(NOWHERE, ("supi", "imsi-1"), &[]);
        let resp = subscribe(body.clone()).await;
        refused(&resp, 400, Some("OPTIONAL_IE_INCORRECT"));
        body.as_object_mut().unwrap().remove("dataCollectPurposes");
        let resp = subscribe(body).await;
        refused(&resp, 400, Some("MANDATORY_IE_MISSING"));
        // Nobody could check these.
        let mut body = location(NOWHERE, ("groupId", "g"), ANALYTICS);
        refused(&subscribe(body.clone()).await, 501, None);
        body["dataSub"] = json!({"smfDataSub": {
            "eventSubs": [{"event": "PDU_SES_EST"}], "anyUeInd": true,
        }});
        refused(&subscribe(body).await, 501, None);
        assert!(network.subscribed().is_empty(), "no producer was asked");

        for user in [("supi", "imsi-1"), ("gpsi", "msisdn-1")] {
            let both = &["ANALYTICS_GENERATION", "MODEL_TRAINING"];
            let mut body = location(NOWHERE, user, both);
            let resource = subscribed(body.clone()).await;
            // An update is checked as well.
            body["dataSub"]["amfDataSub"] = json!({
                "eventList": [{"type": "LOCATION_REPORT"}], "supi": "imsi-3",
            });
            let resp = call(SbiRequest::put(&resource), Some(body)).await;
            refused(&resp, 403, NOT_GRANTED);
        }
        assert_eq!(network.subscribed().len(), 2);
    });
}

/// In a list the users who did not agree are left out. What an NWDAF is asked without a user
/// is not the DCCF's to check.
#[test]
fn users_of_a_list_are_left_out_2906() {
    with_consent(|network, _udm| async move {
        let mut body = request("a", mobility_of("imsi-1"));
        let target = "/anaSub/eventSubscriptions/0/tgtUe";
        *body.pointer_mut(target).unwrap() =
            json!({"supis": ["imsi-1", "imsi-3", "imsi-2"], "gpsis": ["msisdn-3"]});
        body["dataCollectPurposes"] = json!(ANALYTICS);
        let resp = subscribe(body.clone()).await;
        assert_eq!(resp.status, 201);
        let answer: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let left = json!({"supis": ["imsi-1", "imsi-2"]});
        assert_eq!(answer.pointer(target), Some(&left));
        let sent = &network.subscribed()[0];
        assert_eq!(sent["eventSubscriptions"][0]["tgtUe"], left);

        *body.pointer_mut(target).unwrap() = json!({"supis": ["imsi-3"]});
        refused(&subscribe(body).await, 403, NOT_GRANTED);
        subscribed(request(
            "n",
            json!({"eventSubscriptions": [{"event": "NF_LOAD"}]}),
        ))
        .await;
        subscribed(request(
            "g",
            json!({"eventSubscriptions": [{"event": "UE_MOBILITY", "tgtUe": {"anyUe": true}}]}),
        ))
        .await;
    });
}

/// At an AMF or SMF the target is a user who agreed, and nothing beside it, on create and on
/// update.
#[test]
fn only_named_users_are_a_target_at_an_amf_or_smf_2906() {
    with_consent(|network, _udm| async move {
        let mut amf = location(NOWHERE, ("supi", "imsi-1"), ANALYTICS);
        amf["dataSub"]["amfDataSub"]["anyUE"] = json!(false);
        let mut smf = location(NOWHERE, ("supi", "imsi-1"), ANALYTICS);
        smf["dataSub"] = json!({"smfDataSub": {
            "eventSubs": [{"event": "PDU_SES_EST"}], "supi": "imsi-1", "dnn": "internet",
        }});
        let resources = [subscribed(amf.clone()).await, subscribed(smf.clone()).await];
        let asked = network.subscribed().len();
        assert_eq!(asked, 2);

        let nested = json!([{"type": "LOCATION_REPORT", "notifyForSupiList": ["imsi-3"]}]);
        let mut wrong = Vec::new();
        for (member, value) in [
            ("anyUE", json!(true)),
            ("anyUE", json!("true")),
            ("groupId", json!("g")),
            ("pei", json!("imei-1")),
            ("includeSupiList", json!(["imsi-1"])),
            ("includeGpsiList", json!(["msisdn-1"])),
            ("excludeSupiList", json!(["imsi-1"])),
            ("supis", json!(["imsi-1"])),
            ("somethingNew", json!({"ues": "all"})),
            ("eventList", nested),
        ] {
            let mut body = amf.clone();
            body["dataSub"]["amfDataSub"][member] = value;
            wrong.push((0, body));
        }
        // The user who agreed is not the target.
        let mut body = amf.clone();
        body["dataSub"]["amfDataSub"] = json!({
            "eventList": [{"type": "LOCATION_REPORT"}], "anyUE": true, "x": {"supi": "imsi-1"},
        });
        wrong.push((0, body.clone()));
        body["dataSub"]["amfDataSub"]["anyUE"] = json!(false);
        wrong.push((0, body));
        for (member, value) in [("anyUeInd", json!(true)), ("groupId", json!("g"))] {
            let mut body = smf.clone();
            body["dataSub"]["smfDataSub"][member] = value;
            wrong.push((1, body));
        }
        let mut served = Vec::new();
        for (n, body) in wrong {
            let what = body["dataSub"].to_string();
            let created = subscribe(body.clone()).await.status;
            let updated = call(SbiRequest::put(&resources[n]), Some(body)).await;
            if (created, updated.status) != (501, 501) {
                served.push(format!("{created} {} {what}", updated.status));
            }
        }
        assert!(served.is_empty(), "{served:#?}");
        // Of a SUPI and a GPSI, both must have agreed.
        amf["dataSub"]["amfDataSub"]["gpsi"] = json!("msisdn-3");
        refused(&subscribe(amf).await, 403, NOT_GRANTED);
        assert_eq!(network.subscribed().len(), asked, "no producer was asked");
    });
}

/// An event subscription of whose target no user is left is not sent.
#[test]
fn a_target_is_not_sent_without_its_users_2906() {
    with_consent(|network, _udm| async move {
        let mut body = request("a", mobility_of("imsi-1"));
        body["dataCollectPurposes"] = json!(ANALYTICS);
        let event = |target: Value| json!({"event": "UE_MOBILITY", "tgtUe": target});
        let spec = "eventSubscriptions";
        let send = |events: Value| {
            let mut body = body.clone();
            body["anaSub"][spec] = events;
            body
        };
        let agreed = event(json!({"supis": ["imsi-1"]}));
        let mixed = event(json!({"supis": ["imsi-3"], "gpsis": ["msisdn-1"]}));
        let events = json!([
            event(json!({"supis": ["imsi-3"]})),
            agreed,
            mixed,
            event(json!({"supis": ["imsi-3"], "intGroupIds": ["g"]})),
            {"event": "NF_LOAD"},
        ]);
        let left = json!([agreed, event(json!({"gpsis": ["msisdn-1"]})), {"event": "NF_LOAD"}]);
        let resource = subscribed(send(events.clone())).await;
        assert_eq!(network.subscribed()[0][spec], left);
        let resp = call(SbiRequest::put(&resource), Some(send(events))).await;
        assert_eq!(resp.status, 200);
        let answer: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(answer["anaSub"][spec], left);

        let asked = network.subscribed().len();
        let nobody = json!([event(json!({"supis": ["imsi-3"], "gpsis": ["msisdn-3"]}))]);
        refused(&subscribe(send(nobody.clone())).await, 403, NOT_GRANTED);
        let resp = call(SbiRequest::put(&resource), Some(send(nobody))).await;
        refused(&resp, 403, NOT_GRANTED);
        assert_eq!(network.subscribed().len(), asked);
    });
}

#[test]
fn a_check_of_an_nwdaf_counts_2906() {
    use nextgcore_sbi::owner_binding::seed_nf_type_for_test;
    const NWDAF: &str = "4e3c2906-0000-4000-8000-0000000000da";
    const PCF: &str = "4e3c2906-0000-4000-8000-0000000000fc";
    seed_nf_type_for_test(NWDAF, nextgcore_sbi::types::NfType::Nwdaf);
    seed_nf_type_for_test(PCF, nextgcore_sbi::types::NfType::Pcf);
    with_consent(|network, udm| async move {
        let mut body = location(NOWHERE, ("supi", "imsi-3"), ANALYTICS);
        body["checkedConsentInd"] = json!(true);
        let post = || SbiRequest::post(Collection::Data.path());
        let resp = call_as(PCF, post(), Some(body.clone())).await;
        refused(&resp, 403, NOT_GRANTED);
        let reads = udm.reads();
        assert_eq!(call_as(NWDAF, post(), Some(body.clone())).await.status, 201);
        assert_eq!(udm.reads(), reads, "the UDM is not asked");
        body["checkedConsentInd"] = json!(false);
        let resp = call_as(NWDAF, post(), Some(body)).await;
        refused(&resp, 403, NOT_GRANTED);
        assert_eq!(network.subscribed().len(), 1);
        // It goes on whatever this DCCF knows of the user.
        consent::refresh().await;
        assert_eq!(dccf_context_subscription_count(), 1);
    });
}

/// The consumer is told why, and a producer subscription that another consumer uses for
/// another purpose stays.
#[test]
fn a_revocation_ends_the_subscription_2906() {
    with_consent(|network, udm| async move {
        let (server, uri, got) = consumer().await;
        let training = &["MODEL_TRAINING", "ANALYTICS_GENERATION"];
        subscribed(location(&uri, ("supi", "imsi-1"), training)).await;
        let stays = subscribed(location(&uri, ("supi", "imsi-1"), ANALYTICS)).await;
        subscribed(location(&uri, ("supi", "imsi-2"), ANALYTICS)).await;
        assert_eq!(network.subscribed().len(), 2);

        let callback = udm.subscriptions()[0]["callbackReference"].clone();
        let changed = |supi: &str| ConsentUdm::notification(supi);
        let other = json!("http://dccf/ndccf-datamanagement/v1/notify/sdm-notify/other");
        assert_eq!(notify(&other, changed("imsi-1")).await, 404);
        assert_eq!(notify(&callback, json!({})).await, 400);
        udm.set("imsi-1", json!({"ANALYTICS": "CONSENT_GIVEN"}));
        assert_eq!(notify(&callback, changed("imsi-1")).await, 204);
        assert!(eventually(|| got.lock().unwrap().len() == 1).await);
        let told = got.lock().unwrap()[0].clone();
        assert_eq!(told["terminationReq"], true);
        assert_eq!(told["termCause"], "USER_CONSENT_REVOKED");
        assert_eq!(told["reUserConsentPurs"], json!(["MODEL_TRAINING"]));
        assert!(network.deleted().is_empty(), "another consumer uses it");

        udm.set("imsi-1", Value::Null);
        assert_eq!(notify(&callback, changed("imsi-1")).await, 204);
        assert!(eventually(|| network.deleted().len() == 1).await);
        assert_eq!(call(SbiRequest::delete(&stays), None).await.status, 404);
        assert_eq!(dccf_context_subscription_count(), 1, "that of imsi-2");
        server.stop().await.ok();
    });
}

/// Without the UDM a new request is refused, and a subscription goes on until the UDM says
/// that the consent is gone. That is found without a notification too, after a restart.
#[test]
fn the_udm_is_asked_again_2906() {
    with_consent(|network, udm| async move {
        subscribed(location(NOWHERE, ("supi", "imsi-1"), ANALYTICS)).await;
        udm.fail(true);
        let resp = subscribe(location(NOWHERE, ("supi", "imsi-2"), ANALYTICS)).await;
        refused(&resp, 403, NOT_GRANTED);
        // A new process knows no consent yet.
        consent::require(&coordination::CoordinationConfig {
            nrf_uri: udm.uri.clone(),
            own_api_root: "http://dccf".to_string(),
            nf_instance_id: DCCF.to_string(),
        });
        consent::refresh().await;
        assert_eq!(dccf_context_subscription_count(), 1);
        udm.fail(false);
        udm.set("imsi-1", Value::Null);
        consent::age();
        consent::refresh().await;
        assert_eq!(dccf_context_subscription_count(), 0);
        assert!(eventually(|| network.deleted().len() == 1).await);
    });
}

/// A subscription of a time when no consent was required ends when it is.
#[test]
fn an_unchecked_subscription_ends_2906() {
    with_network(&[("amf-1", "AMF")], |network| async move {
        subscribed(location(NOWHERE, ("supi", "imsi-3"), ANALYTICS)).await;
        consent::refresh().await;
        assert_eq!(dccf_context_subscription_count(), 1, "not required");
        consent::require(&coordination::CoordinationConfig {
            nrf_uri: "http://127.0.0.1:9".to_string(),
            own_api_root: "http://dccf".to_string(),
            nf_instance_id: DCCF.to_string(),
        });
        consent::refresh().await;
        assert_eq!(dccf_context_subscription_count(), 0);
        assert!(eventually(|| network.deleted().len() == 1).await);
    });
}

#[test]
fn the_setting_is_a_boolean_2906() {
    let of = |yaml: &str| consent::required(&serde_yaml::from_str(yaml).unwrap());
    assert_eq!(of("dccf: {}"), Ok(false));
    assert_eq!(of("dccf: {user_consent: {required: true}}"), Ok(true));
    assert!(of("dccf: {user_consent: {required: maybe}}").is_err());
}
