//! #3600: the location of a UE goes to an AF only with the consent of its user.

use super::*;
use crate::context::{NefMonitoringSubscription, SouthboundProducer};
use crate::tests::{
    block_on, lock_globals, monitoring_request, producer_2102, requests_2102, reset_context,
    set_producers, Seen2102,
};
use crate::{created_subscription_id, nef_sbi_request_handler};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::user_consent::ConsentUdm;
use std::sync::Mutex;

const USER: &str = "imsi-001010000003600";
const MSISDN: &str = "491700003600";
const COLLECTION: &str = "/3gpp-monitoring-event/v1/af1/subscriptions";

type Got = Arc<Mutex<Vec<Value>>>;

/// An AF that answers with `status`, and what it got.
async fn af(status: u16) -> (SbiServer, String, Got) {
    let got = Got::default();
    let sink = got.clone();
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let sink = sink.clone();
            async move {
                let body = serde_json::from_str(&req.http.content.unwrap_or_default()).unwrap();
                sink.lock().unwrap().push(body);
                SbiResponse::with_status(status).with_header("retry-after", "1")
            }
        })
        .await;
    (server, format!("http://127.0.0.1:{}/af", addr.port()), got)
}

struct Net {
    udm: ConsentUdm,
    /// What the UDM's event exposure was asked.
    producer: Seen2102,
    reports_at: String,
    reports: Got,
    revocations_at: String,
    revocations: Got,
}

/// Run `test` with consent required, over a UDM whose producer answers after `delay` and an
/// AF that answers reports with `status`.
fn with_consent<F, Fut>(delay: Duration, status: u16, test: F)
where
    F: FnOnce(Net) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let _guard = lock_globals();
    southbound_reconcile::clear_for_test();
    reset_context();
    block_on(async {
        let patch = Arc::new(std::sync::atomic::AtomicU16::new(500));
        let (server, uri, producer) = producer_2102(SouthboundProducer::Udm, delay, patch).await;
        set_producers(None, Some(&uri));
        let udm = ConsentUdm::start().await;
        udm.name(&format!("msisdn-{MSISDN}"), USER);
        udm.set(USER, json!({ PURPOSE: "CONSENT_GIVEN" }));
        nef_self()
            .write()
            .unwrap()
            .set_udm_sdm_uri(Some(udm.uri.clone()));
        require(&udm.uri, "http://nef", "nef-1");
        let (reports_af, reports_at, reports) = af(status).await;
        let (revocations_af, revocations_at, revocations) = af(204).await;
        let net = Net {
            udm,
            producer,
            reports_at,
            reports,
            revocations_at,
            revocations,
        };
        test(net).await;
        for server in [server, reports_af, revocations_af] {
            let _ = server.stop().await;
        }
    });
    set(None);
    southbound_reconcile::clear_for_test();
    reset_context();
}

impl Net {
    fn body(&self) -> Value {
        json!({
            "supportedFeatures": "4000004",
            "monitoringType": LOCATION_REPORTING,
            "monitorExpireTime": "2099-01-01T00:00:00Z",
            "msisdn": MSISDN,
            "notificationDestination": self.reports_at,
            "revocationNotifUri": self.revocations_at,
        })
    }

    async fn created(&self) -> NefMonitoringSubscription {
        let created = call(monitoring_request(self.body())).await;
        assert_eq!(created.status, 201, "{:?}", created.http.content);
        stored(&created_subscription_id(&created).unwrap()).unwrap()
    }

    /// The user takes the consent back, and the UDM tells it where it was asked to.
    async fn take_back(&self) -> u16 {
        self.udm.set(USER, json!({ PURPOSE: "CONSENT_NOT_GIVEN" }));
        self.tell(&ConsentUdm::notification(USER)).await.status
    }

    async fn tell(&self, body: &Value) -> SbiResponse {
        let asked = self.udm.subscriptions();
        let callback = asked[0]["callbackReference"].as_str().unwrap();
        let path = callback.strip_prefix("http://nef").unwrap();
        call(SbiRequest::post(path).with_json_body(body).unwrap()).await
    }

    fn asked(&self, method: &str) -> usize {
        requests_2102(&self.producer, method).len()
    }
}

async fn call(request: SbiRequest) -> SbiResponse {
    nef_sbi_request_handler(request).await
}

fn json_of(response: &SbiResponse) -> Value {
    serde_json::from_str(response.http.content.as_deref().unwrap_or("null")).unwrap()
}

fn stored(id: &str) -> Option<NefMonitoringSubscription> {
    nef_self().read().unwrap().subscription_find(id)
}

/// A location report of the producer on the callback URI of `sub`.
async fn report(sub: &NefMonitoringSubscription) -> u16 {
    let token = sub.notify_token.as_ref().unwrap().as_str();
    let uri = format!(
        "/nnef-eventexposure/v1/notify/{}/{}/{token}",
        sub.id,
        crate::NEF_NOTIFY_SEGMENT
    );
    let body = json!({"reportList": [{"type": "LOCATION_REPORT"}]});
    let request = SbiRequest::post(&uri).with_json_body(&body).unwrap();
    call(request).await.status
}

async fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never: {what}");
}

/// Long enough for what would come to have come.
async fn a_while() {
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// Each refusal of TS 29.522 §4.4.2, before a producer is asked.
#[test]
fn a_location_needs_the_consent_3600() {
    with_consent(Duration::ZERO, 204, |net| async move {
        let refused = |body: Value, status: u16, cause: &'static str| async move {
            let answer = call(monitoring_request(body.clone())).await;
            assert_eq!(answer.status, status, "{body}");
            assert_eq!(json_of(&answer)["cause"], cause, "{body}");
        };
        let no_feature = "CONSENT_REVOCATION_NOT_SUPPORTED";
        let missing = "MANDATORY_IE_MISSING";
        let with = |name: &str, value: Value| {
            let mut body = net.body();
            body[name] = value;
            body
        };
        refused(with("supportedFeatures", json!("4")), 403, no_feature).await;
        refused(with("supportedFeatures", Value::Null), 403, no_feature).await;
        refused(with("revocationNotifUri", Value::Null), 400, missing).await;
        for uri in ["ftp://af/r", "af"] {
            let body = with("revocationNotifUri", json!(uri));
            refused(body, 400, "MANDATORY_IE_INCORRECT").await;
        }
        let mut internal = with("supi", json!(USER));
        internal.as_object_mut().unwrap().remove("msisdn");
        refused(internal, 400, missing).await;
        assert_eq!(net.udm.reads(), 0, "the UDM was not asked for that");

        let not_granted = "USER_CONSENT_NOT_GRANTED";
        for given in [
            Value::Null,
            json!({ PURPOSE: "CONSENT_NOT_GIVEN" }),
            json!({ "ANALYTICS": "CONSENT_GIVEN" }),
        ] {
            net.udm.set(USER, given);
            consents().unwrap().age();
            refused(net.body(), 403, not_granted).await;
        }
        // The user has agreed, and the UDM does not say so.
        net.udm.set(USER, json!({ PURPOSE: "CONSENT_GIVEN" }));
        let silent = ConsentUdm::start().await;
        silent.fail(true);
        require(&silent.uri, "http://nef", "nef-1");
        refused(net.body(), 403, not_granted).await;
        assert_eq!(nef_self().read().unwrap().subscription_count(), 0);
        assert_eq!(net.asked("POST"), 0);

        // The clause is about LOCATION_REPORTING only.
        let mut other = with("monitoringType", json!("LOSS_OF_CONNECTIVITY"));
        other["supportedFeatures"] = json!("1");
        assert_eq!(call(monitoring_request(other)).await.status, 201);
    });
}

/// Without the setting nothing is asked, and the feature is not granted.
#[test]
fn without_the_setting_nothing_is_asked_3600() {
    with_consent(Duration::ZERO, 204, |net| async move {
        set(None);
        net.udm.set(USER, Value::Null);
        let created = call(monitoring_request(net.body())).await;
        assert_eq!(created.status, 201);
        let granted = json_of(&created);
        assert_eq!(granted["supportedFeatures"], "4");
        assert!(granted.get("revocationNotifUri").is_none());
        let sub = stored(&created_subscription_id(&created).unwrap()).unwrap();
        assert_eq!(sub.consent, Consent::NotChecked);
        assert_eq!(report(&sub).await, 204);
        wait_for("the report", || net.reports.lock().unwrap().len() == 1).await;
        assert_eq!(net.udm.reads(), 0);
    });
}

/// Reports go out with the consent. When it is taken back they stop, the producer's
/// subscription ends, the AF is told, and its resource has no UE until the AF deletes it.
#[test]
fn a_revocation_ends_the_reports_3600() {
    with_consent(Duration::ZERO, 204, |net| async move {
        let sub = net.created().await;
        let uri = format!("{COLLECTION}/{}", sub.id);
        let granted = json_of(&call(SbiRequest::get(&uri)).await);
        assert_eq!(granted["supportedFeatures"], "4000004");
        assert_eq!(granted["revocationNotifUri"], net.revocations_at);
        assert_eq!(granted["msisdn"], MSISDN);
        assert_eq!(report(&sub).await, 204);
        wait_for("the report", || net.reports.lock().unwrap().len() == 1).await;
        assert_eq!(net.udm.live().len(), 1);

        // Another purpose is taken back, and this one is still there.
        let told = net.tell(&ConsentUdm::notification(USER)).await;
        assert_eq!(told.status, 204);
        a_while().await;
        assert!(stored(&sub.id).unwrap().southbound.is_some());

        assert_eq!(net.take_back().await, 204);
        wait_for("the word to the AF", || {
            !net.revocations.lock().unwrap().is_empty()
        })
        .await;
        assert_eq!(
            *net.revocations.lock().unwrap(),
            [json!({
                "subscriptionId": sub.id,
                "consentsRevoked": [{"ucPurpose": PURPOSE, "msisdn": MSISDN}],
            })]
        );
        wait_for("the DELETE", || net.asked("DELETE") == 1).await;
        wait_for("no subscription at the UDM", || net.udm.live().is_empty()).await;
        assert_eq!(report(&sub).await, 204);
        a_while().await;
        assert_eq!(net.reports.lock().unwrap().len(), 1, "no more reports");

        let left = json_of(&call(SbiRequest::get(&uri)).await);
        assert_eq!(left["monitoringType"], LOCATION_REPORTING);
        assert!(left.get("msisdn").is_none(), "{left}");
        // The consent comes back: that is for a new subscription.
        net.udm.set(USER, json!({ PURPOSE: "CONSENT_GIVEN" }));
        consents().unwrap().age();
        refresh().await;
        assert_eq!(stored(&sub.id).unwrap().consent, Consent::Revoked);
        let again = net.created().await;
        assert!(matches!(again.consent, Consent::Given { .. }));

        assert_eq!(call(SbiRequest::delete(&uri)).await.status, 204);
        assert!(stored(&sub.id).is_none());
        assert_eq!(net.asked("DELETE"), 1, "there was no leg left");
    });
}

/// A report that the AF has not taken yet is not sent again after the revocation.
#[test]
fn waiting_reports_are_dropped_3600() {
    with_consent(Duration::ZERO, 503, |net| async move {
        let sub = net.created().await;
        assert_eq!(report(&sub).await, 204);
        assert_eq!(report(&sub).await, 204);
        wait_for("one attempt", || net.reports.lock().unwrap().len() == 1).await;
        net.take_back().await;
        wait_for("the word to the AF", || {
            net.revocations.lock().unwrap().len() == 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(net.reports.lock().unwrap().len(), 1);
    });
}

/// Taken back while the producer is asked: the create fails, and nothing is left.
#[test]
fn a_revocation_during_the_create_refuses_it_3600() {
    with_consent(Duration::from_millis(400), 204, |net| async move {
        let creating = tokio::spawn(call(monitoring_request(net.body())));
        wait_for("the subscribe", || net.asked("POST") == 1).await;
        net.take_back().await;
        let answer = creating.await.unwrap();
        assert_eq!(answer.status, 403);
        assert_eq!(json_of(&answer)["cause"], "USER_CONSENT_NOT_GRANTED");
        wait_for("the DELETE", || net.asked("DELETE") == 1).await;
        assert_eq!(nef_self().read().unwrap().subscription_count(), 0);
        a_while().await;
        assert!(net.revocations.lock().unwrap().is_empty());
    });
}

/// After a restart the NEF knows no consent. A report waits for the answer of the UDM, and
/// goes out only when that is yes.
#[test]
fn after_a_restart_the_consent_is_read_again_3600() {
    with_consent(Duration::ZERO, 204, |net| async move {
        let restart = || require(&net.udm.uri, "http://nef", "nef-1");
        let sub = net.created().await;

        restart();
        net.udm.fail(true);
        assert_eq!(report(&sub).await, 204);
        refresh().await;
        a_while().await;
        assert!(net.reports.lock().unwrap().is_empty(), "nobody knows");
        assert!(stored(&sub.id).unwrap().southbound.is_some(), "it stays");

        net.udm.fail(false);
        restart();
        assert_eq!(report(&sub).await, 204);
        wait_for("the report", || net.reports.lock().unwrap().len() == 1).await;

        // Taken back while the NEF was down: seen with the next report.
        restart();
        net.udm.set(USER, Value::Null);
        assert_eq!(report(&sub).await, 204);
        assert_eq!(stored(&sub.id).unwrap().consent, Consent::Revoked);
        wait_for("the word to the AF", || {
            net.revocations.lock().unwrap().len() == 1
        })
        .await;
        assert_eq!(net.reports.lock().unwrap().len(), 1);

        // Or, without one, in the next round.
        net.udm.set(USER, json!({ PURPOSE: "CONSENT_GIVEN" }));
        restart();
        let quiet = net.created().await;
        restart();
        net.udm.set(USER, Value::Null);
        refresh().await;
        assert_eq!(stored(&quiet.id).unwrap().consent, Consent::Revoked);
        wait_for("the word to the AF", || {
            net.revocations.lock().unwrap().len() == 2
        })
        .await;
    });
}

/// The consent is part of the state file; a record from before has none.
#[test]
fn the_consent_survives_a_restart_3600() {
    let mut sub = NefMonitoringSubscription::new("af1", LOCATION_REPORTING, "http://af/", "{}");
    for consent in [
        Consent::Revoked,
        Consent::Given {
            supi: USER.to_string(),
            notify: "http://af/r".to_string(),
        },
    ] {
        sub.consent = consent.clone();
        let mut record = serde_json::to_value(&sub).unwrap();
        let read = |r: &Value| serde_json::from_value::<NefMonitoringSubscription>(r.clone());
        assert_eq!(read(&record).unwrap().consent, consent);
        record.as_object_mut().unwrap().remove("consent");
        assert_eq!(read(&record).unwrap().consent, Consent::NotChecked);
    }
}

/// Whatever was on its way when the consent was taken back finds a subscription that has
/// ended.
#[test]
fn nothing_comes_back_after_a_revocation_3600() {
    let mut context = crate::context::NefContext::new();
    context.init(4, 4);
    let mut sub = NefMonitoringSubscription::new("af1", LOCATION_REPORTING, "http://af/", "{}");
    sub.consent = Consent::Given {
        supi: USER.to_string(),
        notify: "http://af/r".to_string(),
    };
    sub.establishing = true;
    let id = sub.id.clone();
    context.subscription_insert(sub).unwrap();
    assert!(context.subscription_revoke_consent(&id).is_some());
    assert!(context.subscription_revoke_consent(&id).is_none(), "once");
    let leg = crate::context::SouthboundRef {
        producer: SouthboundProducer::Udm,
        subscription_id: "x".to_string(),
        delete_path: "/x".to_string(),
        producer_base: None,
        producer_id: None,
    };
    assert!(!context.subscription_promote(&id, leg, None));
    let pending = crate::context::PendingSouthbound {
        producer: SouthboundProducer::Udm,
        path: "/x".to_string(),
        body: Value::Null,
        since: 0,
    };
    context.subscription_defer(&id, Some(pending));
    assert_eq!(context.subscription_claim_reports(&id, 1), (0, false));
    let left = context.subscription_find(&id).unwrap();
    assert!(left.southbound.is_none() && left.pending.is_none() && left.establishing);
}

/// Location subscriptions from before the setting end at the start, and only those.
#[test]
fn unchecked_subscriptions_end_at_the_start_3600() {
    with_consent(Duration::ZERO, 204, |net| async move {
        let given = Consent::Given {
            supi: USER.to_string(),
            notify: net.revocations_at.clone(),
        };
        let t8 = NorthboundApi::T8MonitoringEvent;
        for (id, monitoring_type, api, consent) in [
            ("old", LOCATION_REPORTING, t8, Consent::NotChecked),
            ("given", LOCATION_REPORTING, t8, given),
            ("revoked", LOCATION_REPORTING, t8, Consent::Revoked),
            ("other", "LOSS_OF_CONNECTIVITY", t8, Consent::NotChecked),
            (
                "nnef",
                LOCATION_REPORTING,
                NorthboundApi::NnefEventExposure,
                Consent::NotChecked,
            ),
        ] {
            let mut sub =
                NefMonitoringSubscription::new("af1", monitoring_type, &net.reports_at, "{}")
                    .with_northbound_api(api);
            (sub.id, sub.consent) = (id.to_string(), consent);
            nef_self().read().unwrap().subscription_insert(sub).unwrap();
        }
        assert_eq!(end_unchecked(), 1);
        assert!(stored("old").is_none());
        assert_eq!(nef_self().read().unwrap().subscription_count(), 4);
        wait_for("the word to the AF", || {
            net.reports.lock().unwrap().len() == 1
        })
        .await;
        assert_eq!(net.reports.lock().unwrap()[0]["cancelInd"], true);
    });
}

/// Only the holder of the token is heard, and only with a notification.
#[test]
fn a_change_needs_the_token_3600() {
    with_consent(Duration::ZERO, 204, |net| async move {
        net.created().await;
        assert_eq!(net.tell(&json!({})).await.status, 400);
        let path = format!("/nnef-eventexposure/v1/notify/{CALLBACK_SEGMENT}/guessed");
        let body = ConsentUdm::notification(USER);
        let request = SbiRequest::post(&path).with_json_body(&body).unwrap();
        assert_eq!(call(request).await.status, 404);
        let asked = net.udm.subscriptions();
        let callback = asked[0]["callbackReference"].as_str().unwrap();
        let token = callback.rsplit('/').next().unwrap();
        // The UDM has no access token to show, and needs none with the token of the callback.
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let mut config = nextgcore_sbi::server::SbiServerConfig::new(addr)
            .with_oauth2_callback_exemptions(crate::oauth2_callback_exemptions());
        config.require_oauth2 = true;
        config.oauth2_jwks = Some(json!({"keys": []}));
        let server = SbiServer::on_listener(config, listener);
        server.start(nef_sbi_request_handler).await.unwrap();
        let udm = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", addr.port());
        for (token, status) in [("guessed", 401), (token, 204)] {
            let path = format!("/nnef-eventexposure/v1/notify/{CALLBACK_SEGMENT}/{token}");
            assert_eq!(udm.post_json(&path, &body).await.unwrap().status, status);
        }
        let _ = server.stop().await;
        assert!(nextgcore_sbi::log_redact::CALLBACK_TOKEN_SEGMENTS.contains(&CALLBACK_SEGMENT));
    });
}

#[test]
fn the_setting_is_a_boolean_3600() {
    let read = |yaml: &str| required(&serde_yaml::from_str(yaml).unwrap());
    for off in [
        "{}",
        "nef:",
        "nef: {user_consent: }",
        "nef: {user_consent: {required: false}}",
    ] {
        assert_eq!(read(off), Ok(false), "{off}");
    }
    assert_eq!(read("nef: {user_consent: {required: true}}"), Ok(true));
    for bad in [
        "nef: {user_consent: true}",
        "nef: {user_consent: {required: \"yes\"}}",
        "nef: {user_consent: {required: 1}}",
    ] {
        assert!(read(bad).is_err(), "{bad}");
    }
}

/// The consent is not read at the address of an option, and the operator is told so.
#[test]
fn an_option_that_names_the_udm_gives_a_warning_3600() {
    assert_eq!(unused_option(None, None), None);
    let uri = Some("http://udm.example:7090");
    for (sdm, ee, option) in [
        (uri, None, "--udm-sdm-uri."),
        (uri, uri, "--udm-sdm-uri."),
        (None, uri, "--udm-uri."),
    ] {
        let why = unused_option(sdm, ee).expect("a warning");
        assert!(why.contains(option) && why.contains("403"), "{why}");
        assert!(!why.contains("udm.example"), "{why}");
    }
}
