//! Reading T8 monitoring subscriptions (#3022), what a create is granted (#3020) and
//! how an AF is called (#3024).

use crate::af_notify::{nf_client_config, AfNotify};
use crate::context::nef_self;
use crate::tests::{
    block_on, lock_globals, monitoring_request, reset_context, valid_monitoring_body, verified,
};
use crate::{
    forward_notification_to_af, nef_sbi_request_handler, NorthboundApi, NorthboundAuth,
    TEST_NORTHBOUND_AUTH,
};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::types::UriScheme;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const COLLECTION: &str = "/3gpp-monitoring-event/v1/af1/subscriptions";

fn body_of(response: &SbiResponse) -> Value {
    serde_json::from_str(response.http.content.as_deref().unwrap_or("null")).unwrap()
}

/// `request` from `af`, whose token the listener verified, or from a caller that
/// showed none to a listener that requires none.
async fn send(request: SbiRequest, af: Option<&str>) -> SbiResponse {
    let auth = NorthboundAuth {
        oauth2: af.is_some(),
        mtls: false,
    };
    let request = match af {
        Some(af) => verified(request, af),
        None => request,
    };
    TEST_NORTHBOUND_AUTH
        .scope(auth, nef_sbi_request_handler(request))
        .await
}

async fn get(uri: &str, af: Option<&str>) -> SbiResponse {
    send(SbiRequest::get(uri), af).await
}

async fn create(body: Value, af: Option<&str>) -> SbiResponse {
    send(monitoring_request(body), af).await
}

/// The owner reads what it was granted, one by one and as a list; for another AF
/// there is nothing, with the answer DELETE gives it.
#[test]
fn an_af_reads_its_own_subscriptions_3022() {
    let _guard = lock_globals();
    reset_context();
    block_on(async {
        assert_eq!(body_of(&get(COLLECTION, Some("af-a")).await), json!([]));
        let mut asked = valid_monitoring_body();
        asked["self"] = json!("http://elsewhere.example.com/x");
        let mut made = Vec::new();
        for _ in 0..2 {
            let created = create(asked.clone(), Some("af-a")).await;
            assert_eq!(created.status, 201);
            made.push(body_of(&created));
        }
        let foreign = body_of(&create(asked, Some("af-b")).await);

        for sub in &made {
            let uri = sub["self"].as_str().unwrap();
            assert!(uri.starts_with(COLLECTION), "{uri}");
            let read = get(uri, Some("af-a")).await;
            assert_eq!((read.status, body_of(&read)), (200, sub.clone()));
        }
        let list = get(&format!("{COLLECTION}?ip-domain=x"), Some("af-a")).await;
        assert_eq!(list.status, 200);
        let list = body_of(&list);
        assert_eq!(list.as_array().unwrap().len(), 2, "{list}");
        assert!(made
            .iter()
            .all(|sub| list.as_array().unwrap().contains(sub)));

        let uri = foreign["self"].as_str().unwrap();
        for af in [Some("af-a"), None] {
            let refused = get(uri, af).await;
            let delete = send(SbiRequest::delete(uri), af).await;
            assert_eq!(refused.status, 404);
            assert_eq!(body_of(&refused), body_of(&delete));
        }
        // Without an identity none of them is the caller's.
        assert_eq!(body_of(&get(COLLECTION, None).await), json!([]));
        // Under another {scsAsId} it is another resource.
        let elsewhere = uri.replace("/af1/", "/af2/");
        assert_eq!(get(&elsewhere, Some("af-b")).await.status, 404);
        // PUT and PATCH are not served, and their features not granted.
        for method in ["PUT", "PATCH"] {
            let mut request = SbiRequest::get(uri);
            request.header.method = method.to_string();
            assert_eq!(send(request, Some("af-b")).await.status, 405);
        }
    });
    reset_context();
}

/// One that is still being made, and one of the other API, are no T8 resource.
#[test]
fn only_finished_t8_subscriptions_are_listed_3022() {
    let _guard = lock_globals();
    reset_context();
    block_on(async {
        for (id, api, establishing) in [
            ("ready", NorthboundApi::T8MonitoringEvent, false),
            ("on-its-way", NorthboundApi::T8MonitoringEvent, true),
            ("nnef", NorthboundApi::NnefEventExposure, false),
        ] {
            let mut sub = crate::context::NefMonitoringSubscription::new(
                "af1",
                "LOCATION_REPORTING",
                "http://af.example.com/n",
                json!({"monitoringType": "LOCATION_REPORTING"}).to_string(),
            )
            .with_northbound_api(api);
            (sub.id, sub.establishing) = (id.to_string(), establishing);
            nef_self().read().unwrap().subscription_insert(sub).unwrap();
        }
        let list = body_of(&get(COLLECTION, None).await);
        assert_eq!(
            list,
            json!([{"monitoringType": "LOCATION_REPORTING", "self": format!("{COLLECTION}/ready")}])
        );
        for id in ["on-its-way", "nnef", "never"] {
            assert_eq!(get(&format!("{COLLECTION}/{id}"), None).await.status, 404);
        }
    });
    reset_context();
}

/// All bits and members of other features: neither the 201 nor a later GET says
/// they were granted.
#[test]
fn a_create_is_told_only_what_works_3020() {
    let _guard = lock_globals();
    reset_context();
    block_on(async {
        let mut body = valid_monitoring_body();
        body["supportedFeatures"] = json!("FFFFFFFFFFFF");
        body["requestTestNotification"] = json!(true);
        body["addnMonTypes"] = json!(["LOSS_OF_CONNECTIVITY"]);
        let created = body_of(&create(body, None).await);
        let read = body_of(&get(created["self"].as_str().unwrap(), None).await);
        for granted in [created, read] {
            assert_eq!(granted["supportedFeatures"], "40000007");
            assert_eq!(granted["monitoringType"], "LOCATION_REPORTING");
            for gone in ["requestTestNotification", "addnMonTypes"] {
                assert!(granted.get(gone).is_none(), "{gone}");
            }
        }

        // Device triggering has its own features, at create and at PUT.
        let triggers = "/3gpp-device-triggering/v1/af-a/transactions";
        let trigger = |uri: &str, method: &str, features: Value| {
            let mut request = SbiRequest::post(uri)
                .with_json_body(&json!({
                    "externalId": "ue1@example.com", "validityPeriod": 60,
                    "priority": "NO_PRIORITY", "applicationPortId": 1, "appSrcPortId": 2,
                    "triggerPayload": "YQ==", "notificationDestination": "https://af/n",
                    "requestTestNotification": true, "supportedFeatures": features,
                }))
                .unwrap();
            request.header.method = method.to_string();
            send(request, Some("af-a"))
        };
        let created = trigger(triggers, "POST", json!("ff")).await;
        assert_eq!(created.status, 201);
        let created = body_of(&created);
        let uri = created["self"].as_str().unwrap();
        let replaced = body_of(&trigger(uri, "PUT", json!("f7")).await);
        let read = body_of(&get(uri, Some("af-a")).await);
        for granted in [&created, &replaced, &read] {
            assert_eq!(granted["supportedFeatures"], "4");
            assert!(granted.get("requestTestNotification").is_none());
        }
        assert_eq!(trigger(uri, "PUT", json!("x")).await.status, 400);
        assert_eq!(trigger(triggers, "POST", json!(7)).await.status, 400);
    });
    reset_context();
}

/// Under `production` an `http` destination is refused at create, on T8 only.
#[test]
fn production_refuses_an_http_destination_3024() {
    let _guard = lock_globals();
    reset_context();
    block_on(async {
        let https_only = |https_only| {
            let af_notify = AfNotify {
                https_only,
                ..Default::default()
            };
            nef_self().write().unwrap().set_af_notify(af_notify);
        };
        let http = valid_monitoring_body();
        let mut https = http.clone();
        https["notificationDestination"] = json!("https://af.example.com/n");

        https_only(true);
        let refused = create(http.clone(), None).await;
        assert_eq!(refused.status, 400);
        assert_eq!(body_of(&refused)["cause"], "MANDATORY_IE_INCORRECT");
        assert_eq!(nef_self().read().unwrap().subscription_count(), 0);
        assert_eq!(create(https.clone(), None).await.status, 201);
        https_only(false);
        assert_eq!(create(http, None).await.status, 201);
        assert_eq!(create(https, None).await.status, 201);
    });
    reset_context();
}

struct TestAf {
    server: SbiServer,
    port: u16,
    seen: Arc<Mutex<usize>>,
}

/// An AF on 127.0.0.1, over TLS with `tls` (key, certificate, and the CA of the
/// clients it accepts).
async fn af(tls: Option<(&str, &str, Option<&str>)>) -> TestAf {
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let mut config = SbiServerConfig::new(addr);
    if let Some((key, cert, client_ca)) = tls {
        config = config.with_tls(key, cert);
        if let Some(ca) = client_ca {
            config.verify_client = true;
            config.verify_client_cacert = Some(ca.to_string());
        }
    }
    let seen = Arc::new(Mutex::new(0));
    let sink = seen.clone();
    let server = SbiServer::on_listener(config, listener);
    server
        .start(move |_: SbiRequest| {
            *sink.lock().unwrap() += 1;
            async { SbiResponse::with_status(204) }
        })
        .await
        .unwrap();
    TestAf {
        server,
        port: addr.port(),
        seen,
    }
}

/// A directory with a self-signed certificate `name`.crt and `name`.key for each name.
struct Certs(std::path::PathBuf);

impl Certs {
    fn new(names: &[&str]) -> Self {
        let dir = std::env::temp_dir().join(format!("nefd-3024-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        for name in names {
            let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
            std::fs::write(dir.join(format!("{name}.crt")), made.cert.pem()).unwrap();
            let key = made.key_pair.serialize_pem();
            std::fs::write(dir.join(format!("{name}.key")), key).unwrap();
        }
        Self(dir)
    }

    fn path(&self, file: &str) -> String {
        self.0.join(file).display().to_string()
    }
}

impl Drop for Certs {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// An `https` destination is reached over TLS in both profiles, with the AF's own CA
/// and the certificate configured for AFs; with another CA nothing is sent. An `http`
/// one is reached in `dev`, and in `production` not even for a stored subscription.
#[test]
fn the_scheme_of_the_destination_decides_3024() {
    let _guard = lock_globals();
    reset_context();
    let certs = Certs::new(&["af", "nef", "other"]);
    let (crt, key) = (certs.path("af.crt"), certs.path("af.key"));
    block_on(async {
        let strict = af(Some((&key, &crt, Some(&certs.path("nef.crt"))))).await;
        let clear = af(None).await;
        let notify = |af_notify: &AfNotify, destination: String| {
            let af_notify = af_notify.clone();
            async move {
                nef_self().write().unwrap().set_af_notify(af_notify);
                let api = NorthboundApi::T8MonitoringEvent;
                forward_notification_to_af("sub-3024", api, destination, json!({})).await;
            }
        };
        let https = format!("https://127.0.0.1:{}/n", strict.port);
        let http = format!("http://127.0.0.1:{}/n", clear.port);
        for https_only in [false, true] {
            let config = AfNotify {
                ca_cert: Some(crt.clone()),
                client: Some((certs.path("nef.crt"), certs.path("nef.key"))),
                https_only,
            };
            let before = *strict.seen.lock().unwrap();
            notify(&config, https.clone()).await;
            assert_eq!(*strict.seen.lock().unwrap(), before + 1, "{https_only}");

            for wrong in [
                AfNotify {
                    ca_cert: Some(certs.path("other.crt")),
                    ..config.clone()
                },
                AfNotify {
                    client: None,
                    ..config.clone()
                },
                AfNotify {
                    ca_cert: None,
                    ..config.clone()
                },
            ] {
                notify(&wrong, https.clone()).await;
                assert_eq!(*strict.seen.lock().unwrap(), before + 1, "{wrong:?}");
            }
            notify(&config, http.clone()).await;
        }
        assert_eq!(*clear.seen.lock().unwrap(), 1, "dev only");
        strict.server.stop().await.ok();
        clear.server.stop().await.ok();
    });
    reset_context();
}

/// An NF consumer is called with the SBI's credentials: always TLS in `production`,
/// and in `dev` when its `notifUri` is `https`.
#[test]
fn an_nf_is_called_with_the_sbi_credentials_3024() {
    let config = |https, profile| nf_client_config(https, "nf", 80, profile);
    assert_eq!(config(false, SbiProfile::Dev).scheme, UriScheme::Http);
    for (https, profile) in [
        (true, SbiProfile::Dev),
        (true, SbiProfile::Production),
        (false, SbiProfile::Production),
    ] {
        let config = config(https, profile);
        assert_eq!(config.scheme, UriScheme::Https);
        assert!(config.ca_cert.is_some(), "never the public CAs");
    }
}

/// `nef.af_notify`: what it says, and that a mistake in it fails start-up.
#[test]
fn the_af_notify_config_3024() {
    let certs = Certs::new(&["af"]);
    let (crt, key) = (certs.path("af.crt"), certs.path("af.key"));
    let parse = |yaml: &str| {
        let root = serde_yaml::from_str(yaml).unwrap();
        AfNotify::from_root(&root, true)
    };
    for none in ["{}", "nef: {}", "nef: {af_notify: }"] {
        let config = parse(none).unwrap();
        assert!(config.https_only && config.ca_cert.is_none() && config.client.is_none());
    }
    let full = parse(&format!(
        "nef: {{af_notify: {{ca_cert: {crt}, client_cert: {crt}, client_key: {key}}}}}"
    ));
    let full = full.unwrap();
    assert_eq!(full.ca_cert.as_deref(), Some(crt.as_str()));
    assert_eq!(full.client, Some((crt.clone(), key.clone())));
    for bad in [
        "[]".to_string(),
        "{ca_cert: 1}".to_string(),
        "{ca_cert: ''}".to_string(),
        "{ca_file: /x}".to_string(),
        "{ca_cert: /does/not/exist}".to_string(),
        format!("{{ca_cert: {key}}}"),
        format!("{{client_cert: {crt}}}"),
        format!("{{client_key: {key}}}"),
        format!("{{client_cert: {crt}, client_key: {crt}}}"),
    ] {
        let answer = parse(&format!("nef: {{af_notify: {bad}}}"));
        assert!(answer.is_err(), "{bad}: {answer:?}");
    }
}
