//! #3025: sessions with QoS against a stand-in for the BSF, the PCF and the AF.

use std::sync::Mutex;
use std::time::Duration;

use nextgcore_sbi::callback_auth::VerifiedPeer;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};

use super::*;
use crate::tests::{as_scs_as, lock_globals, reset_context, verified};

const AF: &str = "af-3025";
const UE: &str = "10.45.0.7";
const RULE_DL: &str = "permit out 17 from 198.51.100.5 5004 to 10.45.0.7";
const RULE_UL: &str = "permit in 17 from 10.45.0.7 to 198.51.100.5 5004";

const POLICY: &str = "
nef:
  af_qos:
    - af: af-3025
      scs_as_ids: [scs-1]
      dnns: [internet]
      qos_references:
        video: { pcf_reference: '2', max_dl: 10 Mbps, max_ul: 1 Mbps }
        voice: { pcf_reference: '1' }
    - af: af-other
      scs_as_ids: [scs-1]
      qos_references: { voice: {} }
";

/// (method, path with query, body)
type Call = (String, String, Value);

/// The 5GC and the AF on one listener: what they were asked, and what the PCF answers.
struct Net {
    server: SbiServer,
    uri: String,
    calls: Arc<Mutex<Vec<Call>>>,
    refusal: Arc<Mutex<Option<(u16, Value)>>>,
}

impl Net {
    async fn start() -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let calls: Arc<Mutex<Vec<Call>>> = Arc::default();
        let refusal: Arc<Mutex<Option<(u16, Value)>>> = Arc::default();
        let (sink, refuse) = (calls.clone(), refusal.clone());
        server
            .start(move |req: SbiRequest| {
                let (sink, refuse) = (sink.clone(), refuse.clone());
                async move {
                    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                    let body = req.http.content.as_deref().unwrap_or("null");
                    let body = serde_json::from_str(body).unwrap_or(Value::Null);
                    let mut params: Vec<_> = req.http.params.clone().into_iter().collect();
                    params.sort();
                    let seen = params
                        .iter()
                        .fold(path.clone(), |p, (k, v)| format!("{p} {k}={v}"));
                    let method = req.header.method.clone();
                    sink.lock().unwrap().push((method.clone(), seen, body));
                    let is_ue = params.iter().any(|(k, v)| {
                        (k == "ipv4Addr" && v == UE)
                            || (k == "ipv6Prefix" && v == "2001:db8::7/128")
                    });
                    if path.starts_with("/nbsf-management") {
                        if !is_ue {
                            return SbiResponse::with_status(204);
                        }
                        let binding = json!({
                            "dnn": "internet", "snssai": {"sst": 1},
                            "pcfIpEndPoints": [{"ipv4Address": "127.0.0.1", "port": addr.port()}],
                        });
                        return answer(200, &binding);
                    }
                    if path == "/af" {
                        return SbiResponse::with_status(204);
                    }
                    if let Some((status, body)) = refuse.lock().unwrap().clone() {
                        return answer(status, &body).with_header("Retry-After", "30");
                    }
                    match (method.as_str(), path.as_str()) {
                        ("POST", APP_SESSIONS) => answer(201, &json!({}))
                            .with_header("Location", format!("{APP_SESSIONS}/7")),
                        ("PATCH", _) => answer(200, &json!({})),
                        _ => SbiResponse::with_status(204),
                    }
                }
            })
            .await
            .expect("the stand-in starts");
        let uri = format!("http://127.0.0.1:{}", addr.port());
        let policies = AfQosPolicies::from_root(&serde_yaml::from_str(POLICY).unwrap()).unwrap();
        let context = nef_self();
        let mut c = context.write().unwrap();
        c.set_endpoints(None, None, Some("http://nef.test:7777".into()), None);
        c.set_af_qos(policies, Some(uri.clone()));
        drop(c);
        Self {
            server,
            uri,
            calls,
            refusal,
        }
    }

    fn refuse(&self, status: u16, cause: &str) {
        *self.refusal.lock().unwrap() = Some((status, json!({ "cause": cause })));
    }

    fn take(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    /// The first call to `path`, waited for, and removed.
    async fn wait_for(&self, path: &str) -> Value {
        for _ in 0..500 {
            {
                let mut calls = self.calls.lock().unwrap();
                if let Some(i) = calls.iter().position(|(_, p, _)| p == path) {
                    return calls.remove(i).2;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no call to {path}: {:?}", self.calls.lock().unwrap());
    }

    fn body(&self) -> Value {
        json!({
            "supportedFeatures": "100400",
            "notificationDestination": format!("{}/af", self.uri),
            "ueIpv4Addr": UE,
            "dnn": "internet",
            "snssai": {"sst": 1},
            "flowInfo": [
                {"flowId": 40, "flowDescriptions": [RULE_DL, RULE_UL]},
                {"flowId": 41, "flowDescriptions": [RULE_DL]},
            ],
            "qosReference": "video",
        })
    }

    async fn create(&self, body: &Value) -> SbiResponse {
        send(AF, "POST", "scs-1/subscriptions", Some(body)).await
    }

    /// A created session: its path below the API root, and its ID.
    async fn created(&self) -> (String, String) {
        let response = self.create(&self.body()).await;
        assert_eq!(response.status, 201, "{:?}", response.http.content);
        self.take();
        let id = body(&response)["self"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        (format!("scs-1/subscriptions/{id}"), id)
    }
}

/// One request through the router, from the verified AF `af`.
async fn send(af: &str, method: &str, path: &str, body: Option<&Value>) -> SbiResponse {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut request = SbiRequest::get(format!("/{API}/v1/{path}"));
    request.header.method = method.to_string();
    if let Some((name, value)) = query.split_once('=') {
        request.http.set_param(name, value);
    }
    if let Some(body) = body {
        request = request.with_json_body(body).unwrap();
    }
    crate::nef_sbi_request_handler(verified(request, af)).await
}

fn body(response: &SbiResponse) -> Value {
    serde_json::from_str(response.http.content.as_deref().unwrap_or("null")).unwrap()
}

fn run<F: std::future::Future<Output = ()>>(test: impl FnOnce(Net) -> F) {
    let _guard = lock_globals();
    reset_context();
    as_scs_as(async {
        let net = Net::start().await;
        test(net).await;
    });
    reset_context();
}

/// The PCF's callback path of `id`, and the token in it.
fn callback(id: &str, kind: &str) -> (String, String) {
    let token = find(id).unwrap().notify_token.as_str().to_string();
    (
        format!("/{CALLBACK}/v1/{id}/{NEF_NOTIFY_SEGMENT}/{token}/{kind}"),
        token,
    )
}

async fn pcf_posts(path: &str, body: Value) -> u16 {
    let request = SbiRequest::post(path).with_json_body(&body).unwrap();
    crate::nef_sbi_request_handler(request).await.status
}

#[test]
fn a_session_is_authorized_at_the_pcf_with_its_flows_and_qos() {
    run(|net| async move {
        let response = net.create(&net.body()).await;
        assert_eq!(response.status, 201, "{:?}", response.http.content);
        let view = body(&response);
        let location = response.http.get_header("location").unwrap();
        assert_eq!(view["self"], json!(location));
        assert_eq!(view["supportedFeatures"], "100400");
        assert_eq!(view["qosReference"], "video");

        let calls = net.take();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!(
            calls[0].1,
            format!(
                "/nbsf-management/v1/pcfBindings dnn=internet ipv4Addr={UE} snssai={{\"sst\":1}}"
            )
        );
        assert_eq!(calls[1].1, APP_SESSIONS);
        let asked = &calls[1].2["ascReqData"];
        let id = location.rsplit('/').next().unwrap();
        let (notify, _) = callback(id, "notify");
        let notify = notify.trim_end_matches("/notify");
        assert_eq!(
            asked["notifUri"],
            json!(format!("http://nef.test:7777{notify}"))
        );
        assert_eq!(asked["ueIpv4"], UE);
        assert_eq!(asked["dnn"], "internet");
        assert_eq!(asked["sliceInfo"], json!({"sst": 1}));
        assert_eq!(
            asked["medComponents"]["1"],
            json!({
                "medCompN": 1, "fStatus": "ENABLED", "qosReference": "2",
                "marBwDl": "10 Mbps", "marBwUl": "1 Mbps",
                "medSubComps": {
                    "1": {"fNum": 1, "fDescs": [RULE_DL, RULE_UL]},
                    "2": {"fNum": 2, "fDescs": [RULE_DL]},
                },
            })
        );
        // The AF named no events, so it gets those of the resources.
        assert_eq!(
            asked["evSubsc"]["events"],
            json!([{"event": SUCCESS}, {"event": FAILURE}])
        );
        net.server.stop().await.ok();
    });
}

#[test]
fn an_ipv6_ue_is_looked_up_by_its_address() {
    run(|net| async move {
        let mut asked = net.body();
        asked.as_object_mut().unwrap().remove("ueIpv4Addr");
        asked["ueIpv6Addr"] = json!("2001:db8::7");
        assert_eq!(net.create(&asked).await.status, 201);
        let calls = net.take();
        assert!(calls[0].1.contains("ipv6Prefix=2001:db8::7/128"));
        assert_eq!(calls[1].2["ascReqData"]["ueIpv6"], "2001:db8::7");
    });
}

#[test]
fn an_af_gets_only_the_qos_that_is_configured_for_it() {
    run(|net| async move {
        let path = "scs-1/subscriptions";
        let good = net.body();
        let mut reference = good.clone();
        reference["qosReference"] = json!("gold");
        let mut data_network = good.clone();
        data_network["qosReference"] = json!("video");
        for (af, path, body) in [
            ("af-unknown", path, &good),
            (AF, "scs-2/subscriptions", &good),
            (AF, path, &reference),
            // Another AF's reference.
            ("af-other", path, &good),
        ] {
            let response = send(af, "POST", path, Some(body)).await;
            assert_eq!(response.status, 403, "{af} {path}");
            assert_eq!(super::tests::body(&response)["cause"], NOT_AUTHORIZED);
        }
        assert!(net.take().is_empty(), "nothing reached the 5GC");

        // The data network of the UE's session, whatever the AF names.
        let policy = POLICY.replace("[internet]", "[ims]");
        let policies = AfQosPolicies::from_root(&serde_yaml::from_str(&policy).unwrap()).unwrap();
        nef_self()
            .write()
            .unwrap()
            .set_af_qos(policies, Some(net.uri.clone()));
        data_network.as_object_mut().unwrap().remove("dnn");
        assert_eq!(net.create(&data_network).await.status, 403);
        assert!(net.take().iter().all(|(_, path, _)| path != APP_SESSIONS));

        // Without an identity, and without configuration.
        let request = SbiRequest::post(format!("/{API}/v1/{path}"))
            .with_json_body(&good)
            .unwrap();
        assert_eq!(crate::nef_sbi_request_handler(request).await.status, 403);
        nef_self()
            .write()
            .unwrap()
            .set_af_qos(Default::default(), Some(net.uri.clone()));
        assert_eq!(net.create(&good).await.status, 403);
        assert!(nef_self().read().unwrap().qos_sessions().is_empty());
    });
}

#[test]
fn a_request_with_errors_reaches_no_one() {
    run(|net| async move {
        let flow = |flows: Value| ("flowInfo", flows, 400);
        for (name, value, status) in [
            ("notificationDestination", Value::Null, 400),
            ("notificationDestination", json!("ftp://af/x"), 400),
            ("ueIpv4Addr", Value::Null, 400),
            ("ueIpv4Addr", json!("10.45.0.7&dnn=x"), 400),
            ("ueIpv6Addr", json!("2001:db8::7"), 400),
            ("snssai", json!({"sst": 256}), 400),
            ("qosReference", Value::Null, 400),
            ("supportedFeatures", json!("xyz"), 400),
            ("events", json!(["LOSS_OF_BEARER"]), 400),
            ("usageThreshold", json!({"duration": 5}), 403),
            ("sponsorInfo", json!({"sponsorId": "s"}), 403),
            flow(Value::Null),
            flow(json!([])),
            flow(json!([{"flowDescriptions": [RULE_DL]}])),
            flow(json!([{"flowId": 1, "flowDescriptions": []}])),
            flow(json!([{"flowId": 1, "flowDescriptions": ["deny out ip from any to any"]}])),
            flow(json!([{"flowId": 1, "flowDescriptions": [format!("{RULE_DL}\n")]}])),
            flow(json!([{"flowId": 1, "flowDescriptions": [RULE_DL]},
                        {"flowId": 1, "flowDescriptions": [RULE_UL]}])),
        ] {
            let mut asked = net.body();
            asked[name] = value.clone();
            let response = net.create(&asked).await;
            assert_eq!(response.status, status, "{name}: {value}");
        }
        assert!(net.take().is_empty());
        assert!(nef_self().read().unwrap().qos_sessions().is_empty());
    });
}

#[test]
fn a_refusal_of_the_network_reaches_the_af() {
    run(|net| async move {
        let temporarily = "REQUESTED_SERVICE_TEMPORARILY_NOT_AUTHORIZED";
        for (status, cause, expected, says) in [
            (403, NOT_AUTHORIZED, 403, NOT_AUTHORIZED),
            (403, temporarily, 403, temporarily),
            (403, "SOMETHING_OF_THE_PCF", 403, NOT_AUTHORIZED),
            (
                500,
                "PDU_SESSION_NOT_AVAILABLE",
                500,
                "PDU_SESSION_NOT_AVAILABLE",
            ),
        ] {
            net.refuse(status, cause);
            let response = net.create(&net.body()).await;
            assert_eq!(response.status, expected, "{cause}");
            assert_eq!(body(&response)["cause"], says);
            let retry = response.http.get_header("retry-after").is_some();
            assert_eq!(retry, cause == temporarily, "{cause}");
        }
        net.refuse(500, "SYSTEM_FAILURE");
        let refused = net.create(&net.body()).await;
        assert_eq!(refused.status, 503);
        crate::assert_shows_nothing_internal(&refused);

        // An address without a PDU session.
        let mut asked = net.body();
        asked["ueIpv4Addr"] = json!("10.45.0.99");
        let response = net.create(&asked).await;
        assert_eq!(response.status, 500);
        assert_eq!(body(&response)["cause"], "PDU_SESSION_NOT_AVAILABLE");

        // No BSF.
        let policies = AfQosPolicies::from_root(&serde_yaml::from_str(POLICY).unwrap()).unwrap();
        nef_self().write().unwrap().set_af_qos(policies, None);
        let refused = net.create(&net.body()).await;
        assert_eq!(refused.status, 503);
        crate::assert_shows_nothing_internal(&refused);
        assert!(nef_self().read().unwrap().qos_sessions().is_empty());
    });
}

#[test]
fn a_session_is_only_for_the_af_that_made_it() {
    run(|net| async move {
        let (path, _) = net.created().await;
        for method in ["GET", "DELETE", "PUT", "PATCH"] {
            let response = send("af-other", method, &path, Some(&json!({}))).await;
            assert_eq!(response.status, 404, "{method}");
        }
        let collection = "scs-1/subscriptions";
        let theirs = send("af-other", "GET", collection, None).await;
        assert_eq!((theirs.status, body(&theirs)), (200, json!([])));
        assert!(net.take().is_empty());

        assert_eq!(send(AF, "GET", &path, None).await.status, 200);
        for (query, found) in [
            (String::new(), 1),
            (format!(r#"?ip-addrs=[{{"ipv4Addr":"{UE}"}}]"#), 1),
            (r#"?ip-addrs=[{"ipv4Addr":"10.45.0.8"}]"#.into(), 0),
            ("?ip-domain=x".into(), 0),
        ] {
            let mine = send(AF, "GET", &format!("{collection}{query}"), None).await;
            assert_eq!(body(&mine).as_array().unwrap().len(), found, "{query}");
        }
        let bad = send(AF, "GET", &format!("{collection}?ip-addrs=x"), None).await;
        assert_eq!(bad.status, 400);
    });
}

#[test]
fn an_update_sends_the_pcf_the_difference() {
    run(|net| async move {
        let (path, _) = net.created().await;
        let patch = json!({
            "qosReference": "voice",
            "flowInfo": [{"flowId": 41, "flowDescriptions": [RULE_DL]}],
            "events": [TERMINATION],
        });
        let response = send(AF, "PATCH", &path, Some(&patch)).await;
        assert_eq!(response.status, 200, "{:?}", response.http.content);
        assert_eq!(body(&response)["qosReference"], "voice");
        let calls = net.take();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            (calls[0].0.as_str(), calls[0].1.as_str()),
            ("PATCH", format!("{APP_SESSIONS}/7").as_str())
        );
        assert_eq!(
            calls[0].2["ascReqData"],
            json!({
                "medComponents": {"1": {
                    "qosReference": "1", "marBwDl": null, "marBwUl": null,
                    "medSubComps": {"1": {"fDescs": [RULE_DL]}, "2": null},
                }},
                "evSubsc": null,
            })
        );

        // The same again changes nothing at the PCF, nor does another destination.
        let mut whole = net.body();
        whole["qosReference"] = json!("voice");
        whole["flowInfo"] = patch["flowInfo"].clone();
        whole["events"] = patch["events"].clone();
        assert_eq!(send(AF, "PUT", &path, Some(&whole)).await.status, 200);
        assert!(net.take().is_empty());

        // The UE and its session stay.
        for (name, value) in [("ueIpv4Addr", json!("10.45.0.8")), ("dnn", json!("ims"))] {
            let mut other = whole.clone();
            other[name] = value.clone();
            assert_eq!(send(AF, "PUT", &path, Some(&other)).await.status, 400);
            let patch = json!({ name: value });
            assert_eq!(send(AF, "PATCH", &path, Some(&patch)).await.status, 400);
        }
        // A refused update leaves the session as it was.
        net.refuse(403, NOT_AUTHORIZED);
        let patch = json!({"qosReference": "video"});
        assert_eq!(send(AF, "PATCH", &path, Some(&patch)).await.status, 403);
        let now = send(AF, "GET", &path, None).await;
        assert_eq!(body(&now)["qosReference"], "voice");
        // One that the PCF no longer has is gone.
        net.refuse(404, "APPLICATION_SESSION_CONTEXT_NOT_FOUND");
        assert_eq!(send(AF, "PATCH", &path, Some(&patch)).await.status, 404);
        assert_eq!(send(AF, "GET", &path, None).await.status, 404);
    });
}

#[test]
fn a_deletion_ends_the_session_at_the_pcf_first() {
    run(|net| async move {
        let (path, _) = net.created().await;
        // Not a 503: its Retry-After would keep the next request away from this PCF.
        net.refuse(500, "SYSTEM_FAILURE");
        assert_eq!(send(AF, "DELETE", &path, None).await.status, 503);
        assert_eq!(send(AF, "GET", &path, None).await.status, 200, "kept");
        net.take();
        *net.refusal.lock().unwrap() = None;
        assert_eq!(send(AF, "DELETE", &path, None).await.status, 204);
        let calls = net.take();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, format!("{APP_SESSIONS}/7/delete"));
        assert_eq!(send(AF, "DELETE", &path, None).await.status, 404);
    });
}

#[test]
fn the_events_of_the_pcf_reach_the_af() {
    run(|net| async move {
        let (path, id) = net.created().await;
        let link = json!(format!("/{API}/v1/{path}"));
        let (notify, token) = callback(&id, "notify");
        let failed = json!({
            "evSubsUri": "/x",
            "evNotifs": [{"event": FAILURE}, {"event": "ACCESS_TYPE_CHANGE"}],
            "failedResourcAllocReports": [
                {"mcResourcStatus": "INACTIVE", "flows": [{"medCompN": 1, "fNums": [2]}]},
            ],
        });
        // Only with the token of this session.
        let forged = notify.replace(&token, "0123456789abcdef0123456789abcdef");
        assert_eq!(pcf_posts(&forged, failed.clone()).await, 404);
        assert_eq!(pcf_posts(&notify, failed).await, 204);
        assert_eq!(
            net.wait_for("/af").await,
            json!({"transaction": link, "eventReports": [{"event": FAILURE, "flowIds": [41]}]})
        );
        // About the whole media component: about every flow.
        let all = json!({"evNotifs": [{"event": SUCCESS, "flows": [{"medCompN": 1}]}]});
        assert_eq!(pcf_posts(&notify, all).await, 204);
        assert_eq!(
            net.wait_for("/af").await["eventReports"],
            json!([{"event": SUCCESS}])
        );

        let (terminate, _) = callback(&id, "terminate");
        let ended = json!({"resUri": "/x", "termCause": "PDU_SESSION_TERMINATION"});
        assert_eq!(pcf_posts(&terminate, ended.clone()).await, 204);
        assert_eq!(
            net.wait_for("/af").await,
            json!({"transaction": link, "eventReports": [{"event": TERMINATION}]})
        );
        net.wait_for(&format!("{APP_SESSIONS}/7/delete")).await;
        assert_eq!(send(AF, "GET", &path, None).await.status, 404);
        assert_eq!(pcf_posts(&terminate, ended).await, 404);
    });
}

#[test]
fn an_af_gets_only_the_events_it_named() {
    let data = json!({"events": [SUCCESS], "flowInfo": [{"flowId": 9}]});
    let both = json!({"evNotifs": [{"event": SUCCESS}, {"event": FAILURE}]});
    assert_eq!(event_reports(&data, &both), [json!({"event": SUCCESS})]);
    assert_eq!(
        events_subscription(&data),
        json!({"events": [{"event": SUCCESS}]})
    );
}

/// The PCF's calls need no access token, but the certificate of a PCF.
#[test]
fn only_a_pcf_may_notify_without_an_access_token() {
    run(|net| async move {
        let (_, id) = net.created().await;
        let exemptions = oauth2_callback_exemptions();
        let peer = |nf_type: &str| VerifiedPeer {
            nf_instance_id: "4e3c1518-0000-4000-8000-0000000000ee".to_string(),
            nf_types: vec![nf_type.to_string()],
        };
        for kind in ["notify", "terminate"] {
            let (path, token) = callback(&id, kind);
            let forged = path.replace(&token, "0123456789abcdef0123456789abcdef");
            for (path, from, admitted) in [
                (&path, Some(peer("PCF")), true),
                (&path, Some(peer("AMF")), false),
                (&path, None, false),
                (&forged, Some(peer("PCF")), false),
            ] {
                let got = nextgcore_sbi::callback_auth::admits_without_bearer_from(
                    &exemptions,
                    "POST",
                    path,
                    from.as_ref(),
                )
                .await;
                assert_eq!(got, admitted, "{kind} {from:?}");
            }
        }
    });
}

#[test]
fn a_restart_keeps_the_sessions_that_are_still_covered() {
    run(|net| async move {
        let (path, id) = net.created().await;
        let mut unanswered = find(&id).unwrap();
        unanswered.id = "unanswered".into();
        unanswered.pcf = None;
        nef_self()
            .read()
            .unwrap()
            .qos_session_insert(unanswered)
            .unwrap();
        let stored = nef_self().read().unwrap().snapshot();
        reset_context();
        assert_eq!(nef_self().read().unwrap().restore_from(&stored), 1);
        let configure = |policy: &str| {
            let policies =
                AfQosPolicies::from_root(&serde_yaml::from_str(policy).unwrap()).unwrap();
            let uri = Some(net.uri.clone());
            nef_self().write().unwrap().set_af_qos(policies, uri);
        };
        configure(POLICY);
        end_uncovered().await;
        assert_eq!(send(AF, "GET", &path, None).await.status, 200);
        assert!(net.take().is_empty());

        configure(&POLICY.replace("video:", "film:"));
        end_uncovered().await;
        net.wait_for(&format!("{APP_SESSIONS}/7/delete")).await;
        assert_eq!(
            net.wait_for("/af").await["eventReports"],
            json!([{"event": TERMINATION}])
        );
        assert!(find(&id).is_none());
    });
}

#[test]
fn a_malformed_policy_fails_the_start() {
    let parse = |yaml: &str| AfQosPolicies::from_root(&serde_yaml::from_str(yaml).unwrap());
    assert_eq!(parse(POLICY).unwrap().len(), 2);
    assert_eq!(parse("nef: {}").unwrap().len(), 0);
    for (from, to) in [
        ("af: af-other", "af: AF-3025"),
        ("af: af-other", "af: ''"),
        ("scs_as_ids: [scs-1]", "scs_as_ids: []"),
        ("scs_as_ids: [scs-1]", "scs_as_ids: ['a/b']"),
        ("10 Mbps", "10Mbps"),
        ("10 Mbps", "fast Mbps"),
        ("max_dl", "maxDl"),
        ("{ voice: {} }", "{}"),
        ("dnns:", "dnn:"),
    ] {
        assert!(parse(&POLICY.replace(from, to)).is_err(), "{from} -> {to}");
    }
}

#[test]
fn a_merge_patch_names_only_what_changed() {
    let old = json!({"a": 1, "b": {"c": 1, "d": 2}, "e": [1]});
    let new = json!({"a": 1, "b": {"c": 3}, "e": [1, 2], "f": 0});
    assert_eq!(
        merge_diff(&old, &new),
        Some(json!({"b": {"c": 3, "d": null}, "e": [1, 2], "f": 0}))
    );
    assert_eq!(merge_diff(&old, &old), None);
}

/// #4145, TS 29.514 table 5.3.2.3.1-4: the Location of the PCF is the whole URI. An older PCF of
/// ours gives a path, which is at the PCF that was asked.
#[test]
fn the_app_session_is_where_the_location_says() {
    let asked = Pcf {
        host: "192.0.2.1".into(),
        port: 80,
        dnn: None,
    };
    for (location, host, port) in [
        (format!("{APP_SESSIONS}/7"), "192.0.2.1", 80),
        (
            format!("http://pcf.example.org:7777{APP_SESSIONS}/7"),
            "pcf.example.org",
            7777,
        ),
        (
            format!("https://192.0.2.2{APP_SESSIONS}/7"),
            "192.0.2.2",
            443,
        ),
    ] {
        let session = pcf_session(&location, &asked).expect(&location);
        assert_eq!((session.host.as_str(), session.port), (host, port));
        assert_eq!(session.id, "7");
    }
}
