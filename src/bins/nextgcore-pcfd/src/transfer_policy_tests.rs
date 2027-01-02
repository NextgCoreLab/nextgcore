//! #2874 and #2849 through pcfd's real router: the transfer policy that an AF names, and what
//! a GET says of the policy, with an SMF that keeps what it is sent and a UDR with BDT data.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use super::tests::make_request;
use super::*;
use nextgcore_sbi::datetime::{epoch_to_rfc3339, now_epoch_secs};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};

const POLICIES: &str = "/npcf-smpolicycontrol/v1/sm-policies";
const APPS: &str = "/npcf-policyauthorization/v1/app-sessions";

#[derive(Default)]
struct Peers {
    /// The `BdtData` by reference. A status instead is answered as it is.
    bdt: BTreeMap<String, Value>,
    /// The SM policy decision as the SMF has it.
    decision: Value,
    notifies: usize,
}

impl Peers {
    fn serve(&mut self, req: &SbiRequest, port: u16) -> SbiResponse {
        let path = req.header.uri.split('?').next().unwrap_or_default();
        let ok = |body: &Value| SbiResponse::with_status(200).with_json_body(body).unwrap();
        if path == "/nnrf-disc/v1/nf-instances" {
            let udr = json!([{
                "nfInstanceId": "udr", "nfType": "UDR", "ipv4Addresses": ["127.0.0.1"],
                "nfServices": [{
                    "serviceName": "nudr-dr", "scheme": "http",
                    "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
                }],
            }]);
            let asked = req.http.params.get("target-nf-type").map(String::as_str);
            let found = if asked == Some("UDR") { udr } else { json!([]) };
            return ok(&json!({ "nfInstances": found }));
        }
        if path == "/smf/update" {
            let body: Value = serde_json::from_str(req.http.content.as_deref().unwrap()).unwrap();
            crate::rule_status::merge_patch(&mut self.decision, &body["smPolicyDecision"]);
            self.notifies += 1;
            return SbiResponse::with_status(204);
        }
        if let Some(reference) = path.strip_prefix("/nudr-dr/v2/policy-data/bdt-data/") {
            return match self.bdt.get(reference) {
                Some(Value::Number(status)) => {
                    SbiResponse::with_status(status.as_u64().unwrap() as u16)
                }
                Some(data) => ok(data),
                None => SbiResponse::with_status(404),
            };
        }
        if path.ends_with("/sm-data") {
            let dnn = json!({ "dnn": "internet", "online": false, "offline": true,
                              "gbrUl": "10 Mbps", "gbrDl": "10 Mbps" });
            return ok(&json!({ "smPolicySnssaiData": { "01": {
                "snssai": { "sst": 1 }, "smPolicyDnnData": { "internet": dnn },
            }}}));
        }
        SbiResponse::with_status(404)
    }
}

struct Net {
    peers: Arc<Mutex<Peers>>,
    server: SbiServer,
    policy: String,
    /// The IPv4 address of the UE.
    ue: String,
    _nrf: crate::test_support::NrfUriGuard,
    _guard: MutexGuard<'static, ()>,
}

#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
impl Net {
    async fn new(supi: &str) -> Self {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        crate::usage_mon::forget_all();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let peers = Arc::new(Mutex::new(Peers::default()));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = addr.port();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let serving = peers.clone();
        let handler = move |req: SbiRequest| {
            let answer = serving.lock().unwrap().serve(&req, port);
            async move { answer }
        };
        server.start(handler).await.expect("peers start");
        let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
        let ue = format!("10.45.74.{}", &supi[supi.len() - 2..]);
        let body = json!({
            "supi": supi, "pduSessionId": 5, "pduSessionType": "IPV4", "dnn": "internet",
            "sliceInfo": { "sst": 1 }, "ipv4Address": ue, "accessType": "3GPP_ACCESS",
            "ratType": "NR", "servingNetwork": { "mcc": "001", "mnc": "01" },
            // QosMonitoring (24) and PacketDelayFailureReport (73).
            "suppFeat": format!("1{}800000", "0".repeat(12)),
            "notificationUri": format!("http://127.0.0.1:{port}/smf"),
        });
        let (status, mut created) = call("POST", POLICIES, body).await;
        assert_eq!(status, 201, "{created}");
        for other in ["supi", "pduSessionId", "smPolicyId"] {
            created.as_object_mut().unwrap().remove(other);
        }
        let policy = {
            let pcf = pcf_self();
            let ctx = pcf.read().unwrap();
            ctx.sess_find_by_ipv4addr(&ue).unwrap().sm_policy_id
        };
        peers.lock().unwrap().decision = created;
        Net {
            peers,
            server,
            policy,
            ue,
            _nrf,
            _guard,
        }
    }

    fn peers(&self) -> MutexGuard<'_, Peers> {
        self.peers.lock().unwrap()
    }

    /// A transfer policy with the charging key 77, valid from `start` to `stop` seconds from now.
    fn has(&self, reference: &str, start: i64, stop: i64) {
        let time = |t: i64| epoch_to_rfc3339(now_epoch_secs().saturating_add_signed(t));
        let policy = json!({ "transPolicyId": 1, "ratingGroup": 77,
            "recTimeInt": { "startTime": time(start), "stopTime": time(stop) } });
        let data = json!({ "aspId": "a", "bdtRefId": reference, "transPolicy": policy });
        self.peers().bdt.insert(reference.into(), data);
    }

    /// Wait for the `n`th notify.
    async fn notified(&self, n: usize) {
        for _ in 0..500 {
            if self.peers().notifies >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no notify {n}: {}", self.peers().notifies);
    }

    /// The rating group of the AF's rule at the SMF.
    fn rating_group(&self) -> Value {
        let decision = self.peers().decision.clone();
        let mut rules = decision["pccRules"].as_object().unwrap().values();
        let of_af = |r: &&Value| r["pccRuleId"].as_str().unwrap().starts_with("PccRule-af-");
        let rule = rules.find(of_af).expect("the AF's rule");
        match rule["refChgData"][0].as_str() {
            Some(charging) => decision["chgDecs"][charging]["ratingGroup"].clone(),
            None => {
                let mut left = decision["chgDecs"].as_object().unwrap().keys();
                assert!(!left.any(|id| id.contains("-af-5-")), "{decision}");
                Value::Null
            }
        }
    }
}

async fn call(method: &str, path: &str, body: Value) -> (u16, Value) {
    let body = (!body.is_null()).then_some(body);
    let resp = pcf_sbi_request_handler(make_request(method, path, body)).await;
    let body = resp.http.content.as_deref().unwrap_or("null");
    (resp.status, serde_json::from_str(body).unwrap())
}

/// An AF session that names the transfer policy `reference`: its path and the answer.
async fn app(net: &Net, reference: Value) -> (String, Value) {
    let mut req = json!({
        "notifUri": "http://127.0.0.1:9/af", "suppFeat": "8000", "ueIpv4": net.ue,
        "medComponents": { "1": { "medCompN": 1, "medType": "DATA", "marBwDl": "1 Mbps",
            "medSubComps": { "1": { "fNum": 1,
                "fDescs": ["permit out 6 from 192.0.2.1 to any"] } } } },
    });
    if !reference.is_null() {
        req["bdtRefId"] = reference;
    }
    let body = json!({ "ascReqData": req });
    let resp = pcf_sbi_request_handler(make_request("POST", APPS, Some(body))).await;
    assert_eq!(resp.status, 201, "{:?}", resp.http.content);
    let location = resp.http.get_header("location").unwrap();
    let path = crate::sbi_path::path_of_location_for_test(location);
    let body = resp.http.content.as_deref().unwrap();
    (path, serde_json::from_str(body).unwrap())
}

/// #2874, TS 29.514 §4.2.2.4: the answer says when the transfer policy is not used, and why.
/// The rules are installed without it then, and one that is valid gives their charging key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn an_af_is_told_when_its_transfer_policy_is_not_used_2874() {
    let net = Net::new("imsi-001010000028740").await;
    net.has("past", -7200, -3600);
    net.has("later", 3600, 7200);
    net.has("now", -3600, 3600);
    net.has("invalid", -3600, 3600);
    {
        let mut peers = net.peers();
        peers.bdt.get_mut("invalid").unwrap()["bdtpStatus"] = "INVALID".into();
        peers.bdt.insert("broken".into(), json!(503));
    }
    let (mut n, none) = (0, Value::Null);
    for (reference, info, key) in [
        (json!("unknown"), json!("TP_NOT_KNOWN"), &none),
        (json!("broken"), json!("TP_NOT_KNOWN"), &none),
        (json!("invalid"), json!("TP_NOT_KNOWN"), &none),
        (json!(7), json!("TP_NOT_KNOWN"), &none),
        (json!("past"), json!("TP_EXPIRED"), &none),
        (json!("later"), json!("TP_NOT_YET_OCURRED"), &none),
        (json!("now"), Value::Null, &json!(77)),
        (Value::Null, Value::Null, &none),
    ] {
        let (path, answer) = app(&net, reference.clone()).await;
        assert_eq!(answer["ascRespData"]["servAuthInfo"], info, "{reference}");
        assert_eq!(answer["ascReqData"]["bdtRefId"], reference);
        n += 1;
        net.notified(n).await;
        assert_eq!(net.rating_group(), *key, "{reference}");
        let (_, got) = call("GET", &path, Value::Null).await;
        assert_eq!(got["ascRespData"]["servAuthInfo"], info, "{reference}");
        // Deleted with its charging decision.
        assert_eq!(call("DELETE", &path, Value::Null).await.0, 204);
        n += 1;
        net.notified(n).await;
        let left = net.peers().decision.to_string();
        assert!(!left.contains("-af-5-"), "{left}");
    }
    net.server.stop().await.ok();
}

/// #2874, TS 29.514 §4.2.3.4: a PATCH names another transfer policy, or none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn an_update_changes_the_transfer_policy_2874() {
    let net = Net::new("imsi-001010000028741").await;
    net.has("now", -3600, 3600);
    net.has("past", -7200, -3600);
    let (path, _) = app(&net, Value::Null).await;
    net.notified(1).await;
    let mut n = 1;
    for (change, info, key) in [
        (json!({ "bdtRefId": "now" }), Value::Null, json!(77)),
        // Another member leaves it as it is.
        (
            json!({ "medComponents": { "1": { "medCompN": 1, "marBwDl": "2 Mbps" } } }),
            Value::Null,
            json!(77),
        ),
        (
            json!({ "bdtRefId": "past" }),
            json!("TP_EXPIRED"),
            Value::Null,
        ),
        (json!({ "bdtRefId": "now" }), Value::Null, json!(77)),
        (json!({ "bdtRefId": null }), Value::Null, Value::Null),
    ] {
        let body = json!({ "ascReqData": change });
        let (status, answer) = call("PATCH", &path, body).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["ascRespData"]["servAuthInfo"], info, "{change}");
        n += 1;
        net.notified(n).await;
        assert_eq!(net.rating_group(), key, "{change}");
    }
    // It ends, and the next update comes before the PCF looked for that.
    net.has("ending", -10, 2);
    let name = json!({ "ascReqData": { "bdtRefId": "ending" } });
    assert_eq!(call("PATCH", &path, name).await.0, 200);
    net.notified(n + 1).await;
    assert_eq!(net.rating_group(), json!(77));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let rate = json!({ "medComponents": { "1": { "medCompN": 1, "marBwDl": "3 Mbps" } } });
    let (_, answer) = call("PATCH", &path, json!({ "ascReqData": rate })).await;
    assert_eq!(answer["ascRespData"]["servAuthInfo"], "TP_EXPIRED");
    net.notified(n + 2).await;
    assert_eq!(net.rating_group(), Value::Null);
    net.server.stop().await.ok();
}

/// #2874, TS 29.512 §4.2.6.2.15: the charging key applies from the start of the time window to
/// its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn the_charging_key_follows_the_time_window_2874() {
    let net = Net::new("imsi-001010000028742").await;
    net.has("soon", 3, 6);
    let (path, answer) = app(&net, json!("soon")).await;
    let info = &answer["ascRespData"]["servAuthInfo"];
    assert_eq!(*info, "TP_NOT_YET_OCURRED");
    net.notified(1).await;
    crate::transfer_policy::round();
    for (n, key, info) in [
        (2, json!(77), Value::Null),
        (3, Value::Null, json!("TP_EXPIRED")),
    ] {
        for _ in 0..80 {
            crate::transfer_policy::round();
            if net.peers().notifies >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(net.rating_group(), key);
        let (_, got) = call("GET", &path, Value::Null).await;
        assert_eq!(got["ascRespData"]["servAuthInfo"], info);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    crate::transfer_policy::round();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(net.peers().notifies, 3, "one notify for each change");
    net.server.stop().await.ok();
}

/// #2849, TS 29.512 §5.3.3.3.1: a GET answers the decision that the SMF has after the create
/// and every notify since, with the rules of AFs and UE, and the context it was made for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn a_policy_get_answers_the_decision_the_smf_has_2849() {
    let net = Net::new("imsi-001010000028490").await;
    net.has("now", -3600, 3600);
    let path = format!("{POLICIES}/{}", net.policy);
    let is_as_the_smf_has_it = || async {
        let (status, got) = call("GET", &path, Value::Null).await;
        assert_eq!(status, 200, "{got}");
        let mut policy = got["policy"].clone();
        let mut has = net.peers().decision.clone();
        for other in ["smPolicyId", "pduSessionId"] {
            has.as_object_mut().unwrap().remove(other);
        }
        for decision in [&mut policy, &mut has] {
            let triggers = decision["policyCtrlReqTriggers"].as_array_mut().unwrap();
            triggers.sort_by_key(Value::to_string);
        }
        assert_eq!(policy, has);
        got
    };
    let got = is_as_the_smf_has_it().await;
    let context = got["context"].as_object().unwrap();
    for (member, value) in [
        ("supi", json!("imsi-001010000028490")),
        ("pduSessionId", json!(5)),
        ("pduSessionType", json!("IPV4")),
        ("dnn", json!("internet")),
        ("sliceInfo", json!({ "sst": 1 })),
        ("ipv4Address", json!(net.ue)),
        ("accessType", json!("3GPP_ACCESS")),
        ("ratType", json!("NR")),
        ("servingNetwork", json!({ "mcc": "001", "mnc": "01" })),
    ] {
        assert_eq!(context[member], value, "{member}");
    }
    assert!(context["notificationUri"].is_string());
    assert!(!context.contains_key("ipDomain"));

    // An AF with QoS monitoring and a transfer policy.
    let (app, _) = app(&net, json!("now")).await;
    net.notified(1).await;
    let monitoring = json!({ "ascReqData": { "evSubsc": {
        "events": [{ "event": "QOS_MONITORING", "notifMethod": "PERIODIC", "repPeriod": 5 }],
        "reqQosMonParams": ["DOWNLINK"],
    }}});
    let (status, answer) = call("PATCH", &app, monitoring).await;
    assert_eq!(status, 200, "{answer}");
    net.notified(2).await;
    let got = is_as_the_smf_has_it().await;
    let policy = &got["policy"];
    assert_eq!(policy["pccRules"].as_object().unwrap().len(), 2, "{policy}");
    assert_eq!(policy["qosMonDecs"].as_object().unwrap().len(), 1);
    let charging = policy["chgDecs"].as_object().unwrap();
    assert_eq!(charging.len(), 2);
    for data in charging.values() {
        // Those of the DNN in the UDR.
        let flags = (&data["offline"], &data["online"]);
        assert_eq!(flags, (&json!(true), &json!(false)), "{data}");
    }

    // A rule of the UE, which has it from the answer.
    crate::ue_rules::set(vec![9]);
    let request = json!({ "repPolicyCtrlReqTriggers": ["RES_MO_RE"], "ueInitResReq": {
        "ruleOp": "CREATE_PCC_RULE", "reqQos": { "5qi": 9 },
        "packFiltInfo": [{ "packFiltCont": "permit out 17 from 192.0.2.9 to assigned" }],
    }});
    let (status, answer) = call("POST", &format!("{path}/update"), request).await;
    crate::ue_rules::set(Vec::new());
    assert_eq!(status, 200, "{answer}");
    crate::rule_status::merge_patch(&mut net.peers().decision, &answer);
    let got = is_as_the_smf_has_it().await;
    assert_eq!(got["policy"]["pccRules"].as_object().unwrap().len(), 3);

    // The SMF does not enforce the AF's rule.
    let rule = {
        let decision = &net.peers().decision;
        let mut ids = decision["pccRules"].as_object().unwrap().keys();
        ids.find(|id| id.starts_with("PccRule-af-"))
            .unwrap()
            .clone()
    };
    let report = json!({ "repPolicyCtrlReqTriggers": ["RES_MO_RE"], "ruleReports": [
        { "pccRuleIds": [rule], "ruleStatus": "INACTIVE", "failureCode": "NO_QOS_FLOW_BOUND" },
    ]});
    let (status, answer) = call("POST", &format!("{path}/update"), report).await;
    assert_eq!(status, 200, "{answer}");
    let (_, got) = call("GET", &path, Value::Null).await;
    let rules = got["policy"]["pccRules"].as_object().unwrap();
    assert!(!rules.contains_key(&rule) && rules.len() == 2, "{rules:?}");
    let policy = got["policy"].to_string();
    assert!(!policy.contains("-af-5-"), "its decisions: {policy}");
    for (map, left) in [("qosDecs", 2), ("chgDecs", 1), ("traffContDecs", 1)] {
        let left_in_it = got["policy"][map].as_object().unwrap().len();
        assert_eq!(left_in_it, left, "{map} of the other rules");
    }
    net.server.stop().await.ok();
}

/// #2874: a charging decision that is back before the SMF took its removal is not removed.
#[test]
fn a_charging_decision_that_is_back_is_not_removed_2874() {
    let without: crate::npcf_handler::AfPccRule = serde_json::from_value(json!({
        "pcc_rule_id": "PccRule-af-5-1-1", "precedence": 101, "flow_infos": [],
        "qos_data": { "qos_id": "q", "five_qi": 9, "maxbr_ul": null, "maxbr_dl": null,
                      "gbr_ul": null, "gbr_dl": null },
        "flow_status": "ENABLED",
    }))
    .unwrap();
    let mut with = without.clone();
    with.rating_group = Some(77);
    let mut removals = crate::sm_notify::SmRemovals::default();
    removals.charging_changed(&with, &without);
    assert!(!removals.is_empty());
    removals.charging_changed(&without, &with);
    assert!(removals.is_empty());
}

/// #3549: the policies of a UE come and go, and no line at info level or above says whose they
/// are. The debug log does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn the_log_of_a_ue_s_policies_does_not_name_it_3549() {
    nextgcore_core::test_log::init();
    let supi = "imsi-001010000035495";
    let watch = nextgcore_core::test_log::watch("001010000035495");
    let named = nextgcore_core::test_log::watch(log_ue(supi));
    let net = Net::new(supi).await;
    let policy = json!({
        "notificationUri": "http://127.0.0.1:9/amf", "supi": supi, "suppFeat": "0",
        "servingPlmn": { "mcc": "001", "mnc": "01" },
    });
    let mut paths = Vec::new();
    for service in ["npcf-am-policy-control", "npcf-ue-policy-control"] {
        let path = format!("/{service}/v1/policies");
        let request = make_request("POST", &path, Some(policy.clone()));
        let resp = pcf_sbi_request_handler(request).await;
        assert_eq!(resp.status, 201, "{service}: {:?}", resp.http.content);
        let location = resp.http.get_header("location").unwrap();
        paths.push(crate::sbi_path::path_of_location_for_test(location));
    }
    paths.push(app(&net, Value::Null).await.0);
    net.notified(1).await;
    let sm_policy = format!("{POLICIES}/{}", net.policy);
    let ambr = json!({ "repPolicyCtrlReqTriggers": ["SE_AMBR_CH"],
                       "subsSessAmbr": { "uplink": "5 Mbps", "downlink": "5 Mbps" } });
    let (status, _) = call("POST", &format!("{sm_policy}/update"), ambr).await;
    assert_eq!(status, 200);
    for path in &paths {
        let path = path.find("/npcf-").map_or(path.as_str(), |at| &path[at..]);
        assert_eq!(call("DELETE", path, Value::Null).await.0, 204, "{path}");
    }
    let (status, _) = call("POST", &format!("{sm_policy}/delete"), json!({})).await;
    assert_eq!(status, 204);
    tokio::time::sleep(Duration::from_millis(300)).await;
    net.server.stop().await.ok();

    let (debug, above): (Vec<_>, Vec<_>) = watch
        .records()
        .into_iter()
        .partition(|line| line.starts_with("DEBUG") || line.starts_with("TRACE"));
    assert!(above.is_empty(), "{above:#?}");
    // Whose a name is: each of the four creates, the update and the four deletes say it.
    for (service, requests) in [
        ("npcf-am-policy-control", 2),
        ("npcf-ue-policy-control", 2),
        ("npcf-policyauthorization", 2),
        ("npcf-smpolicycontrol", 3),
    ] {
        let line = format!("{service} request for {}: {supi}", log_ue(supi));
        let said = debug.iter().filter(|l| l.contains(&line)).count();
        assert_eq!(said, requests, "{service}: {debug:#?}");
    }
    assert!(named.records().iter().any(|line| line.starts_with("INFO")));
}
