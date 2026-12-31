//! #2873: usage monitoring control through pcfd's real router, with a UDR that keeps the
//! UsageMonData and an SMF that takes the notifies.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use super::tests::make_request;
use super::*;
use nextgcore_dbi::mongodb::bson::doc;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};

const POLICIES: &str = "/npcf-smpolicycontrol/v1/sm-policies";
/// UMC, feature 5.
const UMC: &str = "10";

/// What the UDR and the SMF hold and do.
#[derive(Default)]
struct Peers {
    /// `umDataLimits`.
    limits: Value,
    /// The UsageMonData by limit.
    data: BTreeMap<String, Value>,
    /// `refUmDataLimitIds` of the DNN.
    references: Value,
    /// The status of a PUT, after it is stored (`true`) or instead.
    put_answer: Option<(u16, bool)>,
    puts: usize,
    /// The status the SMF answers.
    smf_answer: Option<u16>,
    /// The decisions of the notifies, by PDU session.
    notified: Vec<(String, Value)>,
}

impl Peers {
    fn serve(&mut self, req: &SbiRequest, port: u16) -> SbiResponse {
        let path = req.header.uri.split('?').next().unwrap_or_default();
        let body = req.http.content.as_deref().unwrap_or("null");
        let body: Value = serde_json::from_str(body).unwrap_or_default();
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
        if let Some(psi) = path.strip_prefix("/smf/") {
            let psi = psi.trim_end_matches("/update").to_string();
            self.notified.push((psi, body["smPolicyDecision"].clone()));
            return SbiResponse::with_status(self.smf_answer.unwrap_or(204));
        }
        let Some((_, below)) = path.split_once("/sm-data") else {
            return SbiResponse::with_status(404);
        };
        let id = below.trim_start_matches('/');
        if req.header.method == "PUT" {
            self.puts += 1;
            let (status, stored) = self.put_answer.unwrap_or((204, true));
            if stored {
                self.data.insert(id.to_string(), body);
            }
            return SbiResponse::with_status(status);
        }
        match (req.header.method.as_str(), id) {
            ("GET", "") => {
                let mut dnn = json!({ "dnn": "internet" });
                if self.references.is_object() {
                    dnn["refUmDataLimitIds"] = self.references.clone();
                }
                let slice = json!({
                    "snssai": { "sst": 1 }, "smPolicyDnnData": { "internet": dnn },
                });
                ok(&json!({
                    "smPolicySnssaiData": { "01": slice },
                    "umDataLimits": self.limits,
                    "umData": self.data,
                }))
            }
            ("GET", _) => match self.data.get(id) {
                Some(doc) => ok(doc),
                None => SbiResponse::with_status(404),
            },
            _ => SbiResponse::with_status(405),
        }
    }
}

struct Net {
    supi: String,
    peers: Arc<Mutex<Peers>>,
    server: SbiServer,
    port: u16,
    _nrf: crate::test_support::NrfUriGuard,
    _guard: MutexGuard<'static, ()>,
}

#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
impl Net {
    /// A UE with these `umDataLimits`, and one PCC rule that has the monitoring key `video`.
    async fn new(ue: u32, limits: Value) -> Self {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        crate::usage_mon::forget_all();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let supi = format!("imsi-0010128730{ue:05}");
        let flow =
            doc! { "direction": 3, "description": "permit out 17 from 192.0.2.1 to assigned" };
        let qos = doc! { "index": 9 };
        nextgcore_dbi::test_store::provision_subscriber_document(
            &supi,
            doc! {
                "imsi": supi.trim_start_matches("imsi-"),
                "slice": [{ "sst": 1, "session": [{
                    "name": "internet", "qos": qos.clone(),
                    "ambr": { "uplink": { "value": 1, "unit": 2 },
                              "downlink": { "value": 1, "unit": 2 } },
                    "pcc_rule": [
                        { "qos": qos.clone(), "flow": [flow.clone()], "monitoring_key": "video" },
                        { "qos": qos, "flow": [flow] },
                    ],
                }] }],
            },
        );
        let peers = Arc::new(Mutex::new(Peers {
            limits,
            ..Default::default()
        }));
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
        Net {
            supi,
            peers,
            server,
            port,
            _nrf,
            _guard,
        }
    }

    fn peers(&self) -> MutexGuard<'_, Peers> {
        self.peers.lock().unwrap()
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let resp = pcf_sbi_request_handler(make_request("POST", path, Some(body))).await;
        let body = resp.http.content.as_deref().unwrap_or("null");
        (resp.status, serde_json::from_str(body).unwrap())
    }

    /// The decision of a new session, with its `smPolicyId`.
    async fn create(&self, psi: u8, supp_feat: &str) -> Value {
        let body = json!({
            "supi": self.supi, "pduSessionId": psi, "pduSessionType": "IPV4",
            "dnn": "internet", "sliceInfo": { "sst": 1 }, "suppFeat": supp_feat,
            "notificationUri": format!("http://127.0.0.1:{}/smf/{psi}", self.port),
        });
        let (status, decision) = self.post(POLICIES, body).await;
        assert_eq!(status, 201, "{decision}");
        decision
    }

    /// The answer to the report that `octets` were used of `limit`.
    async fn report(&self, session: &Value, limit: &str, octets: u64) -> Value {
        let report = json!({ "refUmIds": limit, "volUsage": octets });
        let body = json!({ "repPolicyCtrlReqTriggers": ["US_RE"], "accuUsageReports": [report] });
        let (status, answer) = self.post(&of(session, "update"), body).await;
        assert_eq!(status, 200, "{answer}");
        answer
    }

    async fn delete(&self, session: &Value, body: Value) {
        let (status, _) = self.post(&of(session, "delete"), body).await;
        assert_eq!(status, 204);
    }

    /// The UDR tells that the policy data of the UE changed.
    async fn udr_tells(&self) {
        let path = crate::policy_data_sub::test_notify_path();
        let body = json!([{ "ueId": self.supi, "smPolicyData": {} }]);
        let answer = pcf_sbi_request_handler(make_request("POST", &path, Some(body))).await;
        assert_eq!(answer.status, 204);
    }

    /// Wait until `seen` is so of the peers.
    async fn until<T>(&self, what: &str, seen: impl Fn(&Peers) -> Option<T>) -> T {
        let end = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(found) = seen(&self.peers()) {
                return found;
            }
            if tokio::time::Instant::now() >= end {
                let peers = self.peers();
                panic!("{what}: {:?} {:?}", peers.data, peers.notified);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn until_left(&self, limit: &str, octets: u64) {
        let left = |p: &Peers| p.data.get(limit)?["allowedUsage"]["totalVolume"].as_u64();
        let there = |p: &Peers| (left(p) == Some(octets)).then_some(());
        self.until(&format!("{octets} left"), there).await;
    }

    /// Wait for a notify of `psi` whose decision has `value` at `pointer`.
    async fn until_told(&self, psi: u8, pointer: &str, value: Value) -> Value {
        let is = |(to, d): &&(String, Value)| {
            *to == psi.to_string() && d.pointer(pointer) == Some(&value)
        };
        let what = format!("{psi} is told {pointer} = {value}");
        self.until(&what, |p| Some(p.notified.iter().find(is)?.1.clone()))
            .await
    }

    async fn stop(self) {
        crate::usage_mon::forget_all();
        self.server.stop().await.ok();
    }
}

fn of(session: &Value, what: &str) -> String {
    let id = session["smPolicyId"].as_str().expect("smPolicyId");
    format!("{POLICIES}/{id}/{what}")
}

fn volume(octets: u64) -> Value {
    json!({ "totalVolume": octets })
}

/// The threshold of `limit` in a decision.
fn threshold(decision: &Value, limit: &str) -> Option<u64> {
    decision["umDecs"][limit]["volumeThreshold"].as_u64()
}

/// The PCC rule that stops a session, and its gate.
fn stop_rule(decision: &Value) -> (Value, Value) {
    let find = |map: &str, prefix: &str| {
        let map = decision[map].as_object().into_iter().flatten();
        let mut found = map.filter(|(id, _)| id.starts_with(prefix));
        found.next().map_or(json!("none"), |(_, v)| v.clone())
    };
    (
        find("pccRules", "PccRule-used-up-"),
        find("traffContDecs", "TcDec-used-up-"),
    )
}

const GB: u64 = 1_000_000_000;

/// The limit of a session: the threshold at the creation, the next one in the answer to a
/// report, the stop when nothing is left, and the end of the stop when the operator gives more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_uses_up_its_allowance_2873() {
    let limits = json!({ "month": { "limitId": "month", "usageLimit": volume(10 * GB) } });
    let net = Net::new(1, limits).await;
    let session = net.create(1, UMC).await;
    assert_eq!(session["suppFeat"], UMC);
    let expected = json!({ "month": { "umId": "month", "volumeThreshold": 10 * GB } });
    assert_eq!(session["umDecs"], expected);
    let rules: Vec<_> = session["sessRules"].as_object().unwrap().values().collect();
    assert_eq!(rules[0]["refUmData"], "month");
    let triggers = session["policyCtrlReqTriggers"].as_array().unwrap();
    assert!(triggers.contains(&json!("US_RE")));
    let get = make_request("GET", of(&session, "").trim_end_matches('/'), None);
    let get = pcf_sbi_request_handler(get).await;
    let get: Value = serde_json::from_str(&get.http.content.unwrap()).unwrap();
    assert_eq!(get["policy"]["umDecs"], expected);

    let answer = net.report(&session, "month", 4 * GB).await;
    let expected = json!({ "umDecs": { "month": { "umId": "month", "volumeThreshold": 6 * GB } } });
    assert_eq!(answer, expected, "and nothing else");
    net.until_left("month", 6 * GB).await;
    // Its own write comes back to it, and changes nothing.
    net.udr_tells().await;

    let answer = net.report(&session, "month", 6 * GB + 5).await;
    assert!(answer["umDecs"].is_null(), "{answer}");
    let (rule, gate) = stop_rule(&answer);
    assert_eq!(gate["flowStatus"], "DISABLED", "{answer}");
    assert_eq!(
        (&rule["precedence"], &rule["refTcData"][0]),
        (&json!(0), &gate["tcId"])
    );
    net.until_left("month", 0).await;
    assert_eq!(net.peers().notified, [], "all of it was in answers");

    let more = json!({ "limitId": "month", "allowedUsage": volume(2 * GB) });
    net.peers().data.insert("month".into(), more);
    net.udr_tells().await;
    let told = net
        .until_told(1, "/umDecs/month/volumeThreshold", json!(2 * GB))
        .await;
    assert_eq!(
        stop_rule(&told),
        (Value::Null, Value::Null),
        "removed: {told}"
    );
    net.delete(&session, json!({})).await;
    net.stop().await;
}

/// Two sessions of a UE have a part each. What the one uses makes the part of the other
/// smaller, the rest of a session that ends counts, and when it was the last of it the other
/// is stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_sessions_share_an_allowance_2873() {
    let limits = json!({ "day": { "limitId": "day", "usageLimit": volume(8 * GB) } });
    let net = Net::new(2, limits).await;
    let one = net.create(1, UMC).await;
    assert_eq!(threshold(&one, "day"), Some(8 * GB));
    let two = net.create(2, UMC).await;
    assert_eq!(threshold(&two, "day"), Some(4 * GB));
    let at = "/umDecs/day/volumeThreshold";
    net.until_told(1, at, json!(4 * GB)).await;

    let answer = net.report(&one, "day", 4 * GB).await;
    assert_eq!(threshold(&answer, "day"), Some(2 * GB));
    net.until_told(2, at, json!(2 * GB)).await;

    let rest = json!({ "accuUsageReports": [{ "refUmIds": "day", "volUsageUplink": GB, "volUsageDownlink": 3 * GB }] });
    net.delete(&one, rest).await;
    let gate = format!(
        "/traffContDecs/TcDec-used-up-{}/flowStatus",
        two["smPolicyId"].as_str().unwrap()
    );
    let told = net.until_told(2, &gate, json!("DISABLED")).await;
    let expected = json!({
        "umId": "day", "volumeThreshold": null, "volumeThresholdUplink": null,
        "volumeThresholdDownlink": null, "timeThreshold": null,
    });
    assert_eq!(told["umDecs"]["day"], expected, "the monitoring stops");
    net.until_left("day", 0).await;

    // The last session leaves the rest in the UDR, and the next one starts with it.
    net.delete(
        &two,
        json!({ "accuUsageReports": [{ "refUmIds": "day" , "volUsage": "?" }] }),
    )
    .await;
    let three = net.create(3, UMC).await;
    assert_eq!(stop_rule(&three).1["flowStatus"], "DISABLED");
    net.delete(&three, json!({})).await;
    net.stop().await;
}

/// #4054: the SMF gives the address of a session to another UE before its delete with the last
/// report arrives. That still counts, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_report_of_a_session_without_its_address_counts_4054() {
    let limits = json!({ "day": { "limitId": "day", "usageLimit": volume(8 * GB) } });
    let net = Net::new(11, limits).await;
    let at_the_smf = |supi: &str, supp_feat: &str| {
        json!({
            "supi": supi, "pduSessionId": 1, "pduSessionType": "IPV4", "dnn": "internet",
            "sliceInfo": { "sst": 1 }, "suppFeat": supp_feat, "smfId": "smf-of-both",
            "servingNetwork": { "mcc": "001", "mnc": "01" }, "ipv4Address": "10.40.53.9",
            "notificationUri": format!("http://127.0.0.1:{}/smf/1", net.port),
        })
    };
    let (status, old) = net.post(POLICIES, at_the_smf(&net.supi, UMC)).await;
    assert_eq!((status, threshold(&old, "day")), (201, Some(8 * GB)));
    let (status, new) = net
        .post(POLICIES, at_the_smf("imsi-001010000040539", "0"))
        .await;
    assert_eq!(status, 201, "{new}");
    let id = old["smPolicyId"].as_str().unwrap();
    assert!(pcf_self()
        .read()
        .unwrap()
        .sess_find_by_sm_policy_id(id)
        .is_none());

    let rest = json!({ "accuUsageReports": [{ "refUmIds": "day", "volUsageUplink": GB, "volUsageDownlink": 2 * GB }] });
    net.delete(&old, rest.clone()).await;
    net.until_left("day", 5 * GB).await;
    let path = format!("{POLICIES}/{id}/delete");
    assert_eq!(net.post(&path, rest).await.0, 404, "deleted by now");
    net.delete(&new, json!({})).await;
    net.stop().await;
}

/// Usage that the UDR does not take is kept and saved later, once. That of a PUT whose answer
/// failed is not taken off again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn usage_is_kept_while_the_udr_does_not_take_it_2873() {
    let limits = json!({ "m": { "limitId": "m", "usageLimit": volume(9 * GB) } });
    let net = Net::new(3, limits).await;
    let session = net.create(1, UMC).await;
    net.peers().put_answer = Some((503, false));
    net.report(&session, "m", GB).await;
    net.until("a PUT", |p| (p.puts > 0).then_some(())).await;
    let answer = net.report(&session, "m", GB).await;
    assert_eq!(threshold(&answer, "m"), Some(7 * GB), "both count at once");
    net.until("another PUT", |p| (p.puts > 1).then_some(()))
        .await;

    net.peers().put_answer = Some((500, true));
    crate::usage_mon::round().await;
    net.until_left("m", 7 * GB).await;
    net.peers().put_answer = None;
    crate::usage_mon::round().await;
    let answer = net.report(&session, "m", GB).await;
    assert_eq!(threshold(&answer, "m"), Some(6 * GB));
    net.until_left("m", 6 * GB).await;

    // Another change at the UDR is not written over.
    net.peers().data.get_mut("m").unwrap()["allowedUsage"] = volume(3 * GB);
    net.report(&session, "m", GB).await;
    net.until_left("m", 2 * GB).await;
    net.until_told(1, "/umDecs/m/volumeThreshold", json!(2 * GB))
        .await;
    net.delete(&session, json!({})).await;
    net.stop().await;
}

/// The PCF starts again: the sessions are restored, the limits read when they are needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_after_a_restart_counts_2873() {
    let limits = json!({ "m": { "limitId": "m", "usageLimit": volume(9 * GB) } });
    let net = Net::new(4, limits).await;
    let session = net.create(1, UMC).await;
    net.report(&session, "m", GB).await;
    net.until_left("m", 8 * GB).await;
    crate::usage_mon::forget_all();
    let answer = net.report(&session, "m", GB).await;
    assert_eq!(threshold(&answer, "m"), Some(7 * GB));
    net.until_left("m", 7 * GB).await;
    net.delete(&session, json!({})).await;
    net.stop().await;
}

/// The limit of a service is for the rules with its monitoring key, and only their gate is
/// closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limit_of_a_service_closes_its_rules_2873() {
    let limits = json!({
        "v": { "limitId": "v", "umLevel": "SERVICE_LEVEL", "usageLimit": volume(2 * GB) },
        "elsewhere": {
            "limitId": "elsewhere", "usageLimit": volume(1),
            "scopes": { "01": { "snssai": { "sst": 1 }, "dnn": ["ims"] } },
        },
    });
    let net = Net::new(5, limits).await;
    net.peers().references = json!({ "v": { "limitId": "v", "monkey": ["video"] } });
    let session = net.create(1, UMC).await;
    assert_eq!(session["umDecs"].as_object().unwrap().len(), 1);
    let rule = |n: u8| format!("internet-n{n}");
    assert_eq!(session["pccRules"][rule(1)]["refUmData"], json!(["v"]));
    assert!(session["pccRules"][rule(2)]["refUmData"].is_null());
    let answer = net.report(&session, "v", 2 * GB).await;
    let tc = "TcDec-internet-n1";
    let closed = json!({ "traffContDecs": { tc: { "tcId": tc, "flowStatus": "DISABLED" } } });
    assert_eq!(answer, closed);

    // The operator takes the limit away: the gate is open, and the SMF forgets it.
    net.until_left("v", 0).await;
    net.peers().data.clear();
    net.peers().limits = json!({});
    net.peers().references = Value::Null;
    net.udr_tells().await;
    let told = net.until_told(1, "/umDecs/v", Value::Null).await;
    assert_eq!(told["traffContDecs"][tc]["flowStatus"], "ENABLED");
    let rule = told["pccRules"][rule(1)].as_object().unwrap();
    assert_eq!(rule.get("refUmData"), Some(&Value::Null));
    net.delete(&session, json!({})).await;
    net.stop().await;
}

/// An SMF without UMC is not asked to monitor, but its session is stopped, too, when nothing
/// is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_without_umc_is_not_monitored_2873() {
    let limits = json!({ "m": { "limitId": "m", "usageLimit": volume(GB) } });
    let net = Net::new(6, limits).await;
    let plain = net.create(1, "0").await;
    assert!(plain["umDecs"].is_null());
    assert!(!plain.to_string().contains("refUmData") && !plain.to_string().contains("US_RE"));
    let monitored = net.create(2, UMC).await;
    assert_eq!(threshold(&monitored, "m"), Some(GB), "all of it");
    net.report(&monitored, "m", GB).await;
    let id = plain["smPolicyId"].as_str().unwrap();
    let gate = format!("/traffContDecs/TcDec-used-up-{id}/flowStatus");
    let told = net.until_told(1, &gate, json!("DISABLED")).await;
    assert!(told["umDecs"].is_null(), "{told}");
    net.delete(&plain, json!({})).await;
    net.delete(&monitored, json!({})).await;
    net.stop().await;
}

/// The limit is not for the slice of the session any more: the SMF reports the rest after it
/// has taken the notify, and that counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rest_of_a_withdrawn_limit_counts_2873() {
    let limits = json!({ "m": { "limitId": "m", "usageLimit": volume(9 * GB) } });
    let net = Net::new(9, limits).await;
    let session = net.create(1, UMC).await;
    net.peers().limits["m"]["scopes"] = json!({ "02": { "snssai": { "sst": 2 } } });
    net.udr_tells().await;
    net.until_told(1, "/umDecs/m", Value::Null).await;
    let id = session["smPolicyId"].as_str().unwrap().to_string();
    let end = tokio::time::Instant::now() + Duration::from_secs(20);
    let withdrawn = || {
        let pcf = pcf_self();
        let ctx = pcf.read().unwrap();
        let sess = ctx.sess_find_by_sm_policy_id(&id).unwrap();
        serde_json::to_value(&sess.usage).unwrap()["withdrawn"] != json!([])
    };
    while withdrawn() && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!withdrawn(), "confirmed");
    let answer = net.report(&session, "m", GB).await;
    assert_eq!(answer, json!({}));
    net.until_left("m", 8 * GB).await;
    net.delete(&session, json!({})).await;
    net.stop().await;
}

/// A report that cannot be read is refused and none of it counts; one of another limit is
/// passed over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_report_does_not_count_2873() {
    let limits = json!({ "m": { "limitId": "m", "usageLimit": volume(9 * GB) } });
    let net = Net::new(7, limits).await;
    let session = net.create(1, UMC).await;
    let good = json!({ "refUmIds": "m", "volUsage": GB });
    let reports = json!([good, { "refUmIds": "m", "volUsage": -1 }]);
    let body = json!({ "repPolicyCtrlReqTriggers": ["US_RE"], "accuUsageReports": reports });
    let (status, problem) = net.post(&of(&session, "update"), body).await;
    assert_eq!(
        (status, &problem["cause"]),
        (400, &json!("OPTIONAL_IE_INCORRECT"))
    );
    let answer = net.report(&session, "other", GB).await;
    assert_eq!(threshold(&answer, "m"), Some(9 * GB));

    // With another trigger, the answer has both.
    let body = json!({
        "repPolicyCtrlReqTriggers": ["US_RE", "SE_AMBR_CH"], "accuUsageReports": [good],
        "subsSessAmbr": { "uplink": "1 Mbps", "downlink": "1 Mbps" },
    });
    let (_, answer) = net.post(&of(&session, "update"), body).await;
    assert_eq!(threshold(&answer, "m"), Some(8 * GB));
    assert_eq!(answer["sessRules"].as_object().unwrap().len(), 1);
    net.delete(&session, json!({})).await;
    net.stop().await;
}

/// The SMF sends an update again because it got no answer: the usage counts once, and the
/// answer has what is left now. The same usage with another key, or with none, is more usage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_report_counts_once_3157() {
    let limits = json!({ "m": { "limitId": "m", "usageLimit": volume(90 * GB) } });
    let net = Net::new(9, limits).await;
    let session = net.create(1, UMC).await;
    let post = async |info: &str, octets: u64| {
        let report = json!({ "refUmIds": "m", "volUsage": octets });
        let body = json!({ "repPolicyCtrlReqTriggers": ["US_RE"], "accuUsageReports": [report] });
        let request = make_request("POST", &of(&session, "update"), Some(body));
        let request = request.with_header("3gpp-Sbi-Request-Info", info);
        let answer = pcf_sbi_request_handler(request).await;
        let body = answer.http.content.as_deref().unwrap();
        (answer.status, serde_json::from_str::<Value>(body).unwrap())
    };
    let send = async |info: &str| {
        let (status, answer) = post(info, GB).await;
        assert_eq!(status, 200);
        threshold(&answer, "m").map(|left| left / GB)
    };
    assert_eq!(send("idempotency-key=a").await, Some(89));
    assert_eq!(send("retrans=true; idempotency-key=a").await, Some(89));
    assert_eq!(send("idempotency-key=b;retrans=true").await, Some(88));
    // The key of another report: refused, and nothing counts.
    let (status, problem) = post("idempotency-key=b", 2 * GB).await;
    assert_eq!(
        (status, &problem["cause"]),
        (400, &json!("INVALID_MSG_FORMAT"))
    );
    assert_eq!(send("retrans=true;idempotency-key=\"a\"").await, Some(88));
    assert_eq!(send("idempotency-key=").await, Some(87));
    assert_eq!(send("idempotency-key=").await, Some(86));
    assert_eq!(send("retrans=true").await, Some(85));
    // Only the last ones are kept.
    for n in 0..8 {
        assert_eq!(send(&format!("idempotency-key={n}")).await, Some(84 - n));
    }
    assert_eq!(send("idempotency-key=7").await, Some(77));
    assert_eq!(send("idempotency-key=a").await, Some(76));

    // They are kept with the SM policy: in its state file, each for its own session, and gone
    // with it.
    let id = session["smPolicyId"].as_str().unwrap();
    let held = |id: &str| {
        let pcf = pcf_self();
        let found = pcf.read().unwrap().sess_find_by_sm_policy_id(id);
        found
    };
    let stored = serde_json::to_value(held(id).unwrap()).unwrap();
    let restored: PcfSess = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(restored.usage_updates.len(), 8);
    assert_eq!(restored.usage_updates, held(id).unwrap().usage_updates);
    let mut older = stored;
    older.as_object_mut().unwrap().remove("usage_updates");
    let older: PcfSess = serde_json::from_value(older).unwrap();
    assert!(older.usage_updates.is_empty());
    let other = net.create(2, UMC).await;
    let report = json!({ "refUmIds": "m", "volUsage": GB });
    let body = json!({ "repPolicyCtrlReqTriggers": ["US_RE"], "accuUsageReports": [report] });
    let request = make_request("POST", &of(&other, "update"), Some(body));
    let request = request.with_header("3gpp-Sbi-Request-Info", "idempotency-key=a");
    assert_eq!(pcf_sbi_request_handler(request).await.status, 200);
    net.until_left("m", 75 * GB).await;
    net.delete(&other, json!({})).await;
    net.delete(&session, json!({})).await;
    assert!(held(id).is_none());
    net.stop().await;
}

/// The hour of the limit ends while the session is stopped: it goes on, also when the SMF did
/// not take the first notify of that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_starts_anew_2873() {
    // The time is taken after the wait for the tests before this one.
    let net = Net::new(8, json!({})).await;
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let start = nextgcore_sbi::datetime::epoch_to_rfc3339(now - 7200 + 10);
    let limits = json!({ "h": {
        "limitId": "h", "usageLimit": volume(GB), "startDate": start,
        "resetPeriod": { "period": "HOURLY" },
    }});
    net.peers().limits = limits;
    let session = net.create(1, UMC).await;
    let answer = net.report(&session, "h", GB).await;
    assert_eq!(stop_rule(&answer).1["flowStatus"], "DISABLED");
    net.until_left("h", 0).await;
    let reset = nextgcore_sbi::datetime::epoch_to_rfc3339(now + 10);
    assert_eq!(net.peers().data["h"]["resetTime"], json!(reset));

    net.peers().smf_answer = Some(503);
    let id = session["smPolicyId"].as_str().unwrap().to_string();
    let end = tokio::time::Instant::now() + Duration::from_secs(20);
    while net.peers().notified.is_empty() && tokio::time::Instant::now() < end {
        crate::usage_mon::round().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let told = net.peers().notified.first().expect("told").1.clone();
    assert_eq!(threshold(&told, "h"), Some(GB));
    assert_eq!(
        told["pccRules"].get(format!("PccRule-used-up-{id}")),
        Some(&Value::Null)
    );

    // After its own attempts, a round sends it again, and once taken no more.
    let due = |sess: &str| {
        let pcf = pcf_self();
        let ctx = pcf.read().unwrap();
        let sess = ctx.sess_find_by_sm_policy_id(sess).unwrap();
        serde_json::to_value(&sess.usage).unwrap()["due"] == true
    };
    assert!(due(&id));
    net.peers().smf_answer = None;
    crate::usage_mon::round().await;
    assert!(!due(&id), "taken");
    net.delete(&session, json!({})).await;
    net.stop().await;
}
