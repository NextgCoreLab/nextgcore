//! #2737: a PDU session charged at a CHF, through the SMF's own handlers, with a real UPF
//! (upfd's library) that counts packets, and a CHF that is a stand-in.

use super::session_release::until;
use super::usage_monitoring::{merged, octets_of, usage_report, Net, OTHER, VIDEO};
use super::*;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What the stand-in CHF got, and what it answers.
#[derive(Default)]
pub(super) struct Got {
    /// Of each request, its operation (`create`, `update`, `release`), body and status.
    pub(super) requests: Vec<(String, Value, u16)>,
    /// The answers to the next requests; when there is none left, it takes them, with `says`. A
    /// quota in it is for requests that ask for one.
    pub(super) answers: Vec<(u16, Value)>,
    pub(super) says: Value,
    /// How long it takes for an answer.
    pub(super) slow: Duration,
    created: usize,
    /// The resource of each Charging ID.
    resources: BTreeMap<u64, usize>,
}

impl Got {
    fn serve(&mut self, request: &SbiRequest) -> SbiResponse {
        let body = request.http.content.as_deref().unwrap_or("null");
        let body: Value = serde_json::from_str(body).expect("JSON");
        let uri = request.header.uri.clone();
        let operation = match uri.rsplit('/').next() {
            Some("chargingdata") => "create",
            Some(operation) => operation,
            None => "",
        };
        assert!(
            uri.contains("/nchf-convergedcharging/v3/chargingdata"),
            "{uri}"
        );
        let id = &body["pDUSessionChargingInformation"]["chargingId"];
        let id = id.as_u64().expect("a Charging ID");
        if operation != "create" {
            let at = format!("/chargingdata/{}/{operation}", self.resources[&id]);
            assert!(uri.ends_with(&at), "at the resource of the Location: {uri}");
        }
        let taken = match operation {
            "create" => 201,
            "update" => 200,
            _ => 204,
        };
        let (status, answer) = match self.answers.is_empty() {
            true if operation == "release" => (taken, json!({})),
            true => {
                let grants = self.says.to_string().contains("grantedUnit");
                let asks = body.to_string().contains("requestedUnit");
                let says = Some(&self.says).filter(|_| asks || !grants);
                (taken, says.cloned().unwrap_or_default())
            }
            false => self.answers.remove(0),
        };
        let status = if status == 0 { taken } else { status };
        self.requests.push((operation.into(), body, status));
        let mut response = SbiResponse::with_status(status);
        if status == 201 {
            self.created += 1;
            self.resources.insert(id, self.created);
            let at = format!("/nchf-convergedcharging/v3/chargingdata/{}", self.created);
            response = response.with_header("Location", at);
        }
        response.with_body(answer.to_string(), "application/json")
    }

    /// The operations taken and not.
    fn operations(&self) -> Vec<(&str, u16)> {
        self.requests
            .iter()
            .map(|(o, _, s)| (o.as_str(), *s))
            .collect()
    }

    pub(super) fn taken(&self) -> impl Iterator<Item = &(String, Value, u16)> {
        self.requests.iter().filter(|(_, _, s)| *s < 300)
    }

    /// The octets of `group` in what was taken.
    pub(super) fn octets(&self, group: u32) -> u64 {
        let containers = self
            .taken()
            .flat_map(|(_, body, _)| containers(body, group));
        containers.filter_map(|c| c["totalVolume"].as_u64()).sum()
    }

    pub(super) fn done(&self) -> bool {
        self.taken().any(|(o, ..)| o == "release")
    }
}

/// The used unit containers of rating group `group`.
pub(super) fn containers(body: &Value, group: u32) -> Vec<Value> {
    let usage = body["multipleUnitUsage"].as_array().cloned();
    let of_group = usage
        .into_iter()
        .flatten()
        .filter(|u| u["ratingGroup"] == group);
    of_group
        .flat_map(|u| {
            u["usedUnitContainer"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

pub(super) fn triggers(of: &Value) -> Vec<&str> {
    let triggers = of["triggers"].as_array().into_iter().flatten();
    triggers.filter_map(|t| t["triggerType"].as_str()).collect()
}

pub(super) struct Chf {
    uri: String,
    got: Arc<Mutex<Got>>,
    server: SbiServer,
    _known: chf::ForTest,
}

impl Chf {
    /// A CHF at a configured address, with these limits.
    pub(super) async fn start(settings: charging::Settings) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let got = Arc::new(Mutex::new(Got::default()));
        let (socket, at) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(at), socket);
        let serving = got.clone();
        let serve = move |r: SbiRequest| {
            let serving = serving.clone();
            async move {
                let slow = serving.lock().unwrap().slow;
                tokio::time::sleep(slow).await;
                let answer = serving.lock().unwrap().serve(&r);
                answer
            }
        };
        server.start(serve).await.expect("the CHF starts");
        let uri = format!("http://127.0.0.1:{}", at.port());
        charging::configure(settings);
        Self {
            uri: uri.clone(),
            got,
            server,
            _known: chf::ForTest::configured(&uri),
        }
    }

    pub(super) fn got(&self) -> std::sync::MutexGuard<'_, Got> {
        self.got.lock().unwrap()
    }

    /// All that it got, at the end.
    pub(super) fn all(&self) -> Got {
        std::mem::take(&mut self.got())
    }

    pub(super) async fn until(&self, what: &str, done: impl Fn(&Got) -> bool) {
        until(what, || done(&self.got())).await;
    }

    pub(super) async fn stop(self) {
        charging::configure(Default::default());
        self.server.stop().await.ok();
    }
}

pub(super) fn limits(volume: u64) -> charging::Settings {
    charging::Settings {
        volume_limit_bytes: volume,
        ..Default::default()
    }
}

/// The PCF's rule for all traffic, in rating group 10, as pcfd gives it.
pub(super) fn all_traffic() -> Value {
    json!({
        "pccRules": { "all": {
            "pccRuleId": "all", "precedence": 200, "refQosData": ["q"], "refChgData": ["c"],
            "flowInfos": [{
                "flowDescription": "permit out ip from any to assigned",
                "flowDirection": "BIDIRECTIONAL",
            }],
        }},
        "qosDecs": { "q": { "qosId": "q", "defQosFlowIndication": true } },
        "chgDecs": { "c": {
            "chgId": "c", "ratingGroup": 10, "meteringMethod": "VOLUME",
            "offline": true, "online": false,
        }},
    })
}

/// The rule of the video server, with the charging decision `decision`.
pub(super) fn video(decision: Value) -> Value {
    json!({
        "pccRules": { "v": {
            "pccRuleId": "v", "precedence": 100, "refQosData": ["q"], "refChgData": ["cv"],
            "flowInfos": [{
                "flowDescription": "permit out ip from 192.0.2.1 to assigned",
                "flowDirection": "BIDIRECTIONAL",
            }],
        }},
        "chgDecs": { "cv": decision },
    })
}

macro_rules! alone {
    ($state:ident) => {
        let $state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&$state);
    };
}
pub(super) use alone;

/// Opened at the establishment, reported at each volume limit, ended at the release. In all it
/// is what the UE sent, no more and no less.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_is_opened_updated_and_ended_2737() {
    alone!(_state);
    let chf = Chf::start(limits(5000)).await;
    let net = Net::new(1, all_traffic()).await;
    chf.until("the Initial", |g| g.requests.len() == 1).await;
    for round in 1..=2 {
        net.uplink(OTHER, 6).await;
        chf.until("an Update", |g| g.requests.len() > round).await;
        net.until_counted(round as u64 * 6000).await;
    }
    let b = net.binding();
    let released = std::time::Instant::now();
    net.release().await;
    chf.until("the Termination", Got::done).await;
    // Not after the 3 s that it waits for a UPF without an answer.
    let took = released.elapsed();
    assert!(took < Duration::from_secs(3), "{took:?}");
    let requests = std::mem::take(&mut chf.got().requests);
    let operations: Vec<&str> = requests.iter().map(|(o, ..)| o.as_str()).collect();
    assert_eq!(operations, ["create", "update", "update", "release"]);

    let session = &requests[0].1["pDUSessionChargingInformation"]["pduSessionInformation"];
    let started = session["startTime"].as_str().unwrap().to_string();
    assert!(started.as_str() > "2026", "{started}");
    let mut charging_ids = std::collections::BTreeSet::new();
    let mut numbers = Vec::new();
    let mut octets = 0;
    for (n, (operation, body, _)) in requests.iter().enumerate() {
        assert_eq!(body["invocationSequenceNumber"], n as u64 + 1);
        assert!(body.get("retransmissionIndicator").is_none());
        assert_eq!(body["subscriberIdentifier"], b.supi);
        assert_eq!(body["nfConsumerIdentification"]["nodeFunctionality"], "SMF");
        let uri = body["notifyUri"].as_str().unwrap();
        assert!(uri.contains(&format!("/{}/charging-notify/", net_ref(&b, uri))));
        let info = &body["pDUSessionChargingInformation"];
        charging_ids.insert(info["chargingId"].as_u64().expect("a Charging ID"));
        let session = &info["pduSessionInformation"];
        assert_eq!(session["pduSessionID"], 1);
        assert_eq!(session["dnnId"], b.dnn);
        assert_eq!(session["networkSlicingInfo"]["sNSSAI"]["sst"], b.sst);
        assert_eq!(session["pduType"], "IPV4");
        let ip = std::net::Ipv4Addr::from(b.ue_ip).to_string();
        assert_eq!(session["pduAddress"]["pduIPv4Address"], ip);
        assert_eq!(session["startTime"], started);
        let ended = operation == "release";
        assert_eq!(session["stopTime"].is_string(), ended);
        assert_eq!(session["sessionStopIndicator"] == true, ended);
        let want = match operation.as_str() {
            "create" => vec![],
            "update" => vec!["VOLUME_LIMIT"],
            _ => vec!["FINAL"],
        };
        assert_eq!(triggers(body), want);
        for c in containers(body, 10) {
            assert_eq!(triggers(&c), want);
            assert_eq!(c["triggers"][0]["triggerCategory"], "IMMEDIATE_REPORT");
            assert_eq!(c["totalVolume"], c["uplinkVolume"]);
            assert_eq!(c["downlinkVolume"], 0);
            assert!(c.get("time").is_none(), "metered by volume");
            assert_eq!(c["quotaManagementIndicator"], "OFFLINE_CHARGING");
            let info = &c["pDUContainerInformation"];
            assert!(info["timeofFirstUsage"].is_string() && info["timeofLastUsage"].is_string());
            assert_eq!(info["qoSInformation"]["qosId"], "q");
            numbers.push(c["localSequenceNumber"].as_u64().unwrap());
            octets += c["totalVolume"].as_u64().unwrap();
        }
    }
    assert_eq!(octets, 12_000);
    assert_eq!(charging_ids.len(), 1);
    assert_eq!(numbers, (1..=numbers.len() as u64).collect::<Vec<_>>());
    chf.stop().await;
}

/// The SM context reference in a notifyUri.
fn net_ref(_: &context::PolicyBinding, uri: &str) -> String {
    uri.split('/').rev().nth(2).unwrap().to_string()
}

/// Each charging key is counted by itself: a rating group, a service in it, and what is metered.
/// A rule that is not charged goes to nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_key_is_counted_by_itself_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let service = json!({ "chgId": "cv", "ratingGroup": 20, "serviceId": 7, "offline": true,
        "reportingLevel": "SER_ID_LEVEL", "meteringMethod": "DURATION_VOLUME" });
    let net = Net::new(2, merged(all_traffic(), video(service))).await;
    net.uplink(VIDEO, 3).await;
    net.uplink(OTHER, 2).await;
    net.until_counted(5000).await;
    // The PCF stops charging the video. What was counted until then is not lost.
    let free = json!({ "chgDecs": { "cv": { "offline": false, "online": false } } });
    assert_eq!(net.notify(free).await, 204);
    // That was the last flow of its rating group: it is reported, and by itself.
    chf.until("the Update", |g| g.requests.len() == 2).await;
    net.uplink(VIDEO, 4).await;
    net.until_counted(9000).await;
    net.release().await;
    chf.until("the Termination", Got::done).await;
    let got = chf.all();
    assert_eq!((got.octets(10), got.octets(20)), (2000, 3000));
    let update = &got.requests[1].1;
    assert!(update.get("triggers").is_none(), "none of the session");
    assert!(containers(update, 10).is_empty());
    let c = &containers(update, 20)[0];
    assert_eq!(triggers(c), ["FINAL"]);
    assert_eq!(c["pDUContainerInformation"]["qoSInformation"]["qosId"], "q");
    let release = &got.requests.last().unwrap().1;
    assert!(containers(release, 20).is_empty());
    assert_eq!(c["serviceId"], 7);
    assert!(c["time"].is_u64(), "{c}");
    assert!(containers(release, 10)[0].get("serviceId").is_none());
    chf.stop().await;
}

/// A CHF that is down neither delays nor fails the establishment. The Initial is sent again
/// with its number until it is taken, and then the usage since the establishment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chf_that_is_down_costs_nothing_2737() {
    alone!(_state);
    let chf = Chf::start(limits(3000)).await;
    chf.got().answers = vec![(503, json!({})); 4];
    let net = Net::new(3, all_traffic()).await;
    net.uplink(OTHER, 4).await;
    net.until_counted(4000).await;
    chf.until("an Update", |g| g.taken().count() == 2).await;
    // And down again for an Update.
    chf.got().answers = vec![(500, json!({})); 2];
    net.uplink(OTHER, 4).await;
    chf.until("another one", |g| g.taken().count() == 3).await;
    net.until_counted(8000).await;
    net.release().await;
    chf.until("the Termination", Got::done).await;
    let got = chf.all();
    let sent: Vec<(&str, u16, u64, bool)> = (got.requests.iter())
        .map(|(o, b, s)| {
            let number = b["invocationSequenceNumber"].as_u64().unwrap();
            (o.as_str(), *s, number, b["retransmissionIndicator"] == true)
        })
        .collect();
    let want = [
        ("create", 503, 1, false),
        ("create", 503, 1, true),
        ("create", 503, 1, true),
        ("create", 503, 1, true),
        ("create", 201, 1, true),
        ("update", 200, 2, false),
        ("update", 500, 3, false),
        ("update", 500, 3, true),
        ("update", 200, 3, true),
        ("release", 204, 4, false),
    ];
    assert_eq!(sent, want);
    let same = |a: &Value, b: &Value| a["multipleUnitUsage"] == b["multipleUnitUsage"];
    assert!(
        same(&got.requests[6].1, &got.requests[8].1),
        "sent again as it was"
    );
    assert_eq!(got.octets(10), 8000);
    chf.stop().await;
}

/// No CHF answers at all: the establishment is as fast, and the release ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_does_not_wait_for_a_chf_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    // Takes the connection and says nothing.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = silent.local_addr().unwrap();
    let _known = chf::ForTest::configured(&format!("http://{at}"));
    let began = std::time::Instant::now();
    let net = Net::new(4, all_traffic()).await;
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    let seid = net.binding().usage.smf_seid;
    let mut other = net.binding();
    net.release().await;
    // The CHF has 30 s for each answer. Another session that ends meanwhile takes nothing away.
    usage_mon::age_ended_for_test(seid);
    other.usage.smf_seid += 1000;
    usage_mon::session_ends("other", &mut other);
    usage_mon::forget_charging(other.usage.smf_seid);
    assert!(usage_mon::ended_charging(seid, |_, _| ()).is_some());
    let gone = || usage_mon::ended_charging(seid, |_, _| ()).is_none();
    // After its longest time it is given up.
    let hours = i64::from(charging::settings().keep_hours);
    usage_mon::ended_charging(seid, |s, _| s.ended_at -= hours * 3_600_000);
    let lost = charging_session::lost_for_test();
    let deadline = std::time::Instant::now() + Duration::from_secs(40);
    while !gone() {
        assert!(std::time::Instant::now() < deadline, "it ends");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(charging_session::lost_for_test(), lost + 1);
    drop(silent);
    chf.stop().await;
}

/// Without a CHF nothing is counted for one, and the UPF gets no URR.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_chf_nothing_changes_2737() {
    alone!(_state);
    let net = Net::new(
        5,
        merged(
            all_traffic(),
            video(json!({ "chgId": "cv",
        "ratingGroup": 20, "offline": true })),
        ),
    )
    .await;
    let b = net.binding();
    assert!(b.usage.charging.is_none() && b.usage.urrs.is_empty());
    assert!(
        b.pcc_sdf.is_empty(),
        "no PDRs for the sake of charging: {:?}",
        b.pcc_sdf
    );
    // A CHF that comes later does not charge the sessions of before.
    let chf = Chf::start(limits(0)).await;
    let ambr = json!({ "sessRules": { "s": { "sessRuleId": "s",
        "authSessAmbr": { "uplink": "2 Mbps", "downlink": "2 Mbps" } } } });
    assert_eq!(net.notify(ambr).await, 204);
    assert!(net.binding().usage.charging.is_none());
    net.release().await;
    assert_eq!(chf.got().requests.len(), 0);
    chf.stop().await;
}

pub(super) async fn update(net: &Net, body: Value) {
    let request = SbiRequest::post("/").with_body(body.to_string(), "application/json");
    let answer = handle_sm_context_update(&net.reference, &request).await;
    assert!(answer.status < 300, "{}", answer.status);
}

pub(super) fn at_cell(cell: &str, tac: &str) -> Value {
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    json!({ "ueLocation": { "nrLocation": {
        "tai": { "plmnId": plmn, "tac": tac },
        "ncgi": { "plmnId": plmn, "nrCellId": cell },
    }}})
}

/// A deferred trigger closes a container with the conditions that were, which waits for the
/// next request; an immediate one sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_of_the_conditions_closes_a_container_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let net = Net::new(6, all_traffic()).await;
    let access = json!({ "ratType": "NR", "ueTimeZone": "+01:00" });
    update(&net, merged(at_cell("000000001", "000001"), access)).await;
    until("the conditions", || {
        let b = net.binding();
        let session = b.usage.charging.expect("charged");
        serde_json::to_string(&session.conditions)
            .unwrap()
            .contains("000000001")
    })
    .await;
    net.uplink(OTHER, 2).await;
    net.until_counted(2000).await;
    update(&net, at_cell("000000002", "000001")).await;
    let closed = || net.binding().usage.charging.unwrap().closed.len();
    until("a container", || closed() == 1).await;
    assert_eq!(chf.got().requests.len(), 1, "deferred");
    net.uplink(OTHER, 3).await;
    net.until_counted(5000).await;
    update(&net, json!({ "ueTimeZone": "+02:00" })).await;
    chf.until("the Update", |g| g.requests.len() == 2).await;
    let body = chf.got().requests[1].1.clone();
    assert_eq!(triggers(&body), ["UE_TIMEZONE_CHANGE"]);
    let of = |c: &Value| {
        let info = &c["pDUContainerInformation"];
        let cell = info["userLocationInformation"]["nrLocation"]["ncgi"]["nrCellId"].clone();
        let trigger = &c["triggers"][0];
        (
            c["totalVolume"].as_u64().unwrap(),
            cell.as_str().unwrap().to_string(),
            info["uetimeZone"].as_str().unwrap().to_string(),
            trigger["triggerType"].as_str().unwrap().to_string(),
            trigger["triggerCategory"].as_str().unwrap().to_string(),
        )
    };
    let closed: Vec<_> = containers(&body, 10).iter().map(of).collect();
    let row = |octets, cell: &str, trigger: &str, category: &str| {
        (
            octets,
            cell.to_string(),
            "+01:00".to_string(),
            trigger.to_string(),
            category.to_string(),
        )
    };
    assert_eq!(
        closed,
        [
            row(2000, "000000001", "USER_LOCATION_CHANGE", "DEFERRED_REPORT"),
            row(3000, "000000002", "UE_TIMEZONE_CHANGE", "IMMEDIATE_REPORT"),
        ]
    );
    let info = &body["pDUSessionChargingInformation"];
    assert_eq!(info["uetimeZone"], "+02:00", "the session as it is now");
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 5000);
    chf.stop().await;
}

/// #3860: the CHF gets the RAT type that the AMF gave. When it changes, the usage until then
/// is reported at once, with the RAT type that it was on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chf_hears_of_another_rat_type_3860() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let net = Net::new(9, all_traffic()).await;
    update(
        &net,
        merged(at_cell("000000001", "000001"), json!({ "ratType": "NR" })),
    )
    .await;
    until("the conditions", || {
        let session = net.binding().usage.charging.expect("charged");
        let conditions = serde_json::to_string(&session.conditions).unwrap();
        conditions.contains("000000001")
    })
    .await;
    net.uplink(OTHER, 2).await;
    net.until_counted(2000).await;
    update(&net, json!({ "ratType": "EUTRA" })).await;
    chf.until("the Update", |g| g.requests.len() == 2).await;
    let body = chf.got().requests[1].1.clone();
    assert_eq!(triggers(&body), ["RAT_CHANGE"]);
    let used = containers(&body, 10);
    assert_eq!(used[0]["totalVolume"], 2000);
    assert_eq!(used[0]["pDUContainerInformation"]["rATType"], "NR");
    let session = &body["pDUSessionChargingInformation"]["pduSessionInformation"];
    assert_eq!(session["ratType"], "EUTRA", "the session as it is now");
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// The number of changes is a limit, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_changes_are_limited_2737() {
    alone!(_state);
    let settings = charging::Settings {
        // The create has a cell, too.
        max_condition_changes: 3,
        ..limits(0)
    };
    let chf = Chf::start(settings).await;
    let net = Net::new(7, all_traffic()).await;
    let cell_is = |cell: &'static str| {
        let binding = net.binding();
        let session = binding.usage.charging.unwrap();
        serde_json::to_string(&session.conditions)
            .unwrap()
            .contains(cell)
    };
    for cell in ["000000001", "000000002", "000000003"] {
        assert_eq!(
            chf.got()
                .requests
                .iter()
                .filter(|r| r.0 == "update")
                .count(),
            0
        );
        update(&net, at_cell(cell, "000001")).await;
        until("the cell", || cell_is(cell)).await;
    }
    chf.until("the Update", |g| g.requests.len() == 2).await;
    let body = chf.got().requests[1].1.clone();
    assert_eq!(
        triggers(&body),
        ["MAX_NUMBER_OF_CHANGES_IN_CHARGING_CONDITIONS"]
    );
    // It is counted from the start again.
    until("the Update is taken", || {
        net.binding().usage.charging.unwrap().unanswered.is_none()
    })
    .await;
    update(&net, at_cell("000000004", "000001")).await;
    until("the cell", || cell_is("000000004")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(chf.got().requests.len(), 2);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// The triggers of the CHF take the place of the default ones: what it leaves out is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chf_says_which_triggers_it_wants_2737() {
    alone!(_state);
    let chf = Chf::start(limits(1_000_000)).await;
    let immediate = |name: &str, more: Value| {
        merged(
            json!({ "triggerType": name, "triggerCategory": "IMMEDIATE_REPORT" }),
            more,
        )
    };
    let wanted = json!({ "triggers": [
        immediate("USER_LOCATION_CHANGE", json!({})),
        immediate("VOLUME_LIMIT", json!({ "volumeLimit": 4000 })),
    ]});
    chf.got().answers = vec![(0, wanted)];
    let net = Net::new(8, all_traffic()).await;
    update(&net, json!({ "ueTimeZone": "+01:00" })).await;
    until("the limit at the UPF", || {
        let urrs = net.binding().usage.urrs;
        urrs.iter()
            .any(|u| u.thresholds.volume == Some((Some(4000), None, None)))
    })
    .await;
    // Not wanted any more.
    update(&net, json!({ "ueTimeZone": "+02:00" })).await;
    update(&net, at_cell("000000002", "000001")).await;
    chf.until("the Update", |g| g.requests.len() == 2).await;
    assert_eq!(triggers(&chf.got().requests[1].1), ["USER_LOCATION_CHANGE"]);
    chf.got().answers = vec![(
        0,
        json!({ "triggers": [
            immediate("TIME_LIMIT", json!({ "timeLimit": 1 })),
        ]}),
    )];
    net.uplink(OTHER, 5).await;
    chf.until("the volume limit", |g| g.requests.len() == 3)
        .await;
    assert_eq!(triggers(&chf.got().requests[2].1), ["VOLUME_LIMIT"]);
    net.until_counted(5000).await;
    chf.until("the time limit", |g| g.requests.len() == 4).await;
    assert_eq!(triggers(&chf.got().requests[3].1), ["TIME_LIMIT"]);
    until("no volume limit", || {
        let urrs = net.binding().usage.urrs;
        !urrs
            .iter()
            .any(|u| !u.ended && u.thresholds.volume.is_some())
    })
    .await;
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 5000);
    chf.stop().await;
}

/// The CHF refuses the session: the PDU session goes on without charging.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_session_goes_on_uncharged_2737() {
    alone!(_state);
    let chf = Chf::start(limits(3000)).await;
    chf.got().answers = vec![(403, json!({ "cause": "CHARGING_NOT_APPLICABLE" }))];
    let net = Net::new(9, all_traffic()).await;
    let counted = || net.binding().usage.charging_urrs().len();
    let seid = net.binding().usage.smf_seid;
    until("no URR for charging", || {
        chf.got().requests.len() == 1 && counted() == 0
    })
    .await;
    net.uplink(OTHER, 4).await;
    net.until_counted(4000).await;
    net.release().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(chf.got().operations(), [("create", 403)]);
    assert!(usage_mon::ended_charging(seid, |_, _| ()).is_none());
    chf.stop().await;
}

/// A CHF that lost the session gets it again, with the usage it did not take. One that does so
/// each time is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_the_chf_lost_is_opened_again_2737() {
    alone!(_state);
    let chf = Chf::start(limits(3000)).await;
    let net = Net::new(10, all_traffic()).await;
    chf.until("the Initial", |g| g.requests.len() == 1).await;
    chf.got().answers = vec![(404, json!({}))];
    net.uplink(OTHER, 4).await;
    chf.until("the Update", |g| g.taken().count() == 3).await;
    net.until_counted(4000).await;
    let want = [
        ("create", 201),
        ("update", 404),
        ("create", 201),
        ("update", 200),
    ];
    assert_eq!(chf.got().operations(), want);
    let numbers = |g: &Got| -> Vec<u64> {
        let all = g.requests.iter();
        all.map(|(_, b, _)| b["invocationSequenceNumber"].as_u64().unwrap())
            .collect()
    };
    assert_eq!(numbers(&chf.got()), [1, 2, 3, 4]);
    {
        let got = chf.got();
        let [lost, again] = [1, 3].map(|n: usize| containers(&got.requests[n].1, 10));
        assert_eq!(again[..lost.len()], lost[..], "the usage it lost");
    }

    let again = [(404, json!({})), (0, json!({}))];
    chf.got().answers = again.iter().cycle().take(20).cloned().collect();
    net.uplink(OTHER, 4).await;
    until("no more", || {
        net.binding().usage.charging.is_none_or(|s| s.over)
    })
    .await;
    let updates = chf
        .got()
        .requests
        .iter()
        .filter(|(o, _, s)| o == "update" && *s == 404)
        .count();
    assert_eq!(updates, 1 + 4);
    net.until_counted(8000).await;
    net.release().await;
    chf.stop().await;
}

/// A redirect to a CHF that the client does not know, and a token that is not taken, are no
/// refusal: the request is sent again, and not as one that may have been processed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_and_a_401_do_not_end_it_2737() {
    alone!(_state);
    let chf = Chf::start(limits(3000)).await;
    chf.got().answers = [307, 401, 308].map(|s| (s, json!({}))).to_vec();
    let net = Net::new(1, all_traffic()).await;
    chf.until("the Initial", |g| g.taken().count() == 1).await;
    chf.got().answers = [308, 401, 307].map(|s| (s, json!({}))).to_vec();
    net.uplink(OTHER, 4).await;
    chf.until("the Update", |g| g.taken().count() == 2).await;
    net.until_counted(4000).await;
    chf.got().answers = vec![(307, json!({})), (401, json!({}))];
    net.release().await;
    chf.until("the Termination", Got::done).await;
    let got = chf.all();
    assert_eq!((got.requests.len(), got.octets(10)), (11, 4000));
    let again = |(_, body, _): &(String, Value, u16)| body.get("retransmissionIndicator").is_some();
    assert!(!got.requests.iter().any(again));
    chf.stop().await;
}

/// A CHF that crashes: the NRF lists none. A session whose Initial it did not take goes on,
/// a new one begins, and both are charged when it is back. In all it is what the UE sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chf_that_crashed_is_waited_for_2737() {
    alone!(_state);
    let chf = Chf::start(limits(3000)).await;
    let listed = listed_at(&chf);
    chf.got().answers = vec![(503, json!({})); 1000];
    chf::configure(true, None);
    chf._known.lists(listed.clone());
    let mut net = Net::new(2, all_traffic()).await;
    chf.until("the Initial", |g| g.requests.len() > 1).await;
    chf._known.lists(Vec::new());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = std::mem::take(&mut chf.got().requests).len();
    assert!(before > 1);
    chf.got().answers.clear();
    net.uplink(OTHER, 4).await;
    net.until_counted(4000).await;
    let created = created_2315("imsi-001010000035798", 3).await;
    let second = reference_of_2315(&created);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let charged = |r: &str| lookup_policy_binding(r).unwrap().usage.charging.unwrap();
    for r in [&net.reference, &second] {
        assert!(!charged(r).over, "it waits");
    }
    assert_eq!(chf.got().requests.len(), 0, "nobody to ask");
    chf._known.lists(listed);
    chf.until("both", |g| {
        g.operations().iter().filter(|o| o.0 == "create").count() == 2
    })
    .await;
    let first = std::mem::replace(&mut net.reference, second);
    let released = release_context(&first, Release::ByNetwork).await;
    assert_eq!(released.status, 204);
    chf.until("the first ends", Got::done).await;
    assert_eq!(chf.got().octets(10), 4000);
    settle_sm_policy_deletes_for_test().await;
    net.forget_deletes();
    net.release().await;
    chf.until("the second ends", |g| {
        g.operations().iter().filter(|o| o.0 == "release").count() == 2
    })
    .await;
    chf.stop().await;
}

/// The profile of `chf` at the NRF.
fn listed_at(chf: &Chf) -> Vec<Value> {
    let chf::Chf::At(root) = chf::find(&wanted_by("imsi-001010000027371"), None).unwrap() else {
        panic!("it has an address")
    };
    assert!(chf.got().requests.is_empty());
    let port: u16 = root.rsplit(':').next().unwrap().parse().unwrap();
    vec![json!({
        "nfInstanceId": "a", "nfType": "CHF", "nfStatus": "REGISTERED",
        "nfServices": [{
            "serviceName": "nchf-convergedcharging", "scheme": "http",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    })]
}

/// A session that begins and never gets a CHF is lost with what it has counted, which is
/// told, when there never was one. A restored one waits, unless charging is turned off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_without_a_chf_is_counted_as_lost_2737() {
    alone!(_state);
    for restored in [false, true] {
        let chf = Chf::start(limits(0)).await;
        chf::configure(true, None);
        let _known = chf::ForTest::listed(None);
        let lost = charging_session::lost_for_test();
        let net = Net::new(4, all_traffic()).await;
        net.uplink(OTHER, 2).await;
        net.until_counted(2000).await;
        let is_over = || net.binding().usage.charging.is_none_or(|s| s.over);
        assert!(!is_over(), "the NRF has not answered yet");
        if restored {
            let first = charging_session::task_for_test(net.binding().usage.smf_seid);
            charging_session::restored();
            until("one task", || first.upgrade().is_none()).await;
        }
        // One for others only.
        let others = json!({ "sNssais": [{ "sst": 9 }] });
        let others = merged(listed_for_others(), others);
        _known.lists(vec![others]);
        if restored {
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(!is_over(), "it waits");
            chf::configure(false, None);
        }
        until("it is over", is_over).await;
        assert_eq!(charging_session::lost_for_test(), lost + 1);
        net.release().await;
        assert_eq!(chf.got().requests.len(), 0);
        chf.stop().await;
    }
}

fn listed_for_others() -> Value {
    json!({
        "nfInstanceId": "b", "nfType": "CHF", "nfStatus": "REGISTERED",
        "nfServices": [{
            "serviceName": "nchf-convergedcharging", "scheme": "http",
            "ipEndPoints": [{ "ipv4Address": "192.0.2.7", "port": 80 }],
        }],
    })
}

/// The path and answer of a notification of the CHF.
pub(super) async fn notified(uri: &str, body: Value) -> u16 {
    let path = &uri[uri.find("/nsmf-callback").expect("a callback URI")..];
    let request = SbiRequest::post(path).with_body(body.to_string(), "application/json");
    smf_sbi_request_handler(request).await.status
}

/// The CHF asks for a report, and ends the charging session. Only with the session's token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chf_asks_for_a_report_and_ends_the_session_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let net = Net::new(11, all_traffic()).await;
    chf.until("the Initial", |g| g.requests.len() == 1).await;
    let uri = chf.got().requests[0].1["notifyUri"]
        .as_str()
        .unwrap()
        .to_string();
    net.uplink(OTHER, 2).await;
    net.until_counted(2000).await;
    // With OAuth2 a CHF may send it without a token of the NRF, and no other NF.
    let path = &uri[uri.find("/nsmf-callback").unwrap()..];
    for (nf_type, admitted) in [("CHF", true), ("PCF", false)] {
        let peer = nextgcore_sbi::callback_auth::VerifiedPeer {
            nf_instance_id: "4e3c1518-0000-4000-8000-000000002737".to_string(),
            nf_types: [nf_type.to_string()].into(),
        };
        let exemptions = oauth2_callback_exemptions();
        let peer = Some(&peer);
        let admits = nextgcore_sbi::callback_auth::admits_without_bearer_from;
        assert_eq!(
            admits(&exemptions, "POST", path, peer).await,
            admitted,
            "{nf_type}"
        );
    }
    let report = json!({ "notificationType": "REAUTHORIZATION" });
    assert_eq!(notified(&format!("{uri}x"), report.clone()).await, 404);
    assert_eq!(notified(&uri, json!({})).await, 400);
    assert_eq!(notified(&uri, report).await, 204);
    chf.until("the Update", |g| g.requests.len() == 2).await;
    assert_eq!(
        triggers(&chf.got().requests[1].1),
        ["FORCED_REAUTHORISATION"]
    );
    net.uplink(OTHER, 3).await;
    net.until_counted(5000).await;
    assert_eq!(
        notified(&uri, json!({ "notificationType": "ABORT_CHARGING" })).await,
        204
    );
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 5000);
    // The PDU session goes on, and nothing more is charged.
    until("no URR for charging", || {
        net.binding().usage.charging_urrs().is_empty()
    })
    .await;
    net.uplink(OTHER, 1).await;
    net.until_counted(6000).await;
    net.release().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(chf.got().requests.len(), 3);
    chf.stop().await;
}

/// After a restart the request without an answer goes out as it was, then the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_charging_session_survives_a_restart_2737() {
    alone!(_state);
    let chf = Chf::start(limits(3000)).await;
    let net = Net::new(12, all_traffic()).await;
    chf.until("the Initial", |g| g.requests.len() == 1).await;
    chf.got().answers = vec![(503, json!({})); 1000];
    net.uplink(OTHER, 4).await;
    chf.until("a refused Update", |g| g.requests.len() > 2)
        .await;
    net.until_counted(4000).await;
    let stored = serde_json::to_value(net.binding()).unwrap();
    // The SMF stops: its task finds no session. Then it starts with the state file.
    let put = |b: Option<context::PolicyBinding>| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        match b {
            Some(b) => bindings.insert(net.reference.clone(), b),
            None => bindings.remove(&net.reference),
        };
    };
    put(None);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before = {
        let mut got = chf.got();
        got.answers.clear();
        got.requests.len()
    };
    let restored: context::PolicyBinding = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(serde_json::to_value(&restored).unwrap(), stored);
    // The SMF stopped before it knew what came of the request.
    let mut on_its_way = stored.clone();
    let request = &mut on_its_way["usage"]["charging"]["unanswered"];
    assert_eq!(request["sent"], true);
    request["sent"] = false.into();
    let restored: context::PolicyBinding = serde_json::from_value(on_its_way).unwrap();
    put(Some(restored));
    charging_session::restored();
    chf.until("the Update", |g| g.taken().count() == 2).await;
    {
        let got = chf.got();
        let (operation, body, _) = &got.requests[before];
        assert_eq!(
            (operation.as_str(), &body["invocationSequenceNumber"]),
            ("update", &json!(2))
        );
        assert_eq!(body["retransmissionIndicator"], true);
        assert_eq!(
            body["multipleUnitUsage"],
            got.requests[1].1["multipleUnitUsage"]
        );
    }
    net.uplink(OTHER, 1).await;
    net.until_counted(5000).await;
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 5000);
    chf.stop().await;

    // A state file of before has none of it.
    let mut older = stored;
    let usage = older["usage"].as_object_mut().unwrap();
    usage.remove("charging");
    let older: context::PolicyBinding = serde_json::from_value(older).unwrap();
    assert!(older.usage.charging.is_none() && !older.usage.ended);
}

/// The first charged rule that comes later opens the charging session; what a PCC rule without
/// a charging decision carries has the default rating group, if there is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_that_comes_later_begins_it_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let mut uncharged = all_traffic();
    uncharged["pccRules"]["all"]
        .as_object_mut()
        .unwrap()
        .remove("refChgData");
    let net = Net::new(13, uncharged).await;
    net.uplink(OTHER, 1).await;
    net.until_counted(1000).await;
    assert!(net.binding().usage.charging.is_none(), "nothing is charged");
    let decision = json!({ "chgId": "cv", "ratingGroup": 20 });
    assert_eq!(net.notify(video(decision)).await, 204);
    chf.until("the Initial", |g| g.requests.len() == 1).await;
    net.uplink(OTHER, 2).await;
    net.uplink(VIDEO, 3).await;
    net.until_counted(6000).await;
    net.release().await;
    chf.until("the Termination", Got::done).await;
    let got = chf.all();
    assert_eq!((got.octets(20), got.taken().count()), (3000, 2));
    let release = &got.requests[1].1;
    assert_eq!(release["multipleUnitUsage"].as_array().unwrap().len(), 1);

    let settings = charging::Settings {
        default_rating_group: Some(99),
        ..limits(0)
    };
    charging::configure(settings.clone());
    chf.stop().await;
    let chf = Chf::start(settings).await;
    let mut uncharged = all_traffic();
    uncharged["pccRules"]["all"]
        .as_object_mut()
        .unwrap()
        .remove("refChgData");
    let net = Net::new(14, uncharged).await;
    net.uplink(OTHER, 2).await;
    net.until_counted(2000).await;
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(99), 2000);
    chf.stop().await;
}

/// A report of the UPF that comes twice counts once, and the usage of limits of the PCF and of
/// charging do not mix.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_limits_of_the_pcf_and_charging_do_not_mix_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let limit = json!({
        "sessRules": { "s": { "sessRuleId": "s", "refUmData": "month" } },
        "umDecs": { "month": { "umId": "month", "volumeThreshold": 100_000 } },
        "policyCtrlReqTriggers": ["US_RE"],
    });
    let net = Net::new(15, merged(all_traffic(), limit)).await;
    let b = net.binding();
    let of = |charged: bool| {
        let mut urrs = b.usage.urrs.iter();
        urrs.find(|u| u.charged.is_some() == charged).unwrap().id
    };
    let (charged, limited) = (of(true), of(false));
    assert_eq!(
        net.urrs_for(OTHER).len(),
        3,
        "the session's, and one of each"
    );
    net.uplink(OTHER, 2).await;
    net.until_counted(2000).await;
    let seid = b.usage.smf_seid;
    for (urr, octets) in [(charged, 300), (charged, 300), (limited, 70), (limited, 70)] {
        usage_mon::on_session_report(seid, &usage_report(urr, Some(900), octets));
    }
    // What the UPF reported may have gone to the PCF before the end.
    let pcf = net.pcf_state();
    let last = net.release().await;
    let before = pcf.lock().unwrap().octets("month");
    assert_eq!(before + octets_of(&last, "month"), 2070, "{last}");
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 2300);
    chf.stop().await;
}

/// A new Session-AMBR is an immediate trigger, a new QoS of a rule a deferred one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_ambr_is_reported_at_once_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let net = Net::new(1, all_traffic()).await;
    chf.until("the Initial", |g| g.requests.len() == 1).await;
    net.uplink(OTHER, 2).await;
    net.until_counted(2000).await;
    let qos = json!({ "qosDecs": { "q": {
        "qosId": "q", "5qi": 7, "defQosFlowIndication": true,
    }}});
    assert_eq!(net.notify(qos).await, 204);
    let closed = || net.binding().usage.charging.unwrap().closed.len();
    until("a container", || closed() == 1).await;
    assert_eq!(chf.got().requests.len(), 1, "deferred");
    net.uplink(OTHER, 1).await;
    net.until_counted(3000).await;
    let ambr = json!({ "sessRules": { "s": { "sessRuleId": "s",
        "authSessAmbr": { "uplink": "2 Mbps", "downlink": "3 Mbps" } } } });
    assert_eq!(net.notify(ambr).await, 204);
    chf.until("the Update", |g| g.requests.len() == 2).await;
    let body = chf.got().requests[1].1.clone();
    assert_eq!(triggers(&body), ["SESSION_AMBR_CHANGE"]);
    let of = |c: &Value| {
        (
            triggers(c)[0].to_string(),
            c["totalVolume"].as_u64().unwrap(),
        )
    };
    let closed: Vec<_> = containers(&body, 10).iter().map(of).collect();
    let want = [("QOS_CHANGE", 2000), ("SESSION_AMBR_CHANGE", 1000)];
    assert_eq!(closed, want.map(|(t, n)| (t.to_string(), n)));
    let session = &body["pDUSessionChargingInformation"]["pduSessionInformation"];
    assert_eq!(session["authorizedSessionAMBR"]["downlink"], "3 Mbps");
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// Whom and what the CHF hears of: the GPSI and an IPv6 prefix; for a UE without a SUPI its PEI,
/// marked as not authenticated and never as the subscriber.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_user_and_the_addresses_are_told_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let net = Net::new(2, all_traffic()).await;
    let mut b = net.binding();
    b.gpsi = Some("msisdn-15550100".into());
    b.ue_ipv6 = Some("2001:db8:1::".parse().unwrap());
    let info = charging_session::information(&b, 7, 0);
    assert_eq!(
        info["userInformation"],
        json!({ "servedGPSI": "msisdn-15550100" })
    );
    let address = &info["pduSessionInformation"]["pduAddress"];
    assert_eq!(address["pduIPv6AddresswithPrefix"], "2001:db8:1::");
    assert_eq!(address["pduAddressprefixlength"], 64);
    b.supi = "imei-004401200000009".into();
    let info = charging_session::information(&b, 7, 0);
    let user = &info["userInformation"];
    assert_eq!(user["servedPEI"], "imei-004401200000009");
    assert_eq!(user["unauthenticatedFlag"], true);
    let ctx = serde_json::to_value(charging_session::ForWhom::of(&b)).unwrap();
    assert!(ctx["supi"].is_null(), "a PEI is no subscriber");
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// `enabled: false` turns charging off, also with a CHF that is configured, that the PCF names,
/// and that the NRF lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn charging_is_turned_off_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let uri = chf::find(&wanted_by("imsi-001010000027370"), None);
    let Ok(chf::Chf::At(uri)) = uri else {
        panic!("{uri:?}")
    };
    let off = |chf: Option<String>| charging::Settings {
        enabled: false,
        chf,
        ..limits(0)
    };
    charging::configure(off(None));
    assert!(chf::watch().is_none(), "the NRF is not asked");
    charging::configure(off(Some(uri.clone())));
    let named = json!({ "chargingInfo": { "primaryChfAddress": uri } });
    let net = Net::new(6, merged(all_traffic(), named)).await;
    let b = net.binding();
    assert!(b.usage.charging.is_none() && b.usage.urrs.is_empty());
    net.release().await;
    assert_eq!(chf.got().requests.len(), 0);
    chf.stop().await;
}

/// The last counters of the UPF are in the Termination, whoever ends the session: the PCF, or
/// the AMF, whose release the one for the UDM is, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_ends_it_the_last_usage_comes_2737() {
    alone!(_state);
    for by_pcf in [true, false] {
        let chf = Chf::start(limits(0)).await;
        let net = Net::new(13, all_traffic()).await;
        chf.until("the Initial", |g| g.requests.len() == 1).await;
        net.uplink(OTHER, 3).await;
        net.until_counted(3000).await;
        let r = net.reference.clone();
        let answer = match by_pcf {
            true => {
                let body = json!({ "resourceUri": "http://pcf/x", "cause": "UNSPECIFIED" });
                let request = SbiRequest::post("/").with_json_body(&body).unwrap();
                handle_sm_policy_terminate(&r, &request)
            }
            false => release_for_amf(&r, None),
        };
        assert_eq!(answer.status, 204);
        // The deletion at the UPF is under way before the UE answers. The end of the SM policy
        // association comes first, so the usage alone does not tell.
        until("the user plane is released", || {
            lookup_upf_seid(&r).is_none()
                && lookup_policy_binding(&r).is_none_or(|b| b.usage.live().next().is_none())
        })
        .await;
        abandon_gsm_procedure_for_test(&r).await;
        chf.until("the Termination", Got::done).await;
        assert_eq!(chf.got().octets(10), 3000, "by the PCF: {by_pcf}");
        settle_sm_policy_deletes_for_test().await;
        net.stop().await;
        chf.stop().await;
    }
}

/// A UPF that is lost gives no last counters. The Termination has what was known.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_upf_does_not_keep_the_session_open_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let net = Net::new(14, all_traffic()).await;
    chf.until("the Initial", |g| g.requests.len() == 1).await;
    net.uplink(OTHER, 3).await;
    net.until_counted(3000).await;
    // The CHF has these; the next ones are at the UPF only.
    let uri = chf.got().requests[0].1["notifyUri"].clone();
    let ask = json!({ "notificationType": "REAUTHORIZATION" });
    assert_eq!(notified(uri.as_str().unwrap(), ask).await, 204);
    chf.until("the Update", |g| g.octets(10) == 3000).await;
    net.uplink(OTHER, 1).await;
    net.until_counted(4000).await;
    let r = net.reference.clone();
    let upf = pfcp_path::global_client().expect("the UPF");
    let lost = charging_session::lost_for_test();
    upf.teardown_association("a test").await;
    abandon_gsm_procedure_for_test(&r).await;
    assert!(lookup_policy_binding(&r).is_none());
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while !chf.got().done() {
        assert!(std::time::Instant::now() < deadline, "the Termination");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let got = chf.all();
    let (_, last, _) = got.requests.last().unwrap();
    assert_eq!((triggers(last), got.octets(10)), (vec!["FINAL"], 3000));
    assert_eq!(charging_session::lost_for_test(), lost + 1);
    settle_sm_policy_deletes_for_test().await;
    net.stop().await;
    chf.stop().await;
}

/// The URR IDs of charging are those of no other use: 1 is the session's, 2 that of the MAC
/// addresses. So it is for a session of an earlier SMF, whose state has no last ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_urr_ids_do_not_collide_2737() {
    alone!(_state);
    let chf = Chf::start(limits(5000)).await;
    let net = Net::new(15, all_traffic()).await;
    let used = |b: &context::PolicyBinding| -> Vec<u32> { b.usage.live().map(|u| u.id).collect() };
    assert_eq!(used(&net.binding()), [0x101, 0x102]);
    let mut older = serde_json::to_value(net.binding()).unwrap();
    older.as_object_mut().unwrap().remove("usage");
    let mut older: context::PolicyBinding = serde_json::from_value(older).unwrap();
    assert_eq!(older.usage.last_urr_id, 0);
    older.usage.charging = net.binding().usage.charging;
    let ids = usage_mon::planned_ids_for_test(&older);
    assert_eq!(ids, [0x101, 0x102]);
    // What an SMF without charging reads: each URR has the members it knows.
    let stored = serde_json::to_value(net.binding().usage).unwrap();
    for urr in stored["urrs"].as_array().unwrap() {
        assert_eq!(urr["umId"], "", "a limit that no decision has: {urr}");
        assert!(urr["id"].is_u64() && urr["ended"].is_boolean() && urr["reports"].is_array());
        assert!(urr["thresholds"].is_object());
    }
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// `smf.charging` is read; an address that is none, and a name that is not known, stop the start.
#[test]
fn the_settings_are_checked_2737() {
    let dir = std::env::temp_dir().join(format!("smfd-2737-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let load = |charging: &str| {
        let path = dir.join("smf.yaml");
        std::fs::write(&path, format!("smf:\n  charging: {charging}\n")).unwrap();
        load_config(path.to_str().unwrap())
    };
    let given =
        load("{ chf: 'https://chf.example:8443', volume_limit_bytes: 5, default_rating_group: 9 }");
    let given = given.unwrap().charging;
    assert_eq!(given.chf.as_deref(), Some("https://chf.example:8443"));
    assert_eq!(
        (given.volume_limit_bytes, given.default_rating_group),
        (5, Some(9))
    );
    assert_eq!(
        (given.time_limit_seconds, given.max_condition_changes),
        (1800, 20)
    );
    assert!(given.enabled);
    assert!(!load("{ enabled: false }").unwrap().charging.enabled);
    assert_eq!(load("{}").unwrap().charging, charging::Settings::default());
    let error = load("{ chf: 'ftp://chf.example' }")
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("smf.charging.chf"), "{error}");
    assert!(load("{ volume_limit: 5 }").is_err());
    use charging::FailureHandling::*;
    assert_eq!(given.failure_handling, Continue);
    for (name, handling) in [
        ("terminate", Terminate),
        ("continue", Continue),
        ("retry_and_terminate", RetryAndTerminate),
    ] {
        let given = load(&format!("{{ failure_handling: {name}, attempts: 2 }}"))
            .unwrap()
            .charging;
        assert_eq!((given.failure_handling, given.attempts), (handling, 2));
    }
    let given = load("{ without_quota: pass, quota_holding_seconds: 60 }").unwrap();
    let given = given.charging;
    assert_eq!(given.without_quota, charging::WithoutQuota::Pass);
    assert_eq!(given.quota_holding_seconds, 60);
    let given = load("{ without_quota: stop }").unwrap().charging;
    assert_eq!(given, charging::Settings::default());
    for wrong in [
        "without_quota: redirect",
        "quota_holding_seconds: -1",
        "failure_handling: retry",
        "attempts: 0",
        "keep_sessions: 0",
        "keep_hours: 0",
    ] {
        assert!(load(&format!("{{ {wrong} }}")).is_err(), "{wrong}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

fn wanted_by(supi: &str) -> chf::Session {
    chf::Session {
        supi: Some(supi.into()),
        sst: 1,
        ..Default::default()
    }
}

/// The CHF that the NRF lists. What it said holds while it does not answer; once it lists none,
/// that one is down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nrf_lists_the_chf_2737() {
    alone!(_state);
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let listed = json!([{
        "nfInstanceId": "a", "nfType": "CHF", "nfStatus": "REGISTERED",
        "nfServices": [{
            "serviceName": "nchf-convergedcharging", "scheme": "http",
            "ipEndPoints": [{ "ipv4Address": "192.0.2.7", "port": 8080 }],
        }],
    }]);
    let says = Arc::new(Mutex::new((200, json!({ "nfInstances": listed }))));
    let asked = Arc::new(Mutex::new(Vec::<SbiRequest>::new()));
    let (answer, sink) = (says.clone(), asked.clone());
    let (nrf, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |r: SbiRequest| {
        sink.lock().unwrap().push(r);
        let (status, body) = answer.lock().unwrap().clone();
        let response = SbiResponse::with_status(status);
        std::future::ready(response.with_body(body.to_string(), "application/json"))
    })
    .await;
    let uri = format!("http://127.0.0.1:{}", at.port());
    global_context().set_nrf_uri(uri).await;
    let _known = chf::ForTest::listed(None);
    let session = wanted_by("imsi-001010000027379");
    let there = Ok(chf::Chf::At("http://192.0.2.7:8080".into()));
    chf::look().await;
    assert_eq!(chf::find(&session, None), there);
    {
        let asked = asked.lock().unwrap();
        let param = |name: &str| asked[0].http.get_param(name).cloned();
        assert_eq!(param("target-nf-type").as_deref(), Some("CHF"));
        assert_eq!(param("requester-nf-type").as_deref(), Some("SMF"));
        let services = param("service-names");
        assert_eq!(services.as_deref(), Some("nchf-convergedcharging"));
    }
    *says.lock().unwrap() = (500, json!({ "nfInstances": [] }));
    chf::look().await;
    assert_eq!(chf::find(&session, None), there, "it does not answer");
    *says.lock().unwrap() = (200, json!({ "nfInstances": [] }));
    chf::look().await;
    assert_eq!(chf::find(&session, None), Err(chf::NoChf::Down));
    global_context().clear_nrf_uri().await;
    nrf.stop().await.ok();
}

/// With delegated discovery the SCP finds the CHF. What follows goes to the one that has the
/// charging session; without one there is no charging for a while. The setting is read once in a
/// process, so [`in_a_process_of_its_own_2737`] runs alone in one. The SCP is here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scp_finds_the_chf_2737() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    const CHF: &str = "http://chf-a.invalid:81";
    let seen: Arc<Mutex<Vec<SbiRequest>>> = Default::default();
    let sink = seen.clone();
    let answer = |request: &SbiRequest| {
        let body = request.http.content.as_deref().unwrap_or_default();
        if body.contains("nobody") {
            return SbiResponse::with_status(400)
                .with_body(
                    r#"{"cause":"NF_DISCOVERY_FAILURE"}"#,
                    "application/problem+json",
                )
                .with_header("Server", "SCP-scp1.5gc.local");
        }
        let status = if request.header.uri.ends_with("/update") {
            200
        } else {
            201
        };
        SbiResponse::with_status(status)
            .with_header("Location", "/nchf-convergedcharging/v3/chargingdata/5")
            .with_header("3gpp-Sbi-Target-apiRoot", CHF)
            .with_body("{}", "application/json")
    };
    let (scp, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |r: SbiRequest| {
        let response = answer(&r);
        sink.lock().unwrap().push(r);
        std::future::ready(response)
    })
    .await;
    let run = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().expect("this program"))
            .args([
                "--exact",
                "tests::charged_sessions::in_a_process_of_its_own_2737",
            ])
            .args(["--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .env(
                "NEXTGCORE_SBI_SCP",
                format!("http://127.0.0.1:{}", at.port()),
            )
            .env("NEXTGCORE_SBI_SCP_DISCOVERY", "scp")
            .output()
            .expect("it runs")
    });
    let run = run.await.unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success() && out.contains("1 passed"),
        "{out}{err}"
    );
    scp.stop().await.ok();
    let seen = seen.lock().unwrap();
    let header = |n: usize, name: &str| seen[n].http.get_header(name).cloned();
    assert_eq!(seen.len(), 5);
    let kind = "3gpp-Sbi-Discovery-target-nf-type";
    assert_eq!(header(0, kind).as_deref(), Some("CHF"));
    let supi = header(0, "3gpp-Sbi-Discovery-supi");
    assert_eq!(supi.as_deref(), Some("imsi-001010000027378"));
    let gpsi = header(0, "3gpp-Sbi-Discovery-gpsi");
    assert_eq!(gpsi.as_deref(), Some("msisdn-14155550178"));
    assert_eq!(header(2, "3gpp-Sbi-Target-apiRoot").as_deref(), Some(CHF));
    assert_eq!(header(2, kind), None);
    assert!(seen[3].header.uri.ends_with("/chargingdata/5/update"));
    assert_eq!(header(3, kind).as_deref(), Some("CHF"));
    assert_eq!(header(3, "3gpp-Sbi-Target-apiRoot"), None);
}

/// The CHFs `all` at the NRF, the first one with the best priority.
fn at_the_nrf(all: &[&Chf]) -> Vec<Value> {
    let profile = |(n, chf): (usize, &&Chf)| {
        let port: u16 = chf.uri.rsplit(':').next().unwrap().parse().unwrap();
        json!({
            "nfInstanceId": format!("chf-{n}"), "nfType": "CHF", "nfStatus": "REGISTERED",
            "priority": n,
            "nfServices": [{
                "serviceName": "nchf-convergedcharging", "scheme": "http",
                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
            }],
        })
    };
    all.iter().enumerate().map(profile).collect()
}

fn failing(status: u16) -> Vec<(u16, Value)> {
    vec![(status, json!({})); 1000]
}

/// Two CHFs. The first one takes the Initial with `says`, and then answers nothing but 503.
async fn first_fails(psi: u8, settings: charging::Settings, says: Value) -> (Chf, Chf, Net) {
    let first = Chf::start(settings.clone()).await;
    let second = Chf::start(settings).await;
    chf::configure(true, None);
    second._known.lists(at_the_nrf(&[&first, &second]));
    first.got().answers = vec![(0, says)];
    let net = Net::new(psi, all_traffic()).await;
    let has_begun = |chf: &Chf| chf.got().taken().count() > 0;
    until("the Initial", || has_begun(&first) || has_begun(&second)).await;
    let of = |chf: &Chf| format!("{:?}", chf.got().operations());
    let got = (of(&first), of(&second));
    let want = format!("{:?}", [("create", 201)]);
    assert_eq!(got, (want, "[]".into()), "the first one opens it, once");
    first.got().answers = failing(503);
    (first, second, net)
}

fn released(net: &Net) -> bool {
    lookup_policy_binding(&net.reference).is_none_or(|b| b.release_command.is_some())
}

const FAILOVER: &str = "FAILOVER_SUPPORTED";

/// The CHF supports a failover: after the attempts another one goes on with the session, at the
/// same resource, with the request as it was. The PDU session does not notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_chf_goes_on_with_the_session_2737() {
    alone!(_state);
    let says = json!({ "sessionFailover": FAILOVER });
    let (first, second, net) = first_fails(4, limits(3000), says).await;
    let id = net.binding().usage.charging.unwrap().charging_id;
    second.got().resources.insert(id.into(), 1);
    net.uplink(OTHER, 4).await;
    second.until("the Update", |g| g.taken().count() == 1).await;
    net.until_counted(4000).await;
    until("it is there", || {
        let session = net.binding().usage.charging.unwrap();
        session.resource.unwrap().starts_with(&second.uri) && session.unanswered.is_none()
    })
    .await;
    let sent = first.got().requests.len();
    assert_eq!(sent, 1 + charging::settings().attempts as usize);
    let (operation, moved, _) = second.got().requests[0].clone();
    assert_eq!(operation, "update");
    assert_eq!(moved["retransmissionIndicator"], true);
    assert_eq!(moved["invocationSequenceNumber"], 2);
    let same = |name: &str| first.got().requests[1].1[name] == moved[name];
    assert!(same("multipleUnitUsage") && same("notifyUri"));
    net.uplink(OTHER, 4).await;
    net.until_counted(8000).await;
    assert!(!released(&net));
    net.release().await;
    second.until("the Termination", Got::done).await;
    assert_eq!(second.got().octets(10), 8000);
    assert_eq!(first.got().requests.len(), sent, "nothing more");
    first.stop().await;
    second.stop().await;
}

/// The other CHF does not know the session: it is opened there, with the same usage. The same
/// for a Termination, of which a 404 there does not say that it was taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_chf_opens_the_session_2737() {
    alone!(_state);
    for ended in [false, true] {
        let says = json!({ "sessionFailover": FAILOVER });
        let volume = if ended { 0 } else { 3000 };
        let (first, second, net) = first_fails(5, limits(volume), says).await;
        let id = net.binding().usage.charging.unwrap().charging_id;
        second.got().resources.insert(id.into(), 1);
        second.got().answers = vec![(404, json!({}))];
        net.uplink(OTHER, 4).await;
        net.until_counted(4000).await;
        if !ended {
            second.until("the Update", |g| g.taken().count() == 2).await;
        }
        net.release().await;
        second.until("the Termination", Got::done).await;
        let got = second.all();
        let operation = if ended { "release" } else { "update" };
        assert_eq!(got.operations()[..2], [(operation, 404), ("create", 201)]);
        let at_first = first.all();
        let created = at_first
            .operations()
            .iter()
            .filter(|o| o.0 == "create")
            .count();
        assert_eq!(created, 1, "it is not asked again");
        assert_eq!(got.octets(10), 4000);
        first.stop().await;
        second.stop().await;
    }
}

/// A CHF that does not say that it supports a failover keeps the session. When it is back it gets
/// all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_failover_the_chf_is_waited_for_2737() {
    alone!(_state);
    let (first, second, net) = first_fails(6, limits(3000), json!({})).await;
    net.uplink(OTHER, 4).await;
    net.until_counted(4000).await;
    first.until("more attempts", |g| g.requests.len() > 6).await;
    assert!(second.got().requests.is_empty() && !released(&net));
    first.got().answers.clear();
    first.until("the Update", |g| g.taken().count() == 2).await;
    net.release().await;
    first.until("the Termination", Got::done).await;
    assert_eq!(first.got().octets(10), 4000);
    first.stop().await;
    second.stop().await;
}

/// `failure_handling` ends the PDU session of which no CHF takes the usage, `retry_and_terminate`
/// once the other CHF does not either. What the CHF says comes first. The usage is not lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_failure_handling_ends_the_session_2737() {
    alone!(_state);
    use charging::FailureHandling::{self, *};
    let answer = |handling: &str| json!({ "sessionFailover": FAILOVER, "invocationResult": { "failureHandling": handling } });
    let failover = json!({ "sessionFailover": FAILOVER });
    let cases: [(FailureHandling, Value, bool, usize); 5] = [
        (Terminate, failover.clone(), true, 0),
        (RetryAndTerminate, failover.clone(), true, 2),
        (Continue, answer("TERMINATE"), true, 0),
        (Terminate, answer("CONTINUE"), false, 2),
        (Continue, failover, false, 2),
    ];
    for (n, (handling, says, ends, at_second)) in cases.into_iter().enumerate() {
        let settings = charging::Settings {
            failure_handling: handling,
            attempts: 2,
            ..limits(3000)
        };
        let (first, second, net) = first_fails(7, settings, says).await;
        let id = net.binding().usage.charging.unwrap().charging_id;
        second.got().resources.insert(id.into(), 1);
        second.got().answers = failing(503);
        net.uplink(OTHER, 4).await;
        first.until("the attempts", |g| g.requests.len() >= 3).await;
        if ends {
            until("it is released", || released(&net)).await;
            let sent = second.got().requests.len();
            assert!(
                sent >= at_second && (sent == 0) == (at_second == 0),
                "case {n}: {sent}"
            );
        } else {
            first
                .until("a second round", |g| g.requests.len() > 5)
                .await;
            assert!(!released(&net), "case {n}");
            assert!(second.got().requests.len() >= at_second, "case {n}");
            let response = release_context(&net.reference, Release::ByNetwork).await;
            assert_eq!(response.status, 204);
        }
        first.got().answers.clear();
        second.got().answers.clear();
        until("the Termination", || {
            first.got().done() || second.got().done()
        })
        .await;
        let octets = first.got().octets(10) + second.got().octets(10);
        assert_eq!(octets, 4000, "case {n}");
        settle_sm_policy_deletes_for_test().await;
        net.stop().await;
        first.stop().await;
        second.stop().await;
    }
}

/// Each of the other CHFs is tried once before the PDU session is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_other_chf_is_tried_2737() {
    alone!(_state);
    let settings = charging::Settings {
        failure_handling: charging::FailureHandling::RetryAndTerminate,
        attempts: 2,
        ..limits(3000)
    };
    let says = json!({ "sessionFailover": FAILOVER });
    let third = Chf::start(settings.clone()).await;
    let (first, second, net) = first_fails(13, settings, says).await;
    third._known.lists(at_the_nrf(&[&first, &second, &third]));
    let id = net.binding().usage.charging.unwrap().charging_id;
    for chf in [&second, &third] {
        chf.got().resources.insert(id.into(), 1);
        chf.got().answers = failing(503);
    }
    net.uplink(OTHER, 4).await;
    until("it is released", || released(&net)).await;
    let sent = [&first, &second, &third].map(|chf| chf.got().requests.len());
    // The last usage goes on trying.
    assert!(sent.iter().all(|n| *n >= 2), "{sent:?}");
    settle_sm_policy_deletes_for_test().await;
    net.stop().await;
    for chf in [first, second, third] {
        chf.stop().await;
    }
}

/// That no CHF is listed any more is no answer either. That the NRF has not said anything yet
/// ends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chf_that_is_gone_ends_the_session_2737() {
    alone!(_state);
    let settings = charging::Settings {
        failure_handling: charging::FailureHandling::Terminate,
        attempts: 2,
        ..limits(0)
    };
    let chf = Chf::start(settings).await;
    chf::configure(true, None);
    let _known = chf::ForTest::listed(None);
    let net = Net::new(11, all_traffic()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!released(&net), "the NRF has not answered");
    let there = at_the_nrf(&[&chf]);
    chf.got().answers = vec![(503, json!({})); 1];
    chf._known.lists(there.clone());
    chf._known.lists(Vec::new());
    until("it is released", || released(&net)).await;
    chf.got().answers.clear();
    chf._known.lists(there);
    chf.until("the Termination", Got::done).await;
    settle_sm_policy_deletes_for_test().await;
    net.stop().await;
    chf.stop().await;
}

/// The CHF is down when the PDU session ends, for longer than the attempts. The last usage is
/// kept, over a restart too, and goes out when the CHF is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_usage_is_kept_over_a_restart_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let net = Net::new(8, all_traffic()).await;
    chf.until("the Initial", |g| g.taken().count() == 1).await;
    chf.got().answers = failing(503);
    net.uplink(OTHER, 4).await;
    net.until_counted(4000).await;
    let (r, seid) = (net.reference.clone(), net.binding().usage.smf_seid);
    let lost = charging_session::lost_for_test();
    net.release().await;
    chf.until("more than five", |g| g.requests.len() > 7).await;
    let written = || smf_self().read().unwrap().state_for_test();
    let state = written();
    let kept = state["keptCharging"].as_array().unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(
        (&kept[0]["reference"], &kept[0]["complete"]),
        (&json!(r), &json!(true))
    );
    let mut metrics = String::new();
    charging_session::render(&mut metrics);
    assert!(
        metrics.contains("\nsmf_charging_sessions_kept 1\n"),
        "{metrics}"
    );

    // The SMF stops, and the CHF comes back.
    usage_mon::forget_all_for_test();
    let gone = |seid| usage_mon::ended_charging(seid, |_, _| ()).is_none();
    assert!(gone(seid) && written().get("keptCharging").is_none());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before = std::mem::take(&mut chf.got().requests);
    chf.got().answers.clear();
    // It starts with the state file: that, and one that it cannot read.
    let mut state = json!({ "version": state["version"], "keptCharging": kept });
    let index = context::sm_context_ref_index(&r).unwrap() + 1000;
    let r = context::mint_sm_context_ref(index);
    state["keptCharging"][0]["reference"] = r.as_str().into();
    let unreadable = json!({ "reference": "7" });
    state["keptCharging"]
        .as_array_mut()
        .unwrap()
        .push(unreadable);
    let ctx = smf_self();
    ctx.read().unwrap().restore_for_test(&state);
    charging_session::restored();
    chf.until("the Termination", Got::done).await;
    let got = chf.all();
    assert_eq!(got.operations(), [("release", 204)]);
    let (last, now) = (&before.last().unwrap().1, &got.requests[0].1);
    let but_for = |body: &Value| merged(body.clone(), json!({ "notifyUri": null }));
    assert_eq!(but_for(now), but_for(last), "as it was, and sent again");
    assert_eq!(now["retransmissionIndicator"], true);
    assert_eq!(got.octets(10), 4000);
    until("it is forgotten", || gone(seid)).await;
    assert_eq!(charging_session::lost_for_test(), lost);
    assert!(
        ctx.read().unwrap().next_sess_index() > index.into(),
        "its reference is not used again"
    );

    let _seeded = context::SeededState::track();
    // The binding is still there while the UE has not answered the release.
    let mut binding = context::PolicyBinding::snapshot_default();
    (binding.usage.smf_seid, binding.usage.ended) = (seid, true);
    state["policyBindings"] = json!({ r.clone(): binding });
    ctx.read().unwrap().restore_for_test(&state);
    assert!(!gone(seid));
    // Both have it: the snapshot was taken while it ended.
    usage_mon::forget_all_for_test();
    let charging = state["keptCharging"][0]["usage"]["charging"].clone();
    state["policyBindings"][r.as_str()]["usage"]["charging"] = charging;
    ctx.read().unwrap().restore_for_test(&state);
    assert!(gone(seid));
    chf.stop().await;
}

/// The SMF stops before the UPF gives its last count: that is still taken after the restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_count_that_comes_after_the_restart_is_taken_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let net = Net::new(9, all_traffic()).await;
    chf.until("the Initial", |g| g.taken().count() == 1).await;
    let mut binding = net.binding();
    let (seid, urr) = (binding.usage.smf_seid + 5000, binding.usage.charging_urrs());
    binding.usage.smf_seid = seid;
    usage_mon::session_ends("5000", &mut binding);
    let state = smf_self().read().unwrap().state_for_test();
    let state = json!({ "version": state["version"], "keptCharging": state["keptCharging"] });
    assert_eq!(state["keptCharging"][0]["complete"], false);
    usage_mon::forget_all_for_test();
    smf_self().read().unwrap().restore_for_test(&state);
    charging_session::restored();
    let reports: Vec<u8> = (urr.iter())
        .flat_map(|id| {
            let mut report = usage_report(*id, Some(1), 700);
            // The one of a Session Deletion Response.
            report[1] = 79;
            report
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!chf.got().done(), "the last count is waited for");
    usage_mon::on_session_deleted(seid, &reports);
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 700);
    net.stop().await;
    chf.stop().await;
}

/// A session that the CHF has, and whose resource the SMF knows.
async fn charged_at(chf: &Chf) -> Net {
    let net = Net::new(10, all_traffic()).await;
    chf.until("the Initial", |g| g.taken().count() == 1).await;
    let resource = || net.binding().usage.charging.and_then(|s| s.resource);
    until("its resource is known", || resource().is_some()).await;
    net
}

/// `n` sessions like that of `net` end, with the SEIDs from `first` on.
async fn all_end(net: &Net, first: u64, n: u64) {
    for seid in first..first + n {
        let mut binding = net.binding();
        binding.usage.smf_seid = seid;
        usage_mon::session_ends(&seid.to_string(), &mut binding);
        charging_session::start_for_test(seid);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Those of the `n` sessions from `first` on that wait for a CHF.
fn still_there(first: u64, n: u64) -> Vec<u64> {
    let is_there = |n: &u64| usage_mon::ended_charging(first + n, |_, _| ()).is_some();
    (0..n).filter(is_there).collect()
}

fn keep(sessions: usize) -> charging::Settings {
    charging::Settings {
        keep_sessions: sessions,
        attempts: 2,
        ..limits(0)
    }
}

/// While no CHF takes the last usage, no more sessions are kept than set: the oldest ones are
/// lost, and that is counted. The same while the NRF has not named a CHF.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_kept_is_bounded_2737() {
    alone!(_state);
    for nrf_answers in [true, false] {
        let chf = Chf::start(keep(2)).await;
        let _known = (!nrf_answers).then(|| {
            chf::configure(true, None);
            chf::ForTest::listed(None)
        });
        let net = match nrf_answers {
            true => charged_at(&chf).await,
            false => Net::new(10, all_traffic()).await,
        };
        chf.got().answers = failing(500);
        let lost = charging_session::lost_for_test();
        let first = net.binding().usage.smf_seid + 6000;
        all_end(&net, first, 4).await;
        assert_eq!(still_there(first, 4), [0, 1, 2, 3], "nothing failed yet");
        for seid in first..first + 4 {
            usage_mon::on_session_deleted(seid, &[]);
        }
        until("two are lost", || still_there(first, 4).len() <= 2).await;
        assert_eq!(still_there(first, 4), [2, 3]);
        let now_lost = || charging_session::lost_for_test() - lost;
        until("two are counted", || now_lost() == 2).await;
        assert_eq!(usage_mon::kept_count(), 2);
        usage_mon::forget_all_for_test();
        net.stop().await;
        chf.stop().await;
    }
}

/// The state file has the ones that wait, and no more those that were dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_state_file_has_those_that_wait_2737() {
    alone!(_state);
    let chf = Chf::start(keep(1)).await;
    let net = charged_at(&chf).await;
    let first = net.binding().usage.smf_seid + 6400;
    for seid in first..first + 2 {
        let mut binding = net.binding();
        binding.usage.smf_seid = seid;
        usage_mon::session_ends(&seid.to_string(), &mut binding);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let dir = std::env::temp_dir().join(format!("smfd-2737-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    let ctx = smf_self();
    ctx.write().unwrap().set_state_file(path.clone()).unwrap();
    let kept = || {
        let file = std::fs::read_to_string(&path).unwrap_or_default();
        let state: Value = serde_json::from_str(&file).unwrap_or_default();
        let kept = state["keptCharging"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let kept = kept
            .iter()
            .map(|k| (k["usage"]["smfSeid"].as_u64(), k["waits"] == true));
        kept.collect::<Vec<_>>()
    };
    usage_mon::waits_for_chf(first);
    let is_marked = || kept() == [(Some(first), true), (Some(first + 1), false)];
    until("one waits", is_marked).await;
    usage_mon::waits_for_chf(first + 1);
    until("one is dropped", || kept() == [(Some(first + 1), true)]).await;
    ctx.write().unwrap().clear_state_file_for_test();
    std::fs::remove_dir_all(&dir).unwrap();
    usage_mon::forget_all_for_test();
    net.stop().await;
    chf.stop().await;
}

/// A session has one task: the one before ends, also when it had nothing to do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_that_sleeps_is_replaced_2737() {
    alone!(_state);
    let chf = Chf::start(limits(0)).await;
    let net = charged_at(&chf).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let first = charging_session::task_for_test(net.binding().usage.smf_seid);
    assert!(first.upgrade().is_some());
    charging_session::restored();
    until("one task", || first.upgrade().is_none()).await;
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// One that the CHF refuses in the end is lost and does not wait: it takes no other's place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_termination_does_not_wait_2737() {
    alone!(_state);
    let chf = Chf::start(keep(1)).await;
    let net = charged_at(&chf).await;
    let mut binding = net.binding();
    let seid = binding.usage.smf_seid + 6300;
    binding.usage.smf_seid = seid;
    usage_mon::session_ends("6300", &mut binding);
    usage_mon::ended_charging(seid, |s, _| s.over = true).expect("it ended");
    usage_mon::waits_for_chf(seid);
    assert_eq!(usage_mon::kept_count(), 0);
    usage_mon::forget_all_for_test();
    net.stop().await;
    chf.stop().await;
}

/// Many sessions end at once, more than may be kept, and the CHF is slow and takes each one only
/// at the second try, the last of `attempts`: it gets all of them, and none counts as kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mass_release_loses_nothing_2737() {
    alone!(_state);
    let chf = Chf::start(keep(1)).await;
    let net = charged_at(&chf).await;
    chf.got().slow = Duration::from_millis(800);
    chf.got().answers = vec![(500, json!({})); 6];
    let lost = charging_session::lost_for_test();
    let first = net.binding().usage.smf_seid + 6100;
    all_end(&net, first, 6).await;
    assert_eq!(still_there(first, 6).len(), 6, "the UPF has the last count");
    for seid in first..first + 6 {
        usage_mon::on_session_deleted(seid, &[]);
    }
    let releases = |g: &Got| g.taken().filter(|(o, ..)| o == "release").count();
    until("all are taken", || {
        assert_eq!(usage_mon::kept_count(), 0);
        still_there(first, 6).is_empty()
    })
    .await;
    assert_eq!(releases(&chf.got()), 6);
    assert_eq!(charging_session::lost_for_test(), lost);
    net.stop().await;
    chf.stop().await;
}

/// The SMF starts with more kept sessions than set: a CHF that is there gets all of them. If it
/// is down, too, the bound holds after the attempts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_with_too_many_kept_2737() {
    alone!(_state);
    for is_down in [false, true] {
        let chf = Chf::start(keep(10)).await;
        let net = charged_at(&chf).await;
        // After a 503 the client would hold requests back.
        chf.got().answers = failing(500);
        let first = net.binding().usage.smf_seid + 6200;
        all_end(&net, first, 4).await;
        for seid in first..first + 4 {
            usage_mon::on_session_deleted(seid, &[]);
        }
        until("they wait", || usage_mon::kept_count() == 4).await;
        let mut state = smf_self().read().unwrap().state_for_test();
        usage_mon::forget_all_for_test();
        assert_eq!(usage_mon::kept_count(), 0);

        // The tasks of before may still be there.
        let first = first + 100;
        for (n, kept) in (0..).zip(state["keptCharging"].as_array_mut().unwrap()) {
            kept["usage"]["smfSeid"] = (first + n).into();
            // The first one had only just ended, or an SMF of before wrote it.
            if n == 0 {
                kept.as_object_mut().unwrap().remove("waits").unwrap();
            }
        }
        let state = json!({ "version": state["version"], "keptCharging": state["keptCharging"] });
        charging::configure(charging::Settings {
            chf: Some(chf.uri.clone()),
            ..keep(2)
        });
        if !is_down {
            chf.got().answers.clear();
        }
        let lost = charging_session::lost_for_test();
        smf_self().read().unwrap().restore_for_test(&state);
        assert_eq!(usage_mon::kept_count(), 3, "for the gauge");
        (first..first + 4).for_each(charging_session::start_for_test);
        let left = if is_down { vec![2, 3] } else { vec![] };
        until("the rest", || still_there(first, 4) == left).await;
        assert_eq!(usage_mon::kept_count(), left.len());
        let now_lost = || charging_session::lost_for_test() - lost;
        until("they are counted", || now_lost() == left.len() as u64).await;
        usage_mon::forget_all_for_test();
        net.stop().await;
        chf.stop().await;
    }
}

#[tokio::test]
#[ignore = "the_scp_finds_the_chf_2737 runs it"]
async fn in_a_process_of_its_own_2737() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    // The SMF has its ID before it sends anything; the SCP is told who asks.
    nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Smf);
    let session = chf::Session {
        gpsi: Some("msisdn-14155550178".into()),
        ..wanted_by("imsi-001010000027378")
    };
    let found = chf::find(&session, None).unwrap();
    assert_eq!(found, chf::Chf::Delegated);
    let none = json!({ "x": "nobody" });
    assert!(
        chf::create(&found, &session, &none)
            .await
            .unwrap_err()
            .no_chf
    );
    assert_eq!(chf::find(&session, None), Err(chf::NoChf::None));
    assert!(!chf::may_be_there(&session));
    assert!(!chf::ForTest::is_down(), "there never was one");
    let (response, created) = chf::create(&found, &session, &json!({})).await.unwrap();
    assert_eq!(response.status, 201);
    let created = created.expect("a resource");
    let want = "http://chf-a.invalid:81/nchf-convergedcharging/v3/chargingdata/5";
    assert_eq!(created, want);
    let updated = chf::post(&format!("{created}/update"), &json!({})).await;
    assert_eq!(updated.unwrap().status, 200);
    // Another one can go on: the SCP finds it.
    let other = chf::other_than(&session, &created, &[]).unwrap();
    assert_eq!(
        chf::other_than(&session, &created, std::slice::from_ref(&other)),
        None
    );
    let of = (
        "http://chf-gone.invalid:81/nchf-convergedcharging/v3/chargingdata/5",
        "update",
    );
    let moved = chf::go_on_at(&other, &session, of, &json!({})).await;
    let (response, at) = moved.unwrap();
    assert_eq!((response.status, at.as_deref()), (200, Some(want)));
    // Once it has found one, none is one that is down.
    let none = chf::create(&found, &session, &none).await.unwrap_err();
    assert!(!none.no_chf && !none.perhaps_processed);
    assert!(chf::ForTest::is_down());
    assert_eq!(chf::find(&session, None), Ok(chf::Chf::Delegated));
}

/// A session without a PCF is charged with the default rating group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_without_a_pcf_is_charged_2737() {
    alone!(_state);
    let settings = charging::Settings {
        default_rating_group: Some(99),
        ..limits(0)
    };
    let chf = Chf::start(settings).await;
    let mut net = Net::new(3, all_traffic()).await;
    std::env::remove_var("PCF_URI");
    let created = created_2315("imsi-001010000035799", 4).await;
    let with_pcf = std::mem::replace(&mut net.reference, reference_of_2315(&created));
    assert_eq!(net.binding().sm_policy_id, None);
    chf.until("the Initials", |g| g.requests.len() == 2).await;
    net.uplink(OTHER, 2).await;
    net.until_counted(2000).await;
    let released = release_context(&net.reference, Release::ByNetwork).await;
    assert_eq!(released.status, 204);
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(99), 2000);
    net.reference = with_pcf;
    net.release().await;
    chf.until("the other", |g| g.requests.len() == 4).await;
    chf.stop().await;
}
