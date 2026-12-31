//! #3157: usage monitoring control through the SMF's own handlers, with a real UPF (upfd's
//! library) that counts packets, and a PCF that gives limits: a stand-in, and pcfd's router.

use super::iupf_e2e_tests::{upf_on, Upf};
use super::session_release::until;
use super::*;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_upfd::data_plane::{PacketTuple, SRC_INTF_CORE};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

pub(super) const VIDEO: [u8; 4] = [192, 0, 2, 1];
pub(super) const OTHER: [u8; 4] = [192, 0, 2, 9];

/// What the stand-in PCF answers and got.
#[derive(Default)]
pub(super) struct Pcf {
    created: Value,
    pub(super) creates: usize,
    /// The answers to the next updates; `{}` when there is none left.
    pub(super) answers: Vec<(u16, Value)>,
    /// The updates answered with 200, the others, and the deletes.
    taken: Vec<Value>,
    refused: usize,
    deletes: Vec<Value>,
    /// Of each update, its `3gpp-Sbi-Request-Info` and body.
    updates: Vec<(String, Value)>,
    /// How long an update takes, in ms.
    slow: u64,
}

impl Pcf {
    fn serve(&mut self, req: &SbiRequest) -> SbiResponse {
        let body = req.http.content.as_deref().unwrap_or("null");
        let body: Value = serde_json::from_str(body).unwrap_or_default();
        let uri = req.header.uri.as_str();
        if uri.ends_with("/sm-policies") {
            assert_eq!(body["suppFeat"], "4000110", "UMC is offered");
            self.creates += 1;
            let id = format!("pol-3157-{}", self.creates);
            return SbiResponse::with_status(201)
                .with_header(
                    "Location",
                    format!("/npcf-smpolicycontrol/v1/sm-policies/{id}"),
                )
                .with_body(self.created.to_string(), "application/json");
        }
        if uri.ends_with("/delete") {
            self.deletes.push(body);
            return SbiResponse::with_status(204);
        }
        let info = req
            .http
            .get_header(nextgcore_sbi::constants::custom_header::REQUEST_INFO)
            .cloned();
        self.updates.push((info.unwrap_or_default(), body.clone()));
        let (status, answer) = match self.answers.is_empty() {
            true => (200, json!({})),
            false => self.answers.remove(0),
        };
        match status {
            200 => self.taken.push(body),
            _ => self.refused += 1,
        }
        SbiResponse::with_status(status).with_body(answer.to_string(), "application/json")
    }

    /// The octets reported of `limit` so far.
    pub(super) fn octets(&self, limit: &str) -> u64 {
        let updates = self.taken.iter().chain(&self.deletes);
        updates.map(|u| octets_of(u, limit)).sum()
    }
}

pub(super) fn octets_of(update: &Value, limit: &str) -> u64 {
    let reports = update["accuUsageReports"].as_array();
    let of_limit = reports.into_iter().flatten();
    of_limit
        .filter(|r| r["refUmIds"] == limit)
        .filter_map(|r| r["volUsage"].as_u64())
        .sum()
}

pub(super) struct Net {
    upf: Upf,
    /// The GTP-U address of the UPF, and a socket to send to it.
    n3: (std::net::SocketAddr, tokio::net::UdpSocket),
    pcf: Arc<Mutex<Pcf>>,
    server: SbiServer,
    listener: tokio::task::JoinHandle<()>,
    pub(super) reference: String,
    _sdf: pcc_sdf::EnforcementForTest,
    _n4: crate::context::TestLockGuard,
    _seeded: crate::context::SeededState,
}

impl Drop for Net {
    fn drop(&mut self) {
        std::env::remove_var("PCF_URI");
        self.listener.abort();
        pfcp_path::clear_global_upf_for_test();
    }
}

/// The answer to an UpdateNotify with `decision`.
async fn notify(r: &str, decision: Value) -> u16 {
    let body = json!({ "smPolicyDecision": decision }).to_string();
    let request = SbiRequest::post("/").with_body(body, "application/json");
    handle_sm_policy_notify(r, &request).await.status
}

type Answer = std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>>;

impl Net {
    /// A session on `created`, the PCF's first decision. The test holds
    /// `PROCESS_STATE_TEST_LOCK`.
    pub(super) async fn new(psi: u8, created: Value) -> Self {
        let pcf = Arc::new(Mutex::new(Pcf {
            created,
            ..Default::default()
        }));
        let serving = pcf.clone();
        let serve = move |req: SbiRequest| -> Answer {
            let update = req.header.uri.ends_with("/update");
            let mut pcf = serving.lock().unwrap();
            let (answer, slow) = (pcf.serve(&req), pcf.slow);
            Box::pin(async move {
                if update {
                    tokio::time::sleep(std::time::Duration::from_millis(slow)).await;
                }
                answer
            })
        };
        Self::with_pcf(psi, pcf, serve).await
    }

    async fn with_pcf(
        psi: u8,
        pcf: Arc<Mutex<Pcf>>,
        serve: impl Fn(SbiRequest) -> Answer + Send + Sync + 'static,
    ) -> Self {
        let _seeded = crate::context::SeededState::track();
        let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
        let _sdf = pcc_sdf::EnforcementForTest::on();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        iupf::set(None);
        let local = std::net::Ipv4Addr::LOCALHOST;
        let sock = tokio::net::UdpSocket::bind((local, 0)).await.unwrap();
        let n3 = sock.local_addr().unwrap();
        let upf = upf_on(sock, local, None).await;
        let smf_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = pfcp_path::PfcpClient::new(smf_sock.clone(), upf.pfcp, [127, 0, 0, 1]);
        let client = Arc::new(client);
        let listener = spawn_pfcp_listener(smf_sock, vec![client.clone()]);
        pfcp_path::set_global_pool(vec![client.clone()]);
        client.associate().await.expect("the UPF associates");

        let (socket, at) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(at), socket);
        server.start(serve).await.expect("the PCF starts");
        std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", at.port()));
        let created = created_2315(&format!("imsi-0010100000357{psi:02}"), psi).await;
        let reference = reference_of_2315(&created);
        let gnb = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Net {
            upf,
            n3: (n3, gnb),
            pcf,
            server,
            listener,
            reference,
            _sdf,
            _n4,
            _seeded,
        }
    }

    pub(super) fn pcf(&self) -> std::sync::MutexGuard<'_, Pcf> {
        self.pcf.lock().unwrap()
    }

    pub(super) fn pcf_state(&self) -> Arc<Mutex<Pcf>> {
        self.pcf.clone()
    }

    pub(super) fn binding(&self) -> context::PolicyBinding {
        lookup_policy_binding(&self.reference).expect("binding")
    }

    fn session(&self) -> Arc<nextgcore_upfd::data_plane::DataPlaneSession> {
        let seid = lookup_upf_seid(&self.reference).expect("a session");
        self.upf.dp.sessions.find_by_seid(seid).expect("at the UPF")
    }

    /// The UE sends `packets` of 1000 octets to `server`.
    pub(super) async fn uplink(&self, server: [u8; 4], packets: usize) {
        let b = self.binding();
        let mut inner = vec![0u8; 1000];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&1000u16.to_be_bytes());
        inner[8] = 64;
        inner[9] = 17;
        inner[12..16].copy_from_slice(&b.ue_ip);
        inner[16..20].copy_from_slice(&server);
        for _ in 0..packets {
            self.ue_sends(&inner).await;
        }
    }

    /// The UE sends the IP packet `inner`.
    pub(super) async fn ue_sends(&self, inner: &[u8]) {
        let b = self.binding();
        let (teid, _) = lookup_upf_ul_endpoint(&self.reference).expect("the uplink F-TEID");
        let container = nextgcore_gtp::v1::types::PduSessionContainer::Ul(
            nextgcore_gtp::v1::types::UlPduSessionInformation {
                qfi: b.qfi,
                ..Default::default()
            },
        );
        let container = container.encode_content();
        let gpdu =
            nextgcore_upfd::data_plane::build_relay_gpdu(teid, Some(&container), inner).unwrap();
        self.n3.1.send_to(&gpdu, self.n3.0).await.unwrap();
    }

    /// The downlink of the session goes to the socket of the gNB.
    pub(super) fn has_downlink(&self) {
        let gnb = self.n3.1.local_addr().unwrap();
        self.session().set_dl_tunnel(0x77, gnb);
    }

    /// The next IP packet that the UE gets.
    pub(super) async fn ue_gets(&self) -> Vec<u8> {
        let mut buf = [0; 2048];
        loop {
            let packet = self.n3.1.recv(&mut buf);
            let n = tokio::time::timeout(std::time::Duration::from_secs(10), packet);
            let n = n.await.expect("a packet for the UE").unwrap();
            // A G-PDU with a PDU Session Container of 4 octets.
            if buf[1] == 0xff {
                return buf[16..n].to_vec();
            }
        }
    }

    /// What the UPF dropped.
    pub(super) fn dropped(&self) -> u64 {
        let dropped = &self.upf.dp.stats.dropped_packets;
        dropped.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(super) fn fars_and_urrs(&self) -> (Vec<u32>, Vec<u32>) {
        let session = self.session();
        let mut fars: Vec<u32> = session.fars.read().unwrap().keys().copied().collect();
        let mut urrs: Vec<u32> = session.urrs.read().unwrap().keys().copied().collect();
        fars.sort();
        urrs.sort();
        (fars, urrs)
    }

    /// The URRs of the PDR that takes a downlink packet of `server`.
    pub(super) fn urrs_for(&self, server: [u8; 4]) -> Vec<u32> {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&server);
        pkt[16..20].copy_from_slice(&self.binding().ue_ip);
        let tuple = PacketTuple::from_ipv4_packet(&pkt).expect("an IPv4 packet");
        let found = self
            .session()
            .match_pdr_with_packet(SRC_INTF_CORE, Some(&tuple), None);
        found.map(|(_, _, urrs, _)| urrs.to_vec()).expect("a PDR")
    }

    /// Wait until the UPF has counted `octets` for the session's own URR.
    pub(super) async fn until_counted(&self, octets: u64) {
        until("all packets counted", || self.counted() == octets).await;
    }

    /// What the UPF let through.
    pub(super) fn counted(&self) -> u64 {
        let session = self.session();
        let urrs = session.urrs.read().unwrap();
        let own = urrs.get(&SESSION_URR_ID).expect("the session's URR");
        own.acc_total_bytes
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The UE sends `packets` to `server`, and the UPF is done with each. Returns the octets
    /// that it let through.
    pub(super) async fn sends(&self, server: [u8; 4], packets: usize) -> u64 {
        let stats = &self.upf.dp.stats;
        let load = |of: &std::sync::atomic::AtomicU64| of.load(std::sync::atomic::Ordering::SeqCst);
        let done = || load(&stats.ul_packets) + load(&stats.dropped_packets);
        let (before, counted) = (done(), self.counted());
        self.uplink(server, packets).await;
        until("each packet seen", || done() == before + packets as u64).await;
        self.counted() - counted
    }

    pub(super) async fn notify(&self, decision: Value) -> u16 {
        notify(&self.reference, decision).await
    }

    async fn until(&self, what: &str, done: impl Fn(&Pcf) -> bool) {
        until(what, || done(&self.pcf())).await;
    }

    /// The deletes until now are of another session.
    pub(super) fn forget_deletes(&self) {
        self.pcf().deletes.clear();
    }

    /// The session has ended already.
    pub(super) async fn stop(self) {
        self.server.stop().await.ok();
    }

    /// Release the session, and end.
    pub(super) async fn release(self) -> Value {
        assert_eq!(
            release_context(&self.reference, Release::ByNetwork)
                .await
                .status,
            204
        );
        self.until("the delete", |p| !p.deletes.is_empty()).await;
        settle_sm_policy_deletes_for_test().await;
        let deletes = std::mem::take(&mut self.pcf().deletes);
        assert_eq!(deletes.len(), 1);
        self.server.stop().await.ok();
        deletes[0].clone()
    }
}

/// The limit `month` of the session, with `octets` until the next report.
pub(super) fn session_limit(octets: u64) -> Value {
    json!({
        "sessRules": { "s": { "sessRuleId": "s", "refUmData": "month" } },
        "umDecs": { "month": { "umId": "month", "volumeThreshold": octets } },
        "policyCtrlReqTriggers": ["US_RE"],
    })
}

fn next_threshold(octets: u64) -> Value {
    json!({ "umDecs": { "month": { "umId": "month", "volumeThreshold": octets } } })
}

/// The rule of the video server, which counts for the limit `video`.
fn video_rule() -> Value {
    json!({
        "pccRules": { "v": {
            "pccRuleId": "v", "precedence": 100, "refUmData": ["video"],
            "refQosData": ["q"], "flowInfos": [{
                "flowDescription": "permit out ip from 192.0.2.1 to assigned",
                "flowDirection": "BIDIRECTIONAL",
            }],
        }},
        "qosDecs": { "q": { "qosId": "q", "defQosFlowIndication": true } },
        "umDecs": { "video": { "umId": "video", "volumeThreshold": 5000 } },
    })
}

pub(super) fn merged(mut one: Value, other: Value) -> Value {
    policy::merge_patch(&mut one, &other);
    one
}

/// A threshold is reported with the usage, the answer's new threshold starts the next part,
/// and the delete has the rest. In all it is what the UE sent, no more and no less.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_usage_of_a_session_is_reported_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(1, session_limit(5000)).await;
    assert_eq!(net.urrs_for(OTHER), [1, 0x101], "beside the session's URR");
    net.pcf().answers = vec![(200, next_threshold(20_000))];
    net.uplink(OTHER, 6).await;
    net.until("the first report", |p| p.taken.len() == 1).await;
    let report = net.pcf().taken[0].clone();
    assert_eq!(report["repPolicyCtrlReqTriggers"], json!(["US_RE"]));
    let used = octets_of(&report, "month");
    assert!((5000..=6000).contains(&used), "{report}");
    assert_eq!(report["accuUsageReports"][0]["volUsageUplink"], used);
    let installed = || {
        let b = net.binding();
        let of = |u: &usage_mon::Urr| (u.id, u.thresholds.volume.and_then(|v| v.0));
        b.usage.urrs.iter().map(of).collect::<Vec<_>>()
    };
    until("the next threshold", || {
        installed() == [(0x101, Some(20_000))]
    })
    .await;

    net.uplink(OTHER, 4).await;
    net.until_counted(10_000).await;
    assert_eq!(net.pcf().taken.len(), 1, "below the threshold");
    let last = net.release().await;
    assert_eq!(used + octets_of(&last, "month"), 10_000, "{last}");
}

/// While the PCF cannot take a report, it is kept, what is used in the meantime is added,
/// and it is sent until it is taken. Nothing is lost and nothing is counted twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_is_kept_while_the_pcf_is_down_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(2, session_limit(3000)).await;
    net.pcf().answers = vec![(503, json!({})); 4];
    net.uplink(OTHER, 4).await;
    net.until("a refused report", |p| p.refused > 0).await;
    net.uplink(OTHER, 4).await;
    net.until_counted(8000).await;
    net.until("a report", |p| p.refused == 4 && !p.taken.is_empty())
        .await;
    let pcf = net.pcf.clone();
    let last = net.release().await;
    let taken = pcf.lock().unwrap().octets("month");
    assert_eq!(taken + octets_of(&last, "month"), 8000);
}

/// An update without an answer may have been processed: it is sent again as it was, with its
/// idempotency key, until there is an answer to it, also when one of the repeats is refused.
/// What was used in the meantime comes in the next one, which has another key; so has one
/// after a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_without_an_answer_is_repeated_as_it_was_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(15, session_limit(50_000)).await;
    let answers = [503, 504, 503, 502];
    net.pcf().answers = answers.map(|status| (status, json!({}))).to_vec();
    net.pcf().answers.push((200, next_threshold(50_000)));
    net.pcf().slow = 100;
    let seid = smf_n4_seid_for(&net.reference);
    usage_mon::on_session_report(seid, &usage_report(0x101, Some(0), 500));
    // Held before the answer, in case the SMF stops; and no longer after a refusal.
    net.until("the first update", |p| p.updates.len() == 1)
        .await;
    let first = net.binding().usage.unanswered.expect("held");
    assert!(net.pcf().updates[0].0.ends_with(&first.idempotency_key));
    until("the refusal", || net.binding().usage.unanswered.is_none()).await;
    net.until("the update without an answer", |p| p.updates.len() == 2)
        .await;
    usage_mon::on_session_report(seid, &usage_report(0x101, Some(1), 70));
    net.until("all updates", |p| p.updates.len() == 6).await;
    let updates = net.pcf().updates.clone();
    let key = |n: usize| updates[n].0.replace("retrans=true; ", "");
    assert!(key(0).starts_with("idempotency-key="), "{updates:?}");
    let repeated = |n: usize| updates[n].0.starts_with("retrans=true; ");
    assert_eq!(
        (0..6).map(repeated).collect::<Vec<_>>(),
        [false, false, true, true, true, false]
    );
    assert!(updates[2..5].iter().all(|u| u.1 == updates[1].1));
    assert!((2..5).all(|n| key(n) == key(1)));
    assert!(key(0) != key(1) && key(1) != key(5));
    assert_eq!(octets_of(&updates[1].1, "month"), 500);
    assert_eq!(octets_of(&updates[5].1, "month"), 70);
    until("nothing is left", || {
        let usage = net.binding().usage;
        usage.pending.is_empty() && usage.unanswered.is_none()
    })
    .await;
    assert!(net.release().await["accuUsageReports"].is_null());
}

/// The PCF refuses a report for good: it is dropped, and not sent again without end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_report_is_dropped_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(3, session_limit(3000)).await;
    net.pcf().answers = vec![(400, json!({ "cause": "OPTIONAL_IE_INCORRECT" }))];
    net.uplink(OTHER, 3).await;
    net.until("the refusal", |p| p.refused == 1).await;
    until("dropped", || net.binding().usage.pending.is_empty()).await;
    assert_eq!(net.pcf().taken.len(), 0);
    assert!(net.release().await["accuUsageReports"].is_null());
}

/// The PCF ends the monitoring of a session: the UPF counts no longer for it, and the rest is
/// reported. A limit without a threshold in the answer to a report ends too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_limit_that_ends_gives_its_rest_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(4, session_limit(50_000)).await;
    net.uplink(OTHER, 3).await;
    net.until_counted(3000).await;
    assert_eq!(
        net.notify(json!({ "umDecs": { "month": null } })).await,
        204
    );
    net.until("the rest", |p| p.octets("month") == 3000).await;
    assert_eq!(net.urrs_for(OTHER), [1]);

    // Again, with a URR of its own, up to a report that the PCF answers with nothing.
    assert_eq!(net.notify(next_threshold(2000)).await, 204);
    until("monitored", || net.urrs_for(OTHER) == [1, 0x102]).await;
    net.uplink(OTHER, 2).await;
    net.until("the second report", |p| p.octets("month") >= 5000)
        .await;
    until("no longer monitored", || net.urrs_for(OTHER) == [1]).await;
    net.uplink(OTHER, 2).await;
    net.until_counted(7000).await;
    assert_eq!(net.pcf().octets("month"), 5000);
    assert!(net.release().await["accuUsageReports"].is_null());
}

/// The traffic of a rule counts for the rule's limit, and not for the session's when that
/// limit leaves the rule out. A rule that comes later counts from its installation on, and
/// one whose PDRs are replaced goes on counting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_usage_of_a_rule_is_counted_by_itself_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(5, session_limit(50_000)).await;
    assert_eq!(net.notify(video_rule()).await, 204);
    until("the rule's PDRs", || {
        net.urrs_for(VIDEO) == [1, 0x101, 0x102]
    })
    .await;
    assert_eq!(net.urrs_for(OTHER), [1, 0x101]);
    let without = json!({ "umDecs": { "month": { "exUsagePccRuleIds": ["v"] } } });
    assert_eq!(net.notify(without).await, 204);
    until("left out", || net.urrs_for(VIDEO) == [1, 0x102]).await;

    net.uplink(VIDEO, 2).await;
    net.uplink(OTHER, 3).await;
    net.until_counted(5000).await;
    let moved = json!({ "pccRules": { "v": { "precedence": 90 } } });
    assert_eq!(net.notify(moved).await, 204);
    until("new PDRs", || net.urrs_for(VIDEO) == [1, 0x102]).await;
    net.uplink(VIDEO, 1).await;
    net.until_counted(6000).await;
    assert_eq!(net.pcf().taken.len(), 0);

    // The rule goes: so does the use of its limit.
    let gone = json!({ "pccRules": { "v": null } });
    assert_eq!(net.notify(gone).await, 204);
    net.until("the rest", |p| p.octets("video") == 3000).await;
    let last = net.release().await;
    assert_eq!(last["accuUsageReports"].as_array().map(Vec::len), Some(1));
    assert_eq!(octets_of(&last, "month"), 3000);
}

/// A rule without a bit rate of its own, and one that is the whole default flow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_for_all_traffic_is_counted_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let mut created = video_rule();
    created["pccRules"]["v"]["flowInfos"][0]["flowDescription"] =
        json!("permit out ip from any to assigned");
    let net = Net::new(6, created).await;
    assert_eq!(net.urrs_for(OTHER), [1, 0x101]);
    net.uplink(OTHER, 2).await;
    net.until_counted(2000).await;
    assert_eq!(octets_of(&net.release().await, "video"), 2000);
}

/// Time is monitored, and what the PCF asks for is reported before a threshold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn time_and_asked_usage_are_reported_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let time = json!({ "umDecs": { "month": { "umId": "month", "timeThreshold": 1 } } });
    let net = Net::new(7, merged(session_limit(50_000), time)).await;
    net.uplink(OTHER, 2).await;
    net.until("the time", |p| {
        let mut all = p.taken.iter();
        all.any(|u| u["accuUsageReports"][0]["timeUsage"].as_u64() >= Some(1))
    })
    .await;
    assert_eq!(net.pcf().octets("month"), 2000);

    until("used up", || net.urrs_for(OTHER) == [1]).await;
    assert_eq!(net.notify(next_threshold(50_000)).await, 204);
    net.uplink(OTHER, 1).await;
    net.until_counted(3000).await;
    let asked = json!({ "lastReqUsageData": { "refUmIds": ["month"] } });
    assert_eq!(net.notify(asked).await, 204);
    net.until("the asked usage", |p| p.octets("month") == 3000)
        .await;
    assert!(net.binding().pcc_decisions.last_req_usage_data.is_none());
    net.release().await;
}

/// The IE `t` with `value`.
fn ie(t: u16, value: &[u8]) -> Vec<u8> {
    let mut out = t.to_be_bytes().to_vec();
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
    out
}

/// A Usage Report of `octets` downlink (TS 29.244 Table 7.5.8.3-1).
pub(super) fn usage_report(urr_id: u32, seqn: Option<u32>, octets: u64) -> Vec<u8> {
    let mut volume = vec![0x05];
    volume.extend(octets.to_be_bytes());
    volume.extend(octets.to_be_bytes());
    let mut report = ie(81, &urr_id.to_be_bytes());
    report.extend(seqn.map_or_else(Vec::new, |s| ie(104, &s.to_be_bytes())));
    report.extend(ie(63, &[0x02, 0, 0]));
    report.extend(ie(66, &volume));
    ie(80, &report)
}

/// A report that comes again counts once; one without a sequence number, of another URR or
/// cut short does not count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_counts_once_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(8, session_limit(50_000)).await;
    net.pcf().answers = vec![(200, next_threshold(50_000)); 9];
    let seid = smf_n4_seid_for(&net.reference);
    let whole = usage_report(0x101, Some(71), 300);
    let cut = &whole[..whole.len() - 3];
    let mut two = usage_report(1, Some(5), 9999);
    two.extend(usage_report(0x101, Some(70), 20));
    let none = usage_report(0x101, None, 4000);
    let other = usage_report(0x1FF, Some(72), 4000);
    for report in [&whole[..], &whole, &two, cut, &none, &other, &[], &two] {
        usage_mon::on_session_report(seid, report);
    }
    net.until("the reports", |p| p.octets("month") == 320).await;
    assert!(net.release().await["accuUsageReports"].is_null());
    usage_mon::on_session_report(seid, &whole);
}

/// The PCF ends the SM policy: its delete is the first step, and waits for the UPF's last
/// report.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_delete_waits_for_the_last_usage_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(9, session_limit(50_000)).await;
    net.uplink(OTHER, 2).await;
    net.until_counted(2000).await;
    release_user_plane(&net.reference).await;
    net.until("the delete", |p| !p.deletes.is_empty()).await;
    assert_eq!(net.pcf().octets("month"), 2000);
    settle_sm_policy_deletes_for_test().await;
    net.pcf().deletes.clear();
    assert!(take_sm_context(&net.reference).is_some());
    settle_sm_policy_deletes_for_test().await;
    assert_eq!(net.pcf().deletes.len(), 0, "one delete");
    net.server.stop().await.ok();
}

/// The session is released while the PCF still works on a report: the delete waits for that
/// answer, and has only what the report did not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_during_a_report_counts_it_once_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(14, session_limit(3000)).await;
    net.pcf().slow = 500;
    net.uplink(OTHER, 7).await;
    net.until_counted(7000).await;
    net.until("a report", |p| !p.taken.is_empty()).await;
    let pcf = net.pcf.clone();
    let last = net.release().await;
    let taken = pcf.lock().unwrap().octets("month");
    assert_eq!(taken + octets_of(&last, "month"), 7000, "{last}");
}

/// The UPF does not answer the deletion: the SM policy is deleted all the same, with what
/// is known.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_delete_does_not_wait_without_end_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(10, session_limit(50_000)).await;
    let seid = smf_n4_seid_for(&net.reference);
    net.pcf().answers = vec![(503, json!({})); 500];
    usage_mon::on_session_report(seid, &usage_report(0x101, Some(1), 700));
    net.until("a refused report", |p| p.refused > 0).await;
    terminate_sm_policy_association(&net.reference);
    net.until("the delete", |p| !p.deletes.is_empty()).await;
    assert_eq!(octets_of(&net.pcf().deletes[0], "month"), 700);
    settle_sm_policy_deletes_for_test().await;
    net.server.stop().await.ok();
}

/// The UPF refuses the URRs: the session stays, and the next decision tries again.
#[tokio::test]
async fn a_upf_that_refuses_the_urrs_is_asked_again_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let upf = pfcp_path::stand_in::associated_upf().await;
    upf.reject_modification(1);
    let pcf = stub_pcf_2315(session_limit(5000)).await;
    let r = reference_of_2315(&created_2315("imsi-001010000035711", 11).await);
    let usage = || lookup_policy_binding(&r).expect("binding").usage;
    assert_eq!((usage().urrs.len(), usage().last_urr_id), (0, 0x101));
    upf.clear_seen();
    let ambr = json!({ "sessRules": { "s": { "sessRuleId": "s",
        "authSessAmbr": { "uplink": "2 Mbps", "downlink": "2 Mbps" } } } });
    assert_eq!(notify(&r, ambr).await, 204);
    assert_eq!(
        usage().urrs.iter().map(|u| u.id).collect::<Vec<_>>(),
        [0x102]
    );
    let bodies = upf.modification_bodies();
    let last = bodies.last().expect("a modification");
    let created = flat_ies(last);
    let of = |t: u16| created.iter().filter(|(ie, _)| *ie == t).count();
    // A Create URR, and the Update PDRs of both directions.
    assert_eq!((of(6), of(9)), (1, 2));
    pcf.stop().await.ok();
    std::env::remove_var("PCF_URI");
    drop(upf);
    cancel_gsm_timer_for_test(&r);
    forget_seeded_session(&r);
}

/// The UPF does not take the AMBR that comes with the next threshold: the threshold holds.
/// And PDR 1 still counts for the limit when it is created again.
#[tokio::test]
async fn a_threshold_holds_when_the_rest_of_the_answer_fails_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let upf = pfcp_path::stand_in::associated_upf().await;
    let answer = merged(
        next_threshold(20_000),
        json!({ "sessRules": { "s": { "sessRuleId": "s",
            "authSessAmbr": { "uplink": "2 Mbps", "downlink": "2 Mbps" } } } }),
    );
    let pcf = Arc::new(Mutex::new(Pcf {
        created: session_limit(5000),
        answers: vec![(200, answer)],
        ..Default::default()
    }));
    let (socket, at) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(at), socket);
    let serving = pcf.clone();
    let serve = move |req: SbiRequest| std::future::ready(serving.lock().unwrap().serve(&req));
    server.start(serve).await.expect("the PCF starts");
    std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", at.port()));
    let r = reference_of_2315(&created_2315("imsi-001010000035713", 13).await);
    let binding = || lookup_policy_binding(&r).expect("binding");
    let before = binding().ambr_ul_bps;

    upf.reject_modification(1);
    usage_mon::on_session_report(smf_n4_seid_for(&r), &usage_report(0x101, Some(0), 5100));
    until("the next threshold", || {
        let usage = binding().usage;
        let of = |u: &usage_mon::Urr| (u.id, u.ended, u.thresholds.volume.and_then(|v| v.0));
        usage.urrs.iter().map(of).collect::<Vec<_>>() == [(0x101, false, Some(20_000))]
    })
    .await;
    assert_eq!(binding().ambr_ul_bps, before, "the AMBR was not applied");
    assert_eq!(pcf.lock().unwrap().octets("month"), 5100);

    {
        let ctx = crate::context::smf_self();
        let ctx = ctx.read().unwrap();
        ctx.upf_ul_endpoints.write().unwrap().remove(&r);
    }
    upf.clear_seen();
    recover_upf_ul_endpoint(&r).await.expect("an endpoint");
    let bodies = upf.modification_bodies();
    // PDR 1 is removed first.
    let ies = flat_ies(bodies.last().expect("a modification"));
    let pdr = ies.iter().find(|(ie, _)| *ie == 1).expect("a Create PDR");
    let urrs = flat_ies(&pdr.1).into_iter().filter(|(ie, _)| *ie == 81);
    let urrs: Vec<Vec<u8>> = urrs.map(|(_, id)| id).collect();
    assert_eq!(urrs, [vec![0, 0, 0, 1], vec![0, 0, 1, 1]]);

    server.stop().await.ok();
    std::env::remove_var("PCF_URI");
    drop(upf);
    cancel_gsm_timer_for_test(&r);
    forget_seeded_session(&r);
}

/// Usage that the PCF had not taken survives a restart, and is then reported. A state file of
/// an older build has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_survives_a_restart_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let net = Net::new(12, session_limit(50_000)).await;
    let mut binding = net.binding();
    let used = usage_mon::Usage {
        total: 900,
        downlink: 900,
        ..Default::default()
    };
    binding.usage.pending.insert("month".into(), used);
    let part = usage_mon::Usage {
        total: 600,
        downlink: 600,
        ..Default::default()
    };
    binding.usage.unanswered = Some(usage_mon::Unanswered {
        idempotency_key: "k".into(),
        usage: [("month".into(), part)].into(),
    });
    let mut stored = serde_json::to_value(&binding).unwrap();
    let restored: context::PolicyBinding = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(restored.usage, binding.usage);
    assert_eq!(restored.pcc_decisions, binding.pcc_decisions);
    stored.as_object_mut().unwrap().remove("usage");
    let older: context::PolicyBinding = serde_json::from_value(stored).unwrap();
    assert_eq!(older.usage, Default::default());

    if let Ok(ctx) = smf_self().read() {
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.insert(net.reference.clone(), restored);
    }
    usage_mon::restored();
    net.until("the reports", |p| p.octets("month") == 900).await;
    // The one without an answer as it was, with its key, and then the rest.
    let updates = net.pcf().updates.clone();
    assert_eq!(updates.len(), 2);
    assert_eq!(updates[0].0, "retrans=true; idempotency-key=k");
    assert_eq!(octets_of(&updates[0].1, "month"), 600);
    assert!(!updates[1].0.contains("retrans"), "{updates:?}");
    assert_eq!(octets_of(&updates[1].1, "month"), 300);
    net.release().await;
}

/// The state file has the key and the usage of a report when the PCF gets it. Without a file
/// that can be written the report comes too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_is_on_disk_before_it_is_sent_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let dir = std::env::temp_dir().join(format!("smf-3157-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("state.json");
    let pcf = Arc::new(Mutex::new(Pcf {
        created: session_limit(50_000),
        ..Default::default()
    }));
    // Of each update, whether its key and its usage were in the file.
    let on_disk = Arc::new(Mutex::new(Vec::new()));
    let (serving, seen, file) = (pcf.clone(), on_disk.clone(), path.clone());
    let net = Net::with_pcf(1, pcf, move |req| {
        let mut pcf = serving.lock().unwrap();
        let answer = pcf.serve(&req);
        if req.header.uri.ends_with("/update") {
            let (info, body) = pcf.updates.last().unwrap();
            let key = info.rsplit('=').next().unwrap();
            let state = crate::context::state_records::file_for_test(&file).unwrap_or_default();
            let bindings = state["policyBindings"].as_object();
            let held = |b: &Value| {
                let held = &b["usage"]["unanswered"];
                held["idempotencyKey"] == key
                    && held["usage"]["month"]["total"] == octets_of(body, "month")
            };
            let held = bindings.is_some_and(|b| b.values().any(held));
            seen.lock().unwrap().push(held);
        }
        Box::pin(std::future::ready(answer))
    })
    .await;
    let handle = smf_self();
    handle.write().unwrap().set_state_file(path).unwrap();
    let seid = smf_n4_seid_for(&net.reference);
    let mut reported = 0;
    for seqn in 0..10 {
        usage_mon::on_session_report(seid, &usage_report(0x101, Some(seqn), 500));
        reported += 500;
        net.until("the report", |p| p.octets("month") == reported)
            .await;
        until("it is settled", || net.binding().usage.pending.is_empty()).await;
    }
    let before = std::mem::take(&mut *on_disk.lock().unwrap());
    // A file in the place of the directory: nothing can be written.
    until("the file is there", || {
        // A write may be under way.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::write(&dir, "").is_ok()
    })
    .await;
    usage_mon::on_session_report(seid, &usage_report(0x101, Some(10), 500));
    net.until("the report without a file", |p| p.octets("month") == 5500)
        .await;
    let without = on_disk.lock().unwrap().clone();
    handle.write().unwrap().clear_state_file_for_test();
    let _ = std::fs::remove_file(&dir);
    net.release().await;
    assert_eq!(before, [true; 10]);
    assert_eq!(without, [false]);
}

/// The whole of it with pcfd's own router, whose UDR gives the UE 6000 octets: the threshold
/// is reported, pcfd has nothing left to give, and its rule closes the gates at the UPF.
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allowance_of_pcfd_is_used_up_3157() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _pcfd = nextgcore_pcfd::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    nextgcore_pcfd::test_support::init_context();
    let used = Arc::new(Mutex::new(Value::Null));
    let sink = used.clone();
    let (socket, at) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let port = at.port();
    let udr = SbiServer::on_listener(SbiServerConfig::new(at), socket);
    udr.start(move |req: SbiRequest| {
        let answer = udr_and_nrf(&req, port, &sink);
        async move { answer }
    })
    .await
    .expect("the UDR starts");
    let _nrf =
        nextgcore_pcfd::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
    let pcf = Arc::new(Mutex::new(Pcf::default()));
    let net = Net::with_pcf(13, pcf, |req| {
        Box::pin(nextgcore_pcfd::app::pcf_sbi_request_handler(req))
    })
    .await;
    assert_eq!(net.urrs_for(OTHER), [1, 0x101]);
    net.uplink(OTHER, 7).await;
    let stopped = || {
        let rules = net.binding().pcc_sdf;
        let closed = |r: &pcc_sdf::SdfRule| r.ul_closed && r.dl_closed;
        rules.iter().any(closed)
    };
    until("the gates are closed", stopped).await;
    until("the UDR has it", || {
        used.lock().unwrap()["allowedUsage"]["totalVolume"] == 0
    })
    .await;
    assert_eq!(
        release_context(&net.reference, Release::ByNetwork)
            .await
            .status,
        204
    );
    settle_sm_policy_deletes_for_test().await;
    net.server.stop().await.ok();
    udr.stop().await.ok();
}

/// The UDR of one UE with a limit of 6000 octets for a session, and the NRF that has it.
/// `used` is the UsageMonData that was written.
fn udr_and_nrf(req: &SbiRequest, port: u16, used: &Mutex<Value>) -> SbiResponse {
    let path = req.header.uri.split('?').next().unwrap_or_default();
    let ok = |body: Value| SbiResponse::with_status(200).with_json_body(&body).unwrap();
    if path == "/nnrf-disc/v1/nf-instances" {
        let asked = req.http.params.get("target-nf-type").map(String::as_str);
        let found = match asked {
            Some("UDR") => json!([{
                "nfInstanceId": "udr", "nfType": "UDR", "ipv4Addresses": ["127.0.0.1"],
                "nfServices": [{
                    "serviceName": "nudr-dr", "scheme": "http",
                    "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
                }],
            }]),
            _ => json!([]),
        };
        return ok(json!({ "nfInstances": found }));
    }
    let Some((_, below)) = path.split_once("/sm-data") else {
        return SbiResponse::with_status(404);
    };
    if req.header.method == "PUT" {
        let body = req.http.content.as_deref().unwrap_or("null");
        *used.lock().unwrap() = serde_json::from_str(body).unwrap();
        return SbiResponse::with_status(204);
    }
    if !below.is_empty() {
        return SbiResponse::with_status(404);
    }
    let dnn = json!({ "internet": { "dnn": "internet" } });
    let limit = json!({ "limitId": "month", "usageLimit": { "totalVolume": 6000 } });
    ok(json!({
        "smPolicySnssaiData": { "01": { "snssai": { "sst": 1 }, "smPolicyDnnData": dnn } },
        "umDataLimits": { "month": limit },
    }))
}
