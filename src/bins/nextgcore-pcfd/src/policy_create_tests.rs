//! #3921 through pcfd's real router: the policy data of a UE changes while the AMF or the SMF
//! waits for the answer to its policy create. The UDR of the test holds its answer to the read
//! of the create back, and the consumer refuses an update of a policy that it does not have yet.

use std::sync::{Arc, Mutex, MutexGuard};

use super::tests::make_request;
use super::*;
use crate::sm_notify::{deliver, Attempt, SmNotify};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};
use tokio::sync::Semaphore;

const SM_POLICIES: &str = "/npcf-smpolicycontrol/v1/sm-policies";
const AM_POLICIES: &str = "/npcf-am-policy-control/v1/policies";

/// With their RFSP index.
const CATEGORIES: [(&str, u32); 3] = [("silver", 5), ("gold", 7), ("bronze", 9)];

struct Peers {
    /// How often the policy data of the UE changed at the UDR: online charging after the first
    /// change and no data for the DNN after the second, and one of [`CATEGORIES`].
    changed: Mutex<usize>,
    reads: Mutex<usize>,
    /// A permit for each read of the policy data that is answered.
    answers: Semaphore,
    /// The decision as the SMF or the AMF has it; none before the answer to its create.
    decision: Mutex<Option<Value>>,
    /// How many updates the consumer still refuses with 404 when it has the decision.
    late: Mutex<usize>,
    /// The status of the answer to each update.
    updates: Mutex<Vec<u16>>,
}

impl Peers {
    fn update(&self, body: &Value) -> u16 {
        let mut decision = self.decision.lock().unwrap();
        let mut late = self.late.lock().unwrap();
        let Some(decision) = decision.as_mut().filter(|_| *late == 0) else {
            *late = late.saturating_sub(1);
            return 404;
        };
        let sm = body.get("smPolicyDecision");
        crate::rule_status::merge_patch(decision, sm.unwrap_or(body));
        204
    }

    async fn serve(&self, req: SbiRequest, port: u16) -> SbiResponse {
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
        if path == "/consumer/update" {
            let body: Value = serde_json::from_str(req.http.content.as_deref().unwrap()).unwrap();
            let status = self.update(&body);
            self.updates.lock().unwrap().push(status);
            return SbiResponse::with_status(status);
        }
        let am = path.ends_with("/am-data");
        if am || path.ends_with("/sm-data") {
            // As it is when the request comes, however late the answer is.
            let changed = *self.changed.lock().unwrap();
            let online = changed > 0;
            *self.reads.lock().unwrap() += 1;
            self.answers.acquire().await.unwrap().forget();
            if am {
                return ok(&json!({ "subscCats": [CATEGORIES[changed].0] }));
            }
            let mut dnns = json!({});
            if changed < 2 {
                dnns["internet"] = json!({
                    "dnn": "internet", "online": online, "offline": !online,
                });
            }
            return ok(&json!({ "smPolicySnssaiData": { "01": {
                "snssai": { "sst": 1 }, "smPolicyDnnData": dnns,
            }}}));
        }
        SbiResponse::with_status(404)
    }
}

struct Net {
    peers: Arc<Peers>,
    _server: SbiServer,
    port: u16,
    supi: &'static str,
    _nrf: crate::test_support::NrfUriGuard,
    _guard: MutexGuard<'static, ()>,
}

#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
impl Net {
    async fn new(supi: &'static str) -> Self {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        crate::usage_mon::forget_all();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let peers = Arc::new(Peers {
            changed: Mutex::new(0),
            reads: Mutex::new(0),
            answers: Semaphore::new(0),
            decision: Mutex::new(None),
            late: Mutex::new(0),
            updates: Mutex::new(Vec::new()),
        });
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = addr.port();
        let _server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let serving = peers.clone();
        let handler = move |req: SbiRequest| {
            let peers = serving.clone();
            async move { peers.serve(req, port).await }
        };
        _server.start(handler).await.expect("peers start");
        let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
        Self {
            peers,
            _server,
            port,
            supi,
            _nrf,
            _guard,
        }
    }

    fn create(&self) -> tokio::task::JoinHandle<Value> {
        let body = self.sm_request();
        Self::post(SM_POLICIES, body)
    }

    fn create_am(&self) -> tokio::task::JoinHandle<Value> {
        let body = json!({
            "supi": self.supi, "suppFeat": "0", "rfsp": 1,
            "notificationUri": format!("http://127.0.0.1:{}/consumer", self.port),
        });
        Self::post(AM_POLICIES, body)
    }

    fn sm_request(&self) -> Value {
        json!({
            "supi": self.supi, "pduSessionId": 5, "pduSessionType": "IPV4", "dnn": "internet",
            "sliceInfo": { "sst": 1 }, "accessType": "3GPP_ACCESS", "ratType": "NR",
            "servingNetwork": { "mcc": "001", "mnc": "01" }, "suppFeat": "0",
            "notificationUri": format!("http://127.0.0.1:{}/consumer", self.port),
        })
    }

    fn post(path: &'static str, body: Value) -> tokio::task::JoinHandle<Value> {
        tokio::spawn(async move {
            let resp = pcf_sbi_request_handler(make_request("POST", path, Some(body))).await;
            assert_eq!(resp.status, 201, "{:?}", resp.http.content);
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap()
        })
    }

    /// The UDR has other data for the UE now, and tells the PCF.
    fn change(&self) -> tokio::task::JoinHandle<u16> {
        *self.peers.changed.lock().unwrap() += 1;
        let body = json!({ "ueId": self.supi, "reportId": "changed" });
        tokio::spawn(async move {
            let path = crate::policy_data_sub::test_notify_path();
            let request = make_request("POST", &path, Some(body));
            pcf_sbi_request_handler(request).await.status
        })
    }

    fn session(&self) -> crate::context::PcfSess {
        let pcf = pcf_self();
        let ctx = pcf.read().unwrap();
        let ue = ctx.ue_sm_find_by_supi(self.supi).expect("the UE");
        ctx.sess_find_by_id(ue.sess_ids[0]).expect("the session")
    }

    fn updates(&self) -> Vec<u16> {
        self.peers.updates.lock().unwrap().clone()
    }

    fn rfsp_at_the_amf(&self) -> Value {
        self.peers
            .decision
            .lock()
            .unwrap()
            .as_ref()
            .expect("a policy")["rfsp"]
            .clone()
    }

    fn online_at_the_smf(&self) -> bool {
        let decision = self.peers.decision.lock().unwrap();
        online(decision.as_ref().expect("the SMF has a decision"))
    }
}

fn online(decision: &Value) -> bool {
    let of = decision["chgDecs"].as_object();
    of.is_some_and(|of| of.values().any(|c| c["online"] == true))
}

async fn until(what: &str, mut is: impl FnMut() -> bool) {
    for _ in 0..3000 {
        if is() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not within 30 s: {what}");
}

/// The data changes when the create has read it; then the create has its answer.
async fn change_during(net: &Net) -> tokio::task::JoinHandle<u16> {
    until("the create reads the policy data", || {
        *net.peers.reads.lock().unwrap() == 1
    })
    .await;
    let change = net.change();
    // It need not wait for the create, but a PCF that does so is not wrong.
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while !change.is_finished() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // The read of the create first, then any other.
    net.peers.answers.add_permits(1000);
    change
}

/// The create has read the data from before the change, and is answered with it. The answer is at
/// the SMF after the first update.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn a_change_during_the_create_reaches_the_smf_3921() {
    let net = Net::new("imsi-001010000039210").await;
    let create = net.create();
    let change = change_during(&net).await;
    let created = create.await.unwrap();
    assert!(!online(&created), "read before the change: {created}");
    assert_eq!(change.await.unwrap(), 204);
    until("an update", || !net.updates().is_empty()).await;
    *net.peers.decision.lock().unwrap() = Some(created);
    until("the SMF has the new decision", || net.online_at_the_smf()).await;
}

/// The policy data of the DNN goes. An open create has none yet, so it is no change for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn data_that_goes_during_the_create_goes_at_the_smf_3921() {
    let net = Net::new("imsi-001010000039218").await;
    *net.peers.changed.lock().unwrap() = 1;
    let create = net.create();
    let change = change_during(&net).await;
    let created = create.await.unwrap();
    assert!(online(&created), "read before the change: {created}");
    *net.peers.decision.lock().unwrap() = Some(created);
    assert_eq!(change.await.unwrap(), 204);
    until("the SMF has the new decision", || !net.online_at_the_smf()).await;
}

/// The update is sooner at the SMF than the answer to the create: it is sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn an_update_that_overtakes_the_answer_is_sent_again_3921() {
    let net = Net::new("imsi-001010000039211").await;
    net.peers.answers.add_permits(1000);
    *net.peers.late.lock().unwrap() = 2;
    let created = net.create().await.unwrap();
    *net.peers.decision.lock().unwrap() = Some(created);
    assert_eq!(net.change().await.unwrap(), 204);
    until("the SMF has the new decision", || net.online_at_the_smf()).await;
    assert_eq!(net.updates(), [404, 404, 204]);
    // The SMF knows the policy now, so its 404 says that the policy is gone.
    *net.peers.late.lock().unwrap() = usize::MAX;
    let (id, kind) = (net.session().id, SmNotify::Decision);
    assert_eq!(deliver(id, kind, "test").await, Attempt::Refused);
    assert_eq!(net.updates(), [404, 404, 204, 404]);
}

/// An SMF that does not have the policy is not asked for ever, and not for a policy that is
/// deleted here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn the_updates_after_a_create_end_3921() {
    let net = Net::new("imsi-001010000039212").await;
    net.peers.answers.add_permits(1000);
    net.create().await.unwrap();
    let sess = net.session();
    let update = || {
        let sending = deliver(sess.id, SmNotify::Decision, "test");
        tokio::time::timeout(Duration::from_secs(60), sending)
    };
    assert_eq!(update().await.expect("it ends"), Attempt::Refused);
    // After 0.1, 0.3, 0.7, 1.5, 3.1 and 6.3 s.
    let sent = net.updates();
    assert!(sent.len() <= 7, "{sent:?}");

    drop(crate::policy_create::OpenSm::begin(&sess, net.supi));
    let remove = async {
        until("an update", || net.updates().len() > sent.len()).await;
        let removed = pcf_self().read().unwrap().sess_remove_with_apps(sess.id);
        assert!(removed.is_some());
    };
    let (ended, ()) = tokio::join!(update(), remove);
    assert_eq!(ended.expect("it ends"), Attempt::Over);
    let pcf = pcf_self();
    let found = pcf.read().unwrap().sess_find_by_id(sess.id);
    assert!(found.is_none(), "the policy came back");
}

/// The decision that is sent anew with its answer awaited (a changed Session-AMBR).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn a_404_right_after_the_create_is_no_lost_association_3921() {
    use sbi_path::{post_current_decision, PostedDecision};
    let net = Net::new("imsi-001010000039216").await;
    net.peers.answers.add_permits(1000);
    net.create().await.unwrap();
    let sess = net.session();
    // Open again, so that the time since the answer is this test's.
    drop(crate::policy_create::OpenSm::begin(&sess, net.supi));
    assert!(post_current_decision(&sess, "test").await.is_err());
    until("a 404 is a refusal", || !sess.create.answer_on_its_way()).await;
    let late = post_current_decision(&sess, "test").await;
    assert!(matches!(late, Ok(PostedDecision::Gone)));

    // The SMF takes one, so its next 404 is a refusal at once.
    drop(crate::policy_create::OpenSm::begin(&sess, net.supi));
    *net.peers.decision.lock().unwrap() = Some(json!({}));
    let taken = post_current_decision(&sess, "test").await;
    assert!(matches!(taken, Ok(PostedDecision::Delivered { .. })));
    *net.peers.late.lock().unwrap() = usize::MAX;
    let gone = post_current_decision(&sess, "test").await;
    assert!(matches!(gone, Ok(PostedDecision::Gone)));
}

fn categories() -> impl Drop {
    let of = |(name, rfsp)| json!({ "category": name, "rfsp": rfsp });
    crate::test_support::am_categories(json!(CATEGORIES.map(of)))
}

/// The AM policy, whose data is read before there is an association.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn a_change_during_the_create_reaches_the_amf_3921() {
    let net = Net::new("imsi-001010000039213").await;
    let _categories = categories();
    let create = net.create_am();
    let change = change_during(&net).await;
    let created = create.await.unwrap();
    assert_eq!(created["rfsp"], 5, "read before the change: {created}");
    *net.peers.decision.lock().unwrap() = Some(created);
    assert_eq!(change.await.unwrap(), 204);
    until("the AMF has the new policy", || net.rfsp_at_the_amf() == 7).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn an_am_update_that_overtakes_the_answer_is_sent_again_3921() {
    let net = Net::new("imsi-001010000039214").await;
    let _categories = categories();
    net.peers.answers.add_permits(1000);
    *net.peers.late.lock().unwrap() = 2;
    let created = net.create_am().await.unwrap();
    *net.peers.decision.lock().unwrap() = Some(created);
    assert_eq!(net.change().await.unwrap(), 204);
    until("the AMF has the new policy", || net.rfsp_at_the_amf() == 7).await;
    assert_eq!(net.updates(), [404, 404, 204]);
    // The AMF knows the policy now, so its 404 says that the policy is gone.
    *net.peers.late.lock().unwrap() = usize::MAX;
    let ue_am = pcf_self().read().unwrap().ue_am_find_by_supi(net.supi);
    assert_eq!(net.change().await.unwrap(), 204);
    until("one more update", || net.updates().len() > 3).await;
    // Free when the update in work has ended.
    let _turn = ue_am
        .expect("the association")
        .notify_order
        .lock_owned()
        .await;
    assert_eq!(net.updates(), [404, 404, 204, 404]);
}

/// The AMF has deleted the policy: its 404 ends the updates, and the policy stays deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn the_am_updates_end_with_the_policy_3921() {
    let net = Net::new("imsi-001010000039215").await;
    let _categories = categories();
    net.peers.answers.add_permits(1000);
    net.create_am().await.unwrap();
    let find = || pcf_self().read().unwrap().ue_am_find_by_supi(net.supi);
    let ue_am = find().expect("the association");
    assert_eq!(net.change().await.unwrap(), 204);
    until("an update", || !net.updates().is_empty()).await;
    let before = net.updates().len();
    pcf_self().read().unwrap().ue_am_remove(ue_am.id);
    // Free when the update in work has ended.
    let turn = tokio::time::timeout(Duration::from_secs(30), ue_am.notify_order.lock());
    let _turn = turn.await.expect("the updates end");
    // One may be on its way when the policy goes, and one more is sent after the wait.
    let sent = net.updates();
    assert!(sent.len() <= before + 2, "{before} before: {sent:?}");
    assert!(sent.iter().all(|s| *s == 404), "{sent:?}");
    assert!(find().is_none(), "the policy came back");
}

/// Two changes while the AMF does not know the policy yet: the first is not sent after the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn am_updates_keep_their_order_3921() {
    let net = Net::new("imsi-001010000039217").await;
    let _categories = categories();
    net.peers.answers.add_permits(1000);
    *net.peers.late.lock().unwrap() = usize::MAX;
    let created = net.create_am().await.unwrap();
    *net.peers.decision.lock().unwrap() = Some(created);
    assert_eq!(net.change().await.unwrap(), 204);
    // The next one is 0.4 s after the third.
    until("three updates", || net.updates().len() >= 3).await;
    *net.peers.late.lock().unwrap() = 0;
    assert_eq!(net.change().await.unwrap(), 204);
    let taken = || net.updates().iter().filter(|s| **s == 204).count();
    until("both changes are at the AMF", || taken() == 2).await;
    assert_eq!(net.rfsp_at_the_amf(), 9, "{:?}", net.updates());
}
