//! #3959, #3971: the mark of a change of the subscribed slices goes from the UDR to the consumers,
//! and the acknowledgement of it to the UDR.

use super::*;

const SUPI: &str = "imsi-001010000039590";
const TIME: &str = "provisioningTime";

/// The am-data with the default slices `ssts`.
fn slices(ssts: &[u8]) -> Value {
    let list: Vec<Value> = ssts.iter().map(|sst| json!({ "sst": sst })).collect();
    json!({ "gpsis": ["msisdn-1"], "nssai": { "defaultSingleNssais": list } })
}

/// The slices as the UDR has them with a mark.
fn marked(ssts: &[u8], time: &str) -> Value {
    let mut am_data = slices(ssts);
    am_data["nssai"][TIME] = time.into();
    am_data
}

const FIRST: &str = "2026-12-30T08:00:01Z";
const SECOND: &str = "2026-12-30T08:00:02Z";

struct Rig {
    udr: Arc<Mutex<KeepingUdr>>,
    udm: String,
    consumer: String,
    seen: Seen,
    _servers: [SbiServer; 3],
}

impl Rig {
    async fn new(udr: (SbiServer, String, Arc<Mutex<KeepingUdr>>)) -> Self {
        let (udm_server, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let (consumer_server, consumer, seen) = stub(204).await;
        let rig = Self {
            udr: udr.2,
            udm,
            consumer,
            seen,
            _servers: [udr.0, udm_server, consumer_server],
        };
        rig.provision(slices(&[1]));
        rig
    }

    fn provision(&self, am_data: Value) -> Option<Value> {
        let path = udr_data_path(SUPI, "am-data");
        self.udr.lock().unwrap().docs.insert(path, am_data)
    }

    async fn subscribe(&self, data_set: &str) -> String {
        let callback = format!("{}/{data_set}", self.consumer);
        let answer = subscribe_as(&self.udm, SUPI, "amf-1", data_set, &callback, json!({}));
        let id = id_of(answer.await);
        wait_idle().await;
        id
    }

    /// The am-data changes to `new`: the change that each callback was told.
    async fn change(&self, new: Value) -> BTreeMap<String, Value> {
        let old = self.provision(new.clone()).expect("provisioned");
        self.seen.lock().unwrap().clear();
        let token = leg_token(SUPI).expect("a leg");
        let callback = format!("{}{}", self.udm, data_change_path(SUPI, &token));
        let notify = udr_notify(SUPI, &callback, &old, &new);
        assert_eq!(post(&callback, &notify).await, 204);
        wait_idle().await;
        self.told()
    }

    fn told(&self) -> BTreeMap<String, Value> {
        let change = |body: Value| body["notifyItems"][0]["changes"][0].clone();
        let told = requests(&self.seen, "POST").into_iter();
        told.map(|(path, body)| (path, change(body))).collect()
    }

    /// The time in the am-data, in the nssai and in the data sets: it is the same in each.
    async fn time(&self) -> Value {
        let mut times = Vec::new();
        for (path, nssai) in [
            ("/am-data", "/nssai"),
            ("/nssai", ""),
            ("?dataset-names=AM", "/amData/nssai"),
        ] {
            // Our stand-in has the same path for one data set and for several.
            if path.starts_with('?') {
                let am_data = self.provision(Value::Null).expect("provisioned");
                let all = "/nudr-dr/v2/subscription-data/SUPI/provisioned-data";
                let sets = json!({ "amData": am_data });
                let mut udr = self.udr.lock().unwrap();
                udr.docs.insert(udr_data_path(SUPI, "am-data"), am_data);
                udr.docs.insert(all.replace("SUPI", SUPI), sets);
            }
            let path = format!("/nudm-sdm/v2/{SUPI}{path}");
            let (status, body) = on_udm(&self.udm, "GET", &path, Value::Null).await;
            assert_eq!(status, 200, "{path}");
            times.push(body.pointer(nssai).expect("the slices")[TIME].clone());
        }
        assert!(times.iter().all(|time| *time == times[0]), "{times:?}");
        times.remove(0)
    }

    /// The acknowledgement that the UDR has.
    fn acknowledged(&self) -> Option<Value> {
        let path = udr_data_path(SUPI, "am-data").replace(
            "provisioned-data/am-data",
            "ue-update-confirmation-data/subscribed-snssais",
        );
        self.udr.lock().unwrap().docs.remove(&path)
    }

    async fn acknowledge(&self, body: Value) -> (u16, Value) {
        let path = format!("/nudm-sdm/v2/{SUPI}/am-data/subscribed-snssais-ack");
        let (status, body) = on_udm(&self.udm, "PUT", &path, body).await;
        (status, body["cause"].clone())
    }
}

/// The mark of the UDR is in the notification, in the new slices only, and in each answer. The
/// UDM keeps none: when the UDR has none any more, that is no change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_mark_of_the_udr_goes_to_the_consumers_3959() {
    let udr = keeping_udr().await;
    let _locks = setup(&udr.1).await;
    let file = temp_state_path("3959");
    init_state(Some(file.clone())).await.expect("state file");
    let rig = Rig::new(udr).await;
    rig.subscribe("am-data").await;
    rig.subscribe("nssai").await;
    assert_eq!(rig.time().await, Value::Null, "no change yet");

    let told = rig.change(marked(&[1, 2], FIRST)).await;
    assert_eq!(told["/am-data"]["newValue"][TIME], FIRST, "{told:?}");
    assert_eq!(told["/nssai"]["newValue"][TIME], FIRST, "{told:?}");
    let old = &told["/am-data"]["origValue"];
    assert_eq!(*old, slices(&[1])["nssai"], "the old ones have none");
    assert_eq!(rig.time().await, FIRST);
    let docs = super::told(SUPI).expect("told").docs;
    assert_eq!(docs["am-data"], slices(&[1, 2]));

    // The acknowledgement ends the mark at the UDR. The UDM reads the data after a restart, or
    // when its subscription at the UDR is made again, and finds no change.
    rig.provision(slices(&[1, 2]));
    crash().await;
    init_state(Some(file)).await.expect("state file");
    set_leg(SUPI, None);
    rig.seen.lock().unwrap().clear();
    reconcile(SUPI, GENERATION.load(Ordering::SeqCst)).await;
    wait_idle().await;
    assert_eq!(rig.told(), BTreeMap::new());
    assert_eq!(rig.time().await, Value::Null);

    // A change that it finds that way has the mark, too.
    rig.provision(marked(&[3], SECOND));
    set_leg(SUPI, None);
    reconcile(SUPI, GENERATION.load(Ordering::SeqCst)).await;
    wait_idle().await;
    let told = rig.told();
    assert_eq!(told["/am-data"]["newValue"], marked(&[3], SECOND)["nssai"]);
    assert_eq!(told["/nssai"]["newValue"][TIME], SECOND);
    let docs = super::told(SUPI).expect("told").docs;
    assert_eq!(docs["am-data"], slices(&[3]));
}

/// A UDR of an older version marks nothing and does not have the resource: the change is told as
/// before, and the AMF that acknowledges one all the same does not have to repeat it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_udr_of_an_older_version_marks_nothing_3971() {
    let udr = keeping_udr().await;
    let _locks = setup(&udr.1).await;
    let rig = Rig::new(udr).await;
    rig.subscribe("am-data").await;
    let told = rig.change(slices(&[4])).await;
    assert_eq!(told["/am-data"]["newValue"], slices(&[4])["nssai"]);
    assert_eq!(rig.time().await, Value::Null);
    let (_old, base, _) = stub(404).await;
    let port = base.rsplit(':').next().expect("port");
    std::env::set_var("UDR_SBI_PORT", port);
    assert_eq!(rig.acknowledge(json!({ TIME: FIRST })).await.0, 204);
}

/// The acknowledgement goes to the UDR with the time that the AMF gave. The AMF is told when the
/// UDR did not take it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_acknowledgement_goes_to_the_udr_3971() {
    let udr = keeping_udr().await;
    let _locks = setup(&udr.1).await;
    let rig = Rig::new(udr).await;
    let not_reached = json!({ TIME: FIRST, "ueNotReachable": true });
    assert_eq!(rig.acknowledge(not_reached).await.0, 204);
    assert_eq!(rig.acknowledged(), None);
    assert_eq!(rig.acknowledge(json!({ TIME: FIRST })).await.0, 204);
    let ack = json!({ TIME: FIRST, "ueUpdateStatus": "ACK_RECEIVED" });
    assert_eq!(rig.acknowledged(), Some(ack));

    rig.udr.lock().unwrap().down = true;
    let failed = (502, json!("INBOUND_SERVER_ERROR"));
    assert_eq!(rig.acknowledge(json!({ TIME: FIRST })).await, failed);
}

/// What is no `AcknowledgeInfo` is refused and does not reach the UDR, and only PUT is allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_wrong_acknowledgement_is_refused_3959() {
    let udr = keeping_udr().await;
    let _locks = setup(&udr.1).await;
    let rig = Rig::new(udr).await;
    for (body, cause) in [
        (json!({}), "MANDATORY_IE_MISSING"),
        (json!([]), "MANDATORY_IE_MISSING"),
        (json!({ TIME: 7 }), "MANDATORY_IE_INCORRECT"),
        (json!({ TIME: "yesterday" }), "MANDATORY_IE_INCORRECT"),
    ] {
        let answer = rig.acknowledge(body.clone()).await;
        assert_eq!(answer, (400, json!(cause)), "{body}");
    }
    let path = format!("/nudm-sdm/v2/{SUPI}/am-data/subscribed-snssais-ack");
    for method in ["GET", "POST", "DELETE"] {
        let (status, _) = on_udm(&rig.udm, method, &path, Value::Null).await;
        assert_eq!(status, 405, "{method}");
    }
    assert_eq!(rig.acknowledged(), None);
}

/// A change of the whole am-data has the mark in its slices.
#[test]
fn the_mark_in_a_whole_change_3959() {
    let whole = |new: Value| {
        am_data(json!({"op": "REPLACE", "path": "", "origValue": slices(&[1]), "newValue": new}))
    };
    let mut changes = whole(marked(&[2], FIRST));
    let time = slice_change::of_changes(&mut changes);
    assert_eq!(time.as_deref(), Some(FIRST));
    assert_eq!(changes, whole(slices(&[2])));
    slice_change::put_into(changes.get_mut("am-data").unwrap(), "am-data", FIRST);
    assert_eq!(changes, whole(marked(&[2], FIRST)));
    for new in [slices(&[2]), json!({})] {
        let mut changes = whole(new.clone());
        assert_eq!(slice_change::of_changes(&mut changes), None);
        slice_change::put_into(changes.get_mut("am-data").unwrap(), "am-data", FIRST);
        let has_time = changes["am-data"][0].to_string().contains(TIME);
        assert_eq!(has_time, new.get("nssai").is_some());
    }
}
