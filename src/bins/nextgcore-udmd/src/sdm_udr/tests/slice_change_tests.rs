//! #3959: the time of a change of the subscribed slices, from the change until the UE has
//! acknowledged it.

use super::*;

const SUPI: &str = "imsi-001010000039590";
const TIME: &str = "provisioningTime";

/// The am-data with the default slices `ssts`.
fn slices(ssts: &[u8]) -> Value {
    let list: Vec<Value> = ssts.iter().map(|sst| json!({ "sst": sst })).collect();
    json!({ "gpsis": ["msisdn-1"], "nssai": { "defaultSingleNssais": list } })
}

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

    async fn acknowledge(&self, body: Value) -> (u16, Value) {
        let path = format!("/nudm-sdm/v2/{SUPI}/am-data/subscribed-snssais-ack");
        let (status, body) = on_udm(&self.udm, "PUT", &path, body).await;
        (status, body["cause"].clone())
    }
}

/// The time is in the notification and in each answer until the UE has acknowledged that
/// change, also after a restart and with no subscription left. The next change has another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_change_has_a_time_until_it_is_acknowledged_3959() {
    let udr = keeping_udr().await;
    let _locks = setup(&udr.1).await;
    let file = temp_state_path("3959");
    init_state(Some(file.clone())).await.expect("state file");
    let rig = Rig::new(udr).await;
    let subscriptions = [rig.subscribe("am-data").await, rig.subscribe("nssai").await];
    assert_eq!(rig.time().await, Value::Null, "no change yet");

    // Another member has none.
    let mut other = slices(&[1]);
    other["gpsis"] = json!(["msisdn-2"]);
    let told = rig.change(other.clone()).await;
    assert_eq!(told["/am-data"]["newValue"], json!(["msisdn-2"]));
    assert_eq!(rig.time().await, Value::Null);
    rig.change(slices(&[1])).await;

    let told = rig.change(slices(&[1, 2])).await;
    let first = told["/am-data"]["newValue"][TIME].clone();
    assert!(first.is_string(), "{told:?}");
    assert_eq!(told["/nssai"]["newValue"][TIME], first);
    let old = &told["/am-data"]["origValue"];
    assert_eq!(*old, slices(&[1])["nssai"], "the old ones have none");
    assert_eq!(rig.time().await, first);

    let told = rig.change(slices(&[1, 2, 3])).await;
    let second = told["/am-data"]["newValue"][TIME].clone();
    assert!(second.is_string() && second != first, "{first} {second}");
    let ack = |time: &Value| json!({ TIME: time });
    assert_eq!(rig.acknowledge(ack(&first)).await.0, 204);
    assert_eq!(rig.time().await, second, "not for this one");
    let not_reached = json!({ TIME: second, "ueNotReachable": true });
    assert_eq!(rig.acknowledge(not_reached).await.0, 204);
    assert_eq!(rig.time().await, second);

    crash().await;
    init_state(Some(file.clone())).await.expect("state file");
    wait_idle().await;
    assert_eq!(rig.time().await, second, "after a restart");
    subscriptions.iter().for_each(|id| lapse(id));
    let client = crate::uecm::UdrClient::Live;
    sweep(crate::context::now_unix_secs(), &client).await;
    wait_idle().await;
    assert!(leg_token(SUPI).is_none());
    assert_eq!(rig.time().await, second, "without a subscription");

    assert_eq!(rig.acknowledge(ack(&second)).await.0, 204);
    assert_eq!(rig.time().await, Value::Null);
    assert_eq!(told_of(SUPI), None, "nothing is kept");
    assert_eq!(rig.acknowledge(ack(&second)).await.0, 204, "repeated");
    crash().await;
    init_state(Some(file)).await.expect("state file");
    assert_eq!(rig.time().await, Value::Null);
}

fn told_of(supi: &str) -> Option<Told> {
    super::told(supi)
}

/// What is no `AcknowledgeInfo` is refused and ends nothing, and only PUT is allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_wrong_acknowledgement_is_refused_3959() {
    let udr = keeping_udr().await;
    let _locks = setup(&udr.1).await;
    let rig = Rig::new(udr).await;
    rig.subscribe("am-data").await;
    rig.change(slices(&[2])).await;
    let time = rig.time().await;
    assert!(time.is_string());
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
    assert_eq!(rig.time().await, time);
}

/// A change that the UDM finds itself, because the UDR subscription was gone, has a time too.
/// Slices that are removed have none, and what is kept of a subscriber that is gone goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_missed_change_and_a_gone_subscriber_3959() {
    let udr = keeping_udr().await;
    let _locks = setup(&udr.1).await;
    let rig = Rig::new(udr).await;
    let id = rig.subscribe("am-data").await;
    set_leg(SUPI, None);
    rig.provision(slices(&[1, 2]));
    rig.seen.lock().unwrap().clear();
    reconcile(SUPI, GENERATION.load(Ordering::SeqCst)).await;
    wait_idle().await;
    let time = rig.time().await;
    assert!(time.is_string());
    assert_eq!(rig.told()["/am-data"]["newValue"][TIME], time);

    let mut none = slices(&[]);
    none.as_object_mut().expect("am-data").remove("nssai");
    rig.change(none).await;
    assert_eq!(slice_change::time_of(SUPI), None);
    rig.change(slices(&[4])).await;
    assert!(slice_change::time_of(SUPI).is_some());

    let path = format!("/nudm-sdm/v2/{SUPI}/sdm-subscriptions/{id}");
    assert_eq!(on_udm(&rig.udm, "DELETE", &path, Value::Null).await.0, 204);
    wait_idle().await;
    information::sweep_acknowledged().await;
    assert!(slice_change::time_of(SUPI).is_some(), "still a subscriber");
    rig.provision(Value::Null);
    information::sweep_acknowledged().await;
    assert_eq!(told_of(SUPI), None);
}

/// A change of the whole am-data changes the slices only if they differ in it.
#[test]
fn the_slices_in_a_whole_change_3959() {
    let whole = |old: Value, new: Value| {
        am_data(json!({"op": "REPLACE", "path": "", "origValue": old, "newValue": new}))
    };
    let mut other = slices(&[1]);
    other["gpsis"] = json!([]);
    let mut told = Told::default();
    let same = whole(slices(&[1]), other);
    assert_eq!(slice_change::note(&mut told, &same), None);
    assert_eq!(told, Told::default());

    let mut changes = whole(slices(&[1]), slices(&[2]));
    let time = slice_change::note(&mut told, &changes).expect("a change");
    assert_eq!(told.slices_changed.as_ref(), Some(&time));
    let am_data = changes.get_mut("am-data").expect("am-data");
    slice_change::put_into(am_data, "am-data", &time);
    assert_eq!(am_data[0]["newValue"]["nssai"][TIME], json!(time));
    assert_eq!(am_data[0]["origValue"], slices(&[1]));

    // In the same second: each change has a time of its own, a later one.
    let read = |time: &String| nextgcore_sbi::datetime::rfc3339_to_epoch(time);
    let next = slice_change::note(&mut told, &changes).expect("a change");
    let last = slice_change::note(&mut told, &changes).expect("a change");
    assert!(read(&time) < read(&next) && read(&next) < read(&last));

    let gone = whole(slices(&[2]), json!({}));
    assert_eq!(slice_change::note(&mut told, &gone), None);
    assert_eq!(told, Told::default());
}
