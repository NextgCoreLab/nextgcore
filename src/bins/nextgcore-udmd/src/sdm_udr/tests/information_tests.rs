//! #2790: the information for the UE itself, from the UDR to the AMF.

use super::*;
use crate::sdm_udr::information::{self, Kind};

/// An AUSF that protects with a rising counter. It answers `status` while that is not 200.
#[derive(Default)]
struct Ausf {
    status: u16,
    slow_ms: u64,
    counter: u16,
    asked: usize,
    now: usize,
    most_at_once: usize,
}

/// Takes the address of the AUSF back at the end of a test.
struct AusfAddress;

impl Drop for AusfAddress {
    fn drop(&mut self) {
        for name in ["AUSF_SBI_ADDR", "AUSF_SBI_PORT"] {
            std::env::remove_var(name);
        }
    }
}

struct Rig {
    udr: Arc<Mutex<KeepingUdr>>,
    ausf: Arc<Mutex<Ausf>>,
    udm: String,
    _servers: Vec<SbiServer>,
    _ausf_address: AusfAddress,
    _locks: (
        tokio::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
    ),
}

const PEI: &str = "imeisv-1234567890123456";
const XMAC: &str = "0f0e0d0c0b0a09080706050403020100";

fn steering(mnc: &str) -> Value {
    json!({"steeringContainer": [{"plmnId": {"mcc": "001", "mnc": mnc}}], "ackInd": true})
}

fn parameters(routing_id: &str) -> Value {
    json!({"upuDataList": [{"routingId": routing_id}], "upuAckInd": true})
}

fn am_data_path(supi: &str) -> String {
    udr_data_path(supi, "am-data")
}

impl Rig {
    async fn new() -> Self {
        let (udr_server, udr_base, udr) = keeping_udr().await;
        let locks = setup(&udr_base).await;
        let (udm_server, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let ausf = Arc::new(Mutex::new(Ausf {
            status: 200,
            ..Ausf::default()
        }));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let state = ausf.clone();
        server
            .start(move |req: SbiRequest| {
                let state = state.clone();
                async move {
                    let slow = {
                        let mut ausf = state.lock().unwrap();
                        ausf.asked += 1;
                        ausf.now += 1;
                        ausf.most_at_once = ausf.most_at_once.max(ausf.now);
                        ausf.slow_ms
                    };
                    tokio::time::sleep(Duration::from_millis(slow)).await;
                    let mut ausf = state.lock().unwrap();
                    ausf.now -= 1;
                    if ausf.status != 200 {
                        return SbiResponse::with_status(ausf.status);
                    }
                    ausf.counter += 1;
                    let kind = if req.header.uri.ends_with("/ue-sor") {
                        "sor"
                    } else {
                        "upu"
                    };
                    let name = |ie: &str| ie.replace("KIND", kind);
                    let counter = format!("{:04x}", ausf.counter);
                    let mut answer = json!({});
                    answer[name("KINDMacIausf")] = "00112233445566778899aabbccddeeff".into();
                    answer[name("KINDXmacIue")] = XMAC.into();
                    answer[if kind == "sor" {
                        "counterSor"
                    } else {
                        "counterUpu"
                    }] = counter.into();
                    SbiResponse::ok().with_json_body(&answer).unwrap()
                }
            })
            .await
            .expect("ausf starts");
        wait_listening(addr).await;
        std::env::set_var("AUSF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("AUSF_SBI_PORT", addr.port().to_string());
        Self {
            udr,
            ausf,
            udm,
            _servers: vec![udr_server, udm_server, server],
            _ausf_address: AusfAddress,
            _locks: locks,
        }
    }

    fn ausf(&self) -> std::sync::MutexGuard<'_, Ausf> {
        self.ausf.lock().unwrap()
    }

    /// The am-data of `supi` in the UDR is `doc` from now on; `null` for no subscriber.
    fn provision(&self, supi: &str, doc: Value) {
        self.udr
            .lock()
            .unwrap()
            .docs
            .insert(am_data_path(supi), doc);
    }

    /// The am-data of `supi` changes to `new`, and the UDR tells the UDM.
    async fn change(&self, supi: &str, new: Value) {
        let old = self
            .udr
            .lock()
            .unwrap()
            .docs
            .get(&am_data_path(supi))
            .cloned();
        let old = old.unwrap_or(gpsis(1));
        self.provision(supi, new.clone());
        let token = leg_token(supi).expect("leg");
        let callback = format!("{}{}", self.udm, data_change_path(supi, &token));
        let notify = udr_notify(supi, &callback, &old, &new);
        assert_eq!(post(&callback, &notify).await, 204);
    }

    /// AMF `nf` registers for `supi`, which uses the device `pei` there.
    async fn register(&self, supi: &str, access: &str, nf: &str, pei: Option<&str>) {
        register_amf(&self.udm, supi, access, nf).await;
        if let Some(pei) = pei {
            let path = format!("/nudr-dr/v2/subscription-data/{supi}/context-data/{access}");
            let mut udr = self.udr.lock().unwrap();
            udr.docs.get_mut(&path).expect("registered")["pei"] = pei.into();
        }
    }

    async fn subscribe(&self, supi: &str, nf: &str, callback: &str) -> String {
        let id = id_of(subscribe_as(&self.udm, supi, nf, "am-data", callback, json!({})).await);
        wait_idle().await;
        id
    }

    /// The am-data that an AMF gets for a registration of `supi`.
    async fn am_data(&self, supi: &str) -> Value {
        let path = format!("/nudm-sdm/v2/{supi}/am-data");
        let (status, body) = on_udm(&self.udm, "GET", &path, Value::Null).await;
        assert_eq!(status, 200);
        body
    }

    async fn acknowledge(&self, supi: &str, body: Value) -> u16 {
        let path = format!("/nudm-sdm/v2/{supi}/am-data/upu-ack");
        on_udm(&self.udm, "PUT", &path, body).await.0
    }
}

/// The changes that `seen` answered `status` to, of each notification.
fn changes(seen: &Answered, status: u16) -> Vec<Value> {
    let seen = seen.lock().unwrap();
    let of = seen.iter().filter(|(answer, _)| *answer == status);
    of.map(|(_, n)| n["notifyItems"][0]["changes"].clone())
        .collect()
}

fn waiting(supi: &str) -> Vec<String> {
    let told = told(supi).unwrap_or_default();
    told.waiting.into_keys().collect()
}

/// `info` as it leaves the UDM: with the MAC and the counter of the AUSF.
fn assert_protected(info: &Value, unprotected: &Value) {
    for (member, value) in unprotected.as_object().expect("members") {
        assert_eq!(info[member], *value);
    }
    let mac = info.get("sorMacIausf").or(info.get("upuMacIausf"));
    assert_eq!(mac, Some(&json!("00112233445566778899aabbccddeeff")));
    assert!(info.get("countersor").or(info.get("counterUpu")).is_some());
    assert!(info["provisioningTime"].is_string());
}

fn answering(status: u16) -> Arc<std::sync::atomic::AtomicU16> {
    Arc::new(status.into())
}

/// Wait until `there` is true.
async fn until(there: impl Fn() -> bool) {
    for _ in 0..2_000 {
        if there() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("waited for 10 seconds");
}

/// The changes without the information for the UE, and what of that changed.
#[test]
fn the_information_for_the_ue_is_taken_out_of_the_changes_2790() {
    let whole = |old: Value, new: Value| json!({"op": "REPLACE", "path": "", "origValue": old, "newValue": new});
    let mut a = steering("01");
    a["gpsis"] = "x".into();
    let other = json!({"op": "ADD", "path": "/gpsis", "newValue": []});
    for (change, left, kinds) in [
        (other.clone(), Some(other), vec![]),
        (
            json!({"op": "ADD", "path": "/sorInfo", "newValue": steering("01")}),
            None,
            vec![Kind::Sor],
        ),
        (
            json!({"op": "REMOVE", "path": "/upuInfo", "origValue": parameters("1")}),
            None,
            vec![Kind::Upu],
        ),
        (
            json!({"op": "REPLACE", "path": "/upuInfo/upuDataList", "newValue": []}),
            None,
            vec![Kind::Upu],
        ),
        (
            whole(json!({"a": 1}), json!({"a": 2, "sorInfo": steering("01")})),
            Some(whole(json!({"a": 1}), json!({"a": 2}))),
            vec![Kind::Sor],
        ),
        (
            whole(json!({"a": 1, "upuInfo": 1}), json!({"a": 1, "upuInfo": 2})),
            None,
            vec![Kind::Upu],
        ),
        (
            whole(json!({"a": 1, "upuInfo": 1}), json!({"a": 2, "upuInfo": 1})),
            Some(whole(json!({"a": 1}), json!({"a": 2}))),
            vec![],
        ),
    ] {
        let mut changes = am_data(change.clone());
        let changed = information::take_out(&mut changes);
        assert_eq!(changed.into_iter().collect::<Vec<_>>(), kinds, "{change}");
        let expected = left.map(am_data).unwrap_or_default();
        assert_eq!(changes, expected, "{change}");
    }
}

/// A change goes to the AMF that is registered for the UE, protected; the other
/// subscribers get the other changes only, and nobody anything unprotected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_change_goes_protected_to_the_registered_amf_2790() {
    let rig = Rig::new().await;
    let supi = "imsi-001010000279001";
    let (_a, amf, at_amf) = scripted_consumer(vec![], answering(204)).await;
    let (_b, old, at_old) = scripted_consumer(vec![], answering(204)).await;
    let (_c, nef, at_nef) = scripted_consumer(vec![], answering(204)).await;
    rig.register(supi, "amf-3gpp-access", "amf-a", Some(PEI))
        .await;
    for (nf, callback) in [("amf-a", &amf), ("amf-old", &old), ("nef", &nef)] {
        rig.subscribe(supi, nf, callback).await;
    }
    let mut new = gpsis(2);
    new["sorInfo"] = steering("01");
    new["upuInfo"] = parameters("12");
    rig.change(supi, new.clone()).await;
    wait_idle().await;
    assert!(waiting(supi).is_empty());
    let mut told = changes(&at_amf, 204);
    let plain = json!([{"op": "REPLACE", "path": "/gpsis",
        "newValue": gpsis(2)["gpsis"], "origValue": gpsis(1)["gpsis"]}]);
    assert_eq!(
        (changes(&at_old, 204), changes(&at_nef, 204)),
        (vec![plain.clone()], vec![plain.clone()])
    );
    told.retain(|changes| *changes != plain);
    let [info] = &told[..] else {
        panic!("one notification with the information: {told:?}");
    };
    for (change, (path, unprotected)) in info
        .as_array()
        .unwrap()
        .iter()
        .zip([("/sorInfo", &new["sorInfo"]), ("/upuInfo", &new["upuInfo"])])
    {
        assert_eq!(
            (&change["op"], &change["path"]),
            (&json!("ADD"), &json!(path))
        );
        assert_protected(&change["newValue"], unprotected);
        assert!(change.get("origValue").is_none());
    }
    assert_eq!(info.as_array().unwrap().len(), 2);

    // Withdrawn: there is nothing to send, and the AUSF is not asked.
    let asked = rig.ausf().asked;
    rig.change(supi, gpsis(2)).await;
    wait_idle().await;
    assert_eq!((rig.ausf().asked, changes(&at_amf, 204).len()), (asked, 2));
    // No AMF is registered: it goes with the next registration.
    purge_amf(&rig.udm, supi, "amf-3gpp-access").await;
    rig.subscribe(supi, "amf-a", &amf).await;
    rig.change(supi, new.clone()).await;
    wait_idle().await;
    assert_eq!((rig.ausf().asked, changes(&at_amf, 204).len()), (asked, 2));
    // Nor when the record of the purged AMF is kept (TS 29.505).
    let path = format!("/nudr-dr/v2/subscription-data/{supi}/context-data/amf-3gpp-access");
    let purged = json!({"amfInstanceId": "amf-a", "purgeFlag": true});
    rig.udr.lock().unwrap().docs.insert(path, purged);
    new["sorInfo"] = steering("02");
    rig.change(supi, new).await;
    wait_idle().await;
    assert_eq!((rig.ausf().asked, changes(&at_amf, 204).len()), (asked, 2));
    assert!(waiting(supi).is_empty());
    crash().await;
}

/// An AUSF that does not answer holds up no other change, and is asked again. After the
/// limits the change goes with the next registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_failure_of_the_ausf_loses_no_change_2790() {
    let rig = Rig::new().await;
    let supi = "imsi-001010000279002";
    let (_a, amf, at_amf) = scripted_consumer(vec![], answering(204)).await;
    rig.register(supi, "amf-3gpp-access", "amf-a", Some(PEI))
        .await;
    rig.subscribe(supi, "amf-a", &amf).await;
    rig.ausf().status = 503;
    let mut new = gpsis(2);
    new["sorInfo"] = steering("01");
    rig.change(supi, new.clone()).await;
    wait_answers(&at_amf, 204, 1).await;
    assert_eq!(changes(&at_amf, 204)[0][0]["path"], "/gpsis");
    // A registration meanwhile has the am-data without it.
    assert_eq!(rig.am_data(supi).await, gpsis(2));
    assert_eq!(waiting(supi), ["sorInfo"]);
    rig.ausf().status = 200;
    wait_idle().await;
    let told = changes(&at_amf, 204);
    assert_eq!(told.len(), 2);
    assert_protected(&told[1][0]["newValue"], &new["sorInfo"]);
    assert!(waiting(supi).is_empty());

    // The limits are used up.
    RETRY_WINDOW_MS.store(0, Ordering::SeqCst);
    rig.ausf().status = 503;
    rig.ausf().asked = 0;
    new["sorInfo"] = steering("02");
    rig.change(supi, new.clone()).await;
    wait_idle().await;
    assert_eq!(rig.ausf().asked, RETRY_MIN_TRIES as usize);
    assert_eq!((waiting(supi).len(), changes(&at_amf, 204).len()), (0, 2));
    // An AUSF without the key of the UE has none a second later either.
    (rig.ausf().status, rig.ausf().asked) = (404, 0);
    new["sorInfo"] = steering("03");
    rig.change(supi, new.clone()).await;
    wait_idle().await;
    assert_eq!((rig.ausf().asked, waiting(supi).len()), (1, 0));
    rig.ausf().status = 200;
    assert_protected(&rig.am_data(supi).await["sorInfo"], &new["sorInfo"]);
    crash().await;
}

/// An AMF of an older version refuses the information: it is told once. One that does not
/// answer is told again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_refusal_is_not_repeated_2790() {
    let rig = Rig::new().await;
    let supi = "imsi-001010000279003";
    let (_a, amf, at_amf) = scripted_consumer(vec![400, 503], answering(204)).await;
    rig.register(supi, "amf-3gpp-access", "amf-a", Some(PEI))
        .await;
    rig.subscribe(supi, "amf-a", &amf).await;
    let mut new = gpsis(1);
    new["sorInfo"] = steering("01");
    rig.change(supi, new.clone()).await;
    wait_idle().await;
    assert_eq!(at_amf.lock().unwrap().len(), 1);
    assert!(waiting(supi).is_empty());
    assert_protected(&rig.am_data(supi).await["sorInfo"], &new["sorInfo"]);
    // 503 is no refusal.
    new["sorInfo"] = steering("02");
    rig.change(supi, new.clone()).await;
    wait_idle().await;
    let told = (changes(&at_amf, 503), changes(&at_amf, 204));
    assert_eq!((told.0.len(), told.1.len()), (1, 1));
    // With a MAC and a counter of its own.
    let counter = |told: &Value| told[0]["newValue"]["countersor"].clone();
    assert_ne!(counter(&told.0[0]), counter(&told.1[0]));
    crash().await;
}

/// An AMF has several subscriptions for a UE and refuses what goes to the earlier ones. The
/// information arrives at the one that it has, once, in whatever order they are tried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_refused_subscription_does_not_hide_the_one_of_the_amf_4094() {
    let rig = Rig::new().await;
    let supi = "imsi-001010000409401";
    let (_a, amf, at_amf) = scripted_consumer(vec![], answering(204)).await;
    let (_b, earlier, at_earlier) = scripted_consumer(vec![], answering(401)).await;
    rig.register(supi, "amf-3gpp-access", "amf-a", Some(PEI))
        .await;
    for n in 0..8 {
        let callback = format!("{earlier}/{n}");
        rig.subscribe(supi, "amf-a", &callback).await;
    }
    rig.subscribe(supi, "amf-a", &amf).await;
    let mut new = gpsis(1);
    new["sorInfo"] = steering("01");
    rig.change(supi, new.clone()).await;
    wait_idle().await;
    let told = changes(&at_amf, 204);
    assert_eq!(told.len(), 1, "once");
    assert_protected(&told[0][0]["newValue"], &new["sorInfo"]);
    assert!(at_earlier.lock().unwrap().len() <= 8, "each at most once");
    assert!(waiting(supi).is_empty());
    crash().await;
}

/// UE parameters that the UE acknowledged are not sent again, also after the end of its
/// registration and a restart; to another device they are. The steering always is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn acknowledged_parameters_are_not_sent_again_2790() {
    let rig = Rig::new().await;
    let state = temp_state_path("2790");
    init_state(Some(state.clone())).await.expect("opens");
    let supi = "imsi-001010000279004";
    let access = "amf-3gpp-access";
    let has = |am_data: &Value| {
        let has = |member| am_data.get(member).is_some();
        (has("sorInfo"), has("upuInfo"))
    };
    let mut doc = gpsis(1);
    doc["sorInfo"] = steering("01");
    doc["upuInfo"] = parameters("12");
    rig.provision(supi, doc.clone());
    let ack = json!({"provisioningTime": "2026-01-01T00:00:00Z", "upuMacIue": XMAC});
    let not_reached = json!({"provisioningTime": "2026-01-01T00:00:00Z", "ueNotReachable": true});

    // The device is not known: an acknowledgement says nothing of the next registration.
    rig.register(supi, access, "amf-a", None).await;
    for _ in 0..2 {
        assert_eq!(has(&rig.am_data(supi).await), (true, true));
        assert_eq!(rig.acknowledge(supi, ack.clone()).await, 204);
    }
    rig.register(supi, access, "amf-a", Some(PEI)).await;
    let refused = json!({"provisioningTime": "x", "upuMacIue": XMAC.replace('0', "1")});
    for (acknowledgement, status) in [(not_reached, 204), (refused, 400), (ack.clone(), 204)] {
        assert_eq!(has(&rig.am_data(supi).await), (true, true));
        assert_eq!(rig.acknowledge(supi, acknowledgement).await, status);
    }
    assert_eq!(has(&rig.am_data(supi).await), (true, false));

    // The end of the registration, and a restart.
    let id = rig.subscribe(supi, "amf-a", NOWHERE).await;
    let path = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{id}");
    assert_eq!(on_udm(&rig.udm, "DELETE", &path, Value::Null).await.0, 204);
    wait_idle().await;
    assert!(leg(supi).is_none());
    let kept = told(supi).expect("kept");
    let saved = std::fs::read_to_string(&state).expect("the state file");
    assert!(saved.contains("acknowledged") && !saved.contains(PEI));
    assert_eq!(kept.without_leg(), Some(kept));
    crash().await;
    init_state(Some(state)).await.expect("opens again");
    assert_eq!(has(&rig.am_data(supi).await), (true, false));

    // Another device, an unknown one, or two.
    let other = "imeisv-6543210987654321";
    rig.register(supi, access, "amf-a", Some(other)).await;
    assert_eq!(has(&rig.am_data(supi).await), (true, true));
    rig.register(supi, access, "amf-a", None).await;
    assert_eq!(has(&rig.am_data(supi).await), (true, true));
    rig.register(supi, access, "amf-a", Some(PEI)).await;
    assert_eq!(has(&rig.am_data(supi).await), (true, false));
    rig.register(supi, "amf-non-3gpp-access", "amf-b", Some(other))
        .await;
    assert_eq!(has(&rig.am_data(supi).await), (true, true));
    purge_amf(&rig.udm, supi, "amf-non-3gpp-access").await;

    // Other parameters, and none: then nothing is kept.
    doc["upuInfo"] = parameters("34");
    rig.provision(supi, doc.clone());
    assert_eq!(has(&rig.am_data(supi).await), (true, true));
    assert!(told(supi).is_some());
    doc.as_object_mut().unwrap().remove("upuInfo");
    rig.provision(supi, doc);
    assert_eq!(has(&rig.am_data(supi).await), (true, false));
    assert!(told(supi).is_none());
    crash().await;
}

/// A change that takes the same parameters back is not sent to a UE that has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_change_to_what_the_ue_has_is_not_sent_2790() {
    let rig = Rig::new().await;
    let supi = "imsi-001010000279005";
    let (_a, amf, at_amf) = scripted_consumer(vec![], answering(204)).await;
    rig.register(supi, "amf-3gpp-access", "amf-a", Some(PEI))
        .await;
    rig.subscribe(supi, "amf-a", &amf).await;
    let with = |id: &str| {
        let mut doc = gpsis(1);
        doc["upuInfo"] = parameters(id);
        doc
    };
    let ack = json!({"provisioningTime": "2026-01-01T00:00:00Z", "upuMacIue": XMAC});
    rig.change(supi, with("12")).await;
    wait_idle().await;
    assert_eq!(rig.acknowledge(supi, ack.clone()).await, 204);
    rig.change(supi, with("34")).await;
    wait_idle().await;
    rig.change(supi, with("12")).await;
    wait_idle().await;
    let sent: Vec<Value> = changes(&at_amf, 204)
        .iter()
        .map(|c| c[0]["newValue"]["upuDataList"][0]["routingId"].clone())
        .collect();
    assert_eq!(sent, ["12", "34"]);
    crash().await;
}

/// What waited at a stop is sent after the start. The queue of an older version may have
/// the information in its changes: it is taken out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_waiting_change_survives_a_restart_2790() {
    let rig = Rig::new().await;
    let state = temp_state_path("2790-wait");
    init_state(Some(state.clone())).await.expect("opens");
    let supi = "imsi-001010000279006";
    let (_a, amf, at_amf) = scripted_consumer(vec![], answering(204)).await;
    rig.register(supi, "amf-3gpp-access", "amf-a", Some(PEI))
        .await;
    rig.subscribe(supi, "amf-a", &amf).await;
    rig.ausf().status = 503;
    let mut new = gpsis(1);
    new["sorInfo"] = steering("01");
    rig.change(supi, new.clone()).await;
    crash().await;
    assert!(changes(&at_amf, 204).is_empty());
    rig.ausf().status = 200;
    init_state(Some(state.clone())).await.expect("opens again");
    wait_idle().await;
    let told = changes(&at_amf, 204);
    assert_eq!(told.len(), 1);
    assert_protected(&told[0][0]["newValue"], &new["sorInfo"]);

    // As an older version wrote it.
    {
        let held = STATE_LOCK.lock().await;
        let change = json!({"op": "ADD", "path": "/sorInfo", "newValue": steering("01")});
        let queued = Queued {
            id: next_change_id(),
            changes: am_data(change),
            pending: None,
            slices_changed: None,
        };
        restore_queue(supi, Some(VecDeque::from([queued])));
        persist_locked(&held, &[Rec::Queue(supi)])
            .await
            .expect("written");
    }
    crash().await;
    init_state(Some(state)).await.expect("opens again");
    wait_idle().await;
    let told = changes(&at_amf, 204);
    assert_eq!(told.len(), 2);
    assert_protected(&told[1][0]["newValue"], &new["sorInfo"]);
    crash().await;
}

/// A UDM from before #2790 reads the record without the new members, and this one the
/// record of such a UDM.
#[test]
fn the_state_is_read_by_the_version_before_and_after_2790() {
    /// `Told` before #2790.
    #[derive(Debug, PartialEq, Deserialize)]
    struct Before {
        #[serde(default, alias = "doc", deserialize_with = "saved_docs")]
        docs: BySet<Value>,
        #[serde(default)]
        seq: u64,
        #[serde(default)]
        resync: bool,
    }
    let docs = am_data_doc(gpsis(1));
    let new = Told {
        docs: docs.clone(),
        seq: 7,
        resync: true,
        waiting: BTreeMap::from([("sorInfo".to_string(), 7)]),
        acknowledged: serde_json::from_value(json!({"digest": "00"})).unwrap(),
    };
    let saved = serde_json::to_value(&new).unwrap();
    assert_eq!(serde_json::from_value::<Told>(saved.clone()).unwrap(), new);
    let before = Before {
        docs: docs.clone(),
        seq: 7,
        resync: true,
    };
    assert_eq!(serde_json::from_value::<Before>(saved).unwrap(), before);
    // What stays without a leg.
    let kept = serde_json::to_value(new.without_leg()).unwrap();
    let nothing = Before {
        docs: BySet::new(),
        seq: 0,
        resync: false,
    };
    assert_eq!(serde_json::from_value::<Before>(kept).unwrap(), nothing);

    let old = json!({"docs": docs, "seq": 7, "resync": true});
    let read: Told = serde_json::from_value(old.clone()).unwrap();
    assert!(read.waiting.is_empty() && read.acknowledged.is_none());
    // Without either member the record is as before.
    assert_eq!(serde_json::to_value(read).unwrap(), old);
}

fn am_data_doc(doc: Value) -> BySet<Value> {
    BySet::from([("am-data".to_string(), doc)])
}

/// A change for many subscribers asks the AUSF for a few at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn many_changes_do_not_flood_the_ausf_2790() {
    let rig = Rig::new().await;
    let (_a, amf, at_amf) = scripted_consumer(vec![], answering(204)).await;
    let supis: Vec<String> = (0..24)
        .map(|n| format!("imsi-0010100002791{n:02}"))
        .collect();
    for supi in &supis {
        rig.register(supi, "amf-3gpp-access", "amf-a", Some(PEI))
            .await;
        rig.subscribe(supi, "amf-a", &amf).await;
    }
    rig.ausf().slow_ms = 100;
    let mut new = gpsis(1);
    new["sorInfo"] = steering("01");
    for supi in &supis {
        rig.change(supi, new.clone()).await;
    }
    wait_idle().await;
    assert_eq!(changes(&at_amf, 204).len(), supis.len());
    let most = rig.ausf().most_at_once;
    assert!((2..=8).contains(&most), "{most} at once");
    crash().await;
}

/// The combined read of the data sets has the information protected as well, or not at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_combined_read_is_protected_2790() {
    let rig = Rig::new().await;
    let supi = "imsi-001010000279007";
    let mut am = gpsis(1);
    am["sorInfo"] = steering("01");
    am["upuInfo"] = parameters("12");
    let combined = format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data");
    let doc = json!({"amData": am, "smfSelData": {}});
    rig.udr.lock().unwrap().docs.insert(combined, doc);
    let path = format!("/nudm-sdm/v2/{supi}");
    let (status, body) = on_udm(&rig.udm, "GET", &path, Value::Null).await;
    assert_eq!(status, 200);
    assert_protected(&body["amData"]["sorInfo"], &am["sorInfo"]);
    assert_protected(&body["amData"]["upuInfo"], &am["upuInfo"]);
    assert_eq!(body["smfSelData"], json!({}));
    rig.ausf().status = 503;
    let (status, body) = on_udm(&rig.udm, "GET", &path, Value::Null).await;
    assert_eq!((status, &body["amData"]), (200, &gpsis(1)));
    crash().await;
}

/// What a UE acknowledged is forgotten when its subscriber, or the parameters, are gone; a
/// UDR that does not answer proves neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_acknowledged_parameters_go_with_the_subscriber_2790() {
    let rig = Rig::new().await;
    let supis: Vec<String> = (0..3).map(|n| format!("imsi-00101000027920{n}")).collect();
    let mut with = gpsis(1);
    with["upuInfo"] = parameters("12");
    let sent = json!({"digest": "00"});
    for (supi, doc) in supis.iter().zip([with, gpsis(1), Value::Null]) {
        rig.provision(supi, doc);
        let sent = serde_json::from_value(sent.clone()).unwrap();
        information::acknowledged(supi, sent).await;
    }
    let kept = || -> Vec<bool> { supis.iter().map(|supi| told(supi).is_some()).collect() };
    rig.udr.lock().unwrap().down = true;
    refresh_legs().await;
    assert_eq!(kept(), [true, true, true]);
    rig.udr.lock().unwrap().down = false;
    refresh_legs().await;
    assert_eq!(kept(), [true, false, false]);
    crash().await;
}

/// A change that comes while the am-data is being read is not in what the UDR answers. The
/// AMF gets it after the answer, with a later counter, so that the UE ends with it: also
/// when the AMF has it before (#3573), and the UE acknowledged it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_change_during_a_read_is_not_lost_2790() {
    let rig = Rig::new().await;
    let counter = |info: &Value| {
        let counter = info.get("countersor").or(info.get("counterUpu"));
        counter.expect("a counter").as_str().unwrap().to_string()
    };
    let cases = [("sorInfo", false), ("sorInfo", true), ("upuInfo", true)]
        .into_iter()
        .flat_map(|(member, delivered)| [(member, delivered, ""), (member, delivered, "/amData")]);
    for (n, (member, delivered, within)) in cases.enumerate() {
        let what = format!("{member}, delivered before: {delivered}, {within}");
        let supi = &format!("imsi-0010100002791{n:02}");
        let info = |value: &str| {
            let mut doc = gpsis(1);
            doc[member] = match member {
                "sorInfo" => steering(value),
                _ => parameters(value),
            };
            doc
        };
        let (old, new) = (info("01"), info("02"));
        let amf_answers = answering(if delivered { 204 } else { 500 });
        let (_amf, callback, seen) = scripted_consumer(vec![], amf_answers.clone()).await;
        rig.register(supi, "amf-3gpp-access", "amf-a", Some(PEI))
            .await;
        rig.provision(supi, old.clone());
        rig.subscribe(supi, "amf-a", &callback).await;
        let held = Arc::new(tokio::sync::Semaphore::new(0));
        {
            let mut udr = rig.udr.lock().unwrap();
            let both = json!({ "amData": old });
            let path = format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data");
            udr.docs.insert(path, both);
            udr.held = Some(held.clone());
        }
        let udm = rig.udm.clone();
        let read = match within {
            "" => format!("/nudm-sdm/v2/{supi}/am-data"),
            _ => format!("/nudm-sdm/v2/{supi}?dataset-names=AM"),
        };
        let read = tokio::spawn(async move { on_udm(&udm, "GET", &read, Value::Null).await });
        until(|| rig.udr.lock().unwrap().held.is_none()).await;
        // The UDR has its answer, and the information changes.
        rig.change(supi, new.clone()).await;
        if delivered {
            wait_idle().await;
            assert!(waiting(supi).is_empty(), "{what}");
            assert_eq!(changes(&seen, 204).len(), 1, "{what}");
            if member == "upuInfo" {
                let ack = json!({"provisioningTime": "2026-01-01T00:00:00Z", "upuMacIue": XMAC});
                assert_eq!(rig.acknowledge(supi, ack).await, 204);
            }
        } else {
            until(|| !changes(&seen, 500).is_empty()).await;
        }
        held.add_permits(1);
        let (status, body) = read.await.expect("read");
        assert_eq!(status, 200, "{what}");
        let read = body.pointer(within).expect("the am-data");
        assert_protected(&read[member], &old[member]);
        assert!(delivered || changes(&seen, 204).is_empty(), "{what}");
        amf_answers.store(204, Ordering::SeqCst);
        wait_idle().await;
        assert!(waiting(supi).is_empty(), "{what}");
        let told = changes(&seen, 204);
        let last = &told.last().expect("told")[0]["newValue"];
        assert_protected(last, &new[member]);
        assert!(counter(last) > counter(&read[member]), "{what}: {told:?}");
        assert!(told.len() <= 2, "{what}: {told:?}");
    }
    crash().await;
}

/// A read during which something else changes, or that has the new information, sends nothing
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_read_with_the_information_as_it_is_sends_nothing_3573() {
    let rig = Rig::new().await;
    let supi = "imsi-001010000279030";
    let amf_answers = answering(204);
    let (_amf, callback, seen) = scripted_consumer(vec![], amf_answers.clone()).await;
    rig.register(supi, "amf-3gpp-access", "amf-a", Some(PEI))
        .await;
    rig.provision(supi, gpsis(1));
    rig.subscribe(supi, "amf-a", &callback).await;
    let before = information::marks(supi);
    let mut new = gpsis(2);
    new["sorInfo"] = steering("01");
    rig.change(supi, new.clone()).await;
    wait_idle().await;
    let told = changes(&seen, 204).len();
    // The answer of the UDR has the steering, and the old `gpsis`.
    let mut read = gpsis(1);
    read["sorInfo"] = steering("01");
    let answer = information::protected_am_data(supi, read.to_string(), before).await;
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_protected(&answer["sorInfo"], &new["sorInfo"]);
    assert!(waiting(supi).is_empty());
    wait_idle().await;
    assert_eq!(changes(&seen, 204).len(), told);
    // This UDM is not told of the change yet: it has nothing newer to send.
    let before = information::marks(supi);
    read["sorInfo"] = steering("02");
    information::protected_am_data(supi, read.to_string(), before).await;
    assert!(waiting(supi).is_empty());
    // Nor when a change waited before the read: it is on its way with the answer.
    amf_answers.store(500, Ordering::SeqCst);
    new["sorInfo"] = steering("03");
    rig.change(supi, new).await;
    until(|| !changes(&seen, 500).is_empty()).await;
    let before = information::marks(supi);
    information::protected_am_data(supi, read.to_string(), before).await;
    assert!(waiting(supi).is_empty());
    crash().await;
}
