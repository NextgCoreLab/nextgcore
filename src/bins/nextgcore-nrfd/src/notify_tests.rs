//! Who is told of a profile change, with what, and in which order.

use super::*;
use crate::nnrf_handler::{NotifCondition, SubscrCond};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const NF: &str = "26960000-0000-4000-8000-000000000001";

fn profile(extra: Value) -> NfProfile {
    let mut doc = json!({
        "nfInstanceId": NF, "nfType": "SMF", "nfStatus": "REGISTERED",
        "ipv4Addresses": ["192.0.2.1"], "load": 10,
        "nfServices": [{"serviceName": "nsmf-pdusession", "priority": 1}],
    });
    crate::nnrf_handler::json_merge_patch(&mut doc, &extra);
    NfProfile::from_json(&doc).expect("a valid profile")
}

fn subscription(id: &str, nf_type: Option<&str>, cond: Option<SubscrCond>) -> SubscriptionData {
    SubscriptionData {
        id: id.to_string(),
        req_nf_type: nf_type.map(String::from),
        req_nf_instance_id: None,
        notification_uri: "http://192.0.2.9/callback".to_string(),
        subscr_cond: cond,
        validity_duration: 3600,
        req_notif_events: None,
        service_map: false,
        consumer: Default::default(),
        notif_condition: None,
        owner: None,
    }
}

/// The body an AMF subscribed to all NFs gets for the change, or `Null`.
fn told(
    before: Option<&NfProfile>,
    after: Option<&NfProfile>,
    subscription: &SubscriptionData,
) -> Value {
    ProfileChange::new(before, after)
        .event_for(subscription)
        .map(|e| e.body("http://nrf"))
        .unwrap_or_default()
}

#[test]
fn a_change_carries_the_whole_profile_and_no_change_list() {
    let amf = subscription("s", Some("AMF"), None);
    let old = profile(json!({}));
    for change in [
        json!({"load": 20}),
        json!({"nfServices": [{"serviceName": "nsmf-pdusession", "priority": 2}]}),
        json!({"nfStatus": "SUSPENDED"}),
        json!({"load": null}),
    ] {
        let new = profile(change);
        let body = told(Some(&old), Some(&new), &amf);
        assert_eq!(body["event"], "NF_PROFILE_CHANGED");
        assert_eq!(
            body["nfInstanceUri"],
            format!("http://nrf/nnrf-nfm/v1/nf-instances/{NF}")
        );
        assert_eq!(body["nfProfile"], new.to_json());
        assert!(body.get("profileChanges").is_none(), "{body}");
        assert!(body.get("conditionEvent").is_none(), "{body}");
    }
    assert_eq!(told(Some(&old), Some(&old), &amf), Value::Null);
    assert_eq!(told(None, Some(&old), &amf)["event"], "NF_REGISTERED");
    let gone = told(Some(&old), None, &amf);
    assert_eq!(gone["event"], "NF_DEREGISTERED");
    assert!(gone.get("nfProfile").is_none());
}

#[test]
fn a_member_name_with_quotes_leaves_the_body_valid() {
    let name = "x\",\"event\":\"NF_DEREGISTERED\\\u{1}";
    let new = profile(json!({ name: 1 }));
    let event = ProfileChange::new(Some(&profile(json!({}))), Some(&new))
        .event_for(&subscription("s", Some("AMF"), None))
        .expect("an event");
    let text = event.body("http://nrf").to_string();
    let body: Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(body["event"], "NF_PROFILE_CHANGED");
    assert_eq!(body["nfProfile"][name], 1);
}

#[test]
fn the_authorization_attributes_are_not_sent() {
    let unknown = subscription("s", Some("AMF"), None);
    let mut amf = unknown.clone();
    let claims = crate::access::Claims {
        plmns: vec![json!({"mcc": "001", "mnc": "01"})],
        ..Default::default()
    };
    amf.consumer = crate::access::Consumer::new(None, &claims);
    let lists = json!({
        "allowedNfTypes": ["AMF"], "allowedPlmns": [{"mcc": "001", "mnc": "01"}],
        "nfServices": [{"serviceInstanceId": "0", "serviceName": "nsmf-pdusession",
                        "priority": 1,
                        "allowedNfTypes": ["AMF"], "allowedNssais": [{"sst": 1}],
                        "allowedOperationsPerNfType": {"AMF": ["a"]}}],
        "nfServiceList": {"1": {"serviceInstanceId": "1", "serviceName": "nsmf-pdusession",
                                "allowedNfTypes": ["AMF"]}},
    });
    let listed = profile(lists);
    let body = told(None, Some(&listed), &amf);
    assert!(!body.to_string().contains("allowed"), "{body}");
    let of_unknown_plmn = told(None, Some(&listed), &unknown);
    assert_eq!(
        of_unknown_plmn,
        Value::Null,
        "#2709: not known to be of 001-01"
    );
    let services = body["nfProfile"]["nfServices"].as_array().expect("array");
    assert_eq!(services.len(), 2);
    assert!(services.iter().any(|s| s["priority"] == 1), "{body}");
    // A change of these alone is not told, as the AMF may still see the NF.
    let wider = profile(json!({
        "allowedNfTypes": ["AMF", "PCF"], "nfServiceList": {"1": {"serviceName": "nsmf-pdusession"}}
    }));
    let narrow = profile(json!({
        "allowedNfTypes": ["AMF"], "nfServiceList": {"1": {"serviceName": "nsmf-pdusession"}}
    }));
    assert_eq!(told(Some(&narrow), Some(&wider), &amf), Value::Null);
}

/// #2707, TS 29.510 Table 6.1.6.2.16-1 NOTE 6.
#[test]
fn a_subscriber_gets_the_services_in_the_form_it_supports() {
    let with = |port: u16| {
        let service = json!({"serviceInstanceId": "s", "serviceName": "a", "port": port});
        profile(json!({"nfServices": null, "nfServiceList": {"s": service}}))
    };
    let (old, new) = (with(1), with(2));
    let array = subscription("s", Some("AMF"), None);
    let mut map = array.clone();
    map.service_map = true;
    let as_array = told(Some(&old), Some(&new), &array)["nfProfile"].take();
    assert_eq!(as_array["nfServices"][0]["port"], 2);
    assert!(as_array.get("nfServiceList").is_none());
    let as_map = told(Some(&old), Some(&new), &map)["nfProfile"].take();
    assert_eq!(as_map["nfServiceList"]["s"]["port"], 2);
    assert!(as_map.get("nfServices").is_none());

    // The attributes to monitor are those of the form the subscriber gets.
    for (subscriber, path, is_told) in [
        (&array, "/nfServices", true),
        (&array, "/nfServiceList", false),
        (&map, "/nfServices", false),
        (&map, "/nfServiceList/s/port", true),
    ] {
        let mut subscriber = subscriber.clone();
        subscriber.notif_condition = Some(NotifCondition {
            monitored_attributes: Some(vec![path.to_string()]),
            unmonitored_attributes: None,
        });
        let body = told(Some(&old), Some(&new), &subscriber);
        assert_eq!(
            !body.is_null(),
            is_told,
            "{path} {}",
            subscriber.service_map
        );
    }

    let by_name = json!({"serviceName": "a"});
    let mut by_name = subscription("s", Some("AMF"), SubscrCond::from_json(&by_name));
    assert_eq!(told(None, Some(&new), &by_name)["event"], "NF_REGISTERED");
    by_name.subscr_cond = SubscrCond::from_json(&json!({"serviceName": "b"}));
    assert_eq!(told(None, Some(&new), &by_name), Value::Null);
}

#[test]
fn a_subscriber_the_profile_does_not_allow_is_told_nothing() {
    let restricted = profile(json!({"allowedNfTypes": ["AMF"]}));
    let changed = profile(json!({"allowedNfTypes": ["AMF"], "load": 90}));
    let all_three = |s: &SubscriptionData| {
        [
            told(None, Some(&restricted), s),
            told(Some(&restricted), Some(&changed), s),
            told(Some(&changed), None, s),
        ]
    };
    let allowed = subscription("s", Some("AMF"), None);
    assert!(all_three(&allowed).iter().all(|b| !b.is_null()));
    for nf_type in [Some("PCF"), None] {
        let hidden = subscription("s", nf_type, None);
        assert!(
            all_three(&hidden).iter().all(Value::is_null),
            "{nf_type:?} was told"
        );
    }
    // For a service, the list of the service decides (TS 29.510 NOTE 5).
    let of_service = profile(json!({
        "allowedNfTypes": ["AMF"],
        "nfServices": [{"serviceInstanceId": "e", "serviceName": "nsmf-event-exposure",
                        "allowedNfTypes": ["NWDAF"]}],
    }));
    let cond = || Some(SubscrCond::service_name("nsmf-event-exposure"));
    for (nf_type, sees) in [("NWDAF", true), ("AMF", false)] {
        let body = told(
            None,
            Some(&of_service),
            &subscription("s", Some(nf_type), cond()),
        );
        assert_eq!(!body.is_null(), sees, "{nf_type}");
    }
}

#[test]
fn a_change_of_access_is_told_as_added_or_removed() {
    let amf = subscription("s", Some("AMF"), None);
    let open = profile(json!({"allowedNfTypes": ["AMF", "PCF"]}));
    let closed = profile(json!({"allowedNfTypes": ["PCF"], "load": 99}));
    let added = told(Some(&closed), Some(&open), &amf);
    assert_eq!(added["event"], "NF_PROFILE_CHANGED");
    assert_eq!(added["conditionEvent"], "NF_ADDED");
    assert_eq!(added["nfProfile"]["load"], 10, "the full profile: {added}");
    let removed = told(Some(&open), Some(&closed), &amf);
    assert_eq!(removed["conditionEvent"], "NF_REMOVED");
    assert_eq!(
        removed["nfProfile"],
        json!({"nfInstanceId": NF, "nfType": "SMF", "nfStatus": "REGISTERED",
               "ipv4Addresses": ["192.0.2.1"]}),
        "only what names the NF"
    );
}

#[test]
fn an_nf_that_joins_or_leaves_the_condition_is_told_as_such() {
    let with = |names: &[&str]| -> NfProfile {
        let services: Vec<Value> = names
            .iter()
            .map(|n| json!({"serviceInstanceId": n, "serviceName": n}))
            .collect();
        profile(json!({ "nfServices": services }))
    };
    let (one, two) = (with(&["a"]), with(&["a", "b"]));
    let wants = |name: &str| subscription("s", Some("AMF"), Some(SubscrCond::service_name(name)));
    let condition = |before, after, s: &SubscriptionData| {
        told(Some(before), Some(after), s)["conditionEvent"].clone()
    };
    assert_eq!(condition(&one, &two, &wants("b")), "NF_ADDED");
    assert_eq!(condition(&two, &one, &wants("b")), "NF_REMOVED");
    assert_eq!(told(Some(&one), Some(&two), &wants("c")), Value::Null);
    // An ordinary change to a subscriber whose service stays.
    assert_eq!(condition(&one, &two, &wants("a")), Value::Null);

    let set = "set1.smfset.5gc.mnc001.mcc001";
    let in_set = profile(json!({ "nfSetIdList": [set] }));
    let cond = SubscrCond::from_json(&json!({ "nfSetId": set })).expect("NfSetCond");
    let set_member = subscription("s", Some("AMF"), Some(cond));
    assert_eq!(
        condition(&in_set, &profile(json!({})), &set_member),
        "NF_REMOVED"
    );

    // The events asked for still apply.
    let mut only_new = wants("b");
    only_new.req_notif_events = Some(vec!["NF_REGISTERED".to_string()]);
    assert_eq!(told(Some(&one), Some(&two), &only_new), Value::Null);
}

#[test]
fn notif_condition_sees_the_exact_location_of_a_change() {
    let old = profile(json!({}));
    let busier = profile(json!({"load": 20}));
    let reordered = profile(json!({
        "nfServices": [{"serviceName": "nsmf-pdusession", "priority": 2}]
    }));
    let mut amf = subscription("s", Some("AMF"), None);
    amf.notif_condition = Some(NotifCondition {
        monitored_attributes: Some(vec!["/nfServices/0/priority".to_string()]),
        unmonitored_attributes: None,
    });
    assert_eq!(told(Some(&old), Some(&busier), &amf), Value::Null);
    assert_ne!(told(Some(&old), Some(&reordered), &amf), Value::Null);
    amf.notif_condition = Some(NotifCondition {
        monitored_attributes: None,
        unmonitored_attributes: Some(vec!["/nfServices/0/priority".to_string()]),
    });
    assert_eq!(told(Some(&old), Some(&reordered), &amf), Value::Null);
    assert_ne!(told(Some(&old), Some(&busier), &amf), Value::Null);
}

#[test]
fn changed_locations_are_json_pointers() {
    let changed = |a: Value, b: Value| {
        let mut out = Vec::new();
        changed_locations(&a, &b, String::new(), &mut out);
        out.sort();
        out
    };
    assert_eq!(
        changed(
            json!({"a": 1, "b": {"c": 1, "d": 1}, "l": [1, 2], "m": [1]}),
            json!({"a": 1, "b": {"c": 2, "x/~y": 1}, "l": [1, 3], "m": [1, 2]}),
        ),
        ["/b/c", "/b/d", "/b/x~1~0y", "/l/1", "/m"]
    );
}

// ---------------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------------

fn event(load: usize) -> Arc<Notification> {
    counted(json!({ "load": load }), &HELD)
}

fn counted(profile: Value, held: &'static AtomicUsize) -> Arc<Notification> {
    let event = StatusEvent {
        event: NotificationEventType::NfProfileChanged,
        condition_event: None,
        nf_instance_id: NF.to_string(),
        nf_profile: Some(Arc::new(profile)),
    };
    Arc::new(Notification::new(&event, "http://nrf", held))
}

fn load_of(notification: &Notification) -> Value {
    let body: Value = serde_json::from_str(&notification.text).expect("valid JSON");
    body["nfProfile"]["load"].clone()
}

/// The texts of all queues are held to a number of bytes: the oldest goes, from every
/// queue, and a text that queues share counts once.
#[test]
fn the_oldest_notifications_go_when_all_take_too_many_bytes() {
    static HELD_HERE: AtomicUsize = AtomicUsize::new(0);
    let held = || HELD_HERE.load(Ordering::Relaxed);
    let large = |load: usize| {
        let filler = "x".repeat(100_000);
        counted(json!({"load": load, "customInfo": filler}), &HELD_HERE)
    };
    let mut queues = Waiting::new();
    for load in 0..5 {
        let shared = large(load);
        for id in ["slow", "slow-too"] {
            put(&mut queues, id, Arc::clone(&shared));
        }
    }
    put(&mut queues, "quick", large(5));
    let one = held() / 6;
    assert!((100_000..101_000).contains(&one), "{one}: each counts once");

    assert_eq!(
        trim(&mut queues, &HELD_HERE, 6 * one + 6),
        0,
        "at the limit"
    );
    assert_eq!(trim(&mut queues, &HELD_HERE, 3 * one + 6), 6);
    assert_eq!(held() / one, 3);
    for (id, loads) in [
        ("slow", vec![3, 4]),
        ("slow-too", vec![3, 4]),
        ("quick", vec![5]),
    ] {
        let left: Vec<Value> = queues[id].iter().map(|n| load_of(n)).collect();
        assert_eq!(json!(left), json!(loads), "{id}");
    }
    // One that is being sent cannot go; the others do, and it ends.
    let sent = Arc::clone(&queues["quick"][0]);
    trim(&mut queues, &HELD_HERE, 0);
    assert!(queues.values().all(VecDeque::is_empty));
    assert_eq!(held(), sent.text.len());
    drop(sent);
    assert_eq!(held(), 0);
}

#[test]
fn a_full_queue_drops_its_oldest_event_and_the_number_of_queues_is_bounded() {
    let mut queues = Waiting::new();
    assert_eq!(put(&mut queues, "s", event(0)), Queued::First);
    for i in 1..MAX_WAITING {
        assert_eq!(put(&mut queues, "s", event(i)), Queued::Behind);
    }
    assert_eq!(
        put(&mut queues, "s", event(MAX_WAITING)),
        Queued::OldestDropped
    );
    let loads: Vec<Value> = queues["s"].iter().map(|n| load_of(n)).collect();
    let expected: Vec<Value> = (1..=MAX_WAITING).map(|i| json!(i)).collect();
    assert_eq!(loads, expected);

    for i in 1..MAX_QUEUES {
        assert_eq!(put(&mut queues, &format!("q{i}"), event(0)), Queued::First);
    }
    assert_eq!(put(&mut queues, "one-more", event(0)), Queued::Dropped);
    assert_eq!(put(&mut queues, "q1", event(1)), Queued::Behind);
}

/// The notifications a subscriber got, each as its `load`.
type Got = Arc<Mutex<Vec<Value>>>;

/// A subscriber that answers with the status `answer` gives for the n-th request, and
/// its subscription `id`.
async fn subscriber(id: &str, answer: fn(usize) -> u16) -> (nextgcore_sbi::server::SbiServer, Got) {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let got = Got::default();
    let sink = Arc::clone(&got);
    let count = Arc::new(AtomicUsize::new(0));
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            let body: Value =
                serde_json::from_str(request.http.content.as_deref().unwrap_or_default())
                    .unwrap_or_default();
            sink.lock().unwrap().push(body["nfProfile"]["load"].clone());
            let status = answer(count.fetch_add(1, Ordering::SeqCst));
            async move { SbiResponse::with_status(status) }
        })
        .await;
    let mut data = subscription(id, None, Some(SubscrCond::nf_instance_id("nobody")));
    data.notification_uri = format!("http://{addr}/callback");
    nf_manager().add_subscription(data);
    (server, got)
}

async fn wait_for(got: &Got, count: usize) -> Vec<Value> {
    let end = Instant::now() + Duration::from_secs(10);
    while got.lock().unwrap().len() < count && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    got.lock().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_arrive_in_order() {
    let (_server, got) = subscriber("2712-order", |_| 204).await;
    for i in 0..20 {
        enqueue("2712-order", event(i));
    }
    let expected: Vec<Value> = (0..20).map(|i| json!(i)).collect();
    assert_eq!(wait_for(&got, 20).await, expected);
    nf_manager().remove_subscription("2712-order");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscriber_that_does_not_answer_delays_no_other() {
    // It takes the connection and stays silent.
    let (_silent, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let mut data = subscription("2712-silent", None, None);
    data.subscr_cond = Some(SubscrCond::nf_instance_id("nobody"));
    data.notification_uri = format!("http://{addr}/callback");
    nf_manager().add_subscription(data);
    let (_server, got) = subscriber("2712-other", |_| 204).await;

    let start = Instant::now();
    enqueue("2712-silent", event(1));
    enqueue("2712-other", event(1));
    assert_eq!(wait_for(&got, 1).await, [json!(1)]);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "it waited {:?}",
        start.elapsed()
    );
    assert!(
        queues().contains_key("2712-silent"),
        "the silent one is still being served"
    );
    for id in ["2712-silent", "2712-other"] {
        nf_manager().remove_subscription(id);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_5xx_and_a_429_are_tried_again_and_another_4xx_is_not() {
    let (_server, got) =
        subscriber("2712-5xx", |n| [503, 429].get(n).copied().unwrap_or(204)).await;
    let (_other, refused) = subscriber("2712-4xx", |_| 404).await;
    for id in ["2712-5xx", "2712-4xx"] {
        enqueue(id, event(1));
        enqueue(id, event(2));
    }
    assert_eq!(
        wait_for(&got, 4).await,
        [json!(1), json!(1), json!(1), json!(2)],
        "the second event waits for the first"
    );
    assert_eq!(wait_for(&refused, 2).await, [json!(1), json!(2)]);
    for id in ["2712-5xx", "2712-4xx"] {
        nf_manager().remove_subscription(id);
    }
}

/// What is sent at once is limited, and one that waits for its turn stays in the queue,
/// where it can be dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_waits_while_too_much_is_being_sent() {
    static ONE_KIB: Semaphore = Semaphore::const_new(1);
    let (_server, got) = subscriber("2712-turn", |_| 204).await;
    let turn = ONE_KIB.acquire().await.expect("open");
    let first = event(1);
    enqueue_under("2712-turn", Arc::clone(&first), &ONE_KIB);
    enqueue_under("2712-turn", event(2), &ONE_KIB);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(got.lock().unwrap().is_empty(), "no turn yet");
    assert_eq!(Arc::strong_count(&first), 2, "here and in the queue only");
    drop(turn);
    assert_eq!(wait_for(&got, 2).await, [json!(1), json!(2)]);
    nf_manager().remove_subscription("2712-turn");

    let kib = |bytes| sending_kib(&counted(json!({"fqdn": "x".repeat(bytes)}), &HELD), 0);
    assert_eq!(kib(10), 1);
    assert_eq!(kib(3000), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queue_ends_with_its_subscription() {
    let (_server, got) = subscriber("2712-ends", |_| 503).await;
    enqueue("2712-ends", event(1));
    enqueue("2712-ends", event(2));
    wait_for(&got, 1).await;
    nf_manager().remove_subscription("2712-ends");
    let end = Instant::now() + Duration::from_secs(5);
    while queues().contains_key("2712-ends") && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !queues().contains_key("2712-ends"),
        "the queue is still there"
    );
    assert!(!got.lock().unwrap().contains(&json!(2)));
}

/// #2713: two subscriptions of one callback URI get the same event, each with its own
/// context.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_names_its_subscription_2713() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let got: Arc<Mutex<Vec<Value>>> = Arc::default();
    let sink = Arc::clone(&got);
    let (_server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            let body = serde_json::from_str(request.http.content.as_deref().unwrap_or_default());
            sink.lock().unwrap().push(body.expect("valid JSON"));
            async { SbiResponse::with_status(204) }
        })
        .await;
    let condition = json!({"nfInstanceId": "nobody-2713"});
    for (id, condition) in [
        ("2713-a", SubscrCond::from_json(&condition)),
        ("2713-b", None),
    ] {
        let mut data = subscription(id, None, condition);
        data.notification_uri = format!("http://{addr}/callback");
        // The other tests of this process change profiles, which is not to be told here.
        data.req_notif_events = Some(vec!["NONE".to_string()]);
        nf_manager().add_subscription(data);
    }
    let shared = event(7);
    enqueue("2713-a", Arc::clone(&shared));
    enqueue("2713-b", shared);
    let end = Instant::now() + Duration::from_secs(10);
    while got.lock().unwrap().len() < 2 && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut got = got.lock().unwrap().clone();
    got.sort_by_key(|n| n["subscriptionContext"]["subscriptionId"].to_string());
    let contexts: Vec<&Value> = got.iter().map(|n| &n["subscriptionContext"]).collect();
    assert_eq!(
        contexts,
        [
            &json!({"subscriptionId": "2713-a", "subscrCond": condition}),
            &json!({"subscriptionId": "2713-b"}),
        ]
    );
    for notification in &got {
        assert_eq!(notification["event"], "NF_PROFILE_CHANGED");
        assert_eq!(notification["nfProfile"]["load"], 7);
    }
    for id in ["2713-a", "2713-b"] {
        nf_manager().remove_subscription(id);
    }
}

/// #2713: a large condition counts for what is sent at one time.
#[test]
fn the_context_counts_as_sent_2713() {
    let notification = event(1);
    assert_eq!(sending_kib(&notification, 0), 1);
    assert_eq!(sending_kib(&notification, 100 * 1024), 101);
}
