//! The subscription at the NSSF, against a stand-in for the NSSF and through the handler of the
//! notifications.

use super::*;
use crate::context::PlmnId;
use crate::namf_server::handle_nssai_availability_callback as notify;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::{sbi_server_on_free_port, use_dev_profile};

fn area(tac: u32) -> Tai5gs {
    Tai5gs {
        plmn_id: PlmnId::new("001", "01"),
        tac,
    }
}

fn tai(tac: u32) -> Value {
    json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": format!("{tac:06x}") })
}

fn group(id: u8) -> Value {
    json!({ "nsagIds": [id], "snssaiList": [{ "sst": 1 }] })
}

fn entry(tac: u32, groups: &[u8]) -> Value {
    let mut entry = json!({ "tai": tai(tac), "supportedSnssaiList": [{ "sst": 1 }] });
    if !groups.is_empty() {
        entry["nsagInfos"] = groups.iter().copied().map(group).collect();
    }
    entry
}

/// What the stand-in answers to the next subscriptions, and what it got: method, path, body.
struct Nssf {
    _server: SbiServer,
    at: Producer,
    answer: Arc<Mutex<(u16, Value)>>,
    got: Arc<Mutex<Vec<(String, String, Value)>>>,
}

impl Nssf {
    /// It answers with the IDs `s1`, `s2` and so on when the body has none.
    async fn start() -> Self {
        use_dev_profile();
        let answer = Arc::new(Mutex::new((201, json!({}))));
        let got: Arc<Mutex<Vec<(String, String, Value)>>> = Arc::default();
        let (now, sink, made) = (Arc::clone(&answer), Arc::clone(&got), Mutex::new(0));
        let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let body = request.http.content.as_deref().unwrap_or("null");
            let body = serde_json::from_str(body).expect("json");
            let method = request.header.method.to_string();
            let is_new = method == "POST";
            let path = request.header.uri.clone();
            sink.lock().expect("sink").push((method, path, body));
            let (status, mut body) = now.lock().expect("answer").clone();
            if status == 201 && body.get("subscriptionId").is_none() {
                *made.lock().expect("count") += usize::from(is_new);
                body["subscriptionId"] = format!("s{}", made.lock().expect("count")).into();
            }
            async move {
                match is_new {
                    true => SbiResponse::with_status(status)
                        .with_body(body.to_string(), "application/json"),
                    false => SbiResponse::no_content(),
                }
            }
        })
        .await;
        Self {
            _server: server,
            at: Producer::At("127.0.0.1".to_string(), addr.port()),
            answer,
            got,
        }
    }

    fn answers(&self, status: u16, body: Value) {
        *self.answer.lock().expect("answer") = (status, body);
    }

    fn got(&self) -> Vec<(String, String, Value)> {
        std::mem::take(&mut *self.got.lock().expect("sink"))
    }

    /// Method and end of the path of each request.
    fn requests(&self) -> Vec<String> {
        let short = |(method, path, _): (String, String, Value)| {
            format!("{method} {}", path.rsplit('/').next().unwrap_or_default())
        };
        self.got().into_iter().map(short).collect()
    }

    async fn maintain(&self, ours: &mut NssfSubscription, tacs: &[u32], now: Instant) -> Vec<u32> {
        let areas = tacs.iter().copied().map(area).collect();
        let own = ("amf-3716", "http://192.0.2.7:7777/namf-callback/v1/n");
        let changed = ours
            .maintain(areas, own, now, || async { Ok(self.at.clone()) })
            .await;
        changed.into_iter().map(|area| area.tac).collect()
    }
}

fn token(ours: &NssfSubscription) -> String {
    ours.held.as_ref().expect("a subscription")._token.0.clone()
}

fn after(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// The subscription is made once, with the areas and a token of its own. It is made again for
/// a new area and before it expires, and then the old one is ended. A lost area makes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_subscription_is_kept() {
    let nssf = Nssf::start().await;
    let (mut ours, start) = (NssfSubscription::default(), Instant::now());
    assert!(nssf.maintain(&mut ours, &[], start).await.is_empty());
    assert_eq!(
        nssf.requests(),
        Vec::<String>::new(),
        "no area, no question"
    );

    nssf.maintain(&mut ours, &[1, 2], start).await;
    let got = nssf.got();
    let [(method, path, body)] = &got[..] else {
        panic!("{got:?}");
    };
    assert_eq!((&method[..], &path[..]), ("POST", SUBSCRIPTIONS_PATH));
    let first = token(&ours);
    let uri = format!("http://192.0.2.7:7777/namf-callback/v1/n/{first}");
    assert_eq!(body["nfNssaiAvailabilityUri"], uri);
    assert_eq!(body["taiList"], json!([tai(1), tai(2)]));
    assert_eq!(body["event"], "SNSSAI_STATUS_CHANGE_REPORT");
    assert_eq!(body["amfId"], "amf-3716");
    assert_eq!(body["supportedFeatures"], "5");
    let expiry = rfc3339_to_epoch(body["expiry"].as_str().expect("expiry")).expect("a time");
    assert!(expiry.abs_diff(now_epoch_secs() + 3600) <= 2);
    assert!(holds_token(&first));

    // Enough as it is.
    for (tacs, at) in [(&[1, 2][..], 0), (&[2], 100), (&[], 100), (&[1, 2], 2690)] {
        nssf.maintain(&mut ours, tacs, start + after(at)).await;
        assert_eq!(nssf.requests(), Vec::<String>::new(), "{tacs:?} at {at}");
    }
    nssf.maintain(&mut ours, &[2, 3], start + after(200)).await;
    assert_eq!(nssf.requests(), ["POST subscriptions", "DELETE s1"]);
    assert!(!holds_token(&first) && holds_token(&token(&ours)));
    // The NSSF gave no expiry: the one asked for counts, and a quarter of it is left.
    nssf.maintain(&mut ours, &[2, 3], start + after(200 + 2701))
        .await;
    assert_eq!(nssf.requests(), ["POST subscriptions", "DELETE s2"]);

    // A shorter lifetime of the NSSF counts.
    let soon = epoch_to_rfc3339(now_epoch_secs() + 400);
    nssf.answers(201, json!({ "expiry": soon }));
    let now = start + after(6000);
    nssf.maintain(&mut ours, &[2], now).await;
    assert_eq!(nssf.requests(), ["POST subscriptions", "DELETE s3"]);
    nssf.maintain(&mut ours, &[2], now + after(290)).await;
    assert_eq!(nssf.requests(), Vec::<String>::new());
    nssf.maintain(&mut ours, &[2], now + after(301)).await;
    assert_eq!(nssf.requests(), ["POST subscriptions", "DELETE s4"]);

    // No gNB is left when it is to be made again: it ends.
    nssf.maintain(&mut ours, &[], now + after(700)).await;
    assert_eq!(nssf.requests(), ["DELETE s5"]);
    assert!(ours.held.is_none());
    nssf.maintain(&mut ours, &[], now + after(800)).await;
    assert_eq!(nssf.requests(), Vec::<String>::new());

    // The AMF told the NSSF of other slices: only a new answer says what is in force.
    ours.make_again(now);
    nssf.maintain(&mut ours, &[1], now + after(850)).await;
    assert_eq!(nssf.requests(), ["POST subscriptions"]);
    ours.make_again(now + after(860));
    nssf.maintain(&mut ours, &[1], now + after(860)).await;
    assert_eq!(nssf.requests(), ["POST subscriptions", "DELETE s6"]);

    // At the end of the AMF.
    nssf.maintain(&mut ours, &[1], now + after(900)).await;
    let last = token(&ours);
    ours.end().await;
    assert_eq!(nssf.requests(), ["DELETE s7"]);
    assert!(!holds_token(&last));
}

/// An NSSF without the service is asked again after an hour, another failure is tried again
/// after a time that doubles, and none of it ends the subscription that is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_subscription_is_not_asked_for_all_the_time() {
    let nssf = Nssf::start().await;
    let start = Instant::now();
    for status in [404, 501] {
        nssf.answers(status, json!({}));
        let mut ours = NssfSubscription::default();
        for (at, asked) in [(0, 1), (10, 0), (3590, 0), (3601, 1), (7100, 0), (7202, 1)] {
            nssf.maintain(&mut ours, &[1], start + after(at)).await;
            assert_eq!(nssf.requests().len(), asked, "{status} at {at}");
        }
    }

    let mut ours = NssfSubscription::default();
    nssf.answers(201, json!({}));
    nssf.maintain(&mut ours, &[1], start).await;
    let first = token(&ours);
    assert_eq!(nssf.requests().len(), 1);
    // A 201 without an ID is a failure too.
    nssf.answers(201, json!({ "subscriptionId": 7 }));
    let mut asked_at = Vec::new();
    for at in 2800..5000 {
        if at == 3000 {
            nssf.answers(500, json!({}));
        }
        nssf.maintain(&mut ours, &[1], start + after(at)).await;
        if !nssf.requests().is_empty() {
            asked_at.push(at);
        }
        // The one that is there stays until it expires.
        assert_eq!(holds_token(&first), at < 3600, "at {at}");
    }
    assert_eq!(asked_at, [2800, 2830, 2890, 3010, 3250, 3730, 4330, 4930]);

    nssf.answers(201, json!({}));
    nssf.maintain(&mut ours, &[1], start + after(5531)).await;
    assert_eq!(nssf.requests(), ["POST subscriptions"]);
    assert_eq!((ours.attempts.failures, ours.attempts.next_try), (0, None));

    // No NSSF, or one that cannot be found.
    for error in [SbiError::NfInstanceNotFound, SbiError::Timeout] {
        let (mut ours, mut finds) = (NssfSubscription::default(), 0);
        for at in [0, 10, 29, 31, 60, 92] {
            let find = || {
                finds += 1;
                let error = error.clone();
                async { Err(error) }
            };
            let own = ("amf-3716", "http://192.0.2.7/n");
            let changed = ours.maintain(vec![area(1)], own, start + after(at), find);
            assert!(changed.await.is_empty());
        }
        assert_eq!(finds, 3, "{error:?}");
        assert!(ours.held.is_none());
    }
}

/// The areas whose groups changed: by the answer to a subscription, and by a notification. The
/// same groups in another order change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_areas_with_other_groups_are_found() {
    let nssf = Nssf::start().await;
    let (mut ours, start) = (NssfSubscription::default(), Instant::now());
    let told = |data: Value| json!({ "authorizedNssaiAvailabilityData": data });
    nssf.answers(201, told(json!([entry(1, &[7]), entry(2, &[])])));
    assert_eq!(nssf.maintain(&mut ours, &[1, 2, 3], start).await, [1]);
    // The next one tells what was missed, also that there is nothing any more.
    let mut now = start + after(3000);
    for (answer, changed) in [
        (told(json!([entry(1, &[7]), entry(2, &[8])])), vec![2]),
        (told(json!([entry(1, &[7]), entry(2, &[8])])), vec![]),
        (json!({}), vec![1, 2]),
        (json!({}), vec![]),
    ] {
        nssf.answers(201, answer.clone());
        let got = nssf.maintain(&mut ours, &[1, 2, 3], now).await;
        assert_eq!(got, changed, "{answer}");
        now += after(3000);
    }

    let token = token(&ours);
    let notified = |data: Value| {
        let changed = notified(&token, &told(data)).expect("the token is in use");
        changed.iter().map(|area| area.tac).collect::<Vec<_>>()
    };
    let mut with_list = entry(1, &[4]);
    with_list["taiList"] = json!([tai(3)]);
    let mut with_range = entry(9, &[5]);
    with_range["taiRangeList"] = json!([{
        "plmnId": { "mcc": "001", "mnc": "01" },
        "tacRangeList": [{ "start": "000002", "end": "000003" }],
    }]);
    let mut elsewhere = entry(1, &[1]);
    elsewhere["tai"]["plmnId"]["mnc"] = "02".into();
    for (data, changed) in [
        (json!([entry(1, &[7, 8])]), vec![1]),
        (json!([entry(1, &[8, 7])]), vec![]),
        (json!([entry(1, &[8]), entry(1, &[7])]), vec![]),
        // An area that is not subscribed to, and one of another PLMN.
        (
            json!([entry(1, &[7, 8]), entry(9, &[1]), elsewhere]),
            vec![],
        ),
        (json!([with_list]), vec![1, 3]),
        (json!([with_range]), vec![1, 2, 3]),
        (
            json!([with_range, 5, { "tai": 1, "nsagInfos": [group(1)] }]),
            vec![],
        ),
        (json!([]), vec![2, 3]),
        (json!([]), vec![]),
    ] {
        assert_eq!(notified(data.clone()), changed, "{data}");
    }
    // Of another event.
    notified(json!([entry(1, &[7])]));
    let other = json!({ "subscriptionId": "s", "altNssai": [] });
    assert_eq!(super::notified(&token, &other), Some(vec![]));
    assert_eq!(notified(json!([entry(1, &[7])])), Vec::<u32>::new());
}

/// The handler of the notification. The areas with other groups go to the NGAP task.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_is_checked() {
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let queued = || {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.slice_groups_changed_drain()
    };
    queued();
    let told = Shared::default();
    lock(&told).areas = vec![area(1)];
    let token = Token::new(&told);
    let request = |types: &[&str], body: &Value| {
        let mut request = SbiRequest::post(format!("{NOTIFY_PATH}/t"));
        request.http.content = Some(body.to_string());
        request.peer_cert_present = !types.is_empty();
        request.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
        request
    };
    let new = |id: u8| json!({ "subscriptionId": "s", "authorizedNssaiAvailabilityData": [entry(1, &[id])] });

    for bad in [
        &["AMF"][..],
        &["NSSF", "AMF"],
        &["SCP", "AMF"],
        &["SEPP"],
        &[],
    ] {
        let answer = notify(&token.0, &request(bad, &new(1)), true);
        assert_eq!(answer.status, 403, "{bad:?}");
        assert_eq!(queued(), []);
    }
    for (id, good) in [(1, &["NSSF"][..]), (2, &["SCP"]), (3, &["nssf"])] {
        let answer = notify(&token.0, &request(good, &new(id)), true);
        assert_eq!((answer.status, queued()), (204, vec![area(1)]), "{good:?}");
    }
    let dev = notify(&token.0, &request(&[], &new(4)), false);
    assert_eq!((dev.status, queued()), (204, vec![area(1)]));
    // The same groups again.
    let same = notify(&token.0, &request(&["NSSF"], &new(4)), true);
    assert_eq!((same.status, queued()), (204, vec![]));

    let without_id = json!({ "authorizedNssaiAvailabilityData": [entry(1, &[5])] });
    let no_list = json!({ "subscriptionId": "s", "authorizedNssaiAvailabilityData": 5 });
    for body in [without_id, no_list] {
        let answer = notify(&token.0, &request(&["NSSF"], &body), true);
        assert_eq!((answer.status, queued()), (400, vec![]), "{body}");
    }
    let mut no_json = request(&["NSSF"], &Value::Null);
    no_json.http.content = Some("{".to_string());
    assert_eq!(notify(&token.0, &no_json, true).status, 400);

    let old = token.0.clone();
    drop(token);
    assert_eq!(notify(&old, &request(&["NSSF"], &new(6)), true).status, 404);
    assert_eq!(queued(), []);
}

/// The report goes first, and a changed one brings a new subscription, whose answer has the
/// groups in it. So does an NSSF that was started again. Then it gets the whole report too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_nssf_that_was_started_again_gets_everything() {
    let nssf = Nssf::start().await;
    let (mut ours, mut report) = (NssfSubscription::default(), Default::default());
    let start = Instant::now();
    let served = |sst| {
        let slices = vec![crate::context::SNssai { sst, sd: None }];
        vec![ServedArea {
            area: area(1),
            slices,
            ..Default::default()
        }]
    };
    let everything = |old, new| {
        let subscribe = "POST subscriptions".to_string();
        let mut all = vec!["PUT amf-3716".to_string(), subscribe];
        all.extend((old != new).then(|| format!("DELETE s{old}")));
        all
    };
    for (at, sst, reports, has_changed, expected) in [
        (0, 1, true, false, everything(1, 1)),
        (10, 1, true, false, vec![]),
        (20, 1, true, true, everything(1, 2)),
        (30, 2, true, false, everything(2, 3)),
        (40, 2, true, false, vec![]),
        // Without `amf.report_slices`.
        (50, 3, false, false, vec![]),
        (60, 3, false, true, everything(3, 4)[1..].to_vec()),
    ] {
        let report = reports.then_some(&mut report);
        let (own, now) = (("amf-3716", "http://192.0.2.7/n"), start + after(at));
        let find = || async { Ok(nssf.at.clone()) };
        pass(&mut ours, report, served(sst), has_changed, own, now, find).await;
        assert_eq!(nssf.requests(), expected, "{at}");
    }

    // The AMF ends (#4057): what is made at the NSSF then stays there.
    end_for_good(&mut ours, &mut report).await;
    assert_eq!(nssf.requests(), ["DELETE s4", "DELETE amf-3716"]);
    let (own, now) = (("amf-3716", "http://192.0.2.7/n"), start + after(70));
    let find = || async { Ok(nssf.at.clone()) };
    pass(
        &mut ours,
        Some(&mut report),
        served(1),
        true,
        own,
        now,
        find,
    )
    .await;
    assert_eq!(nssf.requests(), Vec::<String>::new());

    use crate::nrf_subscription::{apply_notification, NotifyAction::*};
    let is_told = || NSSF_HAS_CHANGED.swap(false, Ordering::Relaxed);
    let one = Evict("nf-3716".to_string());
    for (nf_type, action, expected) in [
        ("NSSF", &one, true),
        ("SMF", &one, false),
        ("NSSF", &Ignore, false),
    ] {
        apply_notification(nf_type, action).await;
        assert_eq!(is_told(), expected, "{nf_type} {action:?}");
    }
}
