//! Event subscriptions for a group of UEs (#2833, TS 29.518 §5.3.1.4): which UEs they are
//! about, how often each is reported, and what goes to another AMF with a member.

use super::am_policy_tests::registered_ue;
use super::restricted_service_tests::{cause_of, set_restriction, setup, udm_notifies};
use super::*;
use crate::event_targets::registered_targets;
use crate::namf_server::{test_namf_request_handler as namf, EventSubscriptionGuard};
use nextgcore_sbi::SbiRequest;
use serde_json::{json, Value};

const GROUP: &str = "0000000a-001-01-0A";
const OTHER_GROUP: &str = "0000000a-001-01-0B";

/// The body that asks for `events` of `target` with `options`.
fn body(port: u16, target: Value, events: &[Value], options: Value) -> Value {
    let mut subscription = json!({
        "eventList": events,
        "eventNotifyUri": format!("http://127.0.0.1:{port}/notify/2833"),
        "notifyCorrelationId": "corr-2833",
        "subsChangeNotifyUri": format!("http://127.0.0.1:{port}/change/2833"),
        "nfId": "3fa85f64-5717-4562-b3fc-2c963f662833",
        "options": options,
    });
    for (name, value) in target.as_object().expect("object") {
        subscription[name] = value.clone();
    }
    json!({ "subscription": subscription })
}

/// The answer to `body`, and the subscription.
async fn subscribe(body: Value) -> (Value, EventSubscriptionGuard) {
    let request = SbiRequest::post("/namf-evts/v1/subscriptions").with_json_body(&body);
    let answer = namf(request.expect("json")).await;
    assert_eq!(answer.status, 201, "{body}: {:?}", answer.http.content);
    let content = answer.http.content.as_deref().expect("a body");
    let created = serde_json::from_str(content).expect("json");
    (created, EventSubscriptionGuard::of(&answer))
}

fn continuous() -> Value {
    json!({ "trigger": "CONTINUOUS" })
}

/// Every report that arrives until it is quiet: its type and the end of the SUPI, sorted. Each
/// one says that the subscription is for more than one UE.
async fn reports(rx: &mut mpsc::Receiver<String>) -> Vec<(String, u64)> {
    let mut all = Vec::new();
    while let Ok(Some(body)) = tokio::time::timeout(Duration::from_millis(400), rx.recv()).await {
        let body: Value = serde_json::from_str(&body).expect("json");
        for report in body["reportList"].as_array().expect("reports") {
            assert_eq!(report["anyUe"], true, "{report}");
            all.push(about(report));
        }
    }
    all.sort();
    all
}

fn about(report: &Value) -> (String, u64) {
    let supi = report["supi"].as_str().expect("a SUPI");
    let id = supi.rsplit("00101").next().and_then(|id| id.parse().ok());
    let event = report["type"].as_str().expect("a type");
    (event.to_string(), id.expect("a number"))
}

fn stored(id: &EventSubscriptionGuard) -> Option<crate::context::EventSubscription> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.event_subscription_find(id.subscription_id())
}

fn fire(server: &NgapServer, id: u64) {
    let ue = server.ue_auth_state.get(id).expect("held").amf_ue;
    crate::namf_server::fire_registration_state_report(&ue, true);
}

/// A member is reported, and nobody else, at once and later. A UE that the UDM puts into the
/// group is a member from then on, and one taken out is none any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_subscription_is_about_its_members_2833() {
    let mut x = setup().await;
    let ids = [2_833_001u64, 2_833_002, 2_833_003];
    let [member, other, without] = ids;
    let supis = ids.map(|id| registered_ue(&mut x.server, id, (id % 100) as u32));
    // The letter case of a hexadecimal digit says nothing.
    let groups = json!([OTHER_GROUP, GROUP.to_uppercase()]);
    set_restriction(&mut x.server, member, "internalGroupIds", groups);
    set_restriction(
        &mut x.server,
        other,
        "internalGroupIds",
        json!([OTHER_GROUP]),
    );

    let (sink, port, mut rx) = notify_sink().await;
    let immediate = |event: &str| json!({ "type": event, "immediateFlag": true });
    let events = [
        immediate("REGISTRATION_STATE_REPORT"),
        immediate("CONNECTIVITY_STATE_REPORT"),
        immediate("REACHABILITY_REPORT"),
        immediate("LOCATION_REPORT"),
    ];
    let group = json!({ "groupId": GROUP });
    let (created, id) = subscribe(body(port, group.clone(), &events, continuous())).await;
    assert_eq!(created["subscription"]["groupId"], GROUP);
    let list = created["reportList"].as_array().expect("reports");
    let mut got: Vec<_> = list.iter().map(about).collect();
    got.sort();
    let of_member = |event: &str| (event.to_string(), member);
    let expected = [
        of_member("CONNECTIVITY_STATE_REPORT"),
        of_member("LOCATION_REPORT"),
        of_member("REACHABILITY_REPORT"),
        of_member("REGISTRATION_STATE_REPORT"),
    ];
    assert_eq!(got, expected);
    let targets = || {
        let held = stored(&id).expect("stored");
        let mut ids: Vec<u64> = registered_targets(&held).iter().map(|ue| ue.id).collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(targets(), [member], "of a period");

    let state = |ids: &[u64]| -> Vec<(String, u64)> {
        let of = |id: &u64| ("REGISTRATION_STATE_REPORT".to_string(), *id);
        ids.iter().map(of).collect()
    };
    let fire_all = |server: &NgapServer| ids.iter().for_each(|id| fire(server, *id));
    fire_all(&x.server);
    assert_eq!(reports(&mut rx).await, state(&[member]));

    let both = json!([OTHER_GROUP, GROUP]);
    let [of_member, of_other, of_without] = supis;
    for (supi, groups, members) in [
        (&of_other, Some(both), &[member, other][..]),
        (&of_without, Some(json!([GROUP])), &[member, other, without]),
        (&of_member, Some(json!([])), &[other, without]),
        (&of_other, None, &[without]),
    ] {
        let what = format!("{groups:?}");
        let answer = udm_notifies(supi, "internalGroupIds", groups).await;
        assert_eq!(answer.status, 204, "{what}");
        assert_eq!(targets(), members, "{what}");
        fire_all(&x.server);
        assert_eq!(reports(&mut rx).await, state(members), "{what}");
    }
    // What is no list of groups is refused, and the UE stays where it was.
    for bad in [json!([GROUP, "group-1"]), json!([1]), json!(GROUP)] {
        let answer = udm_notifies(&of_without, "internalGroupIds", Some(bad.clone())).await;
        assert_eq!(answer.status, 400, "{bad}");
    }
    assert_eq!(targets(), [without]);

    // What is no group is no target.
    let bad = body(port, json!({ "groupId": "group-1" }), &events, continuous());
    let request = SbiRequest::post("/namf-evts/v1/subscriptions").with_json_body(&bad);
    let answer = namf(request.expect("json")).await;
    let got = (answer.status, cause_of(&answer, "/cause"));
    assert_eq!(got, (400, "MANDATORY_IE_INCORRECT".to_string()));

    // An unregistered member is not reported on a period, or at once.
    x.server
        .ue_auth_state
        .with_mut(without, |s| s.registered = false);
    assert!(targets().is_empty());
    let (created, _none) = subscribe(body(port, group, &events, continuous())).await;
    assert!(created.get("reportList").is_none(), "{created}");
    for id in ids {
        x.server.forget_ue(id);
    }
    sink.stop().await.expect("stop");
}

/// The first reports without the immediateFlag, and the maximum of the reports, are for each
/// member. The subscription goes on for the others, and for members to come.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_member_has_its_own_reports_2833() {
    let mut x = setup().await;
    let ids = [2_833_011u64, 2_833_012, 2_833_013];
    for id in ids {
        registered_ue(&mut x.server, id, (id % 100) as u32);
    }
    let [first, second, late] = ids;
    for id in [first, second] {
        set_restriction(&mut x.server, id, "internalGroupIds", json!([GROUP]));
    }
    // It is not paged.
    x.server
        .ue_auth_state
        .with_mut(second, |s| s.cm_idle = true);
    let (sink, port, mut rx) = notify_sink().await;
    let of = |event: &str, id: u64| (event.to_string(), id);
    let group = json!({ "groupId": GROUP });
    let (location, reachability, registration) = (
        "LOCATION_REPORT",
        "REACHABILITY_REPORT",
        "REGISTRATION_STATE_REPORT",
    );

    let events = [json!({ "type": location }), json!({ "type": reachability })];
    let (created, id) = subscribe(body(port, group.clone(), &events, continuous())).await;
    assert!(created.get("reportList").is_none(), "{created}");
    let expected = [
        of(location, first),
        of(location, second),
        of(reachability, first),
        of(reachability, second),
    ];
    assert_eq!(reports(&mut rx).await, expected);
    assert!(!stored(&id).expect("stored").first_location_pending);
    drop(id);

    // What each one was told at once is what its next change is measured from.
    let gone = |s: &mut UeNasContext| s.mobile_reachable_expired = true;
    x.server.ue_auth_state.with_mut(second, gone);
    let events = [json!({ "type": reachability, "immediateFlag": true })];
    let (created, id) = subscribe(body(port, group.clone(), &events, continuous())).await;
    let list = created["reportList"].as_array().expect("reports");
    let mut told: Vec<_> = list
        .iter()
        .map(|r| (about(r).1, &r["reachability"]))
        .collect();
    told.sort_by_key(|(id, _)| *id);
    let (reachable, unreachable) = (json!("REACHABLE"), json!("UNREACHABLE"));
    assert_eq!(told, [(first, &reachable), (second, &unreachable)]);
    let change = |id: u64, state: &str| {
        let ue = x.server.ue_auth_state.get(id).expect("held").amf_ue;
        crate::namf_server::fire_reachability_change(&ue, state);
    };
    change(first, "REACHABLE");
    change(second, "UNREACHABLE");
    assert_eq!(reports(&mut rx).await, []);
    change(second, "REACHABLE");
    assert_eq!(reports(&mut rx).await, [of(reachability, second)]);
    drop(id);

    let events = [json!({ "type": registration })];
    for (options, max) in [
        (json!({ "trigger": "ONE_TIME" }), 1),
        (json!({ "trigger": "CONTINUOUS", "maxReports": 2 }), 2),
    ] {
        set_restriction(&mut x.server, late, "internalGroupIds", json!([]));
        let (_, id) = subscribe(body(port, group.clone(), &events, options.clone())).await;
        for _ in 0..3 {
            fire(&x.server, first);
        }
        let expected = vec![of(registration, first); max];
        assert_eq!(reports(&mut rx).await, expected, "{options}");
        set_restriction(&mut x.server, late, "internalGroupIds", json!([GROUP]));
        for id in ids {
            fire(&x.server, id);
        }
        let expected = [of(registration, second), of(registration, late)];
        assert_eq!(reports(&mut rx).await, expected, "{options}");
        assert!(stored(&id).is_some(), "{options}");
    }
    for id in ids {
        x.server.forget_ue(id);
    }
    sink.stop().await.expect("stop");
}

/// TS 29.518 §5.2.2.2.1.1 case b: the subscription of the group goes to the other AMF with a
/// member, with the reports that are left for it, and stays here. The other AMF creates it
/// once, for the whole group, and tells the consumer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_subscription_goes_with_a_member_and_stays_2833() {
    let mut x = setup().await;
    let ids = [2_833_021u64, 2_833_022];
    let supis = ids.map(|id| registered_ue(&mut x.server, id, (id % 100) as u32));
    for id in ids {
        set_restriction(&mut x.server, id, "internalGroupIds", json!([GROUP]));
    }
    let (sink, port, mut rx) = notify_sink().await;
    let event = "REGISTRATION_STATE_REPORT";
    let options = json!({
        "trigger": "CONTINUOUS",
        "maxReports": 3,
        "expiry": "2099-01-01T00:00:00Z",
    });
    let events = [json!({ "type": event })];
    let group = json!({ "groupId": GROUP });
    let (_, own) = subscribe(body(port, group, &events, options.clone())).await;
    let of_one = json!({ "supi": supis[0] });
    let (_, single) = subscribe(body(port, of_one, &events, continuous())).await;
    let of_other = json!({ "groupId": OTHER_GROUP });
    let (_, _other) = subscribe(body(port, of_other, &events, continuous())).await;
    fire(&x.server, ids[1]);
    assert_eq!(reports(&mut rx).await, [(event.to_string(), ids[1])]);

    let mut given = Vec::new();
    for (supi, left) in supis.iter().zip([3, 2]) {
        let reason = json!({ "reason": "MOBI_REG_UE_VALIDATED", "accessType": "3GPP_ACCESS" });
        let path = format!("/namf-comm/v1/ue-contexts/{supi}/transfer");
        let request = SbiRequest::post(path).with_json_body(&reason);
        let answer = namf(request.expect("json")).await;
        assert_eq!(answer.status, 200);
        let content = answer.http.content.as_deref().expect("a body");
        let context: Value = serde_json::from_str(content).expect("json");
        let list = &context["ueContext"]["eventSubscriptionList"];
        let mut of_group = list.as_array().expect("a list").clone();
        of_group.retain(|s| s.get("groupId").is_some());
        assert_eq!(of_group.len(), 1, "{list}");
        assert_eq!(of_group[0]["groupId"], GROUP);
        // Table 6.2.6.2.6-1 and Table 6.2.6.2.3-1: of each member, and what is left of it.
        assert_eq!(of_group[0]["options"]["maxReports"], 3, "{list}");
        assert_eq!(of_group[0]["eventList"][0]["maxReports"], left, "{list}");
        given.push(json!({ "eventSubscriptionList": of_group }));
    }
    let done = json!({ "transferStatus": "TRANSFERRED" });
    let path = format!("/namf-comm/v1/ue-contexts/{}/transfer-update", supis[0]);
    let request = SbiRequest::post(path).with_json_body(&done).expect("json");
    assert_eq!(namf(request).await.status, 200);
    assert!(stored(&single).is_none(), "it was about this UE");
    assert!(stored(&own).is_some(), "it is about others too");

    // The other AMF, which is the same process here: its consumer has none there.
    drop(own);
    let take = |i: usize| {
        crate::namf_server::take_over_transferred_event_subscriptions(
            "ue",
            Some(&supis[i]),
            &given[i],
        )
    };
    let created = take(0);
    assert_eq!(created.len(), 1);
    let id = EventSubscriptionGuard::id(created[0].clone());
    let held = stored(&id).expect("stored");
    assert_eq!((held.group(), held.supi.as_ref()), (Some(GROUP), None));
    let told = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await;
    let told: Value = serde_json::from_str(&told.expect("in time").expect("open")).expect("json");
    let report = &told["reportList"][0];
    assert_eq!(report["type"], "SUBSCRIPTION_ID_ADDITION");
    assert!(report.get("supi").is_none(), "{report}");
    let left = report["state"]["remainDuration"].as_u64();
    assert!(left.is_some_and(|s| s > 3600), "{report}");

    // The second member brings nothing new but its own count, however often it comes.
    assert!(take(1).is_empty() && take(1).is_empty());
    let ue = |id: u64| {
        let mut ue = x.server.ue_auth_state.get(id).expect("held").amf_ue;
        ue.am_data = Some(json!({ "internalGroupIds": [GROUP] }));
        ue
    };
    for _ in 0..4 {
        for id in ids {
            crate::namf_server::fire_registration_state_report(&ue(id), true);
        }
    }
    let mut expected = vec![(event.to_string(), ids[0]); 3];
    expected.extend(vec![(event.to_string(), ids[1]); 2]);
    assert_eq!(reports(&mut rx).await, expected);

    // One that the consumer made here itself is enough too, and one of another consumer not.
    drop(id);
    let own = body(
        port,
        json!({ "groupId": GROUP.to_uppercase() }),
        &events,
        options,
    );
    let (_, _own) = subscribe(own).await;
    assert!(take(0).is_empty());
    given[0]["eventSubscriptionList"][0]["subsChangeNotifyUri"] =
        json!(format!("http://127.0.0.1:{port}/change/another"));
    let created = crate::namf_server::take_over_transferred_event_subscriptions(
        "ue",
        Some(&supis[0]),
        &given[0],
    );
    assert_eq!(created.len(), 1);
    let _another = EventSubscriptionGuard::id(created[0].clone());
    for id in ids {
        x.server.forget_ue(id);
    }
    sink.stop().await.expect("stop");
}

/// Each member brings what is left for it, down to nothing, whichever member comes first. The
/// others have all of theirs, also of an event that ended for the first one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_without_reports_left_gets_none_at_the_new_amf_2833() {
    let mut x = setup().await;
    let ids = [2_833_031u64, 2_833_032, 2_833_033];
    let supis = ids.map(|id| registered_ue(&mut x.server, id, (id % 100) as u32));
    for id in ids {
        set_restriction(&mut x.server, id, "internalGroupIds", json!([GROUP]));
    }
    let (sink, port, mut rx) = notify_sink().await;
    let (registration, connectivity) = ("REGISTRATION_STATE_REPORT", "CONNECTIVITY_STATE_REPORT");
    let events = [registration, connectivity].map(|event| json!({ "type": event }));
    let max_of_3 = json!({ "trigger": "CONTINUOUS", "maxReports": 3 });
    // The reports of the first and second member before they move.
    for (options, max, made) in [
        (json!({ "trigger": "ONE_TIME" }), 1, [1, 0]),
        (max_of_3.clone(), 3, [3, 1]),
        (max_of_3, 3, [2, 0]),
    ] {
        for order in [[0, 1], [1, 0]] {
            let what = format!("{options}, {made:?}, {order:?}");
            let mut asked = body(port, json!({ "groupId": GROUP }), &events, options.clone());
            let subscription = asked["subscription"].as_object_mut().expect("object");
            subscription.remove("subsChangeNotifyUri");
            let (_, own) = subscribe(asked).await;
            for (id, made) in ids.iter().zip(made) {
                (0..made).for_each(|_| fire(&x.server, *id));
            }
            assert_eq!(reports(&mut rx).await.len(), made[0] + made[1], "{what}");
            let given = [0, 1].map(|i| {
                let ue = x.server.ue_auth_state.get(ids[i]).expect("held").amf_ue;
                let held = stored(&own).expect("stored");
                let entry = crate::namf_server::subscription_transfer_json(&held, &ue);
                let left = |event: usize| entry["eventList"][event]["maxReports"].clone();
                assert_eq!(left(0), max - made[i], "{what}: {entry}");
                assert_eq!(left(1), max, "{what}: {entry}");
                json!({ "eventSubscriptionList": [entry] })
            });
            drop(own);

            let mut created = Vec::new();
            for i in order {
                created.extend(
                    crate::namf_server::take_over_transferred_event_subscriptions(
                        "ue",
                        Some(&supis[i]),
                        &given[i],
                    ),
                );
            }
            assert_eq!(created.len(), 1, "{what}");
            let id = EventSubscriptionGuard::id(created[0].clone());
            let held = stored(&id).expect("stored");
            assert!(held.events.iter().all(|e| e.get("maxReports").is_none()));
            for id in ids {
                (0..4).for_each(|_| fire(&x.server, id));
            }
            let mut expected = Vec::new();
            for (id, left) in ids.iter().zip([max - made[0], max - made[1], max]) {
                expected.extend(vec![(registration.to_string(), *id); left]);
            }
            assert_eq!(reports(&mut rx).await, expected, "{what}");
            let mut ue = x.server.ue_auth_state.get(ids[0]).expect("held").amf_ue;
            ue.am_data = Some(json!({ "internalGroupIds": [GROUP] }));
            // Only a change is reported.
            for connected in [true, false, true, false] {
                crate::namf_server::fire_connectivity_state_report(&ue, connected);
            }
            let expected = vec![(connectivity.to_string(), ids[0]); max];
            assert_eq!(reports(&mut rx).await, expected, "{what}");
        }
    }
    for id in ids {
        x.server.forget_ue(id);
    }
    sink.stop().await.expect("stop");
}

/// An entry with a `supi` and a `groupId` is about that UE, and does not become one for the
/// whole group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transferred_subscription_does_not_get_wider_2833() {
    let mut x = setup().await;
    let ids = [2_833_041u64, 2_833_042];
    let supis = ids.map(|id| registered_ue(&mut x.server, id, (id % 100) as u32));
    for id in ids {
        set_restriction(&mut x.server, id, "internalGroupIds", json!([GROUP]));
    }
    let (sink, port, mut rx) = notify_sink().await;
    let events = [json!({ "type": "REGISTRATION_STATE_REPORT" })];
    let target = json!({ "groupId": GROUP, "supi": supis[0] });
    let entry = body(port, target, &events, continuous())["subscription"].clone();
    let created = crate::namf_server::take_over_transferred_event_subscriptions(
        "ue",
        Some(&supis[0]),
        &json!({ "eventSubscriptionList": [entry] }),
    );
    assert_eq!(created.len(), 1);
    let _id = EventSubscriptionGuard::id(created[0].clone());
    let mut next = async || -> Value {
        let body = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await;
        serde_json::from_str(&body.expect("in time").expect("open")).expect("json")
    };
    let told = next().await;
    assert_eq!(told["reportList"][0]["type"], "SUBSCRIPTION_ID_CHANGE");
    ids.iter().rev().for_each(|id| fire(&x.server, *id));
    let report = next().await["reportList"][0].clone();
    assert_eq!(about(&report).1, ids[0], "{report}");
    let more = tokio::time::timeout(Duration::from_millis(400), rx.recv()).await;
    assert!(more.is_err(), "{more:?}");

    // Without the maximum of each member, the most that an event has left is taken for it.
    for (trigger, left, wanted) in [
        ("CONTINUOUS", 2, Some(2)),
        ("CONTINUOUS", 0, Some(1)),
        ("ONE_TIME", 0, None),
    ] {
        let events = [json!({ "type": "REGISTRATION_STATE_REPORT", "maxReports": left })];
        let group = json!({ "groupId": GROUP });
        let entry = body(port, group, &events, json!({ "trigger": trigger }));
        let created = crate::namf_server::take_over_transferred_event_subscriptions(
            "ue",
            Some(&supis[0]),
            &json!({ "eventSubscriptionList": [entry["subscription"]] }),
        );
        let id = EventSubscriptionGuard::id(created[0].clone());
        let held = stored(&id).expect("stored");
        assert_eq!(held.max_reports, wanted, "{trigger}, {left}");
        let key = ("REGISTRATION_STATE_REPORT".to_string(), supis[0].clone());
        let max = held.max_reports_per_ue().expect("a maximum");
        assert_eq!(max - held.reports_made[&key], left, "{trigger}, {left}");
    }
    for id in ids {
        x.server.forget_ue(id);
    }
    sink.stop().await.expect("stop");
}
