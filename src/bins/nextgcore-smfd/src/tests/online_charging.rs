//! #2737: online traffic under the control of a quota, through the SMF's own handlers, with a
//! real UPF (upfd's library) that stops it, and a CHF that is a stand-in.
//!
//! A packet has 1000 octets. The one that uses a quota up is counted and not carried on.

use super::charged_sessions::{
    all_traffic, alone, at_cell, containers, limits, notified, triggers, update, video, Chf, Got,
};
use super::session_release::until;
use super::usage_monitoring::{merged, Net, OTHER, VIDEO};
use super::*;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// All traffic in rating group 10, with a quota.
pub(super) fn online() -> Value {
    let online = json!({ "chgDecs": { "c": { "online": true, "offline": false } } });
    merged(all_traffic(), online)
}

/// What a CHF says of rating group 10.
pub(super) fn of_ten(information: Value) -> Value {
    json!({ "multipleUnitInformation": [merged(json!({ "ratingGroup": 10 }), information)] })
}

pub(super) fn granted(octets: u64) -> Value {
    of_ten(json!({ "resultCode": "SUCCESS", "grantedUnit": { "totalVolume": octets } }))
}

/// Settings with which only the CHF stops traffic, and a request is repeated for long.
pub(super) fn patient() -> charging::Settings {
    charging::Settings {
        attempts: 1000,
        ..limits(0)
    }
}

/// Whether `body` asks for a quota for `group`.
pub(super) fn asks(body: &Value, group: u32) -> bool {
    let usage = body["multipleUnitUsage"].as_array().into_iter().flatten();
    let mut of_group = usage.filter(|u| u["ratingGroup"] == group);
    of_group.any(|u| u["requestedUnit"].is_object())
}

/// The triggers of the containers of group 10 in `body`.
pub(super) fn why(body: &Value) -> Vec<String> {
    let containers = containers(body, 10);
    let all = containers.iter().flat_map(|c| triggers(c));
    all.map(str::to_string).collect()
}

fn octets(chf: &Chf, groups: [u32; 2]) -> [u64; 2] {
    let got = chf.got();
    groups.map(|g| got.octets(g))
}

/// The UPF has each gate that the SMF wants.
pub(super) async fn settled(net: &Net) {
    until("the gate at the UPF", || {
        let b = net.binding();
        let session = b.usage.charging.as_deref().expect("charged");
        session.gates().next().is_some() && !b.usage.gates_wait(session)
    })
    .await;
}

/// The answer to request number `n` is taken, and the UPF has the gate.
pub(super) async fn answered(chf: &Chf, net: &Net, n: usize) {
    chf.until("the request", |g| g.requests.len() >= n).await;
    until("its answer", || {
        let b = net.binding();
        let session = b.usage.charging.expect("charged");
        session.unanswered.is_none() && session.last_request as usize >= n
    })
    .await;
    settled(net).await;
}

pub(super) async fn session(chf: &Chf, psi: u8, created: Value) -> Net {
    let net = Net::new(psi, created).await;
    answered(chf, &net, 1).await;
    net
}

/// The traffic waits for the CHF's answer to the Initial, unless the rule lets it start
/// (`sdfHandl`). What is stopped is not charged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn online_traffic_waits_for_its_quota_2737() {
    alone!(_state);
    for (may_start, before) in [(None, 0), (Some(false), 0), (Some(true), 3000)] {
        let chf = Chf::start(patient()).await;
        chf.got().answers = vec![(503, json!({})); 1000];
        let mut created = online();
        if let Some(may_start) = may_start {
            created["chgDecs"]["c"]["sdfHandl"] = may_start.into();
        }
        let net = Net::new(1, created).await;
        chf.until("the Initial", |g| g.requests.len() > 1).await;
        assert!(asks(&chf.got().requests[0].1, 10), "in the Initial");
        settled(&net).await;
        assert_eq!(net.sends(OTHER, 3).await, before, "{may_start:?}");
        chf.got().says = granted(100_000);
        chf.got().answers.clear();
        chf.until("the Initial", |g| g.taken().count() == 1).await;
        until("the quota", || {
            net.binding().usage.charging.unwrap().unanswered.is_none()
        })
        .await;
        settled(&net).await;
        assert_eq!(net.sends(OTHER, 4).await, 4000);
        net.release().await;
        chf.until("the Termination", Got::done).await;
        assert_eq!(chf.got().octets(10), before + 4000);
        let last = &chf.all().requests.pop().unwrap().1;
        assert!(!asks(last, 10), "a Termination asks for nothing");
        let c = &containers(last, 10)[0];
        assert_eq!(c["quotaManagementIndicator"], "ONLINE_CHARGING");
        assert!(c["time"].is_u64(), "the CHF chooses what it counts: {c}");
        chf.stop().await;
    }
}

/// More is asked for at the threshold, while the traffic goes on, and when the quota is used
/// up. After the final units the traffic stops, until the CHF has another quota.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quota_is_renewed_until_the_final_units_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = of_ten(json!({
        "grantedUnit": { "totalVolume": 10_000 }, "volumeQuotaThreshold": 4000,
    }));
    let net = session(&chf, 2, online()).await;
    assert_eq!(net.sends(OTHER, 7).await, 7000, "over the threshold");
    answered(&chf, &net, 2).await;
    {
        let got = chf.got();
        let update = &got.requests[1].1;
        assert_eq!(why(update), ["QUOTA_THRESHOLD"]);
        assert_eq!(containers(update, 10)[0]["totalVolume"], 7000);
        assert!(asks(update, 10));
        assert!(update.get("triggers").is_none(), "none of the session");
    }
    // The new one counts from there: 5 packets are below its threshold.
    assert_eq!(net.sends(OTHER, 5).await, 5000);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(chf.got().requests.len(), 2);

    let last = json!({
        "grantedUnit": { "totalVolume": 3000 },
        "volumeQuotaThreshold": 1000,
        "finalUnitIndication": { "finalUnitAction": "TERMINATE" },
    });
    chf.got().says = of_ten(last);
    assert_eq!(net.sends(OTHER, 1).await, 1000);
    answered(&chf, &net, 3).await;
    assert_eq!(net.sends(OTHER, 6).await, 3000, "the final units");
    chf.until("the last Update", |g| g.requests.len() == 4)
        .await;
    {
        let got = chf.got();
        let update = &got.requests[3].1;
        assert_eq!(why(update), ["QUOTA_EXHAUSTED"]);
        assert!(!asks(update, 10), "there is no more");
        assert_eq!(got.octets(10), 16_000);
    }
    assert_eq!(net.sends(OTHER, 3).await, 0);

    // The user pays, and the CHF asks for a request.
    let uri = chf.got().requests[0].1["notifyUri"].to_string();
    let uri = uri.trim_matches('"').to_string();
    chf.got().says = granted(50_000);
    let report = json!({ "notificationType": "REAUTHORIZATION",
        "reauthorizationDetails": [{ "ratingGroup": 10 }] });
    assert_eq!(notified(&uri, report).await, 204);
    answered(&chf, &net, 5).await;
    {
        let got = chf.got();
        let update = &got.requests[4].1;
        assert_eq!(why(update), ["FORCED_REAUTHORISATION"]);
        assert!(asks(update, 10));
        assert_eq!(containers(update, 10)[0]["totalVolume"], 0);
    }
    assert_eq!(net.sends(OTHER, 2).await, 2000);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 18_000);
    chf.stop().await;
}

/// A quota without a threshold is used up, and the traffic stops until the CHF gives the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_used_up_quota_stops_the_traffic_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = granted(3000);
    let net = session(&chf, 3, online()).await;
    chf.got().answers = vec![(503, json!({})); 1000];
    assert_eq!(net.sends(OTHER, 8).await, 3000);
    chf.until("the Update", |g| g.requests.len() > 2).await;
    assert_eq!(
        net.sends(OTHER, 2).await,
        0,
        "while the CHF does not answer"
    );
    chf.got().answers.clear();
    chf.until("the Update", |g| g.taken().count() == 2).await;
    until("the next quota", || {
        net.binding().usage.charging.unwrap().unanswered.is_none()
    })
    .await;
    settled(&net).await;
    assert_eq!(net.sends(OTHER, 2).await, 2000);
    let update = chf.got().taken().nth(1).unwrap().1.clone();
    assert_eq!(why(&update), ["QUOTA_EXHAUSTED"]);
    assert!(asks(&update, 10));
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 5000);
    chf.stop().await;
}

/// What each answer without a quota means: the traffic stops, or goes on when the setting says
/// so; one that the CHF wants without a quota goes on and is reported as such.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_without_a_quota_2737() {
    alone!(_state);
    let units = json!({ "grantedUnit": { "totalVolume": 0 } });
    let action = |action: &str| json!({ "finalUnitIndication": { "finalUnitAction": action } });
    let result = |code: &str| json!({ "resultCode": code });
    let pass = charging::WithoutQuota::Pass;
    let stop = charging::WithoutQuota::Stop;
    let denied = [
        "END_USER_SERVICE_DENIED",
        "QUOTA_LIMIT_REACHED",
        "END_USER_SERVICE_REJECTED",
        "RATING_FAILED",
    ];
    let mut cases = vec![
        (json!({}), stop, false),
        (json!({}), pass, true),
        (of_ten(json!({})), pass, true),
        (of_ten(json!({})), stop, false),
        (of_ten(units.clone()), stop, false),
        (of_ten(units.clone()), pass, true),
        (of_ten(merged(units, action("TERMINATE"))), pass, false),
        (of_ten(action("REDIRECT")), pass, false),
        (
            of_ten(result("QUOTA_MANAGEMENT_NOT_APPLICABLE")),
            stop,
            true,
        ),
    ];
    for code in denied {
        cases.push((of_ten(result(code)), stop, false));
        cases.push((of_ten(result(code)), pass, true));
    }
    for (says, without_quota, goes) in cases {
        let settings = charging::Settings {
            without_quota,
            ..patient()
        };
        let chf = Chf::start(settings).await;
        chf.got().says = says.clone();
        let net = session(&chf, 4, online()).await;
        let octets = if goes { 3000 } else { 0 };
        assert_eq!(
            net.sends(OTHER, 3).await,
            octets,
            "{says} {without_quota:?}"
        );
        net.release().await;
        chf.until("the Termination", Got::done).await;
        let got = chf.all();
        assert_eq!(got.octets(10), octets, "{says}");
        if goes {
            let last = &got.requests.last().unwrap().1;
            let indicator = &containers(last, 10)[0]["quotaManagementIndicator"];
            assert_eq!(indicator, "OFFLINE_CHARGING");
        }
        chf.stop().await;
    }
}

/// The CHF asks for a request, and then does not know the session any more: the one that takes its
/// place asks for the quota, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_charging_session_asks_again_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = of_ten(json!({ "resultCode": "QUOTA_LIMIT_REACHED" }));
    let net = session(&chf, 5, online()).await;
    let uri = chf.got().requests[0].1["notifyUri"].to_string();
    chf.got().says = granted(50_000);
    chf.got().answers = vec![(404, json!({}))];
    let report = json!({ "notificationType": "REAUTHORIZATION" });
    assert_eq!(notified(uri.trim_matches('"'), report).await, 204);
    chf.until("the other session", |g| g.requests.len() >= 3)
        .await;
    assert!(asks(&chf.got().requests[2].1, 10));
    until("the quota", || {
        net.binding().usage.charging.unwrap().unanswered.is_none()
    })
    .await;
    settled(&net).await;
    assert_eq!(net.sends(OTHER, 2).await, 2000);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// The session holds its quota from the first moment, before its Initial can go out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_quota_is_held_from_the_begin_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    let net = session(&chf, 4, online()).await;
    let applying = crate::SmContextLock::acquire(crate::policy_apply_locks(), &net.reference).await;
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.get_mut(&net.reference).unwrap().usage.charging = None;
    }
    charging_session::begin(&net.reference);
    let session = net.binding().usage.charging.expect("charged");
    assert!(session.groups[&10].asks());
    drop(applying);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// The CHF suspends the quota, and takes it up again when it asks for a request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chf_suspends_and_resumes_the_quota_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = of_ten(json!({ "resultCode": "QUOTA_MANAGEMENT_NOT_APPLICABLE" }));
    let net = session(&chf, 5, online()).await;
    assert_eq!(net.sends(OTHER, 2).await, 2000);
    let uri = chf.got().requests[0].1["notifyUri"].to_string();
    let uri = uri.trim_matches('"').to_string();
    chf.got().says = granted(2000);
    let report = json!({ "notificationType": "REAUTHORIZATION" });
    assert_eq!(notified(&uri, report).await, 204);
    answered(&chf, &net, 2).await;
    {
        let got = chf.got();
        let update = &got.requests[1].1;
        assert_eq!(triggers(update), ["FORCED_REAUTHORISATION"]);
        assert!(asks(update, 10));
        let indicator = &containers(update, 10)[0]["quotaManagementIndicator"];
        assert_eq!(indicator, "OFFLINE_CHARGING", "used without a quota");
        drop(got);
        chf.got().answers = vec![(503, json!({})); 1000];
    }
    assert_eq!(net.sends(OTHER, 5).await, 2000, "and then it ends");
    chf.got().answers.clear();
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// A quota ends after its validity time, and when there was no traffic for its holding time: it
/// is given back, and the next packet asks for another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quota_ends_with_its_times_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = granted(50_000);
    chf.got().answers = vec![(
        0,
        of_ten(json!({ "grantedUnit": { "totalVolume": 50_000 }, "validityTime": 1 })),
    )];
    let net = session(&chf, 6, online()).await;
    let mut holds = of_ten(json!({ "grantedUnit": { "totalVolume": 50_000 } }));
    holds["multipleUnitInformation"][0]["quotaHoldingTime"] = 2.into();
    chf.got().says = holds;
    answered(&chf, &net, 2).await;
    {
        let got = chf.got();
        assert_eq!(why(&got.requests[1].1), ["VALIDITY_TIME"]);
        assert!(asks(&got.requests[1].1, 10));
    }
    // Traffic within the holding time: it does not end.
    let began = Instant::now();
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(net.sends(OTHER, 1).await, 1000);
    }
    assert!(began.elapsed() > Duration::from_secs(2));
    assert_eq!(chf.got().requests.len(), 2);
    chf.until("it is given back", |g| g.requests.len() == 3)
        .await;
    {
        let got = chf.got();
        let update = &got.requests[2].1;
        assert_eq!(why(update), ["QHT"]);
        assert!(!asks(update, 10));
        assert_eq!(containers(update, 10)[0]["totalVolume"], 4000);
    }
    settled(&net).await;
    chf.got().says = granted(50_000);
    assert_eq!(net.sends(OTHER, 1).await, 0, "there is no quota now");
    answered(&chf, &net, 4).await;
    {
        let got = chf.got();
        assert_eq!(why(&got.requests[3].1), ["START_OF_SERVICE_DATA_FLOW"]);
        assert!(asks(&got.requests[3].1, 10));
    }
    assert_eq!(net.sends(OTHER, 2).await, 2000);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 6000);
    chf.stop().await;
}

/// Without a holding time from the CHF the one of the setting holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_holding_time_of_the_setting_2737() {
    alone!(_state);
    let settings = charging::Settings {
        quota_holding_seconds: 1,
        ..patient()
    };
    let chf = Chf::start(settings).await;
    chf.got().says = granted(50_000);
    let net = session(&chf, 15, online()).await;
    chf.until("it is given back", |g| g.requests.len() == 2)
        .await;
    assert_eq!(why(&chf.got().requests[1].1), ["QHT"]);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// A quota of time ends without another packet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quota_of_time_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = of_ten(json!({ "grantedUnit": { "time": 2 },
        "finalUnitIndication": { "finalUnitAction": "TERMINATE" } }));
    let net = session(&chf, 7, online()).await;
    assert_eq!(net.sends(OTHER, 1).await, 1000);
    chf.until("the Update", |g| g.requests.len() == 2).await;
    {
        let got = chf.got();
        let update = &got.requests[1].1;
        assert_eq!(why(update), ["QUOTA_EXHAUSTED"]);
        let time = containers(update, 10)[0]["time"].as_u64().unwrap();
        assert!((1..=4).contains(&time), "{time}");
    }
    assert_eq!(net.sends(OTHER, 2).await, 0);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// No CHF answers: the traffic goes on without a quota, as the failure handling says, and it is
/// under its control again when the CHF is back. What was used meanwhile is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_an_answer_the_traffic_goes_on_2737() {
    alone!(_state);
    let settings = charging::Settings {
        attempts: 2,
        ..limits(0)
    };
    let chf = Chf::start(settings).await;
    chf.got().answers = vec![(503, json!({})); 1000];
    let net = Net::new(8, online()).await;
    until("it goes on", || {
        net.binding().usage.charging.unwrap().opened
    })
    .await;
    settled(&net).await;
    assert_eq!(net.sends(OTHER, 5).await, 5000);
    chf.got().says = granted(8000);
    chf.got().answers.clear();
    until("a quota", || !net.binding().usage.charging.unwrap().opened).await;
    settled(&net).await;
    chf.got().answers = vec![(503, json!({})); 1000];
    let more = net.sends(OTHER, 6).await;
    assert_eq!(more, 3000, "the quota counts from the request on");
    chf.got().answers.clear();
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 8000);
    chf.stop().await;
}

/// The NRF does not answer from the start, so no CHF is known. The failure handling is for this
/// too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn while_the_nrf_does_not_answer_2737() {
    alone!(_state);
    use charging::FailureHandling::*;
    for (failure_handling, octets) in [(Continue, 2000), (RetryAndTerminate, 0)] {
        charging::configure(charging::Settings {
            attempts: 2,
            failure_handling,
            ..limits(0)
        });
        chf::configure(true, None);
        let _known = chf::ForTest::listed(None);
        let net = Net::new(14, online()).await;
        if octets > 0 {
            until("it goes on", || {
                net.binding().usage.charging.unwrap().opened
            })
            .await;
        } else {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        settled(&net).await;
        assert_eq!(net.sends(OTHER, 2).await, octets, "{failure_handling:?}");
        net.release().await;
        // They would wait for the CHF of another test.
        usage_mon::forget_all_for_test();
    }
    charging::configure(Default::default());
}

/// A CHF that refuses the session gives its online traffic no quota; the offline traffic goes
/// on. One that says that no charging is needed lets all of it go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_session_has_no_quota_2737() {
    alone!(_state);
    let paid = json!({ "chgId": "cv", "ratingGroup": 20, "online": true });
    for (cause, goes) in [
        ("QUOTA_LIMIT_REACHED", 0),
        ("CHARGING_NOT_APPLICABLE", 2000),
    ] {
        let chf = Chf::start(patient()).await;
        chf.got().answers = vec![(403, json!({ "cause": cause }))];
        let net = Net::new(9, merged(all_traffic(), video(paid.clone()))).await;
        until("refused", || {
            let b = net.binding();
            let session = b.usage.charging.as_deref().unwrap();
            session.over && !b.usage.gates_wait(session)
        })
        .await;
        until("no URR for the usage", || {
            net.binding().usage.live().all(|u| u.charged.is_none())
        })
        .await;
        assert_eq!(net.sends(VIDEO, 2).await, goes, "{cause}");
        assert_eq!(net.sends(OTHER, 2).await, 2000);
        net.release().await;
        chf.stop().await;
    }
}

/// The CHF ends the charging session: online traffic has no quota any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_charging_session_has_no_quota_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = granted(50_000);
    let net = session(&chf, 10, online()).await;
    assert_eq!(net.sends(OTHER, 2).await, 2000);
    let uri = chf.got().requests[0].1["notifyUri"].to_string();
    let abort = json!({ "notificationType": "ABORT_CHARGING" });
    assert_eq!(notified(uri.trim_matches('"'), abort).await, 204);
    chf.until("the Termination", Got::done).await;
    until("no quota", || {
        let b = net.binding();
        let session = b.usage.charging.as_deref().unwrap();
        session.over && !b.usage.gates_wait(session)
    })
    .await;
    assert_eq!(net.sends(OTHER, 2).await, 0);
    assert_eq!(chf.got().octets(10), 2000);
    net.release().await;
    chf.stop().await;
}

/// Offline and online traffic of one session: only the online one has a quota. When its rule
/// ends, the CHF gets the quota back, also one of which nothing was used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_rating_group_has_its_quota_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = json!({ "multipleUnitInformation": [
        { "ratingGroup": 20, "grantedUnit": { "totalVolume": 2000 },
          "finalUnitIndication": { "finalUnitAction": "TERMINATE" } },
        { "ratingGroup": 77, "grantedUnit": { "totalVolume": 1 } },
        { "ratingGroup": 10, "grantedUnit": { "totalVolume": 1 } },
    ]});
    let paid = json!({ "chgId": "cv", "ratingGroup": 20, "online": true });
    let net = session(&chf, 11, merged(all_traffic(), video(paid.clone()))).await;
    assert!(!asks(&chf.got().requests[0].1, 10));
    assert_eq!(net.sends(VIDEO, 4).await, 2000);
    assert_eq!(net.sends(OTHER, 4).await, 4000);
    chf.until("the final units", |g| g.octets(20) == 2000).await;
    let groups = net.binding().usage.charging.unwrap().groups;
    assert!(
        !groups.contains_key(&77),
        "one that the session does not have"
    );

    let other_group = json!({ "chgDecs": { "cv": { "ratingGroup": 21 } } });
    chf.got().says = json!({ "multipleUnitInformation": [
        { "ratingGroup": 21, "grantedUnit": { "totalVolume": 9000 } } ]});
    assert_eq!(net.notify(other_group).await, 204);
    chf.until("the quota of the other group", |g| {
        g.requests.iter().any(|(_, body, _)| asks(body, 21))
    })
    .await;
    let n = chf.got().requests.len();
    answered(&chf, &net, n).await;
    let offline = json!({ "chgDecs": { "cv": { "online": false, "offline": true } } });
    assert_eq!(net.notify(offline).await, 204);
    chf.until("it is given back", |g| {
        let all = g
            .requests
            .iter()
            .flat_map(|(_, body, _)| containers(body, 21));
        let mut of_quota = all.filter(|c| c["quotaManagementIndicator"] == "ONLINE_CHARGING");
        of_quota.any(|c| triggers(&c) == ["FINAL"] && c["totalVolume"] == 0)
    })
    .await;
    until("no quota at the UPF", || {
        net.binding().usage.group_urr(21).is_none()
    })
    .await;
    assert_eq!(net.sends(VIDEO, 3).await, 3000);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(octets(&chf, [10, 21]), [4000, 3000]);
    chf.stop().await;
}

/// The triggers of the CHF for a rating group: a volume limit and a time limit of its own, and
/// the changes that it wants to hear of, in place of those of the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rating_group_has_triggers_of_its_own_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().answers = vec![(
        0,
        of_ten(json!({ "triggers": [
            { "triggerType": "VOLUME_LIMIT", "triggerCategory": "IMMEDIATE_REPORT",
              "volumeLimit64": 3000 },
            { "triggerType": "USER_LOCATION_CHANGE", "triggerCategory": "IMMEDIATE_REPORT" },
        ]})),
    )];
    let other = json!({ "chgId": "cv", "ratingGroup": 20, "offline": true });
    let created = merged(all_traffic(), video(other));
    let net = session(&chf, 12, created).await;
    update(&net, at_cell("000000010", "000001")).await;
    net.sends(VIDEO, 5).await;
    net.sends(OTHER, 4).await;
    chf.until("the volume limit", |g| g.requests.len() == 2)
        .await;
    {
        let got = chf.got();
        let update = &got.requests[1].1;
        assert_eq!(why(update), ["VOLUME_LIMIT"]);
        assert!(containers(update, 20).is_empty(), "{update}");
        assert!(update.get("triggers").is_none());
    }
    // The location: immediate for group 10, and deferred for the other one by default.
    net.sends(OTHER, 1).await;
    update(&net, at_cell("000000020", "000002")).await;
    chf.until("the change", |g| g.requests.len() == 3).await;
    {
        let got = chf.got();
        let update = &got.requests[2].1;
        assert_eq!(why(update), ["USER_LOCATION_CHANGE"]);
        let of_other = &containers(update, 20)[0];
        assert_eq!(
            of_other["triggers"][0]["triggerCategory"],
            "DEFERRED_REPORT"
        );
    }
    // With an empty list there is none.
    chf.got().says = of_ten(json!({ "triggers": [] }));
    net.sends(OTHER, 3).await;
    chf.until("the volume limit", |g| g.requests.len() == 4)
        .await;
    until("no limit", || net.binding().usage.group_urr(10).is_none()).await;
    net.sends(OTHER, 5).await;
    update(&net, at_cell("000000030", "000003")).await;
    let is_known = || charging_session::knows_conditions_for_test(&net.binding());
    until("the change is known", is_known).await;
    assert_eq!(chf.got().requests.len(), 4);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(octets(&chf, [10, 20]), [13_000, 5000]);
    let last = &chf.all().requests.pop().unwrap().1;
    assert_eq!(why(last), ["FINAL"], "one container");
    chf.stop().await;
}

/// A quota goes on over a restart of the SMF, and is not given again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quota_survives_a_restart_2737() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = granted(6000);
    let net = session(&chf, 13, online()).await;
    assert_eq!(net.sends(OTHER, 2).await, 2000);
    let stored = serde_json::to_value(net.binding()).unwrap();
    let restored: context::PolicyBinding = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(serde_json::to_value(&restored).unwrap(), stored);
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
    tokio::time::sleep(Duration::from_millis(300)).await;
    put(Some(restored));
    charging_session::restored();
    chf.got().answers = vec![(503, json!({})); 1000];
    assert_eq!(net.sends(OTHER, 7).await, 4000, "the rest of it");
    chf.got().answers.clear();
    net.release().await;
    chf.until("the Termination", Got::done).await;
    assert_eq!(chf.got().octets(10), 6000);
    chf.stop().await;

    // For an SMF of before, the URR of a quota is that of a limit without a name.
    for urr in stored["usage"]["urrs"].as_array().unwrap() {
        assert_eq!(urr["umId"], "");
        let charged = &urr["charged"];
        assert!(charged.is_null() || charged == "session" || charged["traffic"].is_object());
    }
}
