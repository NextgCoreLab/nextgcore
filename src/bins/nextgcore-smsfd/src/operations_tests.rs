use super::*;
use crate::service::Access;
use crate::stand_in::*;
use serde_json::json;

const SUPI: &str = "imsi-999700000000001";
const AMF: &str = "4d5f0000-0000-4000-8000-00000000a3f1";
const OTHER_AMF: &str = "4d5f0000-0000-4000-8000-00000000a3f2";
const JOINED: [&str; 3] = [REGISTER, SUBSCRIBE, MANAGEMENT];

fn by(amf: &str, sent: Option<i64>) -> Activation {
    Activation {
        supi: SUPI.to_string(),
        gpsi: Some("msisdn-491700000001".to_string()),
        amf_id: amf.to_string(),
        access: Access::ThreeGpp,
        additional_access: None,
        sent,
    }
}

fn end(amf: Option<&str>, sent: Option<i64>) -> Deactivation {
    Deactivation {
        supi: SUPI.to_string(),
        amf_id: amf.map(str::to_string),
        sent,
        if_match: None,
    }
}

async fn created(smsf: &Arc<Smsf>, wanted: Activation) -> String {
    match smsf.activate(wanted).await {
        Ok(Activated::Created { etag }) => etag,
        Ok(Activated::Updated { .. }) => panic!("updated"),
        Err(why) => panic!("{why:?}"),
    }
}

async fn updated(smsf: &Arc<Smsf>, wanted: Activation) -> String {
    match smsf.activate(wanted).await {
        Ok(Activated::Updated { etag }) => etag,
        Ok(Activated::Created { .. }) => panic!("created"),
        Err(why) => panic!("{why:?}"),
    }
}

async fn refused(smsf: &Arc<Smsf>, wanted: Activation) -> NotActivated {
    match smsf.activate(wanted).await {
        Ok(_) => panic!("activated"),
        Err(why) => why,
    }
}

/// TS 23.502 §4.13.3.1 steps 4 to 6, and §4.13.3.2.
#[tokio::test]
async fn a_new_context_is_registered_read_and_followed_and_its_end_undoes_it() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    created(&smsf, by(AMF, None)).await;
    let asked = udm.asked_with_bodies();
    assert_eq!(asked.iter().map(|a| a.0).collect::<Vec<_>>(), JOINED);
    let plmn = json!({"mcc": "999", "mnc": "70"});
    assert_eq!(
        asked[0].1,
        json!({"smsfInstanceId": SMSF_ID, "plmnId": plmn})
    );
    let subscription = &asked[1].1;
    assert_eq!(subscription["nfInstanceId"], SMSF_ID);
    assert_eq!(subscription["implicitUnsubscribe"], true);
    let resource = format!("/nudm-sdm/v2/{SUPI}/sms-mng-data");
    assert_eq!(subscription["monitoredResourceUris"], json!([resource]));
    let held = smsf.store.get(SUPI).expect("a context");
    let made = held.subscription.expect("a subscription");
    let callback = format!(
        "http://smsf.example:7777/nsmsf-callback/v1/{}/sdm-notify/{}",
        made.reference, made.token
    );
    assert_eq!(subscription["callbackReference"], callback);
    assert_eq!(made.id, "sub-1");
    assert!(!callback.contains("99970"), "{callback}");

    assert_eq!(smsf.deactivate(end(Some(AMF), None)).await, Ok(()));
    assert!(smsf.store.get(SUPI).is_none());
    udm.is_asked(&[UNSUBSCRIBE, DEREGISTER]).await;
    let again = smsf.deactivate(end(Some(AMF), None)).await;
    assert_eq!(again, Err(NotDeactivated::NoContext));
}

/// TS 23.502 §4.13.3.1 step 7a.
#[tokio::test]
async fn another_amf_takes_the_context_without_the_udm_and_the_old_one_cannot_end_it() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    let first = created(&smsf, by(AMF, Some(100))).await;
    udm.asked();
    // The clocks of two AMFs are not compared.
    let second = updated(&smsf, by(OTHER_AMF, Some(50))).await;
    assert_ne!(first, second);
    let late = smsf.deactivate(end(Some(AMF), Some(200))).await;
    assert_eq!(late, Err(NotDeactivated::NoContext));
    let held = smsf.store.get(SUPI).expect("a context");
    assert_eq!(held.amf_id, OTHER_AMF);
    assert!(held.subscription.is_some());
    assert!(udm.asked().is_empty());
}

#[tokio::test]
async fn a_deactivation_ends_what_was_sent_before_it_and_nothing_later() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    // It comes before the activation that it ends.
    let early = smsf.deactivate(end(Some(AMF), Some(20))).await;
    assert_eq!(early, Err(NotDeactivated::NoContext));
    assert_eq!(
        refused(&smsf, by(AMF, Some(10))).await,
        NotActivated::TimedOut
    );
    assert!(smsf.store.get(SUPI).is_none());
    assert!(udm.asked().is_empty());
    // Another AMF, and a later request of the same one, are not meant.
    created(&smsf, by(OTHER_AMF, Some(10))).await;
    updated(&smsf, by(AMF, Some(30))).await;
    // It comes after a newer activation.
    let late = smsf.deactivate(end(Some(AMF), Some(25))).await;
    assert_eq!(late, Err(NotDeactivated::NoContext));
    assert!(smsf.store.get(SUPI).is_some());
    // An activation that is overtaken by a newer one.
    assert_eq!(
        refused(&smsf, by(AMF, Some(29))).await,
        NotActivated::TimedOut
    );
    assert_eq!(smsf.deactivate(end(Some(AMF), Some(31))).await, Ok(()));
    // Also one that comes after the end of a later one.
    assert_eq!(
        refused(&smsf, by(AMF, Some(30))).await,
        NotActivated::TimedOut
    );
}

/// Under the `dev` profile the sender has no identity.
#[tokio::test]
async fn the_order_holds_also_for_a_sender_without_an_identity() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    let early = smsf.deactivate(end(None, Some(20))).await;
    assert_eq!(early, Err(NotDeactivated::NoContext));
    assert_eq!(
        refused(&smsf, by(AMF, Some(10))).await,
        NotActivated::TimedOut
    );
    created(&smsf, by(AMF, Some(30))).await;
    let late = smsf.deactivate(end(None, Some(25))).await;
    assert_eq!(late, Err(NotDeactivated::NoContext));
    assert_eq!(smsf.deactivate(end(None, None)).await, Ok(()));
}

/// The AMF gives up, and its DELETE comes while the UDM is still asked.
#[tokio::test]
async fn a_deactivation_waits_for_the_activation_that_it_ends() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    udm.waits(MANAGEMENT, Duration::from_millis(400));
    let gone = smsf.activate(by(AMF, Some(10)));
    // The server drops the handler with the stream.
    let gone = tokio::time::timeout(Duration::from_millis(100), gone).await;
    assert!(gone.is_err());
    assert_eq!(smsf.deactivate(end(Some(AMF), Some(20))).await, Ok(()));
    assert!(smsf.store.get(SUPI).is_none());
    let all = [&JOINED[..], &[UNSUBSCRIBE, DEREGISTER]].concat();
    udm.is_asked(&all).await;
}

#[tokio::test]
async fn an_entity_tag_that_does_not_fit_ends_nothing() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    let old = created(&smsf, by(AMF, None)).await;
    let new = updated(&smsf, by(AMF, None)).await;
    let with = |tags: String| Deactivation {
        if_match: Some(tags),
        ..end(Some(AMF), None)
    };
    let answer = smsf.deactivate(with(old.clone())).await;
    assert_eq!(answer, Err(NotDeactivated::Changed));
    assert_eq!(smsf.deactivate(with(format!("{old}, {new}"))).await, Ok(()));
    created(&smsf, by(AMF, None)).await;
    assert_eq!(smsf.deactivate(with("*".to_string())).await, Ok(()));
}

#[tokio::test]
async fn a_ue_without_sms_is_refused_and_leaves_nothing_at_the_udm() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    for none in [subscribed(false, false), json!({})] {
        udm.has(none);
        assert_eq!(
            refused(&smsf, by(AMF, None)).await,
            NotActivated::NotAllowed
        );
        let all = [&JOINED[..], &[UNSUBSCRIBE, DEREGISTER]].concat();
        udm.is_asked(&all).await;
        assert!(smsf.store.get(SUPI).is_none());
    }
    // One direction is enough, and so is a subscription that is barred.
    for some in [
        subscribed(true, false),
        subscribed(false, true),
        json!({"mtSmsSubscribed": true, "mtSmsBarringAll": true, "moSmsBarringAll": true}),
    ] {
        udm.has(some);
        created(&smsf, by(AMF, None)).await;
        assert_eq!(smsf.deactivate(end(None, None)).await, Ok(()));
    }
}

#[tokio::test]
async fn what_the_udm_refuses_is_told_and_taken_back() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    for (name, status, cause, wanted, calls) in [
        (
            REGISTER,
            404,
            "USER_NOT_FOUND",
            NotActivated::UnknownUser,
            1,
        ),
        (REGISTER, 403, "X", NotActivated::NotAllowed, 1),
        (REGISTER, 500, "X", NotActivated::Unavailable, 1),
        (
            MANAGEMENT,
            404,
            "USER_NOT_FOUND",
            NotActivated::UnknownUser,
            3,
        ),
        (
            MANAGEMENT,
            404,
            "DATA_NOT_FOUND",
            NotActivated::NotAllowed,
            3,
        ),
        (MANAGEMENT, 503, "X", NotActivated::Unavailable, 3),
        (SUBSCRIBE, 501, "X", NotActivated::Unavailable, 2),
    ] {
        udm.answers(name, status, cause);
        let why = refused(&smsf, by(AMF, None)).await;
        assert_eq!(why, wanted, "{name} {status} {cause}");
        let back: &[_] = match name {
            MANAGEMENT => &[UNSUBSCRIBE, DEREGISTER],
            _ => &[DEREGISTER],
        };
        let all = [&JOINED[..calls], back].concat();
        udm.is_asked(&all).await;
        assert!(smsf.store.get(SUPI).is_none());
        udm.is_good_again();
    }
    created(&smsf, by(AMF, None)).await;
}

/// The AMF waits 3 s (specs of SMS over NAS).
#[tokio::test]
async fn a_udm_that_does_not_answer_is_not_waited_for_longer_than_the_amf_waits() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    udm.waits(REGISTER, Duration::from_secs(20));
    let began = Instant::now();
    assert_eq!(
        refused(&smsf, by(AMF, None)).await,
        NotActivated::Unavailable
    );
    assert!(began.elapsed() < Duration::from_millis(2900));
    udm.is_asked(&[REGISTER, DEREGISTER]).await;
}

#[tokio::test]
async fn an_activation_that_cannot_be_kept_is_taken_back() {
    let udm = StandIn::start().await;
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("state");
    std::fs::write(&path, "no state log\n").expect("written");
    let smsf = udm.smsf(Some(&path)).await;
    assert_eq!(
        refused(&smsf, by(AMF, None)).await,
        NotActivated::Unavailable
    );
    let all = [&JOINED[..], &[UNSUBSCRIBE, DEREGISTER]].concat();
    udm.is_asked(&all).await;
}

#[tokio::test]
async fn a_context_is_used_after_a_restart() {
    let udm = StandIn::start().await;
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("state");
    let smsf = udm.smsf(Some(&path)).await;
    created(&smsf, by(AMF, Some(10))).await;
    drop(smsf);
    udm.asked();
    let smsf = udm.smsf(Some(&path)).await;
    updated(&smsf, by(AMF, Some(20))).await;
    assert!(udm.asked().is_empty());
    assert_eq!(smsf.deactivate(end(Some(AMF), Some(30))).await, Ok(()));
    udm.is_asked(&[UNSUBSCRIBE, DEREGISTER]).await;
}

/// TS 29.540 §5.2.2.2: the next activation finds out whether the UE has SMS again.
#[tokio::test]
async fn a_change_of_the_subscription_is_read_and_a_ue_without_sms_is_asked_for_again() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    created(&smsf, by(AMF, None)).await;
    udm.asked();
    udm.has(json!({"mtSmsSubscribed": true, "mtSmsBarringAll": true}));
    assert!(smsf.follow_change(SUPI.to_string()).await);
    let held = smsf.store.get(SUPI).expect("a context").management;
    assert!(held.mt && held.mt_barred && !held.mo && !held.mo_barred);
    // What the UDM does not give changes nothing.
    udm.answers(MANAGEMENT, 503, "X");
    assert!(!smsf.follow_change(SUPI.to_string()).await);
    assert!(smsf.store.get(SUPI).expect("a context").management == held);
    udm.is_good_again();
    udm.has(subscribed(false, false));
    assert!(smsf.follow_change(SUPI.to_string()).await);
    udm.asked();
    assert_eq!(
        refused(&smsf, by(AMF, None)).await,
        NotActivated::NotAllowed
    );
    // The old subscription and the new one.
    let all = [&JOINED[..], &[UNSUBSCRIBE, UNSUBSCRIBE, DEREGISTER]].concat();
    udm.is_asked(&all).await;
    assert!(smsf.store.get(SUPI).is_none());
    assert!(smsf.follow_change(SUPI.to_string()).await);
}

/// SMS that is subscribed again gives a new context, and one subscription stays.
#[tokio::test]
async fn sms_that_comes_back_leaves_one_subscription_at_the_udm() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    created(&smsf, by(AMF, None)).await;
    udm.has(subscribed(false, false));
    assert!(smsf.follow_change(SUPI.to_string()).await);
    udm.has(subscribed(true, true));
    udm.asked();
    created(&smsf, by(AMF, None)).await;
    let all = [&JOINED[..], &[UNSUBSCRIBE]].concat();
    udm.is_asked(&all).await;
    let held = smsf.store.get(SUPI).expect("a context");
    assert_eq!(held.subscription.expect("a subscription").id, "sub-2");
}

/// Only this test uses the global context, which is the one that the client asks.
#[tokio::test]
async fn a_udm_that_has_moved_is_found_again() {
    let _alone = MOVED_PRODUCER.lock().await;
    let udm = StandIn::start().await;

    udm.was_at(nextgcore_sbi::test_support::refused_port());
    let global = nextgcore_sbi::context::global_context();
    let smsf = udm.smsf_in(global, None).await;
    smsf.follow_the_udm();
    // The subscription is the first request of the service that finds the old address.
    smsf.udm.search().await;
    let token = "t".to_string();
    let made = smsf.udm.subscribe(SUPI, "r".to_string(), token).await;
    let made = made.expect("a subscription");
    assert_eq!(made.udm.map(|(_, port)| port), udm.port());
    created(&smsf, by(AMF, None)).await;
    assert_eq!(udm.asked(), [&[SUBSCRIBE][..], &JOINED].concat());
}

/// The pod of the UDM was replaced, and its old address does not answer at all. The AMF gets
/// its answer in time, from the first activation on.
#[tokio::test]
async fn a_udm_whose_old_address_is_dead_is_found_again_in_time() {
    let _alone = MOVED_PRODUCER.lock().await;
    let udm = StandIn::start().await;
    let dead = Dead::start().await;
    let smsf = udm.smsf_with_dead_udm(&dead).await;
    created(&smsf, by(AMF, None)).await;
    assert_eq!(udm.asked(), JOINED);
}

/// A change before the data are read is in them, and one after that is notified.
#[tokio::test]
async fn a_change_during_an_activation_is_not_missed() {
    let barred = json!({"moSmsSubscribed": true, "moSmsBarringAll": true});
    let is_barred = |smsf: &Smsf| smsf.store.get(SUPI).unwrap().management.mo_barred;
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    udm.has_after(SUBSCRIBE, barred.clone());
    created(&smsf, by(AMF, None)).await;
    assert!(is_barred(&smsf));

    udm.has(subscribed(true, true));
    let smsf = udm.smsf(None).await;
    udm.asked();
    udm.has_after(MANAGEMENT, barred);
    udm.waits(MANAGEMENT, Duration::from_millis(300));
    let of_amf = smsf.clone();
    let activation = tokio::spawn(async move { created(&of_amf, by(AMF, None)).await });
    while udm.count() < JOINED.len() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The UDM notifies before the context is there.
    let uri = udm.asked_with_bodies()[1].1["callbackReference"].clone();
    let uri = uri.as_str().expect("a URI").to_string();
    let parts: Vec<&str> = uri.rsplit('/').collect();
    assert!(smsf.store.get(SUPI).is_none());
    assert_eq!(smsf.subscriber_of(About::Data, parts[2], "0"), None);
    let supi = smsf
        .subscriber_of(About::Data, parts[2], parts[0])
        .expect("known");
    assert!(smsf.follow_change(supi).await);
    activation.await.expect("activated");
    assert!(is_barred(&smsf));
}

#[tokio::test]
async fn changes_that_come_together_are_read_once_after_the_last_of_them() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    created(&smsf, by(AMF, None)).await;
    udm.asked();
    let turn = smsf.turn_of(SUPI).await;
    let changes: Vec<_> = (0..50)
        .map(|_| {
            let smsf = smsf.clone();
            tokio::spawn(async move { smsf.follow_change(SUPI.to_string()).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(50)).await;
    udm.has(json!({"moSmsSubscribed": true, "moSmsBarringAll": true}));
    drop(turn);
    for change in changes {
        assert!(change.await.unwrap());
    }
    assert_eq!(udm.asked(), [MANAGEMENT]);
    assert!(smsf.store.get(SUPI).unwrap().management.mo_barred);
    // The next one reads again.
    assert!(smsf.follow_change(SUPI.to_string()).await);
    assert_eq!(udm.asked(), [MANAGEMENT]);
}

#[tokio::test]
async fn a_change_does_not_wait_for_ever() {
    let udm = StandIn::start().await;
    let smsf = udm.smsf(None).await;
    created(&smsf, by(AMF, None)).await;
    udm.asked();
    let turn = smsf.turn_of(SUPI).await;
    tokio::time::pause();
    let change = smsf.follow_change(SUPI.to_string());
    let change = tokio::time::timeout(TURN_WAIT * 2, change).await;
    assert!(!change.expect("an end of the wait"));
    tokio::time::resume();
    assert!(udm.asked().is_empty());
    drop(turn);
    assert!(smsf.follow_change(SUPI.to_string()).await);
}
