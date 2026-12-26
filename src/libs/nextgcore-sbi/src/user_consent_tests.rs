use super::*;
use crate::test_support::user_consent::ConsentUdm;

const SUPI: &str = "imsi-001010000002893";

type Told = Arc<Mutex<Vec<(String, Vec<String>)>>>;

async fn setup() -> (ConsentUdm, UserConsents, Told) {
    crate::security::set_sbi_profile_override(crate::security::SbiProfile::Dev);
    let udm = ConsentUdm::start().await;
    let told = Told::default();
    let sink = told.clone();
    let consents = UserConsents::new(
        Consumer {
            nrf_uri: udm.uri.clone(),
            nf_type: NfType::Nwdaf,
            nf_instance_id: "nwdaf-1".into(),
            callback: "http://nwdaf.example/cb/sdm-notify".into(),
            oauth2: None,
        },
        Box::new(move |supi, purposes| {
            let purposes = purposes.iter().cloned().collect();
            sink.lock().unwrap().push((supi.to_string(), purposes));
        }),
    );
    (udm, consents, told)
}

fn given() -> Value {
    json!({"ANALYTICS": "CONSENT_GIVEN", "MODEL_TRAINING": "CONSENT_NOT_GIVEN"})
}

#[tokio::test]
async fn a_consent_is_read_once_and_followed() {
    let (udm, consents, told) = setup().await;
    udm.set(SUPI, given());
    assert_eq!(consents.known(SUPI, ANALYTICS), None);
    assert!(consents.granted(SUPI, ANALYTICS).await);
    assert!(!consents.granted(SUPI, "MODEL_TRAINING").await);
    assert!(!consents.granted(SUPI, "ENERGY").await, "not in the answer");
    assert_eq!(consents.known(SUPI, ANALYTICS), Some(true));
    // Before the subscription, and after it.
    assert_eq!(udm.reads(), 2);
    let subscriptions = udm.subscriptions();
    assert_eq!(subscriptions.len(), 1);
    let sub = &subscriptions[0];
    assert_eq!(sub["nfInstanceId"], "nwdaf-1");
    assert_eq!(
        sub["monitoredResourceUris"],
        json!([format!("/nudm-sdm/v2/{SUPI}/uc-data")])
    );
    let callback = sub["callbackReference"].as_str().unwrap();
    let token = callback
        .strip_prefix("http://nwdaf.example/cb/sdm-notify/")
        .unwrap();
    assert!(consents.holds_callback_token(token));
    assert!(!consents.holds_callback_token("other"));
    assert!(told.lock().unwrap().is_empty());
}

#[tokio::test]
async fn no_data_and_a_refusal_are_not_granted() {
    let (udm, consents, _) = setup().await;
    udm.set("imsi-2", json!({"ANALYTICS": "CONSENT_NOT_GIVEN"}));
    udm.set("imsi-3", json!({"ANALYTICS": "SOMETHING_NEW"}));
    for supi in ["imsi-1", "imsi-2", "imsi-3"] {
        assert!(!consents.granted(supi, ANALYTICS).await, "{supi}");
        assert_eq!(consents.known(supi, ANALYTICS), Some(false));
    }
    assert!(udm.subscriptions().is_empty(), "only with a consent");
}

#[tokio::test]
async fn a_revocation_is_told_once() {
    let (udm, consents, told) = setup().await;
    udm.set(SUPI, given());
    assert!(consents.granted(SUPI, ANALYTICS).await);
    assert!(!consents.changed(&json!({"other": 1})).await);
    // Another user, and a change that leaves the consent.
    for supi in ["imsi-9", SUPI] {
        assert!(consents.changed(&ConsentUdm::notification(supi)).await);
    }
    assert!(told.lock().unwrap().is_empty());
    assert_eq!(consents.known("imsi-9", ANALYTICS), None);

    udm.set(SUPI, json!({"ANALYTICS": "CONSENT_NOT_GIVEN"}));
    for _ in 0..2 {
        assert!(consents.changed(&ConsentUdm::notification(SUPI)).await);
    }
    assert_eq!(consents.known(SUPI, ANALYTICS), Some(false));
    let expected = vec![(SUPI.to_string(), vec![ANALYTICS.to_string()])];
    assert_eq!(*told.lock().unwrap(), expected);
}

/// The UDM is away: nothing is granted, but nothing is revoked until it answers.
#[tokio::test]
async fn an_unreachable_udm_grants_and_revokes_nothing() {
    let (udm, consents, told) = setup().await;
    udm.set(SUPI, given());
    udm.fail(true);
    assert!(!consents.granted(SUPI, ANALYTICS).await);
    assert_eq!(consents.answer(SUPI, ANALYTICS).await, None);
    assert!(consents.supi_of("msisdn-1").await.is_err());
    udm.fail(false);
    consents.age();
    assert_eq!(consents.supi_of("msisdn-1").await, Ok(None));
    udm.name("msisdn-1", SUPI);
    assert_eq!(consents.supi_of("msisdn-1").await, Ok(Some(SUPI.into())));
    assert!(consents.granted(SUPI, ANALYTICS).await);

    udm.fail(true);
    assert!(consents.changed(&ConsentUdm::notification(SUPI)).await);
    assert_eq!(consents.known(SUPI, ANALYTICS), Some(false));
    assert!(told.lock().unwrap().is_empty());
    udm.set(SUPI, Value::Null);
    udm.fail(false);
    consents.age();
    consents.refresh(|_| true).await;
    assert_eq!(told.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_old_answer_is_read_again_for_users_in_use() {
    let (udm, consents, told) = setup().await;
    udm.refuse_subscriptions();
    for supi in [SUPI, "imsi-2"] {
        udm.set(supi, given());
        assert!(consents.granted(supi, ANALYTICS).await);
    }
    let reads = udm.reads();
    consents.refresh(|_| true).await;
    assert_eq!(udm.reads(), reads, "still good");
    for supi in [SUPI, "imsi-2"] {
        udm.set(supi, Value::Null);
    }
    consents.age();
    consents.refresh(|supi| supi == SUPI).await;
    assert_eq!(udm.reads(), reads + 1);
    assert_eq!(told.lock().unwrap().len(), 1);
    assert_eq!(consents.known("imsi-2", ANALYTICS), None, "forgotten");
}

#[tokio::test]
async fn a_round_ends_when_the_udm_does_not_answer() {
    let (udm, consents, _) = setup().await;
    let users = ["imsi-1", "imsi-2", "imsi-3"];
    for supi in users {
        udm.set(supi, given());
        assert!(consents.granted(supi, ANALYTICS).await);
    }
    consents.age();
    udm.fail(true);
    consents.refresh(|_| true).await;
    let asked = users
        .iter()
        .filter(|supi| consents.known(supi, ANALYTICS) == Some(false))
        .count();
    assert_eq!(asked, 1, "the others are asked in the next round");
}

/// Many questions about one user at once are one request.
#[tokio::test]
async fn requests_for_one_user_are_not_repeated() {
    let (udm, consents, _) = setup().await;
    let supi = "nai-user@example.org";
    udm.set(supi, given());
    let consents = Arc::new(consents);
    let all: Vec<_> = (0..10)
        .map(|_| {
            let consents = consents.clone();
            tokio::spawn(async move { consents.granted(supi, ANALYTICS).await })
        })
        .collect();
    for one in all {
        assert!(one.await.unwrap());
    }
    assert_eq!(udm.subscriptions().len(), 1);
    udm.set(supi, Value::Null);
    let encoded = encode_query_value(supi);
    assert!(consents.changed(&ConsentUdm::notification(&encoded)).await);
    assert_eq!(consents.known(supi, ANALYTICS), Some(false));
}

/// k changes leave one subscription, and the UDM is found once.
#[tokio::test]
async fn changes_do_not_add_subscriptions() {
    let (udm, consents, told) = setup().await;
    udm.set(SUPI, given());
    assert!(consents.granted(SUPI, ANALYTICS).await);
    let reads = udm.reads();
    for _ in 0..10 {
        assert!(consents.changed(&ConsentUdm::notification(SUPI)).await);
        assert_eq!(consents.known(SUPI, ANALYTICS), Some(true));
    }
    assert_eq!(udm.reads(), reads + 10);
    assert_eq!((udm.subscriptions().len(), udm.live().len()), (1, 1));
    assert_eq!(udm.discoveries(), 1);
    // Taken back and given again.
    for given_again in 0..2 {
        udm.set(SUPI, Value::Null);
        assert!(consents.changed(&ConsentUdm::notification(SUPI)).await);
        assert!(udm.live().is_empty(), "not needed without a consent");
        udm.set(SUPI, given());
        consents.age();
        assert!(consents.granted(SUPI, ANALYTICS).await);
        assert_eq!(udm.live().len(), 1);
        assert_eq!(told.lock().unwrap().len(), given_again + 1);
    }
}

/// Notifications at the same time: one read that began before the last of them, and one after.
#[tokio::test]
async fn notifications_at_once_are_few_reads() {
    let (udm, consents, _) = setup().await;
    udm.set(SUPI, given());
    let consents = Arc::new(consents);
    assert!(consents.granted(SUPI, ANALYTICS).await);
    let reads = udm.reads();
    let all: Vec<_> = (0..20)
        .map(|_| {
            let consents = consents.clone();
            tokio::spawn(async move {
                let changed = ConsentUdm::notification(SUPI);
                consents.changed(&changed).await
            })
        })
        .collect();
    udm.set(SUPI, Value::Null);
    for one in all {
        assert!(one.await.unwrap());
    }
    assert_eq!(consents.known(SUPI, ANALYTICS), Some(false));
    let more = udm.reads() - reads;
    assert!((1..=2).contains(&more), "{more} reads");
}

/// A subscription is replaced before it ends, and one that ended is not deleted.
#[tokio::test]
async fn a_subscription_that_ends_is_replaced() {
    let (udm, consents, _) = setup().await;
    udm.set(SUPI, given());
    udm.grant(100);
    assert!(consents.granted(SUPI, ANALYTICS).await);
    let first = udm.live();
    udm.grant(3600);
    consents.age();
    consents.refresh(|_| true).await;
    let second = udm.live();
    assert_eq!((first.len(), second.len()), (1, 1));
    assert_ne!(first, second);
    // Good for long enough: kept.
    consents.age();
    consents.refresh(|_| true).await;
    assert_eq!(udm.live(), second);

    let ended = |known: &mut Known| known.subscription.as_mut().unwrap().ends = Instant::now();
    consents.map().values_mut().for_each(ended);
    consents.age();
    consents.refresh(|_| true).await;
    assert_eq!(udm.subscriptions().len(), 3);
    assert_eq!(consents.known(SUPI, ANALYTICS), Some(true));
}

/// A user who is forgotten has no subscription any more, also when the UDM failed before.
#[tokio::test]
async fn a_forgotten_user_has_no_subscription() {
    let (udm, consents, _) = setup().await;
    let users = ["imsi-1", "imsi-2"];
    for supi in users {
        udm.set(supi, given());
        assert!(consents.granted(supi, ANALYTICS).await);
    }
    udm.fail(true);
    assert!(consents.changed(&ConsentUdm::notification("imsi-1")).await);
    udm.fail(false);
    assert_eq!(udm.live().len(), 2);
    consents.age();
    consents.refresh(|supi| supi == "imsi-2").await;
    assert_eq!(consents.map().len(), 1);
    let live = udm.live();
    assert!(live.len() == 1 && live[0].contains("/imsi-2/"), "{live:?}");
}

/// The answer of the NRF is used for its validity, and not after the UDM failed.
#[tokio::test]
async fn the_udm_is_looked_for_again() {
    let (udm, consents, _) = setup().await;
    for supi in ["imsi-1", "imsi-2"] {
        assert!(!consents.granted(supi, ANALYTICS).await);
    }
    assert_eq!(udm.discoveries(), 1);
    if let Some((_, until)) = &mut *consents.cached_udms() {
        *until = Instant::now();
    }
    assert!(!consents.granted("imsi-3", ANALYTICS).await);
    assert_eq!(udm.discoveries(), 2);
    udm.fail(true);
    assert!(!consents.granted("imsi-4", ANALYTICS).await);
    udm.fail(false);
    assert!(!consents.granted("imsi-5", ANALYTICS).await);
    assert_eq!(udm.discoveries(), 3);
}
