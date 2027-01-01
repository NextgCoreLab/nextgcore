use super::*;
use crate::operations::Activated;
use crate::service::{Access, Activation};
use crate::stand_in::*;
use serde_json::json;

const SUPI: &str = "imsi-999700000000001";

async fn activated(udm: &StandIn, file: Option<&std::path::Path>) -> Arc<Smsf> {
    let smsf = udm.smsf(file).await;
    let wanted = Activation {
        supi: SUPI.to_string(),
        gpsi: None,
        amf_id: "4d5f0000-0000-4000-8000-00000000a3f1".to_string(),
        access: Access::ThreeGpp,
        additional_access: None,
        sent: None,
    };
    let made = smsf.activate(wanted).await;
    assert!(matches!(made, Ok(Activated::Created { .. })));
    udm.asked();
    smsf
}

fn held(smsf: &Smsf) -> Subscription {
    let ue = smsf.store.get(SUPI).expect("a context");
    ue.subscription.expect("a subscription")
}

#[test]
fn an_expiry_is_renewed_after_three_quarters_of_its_time() {
    let is = |at, renew_at| Expiry { at, renew_at };
    assert_eq!(Expiry::confirmed(1100, 1000), is(1100, 1075));
    assert_eq!(Expiry::confirmed(900, 1000), is(900, 1300));
    assert_eq!(is(1100, 1000).later(1000), is(1100, 1025));
    assert_eq!(is(1004, 1000).later(1000), is(1004, 1010));
    assert_eq!(is(1000, 1000).later(1000), is(1000, 1300));
}

/// The pod of the UDM was replaced, and its old address does not answer at all.
#[tokio::test]
async fn a_subscription_is_renewed_at_a_udm_whose_old_address_is_dead() {
    let _alone = MOVED_PRODUCER.lock().await;
    let udm = StandIn::start().await;
    let dead = Dead::start().await;
    let smsf = udm.smsf_with_dead_udm(&dead).await;
    let mut ue = crate::store::UeContext {
        gpsi: None,
        amf_id: AMF_ID.to_string(),
        sent: None,
        etag: String::new(),
        management: Default::default(),
        subscription: None,
        reachability: None,
    };
    ue.subscription = Some(Subscription {
        id: "sub-1".to_string(),
        reference: "r".to_string(),
        token: "t".to_string(),
        udm: Some(("127.0.0.1".to_string(), dead.port)),
        expiry: Some(Expiry {
            at: now() + 100,
            renew_at: now(),
        }),
    });
    smsf.store.put(SUPI, ue).await.expect("kept");
    udm.confirms(Some(1000));
    smsf.renew_due(now()).await;
    assert_eq!(udm.asked(), [RENEW]);
    assert!(held(&smsf).expiry.unwrap().at > now() + 900);
}

#[tokio::test]
async fn a_subscription_with_an_expiry_is_renewed_before_it_ends() {
    let udm = StandIn::start().await;
    let none = activated(&udm, None).await;
    assert_eq!(held(&none).expiry, None);
    none.renew_due(i64::MAX).await;
    assert!(udm.asked().is_empty());

    udm.confirms(Some(1000));
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("state");
    let smsf = activated(&udm, Some(&path)).await;
    let first = held(&smsf);
    let due = first.expiry.expect("an expiry").renew_at;
    smsf.renew_due(due - 1).await;
    assert!(udm.asked().is_empty());
    // It goes on after a restart.
    drop(smsf);
    let smsf = udm.smsf(Some(&path)).await;
    udm.confirms(Some(5000));
    smsf.renew_due(due).await;
    let asked = udm.asked_with_bodies();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, RENEW);
    assert!(asked[0].1["expires"].is_string());
    let second = held(&smsf);
    assert!(second.expiry.expect("an expiry").at > due + 1000);
    assert!(second.id == first.id && second.token == first.token);
    smsf.renew_due(due).await;
    assert!(udm.asked().is_empty());
}

#[tokio::test]
async fn a_subscription_that_is_gone_or_over_is_made_anew_and_the_data_are_read() {
    let udm = StandIn::start().await;
    udm.confirms(Some(1000));
    let smsf = activated(&udm, None).await;
    let first = held(&smsf);
    let expiry = first.expiry.expect("an expiry");
    udm.has(json!({"moSmsSubscribed": true, "moSmsBarringAll": true}));
    udm.answers(RENEW, 404, "SUBSCRIPTION_NOT_FOUND");
    smsf.renew_due(expiry.renew_at).await;
    assert_eq!(udm.asked(), [RENEW, SUBSCRIBE, MANAGEMENT]);
    let second = held(&smsf);
    assert!(second.id != first.id && second.token != first.token);
    assert!(
        smsf.store
            .get(SUPI)
            .expect("a context")
            .management
            .mo_barred
    );
    assert_eq!(
        smsf.subscriber_of(About::Data, &first.reference, &first.token),
        None
    );

    udm.has(subscribed(true, true));
    smsf.renew_due(second.expiry.expect("an expiry").at).await;
    assert_eq!(udm.asked(), [SUBSCRIBE, MANAGEMENT]);
    assert!(
        !smsf
            .store
            .get(SUPI)
            .expect("a context")
            .management
            .mo_barred
    );
}

#[tokio::test]
async fn a_renewal_that_fails_is_tried_again_later() {
    let udm = StandIn::start().await;
    udm.confirms(Some(1000));
    let smsf = activated(&udm, None).await;
    let first = held(&smsf);
    let Expiry { at, renew_at } = first.expiry.expect("an expiry");
    udm.answers(RENEW, 503, "X");
    smsf.renew_due(renew_at).await;
    let later = held(&smsf).expiry.expect("an expiry");
    assert!(later.at == at && later.renew_at > renew_at && later.renew_at < at);
    smsf.renew_due(renew_at).await;
    assert_eq!(udm.asked(), [RENEW]);
    // A new subscription without the data is not kept.
    udm.answers(MANAGEMENT, 503, "X");
    smsf.renew_due(at).await;
    assert_eq!(udm.asked(), [SUBSCRIBE, MANAGEMENT, UNSUBSCRIBE]);
    let still = held(&smsf);
    assert!(still.id == first.id);
    assert_eq!(still.expiry.expect("an expiry").renew_at, at + AGAIN);
}

/// Another renewal can have been first while this one waited for its turn.
#[tokio::test]
async fn a_subscription_that_is_not_due_any_more_is_left_alone() {
    let udm = StandIn::start().await;
    udm.confirms(Some(1000));
    let smsf = activated(&udm, None).await;
    let due = held(&smsf).expiry.expect("an expiry").renew_at;
    assert!(smsf.renew(SUPI, due - 1).await);
    assert!(udm.asked().is_empty());
}
