use super::*;
use crate::stand_in::{StandIn, ROUTE, TRANSLATE};

const NUMBER: &str = "491700000002";

#[tokio::test]
async fn the_receiver_of_a_message_is_found_by_the_number() {
    let core = StandIn::start().await;
    let smsf = core.smsf(None).await;
    let receiver = |is_elsewhere| {
        let supi = "imsi-999700000000002".to_string();
        Ok(Receiver { supi, is_elsewhere })
    };
    assert_eq!(smsf.udm.receiver(NUMBER).await, receiver(false));
    assert_eq!(
        core.asked_with_bodies(),
        [(TRANSLATE, Value::Null), (ROUTE, json!({}))]
    );
    core.routes_to("38650000-0000-4000-8000-0000000053ff");
    assert_eq!(smsf.udm.receiver(NUMBER).await, receiver(true));
    // The UE is switched off: the message waits.
    core.answers(ROUTE, 404, "ABSENT_SUBSCRIBER_SM");
    assert_eq!(smsf.udm.receiver(NUMBER).await, receiver(false));
}

#[tokio::test]
async fn only_an_answer_about_the_receiver_is_a_refusal_for_good() {
    let core = StandIn::start().await;
    let smsf = core.smsf(None).await;
    for (status, cause, refusal) in [
        (403, "SERVICE_NOT_PROVISIONED", Some(Refusal::NotAllowed)),
        (403, "SERVICE_NOT_ALLOWED", Some(Refusal::NotAllowed)),
        (404, "USER_NOT_FOUND", Some(Refusal::UnknownUser)),
        // The UDM refuses this SMSF, or does not know the operation.
        (403, "", None),
        (404, "RESOURCE_URI_STRUCTURE_NOT_FOUND", None),
        (503, "", None),
    ] {
        core.answers(ROUTE, status, cause);
        let got = smsf.udm.receiver(NUMBER).await.unwrap_err();
        match refusal {
            Some(refusal) => assert_eq!(got, refusal, "{status} {cause}"),
            None => assert!(matches!(got, Refusal::Unavailable(_)), "{status} {cause}"),
        }
    }
    core.answers(TRANSLATE, 404, "USER_NOT_FOUND");
    assert_eq!(smsf.udm.receiver(NUMBER).await, Err(Refusal::UnknownUser));
    core.answers(TRANSLATE, 503, "");
    let Err(Refusal::Unavailable(why)) = smsf.udm.receiver(NUMBER).await else {
        panic!("a UDM that fails is no unknown number");
    };
    assert!(!why.contains(NUMBER), "{why}");
}
