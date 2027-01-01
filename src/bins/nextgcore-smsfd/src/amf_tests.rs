use super::*;
use crate::stand_in::{StandIn, AMF_ID, MOVED_PRODUCER, REACH, TRANSFER};

const SUPI: &str = "imsi-999700000000001";

async fn start() -> (StandIn, Amfs) {
    let core = StandIn::start().await;
    let sbi = core.sbi().await;
    (core, Amfs { sbi, oauth2: None })
}

fn failed(result: Result<(), NotNow>) -> String {
    match result {
        Err(NotNow::Failed(why)) => why,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_ue_is_reached_and_gets_the_message() {
    let (core, amfs) = start().await;
    assert_eq!(amfs.reach(AMF_ID, SUPI).await, Ok(()));
    assert_eq!(amfs.transfer(AMF_ID, SUPI, vec![9, 4], false).await, Ok(()));
    core.answers(TRANSFER, 202, "");
    assert_eq!(amfs.transfer(AMF_ID, SUPI, vec![9, 5], true).await, Ok(()));
    let message = |last: bool, n1: &str| {
        let body = json!({
            "n1MessageContainer":
                {"n1MessageClass": "SMS", "n1MessageContent": {"contentId": "sms"}},
            "lastMsgIndication": last,
            "part": {"id": "sms", "type": "application/vnd.3gpp.5gnas", "octets": n1},
        });
        (TRANSFER, body)
    };
    let reach = (REACH, json!({"reachability": "REACHABLE"}));
    let wanted = [reach, message(false, "0904"), message(true, "0905")];
    assert_eq!(core.asked_with_bodies(), wanted);
    assert_eq!(core.searches(), 1, "the profile is kept");
}

#[tokio::test]
async fn a_refusal_says_whether_the_ue_is_only_busy() {
    let (core, amfs) = start().await;
    for cause in [
        "TEMPORARY_REJECT_REGISTRATION_ONGOING",
        "TEMPORARY_REJECT_HANDOVER_ONGOING",
    ] {
        core.answers(TRANSFER, 409, cause);
        let sent = amfs.transfer(AMF_ID, SUPI, vec![9], true).await;
        assert_eq!(sent, Err(NotNow::Busy));
    }
    for (status, cause) in [(409, "UE_IN_CM_IDLE_STATE"), (404, "CONTEXT_NOT_FOUND")] {
        core.answers(TRANSFER, status, cause);
        core.answers(REACH, status, cause);
        let why = failed(amfs.transfer(AMF_ID, SUPI, vec![9], true).await);
        assert!(why.contains(&status.to_string()), "{why}");
        let why = failed(amfs.reach(AMF_ID, SUPI).await);
        assert!(why.contains(&status.to_string()), "{why}");
        assert!(!why.contains(SUPI), "{why}");
    }
    core.answers(TRANSFER, 504, "UE_NOT_REACHABLE");
    core.answers(REACH, 504, "UE_NOT_RESPONDING");
    let sent = amfs.transfer(AMF_ID, SUPI, vec![9], true).await;
    assert!(matches!(sent, Err(NotNow::NotReached(_))), "{sent:?}");
    let reached = amfs.reach(AMF_ID, SUPI).await;
    assert!(matches!(reached, Err(NotNow::NotReached(_))), "{reached:?}");
}

#[tokio::test]
async fn an_amf_that_moved_is_searched_again() {
    let _alone = MOVED_PRODUCER.lock().await;
    let (core, amfs) = start().await;
    core.was_at(nextgcore_sbi::test_support::refused_port());
    failed(amfs.reach(AMF_ID, SUPI).await);
    assert_eq!(amfs.reach(AMF_ID, SUPI).await, Ok(()));
    assert_eq!(core.searches(), 2);
}

#[tokio::test]
async fn only_the_amf_of_the_ue_is_asked() {
    let (core, amfs) = start().await;
    let other = "38650000-0000-4000-8000-0000000000a2";
    let why = failed(amfs.reach(other, SUPI).await);
    assert_eq!(why, "the NRF does not list the AMF of the UE");
    assert!(core.asked().is_empty());
}
