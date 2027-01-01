use super::*;
use crate::messages::Limits;
use crate::phone::*;
use crate::stand_in::{subscribed, StandIn, ROUTE, TRANSLATE};
use crate::talk::Timers;
use nextgcore_sms::cp::CpCause;
use nextgcore_sms::time::EnhancedPeriod;
use serde_json::json;

fn tpdu(submit: Submit) -> Vec<u8> {
    Tpdu::Submit(submit).encode().unwrap()
}

/// Alice is there, Bob is switched off.
async fn start(core: &StandIn) -> Phone<'_> {
    let alice = Phone::new(core, &core.smsf(None).await, ALICE);
    alice.switch_on().await;
    alice
}

/// The time in which every CP-DATA would be sent again.
async fn no_repetition(phone: &Phone<'_>, timers: Timers) {
    tokio::time::sleep(timers.tc1 * 4).await;
    assert!(phone.core.got(phone.supi).is_none());
}

/// The cause of the RP-ERROR and of the SMS-SUBMIT-REPORT in it.
fn causes(answer: RpMessage) -> (RpCause, Option<FailureCause>) {
    let RpMessage::Error {
        cause, user_data, ..
    } = answer
    else {
        panic!("no RP-ERROR");
    };
    let report = user_data.map(|report| {
        let report = Tpdu::decode(Direction::NetworkToMs, Carrier::RpError, &report);
        let Ok(Tpdu::SubmitReport(report)) = report else {
            panic!("no SMS-SUBMIT-REPORT");
        };
        report.failure_cause.expect("a cause")
    });
    (cause, report)
}

#[tokio::test]
async fn a_message_is_stored_before_its_sender_has_the_rp_ack() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    let answer = alice.sends(1, &tpdu(submit("hello"))).await;
    let messages = &alice.smsf.store.messages;
    let (_, stored) = messages.first_for(BOB).expect("a message");
    assert!(stored.from == Some((ALICE.to_string(), ALICE_NUMBER.to_string())));
    let report = report(None, stored.stored_at);
    assert!(
        answer
            == RpMessage::Ack {
                reference: 1,
                user_data: report
            }
    );
    alice.says(&CpMessage::Ack { ti: ti(false, 1) });
    no_repetition(&alice, alice.smsf.timers).await;
}

/// The RP-ACK got lost, and the UE sends the message again in another transaction.
#[tokio::test]
async fn a_repeated_message_has_the_same_answer_and_is_stored_once() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    let mut again = submit("hello");
    let first = alice.sends(1, &tpdu(again.clone())).await;
    alice.says(&CpMessage::Ack { ti: ti(false, 1) });
    tokio::time::sleep(Duration::from_millis(1100)).await;
    again.reject_duplicates = true;
    let second = alice.sends(2, &tpdu(again)).await;
    let time = |answer| match answer {
        RpMessage::Ack { user_data, .. } => user_data.expect("a report"),
        _ => panic!("no RP-ACK"),
    };
    assert_eq!(time(first), time(second));
    assert_eq!(alice.smsf.store.messages.count(), 1);
}

/// Our CP-ACK got lost: the UE repeats the CP-DATA in the same transaction.
#[tokio::test]
async fn a_repeated_cp_data_is_only_acknowledged_again() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    core.waits(TRANSLATE, Duration::from_millis(200));
    let message = rp_data(1, &tpdu(submit("hello")));
    for _ in 0..3 {
        alice.says_rp(ti(false, 1), &message);
        alice.gets_ack(ti(true, 1)).await;
    }
    assert!(matches!(alice.gets_rp().await.1, RpMessage::Ack { .. }));
    alice.says(&CpMessage::Ack { ti: ti(false, 1) });
    no_repetition(&alice, alice.smsf.timers).await;
    assert_eq!(alice.smsf.store.messages.count(), 1);
}

#[tokio::test]
async fn an_answer_is_repeated_twice_until_the_cp_ack() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    let first = alice.sends(1, &tpdu(submit("hello"))).await;
    for _ in 0..2 {
        let (at, again) = alice.gets_rp().await;
        assert!(at == ti(true, 1) && again == first);
    }
    no_repetition(&alice, alice.smsf.timers).await;
}

/// TS 24.011 §5.4: a UE with another message sends no CP-ACK for the last one.
#[tokio::test]
async fn a_cp_data_with_another_ti_stands_for_the_cp_ack() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    for value in 1..=4 {
        let text = format!("message {value}");
        let answer = alice.sends(value, &tpdu(submit(&text))).await;
        assert!(matches!(answer, RpMessage::Ack { .. }));
    }
    alice.says(&CpMessage::Ack { ti: ti(false, 4) });
    // None of the first three answers comes again.
    no_repetition(&alice, alice.smsf.timers).await;
    assert_eq!(alice.smsf.store.messages.count(), 4);
}

/// A CP-ACK is for its own transaction only.
#[tokio::test]
async fn a_cp_ack_of_another_transaction_stops_no_repetition() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    alice.sends(1, &tpdu(submit("hello"))).await;
    alice.says(&CpMessage::Ack { ti: ti(false, 2) });
    assert_eq!(alice.gets_rp().await.0, ti(true, 1));
}

#[tokio::test]
async fn the_cause_says_why_a_message_is_not_taken() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    let (fault, barred) = (
        Some(FailureCause::SC_SYSTEM_FAILURE),
        Some(FailureCause::DESTINATION_BARRED),
    );
    let invalid = Some(FailureCause::INVALID_SME_ADDRESS);
    let cases = [
        (TRANSLATE, 404, "USER_NOT_FOUND", (RpCause(1), invalid)),
        (TRANSLATE, 503, "", (RpCause(41), fault)),
        (ROUTE, 403, "SERVICE_NOT_ALLOWED", (RpCause(21), barred)),
        (ROUTE, 403, "", (RpCause(41), fault)),
    ];
    for (value, (name, status, cause, wanted)) in (1..).zip(cases) {
        core.answers(name, status, cause);
        let answer = alice.sends(value, &tpdu(submit("hello"))).await;
        assert_eq!(causes(answer), wanted, "{name} {status} {cause}");
        core.is_good_again();
    }
    core.routes_to("38650000-0000-4000-8000-0000000053ff");
    let answer = alice.sends(6, &tpdu(submit("hello"))).await;
    assert_eq!(causes(answer).0, RpCause(38));
    assert_eq!(alice.smsf.store.messages.count(), 0);
}

#[tokio::test]
async fn a_tpdu_that_is_no_good_is_refused_with_its_cause() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    core.asked();
    let changed = |change: fn(&mut Submit)| {
        let mut submit = submit("hello");
        change(&mut submit);
        tpdu(submit)
    };
    let mut cases = vec![
        // An SMS-COMMAND.
        (
            vec![0x02, 1, 0, 0, 0, 0, 0],
            FailureCause::TPDU_NOT_SUPPORTED,
        ),
        (
            tpdu(submit("hello"))[..9].to_vec(),
            FailureCause::UNSPECIFIED,
        ),
        (
            changed(|s| {
                let past = Timestamp::from_utc_seconds(1_000_000_000, 0).unwrap();
                s.validity_period = Some(ValidityPeriod::Absolute(past));
            }),
            FailureCause::VP_NOT_SUPPORTED,
        ),
    ];
    for pid in [0x40, 0x48, 0x7c, 0x7d, 0x7e, 0x7f] {
        let mut submit = submit("hello");
        submit.protocol_identifier = pid;
        cases.push((tpdu(submit), FailureCause::PID_ERROR));
    }
    for (value, (tpdu, wanted)) in cases.into_iter().enumerate() {
        let answer = alice.sends(value as u8 % 7, &tpdu).await;
        assert_eq!(causes(answer), (RpCause(111), Some(wanted)));
    }
    for to in ["+1234", "12*45", "+1234567890123456"] {
        let mut submit = submit("hello");
        submit.destination = address(to).unwrap();
        let answer = alice.sends(1, &tpdu(submit)).await;
        assert_eq!(causes(answer).0, RpCause(1), "{to}");
    }
    assert!(core.asked().iter().all(|a| *a == crate::stand_in::TRANSFER));
}

#[test]
fn only_a_subscriber_with_a_number_may_send() {
    let management = crate::store::Management::of;
    let ue = |data, gpsi: Option<&str>| UeContext {
        gpsi: gpsi.map(str::to_string),
        amf_id: String::new(),
        sent: None,
        etag: String::new(),
        management: management(&data),
        subscription: None,
        reachability: None,
    };
    let number = Some("msisdn-491700000001");
    let barred = json!({"moSmsSubscribed": true, "moSmsBarringAll": true});
    for (ue, wanted) in [
        (ue(subscribed(false, true), number), 50),
        (ue(barred, number), 10),
        (ue(subscribed(true, false), None), 28),
        (ue(subscribed(true, false), Some("extid-a@b")), 28),
    ] {
        assert_eq!(may_send(&ue), Err(Refused(RpCause(wanted), None)));
    }
    let good = may_send(&ue(subscribed(true, false), number));
    assert_eq!(good.unwrap(), ALICE_NUMBER);
}

#[test]
fn the_validity_period_has_a_default_and_an_upper_bound() {
    let Limits {
        default_validity,
        max_validity,
        ..
    } = Limits::default();
    let now = 1_800_000_000;
    let end = |period| end_of(period, now, default_validity, max_validity);
    let enhanced = |period| {
        let single_shot = false;
        Some(ValidityPeriod::Enhanced {
            single_shot,
            period,
        })
    };
    let at = |at| {
        Some(ValidityPeriod::Absolute(
            Timestamp::from_utc_seconds(at, 8).unwrap(),
        ))
    };
    assert_eq!(end(None), Some(now + 86_400));
    assert_eq!(end(enhanced(EnhancedPeriod::None)), Some(now + 86_400));
    assert_eq!(end(Some(ValidityPeriod::Relative(0))), Some(now + 300));
    assert_eq!(
        end(Some(ValidityPeriod::Relative(255))),
        Some(now + 604_800)
    );
    assert_eq!(end(enhanced(EnhancedPeriod::Seconds(9))), Some(now + 9));
    assert_eq!(end(at(now + 60)), Some(now + 60));
    assert_eq!(end(at(now + 10_000_000)), Some(now + 604_800));
    assert_eq!(end(at(now)), None);
}

#[tokio::test]
async fn a_cp_or_rp_message_that_is_no_good_has_an_error_as_answer() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    let error = |flag, value, cause| CpMessage::Error {
        ti: ti(flag, value),
        cause: CpCause(cause),
    };
    // A message type that is not there, and a CP-DATA that is too short.
    alice.says_octets(vec![0x19, 0x07]);
    assert!(alice.gets().await == error(true, 1, 97));
    alice.says_octets(vec![0x19, 0x01, 9, 1]);
    assert!(alice.gets().await == error(true, 1, 96));
    // A transaction that the SMSF did not begin.
    alice.says(&CpMessage::Data {
        ti: ti(true, 3),
        user_data: vec![2, 1],
    });
    assert!(alice.gets().await == error(false, 3, 81));
    // An RP message type that is not there.
    alice.says(&CpMessage::Data {
        ti: ti(false, 2),
        user_data: vec![7, 5],
    });
    alice.gets_ack(ti(true, 2)).await;
    let (_, answer) = alice.gets_rp().await;
    assert_eq!(answer.reference(), 5);
    assert_eq!(causes(answer).0, RpCause(97));
    alice.says(&CpMessage::Ack { ti: ti(false, 2) });
    // No answer: a CP-ACK and a CP-ERROR for nothing, and another protocol.
    alice.says(&CpMessage::Ack { ti: ti(true, 4) });
    alice.says(&error(true, 4, 81));
    alice.says(&error(false, 4, 81));
    alice.says_octets(vec![0x15, 0x01, 0]);
    no_repetition(&alice, alice.smsf.timers).await;
}

#[tokio::test]
async fn a_ue_cannot_have_any_number_of_messages_read_at_once() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    core.waits(TRANSLATE, Duration::from_millis(300));
    for n in 0..20 {
        let message = rp_data(n, &tpdu(submit(&format!("message {n}"))));
        alice.says_rp(ti(false, n % 7), &message);
    }
    tokio::time::sleep(Duration::from_millis(4000)).await;
    assert_eq!(alice.smsf.store.messages.count(), 8);
}

#[tokio::test]
async fn only_the_amf_of_the_ue_brings_its_messages() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    let sms = |supi: &str| UplinkSms {
        supi: supi.to_string(),
        record_id: "1".to_string(),
        gpsi: None,
        access: None,
        message: vec![0x19, 0x04].into(),
    };
    let amf = crate::stand_in::AMF_ID.to_uppercase();
    let other = "38650000-0000-4000-8000-0000000000a2";
    assert_eq!(alice.smsf.uplink(sms(ALICE), Some(&amf)), Ok(()));
    assert_eq!(alice.smsf.uplink(sms(ALICE), Some(other)), Err(NoContext));
    assert_eq!(alice.smsf.uplink(sms(BOB), Some(&amf)), Err(NoContext));
}

/// The entries of UEs without a transaction go when there are many UEs.
#[tokio::test]
async fn a_transaction_that_has_begun_keeps_its_ue_when_there_are_many() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    let data = rp_data(1, &tpdu(submit("hello")));
    alice.says_rp(ti(false, 1), &data);
    // Before the task for the message has run.
    for n in 0..1100 {
        alice.smsf.talks.of(&format!("imsi-99970{n:010}"));
    }
    alice.gets_ack(ti(true, 1)).await;
    assert!(matches!(alice.gets_rp().await.1, RpMessage::Ack { .. }));
    alice.says(&CpMessage::Ack { ti: ti(false, 1) });
    no_repetition(&alice, alice.smsf.timers).await;
}

/// Else its repeated message would have a CP-ERROR as answer.
#[tokio::test]
async fn a_transaction_that_is_just_over_is_known_when_there_are_many_ues() {
    let core = StandIn::start().await;
    let alice = start(&core).await;
    let talk = alice.smsf.talks.of(ALICE);
    let over = talk.open().ti;
    drop(talk);
    for n in 0..1100 {
        alice.smsf.talks.of(&format!("imsi-99970{n:010}"));
    }
    alice.says(&CpMessage::Data {
        ti: over.of_peer(),
        user_data: vec![2, 1],
    });
    alice.gets_ack(over).await;
}

/// The pod of the UDM was replaced, and its old address does not answer at all. The sender's
/// message is taken all the same.
#[tokio::test]
async fn the_receiver_is_found_at_a_udm_whose_old_address_is_dead() {
    let _alone = crate::stand_in::MOVED_PRODUCER.lock().await;
    let core = StandIn::start().await;
    let dead = crate::stand_in::Dead::start().await;
    let smsf = core.smsf_with_dead_udm(&dead).await;
    let alice = Phone::new(&core, &smsf, ALICE);
    alice.switch_on().await;
    core.udm_has_moved(&smsf, &dead).await;
    alice.sends_well(1, submit("hello")).await;
    assert_eq!(smsf.store.messages.count_for(BOB), 1);
}
