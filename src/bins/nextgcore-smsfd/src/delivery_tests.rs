use super::*;
use crate::phone::*;
use crate::stand_in::{StandIn, REACH, TRANSFER};
use nextgcore_sms::cp::CpCause;
use nextgcore_sms::time::EnhancedPeriod;

async fn start(core: &StandIn) -> (Phone<'_>, Phone<'_>) {
    let smsf = core.smsf(None).await;
    let (alice, bob) = (Phone::new(core, &smsf, ALICE), Phone::new(core, &smsf, BOB));
    alice.switch_on().await;
    (alice, bob)
}

fn with_report(text: &str) -> Submit {
    let mut submit = submit(text);
    submit.status_report_request = true;
    submit
}

fn delivered(tpdu: Tpdu) -> Deliver {
    match tpdu {
        Tpdu::Deliver(deliver) => deliver,
        _ => panic!("no SMS-DELIVER"),
    }
}

fn reported(tpdu: Tpdu) -> StatusReport {
    match tpdu {
        Tpdu::StatusReport(report) => report,
        _ => panic!("no SMS-STATUS-REPORT"),
    }
}

fn text(tpdu: Tpdu) -> String {
    delivered(tpdu).user_data.ucs2().unwrap()
}

async fn is_empty(smsf: &Smsf) {
    for _ in 0..500 {
        if smsf.store.messages.count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("a message is left");
}

/// The attempts of the first message for Bob, when there have been `count`.
async fn attempts(smsf: &Smsf, count: u32) -> Message {
    for _ in 0..500 {
        let (_, first) = smsf.store.messages.first_for(BOB).expect("a message");
        if first.attempts == count {
            return first;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no such attempt");
}

#[tokio::test]
async fn a_message_goes_to_its_receiver_and_the_report_to_its_sender() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    bob.switch_on().await;
    alice.sends_well(1, with_report("grüße 你好")).await;
    let got = delivered(bob.takes().await);
    assert_eq!(got.user_data, submit("grüße 你好").user_data);
    assert_eq!(got.originator, address("+491700000001").unwrap());
    assert!(!got.more_messages && got.status_report_indication);
    let report = reported(alice.takes().await);
    assert_eq!(report.status, Status::RECEIVED);
    assert_eq!(report.message_reference, 7);
    assert_eq!(report.recipient, submit("").destination);
    assert_eq!(report.time_stamp, got.time_stamp);
    is_empty(&alice.smsf).await;
}

#[tokio::test]
async fn a_message_waits_until_its_receiver_is_switched_on() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    core.asked();
    alice.sends_well(1, submit("one")).await;
    alice.sends_well(2, submit("two")).await;
    alice.smsf.deliver_due(now() + 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !core.asked().contains(&REACH),
        "no page for a UE that is not there"
    );
    bob.switch_on().await;
    let first = delivered(bob.takes().await);
    assert!(first.more_messages);
    assert_eq!(first.user_data.ucs2().unwrap(), "one");
    let second = delivered(bob.takes().await);
    assert!(!second.more_messages);
    assert_eq!(second.user_data.ucs2().unwrap(), "two");
    is_empty(&alice.smsf).await;
}

#[tokio::test]
async fn a_message_waits_over_a_restart_of_the_smsf() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("state");
    let core = StandIn::start().await;
    let smsf = core.smsf(Some(&file)).await;
    let alice = Phone::new(&core, &smsf, ALICE);
    alice.switch_on().await;
    alice.sends_well(1, with_report("hello")).await;
    drop((alice, smsf));
    // The file is free when the last task of the old one has ended.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let smsf = core.smsf(Some(&file)).await;
    let waiting = |count: usize| {
        let text = crate::metrics::render_prometheus(0, smsf.store.messages.count());
        text.contains(&format!("\nsmsf_messages_waiting {count}\n"))
    };
    assert!(waiting(1));
    let bob = Phone::new(&core, &smsf, BOB);
    bob.switch_on().await;
    assert_eq!(text(bob.takes().await), "hello");
    let alice = Phone::new(&core, &smsf, ALICE);
    assert_eq!(reported(alice.takes().await).status, Status::RECEIVED);
    is_empty(&smsf).await;
    assert!(waiting(0));
}

#[tokio::test]
async fn the_last_message_is_marked_for_the_amf() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    alice.sends_well(1, submit("one")).await;
    alice.sends_well(2, submit("two")).await;
    bob.switch_on().await;
    for is_last in [false, true] {
        let (CpMessage::Data { ti, user_data }, false) = core.next_for(BOB).await else {
            panic!("the UE answers this, so it is not the last one");
        };
        let rp = RpMessage::decode(Direction::NetworkToMs, &user_data).unwrap();
        let (reference, user_data) = (rp.reference(), None);
        bob.says_rp(
            ti.of_peer(),
            &RpMessage::Ack {
                reference,
                user_data,
            },
        );
        assert!(core.next_for(BOB).await == (CpMessage::Ack { ti }, is_last));
    }
}

#[tokio::test]
async fn a_message_without_a_cp_ack_is_sent_three_times_and_waits() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    bob.switch_on().await;
    alice.sends_well(1, submit("hello")).await;
    let (ti, reference, _) = bob.is_offered().await;
    for _ in 0..2 {
        let (again, of, _) = bob.is_offered().await;
        assert!(again == ti && of == reference);
    }
    let waits = attempts(&alice.smsf, 1).await;
    assert!(waits.next_at >= now() + 55);
    assert!(core.got(BOB).is_none());
    // Later than its next attempt, and then the UE answers.
    alice.smsf.store.messages.first_for(BOB).unwrap();
    bob.switch_on().await;
    assert_eq!(text(bob.takes().await), "hello");
    is_empty(&alice.smsf).await;
}

#[tokio::test]
async fn a_cp_ack_without_an_rp_ack_is_no_delivery() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    bob.switch_on().await;
    alice.sends_well(1, submit("hello")).await;
    let (ti, reference, _) = bob.is_offered().await;
    bob.says(&CpMessage::Ack { ti: ti.of_peer() });
    // An RP-ACK for another RP-DATA is none for this one.
    let other = RpMessage::Ack {
        reference: reference.wrapping_add(1),
        user_data: None,
    };
    bob.says_rp(ti.of_peer(), &other);
    // So the UE has not said the last word yet.
    assert!(core.next_for(BOB).await == (CpMessage::Ack { ti }, false));
    attempts(&alice.smsf, 1).await;
    assert!(core.got(BOB).is_none(), "no CP-DATA again after a CP-ACK");
}

/// Our last CP-ACK got lost, and the UE repeats its CP-DATA.
#[tokio::test]
async fn an_answer_that_comes_again_is_acknowledged_again() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    bob.switch_on().await;
    alice.sends_well(1, submit("hello")).await;
    let (ti, reference, _) = bob.is_offered().await;
    let ack = RpMessage::Ack {
        reference,
        user_data: None,
    };
    bob.says_rp(ti.of_peer(), &ack);
    bob.gets_ack(ti).await;
    is_empty(&alice.smsf).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    bob.says_rp(ti.of_peer(), &ack);
    bob.gets_ack(ti).await;
}

#[tokio::test]
async fn a_cp_error_ends_the_attempt_at_once() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    bob.switch_on().await;
    alice.sends_well(1, submit("hello")).await;
    let (ti, ..) = bob.is_offered().await;
    bob.says(&CpMessage::Error {
        ti: ti.of_peer(),
        cause: CpCause::CONGESTION,
    });
    attempts(&alice.smsf, 1).await;
    assert!(core.got(BOB).is_none());
}

#[tokio::test]
async fn a_ue_with_full_memory_gets_the_message_when_it_has_room() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    bob.switch_on().await;
    alice.sends_well(1, with_report("hello")).await;
    bob.refuses(RpCause::MEMORY_CAPACITY_EXCEEDED).await;
    attempts(&alice.smsf, 1).await;
    bob.says_rp(ti(false, 5), &RpMessage::Smma { reference: 9 });
    bob.gets_ack(ti(true, 5)).await;
    let (_, answer) = bob.gets_rp().await;
    assert!(matches!(answer, RpMessage::Ack { reference: 9, .. }));
    bob.says(&CpMessage::Ack { ti: ti(false, 5) });
    assert_eq!(text(bob.takes().await), "hello");
    assert_eq!(reported(alice.takes().await).status, Status::RECEIVED);
}

#[test]
fn the_report_of_the_ue_can_say_that_it_is_full() {
    let report = |cause| {
        let report = DeliverReport {
            failure_cause: Some(cause),
            ..DeliverReport::default()
        };
        Tpdu::DeliverReport(report).encode().unwrap()
    };
    let error = RpCause::PROTOCOL_ERROR;
    for full in [
        FailureCause::SIM_STORAGE_FULL,
        FailureCause::MEMORY_CAPACITY_EXCEEDED,
    ] {
        assert!(is_full(error, Some(&report(full))));
    }
    assert!(!is_full(error, Some(&report(FailureCause::ERROR_IN_MS))));
    assert!(!is_full(error, None));
}

#[tokio::test]
async fn a_message_that_the_ue_refuses_is_over_and_the_next_one_comes() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    alice.sends_well(1, with_report("one")).await;
    alice.sends_well(2, submit("two")).await;
    bob.switch_on().await;
    bob.refuses(RpCause::PROTOCOL_ERROR).await;
    assert_eq!(text(bob.takes().await), "two");
    assert_eq!(reported(alice.takes().await).status, Status(0x42));
    is_empty(&alice.smsf).await;
}

#[tokio::test]
async fn a_message_that_is_too_old_is_not_delivered_and_reported() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    let mut old = with_report("old");
    old.validity_period = Some(ValidityPeriod::Enhanced {
        single_shot: false,
        period: EnhancedPeriod::Seconds(1),
    });
    alice.sends_well(1, old.clone()).await;
    alice.sends_well(2, submit("new")).await;
    alice.smsf.deliver_due(now() + 2).await;
    let report = reported(alice.takes().await);
    assert_eq!(report.status, Status::VALIDITY_PERIOD_EXPIRED);
    // The same when it gets too old before somebody looked.
    old.message_reference = 8;
    alice.sends_well(3, old).await;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    bob.switch_on().await;
    assert_eq!(text(bob.takes().await), "new");
    let report = reported(alice.takes().await);
    assert_eq!((report.status, report.message_reference), (Status(0x46), 8));
    is_empty(&alice.smsf).await;
}

#[tokio::test]
async fn a_single_shot_message_is_tried_once() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    bob.switch_on().await;
    core.answers(REACH, 504, "UE_NOT_RESPONDING");
    let mut once = with_report("once");
    once.validity_period = Some(ValidityPeriod::Enhanced {
        single_shot: true,
        period: EnhancedPeriod::None,
    });
    alice.sends_well(1, once).await;
    // The report waits for Alice, whom the AMF does not reach either.
    for _ in 0..500 {
        if alice.smsf.store.messages.count_for(ALICE) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(alice.smsf.store.messages.count_for(BOB), 0);
    core.is_good_again();
    alice.switch_on().await;
    assert_eq!(reported(alice.takes().await).status, Status::NO_RESPONSE);
}

#[tokio::test]
async fn a_busy_ue_is_asked_again_in_the_same_attempt() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    alice.sends_well(1, submit("hello")).await;
    core.answers(REACH, 409, "TEMPORARY_REJECT_REGISTRATION_ONGOING");
    core.asked();
    bob.switch_on().await;
    for _ in 0..500 {
        if core.count() > 6 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    core.is_good_again();
    assert_eq!(text(bob.takes().await), "hello");
    attempts_are_none(&alice.smsf).await;
    assert!(core.asked().contains(&TRANSFER));
}

async fn attempts_are_none(smsf: &Smsf) {
    is_empty(smsf).await;
}

#[tokio::test]
async fn a_receiver_who_is_barred_now_keeps_the_messages() {
    let core = StandIn::start().await;
    let (alice, bob) = start(&core).await;
    bob.switch_on().await;
    let smsf = &alice.smsf;
    core.has(serde_json::json!({"mtSmsSubscribed": true, "mtSmsBarringAll": true}));
    assert!(smsf.follow_change(BOB.to_string()).await);
    alice.sends_well(1, submit("hello")).await;
    smsf.deliver_due(now() + 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(core.got(BOB).is_none());
    core.has(crate::stand_in::subscribed(true, true));
    assert!(smsf.follow_change(BOB.to_string()).await);
    smsf.deliver_due(now() + 1).await;
    assert_eq!(text(bob.takes().await), "hello");
}

/// The message is over while the sweep ends another one.
#[tokio::test]
async fn a_message_that_is_over_is_not_ended_again_as_too_old() {
    let dir = tempfile::tempdir().unwrap();
    let core = StandIn::start().await;
    let smsf = core.smsf(Some(&dir.path().join("state"))).await;
    let alice = Phone::new(&core, &smsf, ALICE);
    alice.switch_on().await;
    for (value, text) in [(1, "one"), (2, "two")] {
        let mut old = with_report(text);
        old.validity_period = Some(ValidityPeriod::Enhanced {
            single_shot: false,
            period: EnhancedPeriod::Seconds(60),
        });
        alice.sends_well(value, old).await;
    }
    let old = smsf.store.messages.too_old(now() + 61);
    assert_eq!(old.len(), 2);
    // The sweep has its list when it writes the report of the first one.
    let (_, finished) = tokio::join!(smsf.deliver_due(now() + 61), smsf.store.finish(old[1].0));
    finished.expect("kept");
    assert_eq!(smsf.store.messages.count_for(BOB), 0);
    assert_eq!(smsf.store.messages.count_for(ALICE), 1, "one report");
}
