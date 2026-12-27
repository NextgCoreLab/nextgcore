//! What the tests of the NFs that use it (nefd, amfd) do not show.

use super::*;
use std::sync::Arc;

const LIMITS: Limits = Limits {
    attempts: 3,
    first_wait: Duration::from_millis(10),
    longest_wait: Duration::from_secs(1),
    waiting: 8,
    oldest: Duration::from_millis(200),
};

type Got = Arc<Mutex<Vec<u32>>>;

macro_rules! delivery {
    ($name:ident, $given_up:ident) => {
        static $given_up: CounterFamily =
            CounterFamily::new("test_given_up_total", "of a test", &["reason"]);
        static $name: OrderedDelivery = OrderedDelivery::new("test", LIMITS, &$given_up);
    };
}

fn given_up(family: &CounterFamily) -> Vec<String> {
    let mut out = String::new();
    family.render(&mut out);
    let lines = out.lines().filter(|l| !l.starts_with('#'));
    lines
        .map(|l| l.replace("test_given_up_total", ""))
        .collect()
}

/// Notification `n`, which takes `time` and is delivered.
fn takes(got: &Got, n: u32, time: Duration) -> impl Fn() -> Sending + Send + Sync + 'static {
    let got = Arc::clone(got);
    move || {
        let got = Arc::clone(&got);
        Box::pin(async move {
            got.lock().unwrap().push(n);
            tokio::time::sleep(time).await;
            Attempt::Delivered
        })
    }
}

#[tokio::test]
async fn one_that_waited_too_long_is_not_sent_2638() {
    delivery!(DELIVERY, GIVEN_UP);
    let got = Got::default();
    let first = DELIVERY.queue("s", takes(&got, 1, Duration::from_millis(400)));
    let task = tokio::spawn(first.expect("the first one gets the task"));
    tokio::task::yield_now().await;
    for n in 2..4 {
        let more = DELIVERY.queue("s", takes(&got, n, Duration::ZERO));
        assert!(more.is_none(), "one task for a subscription");
    }
    task.await.unwrap();
    assert_eq!(*got.lock().unwrap(), [1]);
    assert_eq!(given_up(&GIVEN_UP), ["{reason=\"too_old\"} 2"]);
    assert!(!DELIVERY.is_busy("s"));
}

/// An attempt that panics, or a task that is not run, leaves no queue without a task.
#[tokio::test]
async fn a_task_that_stops_takes_its_queue_with_it_2638() {
    delivery!(DELIVERY, GIVEN_UP);
    let got = Got::default();
    let panics = || async { panic!("an attempt of the test") };
    let task = DELIVERY.queue("s", panics).expect("the task");
    assert!(DELIVERY
        .queue("s", takes(&got, 1, Duration::ZERO))
        .is_none());
    assert!(tokio::spawn(task).await.is_err());
    assert_eq!(given_up(&GIVEN_UP), ["{reason=\"stopped\"} 1"]);

    drop(DELIVERY.queue("s", takes(&got, 2, Duration::ZERO)));
    assert!(!DELIVERY.is_busy("s"));
    assert_eq!(given_up(&GIVEN_UP), ["{reason=\"stopped\"} 2"]);

    let task = DELIVERY.queue("s", takes(&got, 3, Duration::ZERO));
    task.expect("a new task").await;
    assert_eq!(*got.lock().unwrap(), [3]);
}

#[test]
fn the_answers_worth_another_attempt_2638() {
    let secs = |n| Some(Duration::from_secs(n));
    for (status, retry_after, wanted) in [
        (204, None, Attempt::Delivered),
        (200, Some("5"), Attempt::Delivered),
        (503, Some("5"), Attempt::Failed(secs(5))),
        (429, Some(" 7 "), Attempt::Failed(secs(7))),
        (
            500,
            Some("Wed, 21 Oct 2026 07:28:00 GMT"),
            Attempt::Failed(None),
        ),
        (504, None, Attempt::Failed(None)),
        (501, None, Attempt::Refused),
        (404, Some("5"), Attempt::Refused),
        (307, None, Attempt::Refused),
    ] {
        assert_eq!(Attempt::of(status, retry_after), wanted, "{status}");
    }
}

/// What an expired subscription does not get is not counted as given up.
#[tokio::test]
async fn an_expired_subscription_is_not_given_up_on_2638() {
    delivery!(DELIVERY, GIVEN_UP);
    let task = DELIVERY.queue("s", || async { Attempt::Expired });
    task.expect("the task").await;
    assert!(!DELIVERY.is_busy("s"));
    assert!(given_up(&GIVEN_UP).is_empty(), "{:?}", given_up(&GIVEN_UP));
}
