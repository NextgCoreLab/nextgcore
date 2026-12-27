//! The clock of these tests is tokio's paused one.

use serde_json::json;

use super::*;

const fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// The UDM of a test: when each key was sent, and what is answered after `takes`.
struct Udm {
    start: Instant,
    takes: Duration,
    sent: Mutex<Vec<(u32, Duration)>>,
    under_way: Mutex<(usize, usize)>,
}

impl Udm {
    fn new(takes: Duration) -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            takes,
            sent: Mutex::default(),
            under_way: Mutex::default(),
        })
    }

    fn sent(&self) -> Vec<(u32, Duration)> {
        self.sent.lock().unwrap().clone()
    }

    fn keys(&self) -> Vec<u32> {
        self.sent().into_iter().map(|(key, _)| key).collect()
    }

    fn most_at_once(&self) -> usize {
        self.under_way.lock().unwrap().1
    }

    /// `answer` gets the key and how many were sent before.
    fn send(
        self: &Arc<Self>,
        answer: impl Fn(u32, usize) -> Outcome + Send + Sync + 'static,
    ) -> impl Fn(u32) -> std::pin::Pin<Box<dyn Future<Output = Outcome> + Send>> + Send + Sync {
        let udm = self.clone();
        move |key| {
            let before = {
                let mut sent = udm.sent.lock().unwrap();
                sent.push((key, udm.start.elapsed()));
                sent.len() - 1
            };
            let outcome = answer(key, before);
            let udm = udm.clone();
            Box::pin(async move {
                {
                    let mut now = udm.under_way.lock().unwrap();
                    now.0 += 1;
                    now.1 = now.1.max(now.0);
                }
                tokio::time::sleep(udm.takes).await;
                udm.under_way.lock().unwrap().0 -= 1;
                outcome
            })
        }
    }
}

fn at_once() -> Pace {
    Pace {
        starts_within: Duration::ZERO,
        ..Pace::default()
    }
}

async fn over(run: &Run<u32>) {
    while run.state().running {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// 50 UEs a second, and no more than 8 at once when the UDM is slow.
#[tokio::test(start_paused = true)]
async fn a_run_is_paced_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    run.add(0..500, None, udm.send(|_, _| Outcome::Done));
    assert_eq!(run.counts().waiting, 500);
    over(&run).await;
    let last = udm.sent().last().expect("sent").1;
    assert!(last >= secs(9) && last <= secs(11), "{last:?}");
    assert_eq!(udm.keys(), (0..500).collect::<Vec<_>>());
    let counts = Counts {
        restored: 500,
        ..Counts::default()
    };
    assert_eq!(run.counts(), counts);

    let udm = Udm::new(secs(1));
    let run = Run::new(at_once());
    run.add(0..80, None, udm.send(|_, _| Outcome::Done));
    over(&run).await;
    assert_eq!(udm.most_at_once(), 8);
    assert!(udm.start.elapsed() >= secs(10));
}

/// It starts at a random time, but a single UE at once.
#[tokio::test(start_paused = true)]
async fn the_start_is_random_3567() {
    let mut starts = Vec::new();
    for _ in 0..40 {
        let udm = Udm::new(Duration::ZERO);
        let run = Run::new(Pace::default());
        run.add([1, 2], None, udm.send(|_, _| Outcome::Done));
        over(&run).await;
        starts.push(udm.sent()[0].1);

        let udm = Udm::new(Duration::ZERO);
        let run = Run::new(Pace::default());
        run.add([1], None, udm.send(|_, _| Outcome::Done));
        over(&run).await;
        assert!(udm.sent()[0].1 < Duration::from_millis(10));
    }
    assert!(starts.iter().all(|start| *start <= secs(11)));
    assert!(starts.iter().any(|start| *start > secs(5)), "{starts:?}");
    assert!(starts.iter().any(|start| *start < secs(5)), "{starts:?}");
}

/// The UDM named a time: the run is faster, up to its limit.
#[tokio::test(start_paused = true)]
async fn a_run_ends_in_time_3567() {
    for (ues, within, about) in [(1000, 10, 9), (100, 100, 2), (5000, 2, 10)] {
        let udm = Udm::new(Duration::from_millis(5));
        let run = Run::new(at_once());
        let within = Some(secs(within));
        run.add(0..ues, within, udm.send(|_, _| Outcome::Done));
        over(&run).await;
        let took = udm.start.elapsed().as_secs_f64();
        let about = f64::from(about);
        assert!(took > about * 0.8 && took < about * 1.2, "{ues}: {took}");
    }
}

/// An overload stops everybody and is no try of a UE, however long it lasts.
#[tokio::test(start_paused = true)]
async fn an_overload_is_no_try_3567() {
    let udm = Udm::new(Duration::from_millis(100));
    let run = Run::new(at_once());
    let clock = udm.start;
    let back = move || clock.elapsed() > secs(3600);
    let answer = move |_, _| match back() {
        true => Outcome::Done,
        false => Outcome::Busy(None),
    };
    run.add(0..100, None, udm.send(answer));
    over(&run).await;
    assert_eq!(run.counts().restored, 100);
    assert_eq!(run.counts().given_up, 0);
    let sent = udm.sent();
    let during = sent.iter().filter(|(_, at)| *at < secs(3600)).count();
    // Those under way at first, then one after 1, 2, 4 ... 60 s.
    assert!((60..80).contains(&during), "{during}");
    let gaps: Vec<u64> = sent
        .windows(2)
        .map(|w| (w[1].1 - w[0].1).as_secs())
        .collect();
    assert_eq!(gaps.iter().max(), Some(&60));
}

/// The time that the UDM asks for is kept, also when an earlier request is answered.
#[tokio::test(start_paused = true)]
async fn a_pause_lasts_as_long_as_the_udm_says_3567() {
    let udm = Udm::new(Duration::from_millis(100));
    let run = Run::new(at_once());
    let answer = |_, before| match before {
        1 => Outcome::Busy(Some(secs(30))),
        _ => Outcome::Done,
    };
    run.add(0..20, None, udm.send(answer));
    over(&run).await;
    let after = udm.sent().into_iter().filter(|(_, at)| *at > secs(1));
    let after: Vec<Duration> = after.map(|(_, at)| at).collect();
    assert!(after[0] >= secs(30) && after[0] < secs(31), "{after:?}");
    assert!(
        after[1] - after[0] >= Duration::from_millis(100),
        "one first"
    );
    assert_eq!(run.counts().restored, 20);
}

/// A UE that is refused has five tries, with more time between them. The others go on.
#[tokio::test(start_paused = true)]
async fn a_refused_ue_has_five_tries_3567() {
    let udm = Udm::new(Duration::ZERO);
    let run = Run::new(at_once());
    let answer = |key, _| match key {
        1 => Outcome::Refused,
        2 => Outcome::Outdated,
        _ => Outcome::Done,
    };
    run.add(0..10, None, udm.send(answer));
    over(&run).await;
    let of = |key| udm.sent().into_iter().filter(move |(k, _)| *k == key);
    let tries: Vec<u64> = of(1).map(|(_, at)| at.as_secs()).collect();
    assert_eq!(tries.len(), 5);
    assert!(tries.windows(2).all(|w| w[0] < w[1]), "{tries:?}");
    assert_eq!(of(2).count(), 1);
    let counts = Counts {
        waiting: 0,
        restored: 8,
        outdated: 1,
        given_up: 1,
    };
    assert_eq!(run.counts(), counts);
}

/// A failure for every UE is no try of any: all are restored when it is over.
#[tokio::test(start_paused = true)]
async fn a_failure_for_everybody_is_no_try_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |_, _| match clock.elapsed() < secs(600) {
        true => Outcome::Failed,
        false => Outcome::Done,
    };
    run.add(0..100, None, udm.send(answer));
    tokio::time::sleep(secs(599)).await;
    let counts = run.counts();
    assert_eq!((counts.waiting, counts.given_up), (100, 0));
    assert_eq!(run.state().failing, 100);
    assert!(udm.sent().len() > 1000, "more than five tries for each");
    let first_minute = udm.sent().into_iter().filter(|(_, at)| *at < secs(60));
    assert!(first_minute.count() <= 50 * 60, "within the pace");
    over(&run).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.given_up), (100, 0));
    assert_eq!(run.state().failing, 0);
}

/// A UE that fails while the UDM answers for others is given up after its tries. An answer
/// for others is a success, or a refusal that is about the UE.
#[tokio::test(start_paused = true)]
async fn a_failure_for_one_ue_is_a_try_3567() {
    for other in [
        Outcome::Done,
        Outcome::Outdated,
        Outcome::Refused,
        Outcome::Failed,
    ] {
        let udm = Udm::new(Duration::ZERO);
        let run = Run::new(at_once());
        let answer = move |key, _| match key {
            1 => Outcome::Failed,
            _ => other,
        };
        run.add([1], None, udm.send(answer));
        for more in 0..10 {
            tokio::time::sleep(secs(60)).await;
            run.add([100 + more], None, udm.send(answer));
        }
        tokio::time::sleep(secs(600)).await;
        let tries = udm.keys().into_iter().filter(|key| *key == 1).count();
        let open = run.state().open.contains_key(&1);
        match other {
            Outcome::Failed => assert!(open && tries > 10, "{tries}"),
            // The first try, before others were served, does not count.
            _ => assert!(!open && (5..20).contains(&tries), "{other:?}: {tries}"),
        }
        run.forget(&1);
        assert_eq!(run.state().failing, if open { 10 } else { 0 });
    }
}

/// A second loss adds to the run, each UE is there once, and one that needs nothing any more
/// is left out.
#[tokio::test(start_paused = true)]
async fn one_run_at_a_time_3567() {
    let udm = Udm::new(Duration::from_millis(50));
    let run = Run::new(at_once());
    run.add(0..10, None, udm.send(|_, _| Outcome::Done));
    run.add(5..15, None, udm.send(|_, _| panic!("the run has its own")));
    assert_eq!(run.counts().waiting, 15);
    run.forget(&7);
    run.forget(&99);
    over(&run).await;
    let expected: Vec<u32> = (0..15).filter(|key| *key != 7).collect();
    assert_eq!(udm.keys(), expected);

    // Lost again while the request is under way: it is sent once more.
    let udm = Udm::new(secs(1));
    run.add([1], None, udm.send(|_, _| Outcome::Done));
    tokio::time::sleep(Duration::from_millis(500)).await;
    run.add([1], None, udm.send(|_, _| Outcome::Done));
    over(&run).await;
    assert_eq!(udm.keys(), [1, 1]);
    assert_eq!(udm.most_at_once(), 1, "one after the other");

    // Left and back, before its turn.
    let udm = Udm::new(secs(1));
    run.add(0..3, None, udm.send(|_, _| Outcome::Done));
    run.forget(&2);
    run.add([2], None, udm.send(|_, _| Outcome::Done));
    over(&run).await;
    assert_eq!(udm.keys(), [0, 1, 2]);
}

/// A UE that is added while a refused one waits does not wait with it.
#[tokio::test(start_paused = true)]
async fn a_new_ue_does_not_wait_for_a_refused_one_3567() {
    let udm = Udm::new(Duration::ZERO);
    let run = Run::new(at_once());
    let answer = |key, _| match key {
        1 => Outcome::Refused,
        _ => Outcome::Done,
    };
    run.add([1], None, udm.send(answer));
    tokio::time::sleep(secs(4)).await;
    let before = udm.start.elapsed();
    run.add([2], None, udm.send(answer));
    over(&run).await;
    let sent = udm.sent();
    let (_, at) = sent.iter().find(|(key, _)| *key == 2).expect("sent");
    assert!(*at - before < Duration::from_millis(50), "{sent:?}");
}

#[test]
fn what_an_answer_means_3567() {
    let wait = Some(secs(7));
    let (ue, token) = (Some("USER_NOT_FOUND"), Some("insufficient_scope"));
    for (status, cause, outcome) in [
        (None, None, Outcome::Busy(wait)),
        (Some(429), None, Outcome::Busy(wait)),
        (Some(500), None, Outcome::Failed),
        (Some(502), None, Outcome::Busy(wait)),
        (Some(503), ue, Outcome::Busy(wait)),
        (Some(504), None, Outcome::Busy(wait)),
        (Some(404), ue, Outcome::Refused),
        (Some(404), None, Outcome::Failed),
        (Some(403), Some("ROAMING_NOT_ALLOWED"), Outcome::Refused),
        (Some(403), token, Outcome::Failed),
        (Some(401), ue, Outcome::Failed),
        (Some(400), ue, Outcome::Failed),
    ] {
        let told = Outcome::of_failure(status, cause, wait);
        assert_eq!(told, outcome, "{status:?} {cause:?}");
    }
}

#[test]
fn the_settings_are_checked_3567() {
    let pace = |v: serde_json::Value| -> Result<Pace, String> {
        let pace: Pace = serde_json::from_value(v).map_err(|e| e.to_string())?;
        pace.check().map(|()| pace)
    };
    assert_eq!(pace(json!({})), Ok(Pace::default()));
    let set = json!({ "at_once": 2, "per_second": 0.5, "per_second_at_most": 1, "starts_within_secs": 0 });
    let set = pace(set).unwrap();
    assert_eq!(
        (set.at_once, set.per_second, set.per_second_at_most),
        (2, 0.5, 1.0)
    );
    assert_eq!(set.starts_within, Duration::ZERO);
    for wrong in [
        json!({ "at_once": 0 }),
        json!({ "at_once": 1001 }),
        json!({ "per_second": 0 }),
        json!({ "per_second": 501 }),
        json!({ "per_second_at_most": 100_001 }),
        json!({ "starts_within": 5 }),
    ] {
        assert!(pace(wrong.clone()).is_err(), "{wrong}");
    }
}

/// Another notification gives a UE all its tries again.
#[tokio::test(start_paused = true)]
async fn another_loss_gives_all_the_tries_again_3567() {
    let udm = Udm::new(Duration::ZERO);
    let run = Run::new(at_once());
    run.add([1], None, udm.send(|_, _| Outcome::Refused));
    while udm.keys().len() < 3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    run.add([1], None, udm.send(|_, _| Outcome::Refused));
    over(&run).await;
    assert_eq!(udm.keys().len(), 3 + usize::from(TRIES));
    assert_eq!(run.counts().given_up, 1);
}

/// UEs whose own UDM does not answer hold up the others for a second each, and no longer. They
/// are not given up.
#[tokio::test(start_paused = true)]
async fn a_ue_without_a_udm_holds_up_nobody_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |key, _| match key % 20 == 0 && clock.elapsed() < secs(3600) {
        true => Outcome::Busy(None),
        false => Outcome::Done,
    };
    run.add(0..200, None, udm.send(answer));
    tokio::time::sleep(secs(20)).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.waiting), (190, 10));
    tokio::time::sleep(secs(3000)).await;
    let tried = udm.sent().iter().filter(|(_, at)| *at > secs(60)).count();
    assert!(
        tried < 70,
        "{tried}: at most one a minute, after the first ones"
    );

    // One of the others comes meanwhile.
    run.add([501], None, udm.send(answer));
    tokio::time::sleep(secs(130)).await;
    assert_eq!(run.counts().restored, 191);
    over(&run).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.given_up), (201, 0));
}

/// The time that a UDM asks for is kept, whoever is served meanwhile.
#[tokio::test(start_paused = true)]
async fn the_time_that_the_udm_says_holds_for_everybody_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let answer = |key, _| match key {
        0 => Outcome::Busy(Some(secs(30))),
        _ => Outcome::Done,
    };
    run.add(0..20, None, udm.send(answer));
    tokio::time::sleep(secs(100)).await;
    let of_0: Vec<u64> = udm
        .sent()
        .iter()
        .filter(|(k, _)| *k == 0)
        .map(|(_, at)| at.as_secs())
        .collect();
    assert_eq!(run.counts().restored, 19);
    assert!(of_0.windows(2).all(|w| w[1] - w[0] >= 30), "{of_0:?}");
    run.add([50], None, udm.send(answer));
    tokio::time::sleep(secs(1)).await;
    assert_eq!(run.counts().restored, 19, "it waits as well");
    tokio::time::sleep(secs(60)).await;
    assert_eq!(run.counts().restored, 20);
}
