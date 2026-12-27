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
    ) -> Work {
        Work {
            udm: self.clone(),
            places: Box::new(|_| vec![Place::Configured]),
            answer: Box::new(move |key, before, _| answer(key, before)),
        }
    }

    /// `places` tells which UDMs serve a key, and `answer` gets the key and the one of them.
    fn at(
        self: &Arc<Self>,
        places: impl Fn(u32) -> Vec<Place> + Send + Sync + 'static,
        answer: impl Fn(u32, &Place) -> Outcome + Send + Sync + 'static,
    ) -> Work {
        Work {
            udm: self.clone(),
            places: Box::new(places),
            answer: Box::new(move |key, _, at| answer(key, at)),
        }
    }
}

type Answer = Box<dyn Fn(u32, usize, &Place) -> Outcome + Send + Sync>;

struct Work {
    udm: Arc<Udm>,
    places: Box<dyn Fn(u32) -> Vec<Place> + Send + Sync>,
    answer: Answer,
}

impl Restore<u32> for Work {
    async fn places(&self, key: &u32) -> Vec<Place> {
        (self.places)(*key)
    }

    async fn send(&self, key: u32, at: Place) -> Outcome {
        let before = {
            let mut sent = self.udm.sent.lock().unwrap();
            sent.push((key, self.udm.start.elapsed()));
            sent.len() - 1
        };
        let outcome = (self.answer)(key, before, &at);
        {
            let mut now = self.udm.under_way.lock().unwrap();
            now.0 += 1;
            now.1 = now.1.max(now.0);
        }
        tokio::time::sleep(self.udm.takes).await;
        self.udm.under_way.lock().unwrap().0 -= 1;
        outcome
    }
}

/// The UDM with this name.
fn nf(name: &str) -> Place {
    Place::Nf(name.to_string())
}

fn at_once() -> Pace {
    Pace {
        starts_within: Duration::ZERO,
        ..Pace::default()
    }
}

async fn over(run: &Run<u32>) {
    let start = Instant::now();
    while run.state().running {
        assert!(start.elapsed() < secs(20_000), "the run does not end");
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
    // Those that were under way together made one pause.
    let first: Vec<&u64> = gaps.iter().filter(|gap| **gap > 0).take(4).collect();
    assert_eq!(first, [&1, &2, &4, &8]);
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
fn an_answer_is_read_3567() {
    use crate::error::SbiError;
    use crate::message::SbiResponse;
    let of = |status, cause: &str| {
        let answer = SbiResponse::with_status(status).with_header("Retry-After", "7");
        let answer = answer.with_json_body(&json!({ "cause": cause }));
        Outcome::of_answer(&Ok(answer.expect("JSON")))
    };
    assert_eq!(of(201, ""), Outcome::Done);
    assert_eq!(of(404, "USER_NOT_FOUND"), Outcome::Refused);
    assert_eq!(of(404, ""), Outcome::Failed);
    assert_eq!(of(503, ""), Outcome::Busy(Some(secs(7))));
    let none = Err(SbiError::NoProducer("none".to_string()));
    assert_eq!(Outcome::of_answer(&none), Outcome::NoUdm);
    let lost = Err(SbiError::ConnectionError("lost".to_string()));
    assert_eq!(Outcome::of_answer(&lost), Outcome::Busy(None));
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

/// The UDM of one group is down for an hour, whether it is overloaded or silent, and its UEs
/// are the first ones. Those of the other group are restored at the pace, and the group that
/// was down is restored when it is back, without a try lost.
#[tokio::test(start_paused = true)]
async fn a_group_that_is_down_holds_up_no_other_3567() {
    for (takes, fails) in [(5, Outcome::Busy(None)), (30_000, Outcome::Busy(None))] {
        let udm = Udm::new(Duration::from_millis(5));
        let run = Run::new(at_once());
        let clock = udm.start;
        let is_down = move || clock.elapsed() < secs(3600);
        let work = udm.at(
            |key| vec![nf(if key < 1000 { "down" } else { "up" })],
            move |_, at| match *at == nf("down") && is_down() {
                true => fails,
                false => Outcome::Done,
            },
        );
        let work = Slow {
            work,
            until: secs(3600),
            of: |at| *at == nf("down"),
            takes: Duration::from_millis(takes),
        };
        run.add(0..2000, None, work);
        // 1000 UEs at 50 a second. The first eight can hold the slots until they fail.
        tokio::time::sleep(secs(21) + Duration::from_millis(takes)).await;
        let counts = run.counts();
        assert_eq!((counts.restored, counts.waiting), (1000, 1000), "{takes}");
        // A new one of the group that is up does not wait, and one of the other does.
        tokio::time::sleep(secs(2000)).await;
        let before = udm.start.elapsed();
        run.add([3000, 4], None, udm.send(|_, _| unreachable!()));
        tokio::time::sleep(secs(1)).await;
        let sent = udm.sent();
        let (_, at) = sent.iter().find(|(key, _)| *key == 3000).expect("sent");
        assert!(*at - before < Duration::from_millis(100), "{takes}");
        tokio::time::sleep(secs(1500)).await;
        let sent = udm.sent();
        let down: Vec<u32> = sent
            .iter()
            .filter(|(key, at)| *key < 1000 && *at < secs(3600))
            .map(|(key, _)| *key)
            .collect();
        assert!((30..80).contains(&down.len()), "{takes}: {}", down.len());
        let others: HashSet<_> = down.iter().collect();
        assert_eq!(others.len(), down.len(), "each time another one");
        over(&run).await;
        let counts = run.counts();
        assert_eq!((counts.restored, counts.given_up), (2001, 0), "{takes}");
        assert!(udm.start.elapsed() < secs(3700), "{takes}");
    }
}

/// `work`, where the place `of` answers late until a time.
struct Slow {
    work: Work,
    until: Duration,
    of: fn(&Place) -> bool,
    takes: Duration,
}

impl Restore<u32> for Slow {
    async fn places(&self, key: &u32) -> Vec<Place> {
        self.work.places(key).await
    }

    async fn send(&self, key: u32, at: Place) -> Outcome {
        let is_slow = (self.of)(&at) && self.work.udm.start.elapsed() < self.until;
        let outcome = self.work.send(key, at).await;
        if is_slow {
            tokio::time::sleep(self.takes).await;
        }
        outcome
    }
}

/// Two UDMs serve a group, and one never comes back: the other one takes all the UEs. That is
/// so when both are known at first, and when the other one is found only later.
#[tokio::test(start_paused = true)]
async fn another_udm_of_the_group_takes_the_ues_3567() {
    for found_after in [0, 1000] {
        let udm = Udm::new(Duration::from_millis(5));
        let run = Run::new(at_once());
        let clock = udm.start;
        let places = move |_| match clock.elapsed() < secs(found_after) {
            true => vec![nf("gone")],
            false => vec![nf("gone"), nf("other")],
        };
        let answer = |_, at: &Place| match *at == nf("other") {
            true => Outcome::Done,
            false => Outcome::Busy(None),
        };
        run.add(0..500, None, udm.at(places, answer));
        over(&run).await;
        let counts = run.counts();
        assert_eq!((counts.restored, counts.given_up), (500, 0));
        let took = udm.start.elapsed();
        // The next look at the group is at most a minute later.
        assert!(took < secs(found_after + 60 + 15), "{took:?}");
    }
}

/// The parked UEs are looked at again, not only the one that is tried: the discovery changed
/// for one of them alone.
#[tokio::test(start_paused = true)]
async fn a_ue_whose_udm_changed_does_not_wait_for_the_old_one_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let places = move |key| match key == 400 && clock.elapsed() > secs(600) {
        true => vec![nf("new")],
        false => vec![nf("gone")],
    };
    let answer = |_, at: &Place| match *at == nf("new") {
        true => Outcome::Done,
        false => Outcome::Busy(None),
    };
    run.add(0..500, None, udm.at(places, answer));
    tokio::time::sleep(secs(599)).await;
    assert_eq!(run.counts().restored, 0);
    tokio::time::sleep(secs(63)).await;
    assert_eq!(run.counts().restored, 1);
}

/// UEs without a UDM hold up nobody and are not given up, whether this NF finds none or the
/// SCP says so. One of them looks again, each time another one, and the others follow when it
/// finds a UDM.
#[tokio::test(start_paused = true)]
async fn ues_without_a_udm_wait_together_3567() {
    for by_the_scp in [false, true] {
        let udm = Udm::new(Duration::from_millis(5));
        let run = Run::new(at_once());
        let clock = udm.start;
        // The groups 0 and 1 have no UDM at first, and then one after the other.
        let has_none = move |key: u32| match key % 4 {
            0 => clock.elapsed() < secs(3600),
            1 => clock.elapsed() < secs(1800),
            _ => false,
        };
        let looks = Arc::new(Mutex::new(Vec::new()));
        let seen = looks.clone();
        let places = move |key| {
            if by_the_scp {
                return vec![Place::Scp];
            }
            if has_none(key) {
                seen.lock().unwrap().push((key, clock.elapsed()));
                return Vec::new();
            }
            vec![nf("up")]
        };
        let answer = move |key, _: &Place| match has_none(key) {
            true => Outcome::NoUdm,
            false => Outcome::Done,
        };
        run.add(0..400, None, udm.at(places, answer));
        tokio::time::sleep(secs(12)).await;
        let counts = run.counts();
        assert_eq!((counts.restored, counts.waiting), (200, 200));
        tokio::time::sleep(secs(1700)).await;
        let asked = match by_the_scp {
            true => udm.sent(),
            false => looks.lock().unwrap().clone(),
        };
        let asked = asked.iter().filter(|(_, at)| *at > secs(12));
        let asked: Vec<u32> = asked.map(|(key, _)| *key).collect();
        // Sorted again after its look, a UE is looked at twice.
        assert!((25..80).contains(&asked.len()), "{}", asked.len());
        let others: HashSet<_> = asked.iter().collect();
        assert!(others.len() >= 25, "each time another one: {asked:?}");
        tokio::time::sleep(secs(300)).await;
        let counts = run.counts();
        assert_eq!((counts.restored, counts.waiting), (300, 100));
        over(&run).await;
        let counts = run.counts();
        assert_eq!((counts.restored, counts.given_up), (400, 0));
        assert!(udm.start.elapsed() < secs(3700));
    }
}

/// Behind the SCP one group can be down: the one that shows whether it answers again is
/// another UE each time, so the UEs of the other group have their turn.
#[tokio::test(start_paused = true)]
async fn the_scp_is_tried_with_another_ue_each_time_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |key, _: &Place| match key < 6 && clock.elapsed() < secs(3600) {
        true => Outcome::Busy(None),
        false => Outcome::Done,
    };
    run.add(0..100, None, udm.at(|_| vec![Place::Scp], answer));
    tokio::time::sleep(secs(70)).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.waiting), (94, 6));
    tokio::time::sleep(secs(1000)).await;
    let late = udm.sent().into_iter().filter(|(_, at)| *at > secs(500));
    let late: HashSet<u32> = late.map(|(key, _)| key).collect();
    assert_eq!(late.len(), 6);
    over(&run).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.given_up), (100, 0));
}

/// A UDM that fails for all of its group is no reason to give one of them up, though the UEs
/// of another UDM are served.
#[tokio::test(start_paused = true)]
async fn a_failure_of_one_udm_is_no_try_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let places = |key| vec![nf(if key % 2 == 0 { "fails" } else { "up" })];
    let answer = move |_, at: &Place| match *at == nf("fails") && clock.elapsed() < secs(600) {
        true => Outcome::Failed,
        false => Outcome::Done,
    };
    run.add(0..20, None, udm.at(places, answer));
    for more in 0..5 {
        tokio::time::sleep(secs(100)).await;
        run.add([1001 + 2 * more], None, udm.send(|_, _| unreachable!()));
    }
    over(&run).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.given_up), (25, 0));
}

/// A UE for which it is not the time has another turn, without a try lost, and takes no slot
/// from the others.
#[tokio::test(start_paused = true)]
async fn a_ue_that_has_to_wait_has_another_turn_3567() {
    let udm = Udm::new(Duration::ZERO);
    let run = Run::new(Pace {
        at_once: 1,
        ..at_once()
    });
    let clock = udm.start;
    let answer = move |key, _| match key < 10 && clock.elapsed() < secs(600) {
        true => Outcome::Later,
        false => Outcome::Done,
    };
    run.add(0..100, None, udm.send(answer));
    tokio::time::sleep(secs(3)).await;
    assert_eq!(run.counts().restored, 90);
    // It is lost again meanwhile.
    run.add([1], None, udm.send(|_, _| unreachable!()));
    over(&run).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.given_up), (100, 0));
    assert!(clock.elapsed() < secs(640));
    // After 1, 2, 4 ... 32 s each, not again and again.
    let sent = udm.sent();
    let looks = sent.iter().filter(|(key, _)| *key == 5).count();
    assert!((20..30).contains(&looks), "{looks}");
}

/// A UE for which no UDM was asked does not show that the UDM answers: the pause goes on with
/// the next UE, and is as long as before.
#[tokio::test(start_paused = true)]
async fn only_an_answer_ends_a_pause_3567() {
    for not_asked in [Outcome::Nothing, Outcome::Later] {
        for down in [Outcome::Busy(None), Outcome::NoUdm] {
            let udm = Udm::new(Duration::from_millis(5));
            let run = Run::new(at_once());
            let clock = udm.start;
            let answer = move |key, _| match clock.elapsed() < secs(3600) {
                true if key % 2 == 0 && clock.elapsed() > secs(5) => not_asked,
                true => down,
                false => Outcome::Done,
            };
            run.add(0..200, None, udm.send(answer));
            tokio::time::sleep(secs(3590)).await;
            let sent = udm.sent();
            let asked = sent.iter().filter(|(k, at)| k % 2 == 1 && *at > secs(5));
            let asked = asked.count();
            assert!((50..75).contains(&asked), "{not_asked:?} {down:?}: {asked}");
            over(&run).await;
            assert_eq!(run.counts().restored, 200);
        }
    }
}

/// A UE that fails at another UDM than before: what that one served earlier does not count.
#[tokio::test(start_paused = true)]
async fn a_failure_at_another_udm_is_no_try_3567() {
    let udm = Udm::new(Duration::ZERO);
    let run = Run::new(at_once());
    let clock = udm.start;
    let places = move |key| {
        let moved = key != 0 || clock.elapsed() > secs(100);
        vec![nf(if moved { "b" } else { "a" })]
    };
    let answer = |key, _: &Place| match key {
        0 => Outcome::Failed,
        _ => Outcome::Done,
    };
    run.add(0..20, None, udm.at(places, answer));
    tokio::time::sleep(secs(600)).await;
    let sent = udm.sent();
    let at_b = sent.iter().filter(|(k, at)| *k == 0 && *at > secs(100));
    assert!(at_b.count() > 5);
    assert_eq!(run.state().open[&0].count, 0);
}

/// The count of the UEs that wait for a failure goes down with each that is served, while the
/// run goes on.
#[tokio::test(start_paused = true)]
async fn the_failing_ues_are_counted_3567() {
    let udm = Udm::new(Duration::ZERO);
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |key, _| match key < 5 && clock.elapsed() < secs(60 * u64::from(key)) {
        true => Outcome::Failed,
        false => Outcome::Done,
    };
    run.add(0..10, None, udm.send(answer));
    for (at, failing) in [(30, 4), (100, 3), (160, 2), (220, 1)] {
        tokio::time::sleep_until(clock + secs(at)).await;
        assert_eq!(run.state().failing, failing, "{at}");
    }
    over(&run).await;
}

/// The UE that would show whether a UDM answers has another UDM by then: it goes there, and
/// not to the one that is down.
#[tokio::test(start_paused = true)]
async fn nobody_is_sent_to_a_udm_that_serves_it_no_more_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let late = Arc::new(Mutex::new(0));
    let sent_late = late.clone();
    let places = move |_| match clock.elapsed() > secs(600) {
        true => vec![nf("new")],
        false => vec![nf("gone")],
    };
    let answer = move |_, at: &Place| {
        if *at == nf("new") {
            return Outcome::Done;
        }
        if clock.elapsed() > secs(600) {
            *sent_late.lock().unwrap() += 1;
        }
        Outcome::Busy(None)
    };
    run.add(0..200, None, udm.at(places, answer));
    over(&run).await;
    assert_eq!(run.counts().restored, 200);
    assert_eq!(*late.lock().unwrap(), 0);
    assert!(clock.elapsed() < secs(675), "{:?}", clock.elapsed());
}

/// Those that show whether a UDM answers take no place from the others, however many UDMs
/// are down and however long they take.
#[tokio::test(start_paused = true)]
async fn many_udms_that_are_down_take_no_place_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let places = |key| match key < 200 {
        true => vec![nf(&format!("down-{}", key % 100))],
        false => vec![nf("up")],
    };
    let answer = move |key, _: &Place| match key < 200 && clock.elapsed() < secs(3600) {
        true => Outcome::Busy(None),
        false => Outcome::Done,
    };
    let work = Slow {
        work: udm.at(places, answer),
        until: secs(3600),
        of: |at| *at != nf("up"),
        takes: secs(30),
    };
    run.add(0..200, None, work);
    tokio::time::sleep(secs(2000)).await;
    for _ in 0..10 {
        run.add(200..300, None, udm.send(|_, _| unreachable!()));
        tokio::time::sleep(secs(9)).await;
        assert_eq!(run.counts().waiting, 200);
    }
    over(&run).await;
}

/// One of those without a UDM finds one, which does not answer: the others are looked at
/// again all the same.
#[tokio::test(start_paused = true)]
async fn a_udm_that_is_found_is_a_reason_to_look_again_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let places = move |key| match (clock.elapsed() < secs(300), key) {
        (true, _) => Vec::new(),
        (_, 50) => vec![nf("up")],
        _ => vec![nf("down")],
    };
    let answer = |_, at: &Place| match *at == nf("up") {
        true => Outcome::Done,
        false => Outcome::Busy(None),
    };
    run.add(0..51, None, udm.at(places, answer));
    tokio::time::sleep(secs(365)).await;
    assert_eq!(run.counts().restored, 1);
}

/// The next run knows nothing of the pauses of the last one.
#[tokio::test(start_paused = true)]
async fn a_new_run_starts_without_a_pause_3567() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |key, at: &Place| match *at == nf("a") && key == 1 {
        true => Outcome::Busy(Some(secs(600))),
        false => Outcome::Done,
    };
    let places = |key| match key {
        1 => vec![nf("a"), nf("b")],
        _ => vec![nf("a")],
    };
    run.add([1], None, udm.at(places, answer));
    over(&run).await;
    run.add([2], None, udm.at(places, answer));
    over(&run).await;
    assert_eq!(run.counts().restored, 2);
    assert!(clock.elapsed() < secs(2), "{:?}", clock.elapsed());
}

// ----------------------------------------------------------------------------
// #3647: the SCP names the UDM
// ----------------------------------------------------------------------------

/// The SCP says which UDM it is, as its answer to a request of [`Restore::send`] does.
fn named(udm: &str, outcome: Outcome) -> Outcome {
    let answer =
        SbiResponse::with_status(504).with_header("3gpp-Sbi-Producer-Id", format!("nfinst={udm}"));
    crate::delegated::note_producer(Some(&answer));
    outcome
}

fn behind_the_scp(_: u32) -> Vec<Place> {
    vec![Place::Scp]
}

/// One of two groups is down: the UEs of the other are done as fast as without it, and few
/// requests go to the one that is down. The NF gives the UEs to the SCP all the time.
#[tokio::test(start_paused = true)]
async fn a_udm_behind_the_scp_has_a_pause_of_its_own_3647() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |key: u32, at: &Place| {
        assert_eq!(*at, Place::Scp);
        match key % 2 {
            0 if clock.elapsed() < secs(1800) => named("gone", Outcome::Busy(None)),
            0 => named("gone", Outcome::Done),
            _ => named("up", Outcome::Done),
        }
    };
    run.add(0..400, None, udm.at(behind_the_scp, answer));
    tokio::time::sleep(secs(10)).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.waiting), (200, 200));
    let first = udm.sent().len();
    tokio::time::sleep(secs(1700)).await;
    let looks = udm.sent().len() - first;
    assert!((25..40).contains(&looks), "{looks}");
    // A UE of the other group that comes later does not wait.
    run.add([1001], None, udm.send(|_, _| unreachable!()));
    tokio::time::sleep(secs(1)).await;
    assert_eq!(run.counts().restored, 201);
    over(&run).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.given_up), (401, 0));
    let took = udm.start.elapsed();
    assert!(took < secs(1800 + 60 + 10), "{took:?}");
}

/// Without a name nobody knows whose UDM it is, and all wait. The first answer that has one
/// ends that, also when it is of a UDM that is down.
#[tokio::test(start_paused = true)]
async fn an_answer_with_a_name_shows_that_the_scp_is_there_3647() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |key: u32, _: &Place| match key < 100 {
        _ if clock.elapsed() < secs(600) => Outcome::Busy(None),
        true if clock.elapsed() < secs(1200) => named("gone", Outcome::Busy(None)),
        _ => named("up", Outcome::Done),
    };
    run.add(0..200, None, udm.at(behind_the_scp, answer));
    tokio::time::sleep(secs(599)).await;
    assert!(udm.sent().len() < 40, "{}", udm.sent().len());
    // The next look is at most a minute later, and it can be one of the UDM that is down.
    tokio::time::sleep(secs(66)).await;
    assert_eq!(run.counts().restored, 100);
    over(&run).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.given_up), (200, 0));
}

/// The SCP itself is gone while the UEs wait for a UDM: they go on waiting, and all are done
/// when it is back.
#[tokio::test(start_paused = true)]
async fn the_scp_can_go_while_a_udm_is_down_3647() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |_: u32, _: &Place| match clock.elapsed().as_secs() {
        0..=299 => named("gone", Outcome::Busy(None)),
        300..=899 => Outcome::Busy(None),
        _ => named("gone", Outcome::Done),
    };
    run.add(0..100, None, udm.at(behind_the_scp, answer));
    tokio::time::sleep(secs(890)).await;
    let late = udm.sent().into_iter().filter(|(_, at)| *at > secs(300));
    let late = late.count();
    assert!(late < 40, "{late}");
    over(&run).await;
    assert_eq!(run.counts().restored, 100);
    assert!(udm.start.elapsed() < secs(900 + 60 + 10));
}

/// Two UDMs of one group are down, and the SCP names one or the other. No UE goes back and
/// forth without a pause.
#[tokio::test(start_paused = true)]
async fn a_group_of_two_that_are_down_waits_3647() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let turn = Mutex::new(0);
    let answer = move |_: u32, _: &Place| {
        let mut turn = turn.lock().unwrap();
        *turn += 1;
        match clock.elapsed() < secs(1200) {
            true => named(["a", "b"][*turn % 2], Outcome::Busy(None)),
            false => named("a", Outcome::Done),
        }
    };
    run.add(0..100, None, udm.at(behind_the_scp, answer));
    tokio::time::sleep(secs(1199)).await;
    // Each UE once, and then one for each UDM in a minute.
    let sent = udm.sent().len();
    assert!((120..165).contains(&sent), "{sent}");
    over(&run).await;
    assert_eq!(run.counts().restored, 100);
    assert!(udm.start.elapsed() < secs(1200 + 60 + 10));
}

/// A UDM that fails for all of its group is no reason to give one of them up, though the UEs
/// of another UDM behind the same SCP are served.
#[tokio::test(start_paused = true)]
async fn a_failure_of_a_named_udm_is_no_try_3647() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |key: u32, _: &Place| match key % 2 {
        0 if clock.elapsed() < secs(600) => named("fails", Outcome::Failed),
        0 => named("fails", Outcome::Done),
        _ => named("up", Outcome::Done),
    };
    run.add(0..20, None, udm.at(behind_the_scp, answer));
    for more in 0..20 {
        tokio::time::sleep(secs(25)).await;
        run.add([1001 + 2 * more], None, udm.send(|_, _| unreachable!()));
    }
    over(&run).await;
    let counts = run.counts();
    assert_eq!((counts.restored, counts.given_up), (40, 0));
}

/// A UE that waited for a UDM and has an answer of another one does not wait for the first one
/// any more, also when it has to have another try. The first one asks for ten minutes each time.
#[tokio::test(start_paused = true)]
async fn a_ue_that_another_udm_answers_does_not_wait_3647() {
    for outcome in [Outcome::Refused, Outcome::Failed, Outcome::Later] {
        let udm = Udm::new(Duration::from_millis(5));
        let run = Run::new(at_once());
        let clock = udm.start;
        let moved = Arc::new(Mutex::new(Vec::new()));
        let seen = moved.clone();
        let answer = move |key: u32, _: &Place| {
            if key != 0 || clock.elapsed() < secs(500) {
                return named("gone", Outcome::Busy(Some(secs(600))));
            }
            let mut seen = seen.lock().unwrap();
            seen.push(clock.elapsed());
            match seen.len() {
                5 => named("up", Outcome::Done),
                _ => named("up", outcome),
            }
        };
        run.add(0..3, None, udm.at(behind_the_scp, answer));
        tokio::time::sleep(secs(3000)).await;
        let counts = run.counts();
        assert_eq!((counts.waiting, counts.restored), (2, 1), "{outcome:?}");
        // The pauses of a UE that is refused, and not those of the UDM.
        let moved = moved.lock().unwrap();
        let took = moved[4] - moved[0];
        assert!(took < secs(60), "{outcome:?}: {took:?}");
        let others = udm.sent().into_iter().filter(|(key, _)| *key != 0).count();
        assert!(others < 15, "{outcome:?}: {others}");
    }
}

/// The UDM that was down leaves the NRF: its UEs have none then, until there is another one.
#[tokio::test(start_paused = true)]
async fn a_named_udm_can_leave_3647() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let clock = udm.start;
    let answer = move |_: u32, _: &Place| match clock.elapsed().as_secs() {
        0..=299 => named("gone", Outcome::Busy(None)),
        300..=899 => Outcome::NoUdm,
        _ => named("new", Outcome::Done),
    };
    run.add(0..100, None, udm.at(behind_the_scp, answer));
    tokio::time::sleep(secs(899)).await;
    let late = udm.sent().into_iter().filter(|(_, at)| *at > secs(300));
    let late = late.count();
    assert!((100..130).contains(&late), "each UE once, then one: {late}");
    over(&run).await;
    assert_eq!(run.counts().restored, 100);
    assert!(udm.start.elapsed() < secs(900 + 60 + 10));
}

/// The same with the client of an NF: each request asks the SCP for one attempt, and only the
/// UDM that its error names has a pause.
#[tokio::test]
async fn the_requests_of_a_run_ask_the_scp_for_one_attempt_3647() {
    struct Nf(Arc<crate::client::SbiClient>);
    impl Restore<u32> for Nf {
        async fn places(&self, _: &u32) -> Vec<Place> {
            vec![Place::Scp]
        }

        async fn send(&self, key: u32, _: Place) -> Outcome {
            let request = crate::message::SbiRequest::put(format!("/nudm-uecm/v1/{key}/x"));
            Outcome::of_answer(&self.0.send_request(request).await)
        }
    }
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let (_scp, addr) =
        crate::test_support::sbi_server_on_free_port(move |request: crate::message::SbiRequest| {
            let once = request.http.get_header("3gpp-Sbi-Retry-Info").cloned();
            seen.lock().unwrap().push(once);
            let is_down = request.header.uri.contains("/2/");
            async move {
                let problem = json!({ "status": 504, "cause": "TARGET_NF_NOT_REACHABLE" });
                match is_down {
                    true => SbiResponse::with_status(504)
                        .with_body(problem.to_string(), "application/problem+json")
                        .with_header("Server", "SCP-scp1.5gc.local")
                        .with_header("3gpp-Sbi-Producer-Id", "nfinst=gone; nfservinst=s"),
                    false => SbiResponse::with_status(201),
                }
            }
        })
        .await;
    let mut config = crate::client::SbiClientConfig::new("producer.invalid", 0);
    let scp = format!("http://127.0.0.1:{}", addr.port());
    config.scps = crate::scp::Scps::parse(&scp, crate::security::SbiProfile::Dev).expect("SCPs");
    let wanted = crate::delegated::Wanted::new(
        crate::types::NfType::Udm,
        crate::types::SbiServiceType::NudmUecm,
    );
    let oauth2 = crate::oauth::OAuth2Client::new("http://nrf", "amf-1", crate::types::NfType::Amf);
    let client = crate::client::SbiClient::delegated_with(config, wanted)
        .with_oauth2(Arc::new(oauth2), crate::types::NfType::Udm);

    let run = Run::new(at_once());
    run.add(0..6, None, Nf(Arc::new(client)));
    let start = Instant::now();
    while run.counts().restored < 5 {
        assert!(start.elapsed() < secs(20), "{:?}", run.counts());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let paused: Vec<_> = run.state().pauses.keys().cloned().collect();
    assert_eq!(paused, [Some(nf("gone"))]);
    assert_eq!(run.counts().waiting, 1);
    let requests = requests.lock().unwrap();
    assert!(requests.iter().all(|r| r.as_deref() == Some("no-retries")));
}

fn these(keys: &[u32]) -> HashSet<u32> {
    keys.iter().copied().collect()
}

/// Until `n` requests were made.
async fn sent(udm: &Udm, n: usize) {
    while udm.sent().len() < n {
        assert!(udm.start.elapsed() < secs(1000), "{:?}", udm.sent());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// #3628: [`Run::first`] brings a UE before the others that wait, and each is restored once.
#[tokio::test(start_paused = true)]
async fn a_ue_can_be_brought_forward_3628() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    run.add(0..100, None, udm.send(|_, _| Outcome::Done));
    sent(&udm, 10).await;
    assert!(run.first(&these(&[70, 80, 500])));
    sent(&udm, 12).await;
    let mut next = udm.keys()[10..12].to_vec();
    next.sort_unstable();
    assert_eq!(next, [70, 80]);
    // The pace is kept.
    assert!(udm.start.elapsed() >= Duration::from_millis(200));
    // One that is restored, or that nobody added.
    assert!(!run.first(&these(&[70, 500])));
    over(&run).await;
    let mut keys = udm.keys();
    keys.sort_unstable();
    assert_eq!(keys, (0..100).collect::<Vec<_>>());
    assert_eq!(run.counts().restored, 100);
}

/// #3628: neither does it wait for the random start of the run, which is that of the others.
#[tokio::test(start_paused = true)]
async fn a_ue_that_is_brought_forward_does_not_wait_for_the_start_3628() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(Pace {
        starts_within: secs(10_000_000),
        ..Pace::default()
    });
    run.add(0..100, None, udm.send(|_, _| Outcome::Done));
    tokio::time::sleep(secs(1)).await;
    assert_eq!(udm.keys(), [0_u32; 0]);
    assert!(run.first(&these(&[50])));
    tokio::time::sleep(secs(1)).await;
    assert!(run.first(&these(&[99])));
    tokio::time::sleep(secs(100)).await;
    assert_eq!(udm.keys(), [50, 99]);
    assert_eq!(run.counts().waiting, 98);

    // A run in which nobody is left ends before its start.
    let run = Run::new(run.pace());
    run.add(0..2, None, udm.send(|_, _| Outcome::Done));
    assert!(run.first(&these(&[0, 1])));
    over(&run).await;
    assert_eq!(run.counts().restored, 2);
}

/// #3628: a UE that is under way is not sent a second time.
#[tokio::test(start_paused = true)]
async fn a_ue_under_way_is_not_brought_forward_3628() {
    let udm = Udm::new(secs(5));
    let run = Run::new(at_once());
    run.add(0..2, None, udm.send(|_, _| Outcome::Done));
    sent(&udm, 1).await;
    assert!(!run.first(&these(&[0])));
    over(&run).await;
    assert_eq!(udm.keys(), [0, 1]);
}

/// #3628: a UE that the UDM refused waits for its next try no longer, but has no more tries.
#[tokio::test(start_paused = true)]
async fn a_refused_ue_that_is_brought_forward_is_tried_at_once_3628() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    run.add([7], None, udm.send(|_, _| Outcome::Refused));
    for tries in 1..=TRIES as usize {
        sent(&udm, tries).await;
        assert!(udm.start.elapsed() < Duration::from_millis(500), "{tries}");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(run.first(&these(&[7])), tries < TRIES as usize);
    }
    over(&run).await;
    assert_eq!(udm.keys(), [7; TRIES as usize]);
    assert_eq!(run.counts().given_up, 1);
}

/// #3628: the pause of a UDM that does not answer holds for a UE that is brought forward too.
/// It is the one that shows whether the UDM answers again.
#[tokio::test(start_paused = true)]
async fn a_ue_that_is_brought_forward_waits_for_the_udm_3628() {
    let udm = Udm::new(Duration::from_millis(5));
    let run = Run::new(at_once());
    let answer = |_, before| match before {
        0 => Outcome::Busy(Some(secs(30))),
        _ => Outcome::Done,
    };
    run.add(0..20, None, udm.send(answer));
    sent(&udm, 1).await;
    tokio::time::sleep(secs(5)).await;
    let before = udm.sent().len();
    assert!(run.first(&these(&[15])));
    tokio::time::sleep(secs(5)).await;
    assert_eq!(udm.sent().len(), before);
    sent(&udm, before + 1).await;
    assert_eq!(udm.sent()[before].0, 15);
    assert!(udm.sent()[before].1 >= secs(30));
    over(&run).await;
    assert_eq!(run.counts().restored, 20);
}
