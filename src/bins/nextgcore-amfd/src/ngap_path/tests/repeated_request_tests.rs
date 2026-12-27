//! Requests that end something at a peer are sent again after a failure (#3415): the peer
//! would keep what they end.

use super::*;
use crate::sbi_path::{PEER_UPDATE_ATTEMPTS, PEER_UPDATE_RETRY_AFTER_CAP};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use std::sync::Mutex;

/// A UDM or PCF that keeps what it is asked, and when.
struct Peer {
    _server: SbiServer,
    port: u16,
    seen: Arc<Mutex<Vec<(String, Instant)>>>,
}

impl Peer {
    /// `answer` gets the request, and how often the same one came before.
    async fn that_answers(
        answer: impl Fn(&str, usize) -> SbiResponse + Send + Sync + 'static,
    ) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        // The SBI client would hold requests back for the whole Retry-After (#2922), and the
        // waits of the AMF are shorter in tests.
        nextgcore_sbi::set_shed_policy_override(nextgcore_sbi::overload::ShedPolicy::Never);
        let seen: Arc<Mutex<Vec<(String, Instant)>>> = Arc::default();
        let sink = Arc::clone(&seen);
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let what = format!("{} {}", req.header.method, req.header.uri);
                let mut seen = sink.lock().expect("seen");
                let before = seen.iter().filter(|(w, _)| *w == what).count();
                let response = answer(&what, before);
                seen.push((what, Instant::now()));
                async move { response }
            })
            .await;
        Self {
            _server: server,
            port: addr.port(),
            seen,
        }
    }

    fn at(&self) -> Option<(String, u16)> {
        Some(("127.0.0.1".to_string(), self.port))
    }

    fn seen(&self) -> Vec<(String, Instant)> {
        self.seen.lock().expect("seen").clone()
    }

    async fn sees(&self, n: usize) {
        for _ in 0..500 {
            if self.seen().len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{n} requests wanted: {:?}", self.seen());
    }
}

fn status(status: u16) -> SbiResponse {
    SbiResponse::with_status(status)
}

fn busy() -> SbiResponse {
    status(503).with_header("Retry-After", "1")
}

fn supi(n: u32) -> String {
    format!("imsi-9997000034150{n:02}")
}

fn purge_of(n: u32) -> String {
    let supi = supi(n);
    format!("PATCH /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access")
}

fn guami() -> crate::context::UecmGuami {
    crate::context::UecmGuami {
        mcc: "999".to_string(),
        mnc: "70".to_string(),
        amf_id: "020040".to_string(),
    }
}

/// The purge of the subscriber has ended. Nothing waits for it.
async fn purge_ends(ngap: &NgapServer, n: u32) {
    let done = ngap.udm_purges.get(&supi(n)).expect("a purge").done.clone();
    tokio::time::timeout(Duration::from_secs(20), udm_purge_ended(done))
        .await
        .expect("the purge ends");
}

/// A UDM that asks for a pause gets the purge again after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_purge_goes_again_after_the_retry_after_3415() {
    let udm = Peer::that_answers(|_, before| match before {
        0 => busy(),
        1 => status(500),
        _ => status(204),
    })
    .await;
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.spawn_udm_purge(supi(1), guami(), None);
    purge_ends(&ngap, 1).await;
    let seen = udm.seen();
    assert!(seen.iter().all(|(what, _)| *what == purge_of(1)));
    assert_eq!(seen.len(), 3, "{seen:?}");
    let pause = seen[1].1 - seen[0].1;
    assert!(pause >= PEER_UPDATE_RETRY_AFTER_CAP, "{pause:?}");
}

/// The tries are limited, and a refusal is not asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tries_of_a_purge_are_limited_3415() {
    let another_amf = || {
        status(403)
            .with_json_body(&serde_json::json!({ "cause": "INVALID_GUAMI" }))
            .expect("json")
    };
    type Answer = Box<dyn Fn(&str, usize) -> SbiResponse + Send + Sync>;
    let cases: [(&str, Answer, usize); 5] = [
        (
            "out of order",
            Box::new(|_, _| status(500)),
            PEER_UPDATE_ATTEMPTS as usize,
        ),
        ("not allowed", Box::new(|_, _| status(403)), 1),
        ("not there", Box::new(|_, _| status(404)), 1),
        ("another AMF", Box::new(move |_, _| another_amf()), 1),
        // The first try ended it, and its answer was lost.
        (
            "answer lost",
            Box::new(|_, before| status(if before == 0 { 504 } else { 404 })),
            2,
        ),
    ];
    let mut ngap = test_ngap_server().await;
    for (what, answer, tries) in cases {
        let udm = Peer::that_answers(answer).await;
        ngap.udm_override = udm.at();
        ngap.spawn_udm_purge(supi(2), guami(), None);
        purge_ends(&ngap, 2).await;
        assert_eq!(udm.seen().len(), tries, "{what}");
    }
}

/// The subscriber registers again while its purge waits for another try: the registration
/// goes on, and no purge follows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_does_not_wait_for_the_tries_of_a_purge_3415() {
    let udm = Peer::that_answers(|_, _| busy()).await;
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.spawn_udm_purge(supi(3), guami(), None);
    udm.sees(1).await;
    let ended = ngap.await_udm_purge(&supi(3)).expect("it still runs");
    tokio::time::timeout(Duration::from_secs(5), udm_purge_ended(ended))
        .await
        .expect("the purge ends");
    tokio::time::sleep(PEER_UPDATE_RETRY_AFTER_CAP * 2).await;
    assert_eq!(udm.seen().len(), 1, "one try");
}

/// The same for a purge that still waits for its place: it passes the queue, for one try.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_purge_that_is_waited_for_has_one_try_3415() {
    let udm = Peer::that_answers(|_, _| busy()).await;
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.udm_purge_permits = Arc::new(tokio::sync::Semaphore::new(0));
    ngap.spawn_udm_purge(supi(7), guami(), None);
    let ended = ngap.await_udm_purge(&supi(7)).expect("it is queued");
    tokio::time::timeout(Duration::from_secs(5), udm_purge_ended(ended))
        .await
        .expect("the purge ends");
    tokio::time::sleep(PEER_UPDATE_RETRY_AFTER_CAP * 2).await;
    assert_eq!(udm.seen().len(), 1, "one try");
}

/// A later purge of the subscriber replaces the one that waits for another try.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_purge_replaces_the_earlier_one_3415() {
    let udm = Peer::that_answers(|_, before| if before == 0 { busy() } else { status(204) }).await;
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.spawn_udm_purge(supi(4), guami(), None);
    udm.sees(1).await;
    ngap.spawn_udm_purge(supi(4), guami(), None);
    purge_ends(&ngap, 4).await;
    tokio::time::sleep(PEER_UPDATE_RETRY_AFTER_CAP * 2).await;
    assert_eq!(udm.seen().len(), 2, "one try each");
}

/// A purge that waits for another try holds no place, so that the others go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_purge_holds_no_place_3415() {
    let udm = Peer::that_answers(|_, _| busy()).await;
    let places = Arc::new(tokio::sync::Semaphore::new(1));
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.udm_purge_permits = Arc::clone(&places);
    ngap.spawn_udm_purge(supi(5), guami(), None);
    let done = ngap.udm_purges.get(&supi(5)).expect("a purge").done.clone();
    // It waits 300 ms after each try, and a try takes a few.
    let (mut free, mut looks) = (0, 0);
    while done.has_changed().is_ok() && looks < 2_000 {
        looks += 1;
        free += places.available_permits();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(udm.seen().len(), PEER_UPDATE_ATTEMPTS as usize);
    assert!(free * 2 > looks, "free at {free} of {looks} looks");
}

/// The delete of a policy association goes again after the `Retry-After` too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_delete_goes_again_after_the_retry_after_3415() {
    let pcf = Peer::that_answers(|_, before| if before == 0 { busy() } else { status(204) }).await;
    for kind in [PolicyKind::Am, PolicyKind::Ue] {
        pcf.seen.lock().expect("seen").clear();
        let end = spawn_policy_end(kind, "p-3415".to_string(), pcf.at(), None);
        end.expect("a runtime").await.expect("it ends");
        let seen = pcf.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen[0].0.ends_with("/policies/p-3415"), "{seen:?}");
        assert!(seen[1].1 - seen[0].1 >= PEER_UPDATE_RETRY_AFTER_CAP);
    }
}
