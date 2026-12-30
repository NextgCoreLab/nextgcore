//! The NRF is a hook here whose answers the test holds back, so nothing depends on how fast
//! the machine is: what must wait is seen to wait while no answer can come.
use super::*;
use crate::context::{global_context, NfInstance, NfService, SbiContext};
use crate::types::{NfType, SbiServiceType};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

const TTL: Duration = Duration::from_secs(3600);
const UECM: &str = "/nudm-uecm/v1/imsi-1/registrations";
const SDM: &str = "/nudm-sdm/v2/imsi-1/am-data";

fn udm(id: &str, port: u16, name: &str) -> NfInstance {
    let service = SbiServiceType::from_name(name).expect("a service");
    let mut udm = smf_profile(id, port);
    (udm.nf_type, udm.services) = (NfType::Udm, vec![NfService::new(name, service)]);
    udm.services[0].port = port;
    udm
}

/// What the NRF does with a question for the service of the given name.
#[derive(Clone, Copy)]
enum Answer {
    /// The other UDM, with the service asked for.
    Other,
    /// The same, but the answer for this service takes its place at once.
    ReplacedBy(&'static str),
    None,
    Unreachable,
}

/// A UDM that is down, another one, and an NRF that answers once for each permit.
struct Net {
    ctx: Arc<SbiContext>,
    dead: u16,
    other: u16,
    _dead: crate::test_support::DownPort,
    hits: Arc<AtomicUsize>,
    asked: Arc<AtomicUsize>,
    answers: Arc<Semaphore>,
}

impl Net {
    async fn new(answer: impl Fn(usize) -> Answer + Send + Sync + 'static) -> Self {
        let ctx = global_context();
        let dead = dead_port();
        let hits = Arc::new(AtomicUsize::new(0));
        let other = serve_fixed(200, vec![], "{}", hits.clone()).await.port();
        let first = vec![udm("udm-3896-first", dead.port(), "nudm-uecm")];
        ctx.replace_nf_instances(NfType::Udm, first, TTL).await;
        let asked = Arc::new(AtomicUsize::new(0));
        let answers = Arc::new(Semaphore::new(0));
        let (count, permits, cache) = (asked.clone(), answers.clone(), ctx.clone());
        ctx.set_rediscovery_hook(Arc::new(move |_, name| {
            let answer = answer(count.fetch_add(1, Ordering::SeqCst));
            let (permits, ctx) = (permits.clone(), cache.clone());
            Box::pin(async move {
                permits.acquire().await.expect("open").forget();
                let name = match answer {
                    Answer::Other => name.as_str(),
                    Answer::ReplacedBy(name) => name,
                    Answer::None => {
                        ctx.replace_nf_instances(NfType::Udm, vec![], TTL).await;
                        return true;
                    }
                    Answer::Unreachable => return false,
                };
                let found = vec![udm("udm-3896-second", other, name)];
                ctx.replace_nf_instances(NfType::Udm, found, TTL).await;
                true
            })
        }));
        Self {
            ctx,
            dead: dead.port(),
            other,
            _dead: dead,
            hits,
            asked,
            answers,
        }
    }

    /// A request to the UDM that is down, in a task of its own.
    fn send(&self, path: &'static str, timeout: Duration) -> JoinHandle<SbiResult<SbiResponse>> {
        self.send_to(self.dead, path, timeout)
    }

    fn send_to(
        &self,
        port: u16,
        path: &'static str,
        timeout: Duration,
    ) -> JoinHandle<SbiResult<SbiResponse>> {
        let mut config = SbiClientConfig::new("127.0.0.1", port);
        config.request_timeout = timeout;
        let client = SbiClient::new(config);
        tokio::spawn(async move { client.send_request(SbiRequest::get(path)).await })
    }

    /// The NRF has got this many questions.
    async fn is_asked(&self, times: usize) {
        for _ in 0..3000 {
            if self.asked.load(Ordering::SeqCst) >= times {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the NRF is not asked {times} times");
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    async fn end(self) {
        self.ctx.remove_nf_instance("udm-3896-second").await;
        self.ctx.clear_endpoint_failure("127.0.0.1", self.dead);
        self.ctx
            .set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    }
}

/// Longer than any of these tests waits for a request.
const LONG: Duration = Duration::from_secs(60);

async fn waits(request: &mut JoinHandle<SbiResult<SbiResponse>>) {
    let ended = tokio::time::timeout(Duration::from_millis(300), request).await;
    assert!(ended.is_err(), "it does not wait: {ended:?}");
}

async fn ended(request: JoinHandle<SbiResult<SbiResponse>>) -> SbiResult<SbiResponse> {
    let ended = tokio::time::timeout(Duration::from_secs(30), request).await;
    ended.expect("it hangs").expect("a task")
}

#[tokio::test]
async fn requests_at_the_same_time_share_one_search() {
    let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
    let net = Net::new(|_| Answer::Other).await;
    let first = net.send(SDM, LONG);
    net.is_asked(1).await;
    let (mut second, third) = (net.send(SDM, LONG), net.send(SDM, LONG));
    waits(&mut second).await;
    net.answers.add_permits(9);
    for request in [first, second, third] {
        assert_eq!(ended(request).await.expect("the other UDM").status, 200);
    }
    assert_eq!((net.asked(), net.hits.load(Ordering::SeqCst)), (1, 3));
    net.end().await;
}

#[tokio::test]
async fn a_search_that_is_dropped_goes_to_one_that_waits_for_it() {
    let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
    let net = Net::new(|_| Answer::Other).await;
    let first = net.send(SDM, LONG);
    net.is_asked(1).await;
    let (mut second, third) = (net.send(SDM, LONG), net.send(SDM, LONG));
    waits(&mut second).await;
    first.abort();
    net.is_asked(2).await;
    net.answers.add_permits(9);
    for request in [second, third] {
        assert_eq!(ended(request).await.expect("the other UDM").status, 200);
    }
    assert_eq!(net.asked(), 2);
    net.end().await;
}

#[tokio::test]
async fn a_request_waits_for_the_search_of_another_no_longer_than_its_own_time() {
    let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
    let net = Net::new(|_| Answer::Other).await;
    let first = net.send(SDM, LONG);
    net.is_asked(1).await;
    let second = net.send(SDM, Duration::from_millis(500));
    assert!(ended(second).await.is_err());
    assert_eq!(net.asked(), 1);
    net.answers.add_permits(9);
    assert!(ended(first).await.is_ok());
    net.end().await;
}

#[tokio::test]
async fn a_search_for_another_service_or_address_is_not_waited_for() {
    let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
    let net = Net::new(|_| Answer::Other).await;
    let first = net.send(UECM, LONG);
    net.is_asked(1).await;
    let of_another_service = net.send(SDM, LONG);
    net.is_asked(2).await;
    let down = dead_port();
    let third = udm("udm-3896-third", down.port(), "nudm-uecm");
    net.ctx.add_nf_instance(third).await;
    let at_another_address = net.send_to(down.port(), UECM, LONG);
    net.is_asked(3).await;
    net.answers.add_permits(9);
    for request in [first, of_another_service, at_another_address] {
        assert!(ended(request).await.is_ok());
    }
    net.ctx.clear_endpoint_failure("127.0.0.1", down.port());
    net.end().await;
}

#[tokio::test]
async fn the_nrf_is_asked_again_after_it_did_not_answer_but_not_after_it_named_none() {
    let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
    let net = Net::new(|n| match n {
        0 => Answer::Unreachable,
        _ => Answer::None,
    })
    .await;
    net.answers.add_permits(9);
    for asked in [1, 2, 2] {
        assert!(ended(net.send(SDM, LONG)).await.is_err());
        assert_eq!(net.asked(), asked);
    }
    net.end().await;
}

#[tokio::test]
async fn a_search_whose_answer_is_replaced_is_made_twice_at_most() {
    let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
    let net = Net::new(|n| match n {
        0 => Answer::ReplacedBy("nudm-uecm"),
        _ => Answer::Other,
    })
    .await;
    net.answers.add_permits(9);
    assert!(ended(net.send(SDM, LONG)).await.is_ok());
    assert_eq!(net.asked(), 2);
    net.end().await;

    let net = Net::new(|_| Answer::ReplacedBy("nudm-uecm")).await;
    net.answers.add_permits(9);
    for _ in 0..2 {
        assert!(ended(net.send(SDM, LONG)).await.is_err());
        assert_eq!(net.asked(), 2);
    }
    net.end().await;
}

/// Those that wait take the answer as it is, though the one it names failed a moment ago.
/// A later request asks again (#3704).
#[tokio::test]
async fn an_instance_that_failed_a_moment_ago_is_asked_for_once_by_all_that_wait() {
    let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
    let net = Net::new(|_| Answer::Other).await;
    net.ctx.note_endpoint_failure("127.0.0.1", net.other, true);
    let first = net.send(SDM, LONG);
    net.is_asked(1).await;
    let mut waiting: Vec<_> = (0..5).map(|_| net.send(SDM, LONG)).collect();
    for request in &mut waiting {
        waits(request).await;
    }
    net.answers.add_permits(9);
    for request in waiting.into_iter().chain([first]) {
        assert!(ended(request).await.is_ok());
    }
    assert_eq!(net.asked(), 1);
    net.ctx.note_endpoint_failure("127.0.0.1", net.other, true);
    assert!(ended(net.send(SDM, LONG)).await.is_ok());
    assert_eq!(net.asked(), 2);
    net.ctx.clear_endpoint_failure("127.0.0.1", net.other);
    net.end().await;
}
