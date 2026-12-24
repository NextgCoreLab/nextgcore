//! [`JwksCache`] while the NRF is away, slow or asked for keys it does not have
//! (#2914, #2915).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use super::*;
use crate::message::{SbiRequest, SbiResponse};
use crate::server::SbiServer;
use crate::test_support::oauth2::{es256_access_token, jwks_for};

/// An NRF whose key set can be changed; with `None` it answers 500.
struct KeyNrf {
    keys: Arc<Mutex<Option<serde_json::Value>>>,
    asked: Arc<AtomicUsize>,
    uri: String,
    _server: SbiServer,
}

impl KeyNrf {
    async fn start(keys: Option<serde_json::Value>) -> Self {
        let keys = Arc::new(Mutex::new(keys));
        let asked = Arc::new(AtomicUsize::new(0));
        let (held, count) = (keys.clone(), asked.clone());
        let (server, addr) =
            crate::test_support::sbi_server_on_free_port(move |_req: SbiRequest| {
                count.fetch_add(1, Ordering::SeqCst);
                let keys = held.lock().unwrap().clone();
                async move {
                    match keys {
                        Some(keys) => SbiResponse::with_status(200)
                            .with_json_body(&keys)
                            .expect("JSON"),
                        None => SbiResponse::with_status(500),
                    }
                }
            })
            .await;
        Self {
            keys,
            asked,
            uri: format!("http://{addr}/jwks?secret=in-the-query"),
            _server: server,
        }
    }

    fn set(&self, keys: Option<serde_json::Value>) {
        *self.keys.lock().unwrap() = keys;
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

fn key(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).expect("key")
}

fn bearer(seed: u8, kid: &str) -> String {
    let token = es256_access_token(&key(seed), kid, "UDM", "nudm-sdm");
    format!("Bearer {token}")
}

const TTL: Duration = Duration::from_millis(200);

/// While the NRF cannot give the keys, the ones held go on being used, but not
/// past the maximum age.
#[tokio::test]
async fn an_nrf_outage_does_not_refuse_valid_tokens() {
    assert!(
        nextgcore_core::test_log::init(),
        "premise: the capture logger"
    );
    let nrf = KeyNrf::start(Some(jwks_for(&key(7), "k1"))).await;
    let cache = JwksCache::new(&nrf.uri)
        .with_ttl(TTL)
        .with_max_age(Duration::from_secs(4));
    let token = bearer(7, "k1");
    cache.authorize(Some(&token)).await.expect("NRF is there");

    let origin = nrf.uri.split("/jwks").next().unwrap().to_string();
    let watch = nextgcore_core::test_log::watch(origin);
    nrf.set(None);
    tokio::time::sleep(TTL * 2).await;
    for _ in 0..5 {
        cache.authorize(Some(&token)).await.expect("the keys held");
    }
    assert_eq!(nrf.asked(), 2, "no fetch per request while it fails");
    let logged = watch.records();
    let warned: Vec<_> = logged.iter().filter(|r| r.starts_with("WARN")).collect();
    assert_eq!(warned.len(), 1, "{logged:?}");
    assert!(warned[0].contains("answered 500"), "{warned:?}");
    assert!(
        logged.iter().all(|r| !r.contains("in-the-query")),
        "{logged:?}"
    );

    tokio::time::sleep(Duration::from_secs(4)).await;
    let refused = cache.authorize(Some(&token)).await.unwrap_err();
    assert!(
        matches!(refused, SbiError::ServiceUnavailable(_)),
        "{refused}"
    );
    assert!(!refused.to_string().contains("in-the-query"), "{refused}");

    nrf.set(Some(jwks_for(&key(7), "k1")));
    let back = crate::test_support::poll_until(
        Duration::from_secs(20),
        Duration::from_millis(100),
        || async { cache.authorize(Some(&token)).await.ok() },
    );
    assert!(back.await.is_some(), "served again after the outage");
}

/// A maximum age below the TTL switches the use of old keys off.
#[tokio::test]
async fn a_short_maximum_age_keeps_no_old_keys() {
    let nrf = KeyNrf::start(Some(jwks_for(&key(7), "k1"))).await;
    let cache = JwksCache::new(&nrf.uri)
        .with_ttl(TTL)
        .with_max_age(Duration::ZERO);
    let token = bearer(7, "k1");
    cache.authorize(Some(&token)).await.expect("NRF is there");
    nrf.set(None);
    tokio::time::sleep(TTL * 2).await;
    let refused = cache.authorize(Some(&token)).await.unwrap_err();
    assert!(
        matches!(refused, SbiError::ServiceUnavailable(_)),
        "{refused}"
    );
}

/// A key the NRF has withdrawn goes with the first fetch that succeeds.
#[tokio::test]
async fn a_withdrawn_key_goes_with_the_next_fetch() {
    let nrf = KeyNrf::start(Some(jwks_for(&key(7), "k1"))).await;
    let cache = JwksCache::new(&nrf.uri).with_ttl(TTL);
    let token = bearer(7, "k1");
    cache.authorize(Some(&token)).await.expect("not withdrawn");
    nrf.set(Some(jwks_for(&key(9), "k2")));
    tokio::time::sleep(TTL * 2).await;
    let refused = cache.authorize(Some(&token)).await.unwrap_err();
    assert!(
        matches!(refused, SbiError::AuthorizationFailed(_)),
        "{refused}"
    );
    cache.authorize(Some(&bearer(9, "k2"))).await.expect("k2");
}

/// Requests that need the keys at the same time share one fetch, and one whose
/// caller goes away still ends for the others.
#[tokio::test]
async fn requests_share_one_fetch() {
    let nrf = KeyNrf::start(Some(jwks_for(&key(7), "k1"))).await;
    let cache = JwksCache::new(&nrf.uri);
    let token = bearer(7, "k1");
    {
        // Polled once, then dropped.
        let mut gone = std::pin::pin!(cache.authorize(Some(&token)));
        let first = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(gone.as_mut(), cx))
        })
        .await;
        assert!(first.is_pending(), "premise: it waits for the fetch");
    }
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let (cache, token) = (cache.clone(), token.clone());
        all.spawn(async move { cache.authorize(Some(&token)).await });
    }
    while let Some(claims) = all.join_next().await {
        claims.expect("task").expect("authorized");
    }
    assert_eq!(nrf.asked(), 1);
}

/// Shortly before the TTL ends the next fetch runs behind the request, which an
/// NRF that is slow to answer therefore does not hold up.
#[tokio::test]
async fn the_next_fetch_runs_behind_the_request() {
    let (addr, asked) = crate::test_support::stalling_peer(200, b"{").await;
    let cache = JwksCache::new(format!("http://{addr}/jwks")).with_ttl(Duration::from_secs(5));
    cache.seed(jwks_for(&key(7), "k1")).await;
    let token = bearer(7, "k1");
    cache.authorize(Some(&token)).await.expect("fresh keys");
    assert_eq!(asked.load(Ordering::SeqCst), 0, "no fetch for fresh keys");

    tokio::time::sleep(Duration::from_millis(4100)).await;
    let started = Instant::now();
    cache.authorize(Some(&token)).await.expect("the keys held");
    let took = started.elapsed();
    assert!(took < Duration::from_millis(700), "held up for {took:?}");
    let fetched = crate::test_support::poll_until(
        Duration::from_secs(20),
        Duration::from_millis(10),
        || async { (asked.load(Ordering::SeqCst) == 1).then_some(()) },
    );
    assert!(fetched.await.is_some(), "the fetch has started");
}

#[test]
fn the_wait_after_a_failed_fetch_doubles_to_a_limit() {
    let waits = |usable| -> Vec<u64> {
        let wait = |n| jwks_retry_wait(n, usable).as_secs();
        [1, 2, 3, 4, 5, 6, 7, 100].map(wait).to_vec()
    };
    assert_eq!(waits(true), [1, 2, 4, 8, 16, 30, 30, 30]);
    assert_eq!(waits(false), [1, 2, 4, 5, 5, 5, 5, 5]);
}

/// Tokens that name keys nobody has do not make this NF ask the NRF once each.
#[tokio::test]
async fn unknown_key_names_do_not_each_ask_the_nrf() {
    let nrf = KeyNrf::start(Some(jwks_for(&key(7), "k1"))).await;
    let mut cache = JwksCache::new(&nrf.uri);
    let known = bearer(7, "k1");
    cache.authorize(Some(&known)).await.expect("known");
    for i in 0..20 {
        let refused = cache
            .authorize(Some(&bearer(9, &format!("made-up-{i}"))))
            .await;
        let refused = refused.unwrap_err();
        assert!(
            matches!(refused, SbiError::AuthorizationFailed(_)),
            "{refused}"
        );
    }
    assert_eq!(nrf.asked(), 2, "one fetch for all of them");

    // A new key is found as soon as the interval is over.
    nrf.set(Some(jwks_for(&key(9), "k2")));
    cache.unknown_kid_interval = Duration::ZERO;
    cache.authorize(Some(&bearer(9, "k2"))).await.expect("k2");
    assert_eq!(nrf.asked(), 3);
}

/// While the NRF cannot be asked, a token with an unknown key name may be good:
/// it is not called invalid, and the NRF is not asked for each one.
#[tokio::test]
async fn an_unknown_key_name_during_an_outage_is_not_an_invalid_token() {
    let nrf = KeyNrf::start(None).await;
    let cache = JwksCache::new(&nrf.uri);
    cache.seed(jwks_for(&key(7), "k1")).await;
    for _ in 0..5 {
        let refused = cache.authorize(Some(&bearer(9, "k2"))).await.unwrap_err();
        assert!(
            matches!(refused, SbiError::ServiceUnavailable(_)),
            "{refused}"
        );
    }
    assert_eq!(nrf.asked(), 1);
    cache.authorize(Some(&bearer(7, "k1"))).await.expect("k1");
}
