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

/// A key name that somebody made up does not keep a new key of the NRF waiting for long (#3963).
#[tokio::test]
async fn a_new_key_right_after_a_made_up_name_is_known_soon_3963() {
    let nrf = KeyNrf::start(Some(jwks_for(&key(7), "k1"))).await;
    let cache = JwksCache::new(&nrf.uri);
    cache.seed(jwks_for(&key(7), "k1")).await;
    let made_up = cache.authorize(Some(&bearer(9, "made-up"))).await;
    assert!(made_up.is_err() && nrf.asked() == 1, "{made_up:?}");

    nrf.set(Some(jwks_for(&key(9), "k2")));
    let (since, token) = (Instant::now(), bearer(9, "k2"));
    while cache.authorize(Some(&token)).await.is_err() {
        assert!(since.elapsed() < Duration::from_secs(4), "still refused");
        // Others go on with names of their own.
        let _ = cache.authorize(Some(&bearer(9, "made-up-too"))).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(nrf.asked(), 2);
}

/// The NRF starts again with another key. A producer that kept running takes the first new token,
/// and a consumer that still holds an old one gets its answer with a new one (#3963).
#[tokio::test]
async fn a_restarted_nrf_costs_no_request_3963() {
    use crate::client::SbiClient;
    use crate::test_support::oauth2::oauth2_client_for;
    use crate::types::NfType;

    // The key of the NRF, and how many tokens it has given.
    let seed = Arc::new(std::sync::atomic::AtomicU8::new(7));
    let given = Arc::new(AtomicUsize::new(0));
    let (now, count) = (seed.clone(), given.clone());
    let (_nrf, nrf) = crate::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
        let n = now.load(Ordering::SeqCst);
        let kid = format!("k{n}");
        let answer = if req.header.uri.contains("token") {
            count.fetch_add(1, Ordering::SeqCst);
            let token = es256_access_token(&key(n), &kid, "UDM", "nudm-sdm");
            serde_json::json!({ "access_token": token, "token_type": "Bearer", "expires_in": 3600 })
        } else {
            jwks_for(&key(n), &kid)
        };
        async move {
            SbiResponse::with_status(200)
                .with_json_body(&answer)
                .expect("JSON")
        }
    })
    .await;

    let (listener, udm) = crate::test_support::bound_listener().into_parts();
    let mut config =
        crate::server::SbiServerConfig::new(udm).with_expected_audience_nf_type(NfType::Udm);
    config.require_oauth2 = true;
    config.oauth2_jwks_uri = Some(format!("http://{nrf}/jwks"));
    let producer = SbiServer::on_listener(config, listener);
    producer
        .start(|_req: SbiRequest| async { SbiResponse::with_status(200) })
        .await
        .expect("the producer starts");

    let consumer = || {
        SbiClient::with_host_port("127.0.0.1", udm.port())
            .with_oauth2(oauth2_client_for(nrf.port(), NfType::Amf), NfType::Udm)
    };
    let ask = |client: SbiClient| async move {
        let request = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
        client.send_request(request).await.expect("sent").status
    };
    let (first, second) = (consumer(), consumer());
    assert_eq!(
        (ask(first.clone()).await, given.load(Ordering::SeqCst)),
        (200, 1)
    );
    seed.store(9, Ordering::SeqCst);
    assert_eq!((ask(second).await, given.load(Ordering::SeqCst)), (200, 2));
    assert_eq!((ask(first).await, given.load(Ordering::SeqCst)), (200, 3));
    producer.stop().await.expect("stopped");
}

/// The name of the certificate of the NF's own NRF is for its host and port (#3955).
#[test]
fn the_nrf_is_its_host_and_its_port_3955() {
    let at = |uri: &str| dial_target(uri).expect("an address");
    let own = Some("https://NRF.example:7777");
    assert!(is_at(own, &at("https://nrf.example:7777/oauth2/token")));
    assert!(!is_at(own, &at("https://nrf.example:7778/oauth2/token")));
    assert!(!is_at(own, &at("https://nrf-2.example:7777/oauth2/token")));
    assert!(!is_at(None, &at("https://nrf.example:7777/oauth2/token")));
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
