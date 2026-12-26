//! One SBI client per PCF, NSACF and NRF, kept across requests (#3266).
//!
//! The connections belong to the client, so a client made for one request opens a
//! connection for it and closes it again. TS 29.500 §5.2.6 has RFC 9113 for the
//! connections between NFs, and its §9.1 wants them kept: "HTTP/2 connections are
//! persistent". A client that is kept dials again by itself when its peer went away
//! and came back.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::types::{NfType, UriScheme};

/// The most clients kept. Past it, the one used longest ago makes room: peers get new
/// addresses (pod restarts), so a long-running SMF sees more of them than it has.
pub(crate) const MAX: usize = 64;

/// The connect and request timeouts of these requests. A session waits for them.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

/// The peer, its NF type and whose token its requests carry. That last one is fixed in
/// production (one OAuth2 client per process); in tests it keeps the clients of a
/// `TEST_OAUTH2_CLIENT` scope apart.
type Key = (Option<NfType>, UriScheme, String, u16, usize);

#[derive(Default)]
struct Kept {
    uses: u64,
    clients: HashMap<Key, (u64, Arc<SbiClient>)>,
}

static KEPT: LazyLock<Mutex<Kept>> = LazyLock::new(Mutex::default);

impl Kept {
    fn get_or_insert(&mut self, key: Key, make: impl FnOnce() -> SbiClient) -> Arc<SbiClient> {
        self.uses += 1;
        let now = self.uses;
        if let Some((used, client)) = self.clients.get_mut(&key) {
            *used = now;
            return Arc::clone(client);
        }
        if self.clients.len() >= MAX {
            let oldest = self
                .clients
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                // Whoever still holds it finishes its request on it.
                self.clients.remove(&oldest);
            }
        }
        let client = Arc::new(make());
        self.clients.insert(key, (now, Arc::clone(&client)));
        client
    }
}

/// The client for requests to the `target` NF at `config`'s peer, with an access token
/// when OAuth2 is on. `None` for the NRF's discovery, which this SMF asks without one.
pub(crate) fn kept_client(config: SbiClientConfig, target: Option<NfType>) -> Arc<SbiClient> {
    let config = config
        .with_connect_timeout(CONNECT_TIMEOUT)
        .with_request_timeout(REQUEST_TIMEOUT);
    let token_of = target
        .and_then(|_| crate::oauth2_client())
        .map_or(0, |oauth2| Arc::as_ptr(&oauth2) as usize);
    let key = (
        target,
        config.scheme,
        config.host.clone(),
        config.port,
        token_of,
    );
    KEPT.lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert(key, || match target {
            // #2728: `sm_policy_association::send` follows the PCF's redirects.
            Some(NfType::Pcf) => {
                crate::attach_oauth2(SbiClient::new(config), NfType::Pcf).without_redirects()
            }
            Some(target) => crate::attach_oauth2(SbiClient::new(config), target),
            None => SbiClient::new(config),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16) -> Key {
        (
            Some(NfType::Pcf),
            UriScheme::Http,
            "127.0.0.1".into(),
            port,
            0,
        )
    }

    /// The number of clients is bounded, and the one used longest ago makes room.
    #[test]
    fn the_client_used_longest_ago_makes_room_3266() {
        let mut kept = Kept::default();
        let mut get = |port: u16| {
            let client = kept.get_or_insert(key(port), || {
                SbiClient::new(SbiClientConfig::new("127.0.0.1", port))
            });
            (client, kept.clients.len())
        };
        let max = MAX as u16;
        let first = get(1).0;
        for port in 2..=max {
            get(port);
        }
        assert!(Arc::ptr_eq(&first, &get(1).0), "used again");
        let (added, len) = get(max + 1);
        assert_eq!(len, MAX);
        assert!(Arc::ptr_eq(&added, &get(max + 1).0), "the new one is kept");
        assert!(Arc::ptr_eq(&first, &get(1).0), "1 stayed");
        assert!(!kept.clients.contains_key(&key(2)), "2 made room");
    }

    /// The same peer gives the same client; another NF type at that address does not
    /// share it, because its token is for another type. The timeouts are these
    /// requests' own, whatever the configuration came with.
    #[test]
    fn one_client_per_peer_and_nf_type_3266() {
        let of = |target| kept_client(SbiClientConfig::new("peer-3266.example", 7777), target);
        let pcf = of(Some(NfType::Pcf));
        assert!(Arc::ptr_eq(&pcf, &of(Some(NfType::Pcf))));
        assert!(!Arc::ptr_eq(&pcf, &of(Some(NfType::Nsacf))));
        assert!(!Arc::ptr_eq(&pcf, &of(None)));
        assert_eq!(pcf.config().connect_timeout, Duration::from_secs(2));
        assert_eq!(pcf.config().request_timeout, Duration::from_secs(3));
    }
}
