//! The clients of the two hops of a forwarded message, kept with their connections
//! (#2960): to the peer SEPPs, and to the NFs of this PLMN.
//!
//! A client serves every message with the same settings. A new one replaces it when a
//! setting changes, or the content of one of its TLS files: a renewed certificate or a
//! longer revocation list then counts for the next message, not only for the next
//! connection. The messages under way end on the old connections.

use std::sync::{Arc, LazyLock, Mutex};
use std::time::SystemTime;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::client_cache::ClientCache;

/// The clients kept for each hop. The peers of N32-f name the target NFs, so these have
/// a limit of their own, and cannot push out the client of a peer SEPP.
const MAX_CLIENTS: usize = 256;

/// What tells one state of a file from another: changed at, and size.
type FileState = Option<(SystemTime, u64)>;

/// Everything that a client is made from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    /// The settings, and what the caller adds to them.
    settings: String,
    files: Vec<FileState>,
    /// The state of the revocation lists that this SEPP fetches.
    lists: u64,
}

impl Key {
    /// The key of a client with `config`, and with `rules` that are not in it.
    pub fn new(config: &SbiClientConfig, rules: &str) -> Self {
        // A CRL directory changes when a file in it is replaced by a rename, and its
        // files are looked at one by one for the other ways.
        let crls = config.revocation.path.iter().flat_map(|path| {
            let inside = std::fs::read_dir(path).into_iter().flatten();
            let mut inside: Vec<_> = inside.flatten().map(|entry| entry.path()).collect();
            inside.sort();
            std::iter::once(path.into()).chain(inside)
        });
        let tls = [&config.ca_cert, &config.client_cert, &config.client_key];
        let tls = tls.into_iter().flatten().map(std::path::PathBuf::from);
        Self {
            settings: format!("{config:?} {rules}"),
            files: tls.chain(crls).map(|path| state_of(&path)).collect(),
            lists: config
                .revocation
                .fetcher
                .as_ref()
                .map_or(0, |f| f.changes()),
        }
    }
}

/// Behind symbolic links, as Kubernetes changes a mounted secret by one of them.
fn state_of(path: &std::path::Path) -> FileState {
    let data = std::fs::metadata(path).ok()?;
    Some((data.modified().ok()?, data.len()))
}

/// The clients of one hop.
pub struct Pool(Mutex<ClientCache<Key>>);

/// To the peer SEPPs.
pub static PEERS: LazyLock<Pool> = LazyLock::new(Pool::new);
/// To the NFs of this PLMN.
pub static TARGETS: LazyLock<Pool> = LazyLock::new(Pool::new);

impl Pool {
    fn new() -> Self {
        Self(Mutex::new(ClientCache::new(MAX_CLIENTS)))
    }

    /// The client of `key`, else the one that `make` gives, which is kept.
    pub fn client(&self, key: Key, make: impl FnOnce() -> SbiClient) -> Arc<SbiClient> {
        let mut clients = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(client) = clients.get(&key) {
            return client;
        }
        // One with older files is not asked for again.
        clients.retain(|kept, _| kept.settings != key.settings);
        clients.insert(key, Arc::new(make()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(port: u16, file: Option<&std::path::Path>) -> SbiClientConfig {
        let mut config = SbiClientConfig::new("127.0.0.1", port);
        config.client_cert = file.map(|f| f.to_string_lossy().into_owned());
        config
    }

    fn client_of(pool: &Pool, config: &SbiClientConfig, rules: &str) -> Arc<SbiClient> {
        pool.client(Key::new(config, rules), || SbiClient::new(config.clone()))
    }

    #[test]
    fn a_client_serves_its_settings_until_one_changes() {
        let pool = Pool::new();
        let first = client_of(&pool, &config(1, None), "");
        assert!(Arc::ptr_eq(&first, &client_of(&pool, &config(1, None), "")));
        for other in [
            client_of(&pool, &config(2, None), ""),
            client_of(&pool, &config(1, None), "other rules"),
        ] {
            assert!(!Arc::ptr_eq(&first, &other));
        }
        let mut named = config(1, None);
        named.tls_server_name = Some("sepp.b.example".to_string());
        assert!(!Arc::ptr_eq(&first, &client_of(&pool, &named, "")));
        assert!(Arc::ptr_eq(&first, &client_of(&pool, &config(1, None), "")));
    }

    /// #3456: a list that this SEPP fetched may name the peer of an open connection.
    #[test]
    fn a_changed_fetched_list_replaces_the_client_3456() {
        let fetcher = nextgcore_sbi::crl_fetch::CrlFetcher::new(&["crl.b.example"]).unwrap();
        let mut with = config(1, None);
        with.revocation.fetcher = Some(fetcher.clone());
        let pool = Pool::new();
        let first = client_of(&pool, &with, "");
        assert!(Arc::ptr_eq(&first, &client_of(&pool, &with, "")));
        fetcher.count_change();
        assert!(!Arc::ptr_eq(&first, &client_of(&pool, &with, "")));
        assert_eq!(pool.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_changed_file_replaces_the_client() {
        let dir = std::env::temp_dir().join(format!("c-seppd-pool-{}", std::process::id()));
        let crls = dir.join("crls");
        std::fs::create_dir_all(&crls).unwrap();
        let cert = dir.join("client.crt");
        std::fs::write(&cert, "one").unwrap();
        let mut with = config(1, Some(&cert));
        with.revocation.path = Some(crls.to_string_lossy().into_owned());
        let pool = Pool::new();
        let mut last = client_of(&pool, &with, "");
        assert!(Arc::ptr_eq(&last, &client_of(&pool, &with, "")));
        let changes: [(&str, &dyn Fn()); 4] = [
            ("written", &|| std::fs::write(&cert, "three").unwrap()),
            ("a list more", &|| {
                std::fs::write(crls.join("a"), "a").unwrap()
            }),
            ("a longer list", &|| {
                std::fs::write(crls.join("a"), "ab").unwrap()
            }),
            ("gone", &|| std::fs::remove_file(&cert).unwrap()),
        ];
        for (change, make) in changes {
            make();
            let next = client_of(&pool, &with, "");
            assert!(!Arc::ptr_eq(&last, &next), "{change}");
            assert!(Arc::ptr_eq(&next, &client_of(&pool, &with, "")), "{change}");
            assert_eq!(
                pool.0.lock().unwrap().len(),
                1,
                "{change}: the old one stays"
            );
            last = next;
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_number_of_clients_is_bounded() {
        let pool = Pool::new();
        for port in 1..=1000 {
            client_of(&pool, &config(port, None), "");
        }
        assert_eq!(pool.0.lock().unwrap().len(), MAX_CLIENTS);
    }
}
