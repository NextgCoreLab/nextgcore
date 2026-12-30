//! The TLS material a listener serves, read again when its files change (#2929).
//!
//! A certificate is renewed on disk while the NF runs (TS 33.310 §10.3). The
//! listener looks at its files at an interval and uses changed ones for the
//! connections that come after; the open ones go on.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use rustls::ServerConfig;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::error::SbiResult;
use crate::server::SbiServerConfig;

/// Seconds between two looks at the TLS files of a listener; 0 is never.
pub const TLS_RELOAD_INTERVAL_ENV: &str = "NEXTGCORE_SBI_TLS_RELOAD_SECS";

const DEFAULT_RELOAD_INTERVAL: Duration = Duration::from_secs(60);

/// The interval of [`TLS_RELOAD_INTERVAL_ENV`]; `None` is never.
pub(crate) fn reload_interval_from_env() -> Option<Duration> {
    let interval = crate::conn_limits::env_secs(TLS_RELOAD_INTERVAL_ENV, DEFAULT_RELOAD_INTERVAL);
    (!interval.is_zero()).then_some(interval)
}

/// What the files of a listener held: one entry per file, `None` for one that
/// cannot be read.
#[derive(PartialEq, Eq)]
struct Contents(Vec<Option<Vec<u8>>>);

impl Contents {
    fn read(config: &SbiServerConfig) -> Self {
        Self(
            config
                .tls_files()
                .iter()
                .map(|path| std::fs::read(path).ok())
                .collect(),
        )
    }
}

/// The TLS configuration a listener uses for the next connection.
pub(crate) struct ServedTls {
    config: SbiServerConfig,
    /// The listener, as the metric and the log name it.
    listener: String,
    current: RwLock<Arc<ServerConfig>>,
}

/// The TLS files of a listener that does not have its port yet: whatever is wrong
/// with them is found before a client can connect (#3876).
pub(crate) struct LoadedTls {
    config: SbiServerConfig,
    tls: Arc<ServerConfig>,
    not_after: Option<u64>,
    seen: Contents,
}

impl LoadedTls {
    /// Read the files of `config`.
    pub(crate) fn read(config: &SbiServerConfig) -> SbiResult<Self> {
        // Read before the configuration is built: a file that changes between the
        // two then differs at the next look.
        let seen = Contents::read(config);
        let (tls, not_after) = config.build_tls_config(false)?;
        Ok(Self {
            config: config.clone(),
            tls,
            not_after,
            seen,
        })
    }

    /// Serve them on `listener`, and look at the files again until `stopped`
    /// changes or its sender is gone.
    pub(crate) fn serve(self, listener: &str, stopped: watch::Receiver<bool>) -> Arc<ServedTls> {
        let served = Arc::new(ServedTls {
            config: self.config,
            listener: listener.to_string(),
            current: RwLock::new(self.tls),
        });
        served.publish(self.not_after);
        tokio::spawn(served.clone().watch(self.seen, stopped));
        served
    }
}

impl ServedTls {
    /// The acceptor for a connection that arrives now.
    pub(crate) fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(
            self.current
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }

    fn publish(&self, not_after: Option<u64>) {
        match not_after {
            Some(t) => nextgcore_metrics::nf::set_sbi_certificate_not_after(&self.listener, t),
            None => nextgcore_metrics::nf::clear_sbi_certificate_not_after(&self.listener),
        }
    }

    async fn watch(self: Arc<Self>, mut seen: Contents, mut stopped: watch::Receiver<bool>) {
        loop {
            let next = async {
                match self.config.tls_reload_interval {
                    Some(interval) => tokio::time::sleep(interval).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = next => {}
                _ = stopped.changed() => break,
            }
            let this = self.clone();
            // Off the runtime: the files may be on a network volume.
            let look = tokio::task::spawn_blocking(move || this.look(seen)).await;
            match look {
                Ok(now) => seen = now,
                Err(e) => {
                    log::error!("SBI server on {}: TLS files not read: {e}", self.listener);
                    break;
                }
            }
        }
        nextgcore_metrics::nf::clear_sbi_certificate_not_after(&self.listener);
    }

    /// Use the files if they are not what was `seen`, and return what they hold.
    /// Files that make no working configuration change nothing; they are tried
    /// again when they change again.
    fn look(&self, seen: Contents) -> Contents {
        let now = Contents::read(&self.config);
        if now == seen {
            return seen;
        }
        match self.config.build_tls_config(true) {
            Ok((tls, not_after)) => {
                *self.current.write().unwrap_or_else(PoisonError::into_inner) = tls;
                self.publish(not_after);
                log::info!(
                    "SBI server on {}: changed TLS files are used for new connections",
                    self.listener
                );
            }
            Err(e) => log::error!(
                "SBI server on {}: changed TLS files are not used, the previous ones stay: {e}",
                self.listener
            ),
        }
        now
    }
}
