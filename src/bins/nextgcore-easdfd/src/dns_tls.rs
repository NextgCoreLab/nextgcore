//! DNS over TLS (RFC 7858), which TS 33.501 §T.3 wants between the UE and the EASDF (#3054).
//!
//! The UE checks the name in the certificate against the one that it was configured with.
//! The connections are those of [`crate::dns_tcp`], with its limits, and queries get the
//! same answers. UEs have no certificate towards the EASDF, so none is asked for.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::dns_tcp::{accept_loop, serve_connection, IDLE_TIMEOUT};
use crate::dns_udp::DnsUdpConfig;

/// The port of DNS over TLS (RFC 7858 §3.1).
pub const DEFAULT_PORT: u16 = 853;

/// The TLS side of the listener, with the certificate chain and the key of these PEM files.
pub fn acceptor(cert: &str, key: &str) -> Result<TlsAcceptor, String> {
    use nextgcore_sbi::tls;
    let config = tls::load_certs(cert)
        .and_then(|certs| tls::build_server_config(certs, tls::load_private_key(key)?))
        .map_err(|e| e.to_string())?;
    let mut config = config;
    // RFC 7858 §8.1 registers this protocol name. A client may send none.
    config.alpn_protocols = vec![b"dot".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Bind `config.bind` and serve DNS over TLS there until the task is dropped.
pub async fn spawn(
    config: DnsUdpConfig,
    acceptor: TlsAcceptor,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(config.bind).await?;
    let local = listener.local_addr()?;
    log::info!("EASDF DNS listener bound on {local}, TLS");
    let config = Arc::new(config);
    let handle = tokio::spawn(accept_loop(
        listener,
        config.clone(),
        move |stream, from| {
            let (acceptor, config) = (acceptor.clone(), config.clone());
            async move {
                let mut stream = timeout(IDLE_TIMEOUT, acceptor.accept(stream)).await??;
                let served = serve_connection(&mut stream, from, &config, IDLE_TIMEOUT).await;
                // Tell the client that nothing was cut off (RFC 7858 §3.4).
                let _ = timeout(IDLE_TIMEOUT, stream.shutdown()).await;
                served
            }
        },
    ));
    Ok((local, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{easdf_context_final, lock_globals, DnsMissBehavior};
    use crate::dns_tcp::tests::{ask, config, install, query};
    use crate::dns_wire::parse_message;
    use tokio::net::TcpStream;
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::{client::TlsStream, TlsConnector};

    const NAME: &str = "easdf.example.com";

    /// A listener with a certificate for [`NAME`], and what a UE trusts for it.
    async fn listener(
        config: DnsUdpConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>, TlsConnector) {
        let made = rcgen::generate_simple_self_signed(vec![NAME.to_string()]).unwrap();
        let file = |kind: &str| {
            let name = format!("easdf-dot-{}-{kind}.pem", uuid::Uuid::new_v4());
            std::env::temp_dir().join(name).display().to_string()
        };
        let (cert, key) = (file("cert"), file("key"));
        std::fs::write(&cert, made.cert.pem()).unwrap();
        std::fs::write(&key, made.key_pair.serialize_pem()).unwrap();
        let acceptor = acceptor(&cert, &key);
        for path in [&cert, &key] {
            std::fs::remove_file(path).unwrap();
        }
        let (server, handle) = spawn(config, acceptor.unwrap()).await.unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(made.cert.der().clone()).unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (server, handle, TlsConnector::from(Arc::new(client)))
    }

    async fn connect(
        server: SocketAddr,
        connector: &TlsConnector,
        name: &str,
    ) -> io::Result<TlsStream<TcpStream>> {
        let stream = TcpStream::connect(server).await?;
        let name = ServerName::try_from(name.to_string()).unwrap();
        connector.connect(name, stream).await
    }

    /// #3054: a UE that checks the name of the EASDF gets the answers over TLS, one after
    /// another on a connection. One that expects another name does not connect, and a query
    /// that is not protected gets no answer on this port.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn queries_are_answered_over_tls_3054() {
        let _g = lock_globals();
        install(vec!["10.60.0.1".into()], DnsMissBehavior::NxDomain);
        let (server, handle, connector) = listener(config()).await;

        let mut stream = connect(server, &connector, NAME).await.unwrap();
        for id in [2, 3] {
            let reply = ask(&mut stream, &query(id, "app.edge.example.com")).await;
            let reply = parse_message(&reply.unwrap()).unwrap();
            assert_eq!((reply.id, reply.answers.len()), (id, 1));
        }
        assert!(connect(server, &connector, "other.example.com")
            .await
            .is_err());
        let mut plain = TcpStream::connect(server).await.unwrap();
        let reply = ask(&mut plain, &query(4, "app.edge.example.com")).await;
        assert!(reply.map_or(true, |r| parse_message(&r).is_err()));

        handle.abort();
        easdf_context_final();
    }

    /// #3054: a connection counts from before its handshake, so that those which never
    /// finish one cannot be opened without limit.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_connection_without_a_handshake_counts_3054() {
        let _g = lock_globals();
        install(vec!["10.60.0.1".into()], DnsMissBehavior::NxDomain);
        let (server, handle, connector) = listener(config()).await;
        let mut silent = Vec::new();
        for _ in 0..2 {
            silent.push(TcpStream::connect(server).await.unwrap());
        }
        assert!(connect(server, &connector, NAME).await.is_err());
        silent.clear();
        timeout(std::time::Duration::from_secs(5), async {
            while connect(server, &connector, NAME).await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the ended connections make room");
        handle.abort();
        easdf_context_final();
    }

    #[test]
    fn a_certificate_that_cannot_be_read_is_an_error_3054() {
        assert!(acceptor("/nonexistent/easdf.crt", "/nonexistent/easdf.key").is_err());
    }
}
