//! DNS over TCP (RFC 1035 §4.2.2, RFC 7766), for the answers that do not fit into a
//! datagram (#3055).
//!
//! A connection serves one query after another. It ends when the client closes it, when no
//! complete query comes within [`IDLE_TIMEOUT`], and at a message that is no query.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::dns_limits::receive_pause;
use crate::dns_udp::{answer_query, DnsUdpConfig, RECV_BUF};
use crate::dns_wire::Transport;
use crate::metrics;

/// Defaults of `easdf.dns.max_tcp_connections` and `.max_tcp_connections_per_source`.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
pub const DEFAULT_MAX_CONNECTIONS_PER_SOURCE: usize = 8;

/// How long a client may take for a complete query, and to take an answer.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// `message` with its length in front.
pub fn framed(message: &[u8]) -> io::Result<Vec<u8>> {
    let len = u16::try_from(message.len()).map_err(io::Error::other)?;
    let mut out = Vec::with_capacity(message.len() + 2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(message);
    Ok(out)
}

pub async fn serve(listener: TcpListener, config: Arc<DnsUdpConfig>) {
    accept_loop(listener, config.clone(), move |stream, from| {
        let config = config.clone();
        async move { serve_connection(stream, from, &config, IDLE_TIMEOUT).await }
    })
    .await
}

/// Give each connection within the limits to `connection`, on a task of its own.
pub async fn accept_loop<F, Fut>(listener: TcpListener, config: Arc<DnsUdpConfig>, connection: F)
where
    F: Fn(TcpStream, SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<()>> + Send + 'static,
{
    let mut failures = 0u32;
    loop {
        let (stream, from) = match listener.accept().await {
            Ok(accepted) => {
                failures = 0;
                accepted
            }
            Err(e) => {
                failures = failures.saturating_add(1);
                log::warn!("EASDF DNS/TCP accept failed: {e}");
                tokio::time::sleep(receive_pause(failures)).await;
                continue;
            }
        };
        let Ok(place) = config.connections.admit(from.ip()) else {
            metrics::REFUSED_QUERIES.inc(&["connection_limit"]);
            continue;
        };
        let served = connection(stream, from);
        tokio::spawn(async move {
            let _place = place;
            if let Err(e) = served.await {
                log::debug!("EASDF DNS/TCP connection ended: {e}");
            }
        });
    }
}

/// Answer the queries on `stream` until it ends.
pub async fn serve_connection<S>(
    mut stream: S,
    from: SocketAddr,
    config: &DnsUdpConfig,
    idle: Duration,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let query = timeout(idle, read_query(&mut stream)).await??;
        // #3047: the limits on queries hold for both transports together.
        let _permit = match config.limits.admit(from.ip()) {
            Ok(permit) => permit,
            Err(reason) => {
                metrics::REFUSED_QUERIES.inc(&[reason]);
                return Ok(());
            }
        };
        let Some(reply) = answer_query(&query, from, config, Transport::Tcp).await else {
            return Ok(());
        };
        timeout(idle, stream.write_all(&framed(&reply)?)).await??;
    }
}

async fn read_query<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let len = usize::from(stream.read_u16().await?);
    if len > RECV_BUF {
        return Err(io::Error::other("the query is too long"));
    }
    let mut query = vec![0u8; len];
    stream.read_exact(&mut query).await?;
    Ok(query)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::context::{
        easdf_context_final, easdf_context_init, easdf_self, lock_globals, DnsMissBehavior,
        EasMapEntry,
    };
    use crate::data_network::DataNetwork;
    use crate::dns_limits::{QueryLimits, SourcePolicy};
    use crate::dns_wire::{parse_message, qtype, rcode, HEADER_LEN};
    use tokio::net::UdpSocket;

    pub fn config() -> DnsUdpConfig {
        DnsUdpConfig {
            bind: ([127, 0, 0, 1], 0).into(),
            network: DataNetwork::default(),
            sources: SourcePolicy {
                open: true,
                ..Default::default()
            },
            limits: QueryLimits::new(64, 64, 64),
            connections: QueryLimits::new(8, 2, 0),
        }
    }

    pub fn install(addresses: Vec<String>, miss: DnsMissBehavior) {
        easdf_context_final();
        easdf_context_init(8);
        let entry = EasMapEntry {
            fqdn: "*.edge.example.com".into(),
            addresses,
        };
        let ctx = easdf_self();
        ctx.write().unwrap().set_dns_config(vec![entry], miss);
    }

    pub fn query(id: u16, name: &str) -> Vec<u8> {
        let mut out = id.to_be_bytes().to_vec();
        out.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&[0, qtype::A as u8, 0, 1]);
        out
    }

    pub async fn ask<S>(stream: &mut S, query: &[u8]) -> io::Result<Vec<u8>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        stream.write_all(&framed(query)?).await?;
        read_query(stream).await
    }

    /// #3055: an answer too long for a datagram has the TC bit over UDP, and is complete over
    /// TCP on the same address and port. A connection serves several queries.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_truncated_answer_is_complete_over_tcp_3055() {
        let _g = lock_globals();
        let addresses = (1..=60).map(|i| format!("10.60.0.{i}")).collect();
        install(addresses, DnsMissBehavior::NxDomain);
        let (server, handle) = crate::dns_udp::spawn(config()).await.expect("spawn");

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(&query(1, "app.edge.example.com"), server)
            .await
            .unwrap();
        let mut buf = vec![0u8; 1500];
        let (len, _) = udp.recv_from(&mut buf).await.unwrap();
        let short = parse_message(&buf[..len]).unwrap();
        assert!(short.flags.truncated && short.answers.len() < 60);

        let mut stream = TcpStream::connect(server).await.unwrap();
        for id in [2, 3] {
            let reply = ask(&mut stream, &query(id, "app.edge.example.com")).await;
            let reply = parse_message(&reply.unwrap()).unwrap();
            assert_eq!((reply.id, reply.answers.len()), (id, 60));
            assert!(!reply.flags.truncated);
        }
        let miss = ask(&mut stream, &query(4, "www.example.net")).await;
        let miss = parse_message(&miss.unwrap()).unwrap();
        assert_eq!(miss.flags.rcode, rcode::NX_DOMAIN);

        handle.abort();
        easdf_context_final();
    }

    /// #3055: a query over TCP is forwarded over TCP, and the long answer comes back as the
    /// upstream sent it.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_query_over_tcp_is_forwarded_over_tcp_3055() {
        let _g = lock_globals();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap().to_string();
        install(Vec::new(), DnsMissBehavior::Forward(address));
        // Records of a type that the codec does not know, 20000 bytes of them.
        let long = |query: &[u8]| {
            let mut reply = query.to_vec();
            reply[2] |= 0x80;
            reply[7] = 100;
            for _ in 0..100 {
                reply.extend_from_slice(&[0xc0, HEADER_LEN as u8, 0, 16, 0, 1, 0, 0, 0, 5, 0, 200]);
                reply.extend_from_slice(&[b'x'; 200]);
            }
            reply
        };
        tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let query = read_query(&mut stream).await.unwrap();
            let mut other = long(&query);
            other[0] ^= 0xff;
            for reply in [other, long(&query)] {
                stream.write_all(&framed(&reply).unwrap()).await.unwrap();
            }
        });
        let (server, handle) = crate::dns_udp::spawn(config()).await.expect("spawn");
        let mut stream = TcpStream::connect(server).await.unwrap();
        let sent = query(7, "www.example.net");
        stream.write_all(&framed(&sent).unwrap()).await.unwrap();
        let len = stream.read_u16().await.unwrap();
        let mut reply = vec![0u8; len.into()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, long(&sent));

        handle.abort();
        easdf_context_final();
    }

    /// #3055: a source gets only its number of connections, and one that ends makes room.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn connections_of_one_source_are_limited_3055() {
        let _g = lock_globals();
        install(vec!["10.60.0.1".into()], DnsMissBehavior::NxDomain);
        let (server, handle) = crate::dns_udp::spawn(config()).await.expect("spawn");
        let sent = query(9, "app.edge.example.com");
        let mut open = Vec::new();
        for _ in 0..2 {
            let mut stream = TcpStream::connect(server).await.unwrap();
            ask(&mut stream, &sent).await.expect("within the limit");
            open.push(stream);
        }
        let mut third = TcpStream::connect(server).await.unwrap();
        assert!(ask(&mut third, &sent).await.is_err());

        open.pop();
        timeout(Duration::from_secs(5), async {
            loop {
                let mut stream = TcpStream::connect(server).await.unwrap();
                if ask(&mut stream, &sent).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the ended connection makes room");

        handle.abort();
        easdf_context_final();
    }

    /// #3055: a connection without a complete query ends after the idle time, and one with a
    /// message that is too long, or is no query, at once.
    #[tokio::test]
    async fn a_connection_without_a_query_ends_3055() {
        let from: SocketAddr = ([127, 0, 0, 1], 40100).into();
        let idle = Duration::from_millis(50);
        let mut response = query(1, "app.edge.example.com");
        response[2] |= 0x80;
        for (sent, slow) in [
            (Vec::new(), true),
            (vec![0, 30, 1, 2, 3], true),
            (vec![0xff, 0xff], false),
            (framed(&response).unwrap(), false),
        ] {
            let (mut client, server) = tokio::io::duplex(1024);
            client.write_all(&sent).await.unwrap();
            let config = config();
            let end = serve_connection(server, from, &config, idle);
            let end = timeout(Duration::from_secs(5), end).await.expect("ends");
            let timed_out = end.is_err_and(|e| e.kind() == io::ErrorKind::TimedOut);
            assert_eq!(timed_out, slow, "{sent:?}");
        }
    }
}
