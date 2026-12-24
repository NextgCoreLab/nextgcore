//! #1142: the userspace SCTP server tells its peers when their association is gone.
//!
//! - A restarted server answers the packets of an association it no longer has with
//!   an ABORT (RFC 9260 §8.4). Its peer (the gNB of a restarted AMF) then notices at
//!   once, instead of after Association.Max.Retrans.
//! - A stopping server ends its associations with a SHUTDOWN (§9.2).
//!
//! Both are driven with a minimal sctp-proto client over real UDP sockets.

#![cfg(feature = "sctp-proto")]

use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use nextgcore_sctp::{SctpServer, SctpServerConfig, NGAP_PPID};
use sctp_proto::{
    Association, AssociationHandle, ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Payload,
    PayloadProtocolIdentifier, Transmit,
};
use tokio::{net::UdpSocket, sync::oneshot, time::timeout};

/// The smallest sctp-proto client that can open an association, send on a
/// stream with a chosen PPID, and read one message back. nextgcore has no
/// production SCTP client (#205), so this lives in the test.
struct TestClient {
    socket: UdpSocket,
    endpoint: Endpoint,
    handle: AssociationHandle,
    association: Association,
    outbox: VecDeque<Transmit>,
}

impl TestClient {
    async fn connect(remote: SocketAddr) -> Self {
        Self::connect_with(remote, ClientConfig::new()).await
    }

    async fn connect_with(remote: SocketAddr, config: ClientConfig) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::new()), None);
        let (handle, association) = endpoint
            .connect(config, remote)
            .expect("initiate association");
        let mut client = Self {
            socket,
            endpoint,
            handle,
            association,
            outbox: VecDeque::new(),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while client.association.is_handshaking() {
            assert!(Instant::now() < deadline, "handshake within 5 s");
            client.pump(Duration::from_millis(50)).await;
        }
        client
    }

    /// Flush outbound packets, then wait up to `wait` for one inbound packet.
    async fn pump(&mut self, wait: Duration) {
        while self.association.poll().is_some() {}
        if let Some(t) = self.association.poll_timeout() {
            if Instant::now() >= t {
                self.association.handle_timeout(Instant::now());
            }
        }
        while let Some(t) = self.association.poll_transmit(Instant::now()) {
            self.outbox.push_back(t);
        }
        while let Some(t) = self.endpoint.poll_transmit() {
            self.outbox.push_back(t);
        }
        while let Some(t) = self.outbox.pop_front() {
            if let Payload::RawEncode(chunks) = &t.payload {
                for c in chunks {
                    let _ = self.socket.send_to(c, t.remote).await;
                }
            }
        }
        let mut buf = vec![0u8; 65536];
        if let Ok(Ok((n, from))) = timeout(wait, self.socket.recv_from(&mut buf)).await {
            buf.truncate(n);
            if let Some((h, DatagramEvent::AssociationEvent(ev))) =
                self.endpoint
                    .handle(Instant::now(), from, None, None, Bytes::from(buf))
            {
                if h == self.handle {
                    self.association.handle_event(ev);
                }
            }
        }
    }

    async fn send(&mut self, stream_id: u16, data: &[u8], ppid: u32) {
        let ppi = PayloadProtocolIdentifier::from(ppid);
        let mut stream = match self.association.stream(stream_id) {
            Ok(s) => s,
            Err(_) => self
                .association
                .open_stream(stream_id, ppi)
                .expect("open stream"),
        };
        stream.write_with_ppi(data, ppi).expect("write");
        self.pump(Duration::from_millis(1)).await;
    }

    /// Wait for one message on `stream_id`; returns its payload and PPID.
    async fn recv_on(&mut self, stream_id: u16) -> (Vec<u8>, u32) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            while let Some(s) = self.association.accept_stream() {
                let _ = s.stream_identifier();
            }
            if let Ok(mut s) = self.association.stream(stream_id) {
                if let Ok(Some(chunks)) = s.read() {
                    let mut buf = vec![0u8; chunks.len()];
                    chunks.read(&mut buf).expect("read chunks");
                    return (buf, u32::from(chunks.ppi));
                }
            }
            assert!(Instant::now() < deadline, "echo within 5 s");
            self.pump(Duration::from_millis(20)).await;
        }
    }
}

/// Drive `server` until `stop` fires, then shut it down gracefully if `graceful`.
fn drive(mut server: SctpServer, stop: oneshot::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut stop = stop;
        loop {
            if let Ok(graceful) = stop.try_recv() {
                if graceful {
                    let _ = server.shutdown_gracefully(Duration::from_secs(2)).await;
                }
                return;
            }
            if server.recv(Duration::from_millis(10)).await.is_err() {
                return;
            }
        }
    })
}

/// Pump `client` until its association is closed; how long that took, or `None`
/// after `within`.
async fn closed_within(client: &mut TestClient, within: Duration) -> Option<Duration> {
    let t0 = Instant::now();
    while t0.elapsed() < within {
        if client.association.is_closed() {
            return Some(t0.elapsed());
        }
        client.pump(Duration::from_millis(20)).await;
    }
    client.association.is_closed().then(|| t0.elapsed())
}

/// **#1142, RFC 9260 §8.4.** The server restarts at the same address. The client's
/// next DATA belongs to an association the new server does not have, and is answered
/// with an ABORT carrying the T bit: the client's association closes within one round
/// trip, not after Association.Max.Retrans.
#[tokio::test]
async fn a_peer_of_a_restarted_server_is_aborted_on_its_next_packet() {
    let first = SctpServer::bind("127.0.0.1:0".parse().unwrap(), SctpServerConfig::default())
        .await
        .expect("bind");
    let addr = first.local_addr();
    let (stop_first, stopped) = oneshot::channel();
    let task = drive(first, stopped);
    let mut client = TestClient::connect(addr).await;

    // The server process dies: nothing is sent, the socket goes away.
    let _ = stop_first.send(false);
    task.await.expect("server task");
    let second = SctpServer::bind(addr, SctpServerConfig::default())
        .await
        .expect("rebind the same address");
    let (_keep, never) = oneshot::channel::<bool>();
    let _restarted = drive(second, never);

    client.send(0, b"initial ue message", NGAP_PPID).await;
    let took = closed_within(&mut client, Duration::from_secs(2))
        .await
        .expect("the restarted server's ABORT closes the client's association");
    assert!(
        took < Duration::from_secs(1),
        "within a round trip: {took:?}"
    );
}

/// **#1142, RFC 9260 §9.2.** A server that stops ends its associations with a
/// SHUTDOWN: the client's association closes, with no packet of its own needed.
#[tokio::test]
async fn a_stopping_server_shuts_its_associations_down() {
    let server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), SctpServerConfig::default())
        .await
        .expect("bind");
    let addr = server.local_addr();
    let (stop, stopped) = oneshot::channel();
    let task = drive(server, stopped);
    let mut client = TestClient::connect(addr).await;
    let _ = stop.send(true);
    let took = closed_within(&mut client, Duration::from_secs(3))
        .await
        .expect("the SHUTDOWN closes the client's association");
    assert!(took < Duration::from_secs(2), "{took:?}");
    task.await.expect("server task");
}

/// **#1142, RFC 9260 §8.5.1 B**, the receiving side (the patched sctp-proto the gNB
/// uses too): an ABORT with the T bit is accepted only under the peer's tag. One under
/// any other tag, from the same address, leaves the association up.
#[tokio::test]
async fn a_reflected_abort_is_accepted_only_under_the_peers_tag() {
    use std::sync::Mutex;
    let server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), SctpServerConfig::default())
        .await
        .expect("bind");
    let server_addr = server.local_addr();
    let (_keep, never) = oneshot::channel::<bool>();
    let _server = drive(server, never);

    // A relay that keeps the last client -> server packet, and injects packets
    // toward the client on request.
    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("relay"));
    let relay_addr = relay.local_addr().unwrap();
    let last_up: Arc<Mutex<Option<(Vec<u8>, SocketAddr)>>> = Arc::default();
    let (sock, seen) = (Arc::clone(&relay), Arc::clone(&last_up));
    tokio::spawn(async move {
        let mut client = None;
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            if from == server_addr {
                if let Some(c) = client {
                    let _ = sock.send_to(&buf[..n], c).await;
                }
            } else {
                client = Some(from);
                *seen.lock().unwrap() = Some((buf[..n].to_vec(), from));
                let _ = sock.send_to(&buf[..n], server_addr).await;
            }
        }
    });
    let mut client = TestClient::connect(relay_addr).await;
    client.send(0, b"x", NGAP_PPID).await;
    let (up, client_addr) = last_up.lock().unwrap().clone().expect("a client packet");
    let abort = nextgcore_sctp::ootb::ootb_response(&up).expect("an ABORT for it");

    // Under another tag: ignored.
    let mut probe = up.clone();
    probe[4] ^= 0xFF;
    let forged = nextgcore_sctp::ootb::ootb_response(&reseal(probe)).expect("an ABORT");
    relay.send_to(&forged, client_addr).await.unwrap();
    assert_eq!(
        closed_within(&mut client, Duration::from_millis(300)).await,
        None,
        "an ABORT under a foreign tag is dropped"
    );
    // Under the peer's tag, reflected: the association closes.
    relay.send_to(&abort, client_addr).await.unwrap();
    assert!(
        closed_within(&mut client, Duration::from_secs(1))
            .await
            .is_some(),
        "the reflected ABORT closes the association"
    );
}

/// `packet` with its SCTP checksum recomputed (CRC-32C, RFC 9260 Appendix A).
fn reseal(mut packet: Vec<u8>) -> Vec<u8> {
    packet[8..12].fill(0);
    let mut crc = !0u32;
    for &b in &packet {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0x82F6_3B78 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    packet[8..12].copy_from_slice(&(!crc).to_le_bytes());
    packet
}

/// **#1142 review: the out-of-the-blue answers are rate-limited.** A flood of DATA for
/// associations the server does not hold, as a spoofed-source attack would send, gets
/// at most the burst plus the refill in ABORTs, not one ABORT per packet. The rest is
/// counted as suppressed.
///
/// The ABORTs are read off the flooding socket as they come, after every packet, so
/// they never queue in its receive buffer: a buffer that overflowed would drop some
/// and break `received == answered` on a loaded machine (#1246 review).
///
/// REVERT-VERIFIED: with no limit, every one of the 300 packets is answered.
#[tokio::test]
async fn a_flood_of_out_of_the_blue_packets_is_answered_at_the_bounded_rate() {
    use nextgcore_sctp::ootb::{set_checksum, OOTB_ANSWERS_PER_SEC, OOTB_ANSWER_BURST};
    let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), SctpServerConfig::default())
        .await
        .expect("bind");
    let addr = server.local_addr();
    let flood = UdpSocket::bind("127.0.0.1:0").await.expect("bind flooder");
    const PACKETS: u32 = 300;
    let started = Instant::now();
    let mut aborts = 0u64;
    let mut buf = [0u8; 64];
    let mut count_aborts = |flood: &UdpSocket, aborts: &mut u64| {
        while let Ok((n, _)) = flood.try_recv_from(&mut buf) {
            if n >= 16 && buf[12] == 6 {
                *aborts += 1;
            }
        }
    };
    for vtag in 0..PACKETS {
        // A DATA chunk (type 0) under a tag no association has.
        let mut p = vec![0x13, 0x88, 0x96, 0x2C];
        p.extend_from_slice(&(0x1142_0000 + vtag).to_be_bytes());
        p.extend_from_slice(&[0; 4]);
        p.extend_from_slice(&[0, 0x03, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 60]);
        p.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        set_checksum(&mut p);
        flood.send_to(&p, addr).await.expect("send");
        let _ = server.recv(Duration::from_millis(5)).await;
        count_aborts(&flood, &mut aborts);
    }
    while server
        .recv(Duration::from_millis(20))
        .await
        .unwrap_or(false)
    {}
    let elapsed = started.elapsed().as_secs_f64();

    // The last answers: wait for the socket, then read what it holds.
    while timeout(Duration::from_millis(200), flood.readable())
        .await
        .is_ok_and(|r| r.is_ok())
    {
        let before = aborts;
        count_aborts(&flood, &mut aborts);
        if aborts == before {
            break;
        }
    }
    let (answered, suppressed) = server.ootb_answer_counts();
    let bound = u64::from(OOTB_ANSWER_BURST)
        + (elapsed * f64::from(OOTB_ANSWERS_PER_SEC)).ceil() as u64
        + 1;
    assert!(aborts >= 1, "the first ones are answered");
    assert_eq!(aborts, answered, "every answer counted went out");
    assert!(
        answered <= bound && answered < u64::from(PACKETS),
        "{answered} answers for {PACKETS} packets in {elapsed:.2} s, bound {bound}"
    );
    assert_eq!(
        answered + suppressed,
        u64::from(PACKETS),
        "the rest are counted"
    );
}

/// One packet of `chunk`, under `tag`.
fn sealed(tag: u32, chunk: &[u8]) -> Vec<u8> {
    let mut p = vec![0x13, 0x88, 0x13, 0x88];
    p.extend_from_slice(&tag.to_be_bytes());
    p.extend_from_slice(&[0; 4]);
    p.extend_from_slice(chunk);
    nextgcore_sctp::ootb::set_checksum(&mut p);
    p
}

/// Chunks that claim fewer or more bytes than their fields take, outside an association and
/// in one, change nothing for the next peer: it connects, sends a message and gets one back.
#[tokio::test]
async fn a_client_is_served_after_chunks_of_every_length() {
    let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), SctpServerConfig::default())
        .await
        .expect("bind");
    let addr = server.local_addr();
    let wait = Duration::from_millis(200);
    let mut buf = [0u8; 2048];
    for chunk_type in (0..=14).chain([130, 192]) {
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("bind peer");
        // The handshake by hand, to know the server's tag.
        let init = [1, 0, 0, 20, 0, 0, 0, 9, 0, 1, 0, 0, 0, 2, 0, 2, 0, 0, 0, 1];
        peer.send_to(&sealed(0, &init), addr).await.expect("send");
        assert!(server.recv(wait).await.expect("serving"));
        // The answer to an INIT leaves with the server's next timeout.
        server
            .recv(Duration::from_millis(1))
            .await
            .expect("serving");
        let (n, _) = timeout(wait, peer.recv_from(&mut buf))
            .await
            .expect("an answer")
            .expect("receive");
        assert_eq!(buf[12], 2, "an INIT ACK");
        let tag = u32::from_be_bytes(buf[16..20].try_into().unwrap());
        let cookie = {
            let mut at = 32;
            loop {
                let len = usize::from(u16::from_be_bytes([buf[at + 2], buf[at + 3]]));
                if buf[at..at + 2] == [0, 7] {
                    break buf[at + 4..at + len].to_vec();
                }
                at += len.next_multiple_of(4);
                assert!(at < n, "a state cookie");
            }
        };
        let mut echo = vec![10, 0];
        echo.extend_from_slice(&(4 + cookie.len() as u16).to_be_bytes());
        echo.extend_from_slice(&cookie);
        peer.send_to(&sealed(tag, &echo), addr).await.expect("send");
        assert!(server.recv(wait).await.expect("serving"));

        for claimed in 0..=36u16 {
            for sent in [4, usize::from(claimed).next_multiple_of(4).max(4), 32] {
                let mut chunk = vec![0; sent];
                chunk[0] = chunk_type;
                chunk[2..4].copy_from_slice(&claimed.to_be_bytes());
                for tag in [0, tag] {
                    peer.send_to(&sealed(tag, &chunk), addr)
                        .await
                        .expect("send");
                    let taken = server.recv(wait).await;
                    assert!(
                        taken.expect("serving"),
                        "type {chunk_type} length {claimed}"
                    );
                }
            }
        }
    }

    let (tx, mut events) = tokio::sync::mpsc::unbounded_channel();
    server.set_event_sender(tx);
    tokio::spawn(async move {
        while server.recv(Duration::from_millis(5)).await.is_ok() {
            while let Ok(event) = events.try_recv() {
                if let nextgcore_sctp::ServerEvent::DataReceived {
                    association_id,
                    message,
                } = event
                {
                    let (stream, data) = (message.stream_id, message.data);
                    server
                        .send(association_id, stream, &data)
                        .await
                        .expect("answer");
                }
            }
        }
    });
    let mut client = TestClient::connect(addr).await;
    client.send(0, b"ng setup", NGAP_PPID).await;
    assert_eq!(client.recv_on(0).await, (b"ng setup".to_vec(), NGAP_PPID));
}
