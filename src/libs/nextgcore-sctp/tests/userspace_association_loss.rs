//! #2673, #2677: the userspace SCTP server reports each association that ends, once, and
//! keeps nothing of it. The peers are sctp-proto clients over real UDP sockets; no event
//! is injected.

#![cfg(feature = "sctp-proto")]

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use nextgcore_sctp::{
    ootb::set_checksum, FailureDetection, SctpServer, SctpServerConfig, ServerEvent, NGAP_PPID,
};
use sctp_proto::{
    Association, AssociationHandle, ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Payload,
    PayloadProtocolIdentifier,
};
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

const DATA: u8 = 0;
const ABORT: u8 = 6;

/// Short enough for a test: a silent peer is given up in well under 2 s.
const FAST: FailureDetection = FailureDetection {
    heartbeat_interval: Duration::from_millis(100),
    rto_initial: Duration::from_millis(100),
    rto_min: Duration::from_millis(100),
    rto_max: Duration::from_millis(200),
    max_retransmissions: 3,
};
/// Longer than [`FAST`] needs to give up a silent peer: five waits of the HEARTBEAT
/// interval and RTOs of at most 200 ms, jittered by half.
const GIVEN_UP: Duration = Duration::from_millis(5 * (100 + 300));

struct Server {
    server: SctpServer,
    events: mpsc::UnboundedReceiver<ServerEvent>,
}

impl Server {
    async fn start() -> Self {
        let config = SctpServerConfig {
            failure_detection: FAST,
            ..Default::default()
        };
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .expect("bind");
        let (tx, events) = mpsc::unbounded_channel();
        server.set_event_sender(tx);
        Self { server, events }
    }

    fn events(&mut self) -> Vec<ServerEvent> {
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }

    fn closed(&mut self) -> Vec<(u64, String)> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                ServerEvent::AssociationClosed {
                    association_id,
                    reason,
                } => Some((association_id, reason)),
                _ => None,
            })
            .collect()
    }

    fn assert_holds(&self, associations: usize) {
        assert_eq!(self.server.num_associations(), associations);
        assert_eq!(self.server.num_endpoint_associations(), associations);
    }
}

struct Client {
    socket: UdpSocket,
    endpoint: Endpoint,
    handle: AssociationHandle,
    association: Association,
    /// The last packet sent: it carries the server's Verification Tag.
    last_sent: Vec<u8>,
}

impl Client {
    async fn start(remote: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        Self::start_on(socket, remote)
    }

    fn start_on(socket: UdpSocket, remote: SocketAddr) -> Self {
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::new()), None);
        let (handle, association) = endpoint
            .connect(ClientConfig::new(), remote)
            .expect("initiate association");
        Self {
            socket,
            endpoint,
            handle,
            association,
            last_sent: vec![],
        }
    }

    async fn connect(server: &mut Server) -> Self {
        let mut client = Self::start(server.server.local_addr()).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        while client.association.is_handshaking() {
            assert!(Instant::now() < deadline, "handshake within 5 s");
            turn(server, &mut [&mut client]).await;
        }
        client
    }

    async fn flush(&mut self) {
        while self.association.poll().is_some() {}
        while let Some(t) = self.association.poll_transmit(Instant::now()) {
            if let Payload::RawEncode(packets) = &t.payload {
                for p in packets {
                    self.last_sent = p.to_vec();
                    self.socket.send_to(p, t.remote).await.expect("send");
                }
            }
        }
    }

    /// The packets that wait on the socket, not yet given to the association.
    fn receive(&mut self) -> Vec<Vec<u8>> {
        let mut buf = vec![0u8; 65536];
        std::iter::from_fn(|| {
            let (n, _) = self.socket.try_recv_from(&mut buf).ok()?;
            Some(buf[..n].to_vec())
        })
        .collect()
    }

    fn take(&mut self, packet: Vec<u8>, from: SocketAddr) {
        if let Some((h, DatagramEvent::AssociationEvent(event))) =
            self.endpoint
                .handle(Instant::now(), from, None, None, Bytes::from(packet))
        {
            assert_eq!(h, self.handle);
            self.association.handle_event(event);
        }
    }

    async fn pump(&mut self, server: SocketAddr) {
        for packet in self.receive() {
            self.take(packet, server);
        }
        if self
            .association
            .poll_timeout()
            .is_some_and(|t| t <= Instant::now())
        {
            self.association.handle_timeout(Instant::now());
        }
        self.flush().await;
    }

    async fn send(&mut self, data: &[u8]) {
        let ppi = PayloadProtocolIdentifier::from(NGAP_PPID);
        if self.association.stream(0).is_err() {
            self.association.open_stream(0, ppi).expect("open");
        }
        let mut stream = self.association.stream(0).expect("stream");
        stream.write_with_ppi(data, ppi).expect("write");
        self.flush().await;
    }

    /// A packet with one empty chunk under the server's tag.
    fn packet(&self, chunk_type: u8) -> Vec<u8> {
        let mut packet = self.last_sent[..12].to_vec();
        packet.extend_from_slice(&[chunk_type, 0, 0, 4]);
        set_checksum(&mut packet);
        packet
    }
}

/// One turn of the server and of the clients that are alive.
async fn turn(server: &mut Server, clients: &mut [&mut Client]) {
    let addr = server.server.local_addr();
    for client in clients.iter_mut() {
        client.pump(addr).await;
    }
    let _ = server.server.recv(Duration::from_millis(5)).await;
}

/// Turns until the server holds no more than `associations`; how long that took.
async fn until_left(
    server: &mut Server,
    clients: &mut [&mut Client],
    associations: usize,
    within: Duration,
) -> Duration {
    let started = Instant::now();
    while server.server.num_associations() > associations {
        assert!(started.elapsed() < within, "not lost within {within:?}");
        turn(server, clients).await;
    }
    started.elapsed()
}

#[tokio::test]
async fn an_abort_is_reported_once_and_leaves_nothing() {
    let mut server = Server::start().await;
    let client = Client::connect(&mut server).await;
    server.assert_holds(1);
    server.events();
    let abort = client.packet(ABORT);
    for _ in 0..2 {
        let to = server.server.local_addr();
        client.socket.send_to(&abort, to).await.unwrap();
    }
    until_left(&mut server, &mut [], 0, Duration::from_secs(2)).await;
    for _ in 0..5 {
        turn(&mut server, &mut []).await;
    }
    let closed = server.closed();
    assert_eq!(closed.len(), 1, "{closed:?}");
    assert_eq!(closed[0].0, 1);
    server.assert_holds(0);
    assert!(server.server.send(1, 0, b"x").await.is_err());
}

#[tokio::test]
async fn a_shutdown_is_reported_once_and_completes_at_the_peer() {
    let mut server = Server::start().await;
    let mut client = Client::connect(&mut server).await;
    server.events();
    client.association.shutdown().expect("shutdown");
    until_left(&mut server, &mut [&mut client], 0, Duration::from_secs(2)).await;
    for _ in 0..5 {
        turn(&mut server, &mut [&mut client]).await;
    }
    assert!(client.association.is_closed());
    assert_eq!(server.closed().len(), 1);
    server.assert_holds(0);
}

/// The server's own SHUTDOWN ends its side too: `shutdown_gracefully` returns when the
/// peer has answered, not when its time is up.
#[tokio::test]
async fn a_graceful_stop_ends_when_the_peer_has_answered() {
    let mut server = Server::start().await;
    let addr = server.server.local_addr();
    let mut client = Client::connect(&mut server).await;
    let started = Instant::now();
    let stop = server.server.shutdown_gracefully(Duration::from_secs(10));
    tokio::pin!(stop);
    loop {
        tokio::select! {
            r = &mut stop => break r.expect("stop"),
            () = tokio::time::sleep(Duration::from_millis(5)) => client.pump(addr).await,
        }
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    // Its SHUTDOWN COMPLETE is on the way.
    let deadline = Instant::now() + Duration::from_secs(2);
    while !client.association.is_closed() {
        assert!(Instant::now() < deadline, "no SHUTDOWN COMPLETE");
        client.pump(addr).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_silent_idle_peer_is_lost_and_its_next_packet_is_answered_with_an_abort() {
    let mut server = Server::start().await;
    let mut client = Client::connect(&mut server).await;
    server.events();
    until_left(&mut server, &mut [], 0, GIVEN_UP + Duration::from_secs(3)).await;
    let closed = server.closed();
    assert_eq!(closed.len(), 1);
    assert!(closed[0].1.contains("timed out"), "{closed:?}");
    server.assert_holds(0);

    // The peer was only paused. It learns at once that it must set up again.
    client.receive();
    client.send(b"uplink").await;
    let _ = server.server.recv(Duration::from_secs(1)).await;
    timeout(Duration::from_secs(1), client.socket.readable())
        .await
        .expect("an answer")
        .unwrap();
    let addr = server.server.local_addr();
    client.pump(addr).await;
    assert!(client.association.is_closed());
}

#[tokio::test]
async fn a_silent_peer_with_data_outstanding_is_lost() {
    let mut server = Server::start().await;
    let _client = Client::connect(&mut server).await;
    server.events();
    server.server.send(1, 0, b"downlink").await.expect("queued");
    until_left(&mut server, &mut [], 0, GIVEN_UP + Duration::from_secs(3)).await;
    assert_eq!(server.closed().len(), 1);
    server.assert_holds(0);
}

#[tokio::test]
async fn a_healthy_idle_peer_is_kept() {
    let mut server = Server::start().await;
    let mut client = Client::connect(&mut server).await;
    server.events();
    let started = Instant::now();
    while started.elapsed() < 2 * GIVEN_UP {
        turn(&mut server, &mut [&mut client]).await;
    }
    assert!(server.closed().is_empty());
    server.assert_holds(1);
    server.server.send(1, 0, b"downlink").await.expect("alive");
}

/// #2677: the timers of one peer run although another one never lets the server time out.
/// The server waits 1 s for a packet and gets one every few milliseconds.
#[tokio::test]
async fn a_busy_peer_does_not_hold_up_the_others() {
    let mut server = Server::start().await;
    let addr = server.server.local_addr();
    let mut busy = Client::connect(&mut server).await;
    let mut other = Client::connect(&mut server).await;
    let silent = Client::connect(&mut server).await;
    server.events();

    // The first DATA to `other` is lost on the way; it must be repeated all the same.
    server.server.send(2, 0, b"downlink").await.expect("queued");
    timeout(Duration::from_secs(1), other.socket.readable())
        .await
        .expect("the first DATA")
        .unwrap();
    let lost = other.receive();
    assert!(lost.iter().any(|p| p[12] == DATA));

    // A new peer connects meanwhile.
    let mut late = Client::start(addr).await;

    let started = Instant::now();
    let (mut repeated, mut connected, mut given_up) = (None, None, None);
    while given_up.is_none() || repeated.is_none() || connected.is_none() {
        let elapsed = started.elapsed();
        assert!(
            elapsed < GIVEN_UP + Duration::from_secs(3),
            "repeated {repeated:?}, connected {connected:?}, given up {given_up:?}"
        );
        busy.send(b"uplink").await;
        let wait = server.server.recv(Duration::from_secs(1));
        assert!(wait.await.expect("recv"), "a packet always came");
        busy.pump(addr).await;
        for packet in other.receive() {
            if packet[12] == DATA {
                repeated.get_or_insert(elapsed);
            }
            other.take(packet, addr);
        }
        other.pump(addr).await;
        late.pump(addr).await;
        if !late.association.is_handshaking() {
            connected.get_or_insert(elapsed);
        }
        if let Some(closed) = server.closed().first() {
            assert_eq!(closed.0, 3, "only the silent peer");
            given_up = Some(elapsed);
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    // The client repeats its INIT after 3 s: the first one was answered.
    assert!(connected.unwrap() < Duration::from_secs(1), "{connected:?}");
    server.assert_holds(3);
    drop(silent);
}

#[tokio::test]
async fn repeated_connections_leave_nothing_behind() {
    let mut server = Server::start().await;
    for round in 1..=30u64 {
        let mut client = Client::connect(&mut server).await;
        server.assert_holds(1);
        match round % 3 {
            0 => server.server.close_association(round).unwrap(),
            1 => client.association.shutdown().unwrap(),
            _ => {
                let to = server.server.local_addr();
                let abort = client.packet(ABORT);
                client.socket.send_to(&abort, to).await.unwrap();
            }
        }
        until_left(&mut server, &mut [&mut client], 0, Duration::from_secs(2)).await;
        server.assert_holds(0);
        let closed = server.closed().len();
        assert_eq!(closed, usize::from(round % 3 != 0), "round {round}");
    }
}

/// The end of an old association from an address leaves the newer one from it reachable.
#[tokio::test]
async fn closing_an_old_association_keeps_the_newer_one_from_its_address() {
    let mut server = Server::start().await;
    let addr = server.server.local_addr();
    let old = Client::connect(&mut server).await;
    let peer = old.socket.local_addr().unwrap();
    let mut new = Client::start_on(old.socket, addr);
    let deadline = Instant::now() + Duration::from_secs(5);
    while new.association.is_handshaking() {
        assert!(Instant::now() < deadline, "handshake within 5 s");
        turn(&mut server, &mut [&mut new]).await;
    }
    server.server.close_association(1).unwrap();
    server.assert_holds(1);
    server
        .server
        .send_to_addr(peer, 0, b"downlink")
        .await
        .expect("the newer association");
}

#[tokio::test]
async fn settings_that_cannot_work_are_refused() {
    let ok = FailureDetection::default();
    let zero = Duration::ZERO;
    for bad in [
        FailureDetection {
            heartbeat_interval: zero,
            ..ok
        },
        FailureDetection {
            rto_min: zero,
            ..ok
        },
        FailureDetection {
            max_retransmissions: 0,
            ..ok
        },
        FailureDetection {
            rto_max: Duration::from_millis(500),
            ..ok
        },
        FailureDetection {
            rto_initial: Duration::from_secs(6),
            ..ok
        },
        FailureDetection {
            heartbeat_interval: Duration::from_secs(5000),
            ..ok
        },
    ] {
        let config = SctpServerConfig {
            failure_detection: bad,
            ..Default::default()
        };
        let bound = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config).await;
        assert!(bound.is_err(), "{bad:?}");
    }
    ok.check().expect("the defaults");
}
