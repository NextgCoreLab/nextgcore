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
const INIT: u8 = 1;
const INIT_ACK: u8 = 2;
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
        Self::start_with(SctpServerConfig {
            failure_detection: FAST,
            ..Default::default()
        })
        .await
    }

    async fn start_with(config: SctpServerConfig) -> Self {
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

/// #2674: a peer that restarts and connects again from its address ends its old
/// association first; the new one is reported after it and is the one reached.
#[tokio::test]
async fn a_restarted_peer_ends_its_old_association_first() {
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
    let seen: Vec<String> = server
        .events()
        .into_iter()
        .map(|e| match e {
            ServerEvent::NewAssociation { association_id, .. } => format!("new {association_id}"),
            ServerEvent::AssociationClosed {
                association_id,
                reason,
            } => format!("{association_id} {reason}"),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(seen, ["new 1", "1 restarted by the peer", "new 2"]);
    server.assert_holds(1);
    let sent = server.server.send_to_addr(peer, 0, b"downlink").await;
    sent.expect("the new association");
}

/// #2674: INITs whose sender goes no further hold nothing, and above the limit a peer is
/// refused until another one leaves.
#[tokio::test]
async fn only_finished_handshakes_count_against_the_limit() {
    let config = SctpServerConfig {
        failure_detection: FAST,
        max_associations: 1,
        ..Default::default()
    };
    let mut server = Server::start_with(config).await;
    let addr = server.server.local_addr();
    for _ in 0..50 {
        Client::start(addr).await.flush().await;
    }
    let mut first = Client::connect(&mut server).await;
    server.assert_holds(1);
    assert_eq!(server.server.refusals().handshakes, 0);

    let mut second = Client::start(addr).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while server.server.refusals().handshakes == 0 {
        assert!(Instant::now() < deadline, "refused within 5 s");
        turn(&mut server, &mut [&mut first, &mut second]).await;
    }
    server.assert_holds(1);

    first.association.shutdown().unwrap();
    until_left(&mut server, &mut [&mut first], 0, Duration::from_secs(5)).await;
    let _third = Client::connect(&mut server).await;
    server.assert_holds(1);

    let none = SctpServerConfig {
        max_associations: 0,
        ..Default::default()
    };
    assert!(SctpServer::bind(addr, none).await.is_err());
}

/// #2674: at the limit a peer from another address gets the place of one that stopped
/// answering, before that one is given up, and never the place of one that answers.
#[tokio::test]
async fn at_the_limit_a_silent_peer_gives_way() {
    let slow = FailureDetection {
        max_retransmissions: 1_000,
        ..FAST
    };
    let config = SctpServerConfig {
        failure_detection: slow,
        max_associations: 2,
        ..Default::default()
    };
    let mut server = Server::start_with(config).await;
    let addr = server.server.local_addr();
    let _crashed = Client::connect(&mut server).await;
    let mut healthy = Client::connect(&mut server).await;
    server.events();

    // Neither INITs nor made-up cookies end it, long after it could give way.
    let stranger = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let started = Instant::now();
    while started.elapsed() < GIVEN_UP {
        Client::start(addr).await.flush().await;
        let mut packet = vec![0x13, 0x88, 0x13, 0x88, 0, 0, 0, 9, 0, 0, 0, 0];
        packet.extend_from_slice(&[10, 0, 0, 4 + 77]);
        packet.extend_from_slice(&[7; 80]);
        set_checksum(&mut packet);
        stranger.send_to(&packet, addr).await.expect("send");
        turn(&mut server, &mut [&mut healthy]).await;
    }
    assert!(server.events().is_empty());
    server.assert_holds(2);
    assert_eq!(server.server.refusals().handshakes, 0);

    // It has been silent for that long: the first try gets in.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut back = Client::start(addr).await;
    while back.association.is_handshaking() {
        assert!(Instant::now() < deadline, "let in within 10 s");
        turn(&mut server, &mut [&mut healthy, &mut back]).await;
    }
    server.assert_holds(2);
    let ended = server.closed();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].0, 1, "the crashed one");
    assert!(ended[0].1.contains("not answering"), "{}", ended[0].1);

    // Both answer now: a third one is refused however long it tries.
    let refused = server.server.refusals().handshakes;
    let started = Instant::now();
    let mut third = Client::start(addr).await;
    while started.elapsed() < GIVEN_UP {
        if third.association.is_closed() {
            third = Client::start(addr).await;
        }
        turn(&mut server, &mut [&mut healthy, &mut back, &mut third]).await;
    }
    assert!(server.server.refusals().handshakes > refused);
    assert!(server.closed().is_empty());
    server.assert_holds(2);
}

/// A message that never ends fills the store of its association. That one ends, once, with an
/// ABORT; the other one stays.
#[tokio::test]
async fn a_message_without_an_end_ends_its_association() {
    let mut server = Server::start().await;
    let addr = server.server.local_addr();
    let mut client = Client::connect(&mut server).await;
    let mut other = Client::connect(&mut server).await;
    client.send(b"first").await;
    turn(&mut server, &mut [&mut client, &mut other]).await;
    server.events();
    let last = client.last_sent.clone();
    assert_eq!(last[12], DATA);
    let tsn = u32::from_be_bytes(last[16..20].try_into().unwrap());
    let mut sent = 0;
    while server.server.num_associations() == 2 {
        assert!(sent < 1000, "limited");
        let mut packet = last[..12].to_vec();
        // Only the first fragment is marked as the beginning.
        packet.extend_from_slice(&[DATA, if sent == 0 { 2 } else { 0 }, 4, 0]);
        packet.extend_from_slice(&tsn.wrapping_add(1 + sent).to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 60]);
        packet.resize(12 + 1024, 7);
        set_checksum(&mut packet);
        client.socket.send_to(&packet, addr).await.unwrap();
        let _ = server.server.recv(Duration::from_millis(50)).await;
        other.pump(addr).await;
        sent += 1;
    }
    // Twice the receive buffer.
    assert!(sent > 400, "{sent}");
    let closed = server.closed();
    assert_eq!(closed.len(), 1, "{closed:?}");
    assert_eq!(closed[0].1, "no room for the received data");
    assert_eq!(server.server.refusals().out_of_room, 1);
    server.assert_holds(1);
    let answers = client.receive();
    assert!(answers.iter().any(|p| p[12] == ABORT));
}

/// INITs from one address are answered up to a rate, and again later.
#[tokio::test]
async fn a_flood_of_inits_is_not_answered_in_full() {
    let mut server = Server::start().await;
    let addr = server.server.local_addr();
    let mut client = Client::start(addr).await;
    client.flush().await;
    let init = client.last_sent.clone();
    assert_eq!(init[12], INIT);
    let mut answered = 0;
    for _ in 0..600 {
        client.socket.send_to(&init, addr).await.unwrap();
        let _ = server.server.recv(Duration::from_millis(50)).await;
        answered += client
            .receive()
            .iter()
            .filter(|p| p[12] == INIT_ACK)
            .count();
    }
    let dropped = server.server.refusals().inits;
    assert!(answered >= 256 && dropped > 0, "{answered} {dropped}");
    assert!(answered as u64 + dropped <= 601, "{answered} {dropped}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    Client::connect(&mut server).await;
    server.assert_holds(1);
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

impl Client {
    /// The messages that can be read from stream 0.
    fn read(&mut self) -> Vec<Vec<u8>> {
        while self.association.accept_stream().is_some() {}
        let Ok(mut stream) = self.association.stream(0) else {
            return vec![];
        };
        std::iter::from_fn(|| {
            let chunks = stream.read().ok()??;
            let mut message = vec![0; chunks.len()];
            chunks.read(&mut message).ok()?;
            Some(message)
        })
        .collect()
    }
}

/// Messages of 1000 octets with their number, to association 1. How many were taken.
async fn send_numbered(server: &mut Server, client: &mut Client, most: u32) -> u32 {
    let addr = server.server.local_addr();
    for n in 0..most {
        let mut message = vec![0; 1000];
        message[..4].copy_from_slice(&n.to_be_bytes());
        if server.server.send(1, 0, &message).await.is_err() {
            return n;
        }
        if n % 20 == 0 {
            client.pump(addr).await;
            let _ = server.server.poll().await;
        }
    }
    most
}

/// What waits for one association has a limit, the same as with the kernel backend. The
/// association over it ends with an ABORT and is reported once, and the others go on.
#[tokio::test]
async fn what_waits_for_a_peer_has_a_limit() {
    let mut server = Server::start_with(SctpServerConfig::default()).await;
    let addr = server.server.local_addr();
    let mut client = Client::connect(&mut server).await;
    let mut other = Client::connect(&mut server).await;
    server.events();

    let taken = send_numbered(&mut server, &mut client, 20_000).await;
    assert!((2_000..8_000).contains(&taken), "{taken} messages");
    let closed = server.closed();
    assert_eq!(closed.len(), 1, "{closed:?}");
    assert_eq!(closed[0].0, 1);
    assert!(closed[0].1.contains("does not take"), "{closed:?}");
    server.assert_holds(1);
    assert_eq!(server.server.refusals().not_reading, 1);
    assert!(server.server.send(1, 0, b"more").await.is_err());
    for _ in 0..50 {
        client.pump(addr).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(client.association.is_closed(), "it got the ABORT");

    server.server.send(2, 0, b"downlink").await.unwrap();
    let mut read = vec![];
    for _ in 0..100 {
        turn(&mut server, &mut [&mut other]).await;
        read.extend(other.read());
    }
    assert_eq!(read, [b"downlink"]);
    assert!(server.closed().is_empty(), "once");
}

/// A peer that takes nothing of what waits is given up in time, although it answers. One that
/// reads now and then is not, and loses nothing.
#[tokio::test]
async fn a_peer_that_takes_nothing_is_given_up() {
    const WAIT: Duration = Duration::from_millis(600);
    for reads in [true, false] {
        let mut server = Server::start().await;
        server.server.give_up_waiting_after(WAIT);
        let mut client = Client::connect(&mut server).await;
        server.events();
        // Nothing waits: no limit.
        let idle = Instant::now();
        while idle.elapsed() < WAIT * 2 {
            turn(&mut server, &mut [&mut client]).await;
        }
        let sent = send_numbered(&mut server, &mut client, 2_500).await;
        assert_eq!(sent, 2_500);

        let started = Instant::now();
        let (mut read, mut last_read) = (vec![], Instant::now());
        while started.elapsed() < WAIT * 5 && server.server.num_associations() > 0 {
            turn(&mut server, &mut [&mut client]).await;
            if reads && last_read.elapsed() > WAIT / 2 {
                read.extend(client.read());
                last_read = Instant::now();
            }
        }
        if !reads {
            assert!(started.elapsed() >= WAIT / 2, "{:?}", started.elapsed());
            let closed = server.closed();
            assert_eq!(closed.len(), 1);
            assert!(closed[0].1.contains("does not take"), "{closed:?}");
            assert_eq!(server.server.refusals().not_reading, 1);
            continue;
        }
        while read.len() < 2_500 {
            assert!(started.elapsed() < WAIT * 20, "{} read", read.len());
            turn(&mut server, &mut [&mut client]).await;
            read.extend(client.read());
        }
        let numbers = read
            .iter()
            .map(|m| u32::from_be_bytes(m[..4].try_into().unwrap()));
        assert!(numbers.eq(0..2_500), "all, in order");
        server.assert_holds(1);
        assert_eq!(server.server.refusals().not_reading, 0);
    }
}
