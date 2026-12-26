//! #2673: a gNB whose association ends loses its session, and its UEs become CM-IDLE and
//! pageable. The gNB is an SCTP client on a UDP socket and the server is the default,
//! userspace one: no event is injected. #1039's tests inject it.

use super::*;
use sctp_proto as sp;

const FAST: FailureDetection = FailureDetection {
    heartbeat_interval: Duration::from_millis(100),
    rto_initial: Duration::from_millis(100),
    rto_min: Duration::from_millis(100),
    rto_max: Duration::from_millis(200),
    max_retransmissions: 3,
};

pub(super) struct Gnb {
    socket: tokio::net::UdpSocket,
    endpoint: sp::Endpoint,
    pub(super) association: sp::Association,
    last_sent: Vec<u8>,
    server: SocketAddr,
}

impl Gnb {
    pub(super) async fn start(server: SocketAddr) -> Self {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Self::start_on(socket, server)
    }

    fn start_on(socket: tokio::net::UdpSocket, server: SocketAddr) -> Self {
        let mut endpoint = sp::Endpoint::new(Arc::new(sp::EndpointConfig::new()), None);
        let (_, association) = endpoint.connect(sp::ClientConfig::new(), server).unwrap();
        Self {
            socket,
            endpoint,
            association,
            last_sent: vec![],
            server,
        }
    }

    pub(super) async fn pump(&mut self) {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = self.socket.try_recv_from(&mut buf) {
            let packet = bytes::Bytes::copy_from_slice(&buf[..n]);
            if let Some((_, sp::DatagramEvent::AssociationEvent(event))) =
                self.endpoint
                    .handle(Instant::now(), from, None, None, packet)
            {
                self.association.handle_event(event);
            }
        }
        while self.association.poll().is_some() {}
        while let Some(t) = self.association.poll_transmit(Instant::now()) {
            if let sp::Payload::RawEncode(packets) = &t.payload {
                for packet in packets {
                    self.last_sent = packet.to_vec();
                    self.socket.send_to(packet, self.server).await.unwrap();
                }
            }
        }
    }

    /// An ABORT without a cause, under the AMF's Verification Tag.
    async fn abort(&self) {
        let mut packet = self.last_sent[..12].to_vec();
        packet.extend_from_slice(&[6, 0, 0, 4]);
        nextgcore_sctp::ootb::set_checksum(&mut packet);
        self.socket.send_to(&packet, self.server).await.unwrap();
    }
}

/// One turn of the N2 loop: what [`NgapServer::poll`] does with the transport.
pub(super) async fn turn(server: &mut NgapServer) {
    while let Ok(event) = server.server_event_rx.try_recv() {
        server.handle_server_event(event).await.expect("handled");
    }
    server
        .receive_n2_or_sbi_report_within(Duration::from_millis(5))
        .await
        .expect("receive");
}

/// A server whose associations are numbered from `first`: the UE store is shared by the
/// tests of this process, and an association's end releases every UE stored under its id.
pub(super) async fn server_from(first: u64) -> NgapServer {
    let (etx, erx) = mpsc::channel(64);
    std::mem::forget(erx);
    let sctp = NgapSctpConfig {
        failure_detection: FAST,
        max_associations: 2,
    };
    let mut server = NgapServer::with_sctp_config(
        "127.0.0.1:0".parse().unwrap(),
        SctpBackend::Userspace,
        sctp,
        None,
        etx,
    )
    .await
    .expect("NGAP test server");
    match &mut server.transport {
        NgapTransport::Userspace(s) => s.number_associations_from(first),
        #[cfg(feature = "kernel-sctp")]
        NgapTransport::Kernel(_) => unreachable!(),
    }
    server
}

/// Connect a gNB and set it up for TAC 0x74; the caller names the association id it gets.
async fn connect(server: &mut NgapServer, association_id: u64) -> Gnb {
    let gnb = Gnb::start(server.local_addr()).await;
    set_up(server, gnb, association_id).await
}

async fn set_up(server: &mut NgapServer, mut gnb: Gnb, association_id: u64) -> Gnb {
    let deadline = Instant::now() + Duration::from_secs(5);
    while gnb.association.is_handshaking()
        || !server.sessions.read().await.contains_key(&association_id)
    {
        assert!(Instant::now() < deadline, "connected within 5 s");
        gnb.pump().await;
        turn(server).await;
    }
    insert_pws_test_gnb(
        server,
        association_id,
        association_id as u32,
        crate::context::RatType::Nr,
        &[("001", "01", 0x74)],
    )
    .await;
    gnb
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Abort,
    Shutdown,
    Silence,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_gnb_leaves_its_ues_idle_and_pageable_at_the_others() {
    let (_smf, smf_port, seen) = handover_smf().await;
    for (n, end) in [(0u64, End::Abort), (1, End::Shutdown), (2, End::Silence)] {
        let (lost, healthy) = (22_600 + 10 * n, 22_601 + 10 * n);
        let mut server = server_from(lost).await;
        let mut gnb = connect(&mut server, lost).await;
        let mut other = connect(&mut server, healthy).await;
        let (ue, bystander) = (26_730_001 + 10 * n, 26_730_002 + 10 * n);
        let sm_ref = format!("loss2673-{n}");
        connected_ue_on(&mut server, lost, ue, 3, &sm_ref, smf_port);
        connected_ue_on(
            &mut server,
            healthy,
            bystander,
            3,
            "loss2673-other",
            smf_port,
        );
        let tais = [(PlmnId::new("001", "01"), 0x74)];
        assert_eq!(server.paging_target_associations(&tais).await.len(), 2);

        match end {
            End::Abort => gnb.abort().await,
            End::Shutdown => gnb.association.shutdown().unwrap(),
            End::Silence => {}
        }
        let started = Instant::now();
        while server.sessions.read().await.contains_key(&lost) {
            assert!(started.elapsed() < Duration::from_secs(10), "{end:?}: kept");
            if end == End::Shutdown {
                gnb.pump().await;
            }
            other.pump().await;
            turn(&mut server).await;
        }
        turn(&mut server).await;
        drive_sbi(&mut server).await;

        let steps: Vec<HoStep> = std::mem::take(&mut *seen.lock().expect("sink"));
        assert_released_as_by_ng_reset(&server, &steps, ue, &sm_ref, &format!("{end:?}"));
        assert_eq!(server.num_gnbs().await, 1);
        assert_eq!(
            server.paging_target_associations(&tais).await,
            [healthy],
            "{end:?}: paged at the gNB that is there"
        );
        let state = server.ue_auth_state.get(bystander).expect("bystander");
        assert!(
            !state.is_cm_idle(),
            "{end:?}: another gNB's UE stays connected"
        );
        for id in [ue, bystander] {
            server.forget_ue(id);
        }
    }
}

/// One turn of the N2 loop, which serves every gNB, releases a bounded number of a lost
/// gNB's UEs and waits for no SMF: the one of these UEs never answers. A UE that came back
/// at another gNB before its turn is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ues_of_a_lost_gnb_are_released_in_slices() {
    const UES: u64 = 2_000;
    const FIRST: u64 = 26_740_000;
    let silent_smf = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let smf_port = silent_smf.local_addr().unwrap().port();
    let (lost, healthy) = (22_640, 22_641);
    let mut server = server_from(lost).await;
    let gnb = connect(&mut server, lost).await;
    let _other = connect(&mut server, healthy).await;
    for n in 0..UES {
        connected_ue_on(&mut server, lost, FIRST + n, n as u32, "many2673", smf_port);
    }
    let idle = |server: &NgapServer| {
        server
            .ue_auth_state
            .count_matching(|s| s.association_id == lost && s.is_cm_idle())
    };

    gnb.abort().await;
    let started = Instant::now();
    let (mut longest, mut turns, mut idled) = (Duration::ZERO, 0, 0);
    let back = FIRST + UES - 1;
    while idled < UES as usize - 1 {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{idled} released"
        );
        let at = Instant::now();
        turn(&mut server).await;
        longest = longest.max(at.elapsed());
        let now = idle(&server);
        assert!(
            now - idled <= LOST_UES_PER_TURN,
            "{} in one turn",
            now - idled
        );
        if idled == 0 && now > 0 {
            server
                .ue_auth_state
                .with_mut(back, |s| s.association_id = healthy)
                .expect("still connected");
        }
        turns += usize::from(now > idled);
        idled = now;
    }
    println!("{UES} UEs in {turns} turns; the longest took {longest:?}");
    turn(&mut server).await;
    assert!(server.lost_ues.is_empty());
    let state = server.ue_auth_state.get(back).expect("there");
    assert!(!state.is_cm_idle(), "the UE that came back stays connected");
    for n in 0..UES {
        server.forget_ue(FIRST + n);
    }
}

/// #2674: a gNB that restarts without a word connects again from the same address. Its old
/// session ends, with its UEs, before the new one begins, also when the association limit
/// is reached; another gNB above the limit is refused and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_gnb_replaces_its_session() {
    let (_smf, smf_port, _seen) = handover_smf().await;
    let first = 22_660;
    let mut server = server_from(first).await;
    let gnb = connect(&mut server, first).await;
    let _other = connect(&mut server, first + 1).await;
    let ue = 26_750_001;
    connected_ue_on(&mut server, first, ue, 3, "restart2674", smf_port);

    let again = Gnb::start_on(gnb.socket, server.local_addr());
    let _again = set_up(&mut server, again, first + 2).await;
    let sessions: Vec<u64> = {
        let sessions = server.sessions.read().await;
        let mut ids: Vec<u64> = sessions.keys().copied().collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(sessions, [first + 1, first + 2]);
    turn(&mut server).await;
    assert!(server.ue_auth_state.get(ue).expect("the UE").is_cm_idle());
    server.forget_ue(ue);

    assert_eq!(
        server.transport.refusals().handshakes,
        0,
        "a restart is within the limit"
    );
    let mut third = Gnb::start(server.local_addr()).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while server.transport.refusals().handshakes == 0 {
        assert!(Instant::now() < deadline, "refused within 5 s");
        third.pump().await;
        turn(&mut server).await;
    }
    assert_eq!(server.sessions.read().await.len(), 2);
}
