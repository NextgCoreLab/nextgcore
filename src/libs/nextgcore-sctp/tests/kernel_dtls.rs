//! DTLS over the kernel's SCTP on the loopback (#2688): the server, the gNB's side, and a client
//! that carries out its steps by hand to do them wrong.
#![cfg(all(feature = "kernel", feature = "sctp-proto", target_os = "linux"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use nextgcore_sctp::dtls::{
    ClientConfig, Credentials, End, HandshakeLimit, ServerConfig, Session, Step, HANDSHAKE_TIME,
    MAX_PLAINTEXT, MAX_RECORD, NGAP_DTLS_PPID,
};
use nextgcore_sctp::kernel_dtls::{DtlsAssociation, Over, LAST_STEPS_TIME};
use nextgcore_sctp::{
    Admission, DtlsCounts, KernelSctpServer, KernelSctpSocket, SctpServerConfig, ServerDtls,
    ServerEvent, MSG_NOTIFICATION, NGAP_PPID,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tokio::time::timeout;

const AMF: &str = "amf.example";
const GNB: &str = "gnb-1.example";
/// Longer than anything here takes on the loopback, and shorter than a handshake may.
const SOON: Duration = Duration::from_secs(6);

macro_rules! material {
    ($name:literal) => {
        include_bytes!(concat!("rsa_test_material/test-only-", $name, ".pem"))
    };
}

fn amf() -> ServerConfig {
    let (certificate, key) = (material!("amf"), material!("amf-key"));
    let now = SystemTime::now();
    let amf = Credentials::from_pem(certificate, key, material!("ca"), now).unwrap();
    amf.server().unwrap()
}

fn gnb(amf_name: &str) -> ClientConfig {
    let (certificate, key) = (material!("gnb"), material!("gnb-key"));
    let now = SystemTime::now();
    let gnb = Credentials::from_pem(certificate, key, material!("ca"), now).unwrap();
    gnb.client(amf_name).unwrap()
}

/// A gNB that trusts the AMF's CA and has a certificate of its own making.
fn stranger() -> ClientConfig {
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec![GNB.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let (certificate, key) = (certificate.pem(), key.serialize_pem());
    let now = SystemTime::now();
    let gnb = Credentials::from_pem(certificate.as_bytes(), key.as_bytes(), material!("ca"), now);
    gnb.unwrap().client(AMF).unwrap()
}

type Events = UnboundedReceiver<ServerEvent>;

async fn listen(required: bool, handshakes: usize) -> (KernelSctpServer, Events) {
    listen_for(required, handshakes, None).await
}

async fn listen_for(
    required: bool,
    handshakes: usize,
    admission: Option<Admission>,
) -> (KernelSctpServer, Events) {
    let dtls = ServerDtls {
        config: amf(),
        limit: HandshakeLimit::new(handshakes, handshakes),
        required,
    };
    let bind = "127.0.0.1:0".parse().unwrap();
    let config = SctpServerConfig::default();
    let mut server = KernelSctpServer::bind_with_dtls(bind, config, Some(dtls))
        .await
        .expect("the kernel has SCTP-AUTH");
    if let Some(admission) = admission {
        server.set_admission(admission);
    }
    let (tx, rx) = unbounded_channel();
    server.set_event_sender(tx);
    (server, rx)
}

async fn next_event(rx: &mut Events) -> ServerEvent {
    let event = timeout(SOON, rx.recv()).await;
    event.expect("an event in time").expect("the server runs")
}

async fn new_association(rx: &mut Events) -> u64 {
    match next_event(rx).await {
        ServerEvent::NewAssociation { association_id, .. } => association_id,
        other => panic!("expected NewAssociation, got {other:?}"),
    }
}

async fn data(rx: &mut Events) -> (u16, u32, Vec<u8>) {
    match next_event(rx).await {
        ServerEvent::DataReceived { message, .. } => {
            (message.stream_id, message.ppid, message.data.to_vec())
        }
        other => panic!("expected DataReceived, got {other:?}"),
    }
}

async fn closed(rx: &mut Events) -> String {
    match next_event(rx).await {
        ServerEvent::AssociationClosed { reason, .. } => reason,
        other => panic!("expected AssociationClosed, got {other:?}"),
    }
}

async fn try_socket(
    server: &KernelSctpServer,
    auth: bool,
) -> nextgcore_sctp::Result<KernelSctpSocket> {
    let addr = server.local_addr();
    let connecting = tokio::task::spawn_blocking(move || match auth {
        true => KernelSctpSocket::client_with_auth(addr, None),
        false => KernelSctpSocket::client(addr, None),
    });
    connecting.await.unwrap()
}

async fn socket(server: &KernelSctpServer, auth: bool) -> KernelSctpSocket {
    try_socket(server, auth).await.expect("SCTP connects")
}

async fn associate(server: &KernelSctpServer) -> Result<DtlsAssociation, Over> {
    let sock = socket(server, true).await;
    DtlsAssociation::connect(sock, &gnb(AMF), NGAP_PPID).await
}

async fn wait_for_counts(server: &KernelSctpServer, expected: DtlsCounts) {
    let end = Instant::now() + SOON;
    while server.dtls_counts() != expected && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(server.dtls_counts(), expected);
}

/// Which key the hand-driven client sends under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keys {
    /// As RFC 6083 §4.8 says.
    Right,
    /// The Finished still goes under the empty key, as with OpenSSL's client.
    ChangedAfterFinished,
    /// The Finished goes under the exported key without a wait for the server.
    TooEarly,
    /// Everything goes under the empty key.
    NeverChanged,
}

struct ByHand {
    sock: KernelSctpSocket,
    session: Session,
}

impl ByHand {
    /// Does the handshake. `on_message` sees what the server sends. An error is the end of the
    /// association.
    fn handshake(
        sock: KernelSctpSocket,
        keys: Keys,
        mut on_message: impl FnMut(&KernelSctpSocket, &[u8]),
    ) -> Result<Self, String> {
        let mut session = Session::client(&gnb(AMF), Instant::now()).unwrap();
        let mut finished_is_next = false;
        while !session.is_open() {
            while let Some(step) = session.next_step() {
                match step {
                    Step::AddKey(key) => sock.add_auth_key(1, key.as_ref()).unwrap(),
                    Step::Send(record) => {
                        sock.send(&record, NGAP_DTLS_PPID, 0)
                            .map_err(|e| e.to_string())?;
                        if std::mem::take(&mut finished_is_next) {
                            sock.activate_auth_key(1).unwrap();
                        }
                    }
                    Step::WaitAcked if keys == Keys::TooEarly => {}
                    Step::WaitAcked => wait_acked(&sock),
                    Step::ActivateKey => match keys {
                        Keys::Right | Keys::TooEarly => sock.activate_auth_key(1).unwrap(),
                        Keys::ChangedAfterFinished => finished_is_next = true,
                        Keys::NeverChanged => {}
                    },
                    Step::RemoveEmptyKey => {
                        if keys != Keys::NeverChanged {
                            sock.delete_auth_key(0).unwrap();
                        }
                        session.empty_key_removed();
                    }
                }
            }
            if !session.is_open() {
                let message = message(&sock)?;
                on_message(&sock, &message);
                session
                    .receive(Instant::now(), &message)
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(Self { sock, session })
    }

    fn send(&mut self, data: &[u8]) {
        let record = self.session.send(Instant::now(), data).unwrap();
        self.sock.send(&record, NGAP_DTLS_PPID, 0).unwrap();
    }
}

fn wait_acked(sock: &KernelSctpSocket) {
    while !sock.is_acknowledged().unwrap() {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The next message; an error when there is none more.
fn message(sock: &KernelSctpSocket) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0; MAX_RECORD];
    loop {
        match sock.recv_msg(&mut buffer) {
            Ok((0, ..)) => return Err("EOF".to_owned()),
            Ok((_, _, flags)) if flags & MSG_NOTIFICATION != 0 => {}
            Ok((n, ..)) => return Ok(buffer[..n].to_vec()),
            Err(e) => return Err(e.to_string()),
        }
    }
}

async fn by_hand(
    server: &KernelSctpServer,
    keys: Keys,
    on_message: impl FnMut(&KernelSctpSocket, &[u8]) + Send + 'static,
) -> Result<ByHand, String> {
    let sock = socket(server, true).await;
    let doing = tokio::task::spawn_blocking(move || ByHand::handshake(sock, keys, on_message));
    timeout(SOON, doing).await.expect("in time").unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ngap_goes_both_ways_under_dtls() {
    let (mut server, mut rx) = listen(true, 1).await;
    let gnb = associate(&server).await.unwrap();
    let id = new_association(&mut rx).await;
    assert_eq!(server.peer_names(id).unwrap(), [GNB]);
    assert_eq!(gnb.peer_names(), [AMF]);
    assert_eq!(gnb.negotiated_streams().unwrap(), (10, 10));

    let longest: Vec<u8> = (0..MAX_PLAINTEXT).map(|i| (i % 251) as u8).collect();
    for message in [&b"NG SETUP REQUEST"[..], &longest] {
        gnb.send(3, message).await.unwrap();
        assert_eq!(data(&mut rx).await, (3, NGAP_PPID, message.to_vec()));
        server.send(id, 4, message).await.unwrap();
        let answer = timeout(SOON, gnb.recv()).await.unwrap().unwrap();
        assert_eq!((answer.stream_id, answer.ppid), (4, NGAP_PPID));
        assert_eq!(answer.data, message);
    }

    // One octet more has no place in a record. The association goes on.
    let too_long = [&longest[..], &[0]].concat();
    let refused = server.send(id, 0, &too_long).await.unwrap_err().to_string();
    assert!(refused.contains("16385 octets"), "{refused}");
    assert!(gnb.send(0, &too_long).await.is_err());
    gnb.send(0, b"still here").await.unwrap();
    assert_eq!(data(&mut rx).await.2, b"still here");

    let expected = DtlsCounts {
        opened: 1,
        ..DtlsCounts::default()
    };
    assert_eq!(server.dtls_counts(), expected);
    // The permit is back: only one handshake may run.
    let second = associate(&server).await.unwrap();
    assert_ne!(new_association(&mut rx).await, id);
    drop(second);
}

/// RFC 6083 §4.9: the close_notify comes after everything sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_loses_nothing() {
    let (mut server, mut rx) = listen(true, 1).await;
    let gnb = associate(&server).await.unwrap();
    let id = new_association(&mut rx).await;
    for n in 0..200u32 {
        server
            .send(id, 0, &n.to_be_bytes().repeat(1_000))
            .await
            .unwrap();
    }
    server.close_association(id).unwrap();
    let mut n = 0u32;
    let end = loop {
        match timeout(SOON, gnb.recv()).await.unwrap() {
            Ok(message) => assert_eq!(message.data[..4], n.to_be_bytes()),
            Err(end) => break end,
        }
        n += 1;
    };
    assert_eq!((n, end), (200, Over::Dtls(End::Closed)));
    assert_eq!(closed(&mut rx).await, Over::ClosedHere.to_string());
    assert_eq!(server.num_associations(), 0);

    let gnb = associate(&server).await.unwrap();
    new_association(&mut rx).await;
    for _ in 0..200 {
        gnb.send(0, &[7; 4_000]).await.unwrap();
    }
    gnb.close().await;
    for _ in 0..200 {
        assert_eq!(data(&mut rx).await.2, [7; 4_000]);
    }
    assert_eq!(closed(&mut rx).await, Over::Dtls(End::Closed).to_string());
}

/// The last steps have a time limit: this peer takes nothing, so the close_notify cannot go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_does_not_wait_for_a_peer_that_reads_nothing() {
    let (mut server, mut rx) = listen(true, 1).await;
    let client = by_hand(&server, Keys::Right, |_, _| {}).await.unwrap();
    let id = new_association(&mut rx).await;
    for _ in 0..300 {
        server.send(id, 0, &[7; 8_000]).await.unwrap();
    }
    let start = Instant::now();
    server.close_association(id).unwrap();
    closed(&mut rx).await;
    let took = start.elapsed();
    assert!(
        took >= LAST_STEPS_TIME && took < 2 * LAST_STEPS_TIME,
        "{took:?}"
    );
    drop(client);
}

/// OpenSSL's client sends its Finished under the empty key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finished_under_the_empty_key_is_taken() {
    let (server, mut rx) = listen(true, 1).await;
    let client = by_hand(&server, Keys::ChangedAfterFinished, |_, _| {}).await;
    new_association(&mut rx).await;
    client.unwrap().send(b"NG SETUP REQUEST");
    assert_eq!(data(&mut rx).await.2, b"NG SETUP REQUEST");
}

/// After the handshake the server has no empty key any more: SCTP drops what comes under it and
/// does not acknowledge it. The record itself is right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_under_the_empty_key_is_not_delivered() {
    let (server, mut rx) = listen(true, 1).await;
    let client = by_hand(&server, Keys::NeverChanged, |_, _| {}).await;
    new_association(&mut rx).await;
    let mut client = client.unwrap();
    client.send(b"NG SETUP REQUEST");
    // Longer than SCTP waits before it sends again.
    let nothing = timeout(Duration::from_secs(4), rx.recv()).await;
    assert!(nothing.is_err(), "{nothing:?}");
    assert!(!client.sock.is_acknowledged().unwrap());
}

/// What was queued under the empty key when the server deleted it counts as part of the
/// handshake. This comes together with the acknowledgement that the server waits for before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_queued_under_the_empty_key_ends_the_handshake() {
    const CHANGE_CIPHER_SPEC: u8 = 20;
    // A record of epoch 1 with user data.
    let mut forged = vec![23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 40];
    forged.extend([0; 40]);
    for ppid in [NGAP_DTLS_PPID, NGAP_PPID] {
        let forged = forged.clone();
        let (server, mut rx) = listen(true, 1).await;
        let client = by_hand(&server, Keys::NeverChanged, move |sock, message| {
            if message[0] == CHANGE_CIPHER_SPEC {
                sock.send(&forged, ppid, 0).unwrap();
            }
        });
        assert!(client.await.is_err());
        let expected = DtlsCounts {
            failed: 1,
            ..DtlsCounts::default()
        };
        wait_for_counts(&server, expected).await;
        assert!(rx.try_recv().is_err(), "nothing was reported");
    }
}

/// NGAP without DTLS after DTLS began, from the peer itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_without_dtls_ends_the_association() {
    let (server, mut rx) = listen(true, 1).await;
    let client = by_hand(&server, Keys::Right, |_, _| {}).await;
    new_association(&mut rx).await;
    client.unwrap().sock.send(b"plain", NGAP_PPID, 0).unwrap();
    assert_eq!(closed(&mut rx).await, Over::NoDtls(NGAP_PPID).to_string());
}

/// Each side learns from an alert why the other one refuses its certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_certificate_is_refused_with_an_alert() {
    let (server, mut rx) = listen(true, 1).await;
    let sock = socket(&server, true).await;
    let refused = DtlsAssociation::connect(sock, &stranger(), NGAP_PPID).await;
    let refused = refused.err().unwrap();
    assert!(
        matches!(refused, Over::Dtls(End::Alert(Some(_)))),
        "{refused:?}"
    );

    let sock = socket(&server, true).await;
    let other_name = gnb("amf-2.example");
    let refused = DtlsAssociation::connect(sock, &other_name, NGAP_PPID).await;
    let refused = refused.err().unwrap();
    assert!(
        matches!(refused, Over::Dtls(End::Handshake(_))),
        "{refused:?}"
    );
    let expected = DtlsCounts {
        failed: 2,
        ..DtlsCounts::default()
    };
    wait_for_counts(&server, expected).await;
    assert!(rx.try_recv().is_err(), "nothing was reported");
}

/// A silent peer holds its permit until the deadline. One more is refused meanwhile, alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_peer_gives_its_permit_back() {
    let (server, mut rx) = listen(true, 1).await;
    let start = Instant::now();
    let silent = socket(&server, true).await;
    for refused in 1..=2 {
        // The ABORT can be there before `connect` returns.
        if let Ok(sock) = try_socket(&server, true).await {
            let gnb = DtlsAssociation::connect(sock, &gnb(AMF), NGAP_PPID).await;
            assert!(gnb.is_err());
        }
        let expected = DtlsCounts {
            refused,
            ..DtlsCounts::default()
        };
        wait_for_counts(&server, expected).await;
    }
    let ended = tokio::task::spawn_blocking(move || while message(&silent).is_ok() {});
    let limit = HANDSHAKE_TIME + LAST_STEPS_TIME + Duration::from_secs(1);
    timeout(limit, ended).await.expect("ended").unwrap();
    assert!(start.elapsed() >= HANDSHAKE_TIME, "{:?}", start.elapsed());
    let expected = DtlsCounts {
        refused: 2,
        failed: 1,
        ..DtlsCounts::default()
    };
    wait_for_counts(&server, expected).await;
    assert!(rx.try_recv().is_err(), "nothing was reported");
    let _gnb = associate(&server).await.unwrap();
    new_association(&mut rx).await;
}

/// An association as soon as there is a place for it. A place is free a moment after its end.
async fn associate_soon(server: &KernelSctpServer) -> DtlsAssociation {
    let end = Instant::now() + SOON;
    loop {
        if let Ok(sock) = try_socket(server, true).await {
            if let Ok(gnb) = DtlsAssociation::connect(sock, &gnb(AMF), NGAP_PPID).await {
                return gnb;
            }
        }
        assert!(Instant::now() < end, "no place becomes free");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Without `required`, a peer that can use DTLS and is silent has a limit too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_peers_are_limited_where_dtls_is_allowed_only() {
    let (server, mut rx) = listen(false, 2).await;
    let start = Instant::now();
    let silent = socket(&server, true).await;
    let leaves = socket(&server, true).await;
    for refused in 1..=3 {
        // Kept until it is counted: the server cannot ask a peer that has left.
        let _refused = try_socket(&server, true).await;
        let expected = DtlsCounts {
            refused,
            ..DtlsCounts::default()
        };
        wait_for_counts(&server, expected).await;
    }
    // A peer that cannot use DTLS waits for nothing.
    let _plain = socket(&server, false).await;
    new_association(&mut rx).await;

    drop(leaves);
    let _gnb = associate_soon(&server).await;
    new_association(&mut rx).await;
    assert_eq!(
        server.num_associations(),
        2,
        "the silent one is not reported"
    );

    // After the time of a handshake it is one without DTLS, and its permit is back.
    let reported = timeout(HANDSHAKE_TIME + Duration::from_secs(1), rx.recv()).await;
    assert!(matches!(
        reported.expect("in time"),
        Some(ServerEvent::NewAssociation { .. })
    ));
    assert!(start.elapsed() >= HANDSHAKE_TIME, "{:?}", start.elapsed());
    let _two = [socket(&server, true).await, socket(&server, true).await];
    drop(silent);
    closed(&mut rx).await;
}

/// The first message does not start the time again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_first_message_gets_no_more_time() {
    let (server, mut rx) = listen(false, 1).await;
    let start = Instant::now();
    let late = socket(&server, true).await;
    tokio::time::sleep(HANDSHAKE_TIME / 2).await;
    let mut session = Session::client(&gnb(AMF), Instant::now()).unwrap();
    let Some(Step::Send(hello)) = session.next_step() else {
        panic!("a ClientHello")
    };
    late.send(&hello, NGAP_DTLS_PPID, 0).unwrap();
    let expected = DtlsCounts {
        failed: 1,
        ..DtlsCounts::default()
    };
    wait_for_counts(&server, expected).await;
    let took = start.elapsed();
    let most = HANDSHAKE_TIME + Duration::from_secs(1);
    assert!(took >= HANDSHAKE_TIME && took < most, "{took:?}");
    assert!(rx.try_recv().is_err(), "nothing was reported");
}

/// `max_associations` counts from accept to the end, also what was never reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn associations_in_the_handshake_count_for_the_admission() {
    let turned_away = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&turned_away);
    let admission = Admission {
        allowed_peers: vec!["127.0.0.1".parse().unwrap()],
        max_associations: 3,
        on_refused: Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
        }),
    };
    let (server, mut rx) = listen_for(true, 2, Some(admission)).await;
    let open = associate(&server).await.unwrap();
    new_association(&mut rx).await;
    let silent = [socket(&server, true).await, socket(&server, true).await];

    // Full, with one association reported. The limit of the handshakes is not asked.
    let is_turned_away = |times: usize| {
        let (server, turned_away) = (&server, &turned_away);
        async move {
            let _refused = try_socket(server, true).await;
            let end = Instant::now() + SOON;
            while turned_away.load(Ordering::Relaxed) < times && Instant::now() < end {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(turned_away.load(Ordering::Relaxed), times);
        }
    };
    is_turned_away(1).await;
    assert_eq!(server.num_associations(), 1);
    assert_eq!(server.dtls_counts().refused, 0);

    // A normal end gives the place back before it is reported. Now two silent ones hold both
    // permits, and refusals for that keep no place.
    open.close().await;
    closed(&mut rx).await;
    for refused in 1..=4 {
        // Kept until it is counted: the server cannot ask a peer that has left.
        let _refused = try_socket(&server, true).await;
        let expected = DtlsCounts {
            opened: 1,
            refused,
            ..DtlsCounts::default()
        };
        wait_for_counts(&server, expected).await;
    }
    assert_eq!(turned_away.load(Ordering::Relaxed), 1);

    // Handshakes that failed give theirs back.
    drop(silent);
    let mut all = vec![];
    for _ in 0..3 {
        all.push(associate_soon(&server).await);
        new_association(&mut rx).await;
    }
    let before = turned_away.load(Ordering::Relaxed);
    is_turned_away(before + 1).await;
    assert_eq!(server.num_associations(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_without_sctp_auth() {
    let (server, mut rx) = listen(true, 1).await;
    let plain = try_socket(&server, false).await;
    let expected = DtlsCounts {
        failed: 1,
        ..DtlsCounts::default()
    };
    wait_for_counts(&server, expected).await;
    assert!(rx.try_recv().is_err(), "nothing was reported");
    drop(plain);

    // The gNB does not go on without it either.
    let bind = "127.0.0.1:0".parse().unwrap();
    let plain = KernelSctpServer::bind(bind, SctpServerConfig::default());
    let plain = plain.await.unwrap();
    assert_eq!(associate(&plain).await.err(), Some(Over::NoAuth));
}

/// Without `required` the peer chooses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dtls_can_be_allowed_only() {
    let (mut server, mut rx) = listen(false, 1).await;
    for auth in [false, true] {
        let plain = socket(&server, auth).await;
        plain.send(b"plain", NGAP_PPID, 2).unwrap();
        let id = new_association(&mut rx).await;
        assert_eq!(server.peer_names(id), None);
        assert_eq!(data(&mut rx).await, (2, NGAP_PPID, b"plain".to_vec()));
        server.send(id, 0, b"answer").await.unwrap();
        let answer = tokio::task::spawn_blocking(move || message(&plain));
        assert_eq!(answer.await.unwrap().unwrap(), b"answer");
        closed(&mut rx).await;
    }
    let gnb = associate(&server).await.unwrap();
    let id = new_association(&mut rx).await;
    assert_eq!(server.peer_names(id).unwrap(), [GNB]);
    gnb.send(0, b"protected").await.unwrap();
    assert_eq!(data(&mut rx).await.2, b"protected");
    let expected = DtlsCounts {
        opened: 1,
        unprotected: 2,
        ..DtlsCounts::default()
    };
    assert_eq!(server.dtls_counts(), expected);
}

/// The gNB notices the end of the AMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abort_ends_the_gnbs_side() {
    let (server, _rx) = listen(true, 1).await;
    let gnb: Arc<DtlsAssociation> = Arc::new(associate(&server).await.unwrap());
    let receiving = Arc::clone(&gnb);
    let receiving = tokio::spawn(async move { receiving.recv().await });
    // The peer drops the association: nobody reads what is in it.
    gnb.send(0, b"plain").await.unwrap();
    drop(server);
    gnb.close().await;
    let end = timeout(SOON, receiving).await.unwrap().unwrap();
    assert!(end.is_err());
}

/// Handshakes with a client that sends its Finished under the exported key, under the empty one,
/// and under the exported one before the server has it. That is dropped and has to be sent
/// again, which must cost time only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finished_before_the_key_costs_time_only() {
    let (server, mut rx) = listen(true, 1).await;
    for (keys, most) in [
        (Keys::Right, Duration::from_secs(2)),
        (Keys::ChangedAfterFinished, Duration::from_secs(2)),
        (Keys::TooEarly, SOON),
    ] {
        let start = Instant::now();
        let mut client = by_hand(&server, keys, |_, _| {}).await.unwrap();
        let took = start.elapsed();
        println!("{keys:?}: {took:?}");
        assert!(took < most, "{keys:?}: {took:?}");
        new_association(&mut rx).await;
        client.send(b"NG SETUP REQUEST");
        assert_eq!(data(&mut rx).await.2, b"NG SETUP REQUEST");
        drop(client);
        closed(&mut rx).await;
    }
    assert_eq!(server.dtls_counts().failed, 0);
}

/// Packets of the loopback, read and written past SCTP.
mod raw {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    pub const DATA: u8 = 0;
    pub const INIT: u8 = 1;
    pub const INIT_ACK: u8 = 2;
    pub const COOKIE_ECHO: u8 = 10;
    pub const AUTH: u8 = 15;

    pub struct Wire(OwnedFd);

    impl Wire {
        pub fn open() -> Self {
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_SCTP) };
            assert!(fd >= 0, "CAP_NET_RAW: {}", io::Error::last_os_error());
            let wait = libc::timeval {
                tv_sec: 0,
                tv_usec: 100_000,
            };
            let set = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    std::ptr::from_ref(&wait).cast(),
                    std::mem::size_of_val(&wait) as libc::socklen_t,
                )
            };
            assert_eq!(set, 0);
            Self(unsafe { OwnedFd::from_raw_fd(fd) })
        }

        /// The next SCTP packet from port `from` to port `to` that has a chunk of `kind`.
        pub fn packet(&self, from: u16, to: u16, kind: u8) -> Vec<u8> {
            let end = Instant::now() + Duration::from_secs(5);
            let mut buffer = vec![0u8; 65_536];
            while Instant::now() < end {
                let n = unsafe {
                    libc::recv(
                        self.0.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        0,
                    )
                };
                let Ok(n) = usize::try_from(n) else { continue };
                let ip_header = usize::from(buffer[0] & 15) * 4;
                let packet = &buffer[ip_header..n];
                let ports = [from.to_be_bytes(), to.to_be_bytes()].concat();
                if packet[..4] == ports && chunks(packet).iter().any(|c| c[0] == kind) {
                    return packet.to_vec();
                }
            }
            panic!("no packet with a chunk of type {kind}");
        }

        /// Sends the chunks with a right checksum.
        pub fn send(&self, from: u16, to: u16, tag: &[u8], chunks: &[&[u8]]) {
            let mut packet = [from.to_be_bytes(), to.to_be_bytes()].concat();
            packet.extend(tag);
            packet.extend([0; 4]);
            for chunk in chunks {
                packet.extend(*chunk);
                packet.resize(packet.len().next_multiple_of(4), 0);
            }
            let sum = crc32c(&packet);
            packet[8..12].copy_from_slice(&sum.to_le_bytes());
            let address = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
                },
                sin_zero: [0; 8],
            };
            let sent = unsafe {
                libc::sendto(
                    self.0.as_raw_fd(),
                    packet.as_ptr().cast(),
                    packet.len(),
                    0,
                    std::ptr::from_ref(&address).cast(),
                    std::mem::size_of_val(&address) as libc::socklen_t,
                )
            };
            assert_eq!(sent, packet.len() as isize);
        }
    }

    /// The chunks of a packet, without their padding.
    pub fn chunks(packet: &[u8]) -> Vec<Vec<u8>> {
        let mut all = vec![];
        let mut rest = &packet[12..];
        while rest.len() >= 4 {
            let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
            all.push(rest[..len].to_vec());
            rest = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
        }
        all
    }

    pub fn chunk(packet: &[u8], kind: u8) -> Vec<u8> {
        chunks(packet).into_iter().find(|c| c[0] == kind).unwrap()
    }

    /// CRC32c (RFC 9260 appendix A).
    fn crc32c(data: &[u8]) -> u32 {
        !data.iter().fold(!0u32, |sum, byte| {
            (0..8).fold(sum ^ u32::from(*byte), |sum, _| {
                (sum >> 1) ^ (0x82f6_3b78 * (sum & 1))
            })
        })
    }
}

/// What somebody on the path can do with a captured DATA chunk, and with a handshake of SCTP in
/// the name of the gNB, which RFC 9260 §5.2.2 takes as a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs CAP_NET_RAW"]
async fn packets_of_somebody_on_the_path() {
    let (server, mut rx) = listen(true, 1).await;
    let to = server.local_addr().port();
    let mut client = by_hand(&server, Keys::Right, |_, _| {}).await.unwrap();
    let from = client.sock.local_addr().port();
    new_association(&mut rx).await;

    let wire = raw::Wire::open();
    client.send(b"NG SETUP REQUEST");
    assert_eq!(data(&mut rx).await.2, b"NG SETUP REQUEST");
    let packet = wire.packet(from, to, raw::DATA);
    let (auth, captured) = (
        raw::chunk(&packet, raw::AUTH),
        raw::chunk(&packet, raw::DATA),
    );
    let tag = &packet[4..8];
    // The same with the next TSN and the next number in the stream.
    let mut next = captured.clone();
    for (at, len) in [(4, 4), (10, 2)] {
        let last = at + len - 1;
        next[last] = next[last].wrapping_add(1);
    }
    wire.send(from, to, tag, &[&auth, &captured]);
    wire.send(from, to, tag, &[&captured]);
    wire.send(from, to, tag, &[&auth, &next]);
    wire.send(from, to, tag, &[&next]);
    let nothing = timeout(Duration::from_secs(1), rx.recv()).await;
    assert!(nothing.is_err(), "{nothing:?}");
    // The association takes the gNB's own next message, so none of these counted.
    client.send(b"second");
    assert_eq!(data(&mut rx).await.2, b"second");

    restart(&wire, from, to);
    assert_eq!(closed(&mut rx).await, Over::Restarted.to_string());
    assert_eq!(server.num_associations(), 0);

    // The same in the name of the AMF.
    let sock = socket(&server, true).await;
    let port = sock.local_addr().port();
    let gnb = DtlsAssociation::connect(sock, &gnb(AMF), NGAP_PPID)
        .await
        .unwrap();
    restart(&wire, to, port);
    let end = timeout(SOON, gnb.recv()).await.unwrap();
    assert_eq!(end.unwrap_err(), Over::Restarted);
    assert!(gnb.send(0, b"lost").await.is_err());
}

/// A handshake of SCTP with port `to` in the name of port `from`, which has an association.
fn restart(wire: &raw::Wire, from: u16, to: u16) {
    let mut init = vec![raw::INIT, 0, 0, 20];
    init.extend([9; 4]);
    init.extend(100_000u32.to_be_bytes());
    init.extend([0, 10, 0, 10]);
    init.extend([0, 0, 0, 1]);
    wire.send(from, to, &[0; 4], &[&init]);
    let answer = wire.packet(to, from, raw::INIT_ACK);
    let answer = raw::chunk(&answer, raw::INIT_ACK);
    let mut parameters = &answer[20..];
    let cookie = loop {
        let len = usize::from(u16::from_be_bytes([parameters[2], parameters[3]]));
        if parameters[..2] == [0, 7] {
            break &parameters[4..len];
        }
        parameters = &parameters[len.next_multiple_of(4)..];
    };
    let mut echo = vec![raw::COOKIE_ECHO, 0];
    echo.extend((cookie.len() as u16 + 4).to_be_bytes());
    echo.extend(cookie);
    wire.send(from, to, &answer[4..8], &[&echo]);
}
