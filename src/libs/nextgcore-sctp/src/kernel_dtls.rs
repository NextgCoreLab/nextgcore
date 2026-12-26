//! DTLS over the kernel's SCTP (RFC 6083): carries out the [`Step`]s of a [`Session`].
//!
//! A [`Link`] is one association on either side. The AMF's are driven by
//! [`KernelSctpServer`](crate::KernelSctpServer), a gNB has a [`DtlsAssociation`].
//!
//! The kernel delivers nothing under a key that it does not have, and does not acknowledge it
//! either, so the peer sends it again. That is why a Finished that is here before the exported
//! key costs time and nothing else.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use thiserror::Error;
use tokio::sync::Notify;

use crate::dtls::{ClientConfig, End, SendError, Session, Step, MAX_RECORD, NGAP_DTLS_PPID};
use crate::kernel::KernelSctpSocket;
use crate::kernel_io::{Read, Reader, Socket};
use crate::outbound::Outbound;
use crate::ReceivedMessage;

/// How long the last steps of an association may take: the alert, what is on its way, and the
/// SHUTDOWN. Then it is aborted.
pub const LAST_STEPS_TIME: Duration = Duration::from_secs(2);

/// The keys of SCTP-AUTH: the empty one and the exported one.
const EMPTY_KEY: u16 = 0;
const EXPORTED_KEY: u16 = 1;

/// Why an association with DTLS is over.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Over {
    #[error("DTLS: {0}")]
    Dtls(#[from] End),
    #[error("{0}")]
    Sctp(String),
    #[error("a message without DTLS came (PPID {0})")]
    NoDtls(u32),
    #[error("the peer has no SCTP-AUTH for DATA chunks, which DTLS needs")]
    NoAuth,
    /// The peer has lost its keys.
    #[error("the peer restarted the association")]
    Restarted,
    #[error("closed here")]
    ClosedHere,
}

impl Over {
    fn sctp(e: impl std::fmt::Display) -> Self {
        Self::Sctp(e.to_string())
    }
}

/// A [`Session`] that is used by the task that reads and by those that send.
#[derive(Clone)]
pub(crate) struct Shared {
    session: Arc<Mutex<Session>>,
    closed: Arc<Notify>,
}

impl Shared {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the connection; whoever reads carries out the rest.
    pub(crate) fn close(&self) {
        self.lock().close(Instant::now());
        self.closed.notify_one();
    }
}

/// What [`Link::next`] brings.
#[derive(Debug)]
pub(crate) enum Got {
    /// The handshake is over, both ways. Comes once and before any data.
    Open,
    Data {
        stream_id: u16,
        data: Bytes,
    },
}

/// The reading side of an association. It also carries out the steps.
pub(crate) struct Link {
    socket: Arc<Socket>,
    /// What waits for room in the socket, if somebody else sends it.
    outbound: Option<Arc<Outbound>>,
    shared: Shared,
    reader: Reader,
    /// Read before the link was made.
    first: Option<Read>,
    /// Handed out by the session and not done.
    step: Option<Step>,
    /// Waits for [`Read::Dry`].
    is_drying: bool,
    /// The empty key is deleted, and what SCTP has queued is not all read.
    is_draining: bool,
    is_open: bool,
    /// [`Self::finish`] is done.
    is_finished: bool,
}

impl Link {
    pub(crate) fn new(
        socket: Arc<Socket>,
        outbound: Option<Arc<Outbound>>,
        session: Session,
        mut reader: Reader,
        first: Option<Read>,
    ) -> Self {
        reader.limit = MAX_RECORD;
        Self {
            socket,
            outbound,
            shared: Shared {
                session: Arc::new(Mutex::new(session)),
                closed: Arc::default(),
            },
            reader,
            first,
            step: None,
            is_drying: false,
            is_draining: false,
            is_open: false,
            is_finished: false,
        }
    }

    pub(crate) fn shared(&self) -> Shared {
        self.shared.clone()
    }

    /// What the peer sends next, with the steps before it carried out. Nothing is lost when the
    /// future is dropped. After an error comes [`Self::finish`].
    pub(crate) async fn next(&mut self) -> Result<Got, Over> {
        loop {
            let deadline = self.shared.lock().deadline();
            let turn = match deadline {
                None => self.turn().await,
                Some(deadline) => {
                    let turn = tokio::time::timeout_at(deadline.into(), self.turn());
                    match turn.await {
                        Ok(turn) => turn,
                        Err(_) => {
                            let now = Instant::now().max(deadline);
                            self.shared.lock().on_time(now)?;
                            continue;
                        }
                    }
                }
            };
            if let Some(got) = turn? {
                return Ok(got);
            }
        }
    }

    /// Carries out the steps that can be, then waits for one message or event.
    async fn turn(&mut self) -> Result<Option<Got>, Over> {
        if self.shared.lock().is_over() {
            return Err(Over::ClosedHere);
        }
        if let Err(failed) = self.carry_out().await {
            return self.what_came_before(failed);
        }
        if !self.is_open && self.shared.lock().is_open() {
            self.is_open = true;
            return Ok(Some(Got::Open));
        }
        if let Some(first) = self.first.take() {
            return self.take(first);
        }
        if self.is_draining {
            match self.reader.next_now(&self.socket).map_err(Over::Sctp)? {
                Some(read) => return self.take(read),
                // Under the empty key there can be the first pieces of a message whose rest
                // comes under the other one.
                None if !self.reader.is_in_a_message() => {
                    self.is_draining = false;
                    self.shared.lock().empty_key_removed();
                    return Ok(None);
                }
                None => {}
            }
        }
        tokio::select! {
            read = self.reader.next(&self.socket) => self.take(read.map_err(Over::Sctp)?),
            () = self.shared.closed.notified() => Ok(None),
        }
    }

    fn take(&mut self, read: Read) -> Result<Option<Got>, Over> {
        match read {
            Read::Dry => match self.dry() {
                Ok(()) => Ok(None),
                Err(failed) => self.what_came_before(failed),
            },
            Read::Restarted => Err(Over::Restarted),
            // 0 is a peer that names none, such as a tool. It has to show a certificate too.
            Read::Message { ppid, .. } if ppid != NGAP_DTLS_PPID && ppid != 0 => {
                Err(Over::NoDtls(ppid))
            }
            Read::Message {
                stream_id, data, ..
            } => {
                let received = self.shared.lock().receive(Instant::now(), &data);
                Ok(received?.map(|data| Got::Data { stream_id, data }))
            }
        }
    }

    /// A call on the socket has failed. When the peer has ended the association, the kernel only
    /// says "invalid argument" or "broken pipe". The reason, such as an alert, is then in the
    /// queue, so what is there comes first. The step stays, and fails again if it was not the end.
    fn what_came_before(&mut self, failed: Over) -> Result<Option<Got>, Over> {
        loop {
            match self.reader.next_now(&self.socket).map_err(Over::Sctp)? {
                // Belongs to the wait that is over with this.
                Some(Read::Dry) => {}
                Some(read) => return self.take(read),
                None => return Err(failed),
            }
        }
    }

    fn dry(&mut self) -> Result<(), Over> {
        let sock = &self.socket.sock;
        // One wait can bring two events, and the second is then here in the next wait. If it is
        // not true, another one follows.
        if self.is_drying && sock.is_acknowledged().map_err(Over::sctp)? {
            sock.notify_when_dry(false).map_err(Over::sctp)?;
            self.is_drying = false;
        }
        Ok(())
    }

    async fn carry_out(&mut self) -> Result<(), Over> {
        let sock = &self.socket.sock;
        while !self.is_drying && !self.is_draining {
            if self.step.is_none() {
                self.step = self.shared.lock().next_step();
            }
            // The step stays until it is done, for a future that is dropped.
            let Some(step) = &self.step else { break };
            match step {
                Step::AddKey(key) => sock
                    .add_auth_key(EXPORTED_KEY, key.as_ref())
                    .map_err(Over::sctp)?,
                Step::Send(record) => self
                    .socket
                    .send(0, NGAP_DTLS_PPID, record)
                    .await
                    .map_err(|e| Over::Sctp(format!("send error: {e}")))?,
                Step::WaitAcked => {
                    if let Some(outbound) = &self.outbound {
                        outbound.emptied().await;
                    }
                    sock.notify_when_dry(true).map_err(Over::sctp)?;
                    self.is_drying = true;
                }
                Step::ActivateKey => sock.activate_auth_key(EXPORTED_KEY).map_err(Over::sctp)?,
                Step::RemoveEmptyKey => {
                    sock.delete_auth_key(EMPTY_KEY).map_err(Over::sctp)?;
                    self.is_draining = true;
                }
            }
            self.step = None;
        }
        Ok(())
    }

    /// Ends the association after `why`: with the steps that are left (an alert) and a SHUTDOWN,
    /// or with an ABORT when that takes longer than [`LAST_STEPS_TIME`].
    pub(crate) async fn finish(&mut self, why: &Over) {
        if self.is_finished {
            return;
        }
        // Whoever sends learns it, whatever the reason is.
        {
            let mut session = self.shared.lock();
            if !session.is_over() {
                session.close(Instant::now());
            }
        }
        let in_order = match why {
            // Nothing more can be sent.
            Over::Sctp(_) => true,
            // The peer has no key for a close_notify.
            Over::Restarted => false,
            _ => tokio::time::timeout(LAST_STEPS_TIME, self.last_steps())
                .await
                .is_ok(),
        };
        if !in_order {
            if let Err(e) = self.socket.sock.set_abort_on_close() {
                log::warn!("Kernel-SCTP: SO_LINGER: {e}");
            }
        }
        self.is_finished = true;
    }

    async fn last_steps(&mut self) {
        self.step = None;
        self.is_drying = false;
        self.is_draining = false;
        while self.carry_out().await.is_ok() && self.is_drying {
            // What the peer still sends counts no more.
            let gone = match self.reader.next(&self.socket).await {
                Ok(Read::Dry) => self.dry().is_err(),
                read => read.is_err(),
            };
            if gone {
                return;
            }
        }
        if self.socket.sock.shutdown().is_ok() {
            while self.reader.next(&self.socket).await.is_ok() {}
        }
    }
}

/// The association of a gNB with its AMF, under DTLS.
pub struct DtlsAssociation {
    socket: Arc<Socket>,
    shared: Shared,
    link: tokio::sync::Mutex<Link>,
    /// Two messages on one stream leave in the order in which they were sealed.
    sending: tokio::sync::Mutex<()>,
    ppid: u32,
}

impl DtlsAssociation {
    /// Does the handshake on `sock`, which has to be connected and to have
    /// [`KernelSctpSocket::enable_auth`]. `ppid` is what the received messages are given.
    pub async fn connect(
        sock: KernelSctpSocket,
        config: &ClientConfig,
        ppid: u32,
    ) -> Result<Self, Over> {
        if !sock.peer_wants_data_authenticated().map_err(Over::sctp)? {
            return Err(Over::NoAuth);
        }
        let socket = Arc::new(Socket::new(sock).map_err(Over::sctp)?);
        let session = Session::client(config, Instant::now())?;
        let reader = Reader::new(MAX_RECORD, MAX_RECORD);
        let mut link = Link::new(Arc::clone(&socket), None, session, reader, None);
        match link.next().await {
            Ok(_) => Ok(Self {
                socket,
                shared: link.shared(),
                link: tokio::sync::Mutex::new(link),
                sending: tokio::sync::Mutex::default(),
                ppid,
            }),
            Err(why) => {
                link.finish(&why).await;
                Err(why)
            }
        }
    }

    /// The next message. After an error the association is over, and nothing can be sent or
    /// received any more. Dropping it closes the socket. Nothing is lost when the future
    /// is dropped.
    pub async fn recv(&self) -> Result<ReceivedMessage, Over> {
        let mut link = self.link.lock().await;
        loop {
            match link.next().await {
                Ok(Got::Open) => {}
                Ok(Got::Data { stream_id, data }) => {
                    return Ok(ReceivedMessage {
                        stream_id,
                        data,
                        ppid: self.ppid,
                    })
                }
                Err(why) => {
                    link.finish(&why).await;
                    return Err(why);
                }
            }
        }
    }

    /// Sends `data` as one message, as soon as the socket has room.
    pub async fn send(&self, stream_id: u16, data: &[u8]) -> io::Result<()> {
        let _turn = self.sending.lock().await;
        let record = self.shared.lock().send(Instant::now(), data);
        let record = record.map_err(send_error)?;
        self.socket.send(stream_id, NGAP_DTLS_PPID, &record).await
    }

    /// Ends the association: the close_notify after everything sent has arrived, then SHUTDOWN.
    pub async fn close(&self) {
        // What is being sent goes first, unless the peer does not take it.
        let sending = tokio::time::timeout(LAST_STEPS_TIME, self.sending.lock()).await;
        self.shared.close();
        drop(sending);
        self.link.lock().await.finish(&Over::ClosedHere).await;
    }

    /// The DNS names in the AMF's certificate.
    pub fn peer_names(&self) -> Vec<String> {
        self.shared.lock().peer_names().unwrap_or_default()
    }

    /// The negotiated `(inbound, outbound)` stream counts.
    pub fn negotiated_streams(&self) -> crate::Result<(u16, u16)> {
        self.socket.sock.negotiated_streams()
    }
}

pub(crate) fn send_error(e: SendError) -> io::Error {
    let kind = match e {
        SendError::TooLong(_) => io::ErrorKind::InvalidInput,
        SendError::NotOpen => io::ErrorKind::NotConnected,
        SendError::Library(_) => io::ErrorKind::Other,
    };
    io::Error::new(kind, e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtls::{Credentials, HandshakeLimit};

    macro_rules! credentials {
        ($name:literal) => {
            Credentials::from_pem(
                include_bytes!(concat!(
                    "../tests/rsa_test_material/test-only-",
                    $name,
                    ".pem"
                )),
                include_bytes!(concat!(
                    "../tests/rsa_test_material/test-only-",
                    $name,
                    "-key.pem"
                )),
                include_bytes!("../tests/rsa_test_material/test-only-ca.pem"),
                std::time::SystemTime::now(),
            )
            .unwrap()
        };
    }

    /// The client's part up to its Finished, all of it under the empty key.
    fn handshake_under_the_empty_key(sock: &KernelSctpSocket) {
        let config = credentials!("gnb").client("amf.example").unwrap();
        let mut session = Session::client(&config, Instant::now()).unwrap();
        let mut buffer = vec![0; MAX_RECORD];
        loop {
            while let Some(step) = session.next_step() {
                match step {
                    Step::AddKey(key) => sock.add_auth_key(EXPORTED_KEY, key.as_ref()).unwrap(),
                    Step::Send(record) => {
                        sock.send(&record, NGAP_DTLS_PPID, 0).unwrap();
                        // Epoch 1: the Finished.
                        if record[4] == 1 {
                            return;
                        }
                    }
                    _ => {}
                }
            }
            let (n, _, flags) = sock.recv_msg(&mut buffer).unwrap();
            if flags & crate::MSG_NOTIFICATION == 0 {
                session.receive(Instant::now(), &buffer[..n]).unwrap();
            }
        }
    }

    /// A message that SCTP has already queued when the empty key is deleted still counts as
    /// sent under that key. The session is not open before it has seen that message.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_was_queued_under_the_empty_key_is_read_before_the_session_is_open() {
        let listener = KernelSctpSocket::server_with_auth("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = KernelSctpSocket::client_with_auth(listener.local_addr(), None).unwrap();
        let client = Arc::new(client);
        let (accepted, peer) = listener.accept().unwrap();
        let config = credentials!("amf").server().unwrap();
        let permit = HandshakeLimit::new(1, 1).begin(peer.ip()).unwrap();
        let session = Session::server(&config, permit, Instant::now());
        let socket = Arc::new(Socket::new(accepted).unwrap());
        let reader = Reader::new(MAX_RECORD, MAX_RECORD);
        let mut link = Link::new(socket, None, session, reader, None);

        let handshake = Arc::clone(&client);
        let handshake =
            tokio::task::spawn_blocking(move || handshake_under_the_empty_key(&handshake));
        // The second wait is the one after the ChangeCipherSpec. Next comes the deletion.
        let mut waits = 0;
        while waits < 2 {
            link.carry_out().await.unwrap();
            let was_drying = link.is_drying;
            let read = link.reader.next(&link.socket).await.unwrap();
            assert!(link.take(read).unwrap().is_none());
            waits += usize::from(was_drying && !link.is_drying);
        }
        handshake.await.unwrap();
        let mut forged = vec![23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 40];
        forged.extend([0; 40]);
        client.send(&forged, NGAP_DTLS_PPID, 0).unwrap();
        while !client.is_acknowledged().unwrap() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        let end = link.next().await.unwrap_err();
        assert!(matches!(end, Over::Dtls(_)), "{end:?}");
        assert!(!link.is_open);
    }

    /// The server's part up to the client's Certificate, which has to wait for `go_on`. Then it
    /// refuses, and ends the association in order.
    fn refuse_after(
        sock: KernelSctpSocket,
        mut session: Session,
        go_on: std::sync::mpsc::Receiver<()>,
    ) {
        const CERTIFICATE: u8 = 11;
        let mut buffer = vec![0; MAX_RECORD];
        while !session.is_over() {
            let (n, _, flags) = sock.recv_msg(&mut buffer).unwrap();
            if flags & crate::MSG_NOTIFICATION != 0 {
                continue;
            }
            // The type of a handshake message follows the 13 octets of the record header.
            if buffer[0] == 22 && buffer[13] == CERTIFICATE {
                go_on.recv().unwrap();
            }
            let _ = session.receive(Instant::now(), &buffer[..n]);
            while let Some(step) = session.next_step() {
                if let Step::Send(record) = step {
                    sock.send(&record, NGAP_DTLS_PPID, 0).unwrap();
                }
            }
        }
        sock.shutdown().unwrap();
    }

    /// The AMF can refuse the certificate and end the association at any point of the gNB's last
    /// steps. Whichever call fails then, the gNB learns the reason.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_alert_is_reported_when_the_association_is_gone_before_the_next_step() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["gnb-1.example".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let stranger = Credentials::from_pem(
            certificate.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            include_bytes!("../tests/rsa_test_material/test-only-ca.pem"),
            std::time::SystemTime::now(),
        );
        let stranger = stranger.unwrap().client("amf.example").unwrap();
        let amf = credentials!("amf").server().unwrap();

        // Fails next: the look at what is acknowledged, the ChangeCipherSpec, the same look
        // again, the change of the key.
        for stop in 0..4 {
            let bind = "127.0.0.1:0".parse().unwrap();
            let listener = KernelSctpSocket::server_with_auth(bind).unwrap();
            let client = KernelSctpSocket::client_with_auth(listener.local_addr(), None).unwrap();
            let (accepted, peer) = listener.accept().unwrap();
            let permit = HandshakeLimit::new(1, 1).begin(peer.ip()).unwrap();
            let server = Session::server(&amf, permit, Instant::now());
            let (go_on, wait) = std::sync::mpsc::channel();
            let server = tokio::task::spawn_blocking(move || refuse_after(accepted, server, wait));

            let session = Session::client(&stranger, Instant::now()).unwrap();
            let socket = Arc::new(Socket::new(client).unwrap());
            let reader = Reader::new(MAX_RECORD, MAX_RECORD);
            let mut link = Link::new(Arc::clone(&socket), None, session, reader, None);
            let mut place = 0;
            loop {
                link.carry_out().await.unwrap();
                let was_drying = link.is_drying;
                if was_drying {
                    while !socket.sock.is_acknowledged().unwrap() {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    if place == stop {
                        break;
                    }
                    place += 1;
                }
                let read = link.reader.next(&socket).await.unwrap();
                assert!(link.take(read).unwrap().is_none());
                if was_drying && !link.is_drying {
                    if place == stop {
                        break;
                    }
                    place += 1;
                }
            }
            go_on.send(()).unwrap();
            server.await.unwrap();
            while socket.sock.is_acknowledged().is_ok() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }

            let end = link.next().await.unwrap_err();
            assert!(
                matches!(end, Over::Dtls(End::Alert(Some(_)))),
                "stop {stop}: {end:?}"
            );
        }
    }

    /// Without anything from the peer the failed call is the reason.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_step_is_reported_when_nothing_came() {
        let bind = "127.0.0.1:0".parse().unwrap();
        let listener = KernelSctpSocket::server_with_auth(bind).unwrap();
        let client = KernelSctpSocket::client_with_auth(listener.local_addr(), None).unwrap();
        let config = credentials!("gnb").client("amf.example").unwrap();
        let session = Session::client(&config, Instant::now()).unwrap();
        let socket = Arc::new(Socket::new(client).unwrap());
        let reader = Reader::new(MAX_RECORD, MAX_RECORD);
        let mut link = Link::new(socket, None, session, reader, None);
        // There is no such key.
        link.step = Some(Step::ActivateKey);
        let end = link.next().await.unwrap_err();
        assert!(
            matches!(&end, Over::Sctp(e) if e.contains("Invalid argument")),
            "{end:?}"
        );
    }

    /// After a restart by the peer both directions fail at once, and it gets no close_notify.
    #[cfg(feature = "sctp-proto")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_goes_on_after_a_restart() {
        use crate::ServerEvent;
        let bind = "127.0.0.1:0".parse().unwrap();
        let dtls = crate::ServerDtls {
            config: credentials!("amf").server().unwrap(),
            limit: HandshakeLimit::new(1, 1),
            required: true,
        };
        let config = crate::SctpServerConfig::default();
        let mut amf = crate::KernelSctpServer::bind_with_dtls(bind, config, Some(dtls))
            .await
            .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        amf.set_event_sender(tx);
        let sock = KernelSctpSocket::client_with_auth(amf.local_addr(), None).unwrap();
        let config = credentials!("gnb").client("amf.example").unwrap();
        let gnb = DtlsAssociation::connect(sock, &config, 60).await.unwrap();
        let reported = rx.recv().await;
        assert!(matches!(reported, Some(ServerEvent::NewAssociation { .. })));

        gnb.link.lock().await.first = Some(Read::Restarted);
        assert_eq!(gnb.recv().await.unwrap_err(), Over::Restarted);
        let start = Instant::now();
        let sent = gnb.send(0, b"lost").await.unwrap_err();
        assert_eq!(sent.kind(), io::ErrorKind::NotConnected);
        assert_eq!(gnb.recv().await.unwrap_err(), Over::ClosedHere);
        gnb.close().await;
        assert!(
            start.elapsed() < LAST_STEPS_TIME / 4,
            "{:?}",
            start.elapsed()
        );

        drop(gnb);
        match rx.recv().await {
            Some(ServerEvent::AssociationClosed { reason, .. }) => {
                assert_eq!(reason, "SCTP association down");
            }
            other => panic!("expected AssociationClosed, got {other:?}"),
        }
    }

    /// The wait before the close_notify includes the messages that SCTP does not have yet.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_wait_includes_what_the_socket_has_no_room_for() {
        struct Full;
        impl crate::outbound::Wire for Full {
            fn send_now(&self, _: u16, _: &[u8]) -> io::Result<()> {
                Err(io::ErrorKind::WouldBlock.into())
            }
            async fn send(&self, _: u16, _: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }
        let listener = KernelSctpSocket::server("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = KernelSctpSocket::client(listener.local_addr(), None).unwrap();
        let config = credentials!("gnb").client("amf.example").unwrap();
        let session = Session::client(&config, Instant::now()).unwrap();
        let outbound: Arc<Outbound> = Arc::default();
        outbound.send(&Full, 0, b"last message").unwrap();
        let socket = Arc::new(Socket::new(client).unwrap());
        let reader = Reader::new(MAX_RECORD, MAX_RECORD);
        let mut link = Link::new(socket, Some(Arc::clone(&outbound)), session, reader, None);
        link.step = Some(Step::WaitAcked);

        let early = tokio::time::timeout(Duration::from_millis(100), link.carry_out()).await;
        assert!(early.is_err() && !link.is_drying);
        tokio::select! {
            done = link.carry_out() => done.unwrap(),
            reason = outbound.run(&Full) => panic!("{reason}"),
        }
        assert!(link.is_drying);
    }
}
