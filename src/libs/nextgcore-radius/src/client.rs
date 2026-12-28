//! Requests to a list of servers, and the EAP conversation that they make up.

use crate::packet::{
    eap_header, AccessRequest, Attribute, Code, Response, MAX_PACKET, MAX_VALUE, NAS_IDENTIFIER,
};
use crate::Secret;
use rand::Rng;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{timeout_at, Instant};

const EAP_REQUEST: u8 = 1;
const EAP_RESPONSE: u8 = 2;

/// A server and the secret that this client shares with it.
#[derive(Debug, Clone)]
pub struct Server {
    pub address: SocketAddr,
    pub secret: Secret,
}

/// When a request is sent again (RFC 5080 §2.2.1). Each wait is twice the one before, and up
/// to a tenth shorter or longer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// The first wait.
    pub first: Duration,
    /// No wait is longer (but for the tenth).
    pub longest: Duration,
    /// How often one server gets the request.
    pub attempts: u32,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            first: Duration::from_secs(2),
            longest: Duration::from_secs(16),
            attempts: 3,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// No server gave a valid answer.
    #[error("no RADIUS server answered")]
    NoAnswer,
    /// It is not an EAP response, or not the one to the last EAP request. The conversation
    /// goes on: the right one can still come (RFC 3579 §2.2).
    #[error("the EAP packet is not the response to the last request")]
    NotTheResponse,
    /// The identity, an attribute or the EAP packet does not fit into the packet.
    #[error("the RADIUS request is empty or too long in a part")]
    DoesNotFit,
    /// The server asks for something, but not with an EAP request.
    #[error("the Access-Challenge has no EAP request")]
    NoEapRequest,
    /// The server has accepted or rejected already, or the conversation has failed.
    #[error("the conversation is over")]
    Over,
}

/// What the server says.
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    /// The next EAP request for the peer. `wait` is how long the server wants to give it.
    Challenge {
        eap: Vec<u8>,
        wait: Option<Duration>,
    },
    /// The peer is authenticated. `eap` is what the server sent for it, an EAP Success if the
    /// server follows RFC 3579 §2.6.3. It does not change the decision.
    Accept {
        eap: Vec<u8>,
        attributes: Vec<Attribute>,
    },
    /// The peer is not authenticated, whatever `eap` has.
    Reject { eap: Vec<u8> },
}

/// EAP packets can hold an identity.
impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (name, eap) = match self {
            Self::Challenge { eap, .. } => ("Challenge", eap),
            Self::Accept { eap, .. } => ("Accept", eap),
            Self::Reject { eap } => ("Reject", eap),
        };
        write!(f, "{name}({} octets of EAP)", eap.len())
    }
}

/// The servers of one data network, in the order in which they are asked.
#[derive(Debug)]
pub struct Client {
    servers: Vec<Server>,
    nas_identifier: String,
    timing: Timing,
    /// The server that answered last. A new conversation starts there, so that not each one
    /// waits for a server that is down.
    first: AtomicUsize,
}

impl Client {
    /// `nas_identifier` names this client to the servers (RFC 2865 §4.1 needs a name or an
    /// address in each request).
    pub fn new(servers: Vec<Server>, nas_identifier: String, timing: Timing) -> Self {
        Self {
            servers,
            nas_identifier,
            timing,
            first: AtomicUsize::new(0),
        }
    }

    /// Starts the authentication of `user_name`, which is the identity that the peer gave in
    /// its EAP-Response/Identity. `attributes` go into each request.
    pub fn conversation(
        self: &Arc<Self>,
        user_name: Vec<u8>,
        attributes: Vec<Attribute>,
    ) -> Conversation {
        let mut all = vec![Attribute {
            kind: NAS_IDENTIFIER,
            value: self.nas_identifier.clone().into_bytes(),
        }];
        all.extend(attributes);
        Conversation {
            client: Arc::clone(self),
            user_name,
            attributes: all,
            only_first: None,
            stage: Stage::New,
            server: None,
        }
    }

    /// Sends `request` to one server until it has a valid answer or the attempts are used up.
    async fn ask(&self, number: usize, request: &AccessRequest<'_>) -> Result<Response, Error> {
        let server = &self.servers[number];
        let (identifier, authenticator) = {
            // A generator for keys (RFC 2865 §3: not to be foreseen, and new each time).
            let mut random = rand::rng();
            (random.random::<u8>(), random.random::<[u8; 16]>())
        };
        // The same packet each time: the server knows it again (RFC 5080 §2.2.2).
        let packet = request
            .encode(identifier, &authenticator, &server.secret)
            .ok_or(Error::DoesNotFit)?;
        // A socket of its own, so requests share no identifiers, and only the server gets
        // through to it.
        let socket = match connected_socket(server.address).await {
            Ok(socket) => socket,
            Err(e) => {
                log::warn!("RADIUS server {}: no socket: {e}", number + 1);
                return Err(Error::NoAnswer);
            }
        };
        let mut buffer = vec![0; MAX_PACKET];
        let mut wait = self.timing.first;
        let mut warned = false;
        for _ in 0..self.timing.attempts.max(1) {
            // An error is not the end: the server can be starting again.
            if let Err(e) = socket.send(&packet).await {
                log::debug!("RADIUS server {}: not sent: {e}", number + 1);
            }
            let until = Instant::now() + jittered(wait);
            loop {
                match timeout_at(until, socket.recv(&mut buffer)).await {
                    Err(_) => break,
                    Ok(Ok(length)) => {
                        let datagram = &buffer[..length];
                        let secret = &server.secret;
                        match Response::decode(datagram, identifier, &authenticator, secret) {
                            Some(response) => return Ok(response),
                            None if !warned => {
                                warned = true;
                                log::warn!(
                                    "RADIUS server {}: an answer without a valid authenticator \
                                     is dropped; is the shared secret the same?",
                                    number + 1
                                );
                            }
                            None => {}
                        }
                    }
                    // Nobody listens there. Each such report comes once for a packet sent.
                    Ok(Err(e)) => log::debug!("RADIUS server {}: {e}", number + 1),
                }
            }
            wait = (wait * 2).min(self.timing.longest);
        }
        log::warn!("RADIUS server {} does not answer", number + 1);
        Err(Error::NoAnswer)
    }
}

async fn connected_socket(server: SocketAddr) -> std::io::Result<UdpSocket> {
    let any: SocketAddr = match server {
        SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(any).await?;
    socket.connect(server).await?;
    Ok(socket)
}

fn jittered(wait: Duration) -> Duration {
    wait.mul_f64(rand::rng().random_range(0.9..=1.1))
}

/// The authentication of one peer.
pub struct Conversation {
    client: Arc<Client>,
    user_name: Vec<u8>,
    attributes: Vec<Attribute>,
    only_first: Option<Attribute>,
    stage: Stage,
    /// Which one answered last.
    server: Option<usize>,
}

enum Stage {
    New,
    /// The server has sent an EAP request. The rest of the conversation is with this server:
    /// no other one knows it.
    Challenged {
        server: usize,
        state: Option<Vec<u8>>,
        eap_identifier: u8,
    },
    Over,
}

impl Conversation {
    /// With `attribute` in the first request alone.
    pub fn begins_with(mut self, attribute: Attribute) -> Self {
        self.only_first = Some(attribute);
        self
    }

    /// Sends an EAP response of the peer and waits for what the server says to it. The first
    /// one is the EAP-Response/Identity.
    ///
    /// After an error other than [`Error::NotTheResponse`] the conversation is over, and also
    /// when the caller does not wait for the end of this.
    pub async fn send(&mut self, eap: &[u8]) -> Result<Answer, Error> {
        let Some((EAP_RESPONSE, identifier)) = eap_header(eap) else {
            return Err(Error::NotTheResponse);
        };
        match &self.stage {
            Stage::Challenged { eap_identifier, .. } if *eap_identifier != identifier => {
                return Err(Error::NotTheResponse);
            }
            _ => {}
        }
        let stage = std::mem::replace(&mut self.stage, Stage::Over);
        let mut attributes = self.attributes.clone();
        let (servers, state) = match stage {
            Stage::New => {
                attributes.extend(self.only_first.take());
                let count = self.client.servers.len();
                let first = self.client.first.load(Ordering::Relaxed);
                let order = (0..count).map(|n| (first + n) % count).collect();
                (order, None)
            }
            Stage::Challenged { server, state, .. } => (vec![server], state),
            Stage::Over => return Err(Error::Over),
        };
        let request = AccessRequest {
            user_name: &self.user_name,
            attributes: &attributes,
            state: state.as_deref(),
            eap,
        };
        for server in servers {
            let response = match self.client.ask(server, &request).await {
                Ok(response) => response,
                Err(Error::NoAnswer) => continue,
                Err(e) => return Err(e),
            };
            self.client.first.store(server, Ordering::Relaxed);
            self.server = Some(server);
            return self.take(server, response);
        }
        Err(Error::NoAnswer)
    }

    /// The server that has answered.
    pub fn server(&self) -> Option<SocketAddr> {
        self.server.map(|n| self.client.servers[n].address)
    }

    fn take(&mut self, server: usize, response: Response) -> Result<Answer, Error> {
        let eap = response.eap;
        // The decision is the RADIUS code alone (RFC 3579 §2.6.3).
        Ok(match response.code {
            Code::Accept => Answer::Accept {
                eap,
                attributes: response.attributes,
            },
            Code::Reject => Answer::Reject { eap },
            Code::Challenge => {
                let Some((EAP_REQUEST, eap_identifier)) = eap_header(&eap) else {
                    return Err(Error::NoEapRequest);
                };
                self.stage = Stage::Challenged {
                    server,
                    state: response.state,
                    eap_identifier,
                };
                let wait = response.session_timeout.map(u64::from);
                Answer::Challenge {
                    eap,
                    wait: wait.map(Duration::from_secs),
                }
            }
        })
    }
}

impl std::fmt::Debug for Conversation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.stage {
            Stage::New => "Conversation(new)",
            Stage::Challenged { .. } => "Conversation(challenged)",
            Stage::Over => "Conversation(over)",
        })
    }
}

/// Whether `user_name` can be sent as the identity of a peer.
pub fn fits_as_user_name(user_name: &[u8]) -> bool {
    (1..=MAX_VALUE).contains(&user_name.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::{answer, SECRET};
    use crate::CALLING_STATION_ID;
    use std::sync::Mutex;

    const IDENTITY: [u8; 9] = [2, 1, 0, 9, 1, b'n', b'e', b'm', b'o'];
    const CHALLENGE: [u8; 6] = [1, 7, 0, 6, 4, 1];
    const RESPONSE: [u8; 6] = [2, 7, 0, 6, 4, 9];
    const SUCCESS: [u8; 4] = [3, 7, 0, 4];
    const FAILURE: [u8; 4] = [4, 7, 0, 4];

    type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

    fn quick() -> Timing {
        Timing {
            first: Duration::from_millis(40),
            longest: Duration::from_millis(80),
            attempts: 3,
        }
    }

    /// A server that answers its n-th datagram with what `script` gives for it.
    async fn server(
        script: impl Fn(usize, &[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> (Server, Seen) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let seen = Seen::default();
        let sink = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buffer = [0; 4096];
            for n in 0.. {
                let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
                sink.lock().unwrap().push(buffer[..length].to_vec());
                for datagram in script(n, &buffer[..length]) {
                    socket.send_to(&datagram, from).await.unwrap();
                }
            }
        });
        let secret = Secret::of(SECRET);
        (Server { address, secret }, seen)
    }

    fn client(servers: Vec<Server>) -> Arc<Client> {
        Arc::new(Client::new(servers, "smf-1".to_string(), quick()))
    }

    fn accept(request: &[u8]) -> Vec<Vec<u8>> {
        vec![answer(2, request, &[(79, &SUCCESS)], SECRET)]
    }

    /// The values of the attributes `kind` in a packet.
    fn values(packet: &[u8], kind: u8) -> Vec<Vec<u8>> {
        let (mut at, mut found) = (20, Vec::new());
        while at < packet.len() {
            let size = usize::from(packet[at + 1]);
            if packet[at] == kind {
                found.push(packet[at + 2..at + size].to_vec());
            }
            at += size;
        }
        found
    }

    fn eap_of(answer: &Answer) -> &[u8] {
        match answer {
            Answer::Challenge { eap, .. } | Answer::Accept { eap, .. } | Answer::Reject { eap } => {
                eap
            }
        }
    }

    #[tokio::test]
    async fn a_conversation_with_a_challenge() {
        let (server, seen) = server(|n, request| match n {
            0 => {
                let timeout = 30u32.to_be_bytes();
                let all: [(u8, &[u8]); 3] = [(24, b"state"), (27, &timeout), (79, &CHALLENGE)];
                vec![answer(11, request, &all, SECRET)]
            }
            _ => vec![answer(2, request, &[(79, &SUCCESS), (25, b"c")], SECRET)],
        })
        .await;
        let caller = Attribute {
            kind: CALLING_STATION_ID,
            value: b"999".to_vec(),
        };
        let mut talk = client(vec![server]).conversation(b"nemo".to_vec(), vec![caller]);
        let expected = Answer::Challenge {
            eap: CHALLENGE.to_vec(),
            wait: Some(Duration::from_secs(30)),
        };
        assert_eq!(talk.send(&IDENTITY).await, Ok(expected));

        // Not the response to it: nothing goes to the server, and the right one still can.
        for wrong in [&[2, 8, 0, 6, 4, 9][..], &CHALLENGE, &[2, 7, 0, 9, 4], &[]] {
            assert_eq!(talk.send(wrong).await, Err(Error::NotTheResponse));
        }
        let expected = Answer::Accept {
            eap: SUCCESS.to_vec(),
            attributes: vec![Attribute {
                kind: 25,
                value: b"c".to_vec(),
            }],
        };
        assert_eq!(talk.send(&RESPONSE).await, Ok(expected));
        assert_eq!(talk.send(&RESPONSE).await, Err(Error::Over));

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for (packet, eap, state) in [
            (&seen[0], &IDENTITY[..], vec![]),
            (&seen[1], &RESPONSE[..], vec![b"state".to_vec()]),
        ] {
            assert_eq!(packet[0], 1);
            assert_eq!(values(packet, 1), [b"nemo"]);
            assert_eq!(values(packet, 31), [b"999"]);
            assert_eq!(values(packet, 32), [b"smf-1"]);
            assert_eq!(values(packet, 79), [eap]);
            assert_eq!(values(packet, 24), state);
        }
        assert_ne!(seen[0][4..20], seen[1][4..20], "a new authenticator");
    }

    /// The RADIUS code decides, not the EAP packet, and an Access-Reject needs none.
    #[tokio::test]
    async fn the_code_decides() {
        for (code, attributes, eap, accepted) in [
            (3, vec![(79, &FAILURE[..])], &FAILURE[..], false),
            (3, vec![(79, &SUCCESS[..])], &SUCCESS[..], false),
            (3, vec![], &[], false),
            (2, vec![(79, &FAILURE[..])], &FAILURE[..], true),
        ] {
            let (server, _) =
                server(move |_, request| vec![answer(code, request, &attributes, SECRET)]).await;
            let mut talk = client(vec![server]).conversation(b"nemo".to_vec(), vec![]);
            let said = talk.send(&IDENTITY).await.unwrap();
            assert_eq!(matches!(said, Answer::Accept { .. }), accepted);
            assert_eq!(matches!(said, Answer::Reject { .. }), !accepted);
            assert_eq!(eap_of(&said), eap);
        }
    }

    #[tokio::test]
    async fn a_challenge_needs_an_eap_request() {
        for eap in [None, Some(&SUCCESS[..]), Some(&RESPONSE[..])] {
            let (server, _) = server(move |_, request| {
                let attributes: Vec<_> = eap.map(|eap| (79, eap)).into_iter().collect();
                vec![answer(11, request, &attributes, SECRET)]
            })
            .await;
            let mut talk = client(vec![server]).conversation(b"nemo".to_vec(), vec![]);
            assert_eq!(talk.send(&IDENTITY).await, Err(Error::NoEapRequest));
            assert_eq!(talk.send(&IDENTITY).await, Err(Error::Over));
        }
    }

    #[tokio::test]
    async fn a_lost_request_is_sent_again_unchanged() {
        let (server, seen) = server(|n, request| match n {
            0 | 1 => vec![],
            _ => accept(request),
        })
        .await;
        let mut talk = client(vec![server]).conversation(b"nemo".to_vec(), vec![]);
        assert!(talk.send(&IDENTITY).await.is_ok());
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0], seen[1]);
        assert_eq!(seen[0], seen[2]);
    }

    /// A forged answer does not end the wait for the right one.
    #[tokio::test]
    async fn an_answer_that_is_not_proven_is_as_if_it_had_not_come() {
        let (server, seen) = server(|_, request| {
            let forged = answer(2, request, &[(79, &SUCCESS)], b"guess");
            let right = answer(3, request, &[(79, &FAILURE)], SECRET);
            vec![forged, b"noise".to_vec(), right]
        })
        .await;
        let mut talk = client(vec![server]).conversation(b"nemo".to_vec(), vec![]);
        let said = talk.send(&IDENTITY).await.unwrap();
        assert!(matches!(said, Answer::Reject { .. }));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_next_server_is_asked_and_kept() {
        let (silent, asked) = server(|_, _| vec![]).await;
        let (good, seen) = server(|_, request| accept(request)).await;
        let client = client(vec![silent, good]);
        for _ in 0..2 {
            let mut talk = client.conversation(b"nemo".to_vec(), vec![]);
            let said = talk.send(&IDENTITY).await.unwrap();
            assert!(matches!(said, Answer::Accept { .. }));
        }
        // The second conversation did not wait for the silent one.
        assert_eq!(asked.lock().unwrap().len(), 3);
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    /// An answer with the right proofs from another port does not count.
    #[tokio::test]
    async fn only_the_asked_server_can_answer() {
        let elsewhere = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
                let datagram = accept(&buffer[..length]).remove(0);
                elsewhere.send_to(&datagram, from).await.unwrap();
            }
        });
        let secret = Secret::of(SECRET);
        let client = client(vec![Server { address, secret }]);
        let mut talk = client.conversation(b"nemo".to_vec(), vec![]);
        assert_eq!(talk.send(&IDENTITY).await, Err(Error::NoAnswer));
    }

    /// Only the server that sent the challenge can go on with it.
    #[tokio::test]
    async fn a_challenged_conversation_stays_with_its_server() {
        let (first, asked) = server(|n, request| match n {
            0 => vec![answer(11, request, &[(79, &CHALLENGE)], SECRET)],
            _ => vec![],
        })
        .await;
        let (other, seen) = server(|_, request| accept(request)).await;
        let mut talk = client(vec![first, other]).conversation(b"nemo".to_vec(), vec![]);
        assert!(talk.send(&IDENTITY).await.is_ok());
        assert_eq!(talk.send(&RESPONSE).await, Err(Error::NoAnswer));
        assert_eq!(asked.lock().unwrap().len(), 1 + 3);
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(talk.send(&RESPONSE).await, Err(Error::Over));
    }

    /// Nobody listens at the port, or there is no server at all.
    #[tokio::test]
    async fn no_server_is_no_answer() {
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = closed.local_addr().unwrap();
        drop(closed);
        let secret = Secret::of(SECRET);
        let started = Instant::now();
        for servers in [vec![Server { address, secret }], vec![]] {
            let mut talk = client(servers).conversation(b"nemo".to_vec(), vec![]);
            assert_eq!(talk.send(&IDENTITY).await, Err(Error::NoAnswer));
        }
        // 40, 80 and 80 ms, each less a tenth: a refused packet does not make it hurry.
        assert!(started.elapsed() >= Duration::from_millis(180));
    }

    #[tokio::test]
    async fn an_identity_that_does_not_fit_is_not_sent() {
        let (server, seen) = server(|_, request| accept(request)).await;
        let client = client(vec![server]);
        for (length, fits) in [(0, false), (1, true), (253, true), (254, false)] {
            let name = vec![b'a'; length];
            assert_eq!(fits_as_user_name(&name), fits);
            let said = client.conversation(name, vec![]).send(&IDENTITY).await;
            assert_eq!(said.is_ok(), fits, "{length}");
            if !fits {
                assert_eq!(said, Err(Error::DoesNotFit));
            }
        }
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_wait_varies_by_a_tenth() {
        let waits: Vec<_> = (0..200)
            .map(|_| jittered(Duration::from_secs(10)))
            .collect();
        assert!(waits
            .iter()
            .all(|w| (Duration::from_secs(9)..=Duration::from_secs(11)).contains(w)));
        assert!(waits.iter().any(|w| *w != waits[0]));
    }

    #[tokio::test]
    async fn debug_shows_no_identity_and_no_secret() {
        let secret = Secret::of(SECRET);
        let address = "192.0.2.1:1812".parse().unwrap();
        let client = client(vec![Server { address, secret }]);
        let talk = client.conversation(b"nemo".to_vec(), vec![]);
        let accept = Answer::Accept {
            eap: IDENTITY.to_vec(),
            attributes: vec![],
        };
        let shown = format!("{client:?} {talk:?} {accept:?}");
        for hidden in ["xyzzy", "nemo", "120, 121", "110, 101"] {
            assert!(!shown.contains(hidden), "{shown}");
        }
    }
}
