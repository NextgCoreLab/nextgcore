//! DTLS 1.2 over SCTP (RFC 6083) for N2 (TS 33.501 section 9.2), without the transport.
//!
//! A [`Session`] takes the SCTP messages of one association and gives the [`Step`]s that the
//! transport has to carry out in their order. Its rules for the keys of SCTP-AUTH (RFC 4895):
//!
//! - The handshake runs under the empty key 0, so anybody on the path can write into it. A bad
//!   record ends that association and touches no other.
//! - The exported key is there before the peer needs it. The Finished of the peer may come under
//!   either key: RFC 6083 section 4.8 wants the new one, OpenSSL's client uses the old one.
//! - User data counts only after key 0 is gone and what SCTP held until then has been read. From
//!   then on SCTP delivers nothing without the exported key, so a record that does not decrypt
//!   comes from the peer itself and ends the association.
//!
//! DTLS neither sends again nor drops a record here: SCTP does the one and never needs the other.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use bytes::{Bytes, BytesMut};
use rtc_crypto::{RTCCryptoProvider, SecretVec, SignatureScheme};
use rtc_dtls::cipher_suite::CipherSuiteId;
use rtc_dtls::config::{ClientAuthType, ConfigBuilder, ExtendedMasterSecretType, HandshakeConfig};
use rtc_dtls::crypto::Certificate;
use rtc_dtls::endpoint::{Endpoint, EndpointEvent};
use rtc_shared::TransportProtocol;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::RootCertStore;
use thiserror::Error;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// "3GPP NGAP over DTLS over SCTP" in IANA's registry of payload protocol identifiers.
pub const NGAP_DTLS_PPID: u32 = 66;
/// The longest user message: one DTLS record (RFC 6083 section 3.2).
pub const MAX_PLAINTEXT: usize = 1 << 14;
/// The longest message that SCTP has to carry (RFC 6083 section 4.1).
pub const MAX_RECORD: usize = MAX_PLAINTEXT + 2048 + RECORD_HEADER;
/// How long a handshake may take.
pub const HANDSHAKE_TIME: Duration = Duration::from_secs(10);
/// The most octets taken from a peer before its handshake has ended. It bounds what the peer can
/// make us keep.
pub const MAX_HANDSHAKE_BYTES: usize = 128 * 1024;

const EXPORTER_LABEL: &str = "EXPORTER_DTLS_OVER_SCTP";
const KEY_LEN: usize = 64;
const RECORD_HEADER: usize = 13;
const HANDSHAKE_HEADER: usize = 12;
const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;

/// The library tells peers apart by address. A session has one.
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);

/// Why the settings cannot be used.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("{0}: not readable as PEM: {1}")]
    Pem(&'static str, String),
    #[error("{0}: nothing usable in it")]
    Empty(&'static str),
    #[error("private key: PKCS#8 with RSA, P-256 or P-384 is needed (BEGIN PRIVATE KEY)")]
    KeyType,
    #[error("the private key does not belong to the certificate")]
    KeyMismatch,
    #[error("the certificate is not valid now")]
    NotValidNow,
    #[error("{0:?} is no DNS name")]
    Name(String),
    #[error("DTLS: {0}")]
    Library(String),
}

/// The certificate of this side, its key, and the CAs of the peers.
pub struct Credentials {
    provider: Arc<dyn RTCCryptoProvider>,
    own: Certificate,
    cas: RootCertStore,
}

impl Credentials {
    /// Reads three PEM texts: the certificate with its chain, its key, and the CA certificates.
    pub fn from_pem(
        certificate: &[u8],
        private_key: &[u8],
        ca: &[u8],
        now: SystemTime,
    ) -> Result<Self, ConfigError> {
        let chain = certificates("certificate", certificate)?;
        let key = rustls_pemfile::private_key(&mut &private_key[..])
            .map_err(|e| ConfigError::Pem("private key", e.to_string()))?
            .ok_or(ConfigError::Empty("private key"))?;
        let PrivateKeyDer::Pkcs8(pkcs8) = &key else {
            return Err(ConfigError::KeyType);
        };

        let provider =
            rtc_crypto::default_provider().map_err(|e| ConfigError::Library(e.to_string()))?;
        let signing_key = [
            SignatureScheme::EcdsaP256Sha256,
            SignatureScheme::EcdsaP384Sha384,
            SignatureScheme::RsaPkcs1Sha256,
        ]
        .into_iter()
        .find_map(|scheme| {
            let key = pkcs8.secret_pkcs8_der();
            provider.crypto().import_signing_key(scheme, key).ok()
        })
        .ok_or(ConfigError::KeyType)?;

        let (_, leaf) = X509Certificate::from_der(&chain[0])
            .map_err(|e| ConfigError::Pem("certificate", e.to_string()))?;
        let seconds = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let validity = leaf.validity();
        if seconds < validity.not_before.timestamp() || seconds > validity.not_after.timestamp() {
            return Err(ConfigError::NotValidNow);
        }
        rustls::sign::CertifiedKey::from_der(
            chain.clone(),
            key.clone_key(),
            &rustls::crypto::ring::default_provider(),
        )
        .map_err(|_| ConfigError::KeyMismatch)?;

        let mut cas = RootCertStore::empty();
        for ca in certificates("CA certificates", ca)? {
            cas.add(ca)
                .map_err(|e| ConfigError::Pem("CA certificates", e.to_string()))?;
        }
        Ok(Self {
            provider,
            own: Certificate::from_signing_key(chain, signing_key),
            cas,
        })
    }

    fn config(&self, amf_name: Option<&str>) -> Result<Config, ConfigError> {
        let mut builder = ConfigBuilder::default()
            .with_crypto_provider(self.provider.clone())
            .with_certificates(vec![self.own.clone()])
            // TS 33.210 section 6.2.3: these two shall be supported.
            .with_cipher_suites(vec![
                CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
                CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Gcm_Sha256,
            ])
            .with_extended_master_secret(ExtendedMasterSecretType::Require)
            .with_client_auth(ClientAuthType::RequireAndVerifyClientCert)
            .with_roots_cas(self.cas.clone())
            .with_client_cas(self.cas.clone())
            // The fragment of a handshake message has a header of its own in the record.
            .with_mtu(MAX_PLAINTEXT - HANDSHAKE_HEADER)
            .without_replay_protection()
            .fail_on_discard();
        if let Some(name) = amf_name {
            builder = builder.with_server_name(name.to_owned());
        }
        let handshake = builder
            .build(amf_name.is_some(), None)
            .map_err(|e| ConfigError::Library(e.to_string()))?;
        Ok(Config(Arc::new(handshake)))
    }

    /// The settings of the AMF: every gNB has to show a certificate of these CAs.
    pub fn server(&self) -> Result<ServerConfig, ConfigError> {
        self.config(None).map(ServerConfig)
    }

    /// The settings of a gNB: the AMF's certificate has to name `amf_name`, which also goes out
    /// as SNI.
    pub fn client(&self, amf_name: &str) -> Result<ClientConfig, ConfigError> {
        match ServerName::try_from(amf_name) {
            Ok(ServerName::DnsName(_)) => self.config(Some(amf_name)).map(ClientConfig),
            _ => Err(ConfigError::Name(amf_name.to_owned())),
        }
    }
}

fn certificates(
    what: &'static str,
    pem: &[u8],
) -> Result<Vec<CertificateDer<'static>>, ConfigError> {
    let found = rustls_pemfile::certs(&mut &pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ConfigError::Pem(what, e.to_string()))?;
    if found.is_empty() {
        return Err(ConfigError::Empty(what));
    }
    Ok(found)
}

#[derive(Clone)]
struct Config(Arc<HandshakeConfig>);
/// See [`Credentials::server`].
#[derive(Clone)]
pub struct ServerConfig(Config);
/// See [`Credentials::client`].
#[derive(Clone)]
pub struct ClientConfig(Config);

/// Limits how many handshakes a server runs at the same time. Whoever reaches the port can start
/// one, and each costs memory and signatures.
pub struct HandshakeLimit {
    total: usize,
    per_address: usize,
    running: Mutex<HashMap<IpAddr, usize>>,
}

impl HandshakeLimit {
    pub fn new(total: usize, per_address: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            per_address,
            running: Mutex::default(),
        })
    }

    /// The permission for one handshake with `address`, `None` at a limit.
    pub fn begin(self: &Arc<Self>, address: IpAddr) -> Option<HandshakePermit> {
        // An IPv4 peer of an IPv6 socket is the same peer.
        let address = address.to_canonical();
        let mut running = self.lock();
        if running.values().sum::<usize>() >= self.total
            || running.get(&address).copied().unwrap_or(0) >= self.per_address
        {
            return None;
        }
        *running.entry(address).or_default() += 1;
        Some(HandshakePermit {
            limit: self.clone(),
            address,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Counts as one handshake until it is dropped.
pub struct HandshakePermit {
    limit: Arc<HandshakeLimit>,
    address: IpAddr,
}

impl Drop for HandshakePermit {
    fn drop(&mut self) {
        let mut running = self.limit.lock();
        if let Some(count) = running.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                running.remove(&self.address);
            }
        }
    }
}

/// The endpoint-pair shared secret that both sides derive (RFC 6083 section 4.8).
#[derive(Clone)]
pub struct ExportedKey(SecretVec);

impl AsRef<[u8]> for ExportedKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl std::fmt::Debug for ExportedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExportedKey(hidden)")
    }
}

/// What the transport has to do next.
#[derive(Debug, Clone)]
pub enum Step {
    /// Give SCTP-AUTH this key as key 1. Messages still go out under key 0.
    AddKey(ExportedKey),
    /// Send this as one message on stream 0, ordered.
    Send(Bytes),
    /// Wait until the peer has acknowledged every message sent.
    WaitAcked,
    /// Send under key 1 from now on.
    ActivateKey,
    /// Delete key 0, pass all messages that SCTP has already queued to [`Session::receive`], and
    /// call [`Session::empty_key_removed`]. No step comes before that.
    RemoveEmptyKey,
}

/// Why a session is over. The transport still carries out the steps that are left, an alert at
/// most, and then ends the association.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum End {
    #[error("a message is not one DTLS record")]
    NotOneRecord,
    #[error("the handshake failed: {0}")]
    Handshake(String),
    #[error("the peer sent more than {MAX_HANDSHAKE_BYTES} octets in the handshake")]
    TooMuch,
    #[error("the handshake took longer than {} s", HANDSHAKE_TIME.as_secs())]
    TimedOut,
    #[error("user data came before the empty key was gone")]
    DataTooEarly,
    #[error("a record cannot be used: {0}")]
    BadRecord(String),
    /// The number is the reason (RFC 5246 section 7.2), if it was readable.
    #[error("the peer ended DTLS with an alert ({0:?})")]
    Alert(Option<u8>),
    #[error("the peer closed the DTLS connection")]
    Closed,
    #[error("the DTLS connection is over")]
    Over,
}

/// Why a message was not sent. The session goes on.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SendError {
    #[error("{0} octets do not fit in one DTLS record of {MAX_PLAINTEXT}")]
    TooLong(usize),
    #[error("DTLS is not ready for user data")]
    NotOpen,
    #[error("DTLS: {0}")]
    Library(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Handshake,
    /// Both Finished are right, key 0 may still be in use.
    RemovingEmptyKey,
    Open,
    Over,
}

/// The DTLS connection of one SCTP association.
pub struct Session {
    endpoint: Endpoint,
    is_client: bool,
    phase: Phase,
    steps: VecDeque<Step>,
    /// `RemoveEmptyKey` was handed out and not confirmed.
    removing: bool,
    key_added: bool,
    /// Octets received before the session was open.
    received: usize,
    deadline: Instant,
    permit: Option<HandshakePermit>,
}

impl Session {
    /// The gNB's side. The first steps are there at once.
    pub fn client(config: &ClientConfig, now: Instant) -> Result<Self, End> {
        let mut session = Self::new(None, now);
        session
            .endpoint
            .connect(now, PEER, config.0 .0.clone(), None)
            .map_err(|e| End::Handshake(e.to_string()))?;
        session.add_steps()?;
        Ok(session)
    }

    /// The AMF's side.
    pub fn server(config: &ServerConfig, permit: HandshakePermit, now: Instant) -> Self {
        let mut session = Self::new(Some(config.0 .0.clone()), now);
        session.permit = Some(permit);
        session
    }

    fn new(server: Option<Arc<HandshakeConfig>>, now: Instant) -> Self {
        Self {
            is_client: server.is_none(),
            endpoint: Endpoint::new(PEER, TransportProtocol::UDP, server),
            phase: Phase::Handshake,
            steps: VecDeque::new(),
            removing: false,
            key_added: false,
            received: 0,
            deadline: now + HANDSHAKE_TIME,
            permit: None,
        }
    }

    /// Takes one SCTP message and returns the user data in it.
    pub fn receive(&mut self, now: Instant, message: &[u8]) -> Result<Option<Bytes>, End> {
        let result = self.take(now, message);
        if let Err(end) = &result {
            self.end(end);
        }
        result
    }

    fn take(&mut self, now: Instant, message: &[u8]) -> Result<Option<Bytes>, End> {
        self.on_time(now)?;
        if self.phase == Phase::Over {
            return Err(End::Over);
        }
        if first_record_len(message) != Some(message.len()) {
            return Err(End::NotOneRecord);
        }
        if self.phase != Phase::Open {
            self.received += message.len();
            if self.received > MAX_HANDSHAKE_BYTES {
                return Err(End::TooMuch);
            }
        }

        let events = self
            .endpoint
            .read(now, PEER, None, BytesMut::from(message))
            .map_err(|e| match self.phase {
                _ if message[0] == ALERT => End::Alert(plain_alert(message)),
                Phase::Handshake => End::Handshake(e.to_string()),
                _ => End::BadRecord(e.to_string()),
            })?;
        let mut data = None;
        for event in events {
            match event {
                EndpointEvent::HandshakeComplete => self.phase = Phase::RemovingEmptyKey,
                EndpointEvent::ApplicationData(_) if self.phase != Phase::Open => {
                    return Err(End::DataTooEarly);
                }
                EndpointEvent::ApplicationData(d) => data = Some(d.freeze()),
                EndpointEvent::PeerClosed => return Err(End::Closed),
                _ => {}
            }
        }
        self.add_steps()?;
        Ok(data)
    }

    /// The next thing to do, if any.
    pub fn next_step(&mut self) -> Option<Step> {
        if self.removing {
            return None;
        }
        let step = self.steps.pop_front();
        self.removing = matches!(step, Some(Step::RemoveEmptyKey));
        step
    }

    /// [`Step::RemoveEmptyKey`] is done, the reading included.
    pub fn empty_key_removed(&mut self) {
        if std::mem::take(&mut self.removing) && self.phase == Phase::RemovingEmptyKey {
            self.phase = Phase::Open;
            self.permit = None;
        }
    }

    /// Whether user data can be sent: the handshake is over and no step is left.
    pub fn is_open(&self) -> bool {
        self.phase == Phase::Open && self.steps.is_empty()
    }

    /// Whether the connection has ended. Steps can be left.
    pub fn is_over(&self) -> bool {
        self.phase == Phase::Over
    }

    /// The record that carries `data`, to be sent as one message on any stream.
    pub fn send(&mut self, now: Instant, data: &[u8]) -> Result<Bytes, SendError> {
        if !self.is_open() {
            return Err(SendError::NotOpen);
        }
        if data.len() > MAX_PLAINTEXT {
            return Err(SendError::TooLong(data.len()));
        }
        self.endpoint
            .write(now, PEER, data)
            .map_err(|e| SendError::Library(e.to_string()))?;
        self.records()
            .pop()
            .ok_or_else(|| SendError::Library("no record".to_owned()))
    }

    /// Ends the connection. The steps that follow send the close_notify after everything sent
    /// before has arrived (RFC 6083 section 4.9).
    pub fn close(&mut self, now: Instant) {
        if self.is_open() {
            self.endpoint.stop(now, PEER);
            self.steps.push_back(Step::WaitAcked);
            let records = self.records();
            self.steps.extend(records.into_iter().map(Step::Send));
        } else {
            self.steps.clear();
        }
        self.phase = Phase::Over;
        self.removing = false;
        self.permit = None;
    }

    /// When [`Session::on_time`] has to be called at the latest.
    pub fn deadline(&self) -> Option<Instant> {
        matches!(self.phase, Phase::Handshake | Phase::RemovingEmptyKey).then_some(self.deadline)
    }

    /// Ends a handshake that takes too long.
    pub fn on_time(&mut self, now: Instant) -> Result<(), End> {
        if self.deadline().is_some_and(|deadline| now >= deadline) {
            self.end(&End::TimedOut);
            return Err(End::TimedOut);
        }
        Ok(())
    }

    /// The DNS names in the peer's verified certificate. `None` before the session is open.
    pub fn peer_names(&self) -> Option<Vec<String>> {
        if self.phase != Phase::Open {
            return None;
        }
        let state = self.endpoint.get_connection_state(PEER)?;
        let (_, certificate) = X509Certificate::from_der(state.peer_certificates.first()?).ok()?;
        let names = certificate.subject_alternative_name().ok().flatten();
        let names = names.iter().flat_map(|names| &names.value.general_names);
        Some(
            names
                .filter_map(|name| match name {
                    GeneralName::DNSName(name) => Some((*name).to_owned()),
                    _ => None,
                })
                .collect(),
        )
    }

    /// Turns what the library wants to send into steps, with the changes of the key around the
    /// ChangeCipherSpec (RFC 6083 sections 4.7 and 4.8).
    fn add_steps(&mut self) -> Result<(), End> {
        if !self.key_added {
            // An error only says that there is no master secret yet.
            let state = self.endpoint.get_connection_state(PEER);
            let key = state.and_then(|state| {
                state
                    .export_keying_material(EXPORTER_LABEL, &[], KEY_LEN)
                    .ok()
            });
            if let Some(key) = key {
                self.steps.push_back(Step::AddKey(ExportedKey(key)));
                self.key_added = true;
            }
        }
        for record in self.records() {
            if record[0] != CHANGE_CIPHER_SPEC {
                self.steps.push_back(Step::Send(record));
                continue;
            }
            if !self.key_added {
                return Err(End::Handshake("no key to export".to_owned()));
            }
            self.steps.extend([
                Step::WaitAcked,
                Step::Send(record),
                Step::WaitAcked,
                Step::ActivateKey,
            ]);
            if !self.is_client {
                // The client's Finished is here. The own one follows when key 0 is gone, and a
                // client sends no user data before it has that.
                self.steps.push_back(Step::RemoveEmptyKey);
            }
        }
        if self.is_client && self.phase == Phase::RemovingEmptyKey {
            self.steps.push_back(Step::RemoveEmptyKey);
        }
        Ok(())
    }

    /// What the library has queued, one record each.
    fn records(&mut self) -> Vec<Bytes> {
        let mut records = vec![];
        while let Some(datagram) = self.endpoint.poll_transmit() {
            let mut rest = datagram.message;
            while let Some(len) = first_record_len(&rest) {
                records.push(rest.split_to(len).freeze());
            }
        }
        records
    }

    /// Keeps only the alert that tells the peer.
    fn end(&mut self, end: &End) {
        let records = self.records();
        self.steps.clear();
        if !matches!(end, End::Alert(_) | End::Over) {
            let alerts = records.into_iter().filter(|record| record[0] == ALERT);
            self.steps.extend(alerts.map(Step::Send));
        }
        self.phase = Phase::Over;
        self.removing = false;
        self.permit = None;
    }
}

/// The length of the record that `message` begins with, if all of it is there.
fn first_record_len(message: &[u8]) -> Option<usize> {
    let content = message.get(RECORD_HEADER - 2..RECORD_HEADER)?;
    let len = RECORD_HEADER + usize::from(u16::from_be_bytes([content[0], content[1]]));
    (message.len() >= len).then_some(len)
}

/// The description in an alert of epoch 0, which is not encrypted.
fn plain_alert(record: &[u8]) -> Option<u8> {
    (record.len() == RECORD_HEADER + 2 && record[3..5] == [0, 0]).then(|| record[14])
}

#[cfg(test)]
#[path = "dtls_tests.rs"]
mod tests;
