use super::*;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

const AMF: &str = "amf.example";
const GNB: &str = "gnb-1.example";
const HANDSHAKE: u8 = 22;
const USER_DATA: u8 = 23;

struct Ca {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl Ca {
    fn new() -> Self {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        let issuer = Issuer::new(params, key);
        Self { pem, issuer }
    }

    /// Certificate and key for `name`, valid in the years given.
    fn issue(&self, name: &str, years: (i32, i32)) -> (String, String) {
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(years.0, 1, 1);
        params.not_after = rcgen::date_time_ymd(years.1, 1, 1);
        let key = KeyPair::generate().unwrap();
        let certificate = params.signed_by(&key, &self.issuer).unwrap().pem();
        (certificate, key.serialize_pem())
    }

    fn credentials(&self, name: &str, trusted: &Ca) -> Credentials {
        let (certificate, key) = self.issue(name, (2020, 2100));
        read(&certificate, &key, &trusted.pem).unwrap()
    }
}

fn read(certificate: &str, key: &str, ca: &str) -> Result<Credentials, ConfigError> {
    Credentials::from_pem(
        certificate.as_bytes(),
        key.as_bytes(),
        ca.as_bytes(),
        SystemTime::now(),
    )
}

struct Configs {
    amf: ServerConfig,
    gnb: ClientConfig,
}

impl Configs {
    fn new() -> Self {
        let ca = Ca::new();
        Self {
            amf: ca.credentials(AMF, &ca).server().unwrap(),
            gnb: ca.credentials(GNB, &ca).client(AMF).unwrap(),
        }
    }

    fn pair(&self) -> Pair {
        Pair::new(&self.amf, &self.gnb)
    }
}

/// An SCTP message with the key that authenticates it.
#[derive(Clone)]
struct Message {
    key_id: usize,
    key: Vec<u8>,
    data: Bytes,
}

/// A session and what SCTP-AUTH does for it: an endpoint delivers only what came under a key
/// that it has at that moment.
struct Side {
    session: Session,
    keys: [Option<Vec<u8>>; 2],
    active: usize,
    queue: VecDeque<Message>,
    /// Sent and not acknowledged. SCTP sends these again until the peer takes them.
    unacked: VecDeque<Message>,
    /// Every step taken, by name.
    done: Vec<&'static str>,
    received: Vec<Bytes>,
    end: Option<End>,
    /// Changes the key only after its Finished, as OpenSSL's client does.
    late: bool,
    owes_activation: bool,
}

impl Side {
    fn new(session: Session) -> Self {
        Self {
            session,
            keys: [Some(vec![]), None],
            active: 0,
            queue: VecDeque::new(),
            unacked: VecDeque::new(),
            done: vec![],
            received: vec![],
            end: None,
            late: false,
            owes_activation: false,
        }
    }

    fn sealed(&self, data: Bytes) -> Message {
        Message {
            key_id: self.active,
            key: self.keys[self.active].clone().expect("the active key"),
            data,
        }
    }

    /// SCTP's part. Whether the message is delivered; if not, it is not acknowledged either.
    fn arrives(&mut self, message: Message) -> bool {
        let known = self.keys[message.key_id].as_ref() == Some(&message.key);
        if known {
            self.queue.push_back(message);
        }
        known
    }

    fn read(&mut self) {
        while let Some(message) = self.queue.pop_front() {
            if self.end.is_some() {
                continue;
            }
            match self.session.receive(Instant::now(), &message.data) {
                Ok(data) => self.received.extend(data),
                Err(end) => self.end = Some(end),
            }
        }
    }

    /// Takes the next step, if there is one that can be taken.
    fn step(&mut self) -> bool {
        let waits = matches!(self.session.steps.front(), Some(Step::WaitAcked));
        if waits && !self.unacked.is_empty() {
            return false;
        }
        let Some(step) = self.session.next_step() else {
            return false;
        };
        let name = match step {
            Step::AddKey(key) => {
                assert_eq!(key.as_ref().len(), KEY_LEN);
                self.keys[1] = Some(key.as_ref().to_vec());
                "key"
            }
            Step::Send(record) => {
                assert_eq!(first_record_len(&record), Some(record.len()));
                assert!(record.len() <= MAX_RECORD);
                let name = match (record[0], record[4]) {
                    (HANDSHAKE, 0) => "handshake",
                    (HANDSHAKE, _) => "finished",
                    (CHANGE_CIPHER_SPEC, _) => "ccs",
                    (ALERT, _) => "alert",
                    _ => "other",
                };
                let message = self.sealed(record);
                self.unacked.push_back(message);
                if std::mem::take(&mut self.owes_activation) {
                    self.active = 1;
                }
                name
            }
            Step::WaitAcked => "wait",
            Step::ActivateKey => {
                assert!(self.keys[1].is_some());
                if self.late {
                    self.owes_activation = true;
                } else {
                    self.active = 1;
                }
                "activate"
            }
            Step::RemoveEmptyKey => {
                self.keys[0] = None;
                self.read();
                self.session.empty_key_removed();
                "remove"
            }
        };
        self.done.push(name);
        true
    }
}

struct Pair {
    amf: Side,
    gnb: Side,
    /// Every handshake message on the wire, `true` for one of the gNB.
    seen: Vec<(bool, Bytes)>,
}

impl Pair {
    fn new(amf: &ServerConfig, gnb: &ClientConfig) -> Self {
        let now = Instant::now();
        let permit = HandshakeLimit::new(1, 1).begin(PEER.ip()).unwrap();
        Self {
            amf: Side::new(Session::server(amf, permit, now)),
            gnb: Side::new(Session::client(gnb, now).unwrap()),
            seen: vec![],
        }
    }

    /// One step of one side. Its message goes through `change`.
    fn step(&mut self, change: &mut dyn FnMut(usize, &Bytes) -> Bytes) -> bool {
        for from_gnb in [true, false] {
            let (side, peer) = if from_gnb {
                (&mut self.gnb, &mut self.amf)
            } else {
                (&mut self.amf, &mut self.gnb)
            };
            if side.step() {
                return true;
            }
            let Some(message) = side.unacked.front() else {
                continue;
            };
            let mut message = message.clone();
            message.data = change(self.seen.len(), &message.data);
            if peer.end.is_some() || peer.arrives(message.clone()) {
                side.unacked.pop_front();
                self.seen.push((from_gnb, message.data));
                peer.read();
                return true;
            }
        }
        false
    }

    fn run(&mut self) {
        while self.step(&mut |_, data| data.clone()) {}
    }

    fn open(configs: &Configs) -> Self {
        let mut pair = configs.pair();
        pair.run();
        assert_eq!((&pair.amf.end, &pair.gnb.end), (&None, &None));
        assert!(pair.amf.session.is_open() && pair.gnb.session.is_open());
        pair
    }

    /// `data` from the gNB to the AMF, sealed.
    fn uplink(&mut self, data: &[u8]) -> Message {
        let record = self.gnb.session.send(Instant::now(), data).unwrap();
        self.gnb.sealed(record)
    }

    fn deliver_uplink(&mut self, message: Message) -> bool {
        let arrived = self.amf.arrives(message);
        self.amf.read();
        arrived
    }
}

fn check_data_both_ways(pair: &mut Pair) {
    let message = pair.uplink(b"NG SETUP REQUEST");
    assert!(pair.deliver_uplink(message));
    assert_eq!(pair.amf.received, [&b"NG SETUP REQUEST"[..]]);
    let answer = pair
        .amf
        .session
        .send(Instant::now(), b"NG SETUP RESPONSE")
        .unwrap();
    let answer = pair.amf.sealed(answer);
    assert!(pair.gnb.arrives(answer));
    pair.gnb.read();
    assert_eq!(pair.gnb.received, [&b"NG SETUP RESPONSE"[..]]);
}

#[test]
fn keys_change_around_the_change_cipher_spec() {
    let mut pair = Pair::open(&Configs::new());
    let count = |side: &Side, what| side.done.iter().filter(|d| **d == what).count();
    let tail = |side: &Side| {
        let from = side.done.iter().position(|d| *d == "key").unwrap();
        side.done[from..].to_vec()
    };
    let change = ["wait", "ccs", "wait", "activate"];
    // The certificate, the key exchange and the signature are the three.
    let mut gnb = vec!["key", "handshake", "handshake", "handshake"];
    gnb.extend(change);
    gnb.extend(["finished", "remove"]);
    assert_eq!(tail(&pair.gnb), gnb);
    // The AMF has the key before the gNB's Finished, and sends its own only without key 0.
    let mut amf = vec!["key"];
    amf.extend(change);
    amf.extend(["remove", "finished"]);
    assert_eq!(tail(&pair.amf), amf);
    assert_eq!((count(&pair.amf, "key"), count(&pair.gnb, "key")), (1, 1));

    assert_eq!(pair.amf.keys, pair.gnb.keys);
    assert_eq!((pair.amf.active, pair.gnb.active), (1, 1));
    assert_eq!(pair.amf.keys[0], None);
    assert_eq!(pair.amf.session.peer_names().unwrap(), [GNB]);
    assert_eq!(pair.gnb.session.peer_names().unwrap(), [AMF]);
    assert_eq!(pair.amf.session.deadline(), None);
    check_data_both_ways(&mut pair);
}

/// Compiles only if no crate that comes with `rtc-dtls` implements `PartialEq` for types of `std`.
/// `rkyv` does, and then tests in other crates of the workspace do not compile.
#[test]
fn comparing_types_of_std_needs_no_annotation() {
    let empty: Vec<std::collections::HashMap<String, String>> = Vec::new();
    assert_eq!(empty, vec![]);
}

/// TS 33.210 section 6.2.3 wants ECDHE_RSA too. The files are test material with public keys.
#[test]
fn a_handshake_with_rsa_certificates() {
    macro_rules! material {
        ($name:literal) => {
            include_str!(concat!(
                "../tests/rsa_test_material/test-only-",
                $name,
                ".pem"
            ))
        };
    }
    let ca = material!("ca");
    let amf = read(material!("amf"), material!("amf-key"), ca).unwrap();
    let gnb = read(material!("gnb"), material!("gnb-key"), ca).unwrap();
    let mut pair = Pair::open(&Configs {
        amf: amf.server().unwrap(),
        gnb: gnb.client(AMF).unwrap(),
    });
    let state = pair.amf.session.endpoint.get_connection_state(PEER);
    let suite = state.unwrap().cipher_suite().map(|suite| suite.id());
    assert_eq!(
        suite,
        Some(CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Gcm_Sha256)
    );
    assert_eq!(pair.amf.session.peer_names().unwrap(), [GNB]);
    assert_eq!(pair.gnb.session.peer_names().unwrap(), [AMF]);
    check_data_both_ways(&mut pair);

    let error = read(material!("amf"), material!("gnb-key"), ca).err();
    assert!(matches!(error, Some(ConfigError::KeyMismatch)), "{error:?}");
}

#[test]
fn the_finished_of_the_client_may_come_under_the_empty_key() {
    let mut pair = Configs::new().pair();
    pair.gnb.late = true;
    let mut under = None;
    while pair.step(&mut |_, data| data.clone()) {
        if let Some(finished) = pair.gnb.unacked.iter().find(|m| m.data[4] == 1) {
            under = Some(finished.key_id);
        }
    }
    assert_eq!(under, Some(0));
    assert!(pair.amf.session.is_open() && pair.gnb.session.is_open());
    check_data_both_ways(&mut pair);
}

#[test]
fn data_under_the_empty_key_is_refused_after_the_handshake() {
    let mut pair = Pair::open(&Configs::new());
    let mut message = pair.uplink(b"NG SETUP REQUEST");
    let good = message.clone();
    (message.key_id, message.key) = (0, vec![]);
    assert!(!pair.deliver_uplink(message));
    assert!(pair.amf.received.is_empty());
    // It ends nothing: anybody can send such a message.
    assert!(pair.deliver_uplink(good));
    assert_eq!(pair.amf.received.len(), 1);
}

/// SCTP may have queued a message under key 0 just before the key went.
#[test]
fn the_amf_refuses_data_that_was_queued_before_the_empty_key_went() {
    let mut pair = Configs::new().pair();
    // Up to the AMF's last wait, so that key 0 is still there.
    while pair.amf.session.phase != Phase::RemovingEmptyKey {
        assert!(pair.step(&mut |_, data| data.clone()));
    }
    assert!(!pair.amf.done.contains(&"remove"));
    // A client that does not wait: it gets the AMF's flight early.
    for step in pair.amf.session.steps.clone() {
        if let Step::Send(record) = step {
            pair.gnb.session.receive(Instant::now(), &record).unwrap();
        }
    }
    while pair.gnb.step() {}
    pair.gnb.unacked.clear();
    let mut early = pair.uplink(b"NG SETUP REQUEST");
    (early.key_id, early.key) = (0, vec![]);
    assert!(pair.amf.arrives(early));
    while pair.amf.step() {
        pair.amf.unacked.clear();
    }
    assert_eq!(pair.amf.end, Some(End::DataTooEarly));
    assert!(pair.amf.received.is_empty() && !pair.amf.session.is_open());
}

#[test]
fn the_gnb_refuses_data_that_was_queued_before_the_empty_key_went() {
    let mut pair = Configs::new().pair();
    while pair.gnb.session.phase != Phase::RemovingEmptyKey {
        assert!(pair.step(&mut |_, data| data.clone()));
    }
    assert!(!pair.gnb.done.contains(&"remove"));
    let early = pair.amf.session.send(Instant::now(), b"early").unwrap();
    let result = pair.gnb.session.receive(Instant::now(), &early);
    assert_eq!(result, Err(End::DataTooEarly));
}

#[test]
fn nothing_is_sent_or_named_before_the_session_is_open() {
    let mut pair = Configs::new().pair();
    let now = Instant::now();
    loop {
        for side in [&mut pair.amf, &mut pair.gnb] {
            if !side.session.is_open() {
                assert_eq!(side.session.send(now, b"x"), Err(SendError::NotOpen));
            }
            if side.session.phase != Phase::Open {
                assert_eq!(side.session.peer_names(), None);
            }
        }
        if !pair.step(&mut |_, data| data.clone()) {
            break;
        }
    }
    assert!(pair.amf.session.is_open());
}

#[test]
fn a_record_that_does_not_decrypt_ends_the_open_session() {
    let configs = Configs::new();
    for at in [RECORD_HEADER, RECORD_HEADER + 8, usize::MAX] {
        let mut pair = Pair::open(&configs);
        let mut record = pair.uplink(b"NG SETUP REQUEST").data.to_vec();
        let at = at.min(record.len() - 1);
        record[at] ^= 1;
        let result = pair.amf.session.receive(Instant::now(), &record);
        assert!(matches!(result, Err(End::BadRecord(_))), "{result:?}");
        assert!(pair.amf.session.next_step().is_none());
        let good = pair.uplink(b"x").data;
        let result = pair.amf.session.receive(Instant::now(), &good);
        assert_eq!(result, Err(End::Over));
    }
}

#[test]
fn an_open_session_takes_nothing_of_the_old_epoch() {
    let configs = Configs::new();
    let mut client_hello = configs.pair().gnb.session.steps[0].clone();
    let Step::Send(client_hello) = &mut client_hello else {
        panic!("a ClientHello")
    };
    let alert = [ALERT, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 40];
    let ccs = [
        CHANGE_CIPHER_SPEC,
        0xfe,
        0xfd,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        9,
        0,
        1,
        1,
    ];
    for record in [&client_hello[..], &alert, &ccs] {
        let mut pair = Pair::open(&configs);
        assert!(pair.amf.session.receive(Instant::now(), record).is_err());
        assert!(!pair.amf.session.is_open());
    }
}

#[test]
fn a_bad_record_in_the_handshake_ends_that_handshake_only() {
    let configs = Configs::new();
    let (mut bad, mut good) = (configs.pair(), configs.pair());
    let mut spoilt = false;
    while good.step(&mut |_, data| data.clone()) {
        bad.step(&mut |_, data| data.clone());
        if !spoilt && bad.amf.done.contains(&"key") {
            // Epoch 1, not a record of the gNB.
            let mut record = vec![HANDSHAKE, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 0, 0, 40];
            record.extend([7; 40]);
            // It waits for the ChangeCipherSpec, and is used then.
            let result = bad.amf.session.receive(Instant::now(), &record);
            bad.amf.end = result.err();
            spoilt = true;
        }
    }
    bad.run();
    assert!(
        matches!(bad.amf.end, Some(End::Handshake(_))),
        "{:?}",
        bad.amf.end
    );
    assert!(!bad.amf.session.is_open() && !bad.gnb.session.is_open());
    assert!(good.amf.session.is_open() && good.gnb.session.is_open());
}

#[test]
fn records_are_taken_in_any_order() {
    let mut pair = Pair::open(&Configs::new());
    let mut messages: Vec<_> = (0..500u32).map(|i| pair.uplink(&i.to_be_bytes())).collect();
    // SCTP orders within a stream only: one stream waits for a lost packet, the others go on.
    messages.rotate_left(1);
    for message in messages {
        assert!(pair.deliver_uplink(message));
    }
    assert_eq!(pair.amf.end, None);
    assert_eq!(pair.amf.received.len(), 500);
    assert_eq!(pair.amf.received[499][..], [0; 4]);
}

#[test]
fn a_message_fills_one_record_at_most() {
    let mut pair = Pair::open(&Configs::new());
    for len in [0, 1, MAX_PLAINTEXT] {
        let data = vec![7; len];
        let message = pair.uplink(&data);
        assert_eq!(first_record_len(&message.data), Some(message.data.len()));
        assert_eq!(message.data[0], USER_DATA);
        assert!(message.data.len() <= MAX_RECORD);
        pair.deliver_uplink(message);
        assert_eq!(pair.amf.received.pop().unwrap(), data);
    }
    let too_long = vec![7; MAX_PLAINTEXT + 1];
    assert_eq!(
        pair.gnb.session.send(Instant::now(), &too_long),
        Err(SendError::TooLong(MAX_PLAINTEXT + 1))
    );
    check_data_both_ways(&mut pair);
}

#[test]
fn close_notify_goes_last_and_ends_both_sides() {
    let mut pair = Pair::open(&Configs::new());
    pair.gnb.done.clear();
    pair.gnb.session.close(Instant::now());
    pair.run();
    assert_eq!(pair.gnb.done, ["wait", "alert"]);
    assert_eq!(pair.amf.end, Some(End::Closed));
    assert!(!pair.amf.session.is_open() && !pair.gnb.session.is_open());
}

#[test]
fn both_certificates_are_checked() {
    let (ca, other) = (Ca::new(), Ca::new());
    let amf = |by: &Ca| by.credentials(AMF, &ca).server().unwrap();
    let gnb = |by: &Ca, name| by.credentials(GNB, &ca).client(name).unwrap();
    let run = |amf: &ServerConfig, gnb: &ClientConfig| {
        let mut pair = Pair::new(amf, gnb);
        pair.run();
        assert!(!pair.amf.session.is_open() && !pair.gnb.session.is_open());
        // One side tells the other, which does not answer.
        let steps = pair.amf.done.iter().chain(&pair.gnb.done);
        assert_eq!(steps.filter(|step| **step == "alert").count(), 1);
        (pair.amf.end, pair.gnb.end)
    };
    // 42 is bad_certificate (RFC 5246 section 7.2.2).
    let (amf_end, gnb_end) = run(&amf(&ca), &gnb(&other, AMF));
    assert!(matches!(amf_end, Some(End::Handshake(_))), "{amf_end:?}");
    assert_eq!(gnb_end, Some(End::Alert(Some(42))));

    let (amf_end, gnb_end) = run(&amf(&other), &gnb(&ca, AMF));
    assert!(matches!(gnb_end, Some(End::Handshake(_))), "{gnb_end:?}");
    assert_eq!(amf_end, Some(End::Alert(Some(42))));

    let (_, gnb_end) = run(&amf(&ca), &gnb(&ca, "amf-2.example"));
    assert!(matches!(gnb_end, Some(End::Handshake(_))), "{gnb_end:?}");
}

/// A gNB whose certificate runs out while the program runs.
#[test]
fn an_expired_certificate_of_the_peer_is_refused() {
    let ca = Ca::new();
    let (certificate, key) = ca.issue(GNB, (2020, 2021));
    let then = SystemTime::UNIX_EPOCH + Duration::from_secs(1_590_000_000);
    let old = Credentials::from_pem(
        certificate.as_bytes(),
        key.as_bytes(),
        ca.pem.as_bytes(),
        then,
    );
    let gnb = old.unwrap().client(AMF).unwrap();
    let mut pair = Pair::new(&ca.credentials(AMF, &ca).server().unwrap(), &gnb);
    pair.run();
    assert!(
        matches!(pair.amf.end, Some(End::Handshake(_))),
        "{:?}",
        pair.amf.end
    );
}

/// A client of the library with other settings than ours.
fn foreign_client(ca: &Ca, change: impl Fn(ConfigBuilder) -> ConfigBuilder) -> ClientConfig {
    let builder = ConfigBuilder::default()
        .with_crypto_provider(rtc_crypto::default_provider().unwrap())
        .with_roots_cas(ca.credentials(GNB, ca).cas)
        .with_server_name(AMF.to_owned())
        .with_mtu(MAX_PLAINTEXT - HANDSHAKE_HEADER);
    let handshake = change(builder).build(true, None).unwrap();
    ClientConfig(Config(Arc::new(handshake)))
}

#[test]
fn a_client_without_certificate_or_with_weaker_settings_is_refused() {
    let ca = Ca::new();
    let own = ca.credentials(GNB, &ca).own;
    let amf = ca.credentials(AMF, &ca).server().unwrap();
    let cases: [(&str, ClientConfig); 3] = [
        ("no certificate", foreign_client(&ca, |b| b)),
        (
            "no extended master secret",
            foreign_client(&ca, |b| {
                b.with_certificates(vec![own.clone()])
                    .with_extended_master_secret(ExtendedMasterSecretType::Disable)
            }),
        ),
        (
            "a CBC suite",
            foreign_client(&ca, |b| {
                b.with_certificates(vec![own.clone()])
                    .with_cipher_suites(vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_256_Cbc_Sha])
            }),
        ),
    ];
    for (what, gnb) in cases {
        let mut pair = Pair::new(&amf, &gnb);
        pair.run();
        assert!(
            matches!(pair.amf.end, Some(End::Handshake(_))),
            "{what}: {:?}",
            pair.amf.end
        );
        assert!(!pair.amf.session.is_open(), "{what}");
    }
}

#[test]
fn dtls_1_0_is_refused() {
    let mut pair = Configs::new().pair();
    // client_version is the first field of the ClientHello.
    let at = RECORD_HEADER + HANDSHAKE_HEADER;
    while pair.seen.is_empty() {
        pair.step(&mut |_, data| {
            let mut data = data.to_vec();
            assert_eq!(data[at..at + 2], [0xfe, 0xfd]);
            data[at + 1] = 0xff;
            data.into()
        });
    }
    assert!(
        matches!(pair.amf.end, Some(End::Handshake(_))),
        "{:?}",
        pair.amf.end
    );
}

#[test]
fn settings_that_cannot_work_are_refused() {
    let ca = Ca::new();
    let (certificate, key) = ca.issue(AMF, (2020, 2100));
    let (_, other_key) = ca.issue(AMF, (2020, 2100));
    let (expired, expired_key) = ca.issue(AMF, (2020, 2021));
    let (future, future_key) = ca.issue(AMF, (2090, 2100));
    let error = |c: &str, k: &str, ca: &str| read(c, k, ca).err().map(|e| format!("{e}"));
    let refused = |c: &str, k: &str, ca: &str, why: &str| {
        let error = error(c, k, ca).expect(why);
        assert!(error.contains(why), "{error}");
    };
    assert_eq!(error(&certificate, &key, &ca.pem), None);
    refused(&certificate, &other_key, &ca.pem, "does not belong");
    refused(&expired, &expired_key, &ca.pem, "not valid now");
    refused(&future, &future_key, &ca.pem, "not valid now");
    refused("", &key, &ca.pem, "certificate: nothing usable");
    refused(&certificate, "", &ca.pem, "private key: nothing usable");
    refused(&certificate, &key, "", "CA certificates: nothing usable");
    let sec1 = key.replace("PRIVATE KEY", "EC PRIVATE KEY");
    refused(&certificate, &sec1, &ca.pem, "PKCS#8");
    // No message has a part of the key.
    let cut = key.replace("MIG", "MIH");
    let message = error(&certificate, &cut, &ca.pem).unwrap();
    assert!(!key.lines().any(|line| message.contains(line)));

    let credentials = read(&certificate, &key, &ca.pem).unwrap();
    for name in ["", "192.0.2.1", "amf example"] {
        let result = credentials.client(name).err();
        assert!(matches!(result, Some(ConfigError::Name(_))), "{name:?}");
    }
}

#[test]
fn the_exported_key_is_not_printed() {
    let mut session = Pair::open(&Configs::new()).amf;
    let key = ExportedKey(SecretVec::new(session.keys[1].take().unwrap()));
    assert_eq!(
        format!("{:?}", Step::AddKey(key)),
        "AddKey(ExportedKey(hidden))"
    );
}

#[test]
fn handshakes_are_limited_in_all_and_per_address() {
    let limit = HandshakeLimit::new(3, 2);
    let address = |last| IpAddr::from([192, 0, 2, last]);
    let first = limit.begin(address(1)).unwrap();
    let mapped = "::ffff:192.0.2.1".parse().unwrap();
    let second = limit.begin(mapped).unwrap();
    assert!(limit.begin(address(1)).is_none());
    let _third = limit.begin(address(2)).unwrap();
    assert!(limit.begin(address(3)).is_none());
    drop(first);
    let _fourth = limit.begin(address(3)).unwrap();
    assert!(limit.begin(address(1)).is_none());
    drop(second);
    assert_eq!(limit.lock().len(), 2);
}

#[test]
fn a_permit_is_given_back_when_the_handshake_is_over() {
    let configs = Configs::new();
    let limit = HandshakeLimit::new(1, 1);
    let now = Instant::now();
    let start = || {
        let permit = limit.begin(PEER.ip()).expect("the permit is back");
        let mut pair = configs.pair();
        pair.amf = Side::new(Session::server(&configs.amf, permit, now));
        assert!(limit.begin(PEER.ip()).is_none());
        pair
    };
    let mut pair = start();
    pair.run();
    assert!(pair.amf.session.is_open());
    // The open session is still there, and no handshake any more.
    let mut failed = start().amf.session;
    assert!(failed.receive(now, b"x").is_err());
    let mut late = start().amf.session;
    assert!(late.on_time(now + HANDSHAKE_TIME).is_err());
    let mut closed = start().amf.session;
    closed.close(now);
    drop(start());
    drop(start());
}

#[test]
fn a_slow_handshake_ends() {
    let configs = Configs::new();
    let now = Instant::now();
    let mut session = Session::client(&configs.gnb, now).unwrap();
    let deadline = session.deadline().unwrap();
    assert_eq!(session.on_time(deadline - Duration::from_millis(1)), Ok(()));
    assert_eq!(session.on_time(deadline), Err(End::TimedOut));
    assert!(session.next_step().is_none() && session.deadline().is_none());

    // The library's own timer must not send a flight again: SCTP does that.
    let mut pair = configs.pair();
    pair.step(&mut |_, data| data.clone());
    let nine_seconds = Instant::now() + Duration::from_secs(9);
    assert_eq!(pair.gnb.session.on_time(nine_seconds), Ok(()));
    pair.run();
    assert!(pair.amf.session.is_open());
}

/// A handshake record that carries one fragment.
fn fragment(message: u16, length: u32, offset: u32, data: &[u8]) -> Vec<u8> {
    let mut record = vec![HANDSHAKE, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0];
    record.extend((HANDSHAKE_HEADER as u16 + data.len() as u16).to_be_bytes());
    record.push(1); // ClientHello
    record.extend(&length.to_be_bytes()[1..]);
    record.extend(message.to_be_bytes());
    record.extend(&offset.to_be_bytes()[1..]);
    record.extend(&(data.len() as u32).to_be_bytes()[1..]);
    record.extend(data);
    record
}

#[test]
fn a_handshake_takes_a_limited_number_of_octets() {
    let configs = Configs::new();
    let mut session = configs.pair().amf.session;
    // Messages that never get complete.
    let (mut sent, mut end) = (0, None);
    for i in 0u32.. {
        let record = fragment(1 + (i % 8) as u16, 100_000, i / 8 * 1000, &[0; 1000]);
        sent += record.len();
        if let Err(e) = session.receive(Instant::now(), &record) {
            end = Some(e);
            break;
        }
    }
    assert_eq!(end, Some(End::TooMuch));
    assert!(sent > MAX_HANDSHAKE_BYTES && sent <= MAX_HANDSHAKE_BYTES + 1025);
}

/// Whoever reaches the port can send these, so none of them has a line that is on by default.
#[test]
fn a_peer_cannot_fill_the_log() {
    const UNKNOWN_EXTENSIONS: usize = 1000;
    assert!(nextgcore_core::test_log::init());
    let watch = nextgcore_core::test_log::watch("rtc_dtls");
    let configs = Configs::new();
    let hello = match &configs.pair().gnb.session.steps[0] {
        Step::Send(record) => record[RECORD_HEADER + HANDSHAKE_HEADER..].to_vec(),
        _ => panic!("a ClientHello"),
    };
    // Version, random, session, cookie, suites, compression, extensions.
    let mut at = 2 + 32;
    at += 1 + usize::from(hello[at]);
    at += 1 + usize::from(hello[at]);
    at += 2 + usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    at += 1 + usize::from(hello[at]);
    let mut hello = [hello, [0, 35, 0, 0].repeat(UNKNOWN_EXTENSIONS)].concat();
    let extensions = (hello.len() - at - 2) as u16;
    hello[at..at + 2].copy_from_slice(&extensions.to_be_bytes());
    let hello = fragment(0, hello.len() as u32, 0, &hello);
    let early_data = [23, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0];

    let mut session = configs.pair().amf.session;
    assert_eq!(session.receive(Instant::now(), &hello), Ok(None));
    assert!(session.receive(Instant::now(), &early_data).is_err());

    let lines = watch.records();
    let unknown = |line: &&String| line.contains("Unsupported Extension");
    assert!(lines.iter().filter(unknown).count() >= UNKNOWN_EXTENSIONS);
    assert!(lines.iter().any(|line| line.contains("Unexpected App")));
    let on_by_default: Vec<_> = lines
        .iter()
        .filter(|line| !line.starts_with("DEBUG") && !line.starts_with("TRACE"))
        .collect();
    assert!(on_by_default.is_empty(), "{on_by_default:?}");
}

#[test]
fn a_message_is_exactly_one_record() {
    let configs = Configs::new();
    let hello = match &configs.pair().gnb.session.steps[0] {
        Step::Send(record) => record.to_vec(),
        _ => panic!("a ClientHello"),
    };
    let two = [&hello[..], &hello[..]].concat();
    let longer = [&hello[..], &[0]].concat();
    let shorter = &hello[..hello.len() - 1];
    for message in [&[][..], &hello[..RECORD_HEADER], shorter, &longer, &two] {
        let mut session = configs.pair().amf.session;
        let result = session.receive(Instant::now(), message);
        assert_eq!(result, Err(End::NotOneRecord));
    }
}

/// Corrects the lengths in the headers after the end was cut off, so that the parser of the
/// message itself sees the cut.
fn cut(record: &[u8], len: usize) -> Vec<u8> {
    let mut record = record[..len].to_vec();
    let content = (len - RECORD_HEADER) as u16;
    record[RECORD_HEADER - 2..RECORD_HEADER].copy_from_slice(&content.to_be_bytes());
    if record[0] == HANDSHAKE && len >= RECORD_HEADER + HANDSHAKE_HEADER {
        let body = ((len - RECORD_HEADER - HANDSHAKE_HEADER) as u32).to_be_bytes();
        record[RECORD_HEADER + 1..RECORD_HEADER + 4].copy_from_slice(&body[1..]);
        record[RECORD_HEADER + 9..RECORD_HEADER + 12].copy_from_slice(&body[1..]);
    }
    record
}

/// Whether a handshake in which `change` was applied to message `at` ends well. `None` if the
/// message stayed as it was: its signature can be shorter than the last time.
fn ends_well(configs: &Configs, at: usize, change: &dyn Fn(&[u8]) -> Vec<u8>) -> Option<bool> {
    let mut pair = configs.pair();
    let mut changed = false;
    let mut change = |i: usize, data: &Bytes| {
        if i != at {
            return data.clone();
        }
        let new = change(data);
        changed = new[..] != data[..];
        new.into()
    };
    while pair.step(&mut change) {}
    changed.then(|| pair.amf.session.is_open() && pair.gnb.session.is_open())
}

/// Every message of a handshake cut at every length, and with every octet changed. The point is
/// that nothing panics; besides, no handshake ends well after a change that Finished covers.
#[test]
fn cut_and_changed_messages_are_refused() {
    let configs = Configs::new();
    let mut whole = configs.pair();
    whole.run();
    assert!(whole.amf.session.is_open());
    // Both ClientHello with the HelloVerifyRequest between, five of the AMF, five of the gNB,
    // and ChangeCipherSpec and Finished of the AMF.
    assert_eq!(whole.seen.len(), 15);
    for (at, (_, message)) in whole.seen.iter().enumerate() {
        for len in RECORD_HEADER..message.len() {
            let well = ends_well(&configs, at, &|m| cut(m, len.min(m.len())));
            assert_ne!(well, Some(true), "message {at} cut to {len} octets");
        }
        for octet in 0..message.len() {
            let well = ends_well(&configs, at, &|m| {
                let mut m = m.to_vec();
                if let Some(o) = m.get_mut(octet) {
                    *o ^= if octet % 2 == 0 { 0xff } else { 0x01 };
                }
                m
            });
            // The first ClientHello and the HelloVerifyRequest are not in the transcript
            // (RFC 6347 section 4.2.1), nor are the headers of the plain records.
            if at >= 2 && octet >= RECORD_HEADER {
                assert_ne!(well, Some(true), "message {at}, octet {octet} changed");
            }
        }
    }
}

mod any_octets {
    use super::*;
    use proptest::prelude::*;
    use std::sync::OnceLock;

    fn configs() -> &'static Configs {
        static CONFIGS: OnceLock<Configs> = OnceLock::new();
        CONFIGS.get_or_init(Configs::new)
    }

    proptest! {
        /// Records with a right length and any content, for both sides.
        #[test]
        fn do_not_panic(
            records in prop::collection::vec(
                (20u8..25, 0u8..2, prop::collection::vec(any::<u8>(), 0..300)),
                1..8,
            )
        ) {
            let pair = configs().pair();
            for mut session in [pair.amf.session, pair.gnb.session] {
                for (kind, epoch, content) in &records {
                    let mut record = vec![*kind, 0xfe, 0xfd, 0, *epoch, 0, 0, 0, 0, 0, 0];
                    record.extend((content.len() as u16).to_be_bytes());
                    record.extend(content);
                    let _ = session.receive(Instant::now(), &record);
                }
                prop_assert!(!session.is_open());
            }
        }

        /// The same with a valid fragment header, so that the parsers of the messages see them.
        #[test]
        fn in_a_handshake_message_do_not_panic(
            kind in prop::sample::select(vec![0u8, 1, 2, 3, 4, 11, 12, 13, 14, 15, 16, 20]),
            content in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let pair = configs().pair();
            for mut session in [pair.amf.session, pair.gnb.session] {
                let mut record = fragment(0, content.len() as u32, 0, &content);
                record[RECORD_HEADER] = kind;
                let _ = session.receive(Instant::now(), &record);
                prop_assert!(!session.is_open());
            }
        }
    }
}

/// The server's task moves between threads.
#[test]
fn a_session_is_send() {
    fn check<T: Send>() {}
    check::<Session>();
}
