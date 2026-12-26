//! A PFCP Session Establishment whose answer is late, lost, or read by nobody (#3169).

use super::session_release::{create, until};
use super::*;
use pfcp_path::{pfcp_cause, pfcp_message_type as t, PfcpClient};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Answers {
    Now,
    /// Applied, and the answer kept for the test to send.
    Later,
    /// Refused, and the answer kept.
    RefusedLater,
}

/// What the UPF has and does.
struct State {
    /// UP F-SEID to CP F-SEID.
    sessions: BTreeMap<u64, u64>,
    next: u64,
    answers: Answers,
    /// Whether a session replaces the one with its CP F-SEID.
    replaces: bool,
    /// How many Created PDRs its answer has.
    created: u8,
    kept: Vec<Vec<u8>>,
    seen: Vec<u8>,
}

pub(super) struct Upf {
    client: Arc<PfcpClient>,
    socket: Arc<tokio::net::UdpSocket>,
    smf: std::net::SocketAddr,
    state: Arc<Mutex<State>>,
    tasks: [tokio::task::JoinHandle<()>; 2],
    _n4: Option<crate::context::TestLockGuard>,
}

impl Drop for Upf {
    fn drop(&mut self) {
        self.tasks.iter().for_each(|t| t.abort());
        if self._n4.is_some() {
            pfcp_path::clear_global_upf_for_test();
        }
    }
}

impl State {
    /// The response type and body to a request.
    fn handle(&mut self, kind: u8, seid: u64, body: &[u8]) -> (u8, Vec<u8>) {
        let cause = |c: u8| vec![0, 19, 0, 1, c];
        if kind == t::SESSION_DELETION_REQUEST {
            let had = self.sessions.remove(&seid).is_some();
            let c = if had {
                pfcp_cause::REQUEST_ACCEPTED
            } else {
                pfcp_cause::SESSION_CONTEXT_NOT_FOUND
            };
            return (t::SESSION_DELETION_RESPONSE, cause(c));
        }
        assert_eq!(kind, t::SESSION_ESTABLISHMENT_REQUEST);
        if self.answers == Answers::RefusedLater {
            let refused = cause(pfcp_cause::REQUEST_REJECTED);
            return (t::SESSION_ESTABLISHMENT_RESPONSE, refused);
        }
        let f_seid = pfcp_path::find_ie(body, n4_build::pfcp_ie::F_SEID).unwrap();
        let cp = u64::from_be_bytes(f_seid[1..9].try_into().unwrap());
        if self.replaces {
            self.sessions.retain(|_, c| *c != cp);
        }
        self.next += 1;
        self.sessions.insert(self.next, cp);
        let mut answer = cause(pfcp_cause::REQUEST_ACCEPTED);
        answer.extend([0, 57, 0, 13, 2]);
        answer.extend(self.next.to_be_bytes());
        answer.extend([127, 0, 0, 1]);
        // Created PDR n with F-TEID 0x1000 + n.
        for n in 1..=self.created {
            answer.extend([0, 8, 0, 19, 0, 56, 0, 2, 0, n, 0, 21, 0, 9, 1]);
            answer.extend([0, 0, 0x10, n, 127, 0, 0, 1]);
        }
        (t::SESSION_ESTABLISHMENT_RESPONSE, answer)
    }
}

impl Upf {
    /// An associated UPF. An establishment is given up after `t1`.
    pub(super) async fn start(t1: Duration) -> Self {
        let n4 = pfcp_path::N4_TEST_LOCK.lock().await;
        smf_context_init(64, 256, 512);
        let upf = Self::another(t1, Some(n4)).await;
        pfcp_path::set_global_pool(vec![upf.client.clone()]);
        upf
    }

    async fn another(t1: Duration, n4: Option<crate::context::TestLockGuard>) -> Self {
        let bind = || tokio::net::UdpSocket::bind("127.0.0.1:0");
        let socket = Arc::new(bind().await.unwrap());
        let smf = Arc::new(bind().await.unwrap());
        let state = Arc::new(Mutex::new(State {
            sessions: BTreeMap::new(),
            next: 0x3169,
            answers: Answers::Now,
            replaces: true,
            created: 1,
            kept: Vec::new(),
            seen: Vec::new(),
        }));
        let (upf, model) = (socket.clone(), state.clone());
        let serving = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut answered = std::collections::HashSet::new();
            while let Ok((len, from)) = upf.recv_from(&mut buf).await {
                let h = pfcp_path::parse_wire_header(&buf[..len]).unwrap();
                // A retransmission is not a second request.
                if !answered.insert(h.sequence_number) {
                    continue;
                }
                let answer = {
                    let mut model = model.lock().unwrap();
                    model.seen.push(h.msg_type);
                    let (kind, body) = model.handle(h.msg_type, h.seid, &buf[h.body_offset..len]);
                    let answer = pfcp_path::encode_wire_message(
                        kind,
                        Some(h.seid),
                        h.sequence_number,
                        &body,
                    );
                    if kind == t::SESSION_ESTABLISHMENT_RESPONSE && model.answers != Answers::Now {
                        model.kept.push(answer);
                        continue;
                    }
                    answer
                };
                let _ = upf.send_to(&answer, from).await;
            }
        });
        let client = Arc::new(
            PfcpClient::new(smf.clone(), socket.local_addr().unwrap(), [127, 0, 0, 1])
                .with_establishment_timer_for_test(t1, 1),
        );
        client.set_assoc_state_for_test(true, None, None).await;
        let address = smf.local_addr().unwrap();
        let listener = spawn_pfcp_listener(smf, vec![client.clone()]);
        Upf {
            client,
            socket,
            smf: address,
            state,
            tasks: [serving, listener],
            _n4: n4,
        }
    }

    pub(super) fn set(&self, answers: Answers, replaces: bool) {
        let mut state = self.state.lock().unwrap();
        (state.answers, state.replaces) = (answers, replaces);
    }

    fn sessions(&self) -> usize {
        self.state.lock().unwrap().sessions.len()
    }

    /// The message types received since the last call.
    fn seen(&self) -> Vec<u8> {
        std::mem::take(&mut self.state.lock().unwrap().seen)
    }

    /// Send the kept answers, from `socket`.
    async fn send_kept(&self, socket: &tokio::net::UdpSocket) {
        let kept = self.state.lock().unwrap().kept.clone();
        for answer in kept {
            socket.send_to(&answer, self.smf).await.unwrap();
        }
    }

    /// Associated again, its sessions kept.
    pub(super) async fn associated_again(&self) {
        self.client.set_assoc_state_for_test(true, None, None).await;
    }
}

const PATIENCE: Duration = Duration::from_secs(60);

/// `(records, those without an answer)`, as `/metrics` has them.
fn gauges() -> (usize, usize) {
    let mut out = String::new();
    n4_release::render(&mut out);
    let value = |name: &str| {
        let line = out.lines().find(|l| l.starts_with(name)).unwrap();
        line.rsplit(' ').next().unwrap().parse().unwrap()
    };
    (
        value("smf_n4_deletions_unconfirmed "),
        value("smf_n4_establishments_unanswered "),
    )
}

fn addresses() -> u32 {
    smf_self().read().unwrap().ipv4_pool.active_count()
}

fn held() -> usize {
    smf_self().read().unwrap().ipv4_pool.held_after_release()
}

/// A create the UPF does not answer in time.
pub(super) async fn unanswered_create(supi: &str) {
    let request = create(supi, 5, 1, 1, "s", "INITIAL_REQUEST");
    let resp = handle_sm_context_create(&request).await;
    assert_eq!(resp.status, 504);
    side_effects_settled().await;
}

async fn settled(upf: &Upf, before: u32) {
    until("the record ends", || gauges() == (0, 0)).await;
    assert_eq!(upf.sessions(), 0, "the UPF has nothing left");
    assert_eq!((addresses(), held()), (before, 0), "the address is free");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_names_the_session_to_delete_3169() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = Upf::start(Duration::from_millis(20)).await;
    let before = addresses();
    upf.set(Answers::Later, true);
    unanswered_create("imsi-001010000031690").await;
    assert_eq!((upf.sessions(), gauges()), (1, (1, 1)));
    assert_eq!((addresses(), held()), (before + 1, 1), "not given out");

    // Only the UPF the request went to can answer it.
    upf.associated_again().await;
    let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    upf.send_kept(&other).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let answer = upf.state.lock().unwrap().kept[0].clone();
    let from = other.local_addr().unwrap();
    upf.client.on_datagram(&answer, from).await;
    assert_eq!((upf.sessions(), gauges()), (1, (1, 1)));

    upf.send_kept(&upf.socket).await;
    settled(&upf, before).await;
    let (est, del) = (
        t::SESSION_ESTABLISHMENT_REQUEST,
        t::SESSION_DELETION_REQUEST,
    );
    assert_eq!(upf.seen(), [est, del], "nothing was asked again");

    // A refusal, however late, leaves nothing to delete.
    upf.set(Answers::RefusedLater, true);
    unanswered_create("imsi-001010000031691").await;
    assert_eq!((held(), gauges()), (1, (1, 1)));
    upf.state.lock().unwrap().kept.remove(0);
    upf.send_kept(&upf.socket).await;
    settled(&upf, before).await;
    assert_eq!(upf.seen(), [est]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_upf_that_never_answered_is_asked_again_3169() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = Upf::start(Duration::from_millis(20)).await;
    let before = addresses();
    let (est, del) = (
        t::SESSION_ESTABLISHMENT_REQUEST,
        t::SESSION_DELETION_REQUEST,
    );

    // A UPF that replaces a session by its CP F-SEID, also over a restart of the SMF.
    for restart in [false, true] {
        upf.set(Answers::Later, true);
        unanswered_create("imsi-001010000031692").await;
        if restart {
            let records = serde_json::to_value(n4_release::snapshot()).unwrap();
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            n4_release::retain_for_test(&Default::default(), &ctx.ipv4_pool);
            for a in records.as_array().unwrap() {
                let a = a["address"].as_str().unwrap().parse().unwrap();
                assert!(ctx.ipv4_pool.reserve(a));
            }
            let records = serde_json::from_value(records).unwrap();
            n4_release::restore(records, &ctx.ipv4_pool, |_| false);
        }
        assert_eq!((held(), gauges()), (1, (1, 1)), "restart={restart}");
        n4_release::retry(&upf.client).await;
        assert_eq!(upf.seen(), [est], "not without an association");
        upf.set(Answers::Now, true);
        upf.associated_again().await;
        n4_release::retry(&upf.client).await;
        assert_eq!(upf.seen(), [est, est, del, del], "restart={restart}");
        settled(&upf, before).await;
    }

    // One that keeps both: the first is not known to be gone, until it is named.
    upf.state.lock().unwrap().kept.clear();
    upf.set(Answers::Later, false);
    unanswered_create("imsi-001010000031693").await;
    upf.set(Answers::Now, false);
    upf.associated_again().await;
    upf.seen();
    n4_release::retry(&upf.client).await;
    assert_eq!(upf.seen(), [est, est, del, del]);
    assert_eq!((upf.sessions(), held(), gauges()), (1, 1, (1, 1)));
    n4_release::retry(&upf.client).await;
    assert!(upf.seen().is_empty(), "asking again tells nothing");
    upf.send_kept(&upf.socket).await;
    settled(&upf, before).await;

    // One that lost its sessions has none.
    upf.set(Answers::Later, true);
    unanswered_create("imsi-001010000031694").await;
    upf.state.lock().unwrap().sessions.clear();
    n4_release::sessions_lost(&upf.client, "a test");
    settled(&upf, before).await;
    upf.send_kept(&upf.socket).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(gauges(), (0, 0), "and an answer from before says nothing");
}

/// Whoever asked for the session is gone, or did not store it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_nobody_stored_is_deleted_3169() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = Upf::start(PATIENCE).await;
    let before = addresses();
    let address = || {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        ctx.ipv4_pool.allocate().unwrap()
    };
    let release = |a: Ipv4Addr| smf_self().read().unwrap().ipv4_pool.release(a);
    let qos = SessionQos {
        qfi: 9,
        ambr_ul_bps: 1,
        ambr_dl_bps: 1,
        default_rates: None,
    };

    upf.set(Answers::Later, true);
    let ip = address();
    let establish = pfcp_session_establish(0x3169_0001, ip.octets(), "internet", 1, &qos);
    let cut = tokio::time::timeout(Duration::from_millis(100), establish).await;
    assert!(cut.is_err());
    assert_eq!(gauges(), (1, 1));
    release(ip);
    assert_eq!(held(), 1);
    upf.send_kept(&upf.socket).await;
    settled(&upf, before).await;

    upf.set(Answers::Now, true);
    let ip = address();
    let made = pfcp_session_establish(0x3169_0002, ip.octets(), "internet", 1, &qos).await;
    let made = made.unwrap();
    assert_eq!((upf.sessions(), gauges()), (1, (0, 0)));
    release(ip);
    drop(made);
    settled(&upf, before).await;

    // Stored: it stays, and nothing is held.
    let ip = address();
    let made = pfcp_session_establish(0x3169_0003, ip.octets(), "internet", 1, &qos).await;
    made.unwrap().record.established();
    n4_release::retry(&upf.client).await;
    assert_eq!((upf.sessions(), gauges()), (1, (0, 0)));
    release(ip);
    assert_eq!((addresses(), held()), (before, 0));

    // A new association ends what was, not what is being sent.
    upf.set(Answers::Later, true);
    let ip = address();
    let establish = pfcp_session_establish(0x3169_0004, ip.octets(), "internet", 1, &qos);
    let lost = async {
        until("the request arrives", || {
            !upf.state.lock().unwrap().kept.is_empty()
        })
        .await;
        n4_release::sessions_lost(&upf.client, "a test");
    };
    let _ = tokio::time::timeout(Duration::from_millis(200), async {
        tokio::join!(establish, lost)
    })
    .await;
    assert_eq!(gauges(), (1, 1));
    release(ip);
    n4_release::sessions_lost(&upf.client, "a test");
    assert_eq!((gauges(), held()), ((0, 0), 0));
}

/// #3229: an I-UPF whose answer is late, lost or not usable has no session of the UE
/// afterwards. The PDU session goes on through the PSA.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_i_upf_keeps_no_session_the_smf_does_not_use_3229() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let psa = Upf::start(PATIENCE).await;
    let iupf = Upf::another(Duration::from_millis(20), None).await;
    crate::iupf::set(Some((iupf.client.clone(), Vec::new())));
    iupf.state.lock().unwrap().created = 2;
    let qos = SessionQos {
        qfi: 9,
        ambr_ul_bps: 1,
        ambr_dl_bps: 1,
        default_rates: None,
    };
    let establish = |seid| pfcp_session_establish(seid, [10, 45, 32, 29], "internet", 1, &qos);
    let gone = || async {
        until("the I-UPF has nothing left", || {
            gauges() == (0, 0) && iupf.sessions() == 0
        })
        .await;
    };

    // Late.
    iupf.set(Answers::Later, true);
    establish(0x3229_0001).await.unwrap().record.established();
    assert_eq!((iupf.sessions(), gauges(), held()), (1, (1, 1), 0));
    iupf.associated_again().await;
    iupf.send_kept(&iupf.socket).await;
    gone().await;

    // Lost, also over a restart of the SMF.
    for (seid, restart) in [(0x3229_0002, false), (0x3229_0003, true)] {
        iupf.set(Answers::Later, true);
        establish(seid).await.unwrap().record.established();
        assert_eq!(
            (iupf.sessions(), gauges()),
            (1, (1, 1)),
            "restart={restart}"
        );
        if restart {
            let records = n4_release::snapshot();
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            n4_release::retain_for_test(&Default::default(), &ctx.ipv4_pool);
            n4_release::restore(records, &ctx.ipv4_pool, |_| false);
        }
        n4_release::drop_unconfigured();
        assert_eq!(gauges(), (1, 1), "the I-UPF is configured");
        iupf.set(Answers::Now, true);
        iupf.associated_again().await;
        n4_release::spawn_retry(&iupf.client);
        gone().await;
    }

    // Accepted without the F-TEID of its N9 side.
    iupf.state.lock().unwrap().created = 1;
    let made = establish(0x3229_0004).await.unwrap();
    assert_eq!(made.upf_teid, 0x1001);
    made.record.established();
    gone().await;
    assert_eq!(psa.sessions(), 4, "the PDU sessions are at the PSA");

    // Inserted: it stays, and goes with a PDU session that nobody stored.
    iupf.state.lock().unwrap().created = 2;
    let made = establish(0x3229_0005).await.unwrap();
    n4_release::retry(&iupf.client).await;
    assert_eq!((iupf.sessions(), gauges()), (1, (0, 0)));
    assert!(crate::iupf::leg_of(0x3229_0005).is_some());
    drop(made);
    gone().await;
    until("the PSA's session is deleted", || psa.sessions() == 4).await;
}
