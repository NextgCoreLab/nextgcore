use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::pfcp_path::{pfcp_message_type as t, PfcpClient};

const UPF: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
const WAIT_TEST: Duration = Duration::from_millis(100);
const PFCP_T1: Duration = Duration::from_millis(500);

fn router() -> Advertised {
    Advertised {
        prefix: "2001:db8:7:1::".parse().unwrap(),
        mtu: None,
        dns: Vec::new(),
    }
}

fn solicitation() -> Vec<u8> {
    let from = "fe80::2".parse().unwrap();
    let body = vec![133, 0, 0, 0, 0, 0, 0, 0];
    ndp::packet(from, "ff02::2".parse().unwrap(), body)
}

async fn tunnel(upf_port: u16) -> Arc<CpTunnel> {
    let any = "127.0.0.1:0".parse().unwrap();
    CpTunnel::bind_toward(any, Ipv4Addr::LOCALHOST, upf_port)
        .await
        .unwrap()
}

/// A G-PDU as the UPF sends an uplink packet, with a PDU Session Container.
fn uplink(teid: u32, packet: &[u8]) -> Vec<u8> {
    let len = (packet.len() as u16 + 8).to_be_bytes();
    let head = [&[0x34, 0xff][..], &len, &teid.to_be_bytes()].concat();
    [&head[..], &[0, 0, 0, 0x85, 1, 0x10, 9, 0], packet].concat()
}

#[tokio::test]
async fn a_g_pdu_is_taken_only_from_the_upf_of_its_session_2668() {
    let tunnel = tunnel(2152).await;
    let teid = tunnel.reserve();
    let smf_teid = teid.teid;
    let upf = SocketAddr::from((UPF, 40000));
    let asked = |teid: u32, from: SocketAddr| tunnel.answer(&uplink(teid, &solicitation()), from);
    assert_eq!(asked(smf_teid, upf), None, "the session is not there yet");
    let ends = teid.open(0x77, UPF, router());
    assert_eq!(
        (ends.smf_teid, ends.upf_teid, ends.upf),
        (smf_teid, 0x77, UPF)
    );

    // From any port (TS 29.281 §4.4.2.0), to port 2152.
    let advertisement = ndp::answer(&solicitation(), &router()).unwrap();
    let (answer, to) = asked(smf_teid, upf).unwrap();
    assert_eq!(
        (answer, to),
        (g_pdu(0x77, &advertisement), (UPF, 2152).into())
    );

    assert_eq!(asked(smf_teid.wrapping_add(1), upf), None, "unknown TEID");
    let other = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 8), 2152));
    assert_eq!(asked(smf_teid, other), None, "another UPF");
    let not_ndp = [&[0x45][..], &[0; 40]].concat();
    assert_eq!(tunnel.answer(&uplink(smf_teid, &not_ndp), upf), None);

    tunnel.close(smf_teid);
    assert_eq!(asked(smf_teid, upf), None, "the session has ended");
    tunnel.restore(ends, router());
    assert!(asked(smf_teid, upf).is_some(), "after a restart");
}

#[tokio::test]
async fn a_teid_no_session_took_is_free_again_2668() {
    let tunnel = tunnel(2152).await;
    let reserved: Vec<Teid> = (0..100).map(|_| tunnel.reserve()).collect();
    let teids: std::collections::BTreeSet<u32> = reserved.iter().map(|t| t.teid).collect();
    assert_eq!((teids.len(), teids.contains(&0)), (100, false));
    drop(reserved);
    assert!(locked(&tunnel.teids).is_empty());
}

#[tokio::test]
async fn an_echo_request_is_answered_2668() {
    let tunnel = tunnel(2152).await;
    let from = SocketAddr::from((UPF, 40000));
    let request = [0x32, 1, 0, 4, 0, 0, 0, 0, 0x12, 0x34, 0, 0];
    let response = vec![0x32, 2, 0, 6, 0, 0, 0, 0, 0x12, 0x34, 0, 0, 14, 0];
    assert_eq!(tunnel.answer(&request, from), Some((response, from)));
    // The answer to one, and an Error Indication.
    for kind in [2, 26] {
        let mut other = request;
        other[1] = kind;
        assert_eq!(tunnel.answer(&other, from), None);
    }
}

#[test]
fn a_gtpu_message_is_read_with_its_extensions_2668() {
    let plain = g_pdu(7, b"abc");
    assert_eq!(read(&plain), Some(Message::GPdu(7, b"abc")));
    assert_eq!(read(&uplink(7, b"abc")), Some(Message::GPdu(7, b"abc")));
    // What follows the message is not part of it.
    let longer = [&plain[..], b"xyz"].concat();
    assert_eq!(read(&longer), Some(Message::GPdu(7, b"abc")));
    let with = |extensions: &[u8]| {
        let len = (extensions.len() as u16 + 3).to_be_bytes();
        let head = [&[0x34, 0xff][..], &len, &[0, 0, 0, 7]].concat();
        [&head[..], extensions, b"abc"].concat()
    };
    let two = with(&[0, 0, 0, 0x85, 1, 0x10, 9, 0x40, 1, 8, 9, 0]);
    assert_eq!(read(&two), Some(Message::GPdu(7, b"abc")));
    for (what, message) in [
        // TS 29.281 §5.2.1: bits 8 and 7 are 11.
        ("one to be understood", with(&[0, 0, 0, 0xc0, 1, 0, 0, 0])),
        ("one of length 0", with(&[0, 0, 0, 0x85, 0, 0x10, 9, 0])),
        ("one that is cut off", with(&[0, 0, 0, 0x85, 9, 0x10, 9, 0])),
        ("version 2", [&[0x50][..], &plain[1..]].concat()),
        ("GTP'", [&[0x20][..], &plain[1..]].concat()),
        ("a length past the end", plain[..plain.len() - 1].to_vec()),
    ] {
        assert_eq!(read(&message), None, "{what}");
    }
}

/// Every cut and every changed octet: no panic, and no answer to another TEID.
#[tokio::test]
async fn malformed_messages_end_nothing_2668() {
    let tunnel = tunnel(2152).await;
    let ends = tunnel.reserve().open(0x77, UPF, router());
    let from = SocketAddr::from((UPF, 2152));
    let whole = uplink(ends.smf_teid, &solicitation());
    for len in 0..whole.len() {
        assert_eq!(tunnel.answer(&whole[..len], from), None, "{len}");
    }
    for at in 0..whole.len() {
        for to in 0..=255 {
            let mut d = whole.clone();
            d[at] = to;
            let answer = tunnel.answer(&d, from);
            if (4..8).contains(&at) && d != whole {
                assert_eq!(answer, None);
            }
        }
    }
}

/// How a UPF treats the packets of the session that tries it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Tunnel {
    Works,
    /// It accepts the rules and forwards nothing.
    Silent,
    LosesTheFirst,
    ChangesTheValue,
    WrongTeid,
    /// It refuses the session, with this cause.
    Refuses(u8),
}

struct State {
    tunnel: Tunnel,
    /// The SMF's TEID of each session.
    sessions: HashMap<u64, u32>,
    established: u64,
    deletes: bool,
    /// The packets that came to its tunnel since it is the UPF it is now.
    came: u32,
}

struct FakeUpf {
    client: Arc<PfcpClient>,
    smf: Arc<CpTunnel>,
    state: Arc<Mutex<State>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _n4: crate::context::TestLockGuard,
}

impl Drop for FakeUpf {
    fn drop(&mut self) {
        self.tasks.iter().for_each(|t| t.abort());
        crate::pfcp_path::clear_global_upf_for_test();
    }
}

impl State {
    fn handle(&mut self, kind: u8, seid: u64, body: &[u8], teid: u32) -> Option<(u8, Vec<u8>)> {
        let cause = |c: u8| vec![0, 19, 0, 1, c];
        if kind == t::SESSION_DELETION_REQUEST {
            if !self.deletes {
                return None;
            }
            let c = if self.sessions.remove(&seid).is_some() {
                1
            } else {
                65
            };
            return Some((t::SESSION_DELETION_RESPONSE, cause(c)));
        }
        assert_eq!(kind, t::SESSION_ESTABLISHMENT_REQUEST);
        if let Tunnel::Refuses(c) = self.tunnel {
            return Some((t::SESSION_ESTABLISHMENT_RESPONSE, cause(c)));
        }
        // One PDR, from the CP function with a FAR back to it (TS 29.244 §8.2.2, §8.2.24).
        let pdr = find_ie(body, pfcp_ie::CREATE_PDR).unwrap();
        let pdi = find_ie(pdr, pfcp_ie::PDI).unwrap();
        assert_eq!(find_ie(pdi, pfcp_ie::SOURCE_INTERFACE), Some(&[3][..]));
        let far = find_ie(body, pfcp_ie::CREATE_FAR).unwrap();
        let to = find_ie(far, pfcp_ie::FORWARDING_PARAMETERS).unwrap();
        assert_eq!(find_ie(to, pfcp_ie::DESTINATION_INTERFACE), Some(&[3][..]));
        let ohc = find_ie(to, pfcp_ie::OUTER_HEADER_CREATION).unwrap();
        assert_eq!((&ohc[..2], &ohc[6..]), (&[1, 0][..], &[127, 0, 0, 1][..]));
        self.established += 1;
        let up = self.established;
        let smf_teid = u32::from_be_bytes(ohc[2..6].try_into().unwrap());
        self.sessions.insert(up, smf_teid);
        let mut answer = cause(1);
        answer.extend([0, 57, 0, 13, 2]);
        answer.extend(up.to_be_bytes());
        answer.extend([127, 0, 0, 1, 0, 8, 0, 19, 0, 56, 0, 2, 0, 1, 0, 21, 0, 9, 1]);
        answer.extend(teid.to_be_bytes());
        answer.extend([127, 0, 0, 1]);
        Some((t::SESSION_ESTABLISHMENT_RESPONSE, answer))
    }

    /// What it sends back to the SMF for a packet on its TEID.
    fn forward(&mut self, mut d: Vec<u8>) -> Option<Vec<u8>> {
        self.came += 1;
        let mut teid = *self.sessions.values().next()?;
        match self.tunnel {
            Tunnel::Works => {}
            Tunnel::LosesTheFirst if self.came > 1 => {}
            Tunnel::ChangesTheValue => *d.last_mut().unwrap() ^= 1,
            Tunnel::WrongTeid => teid ^= 1,
            _ => return None,
        }
        d[4..8].copy_from_slice(&teid.to_be_bytes());
        Some(d)
    }
}

const UPF_TEID: u32 = 0x5005;

impl FakeUpf {
    async fn start(tunnel_is: Tunnel) -> Self {
        let n4 = crate::pfcp_path::N4_TEST_LOCK.lock().await;
        crate::smf_context_init(64, 256, 512);
        let bind = || UdpSocket::bind("127.0.0.1:0");
        let (pfcp, gtpu) = (bind().await.unwrap(), bind().await.unwrap());
        let n4_socket = Arc::new(bind().await.unwrap());
        let smf = tunnel(gtpu.local_addr().unwrap().port()).await;
        let state = Arc::new(Mutex::new(State {
            tunnel: tunnel_is,
            sessions: HashMap::new(),
            established: 0,
            deletes: true,
            came: 0,
        }));
        let client = PfcpClient::new(
            n4_socket.clone(),
            pfcp.local_addr().unwrap(),
            [127, 0, 0, 1],
        );
        let client = Arc::new(
            client
                .with_establishment_timer_for_test(PFCP_T1, 1)
                .with_deletion_timer_for_test(PFCP_T1, 1),
        );
        client.set_assoc_state_for_test(true, None, None).await;
        crate::pfcp_path::set_global_pool(vec![client.clone()]);

        let model = state.clone();
        let control = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, from)) = pfcp.recv_from(&mut buf).await {
                let h = crate::pfcp_path::parse_wire_header(&buf[..len]).unwrap();
                let body = &buf[h.body_offset..len];
                let answer = locked(&model).handle(h.msg_type, h.seid, body, UPF_TEID);
                if let Some((kind, body)) = answer {
                    let sequence = h.sequence_number;
                    let d = crate::pfcp_path::encode_wire_message(kind, Some(1), sequence, &body);
                    let _ = pfcp.send_to(&d, from).await;
                }
            }
        });
        let model = state.clone();
        let user = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, from)) = gtpu.recv_from(&mut buf).await {
                assert_eq!(buf[4..8], UPF_TEID.to_be_bytes());
                let back = locked(&model).forward(buf[..len].to_vec());
                if let Some(d) = back {
                    let _ = gtpu.send_to(&d, from).await;
                }
            }
        });
        let listener = crate::spawn_pfcp_listener(n4_socket, vec![client.clone()]);
        let serving = tokio::spawn(smf.clone().serve());
        FakeUpf {
            client,
            smf,
            state,
            tasks: vec![control, user, listener, serving],
            _n4: n4,
        }
    }

    async fn probe(&self) -> bool {
        let stop = || false;
        self.smf
            .probe(&self.client, PROBE_SEID, WAIT_TEST, &stop)
            .await
    }

    fn sessions(&self) -> usize {
        locked(&self.state).sessions.len()
    }

    fn set(&self, tunnel: Tunnel) {
        let mut state = locked(&self.state);
        (state.tunnel, state.came) = (tunnel, 0);
    }

    async fn until(&self, what: &str, done: impl Fn(&State) -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !done(&locked(&self.state)) {
            assert!(Instant::now() < end, "{what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn until_works(&self, works: bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.smf.works(&self.client).await != works {
            assert!(Instant::now() < end, "works: {works}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_upf_shows_whether_its_tunnel_works_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let upf = FakeUpf::start(Tunnel::Works).await;
    for (tunnel, works) in [
        (Tunnel::Works, true),
        (Tunnel::Silent, false),
        (Tunnel::LosesTheFirst, true),
        (Tunnel::ChangesTheValue, false),
        (Tunnel::WrongTeid, false),
        (Tunnel::Refuses(69), false),
    ] {
        upf.set(tunnel);
        assert_eq!(upf.probe().await, works, "{tunnel:?}");
        assert_eq!(upf.sessions(), 0, "{tunnel:?}: deleted");
        assert!(!crate::n4_release::is_recorded(PROBE_SEID), "{tunnel:?}");
        assert!(locked(&upf.smf.teids).is_empty(), "{tunnel:?}");
    }
}

/// A packet with the right value does not count from another address.
#[tokio::test]
async fn the_value_has_to_come_from_the_upf_2668() {
    let tunnel = tunnel(2152).await;
    let teid = tunnel.reserve();
    let came = Arc::new(Notify::new());
    let value = random();
    teid.set(Use::Probe(value, UPF, came.clone()));
    let packet = g_pdu(teid.teid, &value);
    let arrived = |from: Ipv4Addr| {
        assert_eq!(tunnel.answer(&packet, (from, 2152).into()), None);
        tokio::time::timeout(Duration::from_millis(20), came.notified())
    };
    assert!(arrived(Ipv4Addr::new(192, 0, 2, 8)).await.is_err());
    assert!(arrived(UPF).await.is_ok());
}

/// The answer holds for the association it was given in, and a no is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_association_is_tried_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let upf = FakeUpf::start(Tunnel::Silent).await;
    let stop = Arc::new(AtomicBool::new(false));
    let watch = |again: Duration| {
        let (tunnel, client, stop) = (upf.smf.clone(), upf.client.clone(), stop.clone());
        let stop = move || stop.load(Ordering::SeqCst);
        tokio::spawn(watch_every(tunnel, client, 0, stop, WAIT_TEST, again))
    };
    let gauge = || {
        let mut out = String::new();
        upf.smf.render(&mut out);
        out.lines().last().unwrap().to_string()
    };
    let key = upf.client.recovery_time_stamp_key();

    // An older release: accepted, and silent. It is not asked again soon.
    let watching = watch(Duration::from_secs(3600));
    upf.until("asked once", |s| {
        s.established == 1 && s.sessions.is_empty()
    })
    .await;
    tokio::time::sleep(WAIT_TEST * 5).await;
    assert_eq!(
        gauge(),
        format!("smf_upf_cp_tunnel_works{{upf=\"{key}\"}} 0")
    );
    assert!(!upf.smf.works(&upf.client).await);
    assert_eq!(locked(&upf.state).established, 1);

    // A newer one in its place, in a new association.
    upf.set(Tunnel::Works);
    upf.client.reassociate_for_test(|| {}).await;
    upf.until_works(true).await;
    assert_eq!(
        gauge(),
        format!("smf_upf_cp_tunnel_works{{upf=\"{key}\"}} 1")
    );

    // The next association starts without an answer, and an older one gives a no.
    upf.set(Tunnel::Silent);
    upf.client.reassociate_for_test(|| {}).await;
    assert!(!upf.smf.works(&upf.client).await);
    upf.until("asked again", |s| {
        s.established == 3 && s.sessions.is_empty()
    })
    .await;
    stop.store(true, Ordering::SeqCst);
    watching.await.unwrap();

    // A no is not for good, also without a new association.
    stop.store(false, Ordering::SeqCst);
    let watching = watch(WAIT_TEST);
    upf.until("asked now and then", |s| s.established >= 5)
        .await;
    upf.set(Tunnel::Works);
    upf.until_works(true).await;
    stop.store(true, Ordering::SeqCst);
    watching.await.unwrap();
    assert_eq!(upf.sessions(), 0);
}

/// The session goes when the SMF stops, and when the UPF does not answer its deletion; no
/// state file has it, and nothing counts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_session_that_tries_a_upf_leaves_nothing_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let upf = FakeUpf::start(Tunnel::Silent).await;
    let sessions = || {
        let ctx = crate::smf_self();
        let ctx = ctx.read().unwrap();
        let far_peers = ctx.far_peers.read().unwrap().len();
        let upfs = ctx.session_upfs.read().unwrap().contains_key(&PROBE_SEID);
        (ctx.sess_count(), far_peers, upfs)
    };
    let before = sessions();

    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let stopped = move || stopped.load(Ordering::SeqCst);
    let (tunnel, client) = (upf.smf.clone(), upf.client.clone());
    let wait = Duration::from_millis(200);
    let watching = tokio::spawn(watch_every(tunnel, client, 0, stopped, wait, AGAIN));
    upf.until("established", |s| s.sessions.len() == 1).await;
    assert_eq!(sessions(), before);
    assert!(crate::n4_release::snapshot().is_empty());
    stop.store(true, Ordering::SeqCst);
    let ended = tokio::time::timeout(Duration::from_secs(2), watching).await;
    ended.expect("within what the shutdown waits").unwrap();
    assert_eq!(upf.sessions(), 0);

    // Cut off in the middle.
    let established = async { upf.until("established", |s| s.sessions.len() == 1).await };
    tokio::select! {
        biased;
        _ = established => {}
        _ = upf.probe() => panic!("the tunnel is silent"),
    }
    upf.until("deleted", |s| s.sessions.is_empty()).await;

    // Not confirmed: no second one before it is.
    locked(&upf.state).deletes = false;
    let asked = locked(&upf.state).established;
    assert!(!upf.probe().await);
    assert!(crate::n4_release::is_recorded(PROBE_SEID));
    assert!(crate::n4_release::snapshot().is_empty());
    assert!(!upf.probe().await);
    assert_eq!(upf.sessions(), 1);
    assert_eq!(locked(&upf.state).established, asked + 1);
    // Without an answer the association was down; it comes back.
    locked(&upf.state).deletes = true;
    upf.set(Tunnel::Works);
    upf.client.set_assoc_state_for_test(true, None, None).await;
    assert!(upf.probe().await);
    assert_eq!(upf.sessions(), 0);
}

/// RFC 4861 §6.2.4, §10: three advertisements at the start of a session, 3 to 16 s apart, and
/// no more of them once the session has ended.
#[tokio::test]
async fn a_new_session_is_told_its_prefix_three_times_3542() {
    let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tunnel = tunnel(upf.local_addr().unwrap().port()).await;
    let ends = tunnel.reserve().open(0x77, Ipv4Addr::LOCALHOST, router());
    let mut buf = [0u8; 2048];
    tunnel.advertise_first(ends, || Duration::ZERO).await;
    for _ in 0..3 {
        let got = tokio::time::timeout(WAIT, upf.recv(&mut buf)).await;
        let len = got.expect("an advertisement").unwrap();
        assert_eq!(
            buf[..len],
            g_pdu(0x77, &ndp::router_advertisement(&router()))
        );
    }
    assert!(upf.try_recv(&mut buf).is_err(), "a fourth");

    // It ends before the second one. Another session has the TEID then.
    let asked = std::cell::Cell::new(0);
    let gap = || {
        asked.set(asked.get() + 1);
        if asked.get() == 2 {
            let other = Ends {
                upf_teid: 0x78,
                ..ends
            };
            tunnel.close(ends.smf_teid);
            tunnel.restore(other, router());
        }
        Duration::ZERO
    };
    tunnel.advertise_first(ends, gap).await;
    assert_eq!(asked.get(), 2);
    let first = tokio::time::timeout(WAIT, upf.recv(&mut buf)).await;
    first.expect("the first one").unwrap();
    assert!(upf.try_recv(&mut buf).is_err(), "one after the end");

    let gaps: Vec<_> = (0..500).map(|_| advertisement_gap()).collect();
    let allowed = Duration::from_secs(3)..=Duration::from_secs(16);
    assert!(gaps.iter().all(|gap| allowed.contains(gap)));
    assert!(gaps.iter().max().unwrap().as_secs() > 9, "they differ");
}
