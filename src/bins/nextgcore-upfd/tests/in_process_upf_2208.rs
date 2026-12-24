//! #2208: the UPF run in-process through its library, the way another crate's
//! test runs it: the PFCP server, the data plane on a GTP-U socket with N6 on a
//! datagram socket in place of the TUN device, and `runtime::start`, the same
//! tasks the binary starts. An SMF stand-in associates, establishes a session
//! with an uplink PDR (CHOOSE F-TEID) and a FAR toward N6, and a G-PDU sent to
//! the F-TEID the UPF chose comes out on N6 as the inner IP packet.

use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::io::RawFd;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use nextgcore_upfd::data_plane::DataPlane;
use nextgcore_upfd::pfcp_path::PfcpServer;
use nextgcore_upfd::runtime;
use tokio::net::UdpSocket;

fn tlv(t: u16, v: &[u8]) -> Vec<u8> {
    let mut b = t.to_be_bytes().to_vec();
    b.extend_from_slice(&(v.len() as u16).to_be_bytes());
    b.extend_from_slice(v);
    b
}

fn pfcp(msg_type: u8, seid: Option<u64>, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::new();
    match seid {
        Some(seid) => {
            pkt.extend_from_slice(&[0x21, msg_type]);
            pkt.extend_from_slice(&((12 + payload.len()) as u16).to_be_bytes());
            pkt.extend_from_slice(&seid.to_be_bytes());
        }
        None => {
            pkt.extend_from_slice(&[0x20, msg_type]);
            pkt.extend_from_slice(&((4 + payload.len()) as u16).to_be_bytes());
        }
    }
    pkt.extend_from_slice(&seq.to_be_bytes()[1..4]);
    pkt.push(0);
    pkt.extend_from_slice(payload);
    pkt
}

/// The top-level IEs of a PFCP message (header skipped), as (type, value).
fn ies(msg: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let skip = if msg[0] & 0x01 != 0 { 16 } else { 8 };
    parse_ies(&msg[skip..])
}

fn parse_ies(d: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 4 <= d.len() {
        let t = u16::from_be_bytes([d[at], d[at + 1]]);
        let l = u16::from_be_bytes([d[at + 2], d[at + 3]]) as usize;
        out.push((t, d[at + 4..at + 4 + l].to_vec()));
        at += 4 + l;
    }
    out
}

/// Send `pkt` and return the UPF's message of type `want`, skipping the requests
/// the UPF sends on its own meanwhile (its first Heartbeat Request follows the
/// association at once).
async fn exchange(sock: &UdpSocket, to: SocketAddr, pkt: &[u8], want: u8) -> Vec<u8> {
    sock.send_to(pkt, to).await.unwrap();
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
            .await
            .expect("the UPF answers")
            .unwrap();
        if n > 1 && buf[1] == want {
            buf.truncate(n);
            return buf;
        }
    }
}

/// A non-blocking datagram socket pair: (the UPF's N6 end, the test's end).
fn n6_pair() -> (RawFd, RawFd) {
    let mut fds = [0 as libc::c_int; 2];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair");
    // Non-blocking by fcntl, not `SOCK_NONBLOCK`, which is Linux-only (#2388).
    for fd in fds {
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
        assert_eq!(rc, 0, "F_SETFL O_NONBLOCK");
    }
    (fds[0], fds[1])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_upf_runs_in_process_and_forwards_uplink_to_n6_2208() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let (tx, rx) = tokio::sync::mpsc::channel(100);
    let server = PfcpServer::new("127.0.0.1:0".parse().unwrap(), shutdown.clone(), tx)
        .await
        .unwrap();
    server
        .set_allowed_peers(nextgcore_pfcp::peer_policy::PeerAllowlist::parse("127.0.0.1").unwrap());
    let pfcp_addr = server.local_addr().unwrap();
    let server = Arc::new(server);
    let mut dp = DataPlane::new(shutdown.clone());
    dp.bind_gtpu("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let gtpu_addr = dp.gtpu_socket.as_ref().unwrap().local_addr().unwrap();
    // #2742: the address peers send to, not the N4 one, goes into a chosen F-TEID.
    *dp.local_gtpu_addr.write().unwrap() = Ipv4Addr::new(198, 51, 100, 7);
    let dp = Arc::new(dp);
    let (upf_n6, test_n6) = n6_pair();
    let rt = runtime::start(
        server.clone(),
        dp.clone(),
        rx,
        shutdown.clone(),
        runtime::RuntimeOptions {
            n6: runtime::N6::Fd(upf_n6),
            path_qos_probe_interval: None,
            qos_flow_monitoring: None,
            n6_delay_probe_interval: None,
        },
    );

    let smf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Association Setup (TS 29.244 §7.4.4.1): Node ID IPv4, Recovery Time Stamp.
    let mut a = tlv(60, &[0, 127, 0, 0, 1]);
    a.extend(tlv(96, &0xe8a0_0000u32.to_be_bytes()));
    let resp = exchange(&smf, pfcp_addr, &pfcp(5, None, 1, &a), 6).await;
    assert_eq!(resp[1], 6, "Association Setup Response");
    let cause = ies(&resp).into_iter().find(|(t, _)| *t == 19).unwrap().1;
    assert_eq!(cause, vec![1], "accepted");

    // Session Establishment: UL PDR (Access, CHOOSE F-TEID, UE 10.45.0.7 source,
    // OHR GTP-U/UDP/IPv4) -> FAR FORW toward Core (N6).
    let ue = Ipv4Addr::new(10, 45, 0, 7);
    let mut pdi = tlv(20, &[0]);
    pdi.extend(tlv(21, &[0x05]));
    let mut ue_ie = vec![0x02];
    ue_ie.extend_from_slice(&ue.octets());
    pdi.extend(tlv(93, &ue_ie));
    let mut pdr = tlv(56, &1u16.to_be_bytes());
    pdr.extend(tlv(29, &100u32.to_be_bytes()));
    pdr.extend(tlv(2, &pdi));
    pdr.extend(tlv(95, &[0]));
    pdr.extend(tlv(108, &1u32.to_be_bytes()));
    let mut far = tlv(108, &1u32.to_be_bytes());
    far.extend(tlv(44, &[0x02, 0x00]));
    far.extend(tlv(4, &tlv(42, &[1])));
    let mut est = tlv(60, &[0, 127, 0, 0, 1]);
    let mut fseid = vec![0x02];
    fseid.extend_from_slice(&0x2208u64.to_be_bytes());
    fseid.extend_from_slice(&[127, 0, 0, 1]);
    est.extend(tlv(57, &fseid));
    est.extend(tlv(1, &pdr));
    est.extend(tlv(3, &far));
    let resp = exchange(&smf, pfcp_addr, &pfcp(50, Some(0), 2, &est), 51).await;
    assert_eq!(resp[1], 51, "Session Establishment Response");
    let got = ies(&resp);
    assert_eq!(
        got.iter().find(|(t, _)| *t == 19).unwrap().1,
        vec![1],
        "accepted"
    );
    let created = &got.iter().find(|(t, _)| *t == 8).expect("Created PDR").1;
    let fteid = parse_ies(created)
        .into_iter()
        .find(|(t, _)| *t == 21)
        .expect("the F-TEID the UPF chose")
        .1;
    let teid = u32::from_be_bytes(fteid[1..5].try_into().unwrap());
    assert_eq!(fteid[5..], [198, 51, 100, 7], "the N3 address (#2742)");

    // A G-PDU from the gNB carrying an IPv4 packet from the UE.
    let mut ip = vec![
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 45, 0, 7, 192, 0, 2, 1,
    ];
    ip.extend_from_slice(&[0x30, 0x39, 0x00, 0x35, 0, 8, 0, 0]);
    let mut gpdu = vec![0x30, 0xff];
    gpdu.extend_from_slice(&(ip.len() as u16).to_be_bytes());
    gpdu.extend_from_slice(&teid.to_be_bytes());
    gpdu.extend_from_slice(&ip);
    let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut out = vec![0u8; 2048];
    let mut n = -1isize;
    // The session event is applied off the PFCP answer path: resend until it is in.
    for _ in 0..100 {
        gnb.send_to(&gpdu, gtpu_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        n = unsafe { libc::read(test_n6, out.as_mut_ptr() as *mut libc::c_void, out.len()) };
        if n > 0 {
            break;
        }
    }
    assert!(n > 0, "the inner IP packet comes out on N6");
    assert_eq!(&out[..n as usize], &ip[..], "exactly the inner packet");

    rt.abort();
    shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
    unsafe {
        libc::close(upf_n6);
        libc::close(test_n6);
    }
}

/// #2287, TS 29.244 §6.3.2.3 / §6.3.3.3 / §6.3.4.3: a Session Establishment,
/// Modification and Deletion are answered only once the change is in effect in
/// the data plane, however slowly it applies (here 300 ms per event). Answered on
/// receipt, each response arrived before the data plane held the session, the new
/// PDR, or still held the deleted session; a CP function ordering one UPF's
/// change after another's (the SMF's I-UPF, then PSA) was overtaken.
///
/// REVERT-VERIFIED: with `runtime::start` not reporting applied events, this
/// fails at the establishment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_session_procedure_is_answered_once_in_effect_2287() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let (tx, rx) = tokio::sync::mpsc::channel(100);
    let server = PfcpServer::new("127.0.0.1:0".parse().unwrap(), shutdown.clone(), tx)
        .await
        .unwrap();
    server
        .set_allowed_peers(nextgcore_pfcp::peer_policy::PeerAllowlist::parse("127.0.0.1").unwrap());
    let pfcp_addr = server.local_addr().unwrap();
    let server = Arc::new(server);
    let mut dp = DataPlane::new(shutdown.clone());
    dp.bind_gtpu("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let dp = Arc::new(dp);
    dp.set_apply_delay_for_test(Some(Duration::from_millis(300)));
    let (upf_n6, test_n6) = n6_pair();
    let rt = runtime::start(
        server.clone(),
        dp.clone(),
        rx,
        shutdown.clone(),
        runtime::RuntimeOptions {
            n6: runtime::N6::Fd(upf_n6),
            path_qos_probe_interval: None,
            qos_flow_monitoring: None,
            n6_delay_probe_interval: None,
        },
    );
    let smf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut a = tlv(60, &[0, 127, 0, 0, 1]);
    a.extend(tlv(96, &0xe8a0_0000u32.to_be_bytes()));
    let _ = exchange(&smf, pfcp_addr, &pfcp(5, None, 1, &a), 6).await;

    // Establishment: one UL PDR (UE 10.45.0.8) and its FAR.
    let mut pdi = tlv(20, &[0]);
    pdi.extend(tlv(21, &[0x05]));
    pdi.extend(tlv(93, &[0x02, 10, 45, 0, 8]));
    let mut pdr = tlv(56, &1u16.to_be_bytes());
    pdr.extend(tlv(29, &100u32.to_be_bytes()));
    pdr.extend(tlv(2, &pdi));
    pdr.extend(tlv(108, &1u32.to_be_bytes()));
    let mut far = tlv(108, &1u32.to_be_bytes());
    far.extend(tlv(44, &[0x02, 0x00]));
    far.extend(tlv(4, &tlv(42, &[1])));
    let mut est = tlv(60, &[0, 127, 0, 0, 1]);
    let mut fseid = vec![0x02];
    fseid.extend_from_slice(&0x2287u64.to_be_bytes());
    fseid.extend_from_slice(&[127, 0, 0, 1]);
    est.extend(tlv(57, &fseid));
    est.extend(tlv(1, &pdr));
    est.extend(tlv(3, &far));
    let resp = exchange(&smf, pfcp_addr, &pfcp(50, Some(0), 2, &est), 51).await;
    let up = ies(&resp)
        .into_iter()
        .find(|(t, _)| *t == 57)
        .expect("UP F-SEID")
        .1;
    let upf_seid = u64::from_be_bytes(up[1..9].try_into().unwrap());
    let held = dp.sessions.find_by_seid(upf_seid);
    assert!(
        held.is_some(),
        "established: in the data plane when answered"
    );

    // Modification: Create PDR 2.
    let mut pdr2 = tlv(56, &2u16.to_be_bytes());
    pdr2.extend(tlv(29, &200u32.to_be_bytes()));
    pdr2.extend(tlv(2, &tlv(20, &[1])));
    pdr2.extend(tlv(108, &1u32.to_be_bytes()));
    let resp = exchange(
        &smf,
        pfcp_addr,
        &pfcp(52, Some(upf_seid), 3, &tlv(1, &pdr2)),
        53,
    )
    .await;
    assert_eq!(
        ies(&resp).into_iter().find(|(t, _)| *t == 19).unwrap().1,
        vec![1],
        "modification accepted"
    );
    let s = dp.sessions.find_by_seid(upf_seid).expect("the session");
    assert!(
        s.pdrs.read().unwrap().iter().any(|p| p.pdr_id == 2),
        "modified: PDR 2 in the data plane when answered"
    );

    // Deletion.
    let _ = exchange(&smf, pfcp_addr, &pfcp(54, Some(upf_seid), 4, &[]), 55).await;
    assert!(
        dp.sessions.find_by_seid(upf_seid).is_none(),
        "deleted: gone from the data plane when answered"
    );

    rt.abort();
    shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
    unsafe {
        libc::close(upf_n6);
        libc::close(test_n6);
    }
}

/// A UPF started in process as the binary starts it, its data plane applying
/// each session event `apply_delay` late, with an SMF stand-in associated.
struct SlowUpf {
    shutdown: Arc<AtomicBool>,
    server: Arc<PfcpServer>,
    dp: Arc<DataPlane>,
    rt: runtime::Runtime,
    pfcp_addr: SocketAddr,
    n6: (RawFd, RawFd),
    smf: UdpSocket,
}

impl SlowUpf {
    async fn start(apply_delay: Duration) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::mpsc::channel(100);
        let server = PfcpServer::new("127.0.0.1:0".parse().unwrap(), shutdown.clone(), tx)
            .await
            .unwrap();
        server.set_allowed_peers(
            nextgcore_pfcp::peer_policy::PeerAllowlist::parse("127.0.0.1").unwrap(),
        );
        let pfcp_addr = server.local_addr().unwrap();
        let server = Arc::new(server);
        let mut dp = DataPlane::new(shutdown.clone());
        dp.bind_gtpu("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let dp = Arc::new(dp);
        dp.set_apply_delay_for_test(Some(apply_delay));
        let n6 = n6_pair();
        let rt = runtime::start(
            server.clone(),
            dp.clone(),
            rx,
            shutdown.clone(),
            runtime::RuntimeOptions {
                n6: runtime::N6::Fd(n6.0),
                path_qos_probe_interval: None,
                qos_flow_monitoring: None,
                n6_delay_probe_interval: None,
            },
        );
        let smf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut a = tlv(60, &[0, 127, 0, 0, 1]);
        a.extend(tlv(96, &0xe8a0_0000u32.to_be_bytes()));
        let resp = exchange(&smf, pfcp_addr, &pfcp(5, None, 1, &a), 6).await;
        assert_eq!(
            ies(&resp).into_iter().find(|(t, _)| *t == 19).unwrap().1,
            vec![1],
            "associated"
        );
        Self {
            shutdown,
            server,
            dp,
            rt,
            pfcp_addr,
            n6,
            smf,
        }
    }

    /// The next message of type `want` from the UPF, within `within`, skipping
    /// the requests it sends on its own (Heartbeats).
    async fn next(&self, want: u8, within: Duration) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let r = tokio::time::timeout_at(deadline, self.smf.recv_from(&mut buf)).await;
            let (n, _) = r.ok()?.unwrap();
            if n > 1 && buf[1] == want {
                return Some(buf[..n].to_vec());
            }
        }
    }

    fn stop(self) {
        self.rt.abort();
        self.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        unsafe {
            libc::close(self.n6.0);
            libc::close(self.n6.1);
        }
    }
}

/// A Session Establishment Request (seq `seq`, CP SEID `cp_seid`): one UL PDR
/// for UE `ue` with CHOOSE F-TEID, and its FAR toward N6.
fn establishment(seq: u32, cp_seid: u64, ue: [u8; 4]) -> Vec<u8> {
    let mut pdi = tlv(20, &[0]);
    pdi.extend(tlv(21, &[0x05]));
    let mut ue_ie = vec![0x02];
    ue_ie.extend_from_slice(&ue);
    pdi.extend(tlv(93, &ue_ie));
    let mut pdr = tlv(56, &1u16.to_be_bytes());
    pdr.extend(tlv(29, &100u32.to_be_bytes()));
    pdr.extend(tlv(2, &pdi));
    pdr.extend(tlv(108, &1u32.to_be_bytes()));
    let mut far = tlv(108, &1u32.to_be_bytes());
    far.extend(tlv(44, &[0x02, 0x00]));
    far.extend(tlv(4, &tlv(42, &[1])));
    let mut est = tlv(60, &[0, 127, 0, 0, 1]);
    let mut fseid = vec![0x02];
    fseid.extend_from_slice(&cp_seid.to_be_bytes());
    fseid.extend_from_slice(&[127, 0, 0, 1]);
    est.extend(tlv(57, &fseid));
    est.extend(tlv(1, &pdr));
    est.extend(tlv(3, &far));
    pfcp(50, Some(0), seq, &est)
}

/// The UP F-SEID's SEID of a Session Establishment Response.
fn up_seid(resp: &[u8]) -> u64 {
    let up = ies(resp)
        .into_iter()
        .find(|(t, _)| *t == 57)
        .expect("UP F-SEID")
        .1;
    u64::from_be_bytes(up[1..9].try_into().unwrap())
}

/// #2287 (R45 M1): a response that waits for the data plane does not hold the
/// receive loop. With the data plane applying 2 s late, a Heartbeat Request sent
/// 50 ms after a Session Establishment is answered at once, and the
/// Establishment's response still comes only once the session is in effect.
/// Waited inline in the loop, the Heartbeat Response came after 1.95 s (R45's
/// probe): a stalled data plane stopped Heartbeat answers, so the SMF would
/// declare the association lost.
///
/// REVERT-VERIFIED: with the wait inline in the handler (round 1), this fails at
/// "the Heartbeat is answered at once".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_heartbeat_is_answered_during_a_slow_apply_2287() {
    let upf = SlowUpf::start(Duration::from_secs(2)).await;
    let t0 = tokio::time::Instant::now();
    upf.smf
        .send_to(
            &establishment(2, 0x2287_0001, [10, 45, 0, 21]),
            upf.pfcp_addr,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let hb = pfcp(1, None, 3, &tlv(96, &0xe8a0_0000u32.to_be_bytes()));
    upf.smf.send_to(&hb, upf.pfcp_addr).await.unwrap();

    let resp = upf
        .next(2, Duration::from_millis(700))
        .await
        .expect("the Heartbeat is answered at once, not after the 2 s apply");
    assert_eq!(&resp[4..7], &[0, 0, 3], "the Heartbeat Response to seq 3");

    let resp = upf
        .next(51, Duration::from_secs(4))
        .await
        .expect("the Establishment is answered once applied");
    assert!(
        t0.elapsed() >= Duration::from_millis(1900),
        "answered after the apply, not on receipt ({:?})",
        t0.elapsed()
    );
    assert!(
        upf.dp.sessions.find_by_seid(up_seid(&resp)).is_some(),
        "in the data plane when answered"
    );
    upf.stop();
}

/// #2287, TS 29.244 §6.4: a Session Establishment retransmitted while its change
/// is being applied is not executed again; the one response goes out once the
/// session is in effect, and a retransmission after it is answered from the
/// duplicate cache with the same bytes. Without the pending entry the receive
/// loop, now reading on during the apply, executed the retransmission as a new
/// request.
///
/// REVERT-VERIFIED: with `ResponseCache::defer` marking nothing, this fails at
/// "one session".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retransmission_during_the_apply_is_not_executed_again_2287() {
    let upf = SlowUpf::start(Duration::from_millis(800)).await;
    let sessions = upf.server.session_count_handle();
    let request = establishment(2, 0x2287_0002, [10, 45, 0, 22]);
    upf.smf.send_to(&request, upf.pfcp_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    upf.smf.send_to(&request, upf.pfcp_addr).await.unwrap();

    let first = upf
        .next(51, Duration::from_secs(3))
        .await
        .expect("the Establishment is answered");
    assert!(
        upf.dp.sessions.find_by_seid(up_seid(&first)).is_some(),
        "in the data plane when answered"
    );
    // The apply of a second session would take another 800 ms: wait it out.
    let second = upf.next(51, Duration::from_millis(1500)).await;
    assert_eq!(
        sessions.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "one session: the retransmission was not executed again"
    );
    assert!(second.is_none(), "one response: {second:?}");

    upf.smf.send_to(&request, upf.pfcp_addr).await.unwrap();
    let again = upf
        .next(51, Duration::from_millis(500))
        .await
        .expect("a retransmission after the response is answered at once");
    assert_eq!(again, first, "with the response the original got");
    assert_eq!(sessions.load(std::sync::atomic::Ordering::Relaxed), 1);
    upf.stop();
}

/// **#2287 (R1 M1), the #1631 case end to end.** A session's downlink FAR is BUFF
/// and a packet is buffered; the SMF sends Update FAR to BUFF|NOCP (UE idle). The
/// apply finds the buffered packet and raises a Downlink Data Report at once, and
/// the data plane reports the event applied only 300 ms later. The Modification
/// Response, which waits for that, still reaches the SMF before the report. smfd
/// records the user plane DEACTIVATED on the response and pages only then; a
/// report that overtook it was ignored, and the episode is reported once, so the
/// UE was never paged (R1 measured 296 of 300 reports first under load).
///
/// REVERT-VERIFIED: with `send_and_track_report` holding nothing, this fails at
/// "the Modification Response precedes the Downlink Data Report".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_its_change_triggers_follows_the_response_2287() {
    let upf = SlowUpf::start(Duration::ZERO).await;
    // UL PDR 1 -> FAR 1 (FORW to N6); DL PDR 2 (Core, UE 10.45.0.23) -> FAR 2 (BUFF).
    let mut pdi = tlv(20, &[0]);
    pdi.extend(tlv(21, &[0x05]));
    pdi.extend(tlv(93, &[0x02, 10, 45, 0, 23]));
    let mut pdr = tlv(56, &1u16.to_be_bytes());
    pdr.extend(tlv(29, &100u32.to_be_bytes()));
    pdr.extend(tlv(2, &pdi));
    pdr.extend(tlv(108, &1u32.to_be_bytes()));
    let mut far = tlv(108, &1u32.to_be_bytes());
    far.extend(tlv(44, &[0x02, 0x00]));
    far.extend(tlv(4, &tlv(42, &[1])));
    let mut dl_pdi = tlv(20, &[1]);
    dl_pdi.extend(tlv(93, &[0x06, 10, 45, 0, 23]));
    let mut dl_pdr = tlv(56, &2u16.to_be_bytes());
    dl_pdr.extend(tlv(29, &200u32.to_be_bytes()));
    dl_pdr.extend(tlv(2, &dl_pdi));
    dl_pdr.extend(tlv(108, &2u32.to_be_bytes()));
    let mut dl_far = tlv(108, &2u32.to_be_bytes());
    dl_far.extend(tlv(44, &[0x04, 0x00])); // BUFF
    let mut est = tlv(60, &[0, 127, 0, 0, 1]);
    let mut fseid = vec![0x02];
    fseid.extend_from_slice(&0x2287_0006u64.to_be_bytes());
    fseid.extend_from_slice(&[127, 0, 0, 1]);
    est.extend(tlv(57, &fseid));
    est.extend(tlv(1, &pdr));
    est.extend(tlv(3, &far));
    est.extend(tlv(1, &dl_pdr));
    est.extend(tlv(3, &dl_far));
    let resp = exchange(&upf.smf, upf.pfcp_addr, &pfcp(50, Some(0), 2, &est), 51).await;
    let upf_seid = up_seid(&resp);
    let session = upf
        .dp
        .sessions
        .find_by_seid(upf_seid)
        .expect("in the data plane");
    // Buffered under BUFF without NOCP: no report yet (TS 29.244 §5.2.3.1).
    session.buffer_dl_packet(vec![0x45, 0, 0, 20], None);

    // Update FAR 2 -> BUFF|NOCP, reported applied 300 ms after its apply.
    upf.dp
        .set_mark_delay_for_test(Some(Duration::from_millis(300)));
    let mut upd = tlv(108, &2u32.to_be_bytes());
    upd.extend(tlv(44, &[0x0C, 0x00]));
    upf.smf
        .send_to(&pfcp(52, Some(upf_seid), 3, &tlv(10, &upd)), upf.pfcp_addr)
        .await
        .unwrap();

    let mut order = Vec::new();
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(order.contains(&53) && order.contains(&56)) {
        let Ok(r) = tokio::time::timeout_at(deadline, upf.smf.recv_from(&mut buf)).await else {
            break;
        };
        let (n, _) = r.unwrap();
        if n > 1 && (buf[1] == 53 || buf[1] == 56) {
            order.push(buf[1]);
        }
    }
    assert!(
        order.contains(&56),
        "the buffered packet is reported: {order:?}"
    );
    assert_eq!(
        order.first(),
        Some(&53),
        "the Modification Response precedes the Downlink Data Report: {order:?}"
    );
    upf.stop();
}
