//! #2208 end to end, in process: this SMF and two REAL UPFs (the `nextgcore_upfd`
//! library, #2208 step 1: its PFCP server, its data plane on real UDP sockets
//! with N6 on a datagram socket in place of the TUN device, and `runtime::start`,
//! the tasks the binary starts). One UPF is the PSA, the other the I-UPF that
//! `smf.intermediate_upf` names. A stand-in gNB (a UDP socket on port 2152)
//! answers GTP-U Echo after a fixed delay and sends uplink G-PDUs carrying the RAN
//! part of the delay (TS 38.415 §5.5.2.2: DL Delay Result 2 ms, UL 3 ms).
//!
//! The PCF's policy (a PCC rule with `refQosMon`, DL/UL/RTT, Periodic every 1 s)
//! comes in the create answer, and `smf.qos_monitoring.method` is `gtpu_path`.
//! Then:
//! - the SMF inserts the I-UPF on N9 (TS 23.502 §4.3.5.4), and the NG-RAN is
//!   given the I-UPF's N3 F-TEID;
//! - the I-UPF's UL PDR gets IE 271 toward the gNB, the PSA's toward the I-UPF,
//!   and the PSA an SRR with GTPUPM (TS 29.244 §5.24.5.3);
//! - the I-UPF measures the N3 delay (RTT/2 of its Echo to the gNB) and writes it
//!   into the N3/N9 Delay Result; the PSA adds its own N9 delay and the RAN part,
//!   and reports the per-flow delay;
//! - the SMF sends that delay to the PCF in `qosMonReports`.
//!
//! What this does not prove: the real binary's TUN path and its process wiring
//! (#2222, the nightly docker run), and a real gNB's time stamps.

use super::*;
use std::os::unix::io::RawFd;

use nextgcore_upfd::data_plane::DataPlane;
use nextgcore_upfd::pfcp_path::PfcpServer;
use nextgcore_upfd::runtime;

/// How long the stand-in gNB holds an Echo Response: the N3 delay the I-UPF
/// measures is half the round trip, so about this much.
const GNB_ECHO_HOLD_MS: u64 = 40;
const RAN_DL_MS: u32 = 2;
const RAN_UL_MS: u32 = 3;

pub(crate) struct Upf {
    pub(crate) pfcp: std::net::SocketAddr,
    /// The UPF's N4 session census.
    pub(super) sessions: Arc<std::sync::atomic::AtomicUsize>,
    /// Its data plane, to read the rules it holds.
    pub(crate) dp: Arc<DataPlane>,
    pub(super) ip: std::net::Ipv4Addr,
    runtime: runtime::Runtime,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    pub(super) n6: (RawFd, RawFd),
}

impl Drop for Upf {
    fn drop(&mut self) {
        self.runtime.abort();
        self.shutdown.store(true, Ordering::SeqCst);
        // The aborted tasks end later, and the reader of N6 then takes its descriptor's number
        // out of epoll. Closed before that, the number could be a socket of the next UPF, which
        // would hear nothing more. So they are closed when no task has the data plane.
        let (n6, dp) = (self.n6, Arc::downgrade(&self.dp));
        std::thread::spawn(move || {
            for _ in 0..6000 {
                std::thread::sleep(std::time::Duration::from_millis(10));
                if dp.strong_count() == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    // SAFETY: the two ends of our socket pair, which nothing uses any more.
                    unsafe {
                        libc::close(n6.0);
                        libc::close(n6.1);
                    }
                    return;
                }
            }
        });
    }
}

/// #2270: the process-wide state these tests set, put back when the test ends,
/// passing or panicking: `PCF_URI`, the configured I-UPF and the global UPF.
/// Restored only on success before, so a test that panicked left them set, and
/// the next session create in the binary (under `PROCESS_STATE_TEST_LOCK`, so
/// strictly after) met them: `PCF_URI` naming the stub PCF this test had
/// stopped answered 504 PEER_NOT_RESPONDING to
/// `only_the_serving_amf_modifies_releases_or_retrieves_its_sm_context_1860`.
/// Declared after the locks, so it runs while they are still held.
struct ProcessStateRestore;

impl Drop for ProcessStateRestore {
    fn drop(&mut self) {
        std::env::remove_var("PCF_URI");
        iupf::set(None);
        pfcp_path::clear_global_upf_for_test();
    }
}

/// Whether this host has `127.net.0.0/16`, which these tests take their UPF and
/// gNB addresses from (#2388). Linux has all of `127.0.0.0/8`; macOS has only
/// `127.0.0.1`, so there each test is skipped, saying so, before it seeds any state.
pub(crate) fn has_net(net: u8, test: &str) -> bool {
    nextgcore_sbi::test_support::has_local_addr(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, net, 1, 1)),
        test,
    )
}

/// A free `127.net.x.1` with UDP 2152 bound, the GTP-U port a UPF sends to.
pub(super) async fn bind_2152(net: u8) -> (tokio::net::UdpSocket, std::net::Ipv4Addr) {
    for x in 1..=254u8 {
        let ip = std::net::Ipv4Addr::new(127, net, x, 1);
        if let Ok(s) = tokio::net::UdpSocket::bind((ip, 2152)).await {
            return (s, ip);
        }
    }
    panic!("no free 127.{net}.x.1:2152");
}

/// A UPF with GPQM and QFQM, its PFCP server and GTP-U socket on one address.
pub(crate) async fn upf(net: u8) -> Upf {
    upf_from_seid(net, None).await
}

/// [`upf`], whose first session gets `first_seid` when one is given.
async fn upf_from_seid(net: u8, first_seid: Option<u64>) -> Upf {
    let (sock, ip) = bind_2152(net).await;
    upf_on(sock, ip, first_seid).await
}

/// [`upf`] with `tap` for the frames of the network instance `network` (#3509).
pub(super) async fn upf_with_tap(net: u8, network: &str, tap: std::os::fd::OwnedFd) -> Upf {
    let (sock, ip) = bind_2152(net).await;
    let switch = nextgcore_upfd::ethernet::Switch::new(network, Default::default(), tap);
    upf_with(sock, ip, None, vec![switch]).await
}

/// [`upf`] with the GTP-U socket `sock` on `ip`.
pub(crate) async fn upf_on(
    sock: tokio::net::UdpSocket,
    ip: std::net::Ipv4Addr,
    first_seid: Option<u64>,
) -> Upf {
    upf_with(sock, ip, first_seid, Vec::new()).await
}

async fn upf_with(
    sock: tokio::net::UdpSocket,
    ip: std::net::Ipv4Addr,
    first_seid: Option<u64>,
    switches: Vec<nextgcore_upfd::ethernet::Switch>,
) -> Upf {
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut dp = DataPlane::new(shutdown.clone());
    dp.gtpu_socket = Some(Arc::new(sock));
    if !switches.is_empty() {
        dp.set_switches(switches);
    }
    *dp.local_gtpu_addr.write().unwrap() = ip;
    let (tx, rx) = tokio::sync::mpsc::channel(100);
    let server = PfcpServer::new((ip, 0).into(), shutdown.clone(), tx)
        .await
        .unwrap();
    server.set_allowed_peers(
        nextgcore_pfcp::peer_policy::PeerAllowlist::parse("127.0.0.0/8").unwrap(),
    );
    server.set_path_qos_monitoring(true);
    server.set_qos_flow_monitoring(true);
    if let Some(seid) = first_seid {
        server.set_next_seid_for_test(seid);
    }
    let pfcp = server.local_addr().unwrap();
    let sessions = server.session_count_handle();
    let mut fds = [0 as libc::c_int; 2];
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
        0
    );
    // Non-blocking by fcntl, not `SOCK_NONBLOCK`, which is Linux-only (#2388).
    for fd in fds {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(flags >= 0, "F_GETFL");
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0,
            "F_SETFL O_NONBLOCK"
        );
    }
    let dp = Arc::new(dp);
    let runtime = runtime::start(
        Arc::new(server),
        dp.clone(),
        rx,
        shutdown.clone(),
        runtime::RuntimeOptions {
            n6: runtime::N6::Fd(fds[0]),
            path_qos_probe_interval: Some(std::time::Duration::from_millis(100)),
            qos_flow_monitoring: Some((std::time::Duration::from_millis(100), false)),
            n6_delay_probe_interval: None,
        },
    );
    Upf {
        pfcp,
        sessions,
        dp,
        ip,
        runtime,
        shutdown,
        n6: (fds[0], fds[1]),
    }
}

/// The stand-in gNB: Echo Responses held [`GNB_ECHO_HOLD_MS`].
fn spawn_gnb_echo(sock: Arc<tokio::net::UdpSocket>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            if n >= 12 && buf[1] == 1 {
                // Echo Request (TS 29.281 §7.2.1): answer with its sequence number.
                let mut resp = vec![0x32, 2, 0, 6];
                resp.extend_from_slice(&[0, 0, 0, 0]);
                resp.extend_from_slice(&buf[8..10]);
                resp.extend_from_slice(&[0, 0, 14, 0]);
                let s = sock.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(GNB_ECHO_HOLD_MS)).await;
                    let _ = s.send_to(&resp, from).await;
                });
            }
        }
    })
}

/// An uplink G-PDU on `teid` from the UE `ue`, its PDU Session Container carrying
/// the RAN DL and UL Delay Results (TS 38.415 §5.5.3.18-19).
fn ul_gpdu(teid: u32, qfi: u8, ue: [u8; 4]) -> Vec<u8> {
    use nextgcore_gtp::v1::types::{PduSessionContainer, UlPduSessionInformation};
    let c = PduSessionContainer::Ul(UlPduSessionInformation {
        qfi,
        dl_delay_result: Some(RAN_DL_MS),
        ul_delay_result: Some(RAN_UL_MS),
        ..Default::default()
    });
    let mut inner = vec![0u8; 28];
    inner[0] = 0x45;
    inner[2..4].copy_from_slice(&28u16.to_be_bytes());
    inner[8] = 64;
    inner[9] = 17;
    inner[12..16].copy_from_slice(&ue);
    inner[16..20].copy_from_slice(&[192, 0, 2, 1]);
    nextgcore_upfd::data_plane::build_relay_gpdu(teid, Some(&c.encode_content()), &inner).unwrap()
}

/// The SMF's N4 toward two in-process UPFs on one socket, the PSA as the pool's
/// only member and the other as the configured I-UPF; both associated.
async fn smf_toward(
    psa: &Upf,
    iupf_upf: &Upf,
) -> (tokio::task::JoinHandle<()>, Arc<pfcp_path::PfcpClient>) {
    let smf_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let psa_client = Arc::new(pfcp_path::PfcpClient::new(
        smf_sock.clone(),
        psa.pfcp,
        [127, 0, 0, 1],
    ));
    let iupf_client = Arc::new(pfcp_path::PfcpClient::new(
        smf_sock.clone(),
        iupf_upf.pfcp,
        [127, 0, 0, 1],
    ));
    let listener = spawn_pfcp_listener(smf_sock, vec![psa_client.clone(), iupf_client.clone()]);
    pfcp_path::set_global_pool(vec![psa_client.clone()]);
    iupf::set(Some((iupf_client.clone(), Vec::new())));
    psa_client.associate().await.expect("the PSA associates");
    iupf_client.associate().await.expect("the I-UPF associates");
    (listener, iupf_client)
}

/// Read one datagram from the test's end of a UPF's N6, waiting up to 3 s.
pub(super) async fn n6_read(fd: RawFd) -> Option<Vec<u8>> {
    let mut out = vec![0u8; 2048];
    for _ in 0..150 {
        let n = unsafe { libc::read(fd, out.as_mut_ptr() as *mut libc::c_void, out.len()) };
        if n > 0 {
            out.truncate(n as usize);
            return Some(out);
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    None
}

/// #2208 step 2 (TS 23.502 §4.3.5.4): a session gets the I-UPF on N9 and its
/// traffic goes through it both ways. The NG-RAN is given the I-UPF's N3
/// F-TEID; an uplink G-PDU sent there leaves the PSA on N6; once the user plane
/// is active (the Update FAR 2 split: the I-UPF toward the gNB, the PSA toward
/// the I-UPF's N9 F-TEID) a downlink packet on the PSA's N6 reaches the gNB from
/// the I-UPF on the gNB's TEID. A release deletes the I-UPF's session with the
/// PSA's.
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_s_traffic_goes_through_the_i_upf_both_ways_2208() {
    if !has_net(
        25,
        "a_session_s_traffic_goes_through_the_i_upf_both_ways_2208",
    ) || !has_net(
        26,
        "a_session_s_traffic_goes_through_the_i_upf_both_ways_2208",
    ) || !has_net(
        27,
        "a_session_s_traffic_goes_through_the_i_upf_both_ways_2208",
    ) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let psa = upf(25).await;
    let iupf_upf = upf(26).await;
    let (listener, _) = smf_toward(&psa, &iupf_upf).await;

    let psi = 15u8;
    let n1_msg = n1(
        psi,
        1,
        gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST,
        &[0x91, 0x00],
    );
    let resp =
        handle_sm_context_create(&create_request("imsi-001010000022088", psi, &n1_msg)).await;
    assert_eq!(resp.status, 201, "created");
    let root: serde_json::Value =
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    let reference = root["smContextRef"].as_str().unwrap().to_string();
    let smf_seid = smf_n4_seid_for(&reference);
    let leg = iupf::leg_of(smf_seid).expect("the I-UPF is inserted");
    assert_eq!(
        settled(|| iupf_upf.sessions.load(Ordering::SeqCst), |n| n == 1).await,
        1,
        "a session at the I-UPF"
    );
    assert_eq!(
        leg.n3.1,
        iupf_upf.ip.octets(),
        "the N3 F-TEID is the I-UPF's"
    );
    assert_eq!(leg.n9.1, iupf_upf.ip.octets());
    assert_eq!(
        leg.psa_ul.1,
        psa.ip.octets(),
        "the I-UPF forwards to the PSA"
    );
    let b = lookup_policy_binding(&reference).unwrap();

    // The NG-RAN is given the I-UPF's N3 F-TEID (the one the Setup Request
    // Transfer, a re-activation and a handover name).
    let n3 = lookup_upf_ul_endpoint(&reference).expect("an N3 endpoint for the NG-RAN");
    assert_eq!(n3, leg.n3, "the NG-RAN's uplink tunnel is the I-UPF's");

    // Uplink: gNB -> I-UPF (N3) -> PSA (N9) -> N6. Sent once the session is in
    // both data planes: each upfd answers its Establishment before it applies it.
    let psa_seid = lookup_upf_seid(&reference).unwrap();
    wait_until(|| {
        psa.dp.sessions.find_by_seid(psa_seid).is_some()
            && iupf_upf.dp.sessions.find_by_seid(leg.upf_seid).is_some()
    })
    .await;
    let (gnb, gnb_ip) = bind_2152(27).await;
    let ul = ul_gpdu(n3.0, b.qfi, b.ue_ip);
    gnb.send_to(&ul, (iupf_upf.ip, 2152)).await.unwrap();
    let out = n6_read(psa.n6.1)
        .await
        .expect("the uplink leaves the PSA on N6");
    assert_eq!(&out[12..16], &b.ue_ip, "the UE's packet");

    // Activation, then downlink: N6 -> PSA -> I-UPF (N9) -> gNB (N3).
    pfcp_session_modify(
        smf_seid,
        lookup_upf_seid(&reference).unwrap(),
        0x2208,
        gnb_ip.octets(),
        false,
        None,
    )
    .await
    .expect("the user plane activates");
    let mut dl = [0u8; 28];
    dl[0] = 0x45;
    dl[2..4].copy_from_slice(&28u16.to_be_bytes());
    dl[8] = 64;
    dl[9] = 17;
    dl[12..16].copy_from_slice(&[192, 0, 2, 1]);
    dl[16..20].copy_from_slice(&b.ue_ip);
    let mut buf = vec![0u8; 2048];
    let mut got = None;
    for _ in 0..50 {
        unsafe { libc::write(psa.n6.1, dl.as_ptr() as *const libc::c_void, dl.len()) };
        if let Ok(Ok((n, from))) = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            gnb.recv_from(&mut buf),
        )
        .await
        {
            if n > 8 && buf[1] == 0xff {
                got = Some((buf[..n].to_vec(), from));
                break;
            }
        }
    }
    let (gpdu, from) = got.expect("the downlink reaches the gNB");
    assert_eq!(
        from.ip(),
        std::net::IpAddr::V4(iupf_upf.ip),
        "from the I-UPF"
    );
    assert_eq!(
        u32::from_be_bytes(gpdu[4..8].try_into().unwrap()),
        0x2208,
        "on the gNB's TEID"
    );

    // R43 M3: AN release (BUFF|NOCP): the PSA buffers, so the downlink reaches
    // nobody meanwhile; on re-activation the buffered packet comes out of the
    // I-UPF to the (new) gNB tunnel. The probes sent above are drained first.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    while let Ok(Ok(_)) = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        gnb.recv_from(&mut buf),
    )
    .await
    {}
    pfcp_deactivate_dl_far(smf_seid, lookup_upf_seid(&reference).unwrap())
        .await
        .expect("the user plane is released");
    // In both data planes before the probe (each upfd answers, then applies).
    settled_far2(&psa, psa_seid, |(a, _)| {
        a & crate::n4_build::apply_action::FORW == 0
    })
    .await;
    settled_far2(&iupf_upf, leg.upf_seid, |(a, _)| {
        a & crate::n4_build::apply_action::FORW == 0
    })
    .await;
    let mut marked = dl;
    marked[4] = 0x22; // an IP identification that tells this packet apart
    marked[5] = 0x08;
    unsafe {
        libc::write(
            psa.n6.1,
            marked.as_ptr() as *const libc::c_void,
            marked.len(),
        )
    };
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(300),
            gnb.recv_from(&mut buf)
        )
        .await
        .is_err(),
        "nothing reaches the gNB while the session is idle"
    );
    // #2287: the I-UPF applies slowly. The SMF updates it before the PSA, so the
    // PSA's flushed buffer meets an I-UPF already forwarding toward the new gNB
    // tunnel; that holds only while a UPF answers once its change is in effect.
    // Answered on receipt, the PSA flushed into an I-UPF still idle, which
    // dropped the packet (1 in 1000 runs without the delay; every run with it).
    iupf_upf
        .dp
        .set_apply_delay_for_test(Some(std::time::Duration::from_millis(300)));
    pfcp_session_modify(
        smf_seid,
        lookup_upf_seid(&reference).unwrap(),
        0x220a,
        gnb_ip.octets(),
        true,
        None,
    )
    .await
    .expect("the user plane is re-activated");
    iupf_upf.dp.set_apply_delay_for_test(None);
    // The I-UPF first sends the End Marker on the old tunnel (SNDEM, TS 29.281
    // §7.3.2), then the buffered G-PDU on the new one.
    let mut end_marker_on_old = false;
    let (n, from) = loop {
        let (n, from) =
            tokio::time::timeout(std::time::Duration::from_secs(3), gnb.recv_from(&mut buf))
                .await
                .expect("the buffered packet is delivered")
                .unwrap();
        if buf[1] == 0xfe {
            end_marker_on_old |= u32::from_be_bytes(buf[4..8].try_into().unwrap()) == 0x2208;
            continue;
        }
        break (n, from);
    };
    assert!(
        end_marker_on_old,
        "the End Marker on the old tunnel, from the I-UPF"
    );
    assert_eq!(
        from.ip(),
        std::net::IpAddr::V4(iupf_upf.ip),
        "through the I-UPF"
    );
    assert_eq!(
        u32::from_be_bytes(buf[4..8].try_into().unwrap()),
        0x220a,
        "on the new tunnel"
    );
    assert!(
        buf[..n].windows(2).any(|w| w == [0x22, 0x08]),
        "the packet the PSA buffered"
    );

    // Release: both N4 sessions go.
    pfcp_session_delete(smf_seid, lookup_upf_seid(&reference).unwrap(), None)
        .await
        .expect("the PSA session is deleted");
    assert!(
        iupf::leg_of(smf_seid).is_none(),
        "the I-UPF leg went with it"
    );
    assert_eq!(
        (
            psa.sessions.load(Ordering::SeqCst),
            iupf_upf.sessions.load(Ordering::SeqCst)
        ),
        (0, 0),
        "both UPFs' sessions are deleted"
    );

    listener.abort();
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    iupf::set(None);
    pfcp_path::clear_global_upf_for_test();
}

/// #2208 criterion: the per-flow delay through an I-UPF, end to end.
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_per_flow_delay_through_an_i_upf_reaches_the_pcf_2208() {
    if !has_net(
        22,
        "the_per_flow_delay_through_an_i_upf_reaches_the_pcf_2208",
    ) || !has_net(
        23,
        "the_per_flow_delay_through_an_i_upf_reaches_the_pcf_2208",
    ) || !has_net(
        24,
        "the_per_flow_delay_through_an_i_upf_reaches_the_pcf_2208",
    ) {
        return;
    }
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    let _e = event_exposure::lock_store();
    event_exposure::clear_for_test();
    qos_mon::clear_for_test();
    pcc_qos_mon::clear_for_test();
    let _pcc = pcc_qos_mon::PccForTest::on();
    let _method = pcc_qos_mon::MethodForTest::set(pcc_qos_mon::Method::GtpuPath);
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);

    // The two UPFs, and the SMF's N4 toward them.
    let psa = upf(22).await;
    let iupf_upf = upf(23).await;
    let (listener, _) = smf_toward(&psa, &iupf_upf).await;

    // The PCF: the policy in the create answer, QoS monitoring reports recorded.
    let reports: Arc<std::sync::Mutex<Vec<serde_json::Value>>> = Default::default();
    let sink = reports.clone();
    let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let pcf_port = port_addr.port();
    let pcf = SbiServer::on_listener(
        SbiServerConfig::new(std::net::SocketAddr::from(([127, 0, 0, 1], pcf_port))),
        port_listener,
    );
    pcf.start(move |req: SbiRequest| {
        let sink = sink.clone();
        async move {
            if req.header.uri.ends_with("/sm-policies") {
                let mut d = serde_json::json!({
                    "sessRules": {},
                    "pccRules": { "r1": { "pccRuleId": "r1", "precedence": 10, "refQosMon": ["qm1"] } },
                    "qosMonDecs": { "qm1": {
                        "qmId": "qm1",
                        "reqQosMonParams": ["DOWNLINK", "UPLINK", "ROUND_TRIP"],
                        "repFreqs": ["PERIODIC"],
                        "repPeriod": 1,
                    }},
                    "policyCtrlReqTriggers": ["QOS_MONITORING"],
                });
                d["suppFeat"] = serde_json::json!("800100");
                return SbiResponse::with_status(201)
                    .with_header("Location", "/npcf-smpolicycontrol/v1/sm-policies/pol-2208e")
                    .with_body(d.to_string(), "application/json");
            }
            if req.header.uri.ends_with("/update") {
                if let Some(b) = req.http.content.as_deref().and_then(|c| serde_json::from_str(c).ok()) {
                    sink.lock().unwrap().push(b);
                }
                return SbiResponse::with_status(200).with_body("{}".to_string(), "application/json");
            }
            SbiResponse::with_status(204)
        }
    })
    .await
    .expect("stub PCF starts");
    std::env::set_var("PCF_URI", format!("http://127.0.0.1:{pcf_port}"));

    // The PDU session.
    let psi = 14u8;
    let n1_msg = n1(
        psi,
        1,
        gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST,
        &[0x91, 0x00],
    );
    let resp =
        handle_sm_context_create(&create_request("imsi-001010000022089", psi, &n1_msg)).await;
    assert_eq!(resp.status, 201, "created");
    let root: serde_json::Value =
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    let reference = root["smContextRef"].as_str().unwrap().to_string();
    let smf_seid = smf_n4_seid_for(&reference);
    let leg = iupf::leg_of(smf_seid).expect("the I-UPF is inserted");
    assert_eq!(
        leg.n3.1,
        iupf_upf.ip.octets(),
        "the N3 F-TEID is the I-UPF's"
    );
    assert_eq!(
        leg.psa_ul.1,
        psa.ip.octets(),
        "the I-UPF forwards to the PSA"
    );
    let b = lookup_policy_binding(&reference).unwrap();

    // The gNB answers PDU Session Resource Setup: the DL tunnel goes to the I-UPF.
    let (gnb, gnb_ip) = bind_2152(24).await;
    let gnb = Arc::new(gnb);
    let echo = spawn_gnb_echo(gnb.clone());
    pfcp_session_modify(
        smf_seid,
        lookup_upf_seid(&reference).unwrap(),
        0x2208,
        gnb_ip.octets(),
        false,
        None,
    )
    .await
    .expect("the user plane activates");
    qos_mon::on_user_plane_active(&reference);

    // Uplink for a few measurement periods. The first period can end before the
    // I-UPF's first Echo round to the gNB (an unknown N3 delay is not added,
    // #2197), so the report taken is one of a period that began after it: the
    // third with delays.
    let pkt = ul_gpdu(leg.n3.0, b.qfi, b.ue_ip);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut delays = None;
    while std::time::Instant::now() < deadline {
        let _ = gnb.send_to(&pkt, (iupf_upf.ip, 2152)).await;
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let got: Vec<serde_json::Value> = reports
            .lock()
            .unwrap()
            .iter()
            .flat_map(|b| b["qosMonReports"].as_array().cloned().unwrap_or_default())
            .filter(|r| r["dlDelays"].is_array())
            .collect();
        if got.len() >= 3 {
            delays = got.into_iter().nth(2);
            break;
        }
    }
    let r = delays.expect("QoS monitoring reports with delays reach the PCF");
    assert_eq!(r["refPccRuleIds"], serde_json::json!(["r1"]));
    let dl = r["dlDelays"][0].as_u64().unwrap();
    let ul = r["ulDelays"][0].as_u64().unwrap();
    let rt = r["rtDelays"][0].as_u64().unwrap();
    let n3 = GNB_ECHO_HOLD_MS / 2;
    // DL = N3 (the I-UPF's, ~hold/2) + N9 (the PSA's, ~0) + RAN DL; UL likewise.
    assert!(
        (RAN_DL_MS as u64 + n3..=RAN_DL_MS as u64 + n3 + 40).contains(&dl),
        "DL {dl} ms: RAN {RAN_DL_MS} + N3 ~{n3} + N9 ~0"
    );
    assert!(
        (RAN_UL_MS as u64 + n3..=RAN_UL_MS as u64 + n3 + 40).contains(&ul),
        "UL {ul} ms: RAN {RAN_UL_MS} + N3 ~{n3} + N9 ~0"
    );
    assert_eq!(rt, dl + ul, "RTT = DL + UL (TS 29.244 §5.24.5.4)");
    // Each UPF holds the IE 271 meant for it: the I-UPF toward the gNB (N3), the
    // PSA toward the I-UPF, as an N9 peer.
    let tdr = |u: &Upf, seid: u64| u.dp.with_transport_delay(|m| m.pdr(seid, 1));
    let at_iupf = tdr(&iupf_upf, leg.upf_seid).expect("the I-UPF's UL PDR has IE 271");
    assert_eq!(
        at_iupf.peer,
        std::net::IpAddr::V4(gnb_ip),
        "the I-UPF's preceding peer is the gNB"
    );
    let source_type = |u: &Upf, seid: u64| {
        u.dp.sessions
            .find_by_seid(seid)
            .and_then(|s| s.pdr_source_types.read().unwrap().get(&1).copied())
    };
    assert_eq!(
        source_type(&iupf_upf, leg.upf_seid),
        None,
        "no IE 160 at the I-UPF"
    );
    let at_psa =
        tdr(&psa, lookup_upf_seid(&reference).unwrap()).expect("the PSA's UL PDR has IE 271");
    assert_eq!(
        at_psa.peer,
        std::net::IpAddr::V4(iupf_upf.ip),
        "the PSA's preceding peer is the I-UPF"
    );
    assert_eq!(
        source_type(&psa, lookup_upf_seid(&reference).unwrap()),
        Some(iupf::INTERFACE_TYPE_N9),
        "the PSA's UL PDR says N9 (IE 160, TS 29.244 §8.2.118)"
    );

    // Release: both N4 sessions go.
    std::env::remove_var("PCF_URI");
    pfcp_session_delete(smf_seid, lookup_upf_seid(&reference).unwrap(), None)
        .await
        .expect("the PSA session is deleted");
    assert!(
        iupf::leg_of(smf_seid).is_none(),
        "the I-UPF leg went with it"
    );
    echo.abort();
    listener.abort();
    cancel_gsm_timer(&reference, timer::SmfTimerId::T3591);
    qos_mon::quiesce_for_test().await;
    cancel_gsm_timer_for_test(&reference);
    qos_mon::forget(&reference);
    pcc_qos_mon::clear_for_test();
    forget_seeded_session(&reference);
    iupf::set(None);
    pfcp_path::clear_global_upf_for_test();
    pcf.stop().await.ok();
}

/// The I-UPF's FAR 2, as its data plane holds it: (Apply Action, OHC TEID).
/// #2270 follow-up (B13's `..._applies_nothing_2208` flake): upfd answers a PFCP
/// request before its own state shows it. A Session Establishment is answered,
/// then the session is recorded and counted. A Modification is answered, then its
/// rules go to the data plane on another task. So the I-UPF's state read the
/// moment the SMF has its answer can still be the old one. Wait until `done`
/// (bounded, as [`wait_until`]) and return what is there, for the assertion to
/// judge. Only for a state the SMF's step makes; a state that must stay is read
/// at once.
async fn settled<T: Copy>(read: impl Fn() -> T, done: impl Fn(T) -> bool) -> T {
    wait_until(|| done(read())).await;
    read()
}

/// [`settled`] for the I-UPF's FAR 2, waiting first for the session itself to
/// reach the data plane.
async fn settled_far2(
    u: &Upf,
    upf_seid: u64,
    done: impl Fn((u16, Option<u32>)) -> bool,
) -> (u16, Option<u32>) {
    wait_until(|| u.dp.sessions.find_by_seid(upf_seid).is_some() && done(iupf_far2(u, upf_seid)))
        .await;
    iupf_far2(u, upf_seid)
}

fn iupf_far2(u: &Upf, upf_seid: u64) -> (u16, Option<u32>) {
    let s =
        u.dp.sessions
            .find_by_seid(upf_seid)
            .expect("the I-UPF's session");
    let fars = s.fars.read().unwrap();
    let f = &fars[&crate::DL_FAR_ID];
    (f.apply_action, f.ohc_teid)
}

/// A session on the stand-in PSA (which can refuse) with the real I-UPF, for the
/// failure-path tests (R43 M1/M2 on #2243).
async fn session_with_refusing_psa(
    iupf_upf: &Upf,
    supi: &str,
    psi: u8,
) -> (
    pfcp_path::stand_in::StandInUpf,
    String,
    u64,
    iupf::IupfLeg,
    tokio::task::JoinHandle<()>,
) {
    let (psa, reference, seid, leg, listener, _, _) =
        session_with_refusing_psa_on(iupf_upf, supi, psi, None).await;
    (psa, reference, seid, leg, listener)
}

/// [`session_with_refusing_psa`], with the I-UPF client's Session Deletion
/// timer shortened when given, and its socket and client returned too.
#[allow(clippy::type_complexity)]
async fn session_with_refusing_psa_on(
    iupf_upf: &Upf,
    supi: &str,
    psi: u8,
    deletion_timer: Option<(std::time::Duration, u32)>,
) -> (
    pfcp_path::stand_in::StandInUpf,
    String,
    u64,
    iupf::IupfLeg,
    tokio::task::JoinHandle<()>,
    Arc<tokio::net::UdpSocket>,
    Arc<pfcp_path::PfcpClient>,
) {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let psa = pfcp_path::stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let mut client = pfcp_path::PfcpClient::new(sock.clone(), iupf_upf.pfcp, [127, 0, 0, 1]);
    if let Some((t1, n1)) = deletion_timer {
        client = client.with_deletion_timer_for_test(t1, n1);
    }
    let client = Arc::new(client);
    let listener = spawn_pfcp_listener(sock.clone(), vec![client.clone()]);
    iupf::set(Some((client.clone(), Vec::new())));
    client.associate().await.expect("the I-UPF associates");
    let n1_msg = n1(
        psi,
        1,
        gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST,
        &[0x91, 0x00],
    );
    let resp = handle_sm_context_create(&create_request(supi, psi, &n1_msg)).await;
    assert_eq!(resp.status, 201, "created");
    let root: serde_json::Value =
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    let reference = root["smContextRef"].as_str().unwrap().to_string();
    let seid = smf_n4_seid_for(&reference);
    let leg = iupf::leg_of(seid).expect("the I-UPF is inserted");
    (psa, reference, seid, leg, listener, sock, client)
}

/// R43 M1 on #2243, failure-path properties 1 and 3: a split modification the
/// PSA refuses, or one cancelled between its halves, leaves both UPFs as they
/// were.
/// - Toward active, the I-UPF goes first: a PSA refusal puts the I-UPF's FAR 2
///   back to BUFF; a cancellation between the halves puts it back to the
///   previous NG-RAN tunnel.
/// - Toward idle (an Apply Action change), the PSA goes first: a PSA refusal
///   leaves the I-UPF untouched; a cancellation between the halves puts the
///   PSA's FAR 2 back to FORW toward the I-UPF.
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_split_the_psa_refuses_or_that_is_cancelled_applies_nothing_2208() {
    if !has_net(
        28,
        "a_split_the_psa_refuses_or_that_is_cancelled_applies_nothing_2208",
    ) {
        return;
    }
    use crate::n4_build::apply_action::{BUFF, FORW};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    let iupf_upf = upf(28).await;
    let (psa, reference, seid, leg, listener) =
        session_with_refusing_psa(&iupf_upf, "imsi-001010000022087", 6).await;
    let upf_seid = lookup_upf_seid(&reference).unwrap();
    assert_eq!(
        settled_far2(&iupf_upf, leg.upf_seid, |(a, _)| a & BUFF != 0)
            .await
            .0
            & FORW,
        0,
        "buffering at first"
    );

    // Toward active, the PSA refuses: the I-UPF is put back to BUFF.
    psa.reject_modification(1);
    assert!(
        pfcp_session_modify(seid, upf_seid, 0x2208, [127, 0, 0, 77], false, None)
            .await
            .is_err()
    );
    let (action, ohc) = settled_far2(&iupf_upf, leg.upf_seid, |(a, _)| a & FORW == 0).await;
    assert_eq!(
        (action & FORW, action & BUFF),
        (0, BUFF),
        "the I-UPF buffers again: {action:#x} {ohc:?}"
    );

    // Activated for real.
    pfcp_session_modify(seid, upf_seid, 0x2208, [127, 0, 0, 77], false, None)
        .await
        .expect("activated");
    assert_eq!(
        settled_far2(&iupf_upf, leg.upf_seid, |f| f == (FORW, Some(0x2208))).await,
        (FORW, Some(0x2208))
    );

    // Toward active, cancelled between the halves: back to the previous tunnel.
    let hold = iupf::BetweenLegs::arm();
    let task = tokio::spawn(async move {
        let _ = pfcp_session_modify(seid, upf_seid, 0x2209, [127, 0, 0, 78], true, None).await;
    });
    hold.reached.notified().await;
    assert_eq!(
        settled_far2(&iupf_upf, leg.upf_seid, |(_, t)| t == Some(0x2209))
            .await
            .1,
        Some(0x2209),
        "the I-UPF half is applied"
    );
    task.abort();
    let _ = task.await;
    drop(hold);
    settled_far2(&iupf_upf, leg.upf_seid, |(_, t)| t == Some(0x2208)).await;
    assert_eq!(
        iupf_far2(&iupf_upf, leg.upf_seid),
        (FORW, Some(0x2208)),
        "the previous tunnel"
    );

    // Toward idle, the PSA refuses: the PSA goes first, so the I-UPF is untouched.
    psa.reject_modification(1);
    assert!(pfcp_deactivate_dl_far(seid, upf_seid).await.is_err());
    assert_eq!(
        iupf_far2(&iupf_upf, leg.upf_seid),
        (FORW, Some(0x2208)),
        "the I-UPF still forwards"
    );

    // Toward idle, cancelled between the halves: the PSA's FAR 2 is put back to
    // FORW toward the I-UPF's N9 F-TEID, and the I-UPF never heard of it.
    psa.clear_seen();
    let hold = iupf::BetweenLegs::arm();
    let task = tokio::spawn(async move {
        let _ = pfcp_deactivate_dl_far(seid, upf_seid).await;
    });
    hold.reached.notified().await;
    task.abort();
    let _ = task.await;
    drop(hold);
    let n9 = leg.n9;
    wait_until(|| psa.modification_bodies().len() >= 2).await;
    let bodies = psa.modification_bodies();
    let restored = bodies.last().unwrap();
    let ohc = pfcp_path::find_ie(restored, 10)
        .and_then(|f| pfcp_path::find_ie(f, 11))
        .and_then(|fp| pfcp_path::find_ie(fp, 84));
    assert_eq!(
        ohc.map(|o| (
            u32::from_be_bytes(o[2..6].try_into().unwrap()),
            [o[6], o[7], o[8], o[9]]
        )),
        Some(n9),
        "the PSA's FAR 2 forwards to the I-UPF again"
    );
    assert_eq!(
        iupf_far2(&iupf_upf, leg.upf_seid),
        (FORW, Some(0x2208)),
        "the I-UPF never stopped"
    );

    // R43 on #2243, minor 2: cancelled while the first half (the PSA's) is in
    // flight: whether or not the PSA applied it, it is undone.
    psa.clear_seen();
    psa.delay_modifications(300);
    let task = tokio::spawn(async move {
        let _ = pfcp_deactivate_dl_far(seid, upf_seid).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    task.abort();
    let _ = task.await;
    wait_until(|| psa.modification_bodies().len() >= 2).await;
    psa.delay_modifications(0);
    let bodies = psa.modification_bodies();
    let ohc = pfcp_path::find_ie(bodies.last().unwrap(), 10)
        .and_then(|f| pfcp_path::find_ie(f, 11))
        .and_then(|fp| pfcp_path::find_ie(fp, 84));
    assert_eq!(
        ohc.map(|o| (
            u32::from_be_bytes(o[2..6].try_into().unwrap()),
            [o[6], o[7], o[8], o[9]]
        )),
        Some(n9),
        "undone even though the PSA's half was still in flight"
    );
    assert_eq!(iupf_far2(&iupf_upf, leg.upf_seid), (FORW, Some(0x2208)));

    listener.abort();
    iupf::forget(seid);
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    iupf::set(None);
    drop(psa);
}

/// R43 M2 on #2243: a PSA session that goes without an N4 Deletion (here the
/// PSA's association is torn down, TS 23.527 §4.2) releases its I-UPF leg: the
/// I-UPF's session is deleted and the leg forgotten.
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_psa_teardown_deletes_the_i_upf_session_2208() {
    if !has_net(29, "a_psa_teardown_deletes_the_i_upf_session_2208") {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    let iupf_upf = upf(29).await;
    let (psa, reference, seid, _leg, listener) =
        session_with_refusing_psa(&iupf_upf, "imsi-001010000022086", 7).await;
    assert_eq!(
        settled(|| iupf_upf.sessions.load(Ordering::SeqCst), |n| n == 1).await,
        1
    );
    psa.client
        .teardown_association("test: the PSA restarted")
        .await;
    wait_until(|| iupf_upf.sessions.load(Ordering::SeqCst) == 0).await;
    assert_eq!(
        iupf_upf.sessions.load(Ordering::SeqCst),
        0,
        "the I-UPF's session is deleted"
    );
    assert!(iupf::leg_of(seid).is_none(), "and the leg forgotten");
    listener.abort();
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    iupf::set(None);
    drop(psa);
}

/// The PSA's FAR 2 Apply Action in the last Session Modification the stand-in
/// PSA received, if it carried one.
fn last_psa_far2_action(psa: &pfcp_path::stand_in::StandInUpf) -> Option<u16> {
    let bodies = psa.modification_bodies();
    let far = pfcp_path::find_ie(bodies.last()?, 10)?;
    let id = pfcp_path::find_ie(far, 108)?;
    if u32::from_be_bytes(id.get(..4)?.try_into().ok()?) != crate::DL_FAR_ID {
        return None;
    }
    let a = pfcp_path::find_ie(far, 44)?;
    Some(u16::from(*a.first()?) | (u16::from(a.get(1).copied().unwrap_or(0)) << 8))
}

/// #2225, criterion 1 (TS 23.527 §4.3.4): the I-UPF's association is lost. Its
/// PSA session is alive, so it is deleted there, not flushed, and released (#39
/// when an AMF is known). The leg is forgotten. The I-UPF's session, which it
/// kept (no restart), waits in the deletion queue and is deleted once the I-UPF
/// is associated again (R43's fire-and-forget note on #2243).
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_i_upf_loss_releases_its_sessions_at_the_psa_2225() {
    if !has_net(30, "an_i_upf_loss_releases_its_sessions_at_the_psa_2225") {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    iupf::clear_pending_deletions();
    let iupf_upf = upf(30).await;
    let (psa, reference, seid, _leg, listener) =
        session_with_refusing_psa(&iupf_upf, "imsi-001010000022250", 5).await;
    assert_eq!(
        settled(|| iupf_upf.sessions.load(Ordering::SeqCst), |n| n == 1).await,
        1
    );
    let client = iupf::client().expect("the I-UPF");
    assert!(
        pfcp_path::holds_session_seid(iupf::leg_seid(seid)),
        "the leg is held"
    );
    psa.clear_seen();

    client
        .teardown_association("test: the I-UPF's heartbeat was lost")
        .await;
    assert!(iupf::leg_of(seid).is_none(), "the leg is forgotten");
    wait_until(|| {
        psa.seen()
            .contains(&pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST)
    })
    .await;
    assert!(
        psa.seen()
            .contains(&pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST),
        "the session is deleted at its live PSA: {:?}",
        psa.seen()
    );
    assert_eq!(
        iupf::pending_deletions(),
        1,
        "the I-UPF's session waits for the I-UPF"
    );
    assert_eq!(iupf_upf.sessions.load(Ordering::SeqCst), 1);

    client
        .associate()
        .await
        .expect("the I-UPF associates again");
    wait_until(|| iupf_upf.sessions.load(Ordering::SeqCst) == 0).await;
    assert_eq!(
        iupf_upf.sessions.load(Ordering::SeqCst),
        0,
        "the queued deletion reached the I-UPF"
    );
    wait_until(|| iupf::pending_deletions() == 0).await;
    assert_eq!(iupf::pending_deletions(), 0);

    listener.abort();
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    iupf::set(None);
    drop(psa);
}

/// #2225, criterion 2 (TS 29.244 §5.10A, TS 23.527 §5.4): the I-UPF reports its
/// GTP-U path toward the NG-RAN failed, in a real Node Report Request through its
/// client's N4 engine.
/// - At once, the session's access side is deactivated: the PSA's FAR 2 gets
///   BUFF|NOCP and, through the split, the I-UPF's FAR 2 stops forwarding.
/// - After the hold, the session still points at the failed peer and is
///   released: deleted at the PSA, and its I-UPF session deleted with it.
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_i_upf_path_failure_deactivates_then_releases_its_sessions_2225() {
    if !has_net(
        31,
        "an_i_upf_path_failure_deactivates_then_releases_its_sessions_2225",
    ) {
        return;
    }
    use crate::n4_build::apply_action::{BUFF, FORW, NOCP};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    up_path::reset_for_test();
    iupf::clear_pending_deletions();
    let iupf_upf = upf(31).await;
    let (psa, reference, seid, leg, listener) =
        session_with_refusing_psa(&iupf_upf, "imsi-001010000022251", 5).await;
    let upf_seid = lookup_upf_seid(&reference).unwrap();
    let gnb = [127, 0, 0, 81];
    pfcp_session_modify(seid, upf_seid, 0x2251, gnb, false, None)
        .await
        .expect("activated");
    assert_eq!(
        settled_far2(&iupf_upf, leg.upf_seid, |f| f == (FORW, Some(0x2251))).await,
        (FORW, Some(0x2251))
    );
    psa.clear_seen();
    up_path::set_hold_for_test(Some(std::time::Duration::from_millis(600)));

    // Node ID (IPv4) | Node Report Type UPFR | UPFR { Remote GTP-U Peer V4 gNB }.
    let mut body = vec![0, 60, 0, 5, 0];
    body.extend_from_slice(&iupf_upf.ip.octets());
    body.extend_from_slice(&[0, 101, 0, 1, 0x01]);
    body.extend_from_slice(&[0, 102, 0, 9, 0, 103, 0, 5, 0x02]);
    body.extend_from_slice(&gnb);
    let pkt = pfcp_path::encode_wire_message(
        pfcp_path::pfcp_message_type::NODE_REPORT_REQUEST,
        None,
        0x2251,
        &body,
    );
    let client = iupf::client().expect("the I-UPF");
    assert!(client.on_datagram(&pkt, iupf_upf.pfcp).await, "consumed");

    wait_until(|| last_psa_far2_action(&psa).is_some_and(|a| a & NOCP != 0)).await;
    let a = last_psa_far2_action(&psa).expect("the PSA's FAR 2 is updated");
    assert_eq!(
        (a & FORW, a & BUFF, a & NOCP),
        (0, BUFF, NOCP),
        "the PSA buffers"
    );
    settled_far2(&iupf_upf, leg.upf_seid, |(a, _)| a & FORW == 0).await;
    assert_eq!(
        iupf_far2(&iupf_upf, leg.upf_seid).0 & FORW,
        0,
        "the I-UPF stops forwarding toward the failed NG-RAN"
    );

    wait_until(|| {
        psa.seen()
            .contains(&pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST)
    })
    .await;
    assert!(
        psa.seen()
            .contains(&pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST),
        "released after the hold"
    );
    wait_until(|| iupf_upf.sessions.load(Ordering::SeqCst) == 0).await;
    assert_eq!(iupf_upf.sessions.load(Ordering::SeqCst), 0);

    up_path::reset_for_test();
    listener.abort();
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    iupf::set(None);
    drop(psa);
}

/// #2225, criterion 3 (TS 23.527 §5.3.3.2): an Error Indication Report from the
/// I-UPF names its leg's SEID. It is accepted as the PSA session's (cause 1, with
/// the I-UPF's SEID in the header), and the session's user plane is deactivated,
/// not deleted: the I-UPF is controlled by this SMF.
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_i_upf_error_indication_report_is_its_psa_session_s_2225() {
    if !has_net(
        32,
        "an_i_upf_error_indication_report_is_its_psa_session_s_2225",
    ) {
        return;
    }
    use crate::n4_build::apply_action::{BUFF, FORW, NOCP};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    up_path::reset_for_test();
    let iupf_upf = upf(32).await;
    let (psa, reference, seid, leg, listener) =
        session_with_refusing_psa(&iupf_upf, "imsi-001010000022252", 5).await;
    let upf_seid = lookup_upf_seid(&reference).unwrap();
    let gnb = [127, 0, 0, 82];
    pfcp_session_modify(seid, upf_seid, 0x2252, gnb, false, None)
        .await
        .expect("activated");
    psa.clear_seen();

    // Report Type ERIR | Error Indication Report { Remote F-TEID V4 0x2252 gNB }.
    let mut body = vec![0, 39, 0, 1, 0x04];
    body.extend_from_slice(&[0, 99, 0, 13, 0, 21, 0, 9, 0x01, 0, 0, 0x22, 0x52]);
    body.extend_from_slice(&gnb);
    let pkt = pfcp_path::encode_wire_message(
        pfcp_path::pfcp_message_type::SESSION_REPORT_REQUEST,
        Some(leg.smf_seid),
        0x2252,
        &body,
    );
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = iupf::client().expect("the I-UPF");
    handle_pfcp_session_report_from(&sock, &pkt, peer.local_addr().unwrap(), Some(&client)).await;
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), peer.recv(&mut buf))
        .await
        .expect("answered")
        .unwrap();
    let resp = &buf[..n];
    assert_eq!(
        resp[1],
        pfcp_path::pfcp_message_type::SESSION_REPORT_RESPONSE
    );
    assert_eq!(
        u64::from_be_bytes(resp[4..12].try_into().unwrap()),
        leg.upf_seid,
        "the I-UPF's SEID in the header (TS 29.244 §7.2.2.4.1)"
    );
    assert_eq!(pfcp_path::parse_cause(&resp[16..]), Some(1), "accepted");

    wait_until(|| last_psa_far2_action(&psa).is_some_and(|a| a & NOCP != 0)).await;
    let a = last_psa_far2_action(&psa).expect("the PSA's FAR 2 is updated");
    assert_eq!((a & FORW, a & BUFF), (0, BUFF), "the PSA buffers");
    settled_far2(&iupf_upf, leg.upf_seid, |(a, _)| a & FORW == 0).await;
    assert_eq!(iupf_far2(&iupf_upf, leg.upf_seid).0 & FORW, 0);
    assert!(
        !psa.seen()
            .contains(&pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST),
        "deactivated, not deleted"
    );

    // The I-UPF's N9 uplink rejected by the PSA (an Error Indication on the leg's
    // FAR 1): still the access side that is deactivated, the PSA's FAR 2, never
    // the PSA's own FAR 1, which is its N6.
    pfcp_session_modify(seid, upf_seid, 0x2252, gnb, false, None)
        .await
        .expect("active again");
    psa.clear_seen();
    let mut body = vec![0, 39, 0, 1, 0x04];
    body.extend_from_slice(&[0, 99, 0, 13, 0, 21, 0, 9, 0x01]);
    body.extend_from_slice(&leg.psa_ul.0.to_be_bytes());
    body.extend_from_slice(&leg.psa_ul.1);
    let pkt = pfcp_path::encode_wire_message(
        pfcp_path::pfcp_message_type::SESSION_REPORT_REQUEST,
        Some(leg.smf_seid),
        0x2253,
        &body,
    );
    handle_pfcp_session_report_from(&sock, &pkt, peer.local_addr().unwrap(), Some(&client)).await;
    wait_until(|| !psa.modification_bodies().is_empty()).await;
    let bodies = psa.modification_bodies();
    let far_ids: Vec<u32> = bodies
        .iter()
        .filter_map(|b| pfcp_path::find_ie(b, 10))
        .filter_map(|f| pfcp_path::find_ie(f, 108))
        .map(|id| u32::from_be_bytes(id[..4].try_into().unwrap()))
        .collect();
    assert_eq!(far_ids, vec![crate::DL_FAR_ID], "the PSA's FAR 2 only");

    up_path::reset_for_test();
    listener.abort();
    iupf::forget(seid);
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    iupf::set(None);
    drop(psa);
}

/// #2225, criterion 3: a Downlink Data Report from the I-UPF (its FAR 2 has
/// BUFF|NOCP at AN release) names its leg's SEID, and pages the UE of the PSA
/// session through its serving AMF (TS 23.502 §4.2.3.3).
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_i_upf_downlink_data_report_pages_for_its_psa_session_2225() {
    if !has_net(
        33,
        "an_i_upf_downlink_data_report_pages_for_its_psa_session_2225",
    ) {
        return;
    }
    use nextgcore_sbi::message::SbiResponse;
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    let iupf_upf = upf(33).await;
    let (psa, reference, seid, leg, listener) =
        session_with_refusing_psa(&iupf_upf, "imsi-001010000022253", 5).await;

    let uris: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let sink = uris.clone();
    let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let amf = SbiServer::on_listener(
        SbiServerConfig::new(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            port_addr.port(),
        ))),
        port_listener,
    );
    amf.start(move |req: SbiRequest| {
        let sink = sink.clone();
        async move {
            sink.lock().unwrap().push(req.header.uri.clone());
            SbiResponse::with_status(200)
        }
    })
    .await
    .expect("amf start");
    {
        let ctx = smf_self();
        let c = ctx.read().unwrap();
        let mut sess = c.sess_find_by_sm_context_ref(&reference).expect("session");
        sess.up_cnx_state = context::UpCnxState::Deactivated;
        sess.sm_context_status_uri = Some(format!("http://127.0.0.1:{}", port_addr.port()));
        c.sess_update(&sess);
        let mut bindings = c.policy_bindings.write().unwrap();
        if let Some(b) = bindings.get_mut(&reference) {
            b.sm_context_status_uri = Some(format!("http://127.0.0.1:{}", port_addr.port()));
        }
        drop(bindings);
        drop(c);
    }

    // Report Type DLDR | Downlink Data Report { PDR ID 2 }.
    let body = [0, 39, 0, 1, 0x01, 0, 83, 0, 6, 0, 56, 0, 2, 0, 2];
    let pkt = pfcp_path::encode_wire_message(
        pfcp_path::pfcp_message_type::SESSION_REPORT_REQUEST,
        Some(leg.smf_seid),
        0x2253,
        &body,
    );
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = iupf::client().expect("the I-UPF");
    handle_pfcp_session_report_from(&sock, &pkt, "127.0.0.1:9".parse().unwrap(), Some(&client))
        .await;
    wait_until(|| !uris.lock().unwrap().is_empty()).await;
    let seen = uris.lock().unwrap().clone();
    assert!(
        seen.iter().any(|u| u.contains("/n1-n2-messages")),
        "the UE is paged through its AMF: {seen:?}"
    );

    let _ = amf.stop().await;
    listener.abort();
    iupf::forget(seid);
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    iupf::set(None);
    drop(psa);
}

/// R45 M1 on #2268: a restarted I-UPF holds none of the old sessions, and may give
/// out their SEIDs again (upfd does not since #2747, another UPF can). The deletion queued at the loss names an old
/// I-UPF SEID that a new session's leg can now have. The new association does
/// not confirm retention, so the queue is dropped unsent, no resend pass starts,
/// and the new leg survives.
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_i_upf_gets_no_stale_deletion_and_its_new_leg_survives_2225() {
    if !has_net(
        34,
        "a_restarted_i_upf_gets_no_stale_deletion_and_its_new_leg_survives_2225",
    ) || !has_net(
        35,
        "a_restarted_i_upf_gets_no_stale_deletion_and_its_new_leg_survives_2225",
    ) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    iupf::clear_pending_deletions();
    let old = upf(34).await;
    let (psa, reference, _seid, leg, listener, _, client) =
        session_with_refusing_psa_on(&old, "imsi-001010000022254", 5, None).await;
    client
        .teardown_association("test: the I-UPF's Recovery Time Stamp changed")
        .await;
    assert_eq!(
        iupf::pending_deletion_list(),
        vec![(leg.smf_seid, leg.upf_seid)],
        "queued at the loss"
    );

    // The restarted I-UPF: a fresh upfd that gives out the old leg's SEID first.
    let fresh = upf_from_seid(35, Some(leg.upf_seid)).await;
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let restarted = Arc::new(pfcp_path::PfcpClient::new(
        sock.clone(),
        fresh.pfcp,
        [127, 0, 0, 1],
    ));
    let fresh_listener = spawn_pfcp_listener(sock, vec![restarted.clone()]);
    iupf::set(Some((restarted.clone(), Vec::new())));
    let passes = iupf::RETRY_PASSES.load(Ordering::SeqCst);
    let hold = iupf::BeforeRetry::arm();
    restarted
        .associate()
        .await
        .expect("the restarted I-UPF associates");
    assert_eq!(iupf::pending_deletions(), 0, "dropped: not retained");
    assert_eq!(
        iupf::RETRY_PASSES.load(Ordering::SeqCst),
        passes,
        "no deletion is resent to a restarted I-UPF"
    );

    // A new session's leg on the restarted I-UPF has the old leg's I-UPF SEID.
    let n1_msg = n1(
        6,
        1,
        gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST,
        &[0x91, 0x00],
    );
    let resp = handle_sm_context_create(&create_request("imsi-001010000022255", 6, &n1_msg)).await;
    assert_eq!(resp.status, 201, "created");
    let root: serde_json::Value =
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    let reference_b = root["smContextRef"].as_str().unwrap().to_string();
    let leg_b = iupf::leg_of(smf_n4_seid_for(&reference_b)).expect("a new leg");
    assert_eq!(leg_b.upf_seid, leg.upf_seid, "the SEID is reused");
    // The new leg is recorded by the restarted I-UPF (upfd answers its
    // Establishment, then records it); a stale deletion would remove it from here.
    wait_until(|| fresh.sessions.load(Ordering::SeqCst) == 1).await;
    drop(hold);
    iupf::retry_pending_deletions();
    assert!(!iupf::retry_running(), "nothing to resend");
    assert_eq!(
        fresh.sessions.load(Ordering::SeqCst),
        1,
        "the new leg survives"
    );

    fresh_listener.abort();
    listener.abort();
    for r in [&reference, &reference_b] {
        iupf::forget(smf_n4_seid_for(r));
        cancel_gsm_timer_for_test(r);
        forget_seeded_session(r);
    }
    iupf::set(None);
    drop(psa);
}

/// R45 M2 on #2268 (R43's note on #2243): an ordinary leg deletion the I-UPF
/// does not answer is queued. At the next association, which confirms retention,
/// it is resent and reaches the I-UPF.
///
/// REVERT-VERIFIED: see the PR.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_leg_deletion_is_queued_and_resent_once_retained_2225() {
    if !has_net(
        36,
        "an_unanswered_leg_deletion_is_queued_and_resent_once_retained_2225",
    ) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    iupf::clear_pending_deletions();
    let iupf_upf = upf(36).await;
    let (psa, reference, seid, leg, listener, sock, client) = session_with_refusing_psa_on(
        &iupf_upf,
        "imsi-001010000022256",
        5,
        Some((std::time::Duration::from_millis(50), 1)),
    )
    .await;
    let upf_seid = lookup_upf_seid(&reference).unwrap();
    // The I-UPF's answers are no longer read: its deletion goes unanswered.
    listener.abort();
    let _ = listener.await;
    let _ = pfcp_session_delete(seid, upf_seid, None).await;
    assert_eq!(
        iupf::pending_deletion_list(),
        vec![(leg.smf_seid, leg.upf_seid)],
        "queued"
    );
    // The I-UPF may have acted on it; only its answer went unread.

    let listener = spawn_pfcp_listener(sock, vec![client.clone()]);
    let passes = iupf::RETRY_PASSES.load(Ordering::SeqCst);
    client
        .associate()
        .await
        .expect("the I-UPF associates again");
    assert_eq!(
        iupf::RETRY_PASSES.load(Ordering::SeqCst),
        passes + 1,
        "the retaining I-UPF is sent the queue"
    );
    // Resent: the entry goes only when the I-UPF answers it.
    wait_until(|| iupf::pending_deletions() == 0).await;
    assert_eq!(iupf::pending_deletions(), 0, "resent and answered");
    assert_eq!(iupf_upf.sessions.load(Ordering::SeqCst), 0);

    listener.abort();
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    iupf::set(None);
    drop(psa);
}

/// R45 M2 on #2268: the queue holds MAX_PENDING_DELETIONS, drops the oldest
/// beyond that, and takes each SMF SEID once.
#[tokio::test]
async fn the_deletion_queue_is_bounded_and_drops_the_oldest_2225() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    iupf::clear_pending_deletions();
    for i in 0..=iupf::MAX_PENDING_DELETIONS as u64 {
        iupf::queue_deletion(i, 100 + i);
    }
    let q = iupf::pending_deletion_list();
    assert_eq!(q.len(), iupf::MAX_PENDING_DELETIONS);
    assert_eq!(q.first(), Some(&(1, 101)), "the oldest went");
    assert_eq!(q.last(), Some(&(4096, 4196)));
    iupf::queue_deletion(5, 999);
    assert_eq!(
        iupf::pending_deletions(),
        iupf::MAX_PENDING_DELETIONS,
        "once"
    );
    iupf::queue_deletion(0, 100);
    assert_eq!(
        iupf::pending_deletion_list().first(),
        Some(&(2, 102)),
        "an evicted SEID can be queued again"
    );
    iupf::clear_pending_deletions();
}

/// R45 m1 on #2268: one resend pass at a time, and a pass stops at the first
/// deletion the I-UPF does not answer, leaving it and the rest queued in order.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resend_pass_is_single_and_stops_at_the_first_unanswered_2225() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _restore = ProcessStateRestore;
    iupf::clear_pending_deletions();
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let heard = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h = heard.clone();
    let ear = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while silent.recv(&mut buf).await.is_ok() {
            h.fetch_add(1, Ordering::SeqCst);
        }
    });
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = Arc::new(
        pfcp_path::PfcpClient::new(sock, silent_addr, [127, 0, 0, 1])
            .with_deletion_timer_for_test(std::time::Duration::from_millis(50), 0),
    );
    client.set_assoc_state_for_test(true, None, None).await;
    iupf::set(Some((client.clone(), Vec::new())));
    for i in 1..=3u64 {
        iupf::queue_deletion(iupf::leg_seid(i << 4), i);
    }
    let passes = iupf::RETRY_PASSES.load(Ordering::SeqCst);
    let hold = iupf::BeforeRetry::arm();
    iupf::retry_pending_deletions();
    hold.reached.notified().await;
    iupf::retry_pending_deletions();
    assert_eq!(
        iupf::RETRY_PASSES.load(Ordering::SeqCst),
        passes + 1,
        "a second setup starts no second pass"
    );
    drop(hold);
    wait_until(|| !iupf::retry_running()).await;
    assert!(!iupf::retry_running());
    assert_eq!(heard.load(Ordering::SeqCst), 1, "stopped at the first");
    assert_eq!(
        iupf::pending_deletion_list(),
        (1..=3u64)
            .map(|i| (iupf::leg_seid(i << 4), i))
            .collect::<Vec<_>>(),
        "all three still queued, in order"
    );
    ear.abort();
    iupf::clear_pending_deletions();
    iupf::set(None);
}

/// A silent I-UPF counting what it hears, and a client toward it with deletion
/// T1 `t1` and N1 `n1`, installed as the I-UPF, with deletions 1..=3 queued.
async fn silent_iupf_with_queue(
    t1: std::time::Duration,
    n1: u32,
) -> (
    Arc<pfcp_path::PfcpClient>,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let heard = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h = heard.clone();
    let ear = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while silent.recv(&mut buf).await.is_ok() {
            h.fetch_add(1, Ordering::SeqCst);
        }
    });
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = Arc::new(
        pfcp_path::PfcpClient::new(sock, silent_addr, [127, 0, 0, 1])
            .with_deletion_timer_for_test(t1, n1),
    );
    client.set_assoc_state_for_test(true, None, None).await;
    iupf::set(Some((client.clone(), Vec::new())));
    for i in 1..=3u64 {
        iupf::queue_deletion(iupf::leg_seid(i << 4), i);
    }
    (client, heard, ear)
}

fn queued_1_to_3() -> Vec<(u64, u64)> {
    (1..=3u64).map(|i| (iupf::leg_seid(i << 4), i)).collect()
}

/// #2277: a deletion being retransmitted when the I-UPF re-associates WITHOUT
/// retaining its sessions (a restart: the setup drops the queue, and the I-UPF
/// may give a new leg the same SEID) is not retransmitted under the new
/// association. Only its first transmission is heard, and nothing is sent after.
///
/// REVERT-VERIFIED: with the pass sending without its generation, or without
/// `session_request_within`'s check, this fails (the retransmissions are heard).
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deletion_is_not_retransmitted_under_a_new_association_2277() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _restore = ProcessStateRestore;
    iupf::clear_pending_deletions();
    let (client, heard, ear) =
        silent_iupf_with_queue(std::time::Duration::from_millis(200), 3).await;
    iupf::retry_pending_deletions();
    wait_until(|| heard.load(Ordering::SeqCst) >= 1).await;
    client
        .reassociate_for_test(|| iupf::drop_pending_deletions("did not retain its sessions"))
        .await;
    wait_until(|| !iupf::retry_running()).await;
    // Past the deletion's remaining T1 x N1 (3 x 200 ms).
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    assert_eq!(
        heard.load(Ordering::SeqCst),
        1,
        "the first transmission only"
    );
    assert!(
        iupf::pending_deletion_list().is_empty(),
        "the setup dropped them"
    );
    ear.abort();
    iupf::clear_pending_deletions();
    iupf::set(None);
}

/// R45 M1 on #2283 (R45's probe): an association B set up mid-pass, retaining
/// the sessions, calls the resend while pass T still runs, and that call returns.
/// T stops on the generation change; it must hand over, so the queue is resent
/// under B rather than waiting for some later association.
///
/// REVERT-VERIFIED: without the stopped pass starting a new one, this fails
/// (only T's first transmission is heard).
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_stopped_by_a_retaining_re_association_resends_under_it_2277() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _restore = ProcessStateRestore;
    iupf::clear_pending_deletions();
    let (client, heard, ear) =
        silent_iupf_with_queue(std::time::Duration::from_millis(200), 3).await;
    let passes = iupf::RETRY_PASSES.load(Ordering::SeqCst);
    iupf::retry_pending_deletions();
    wait_until(|| heard.load(Ordering::SeqCst) >= 1).await;
    // B: a new association, with the sessions retained; its setup's resend finds
    // T running.
    client.reassociate_for_test(|| {}).await;
    iupf::retry_pending_deletions();
    wait_until(|| heard.load(Ordering::SeqCst) >= 2).await;
    assert!(
        heard.load(Ordering::SeqCst) >= 2,
        "the queue is resent under B"
    );
    assert_eq!(
        iupf::RETRY_PASSES.load(Ordering::SeqCst),
        passes + 2,
        "T, then one pass under B"
    );
    wait_until(|| !iupf::retry_running()).await;
    assert_eq!(
        iupf::pending_deletion_list(),
        queued_1_to_3(),
        "still unanswered, all kept"
    );
    ear.abort();
    iupf::clear_pending_deletions();
    iupf::set(None);
}

/// #2270: an I-UPF test that panics leaves no `PCF_URI` and no I-UPF behind for
/// the next test in the binary.
///
/// R47 on #2282 (a): the body configures an associated I-UPF before it panics,
/// so "no I-UPF is left configured" can fail. Before, the body set none, and
/// that half held under any `Drop`.
///
/// REVERT-VERIFIED: with `ProcessStateRestore::drop` empty, this fails. With
/// only its `iupf::set(None)` removed, "no I-UPF is left configured" fails.
#[tokio::test]
async fn a_panicking_i_upf_test_leaves_no_process_state_behind_2270() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    // Drops after the assertions, so it cannot stand in for the body's restore.
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let panicked = tokio::spawn(async {
        let _restore = ProcessStateRestore;
        std::env::set_var("PCF_URI", "http://127.0.0.1:9");
        let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = sock.local_addr().unwrap();
        let client = Arc::new(pfcp_path::PfcpClient::new(sock, peer, [127, 0, 0, 1]));
        client.set_assoc_state_for_test(true, None, None).await;
        iupf::set(Some((client, Vec::new())));
        assert!(
            iupf::will_insert("internet"),
            "the I-UPF is live in the body"
        );
        panic!("an assertion of the end to end fails");
    })
    .await;
    assert!(panicked.is_err(), "the test body panicked");
    assert!(std::env::var("PCF_URI").is_err(), "PCF_URI is not left set");
    assert!(
        !iupf::will_insert("internet") && iupf::client().is_none(),
        "no I-UPF is left configured"
    );
}

/// #2314 through upfd's own matcher (`find_pdr`): a downlink PDR as a PCC rule's
/// is put (TS 23.501 §5.7.1.5: the rule's precedence and SDF filter, its own QER)
/// takes the packets its filter matches, and the session's match-all PDR 2 takes
/// the rest. The rule is pcfd's, for an AF media component (`media_components_to_pcc`:
/// precedence 100 + medCompN, 101); the session is this SMF's (CreateSMContext, no
/// PCF) at a real upfd PSA; the PDR goes in by this SMF's N4 builder in a Session
/// Modification (#2315's test below has it from the PCF's decision).
///
/// REVERT-VERIFIED: with PDR 2 at 100 again, the AF flow's packet is PDR 2's:
/// `left: Some([1])`, `right: Some([7])`.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pcc_rule_s_pdr_takes_its_packets_ahead_of_the_match_all_at_upfd_2314() {
    if !has_net(
        37,
        "a_pcc_rule_s_pdr_takes_its_packets_ahead_of_the_match_all_at_upfd_2314",
    ) {
        return;
    }
    use nextgcore_upfd::data_plane::{PacketTuple, SRC_INTF_CORE};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    iupf::set(None);
    let psa = upf(37).await;
    let smf_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = Arc::new(pfcp_path::PfcpClient::new(
        smf_sock.clone(),
        psa.pfcp,
        [127, 0, 0, 1],
    ));
    let listener = spawn_pfcp_listener(smf_sock, vec![client.clone()]);
    pfcp_path::set_global_pool(vec![client.clone()]);
    client.associate().await.expect("the PSA associates");

    let psi = 14u8;
    let n1_msg = n1(
        psi,
        1,
        gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST,
        &[0x91, 0x00],
    );
    let resp =
        handle_sm_context_create(&create_request("imsi-001010000023140", psi, &n1_msg)).await;
    assert_eq!(resp.status, 201, "created");
    let root: serde_json::Value =
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    let reference = root["smContextRef"].as_str().unwrap().to_string();
    let b = lookup_policy_binding(&reference).unwrap();
    let smf_seid = smf_n4_seid_for(&reference);
    let upf_seid = lookup_upf_seid(&reference).unwrap();
    wait_until(|| psa.dp.sessions.find_by_seid(upf_seid).is_some()).await;
    let session = psa.dp.sessions.find_by_seid(upf_seid).unwrap();

    // pcfd's AF rule for media component 1, the flows from 192.0.2.1.
    let mut pcf_sess = nextgcore_pcfd::context::PcfSess::new(1, 1, psi);
    pcf_sess.sm_policy_id = "pol-2314".to_string();
    let asc = nextgcore_pcfd::npcf_handler::AscReqData {
        med_components: vec![af_component_2313(1, "192.0.2.1", "10 Mbps")],
        ..Default::default()
    };
    let rule = nextgcore_pcfd::npcf_handler::media_components_to_pcc(&asc, &pcf_sess, 1).remove(0);
    assert_eq!(rule.precedence, 101, "pcfd's first AF rule");
    let params = n4_build::SessionModificationParams {
        create_qers: vec![n4_build::QerParams {
            qer_id: 7,
            mbr: Some((1_000_000, 10_000_000)),
            qfi: Some(b.qfi),
            ..Default::default()
        }],
        create_pdrs: vec![n4_build::PdrParams {
            pdr_id: 7,
            precedence: rule.precedence,
            source_interface: 1, // Core
            ue_ip_address: Some((Some(b.ue_ip), None, false)),
            sdf_filters: rule
                .flow_infos
                .iter()
                .map(|f| f.flow_description.clone())
                .collect(),
            far_id: Some(2),
            qer_id: Some(7),
            urr_ids: vec![SESSION_URR_ID],
            ..Default::default()
        }],
        ..Default::default()
    };
    pfcp_modify_with(smf_seid, upf_seid, &params)
        .await
        .expect("the PSA accepts the PCC rule's PDR");
    // upfd answers a modification before it applies it.
    wait_until(|| session.pdrs.read().unwrap().iter().any(|p| p.pdr_id == 7)).await;
    let match_all_qers = session
        .pdrs
        .read()
        .unwrap()
        .iter()
        .find(|p| p.pdr_id == 2)
        .map(|p| p.qer_ids.to_vec())
        .expect("PDR 2");

    let qers_for = |server: [u8; 4]| {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&server);
        pkt[16..20].copy_from_slice(&b.ue_ip);
        pkt[20..22].copy_from_slice(&5004u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&40000u16.to_be_bytes());
        let tuple = PacketTuple::from_ipv4_packet(&pkt).expect("an IPv4 packet");
        session
            .match_pdr_with_packet(SRC_INTF_CORE, Some(&tuple), None)
            .map(|(_, qers, _, _)| qers.to_vec())
    };
    assert_eq!(
        qers_for([192, 0, 2, 1]),
        Some(vec![7]),
        "the AF flow's packet is the PCC rule's PDR's"
    );
    assert_ne!(match_all_qers, vec![7]);
    assert_eq!(
        qers_for([192, 0, 2, 2]),
        Some(match_all_qers),
        "any other packet is the match-all PDR 2's"
    );

    pfcp_session_delete(smf_seid, upf_seid, None)
        .await
        .expect("the PSA session is deleted");
    listener.abort();
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    pfcp_path::clear_global_upf_for_test();
}

/// #2315 through upfd's own matcher: with `smf.policy.pcc_sdf_enforcement` on, the
/// PCF's create answer (pcfd's own, its AF rule's QoS decision with the session's
/// ARP, #2384) makes this SMF put the AF rule's DL PDR in the PFCP Session Establishment.
/// A real upfd accepts it: the AF flow's packet is policed by the rule's QER and
/// the Session-AMBR's, any other packet by PDR 2's alone.
///
/// REVERT-VERIFIED: see the spec note's table.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_create_answer_s_pcc_rule_is_enforced_at_upfd_2315() {
    if !has_net(38, "the_create_answer_s_pcc_rule_is_enforced_at_upfd_2315") {
        return;
    }
    use nextgcore_upfd::data_plane::{PacketTuple, SRC_INTF_CORE};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    let _sdf = pcc_sdf::EnforcementForTest::on();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    iupf::set(None);
    let psa = upf(38).await;
    let smf_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = Arc::new(pfcp_path::PfcpClient::new(
        smf_sock.clone(),
        psa.pfcp,
        [127, 0, 0, 1],
    ));
    let listener = spawn_pfcp_listener(smf_sock, vec![client.clone()]);
    pfcp_path::set_global_pool(vec![client.clone()]);
    client.associate().await.expect("the PSA associates");

    let (answer, af_id) = pcfd_create_answer_2315(true);
    let pcf = stub_pcf_2315(answer).await;
    let reference = reference_of_2315(&created_2315("imsi-001010000023154", 15).await);
    std::env::remove_var("PCF_URI");
    pcf.stop().await.ok();
    let b = lookup_policy_binding(&reference).unwrap();
    assert_eq!(
        b.pcc_sdf
            .iter()
            .map(|r| r.rule_id.clone())
            .collect::<Vec<_>>(),
        vec![af_id],
        "the AF rule is enforced"
    );
    let smf_seid = smf_n4_seid_for(&reference);
    let upf_seid = lookup_upf_seid(&reference).unwrap();
    wait_until(|| psa.dp.sessions.find_by_seid(upf_seid).is_some()).await;
    let session = psa.dp.sessions.find_by_seid(upf_seid).unwrap();
    let (sdf_precedence, match_all_qers) = {
        let pdrs = session.pdrs.read().unwrap();
        let of = |id: u16| pdrs.iter().find(|p| p.pdr_id == id).expect("installed");
        (of(0x200).precedence, of(2).qer_ids.to_vec())
    };
    assert_eq!(sdf_precedence, 101, "the rule's precedence");
    let rule_qer = session
        .qers
        .read()
        .unwrap()
        .get(&0x200)
        .map(|q| (q.ul_mbr, q.dl_mbr, q.ul_gate_open && q.dl_gate_open));
    assert_eq!(
        rule_qer,
        Some((1_000, 10_000, true)),
        "the rule's QER: its MBR (kbit/s), gates open"
    );

    let qers_for = |server: [u8; 4]| {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&server);
        pkt[16..20].copy_from_slice(&b.ue_ip);
        pkt[20..22].copy_from_slice(&5004u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&40000u16.to_be_bytes());
        let tuple = PacketTuple::from_ipv4_packet(&pkt).expect("an IPv4 packet");
        session
            .match_pdr_with_packet(SRC_INTF_CORE, Some(&tuple), None)
            .map(|(_, qers, _, _)| qers.to_vec())
    };
    assert_eq!(
        qers_for([192, 0, 2, 1]),
        Some(vec![0x200, 1]),
        "the AF flow's packet: the rule's MBR and the Session-AMBR"
    );
    assert_eq!(match_all_qers, vec![1]);
    assert_eq!(
        qers_for([192, 0, 2, 2]),
        Some(match_all_qers),
        "any other packet is PDR 2's"
    );

    pfcp_session_delete(smf_seid, upf_seid, None)
        .await
        .expect("the PSA session is deleted");
    listener.abort();
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    pfcp_path::clear_global_upf_for_test();
}

/// #2315 review MAJOR 1 (from the reviewer's probe): an AF rule with an IPv6 flow
/// description (`2001:db8::1`) is excluded before N4, so a real upfd never installs
/// a PDR whose empty IPv4 filter would take every IPv4 packet (`[1]`, not `[0x200, 1]`).
///
/// REVERT-VERIFIED before #2419: without the exclusion of IPv6 in
/// `pcc_sdf::judge`, upfd matched the IPv4 packet with `[0x200, 1]`. Since #2419 upfd
/// matches an IPv6 filter against IPv6 packets only, so this test pins the end result
/// and the exclusion, on a session without IPv6, by
/// `a_flow_of_another_ip_version_is_not_enforced_2315`.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ipv6_flow_description_is_not_matched_against_ipv4_at_upfd_2315() {
    if !has_net(
        40,
        "an_ipv6_flow_description_is_not_matched_against_ipv4_at_upfd_2315",
    ) {
        return;
    }
    use nextgcore_upfd::data_plane::{PacketTuple, SRC_INTF_CORE};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    let _sdf = pcc_sdf::EnforcementForTest::on();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    iupf::set(None);
    let psa = upf(40).await;
    let smf_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = Arc::new(pfcp_path::PfcpClient::new(
        smf_sock.clone(),
        psa.pfcp,
        [127, 0, 0, 1],
    ));
    let listener = spawn_pfcp_listener(smf_sock, vec![client.clone()]);
    pfcp_path::set_global_pool(vec![client.clone()]);
    client.associate().await.expect("the PSA associates");

    let (mut answer, af_id) = pcfd_create_answer_2315(true);
    answer["pccRules"][&af_id]["flowInfos"][0]["flowDescription"] =
        serde_json::json!("permit out ip from 2001:db8::1 to assigned");
    let pcf = stub_pcf_2315(answer).await;
    let reference = reference_of_2315(&created_2315("imsi-001010000023158", 12).await);
    std::env::remove_var("PCF_URI");
    pcf.stop().await.ok();
    let b = lookup_policy_binding(&reference).unwrap();
    assert!(b.pcc_sdf.is_empty(), "IPv6 rule excluded");
    let smf_seid = smf_n4_seid_for(&reference);
    let upf_seid = lookup_upf_seid(&reference).unwrap();
    wait_until(|| psa.dp.sessions.find_by_seid(upf_seid).is_some()).await;
    let session = psa.dp.sessions.find_by_seid(upf_seid).unwrap();

    let mut pkt = [0u8; 28];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&[192, 0, 2, 2]);
    pkt[16..20].copy_from_slice(&b.ue_ip);
    pkt[20..22].copy_from_slice(&5004u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&40000u16.to_be_bytes());
    let tuple = PacketTuple::from_ipv4_packet(&pkt).expect("an IPv4 packet");
    let qers = session
        .match_pdr_with_packet(SRC_INTF_CORE, Some(&tuple), None)
        .map(|(_, qers, _, _)| qers.to_vec());
    assert_eq!(
        qers,
        Some(vec![1]),
        "IPv4 traffic keeps PDR 2's QER rather than being captured by an IPv6 rule"
    );

    pfcp_session_delete(smf_seid, upf_seid, None)
        .await
        .expect("the PSA session is deleted");
    listener.abort();
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    pfcp_path::clear_global_upf_for_test();
}

/// #2315, the second slice, through upfd's own matcher: with the knob on, a session
/// established on pcfd's create answer (its default rule only, nothing enforced)
/// gets pcfd's AF rule from the UpdateNotify that installs it: a real upfd polices
/// the AF flow's packet by the rule's QER and the Session-AMBR's. pcfd's removal
/// notification takes it away again: the packet is PDR 2's.
///
/// REVERT-VERIFIED: see the spec note's table.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pcfd_s_af_notify_is_enforced_and_removed_at_upfd_2315() {
    if !has_net(39, "pcfd_s_af_notify_is_enforced_and_removed_at_upfd_2315") {
        return;
    }
    use nextgcore_pcfd::npcf_handler::{media_components_to_pcc, AscReqData};
    use nextgcore_upfd::data_plane::{PacketTuple, SRC_INTF_CORE};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _restore = ProcessStateRestore;
    let _sdf = pcc_sdf::EnforcementForTest::on();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    iupf::set(None);
    let psa = upf(39).await;
    let smf_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = Arc::new(pfcp_path::PfcpClient::new(
        smf_sock.clone(),
        psa.pfcp,
        [127, 0, 0, 1],
    ));
    let listener = spawn_pfcp_listener(smf_sock, vec![client.clone()]);
    pfcp_path::set_global_pool(vec![client.clone()]);
    client.associate().await.expect("the PSA associates");

    let (answer, mut pcf_sess) = pcfd_session_2315(14);
    let pcf = stub_pcf_2315(answer).await;
    let reference = reference_of_2315(&created_2315("imsi-001010000023157", 14).await);
    std::env::remove_var("PCF_URI");
    pcf.stop().await.ok();
    let b = lookup_policy_binding(&reference).unwrap();
    assert!(
        b.pcc_sdf.is_empty(),
        "nothing to enforce at the establishment"
    );
    let upf_seid = lookup_upf_seid(&reference).unwrap();
    wait_until(|| psa.dp.sessions.find_by_seid(upf_seid).is_some()).await;
    let session = psa.dp.sessions.find_by_seid(upf_seid).unwrap();
    let notify = |body: serde_json::Value| {
        let reference = reference.clone();
        async move {
            let request = SbiRequest::post(format!(
                "/nsmf-callback/v1/{reference}/sm-policy-notify/t/update"
            ))
            .with_body(body.to_string(), "application/json");
            assert_eq!(
                handle_sm_policy_notify(&reference, &request).await.status,
                204
            );
        }
    };
    let qers_for = |server: [u8; 4]| {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&server);
        pkt[16..20].copy_from_slice(&b.ue_ip);
        pkt[20..22].copy_from_slice(&5004u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&40000u16.to_be_bytes());
        let tuple = PacketTuple::from_ipv4_packet(&pkt).expect("an IPv4 packet");
        session
            .match_pdr_with_packet(SRC_INTF_CORE, Some(&tuple), None)
            .map(|(_, qers, _, _)| qers.to_vec())
    };
    assert_eq!(qers_for([192, 0, 2, 1]), Some(vec![1]), "PDR 2's before");

    // The AF installs a media component: pcfd notifies its rule.
    let asc = AscReqData {
        med_components: vec![af_component_2313(1, "192.0.2.1", "10 Mbps")],
        ..Default::default()
    };
    pcf_sess.af_pcc_rules = media_components_to_pcc(&asc, &pcf_sess, 7);
    notify(pcfd_af_notify_2854(&mut pcf_sess)).await;
    assert_eq!(
        lookup_policy_binding(&reference)
            .unwrap()
            .pcc_sdf
            .iter()
            .map(|r| r.rule_id.clone())
            .collect::<Vec<_>>(),
        vec![pcf_sess.af_pcc_rules[0].pcc_rule_id.clone()],
        "the AF rule is enforced"
    );
    wait_until(|| qers_for([192, 0, 2, 1]) == Some(vec![0x200, 1])).await;
    assert_eq!(
        session.qers.read().unwrap().get(&0x200).map(|q| (
            q.ul_mbr,
            q.dl_mbr,
            q.ul_gate_open && q.dl_gate_open
        )),
        Some((1_000, 10_000, true)),
        "the rule's QER: its MBR (kbit/s), gates open"
    );
    assert_eq!(
        qers_for([192, 0, 2, 2]),
        Some(vec![1]),
        "any other packet is PDR 2's"
    );

    // #2877: the packets of a rule with a closed gate are dropped, and no others: first
    // one server's, then those of a match-all rule behind the AF rule.
    let dropped = |server: [u8; 4]| {
        let qers = qers_for(server).expect("a PDR");
        session.check_qer_gates(&qers, false, 28).is_some()
    };
    let disabled = |flow: &str| {
        serde_json::json!({ "smPolicyDecision": {
            "pccRules": { "closed": {
                "pccRuleId": "closed", "precedence": 250, "refTcData": ["t"],
                "flowInfos": [{ "flowDescription": flow, "flowDirection": "DOWNLINK" }],
            }},
            "traffContDecs": { "t": { "tcId": "t", "flowStatus": "DISABLED" } },
        }})
    };
    let (af, blocked, other) = ([192, 0, 2, 1], [192, 0, 2, 2], [192, 0, 2, 3]);
    assert!(!dropped(blocked));
    notify(disabled("permit out ip from 192.0.2.2 to assigned")).await;
    wait_until(|| dropped(blocked)).await;
    assert!(dropped(blocked) && !dropped(af) && !dropped(other));
    notify(disabled("permit out ip from any to assigned")).await;
    wait_until(|| dropped(other)).await;
    assert!(dropped(blocked) && !dropped(af) && dropped(other));
    notify(serde_json::json!({ "smPolicyDecision": { "pccRules": { "closed": null } } })).await;
    wait_until(|| !dropped(other)).await;
    assert!(!dropped(blocked) && !dropped(af) && !dropped(other));

    // #2665: a rule on the uplink takes that server's packets at the session's own F-TEID,
    // and PDR 1 the others, also where the rule comes after PDR 1's creation.
    let (teid, _) = lookup_upf_ul_endpoint(&reference).expect("the uplink F-TEID");
    let ul_qers = |server: [u8; 4]| {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&b.ue_ip);
        pkt[16..20].copy_from_slice(&server);
        pkt[20..22].copy_from_slice(&40000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&5004u16.to_be_bytes());
        let tuple = PacketTuple::from_ipv4_packet(&pkt).expect("an IPv4 packet");
        session
            .match_tunnel_pdr(teid, Some(&tuple), Some(b.qfi))
            .map(|m| m.qer_ids.to_vec())
            .expect("a PDR")
    };
    let ul_dropped = |server| {
        session
            .check_qer_gates(&ul_qers(server), true, 28)
            .is_some()
    };
    assert_eq!(ul_qers(blocked), [1], "PDR 1's before");
    let mut closed = disabled("permit out ip from 192.0.2.2 to assigned");
    closed["smPolicyDecision"]["pccRules"]["closed"]["flowInfos"][0]["flowDirection"] =
        serde_json::json!("BIDIRECTIONAL");
    notify(closed).await;
    wait_until(|| ul_dropped(blocked)).await;
    assert!(dropped(blocked) && !ul_dropped(other) && !dropped(other));
    notify(serde_json::json!({ "smPolicyDecision": { "pccRules": { "closed": null } } })).await;
    wait_until(|| !ul_dropped(blocked)).await;
    assert_eq!(ul_qers(blocked), [1]);

    // The AF drops it: pcfd's removal notification nulls the rule.
    let removed = pcf_sess.af_pcc_rules.remove(0);
    pcf_sess.sm_removals.add_rule(&removed);
    notify(pcfd_af_notify_2854(&mut pcf_sess)).await;
    assert!(lookup_policy_binding(&reference)
        .unwrap()
        .pcc_sdf
        .is_empty());
    wait_until(|| qers_for([192, 0, 2, 1]) == Some(vec![1])).await;
    assert!(
        session.qers.read().unwrap().get(&0x200).is_none(),
        "the rule's QER is removed"
    );

    pfcp_session_delete(smf_n4_seid_for(&reference), upf_seid, None)
        .await
        .expect("the PSA session is deleted");
    listener.abort();
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    pfcp_path::clear_global_upf_for_test();
}
