//! #1450: the I-UPF on N9, and Transport Delay Reporting, through the real
//! forwarding path on real G-PDU bytes over UDP sockets. The gNB and the PSA are
//! test sockets on GTP-U port 2152 of their own loopback addresses (a FAR's
//! Outer Header Creation names an address, and the data plane sends to 2152).

use super::*;
use crate::qos_flow_mon::controls_of;
use crate::transport_delay::TransportDelayPdr;
use nextgcore_gtp::v1::types::{
    DlPduSessionInformation, PduSessionContainer, UlPduSessionInformation,
};
use nextgcore_pfcp::qos_monitoring::{
    PacketDelayThresholds, QosMonitoringPerQosFlowControlInformation, ReportingFrequency,
    RequestedQosMonitoring,
};

const SEID: u64 = 0x1450;
/// The I-UPF's N3 uplink F-TEID (the gNB sends to it).
const UL_TEID: u32 = 0x14501;
/// The I-UPF's N9 downlink F-TEID (the PSA sends to it).
const N9_TEID: u32 = 0x14502;
/// The gNB's DL TEID and the PSA's UL N9 TEID.
const DL_TEID: u32 = 0x14503;
const PSA_TEID: u32 = 0x14504;
const QFI: u8 = 9;

/// A socket on `127.<net>.x.1:2152`, the first `x` free (#1373's idiom), so
/// concurrent test processes never collide.
async fn bind_2152(net: u8) -> (TokioUdpSocket, Ipv4Addr) {
    for x in 1..=254u8 {
        let ip = Ipv4Addr::new(127, net, x, 1);
        if let Ok(s) = TokioUdpSocket::bind((ip, GTPU_PORT)).await {
            return (s, ip);
        }
    }
    panic!("no free 127.{net}.x.1:2152");
}

struct Rig {
    dp: DataPlane,
    gnb: TokioUdpSocket,
    gnb_ip: Ipv4Addr,
    psa: TokioUdpSocket,
    psa_ip: Ipv4Addr,
    sink: std::fs::File,
    /// Held so report events have somewhere to go.
    _reports: mpsc::Receiver<UpfReportEvent>,
}

fn pdr(pdr_id: u16, source_interface: u8, far_id: u32) -> DataPlanePdr {
    DataPlanePdr {
        ethernet_filters: None,
        pdr_id,
        precedence: 100,
        source_interface,
        far_id: Some(far_id),
        qer_ids: Default::default(),
        urr_ids: Vec::new(),
        outer_header_removal: Some(0),
        sdf_rules: None,
        qfis: Vec::new(),
        framed: None,
    }
}

fn far(far_id: u32, destination_interface: u8, teid: u32, ip: Ipv4Addr) -> DataPlaneFar {
    DataPlaneFar {
        far_id,
        apply_action: FAR_ACTION_FORW,
        destination_interface,
        ohc_teid: Some(teid),
        ohc_addr: Some(IpAddr::V4(ip)),
        bar_id: None,
        dscp: None,
        proxying: 0,
        redirect: None,
    }
}

/// An I-UPF session as TS 23.502 §4.3.2.2.1 provisions one: UL PDR 1 (Access,
/// on the N3 F-TEID) -> FAR 1 FORW toward the Core over N9 to the PSA; DL PDR 2
/// (Core, on the N9 F-TEID) -> FAR 2 FORW toward the Access side to the gNB. No
/// UE address: an I-UPF needs none.
async fn i_upf() -> Rig {
    i_upf_with_ue(None).await
}

/// [`i_upf`], with a UE address when `ue` names one (an SMF may put the UE IP
/// Address in an I-UPF's PDI: Table 7.5.2.2-2, conditional).
async fn i_upf_with_ue(ue: Option<Ipv4Addr>) -> Rig {
    let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
    dp.gtpu_socket = Some(Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap()));
    let (gnb, gnb_ip) = bind_2152(14).await;
    let (psa, psa_ip) = bind_2152(15).await;
    let fars = HashMap::from([
        (1, far(1, SRC_INTF_CORE, PSA_TEID, psa_ip)),
        (2, far(2, SRC_INTF_ACCESS, DL_TEID, gnb_ip)),
    ]);
    let session = dp.add_established_session(
        SEID,
        0x11450,
        ue,
        None,
        UL_TEID,
        DL_TEID,
        SocketAddr::new(IpAddr::V4(gnb_ip), GTPU_PORT),
        Some(QFI),
        EstablishedRules {
            ethernet: None,
            pdrs: vec![pdr(1, SRC_INTF_ACCESS, 1), pdr(2, SRC_INTF_CORE, 2)],
            fars,
            own_tunnel_fars: HashSet::from([1]),
            qers: HashMap::new(),
            urrs: HashMap::new(),
            bars: HashMap::new(),
        },
    );
    Arc::make_mut(&mut session.pdr_teids.write().unwrap()).insert(2, N9_TEID);
    dp.sessions.bind_ul_teid(N9_TEID, SEID);
    let (tx, reports) = mpsc::channel(16);
    dp.set_report_channel(tx);
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    Rig {
        dp,
        gnb,
        gnb_ip,
        psa,
        psa_ip,
        sink,
        _reports: reports,
    }
}

async fn recv(s: &TokioUdpSocket) -> Option<Vec<u8>> {
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(std::time::Duration::from_millis(500), s.recv_from(&mut buf))
        .await
        .ok()?
        .unwrap();
    Some(buf[..n].to_vec())
}

impl Rig {
    fn fd(&self) -> RawFd {
        std::os::unix::io::AsRawFd::as_raw_fd(&self.sink)
    }

    async fn send_as_gnb(&self, pkt: &[u8]) {
        let from = SocketAddr::new(IpAddr::V4(self.gnb_ip), GTPU_PORT);
        self.dp.handle_uplink_packet(pkt, from, self.fd()).await;
    }

    async fn send_as_psa(&self, pkt: &[u8]) {
        let from = SocketAddr::new(IpAddr::V4(self.psa_ip), GTPU_PORT);
        self.dp.handle_uplink_packet(pkt, from, self.fd()).await;
    }

    /// Transport Delay Reporting on PDR `pdr_id`, toward `peer`, with the delay to
    /// it set to `rtt_ms`/2 by one answered probe.
    fn transport_delay(&self, pdr_id: u16, peer: Ipv4Addr, rtt_ms: Option<u64>) {
        self.dp.with_transport_delay(|m| {
            m.set_pdr(
                SEID,
                pdr_id,
                Some(TransportDelayPdr {
                    peer: IpAddr::V4(peer),
                    dscp: None,
                }),
            );
            if let Some(rtt) = rtt_ms {
                let t0 = std::time::Instant::now();
                let (to, _, seq) = m.probes(t0)[0];
                m.on_echo_response(to, seq, t0 + std::time::Duration::from_millis(rtt));
            }
        });
    }
}

/// A G-PDU on `teid` with the PDU Session Container `c` and `inner`.
fn gpdu(teid: u32, c: &PduSessionContainer, inner: &[u8]) -> Vec<u8> {
    build_relay_gpdu(teid, Some(&c.encode_content()), inner).unwrap()
}

fn ran_ul(dl: Option<u32>, ul: Option<u32>, n3n9: Option<u32>) -> PduSessionContainer {
    PduSessionContainer::Ul(UlPduSessionInformation {
        qfi: QFI,
        dl_delay_result: dl,
        ul_delay_result: ul,
        n3_n9_delay_result: n3n9,
        ..Default::default()
    })
}

fn inner_ul() -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 45, 14, 50]);
    p[16..20].copy_from_slice(&[8, 8, 8, 8]);
    let c = ipv4_header_checksum(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p
}

/// The I-UPF forwards the uplink over N9 to the PSA, with the PDU Session
/// Container it arrived with (TS 29.244 §8.2.56 NOTE 1, TS 29.281 §5.2.2.7), and
/// never to its own data network.
///
/// REVERT-VERIFIED: with `gtpu_forward` refusing an uplink FAR, the packet goes to
/// the TUN and the PSA receives nothing.
#[tokio::test]
async fn an_i_upf_forwards_the_uplink_over_n9_with_its_container() {
    let r = i_upf().await;
    let c = PduSessionContainer::ul(QFI);
    let inner = inner_ul();
    r.send_as_gnb(&gpdu(UL_TEID, &c, &inner)).await;
    let got = recv(&r.psa).await.expect("forwarded to the PSA");
    assert_eq!(got, gpdu(PSA_TEID, &c, &inner), "PSA TEID, same container");
    assert!(recv(&r.gnb).await.is_none());
    assert_eq!(r.dp.stats.ul_packets.load(Ordering::Relaxed), 1);
    assert_eq!(r.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
}

/// #1450 criterion 1: an I-UPF given Transport Delay Reporting in its UL PDR adds
/// its delay to the preceding UL GTP-U peer (here the gNB) to the N3/N9 Delay
/// Result of a UL G-PDU carrying the RAN Delay Results, toward the PSA
/// (TS 29.244 §5.24.5.3, TS 38.415 §5.5.3.21).
///
/// Golden G-PDU, by hand (TS 29.281 §5.1, §5.2.1; TS 38.415 Figure 5.5.2.2-1):
/// 34 ff | Length 4 + 16 + 28 = 48 = 00 30 | TEID 00 01 45 04 | 00 00 00 85 |
/// 04 | 16 89 00000002 00000003 00000007 | 00 | the 28-octet T-PDU.
/// (Octet 1 0x16: PDU Type 1, DL and UL Delay Ind; octet 2 0x89: N3/N9 Delay Ind,
/// QFI 9; the delay is the 14 ms echo round trip / 2.)
///
/// REVERT-VERIFIED: with `onward_container` returning `None`, the PSA receives
/// the container without the N3/N9 Delay Result; with the RAN case summed
/// (`preceding_is_ran` false), the forged 500 ms survives.
#[tokio::test]
async fn an_i_upf_with_transport_delay_reporting_adds_its_n3_delay_toward_the_psa() {
    let r = i_upf().await;
    r.transport_delay(1, r.gnb_ip, Some(14));
    let inner = inner_ul();
    r.send_as_gnb(&gpdu(UL_TEID, &ran_ul(Some(2), Some(3), None), &inner))
        .await;
    let got = recv(&r.psa).await.expect("forwarded to the PSA");
    let mut want = vec![
        0x34, 0xff, 0x00, 0x30, 0x00, 0x01, 0x45, 0x04, 0, 0, 0, 0x85, 0x04, 0x16, 0x89, 0, 0, 0,
        2, 0, 0, 0, 3, 0, 0, 0, 7, 0,
    ];
    want.extend_from_slice(&inner);
    assert_eq!(got, want);
    // #2197 review m2: from the RAN, an N3/N9 Delay Result is none a UPF wrote:
    // overwritten with this I-UPF's 7 ms, not summed onto.
    r.send_as_gnb(&gpdu(UL_TEID, &ran_ul(Some(2), Some(3), Some(500)), &inner))
        .await;
    let got = recv(&r.psa).await.unwrap();
    assert_eq!(
        pdu_session_container_of(&got),
        Some(ran_ul(Some(2), Some(3), Some(7)))
    );
    // Behind an I-UPF (the preceding peer is an upstream UPF, not the gNB), the
    // 5 ms it wrote is summed with this one's 10 (a 20 ms round trip).
    let upstream = Ipv4Addr::new(127, 0, 0, 9);
    r.dp.with_transport_delay(|m| m.set_pdr(SEID, 1, None));
    r.transport_delay(1, upstream, Some(20));
    r.send_as_gnb(&gpdu(UL_TEID, &ran_ul(Some(2), Some(3), Some(5)), &inner))
        .await;
    let got = recv(&r.psa).await.unwrap();
    assert_eq!(
        pdu_session_container_of(&got),
        Some(ran_ul(Some(2), Some(3), Some(15)))
    );
}

/// #1450 criterion 3: off unless configured, the wire unchanged otherwise. With
/// no Transport Delay Reporting, with it but the delay not measured yet, and
/// with it on a frame carrying no RAN Delay Result, the container goes on
/// byte-identical.
///
/// REVERT-VERIFIED: with `add_n3_n9_delay` ignoring the RAN-field condition, the
/// third arm gains an N3/N9 Delay Result.
#[tokio::test]
async fn without_a_measured_transport_delay_the_container_goes_on_unchanged() {
    let r = i_upf().await;
    let inner = inner_ul();
    let ran = ran_ul(Some(2), Some(3), None);
    r.send_as_gnb(&gpdu(UL_TEID, &ran, &inner)).await;
    assert_eq!(recv(&r.psa).await.unwrap(), gpdu(PSA_TEID, &ran, &inner));
    r.transport_delay(1, r.gnb_ip, None);
    r.send_as_gnb(&gpdu(UL_TEID, &ran, &inner)).await;
    assert_eq!(
        recv(&r.psa).await.unwrap(),
        gpdu(PSA_TEID, &ran, &inner),
        "not measured yet"
    );
    r.transport_delay(1, r.gnb_ip, Some(14));
    let bare = PduSessionContainer::ul(QFI);
    r.send_as_gnb(&gpdu(UL_TEID, &bare, &inner)).await;
    assert_eq!(
        recv(&r.psa).await.unwrap(),
        gpdu(PSA_TEID, &bare, &inner),
        "no RAN Delay Result in it"
    );
}

/// The I-UPF forwards the PSA's downlink from N9 to the gNB with the PSA's DL
/// container (its QMP and T1 included), and QoS monitoring dummies both ways
/// (TS 29.281 §5.2.2.7: "An Intermediate UPF ... shall forward any received such
/// G-PDU messages together with the GTP-U PDU Session Container").
///
/// REVERT-VERIFIED: with `match_tunnel_pdr` trying only Access PDRs, the N9
/// downlink matches the UL PDR and goes to the TUN; with `relay_dummy` returning
/// `false`, the dummies are MalformedGtpu drops.
#[tokio::test]
async fn an_i_upf_forwards_n9_downlink_and_dummies_with_their_containers() {
    let r = i_upf().await;
    let dl = PduSessionContainer::Dl(DlPduSessionInformation {
        qfi: QFI,
        dl_sending_timestamp: Some(0x0102_0304_0506_0708),
        ..Default::default()
    });
    let mut inner = inner_ul();
    inner[12..16].copy_from_slice(&[8, 8, 8, 8]);
    inner[16..20].copy_from_slice(&[10, 45, 14, 50]);
    r.send_as_psa(&gpdu(N9_TEID, &dl, &inner)).await;
    assert_eq!(
        recv(&r.gnb).await.expect("to the gNB"),
        gpdu(DL_TEID, &dl, &inner)
    );
    assert_eq!(r.dp.stats.dl_packets.load(Ordering::Relaxed), 1);
    // The PSA's dummy toward the RAN, and the RAN's answer toward the PSA.
    r.send_as_psa(&gpdu(N9_TEID, &dl, &[])).await;
    assert_eq!(recv(&r.gnb).await.unwrap(), gpdu(DL_TEID, &dl, &[]));
    let answer = ran_ul(Some(2), Some(3), None);
    r.send_as_gnb(&gpdu(UL_TEID, &answer, &[])).await;
    assert_eq!(recv(&r.psa).await.unwrap(), gpdu(PSA_TEID, &answer, &[]));
    assert_eq!(r.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
    // A dummy with no container, or on a TEID no session holds, is malformed.
    r.send_as_psa(&build_relay_gpdu(N9_TEID, None, &[]).unwrap())
        .await;
    r.send_as_psa(&gpdu(0x7777, &dl, &[])).await;
    assert_eq!(r.dp.stats.drops(DropReason::MalformedGtpu), 2);
}

/// A PSA (directly on N3) given a GTPUPM control and Transport Delay Reporting.
async fn psa() -> (
    DataPlane,
    TokioUdpSocket,
    Ipv4Addr,
    mpsc::Receiver<UpfReportEvent>,
) {
    let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
    dp.gtpu_socket = Some(Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap()));
    let (gnb, gnb_ip) = bind_2152(16).await;
    dp.add_session_from_pfcp(
        SEID,
        0x11450,
        Ipv4Addr::new(10, 45, 14, 50),
        UL_TEID,
        DL_TEID,
        SocketAddr::new(IpAddr::V4(gnb_ip), GTPU_PORT),
        Some(1),
        Some(QFI),
    );
    let (tx, rx) = mpsc::channel(16);
    dp.set_report_channel(tx);
    (dp, gnb, gnb_ip, rx)
}

fn gtpupm_control(dp: &DataPlane, thr: u32) {
    let ie = QosMonitoringPerQosFlowControlInformation {
        qfis: vec![QFI],
        requested_qos_monitoring: RequestedQosMonitoring {
            dlpd: true,
            ulpd: true,
            rppd: true,
            gtpupm: true,
            ..Default::default()
        },
        reporting_frequency: ReportingFrequency {
            evett: true,
            perio: false,
        },
        packet_delay_thresholds: Some(PacketDelayThresholds {
            downlink: Some(thr),
            ..Default::default()
        }),
        minimum_wait_time: Some(0),
        measurement_period: None,
        extra: Vec::new(),
    };
    let controls = controls_of(&[ie], true);
    assert_eq!(controls.len(), 1);
    dp.with_qos_flow_monitor(|m| {
        m.create_srr(
            SEID,
            3,
            controls,
            std::time::Instant::now(),
            std::time::SystemTime::now(),
        )
    });
}

/// #1450 criterion 2: a PSA given a GTPUPM control reports the per-flow delay
/// from GTP-U path monitoring (TS 23.501 §5.33.3.3, TS 29.244 §5.24.5.4): the
/// N3/N9 Delay Result the I-UPF wrote (7) plus its own delay to the preceding
/// peer (8 ms round trip: 4), plus the RAN DL 2 / UL 3: DL 13, UL 14, RTT 27. No
/// QMP goes out for the flow.
///
/// REVERT-VERIFIED: with `on_psa_transport_delay` not called from the uplink
/// path, no report comes.
#[tokio::test]
async fn a_psa_reports_the_gtpupm_delay_of_the_flow() {
    let (dp, gnb, _gnb_ip, mut reports) = psa().await;
    gtpupm_control(&dp, 10);
    let i_upf_ip = Ipv4Addr::new(127, 0, 0, 1);
    dp.with_transport_delay(|m| {
        m.set_pdr(
            SEID,
            1,
            Some(TransportDelayPdr {
                peer: IpAddr::V4(i_upf_ip),
                dscp: None,
            }),
        );
        let t0 = std::time::Instant::now();
        let (to, _, seq) = m.probes(t0)[0];
        m.on_echo_response(to, seq, t0 + std::time::Duration::from_millis(8));
    });
    assert_eq!(dp.qos_flow_round().await, 0, "no dummy for a GTPUPM flow");
    assert!(recv(&gnb).await.is_none());
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);
    let from = SocketAddr::new(IpAddr::V4(i_upf_ip), GTPU_PORT);
    let pkt = gpdu(UL_TEID, &ran_ul(Some(2), Some(3), Some(7)), &inner_ul());
    dp.handle_uplink_packet(&pkt, from, fd).await;
    let Ok(UpfReportEvent::QosMonitoringReport {
        upf_seid,
        reports: r,
    }) = reports.try_recv()
    else {
        panic!("DL 13 ms >= 10: a report");
    };
    assert_eq!(upf_seid, SEID);
    let (srr, rep) = &r[0];
    assert_eq!((*srr, rep.qfi), (3, QFI));
    let m = rep.qos_monitoring_measurement;
    assert_eq!(
        (
            m.downlink_packet_delay,
            m.uplink_packet_delay,
            m.round_trip_packet_delay
        ),
        (Some(13), Some(14), Some(27))
    );
    assert_eq!(
        dp.stats.ul_packets.load(Ordering::Relaxed),
        1,
        "and the packet goes on to the data network"
    );
    // Directly on N3 (no I-UPF, no N3/N9 Delay Result): the PSA's own 4 ms.
    let pkt = gpdu(UL_TEID, &ran_ul(Some(9), Some(0), None), &inner_ul());
    dp.handle_uplink_packet(&pkt, from, fd).await;
    let Ok(UpfReportEvent::QosMonitoringReport { reports: r, .. }) = reports.try_recv() else {
        panic!("DL 13 ms >= 10: a report");
    };
    assert_eq!(
        r[0].1.qos_monitoring_measurement.downlink_packet_delay,
        Some(13)
    );
}

/// #1450 criterion 3: without Transport Delay Reporting the PSA takes no GTPUPM
/// sample, so nothing is reported (and the packet is forwarded as ever).
#[tokio::test]
async fn a_psa_without_transport_delay_reporting_takes_no_gtpupm_sample() {
    let (dp, _gnb, _ip, mut reports) = psa().await;
    gtpupm_control(&dp, 1);
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);
    let pkt = gpdu(UL_TEID, &ran_ul(Some(2), Some(3), Some(7)), &inner_ul());
    dp.handle_uplink_packet(&pkt, "127.0.0.1:2152".parse().unwrap(), fd)
        .await;
    assert!(reports.try_recv().is_err());
    assert_eq!(dp.stats.ul_packets.load(Ordering::Relaxed), 1);
}

/// The probe round over real sockets: an Echo Request (TEID 0, S flag, the
/// sequence number in 0xC000..) to the preceding peer, whose Echo Response sets
/// the delay.
///
/// REVERT-VERIFIED: with the Echo Response branch not consulting the Transport
/// Delay monitor, the delay stays unknown.
#[tokio::test]
async fn the_probe_round_measures_the_preceding_peer_over_real_sockets() {
    let r = i_upf().await;
    r.transport_delay(1, r.gnb_ip, None);
    assert_eq!(r.dp.transport_delay_round().await, 1);
    let req = recv(&r.gnb).await.expect("an Echo Request");
    let h = crate::gtp_path::parse_gtpu_header(&req).unwrap();
    assert_eq!(h.msg_type, gtpu_msg_type::ECHO_REQUEST);
    let seq = h.seq_num.expect("S flag, a sequence number");
    assert!(seq >= crate::transport_delay::SEQ_BASE);
    assert_eq!(r.dp.with_transport_delay(|m| m.delay_for(SEID, 1)), None);
    r.send_as_gnb(&build_gtpu_echo_response(Some(seq))).await;
    assert!(r
        .dp
        .with_transport_delay(|m| m.delay_for(SEID, 1))
        .is_some());
}

/// #2197 review M1: an N9 G-PDU whose QFI no Core PDR detects is dropped. It is
/// not taken as the UE's uplink by the establishment UL PDR and sent back to the
/// PSA (the I-UPF session has no UE address, so no anti-spoofing would stop it).
///
/// REVERT-VERIFIED: with the uplink fallback open to every TEID, the PSA gets
/// its own downlink back.
#[tokio::test]
async fn an_n9_g_pdu_its_core_pdr_misses_is_dropped_not_reflected_to_the_psa() {
    let r = i_upf().await;
    let session = r.dp.sessions.find_by_seid(SEID).unwrap();
    for p in session.pdrs.write().unwrap().iter_mut() {
        if p.pdr_id == 2 {
            p.qfis = vec![5];
        }
    }
    let dl = PduSessionContainer::dl(QFI);
    let mut inner = inner_ul();
    inner[12..16].copy_from_slice(&[8, 8, 8, 8]);
    inner[16..20].copy_from_slice(&[10, 45, 14, 50]);
    r.send_as_psa(&gpdu(N9_TEID, &dl, &inner)).await;
    assert!(recv(&r.psa).await.is_none(), "not reflected to the PSA");
    assert!(recv(&r.gnb).await.is_none());
    assert_eq!(r.dp.stats.drops(DropReason::NoPdrMatch), 1);
    assert_eq!(r.dp.stats.ul_packets.load(Ordering::Relaxed), 0);
}

/// #2197 review m3: the PSA's downlink over N9 is addressed TO the UE, so an
/// I-UPF that knows the UE's address does not apply the UE-source
/// anti-spoofing check to it.
///
/// REVERT-VERIFIED: with the check applied to the downlink too, the packet is a
/// Spoofed drop.
#[tokio::test]
async fn an_n9_downlink_is_not_judged_by_the_ue_source_check() {
    let ue = Ipv4Addr::new(10, 45, 14, 50);
    let r = i_upf_with_ue(Some(ue)).await;
    let dl = PduSessionContainer::dl(QFI);
    let mut inner = inner_ul();
    inner[12..16].copy_from_slice(&[8, 8, 8, 8]);
    inner[16..20].copy_from_slice(&ue.octets());
    r.send_as_psa(&gpdu(N9_TEID, &dl, &inner)).await;
    assert_eq!(
        recv(&r.gnb).await.expect("to the gNB"),
        gpdu(DL_TEID, &dl, &inner)
    );
    assert_eq!(r.dp.stats.drops(DropReason::Spoofed), 0);
    // The uplink still is: a spoofed source from the gNB is dropped.
    let mut spoofed = inner_ul();
    spoofed[12..16].copy_from_slice(&[10, 45, 99, 99]);
    r.send_as_gnb(&gpdu(UL_TEID, &PduSessionContainer::ul(QFI), &spoofed))
        .await;
    assert!(recv(&r.psa).await.is_none());
    assert_eq!(r.dp.stats.drops(DropReason::Spoofed), 1);
}

/// #3624 (TS 29.281 Figure 5.2.1-2): an I-UPF and an indirect forwarding tunnel send the
/// extension headers that are for the end of the tunnel on as they came, behind the PDU Session
/// Container: in a handover the target gNB needs the PDCP SN of the source gNB. One of type
/// 01xxxxxx is left out.
#[tokio::test]
async fn a_relay_sends_the_other_extension_headers_on_3624() {
    let r = i_upf().await;
    let session = r.dp.sessions.find_by_seid(SEID).unwrap();
    let message = |teid: u32, headers: &[u8]| {
        let inner = inner_ul();
        let mut pkt = vec![0x34, 255, 0, (3 + headers.len() + inner.len()) as u8];
        pkt.extend_from_slice(&teid.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0]);
        pkt.extend_from_slice(headers);
        pkt.extend_from_slice(&inner);
        pkt
    };
    let container = [0x85, 1, 0x10, QFI];
    let short = [0xC0, 1, 0x01, 0x23];
    let long = [0x03, 2, 1, 2, 3, 0, 0, 0];
    let old_long = [0x82, 2, 1, 2, 3, 0, 0, 0];
    let port = [0x40, 1, 0x08, 0x68];
    let end = [0];
    for tunnel in ["N3 to N9", "indirect forwarding"] {
        if tunnel == "indirect forwarding" {
            let to_access = far(1, SRC_INTF_ACCESS, PSA_TEID, r.psa_ip);
            session.fars.write().unwrap().insert(1, to_access);
        }
        for (what, sent, want) in [
            (
                "short SN",
                [&container[..], &short, &end].concat(),
                [&container[..], &short, &end].concat(),
            ),
            (
                "long SN in front",
                [&long[..], &container, &end].concat(),
                [&container[..], &long, &end].concat(),
            ),
            (
                "UDP port left out",
                [&container[..], &port, &old_long, &end].concat(),
                [&container[..], &old_long, &end].concat(),
            ),
        ] {
            r.send_as_gnb(&message(UL_TEID, &sent)).await;
            let got = recv(&r.psa).await.expect("sent on");
            assert_eq!(got, message(PSA_TEID, &want), "{tunnel}: {what}");
        }
    }
}

/// #2768: a PDR from the access side whose FAR forwards to the access side is a relay. Its QERs
/// and URRs apply as on every other path: a closed gate, an MBR, a volume threshold, and a
/// quota, which is reported once. Without them each packet is sent on and none is measured.
#[tokio::test]
async fn an_access_to_access_relay_obeys_its_qers_and_urrs_2768() {
    let mut r = i_upf().await;
    let session = r.dp.sessions.find_by_seid(SEID).unwrap();
    let to_access = far(1, SRC_INTF_ACCESS, PSA_TEID, r.psa_ip);
    session.fars.write().unwrap().insert(1, to_access);
    let pkt = gpdu(UL_TEID, &PduSessionContainer::ul(QFI), &inner_ul());
    let size = inner_ul().len() as u64;
    let give = |qer: Option<DataPlaneQer>, urr: Option<DataPlaneUrr>| {
        for p in session.pdrs.write().unwrap().iter_mut() {
            p.qer_ids = qer.iter().map(|q| q.qer_id).collect();
            p.urr_ids = urr.iter().map(|u| u.urr_id).collect();
        }
        *session.qers.write().unwrap() = qer.into_iter().map(|q| (q.qer_id, q)).collect();
        *session.urrs.write().unwrap() = urr.into_iter().map(|u| (u.urr_id, Arc::new(u))).collect();
    };

    // What smfd sends for an indirect forwarding tunnel: an open QER, no URR.
    give(Some(DataPlaneQer::new(1)), None);
    for _ in 0..3 {
        r.send_as_gnb(&pkt).await;
        assert!(recv(&r.psa).await.is_some(), "sent on");
    }
    assert_eq!(r.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);

    // The packets go toward a UE, so the downlink gate is theirs.
    let mut closed = DataPlaneQer::new(1);
    closed.dl_gate_open = false;
    give(Some(closed), None);
    r.send_as_gnb(&pkt).await;
    assert!(recv(&r.psa).await.is_none(), "the gate is closed");
    assert_eq!(r.dp.stats.drops(DropReason::QerGate), 1);

    let mut limited = DataPlaneQer::new(1);
    limited.set_mbr(0, 1);
    give(Some(limited), None);
    for _ in 0..500 {
        r.send_as_gnb(&pkt).await;
    }
    let dropped = r.dp.stats.drops(DropReason::QerGate) - 1;
    assert!((1..500).contains(&dropped), "{dropped} of 500 over the MBR");
    while recv(&r.psa).await.is_some() {}

    let threshold = DataPlaneUrr::new(2);
    let two = size * 2;
    (threshold.volume_threshold_total_raw).store(two, Ordering::Relaxed);
    give(None, Some(threshold));
    let measured = session.urrs.read().unwrap()[&2].clone();
    r.send_as_gnb(&pkt).await;
    assert_eq!(measured.report_due(), None);
    r.send_as_gnb(&pkt).await;
    assert_eq!(measured.usage().dl_bytes, two);
    let due = measured.report_due();
    assert_eq!(due, Some(UrrReportReason::VolumeThreshold));
    let report = r._reports.try_recv();
    assert!(
        matches!(report, Ok(UpfReportEvent::ThresholdReached { .. })),
        "{report:?}"
    );
    while recv(&r.psa).await.is_some() {}

    // Two packets and a half: the third one reaches the quota, and goes through (#4141).
    let urr = DataPlaneUrr::new(3);
    urr.set_quotas(Some(size * 5 / 2), None, None, None);
    give(None, Some(urr));
    for _ in 0..5 {
        r.send_as_gnb(&pkt).await;
    }
    let mut passed = 0;
    while recv(&r.psa).await.is_some() {
        passed += 1;
    }
    assert_eq!(passed, 3);
    assert_eq!(r.dp.stats.drops(DropReason::QuotaExhausted), 2);
    let report = r._reports.try_recv();
    assert!(
        matches!(report, Ok(UpfReportEvent::QuotaExhausted { urr_id: 3, .. })),
        "{report:?}"
    );
    assert!(r._reports.try_recv().is_err(), "reported once");
}

/// #2197 review m4: a PSA sample comes only from a packet the QERs, FAR and
/// URRs let through: one a closed UL gate drops measures nothing.
///
/// REVERT-VERIFIED: with the sample taken before the gates (where it was), the
/// dropped packet reports.
#[tokio::test]
async fn a_packet_the_gates_drop_is_not_a_gtpupm_sample() {
    let (dp, _gnb, _ip, mut reports) = psa().await;
    gtpupm_control(&dp, 1);
    dp.with_transport_delay(|m| {
        m.set_pdr(
            SEID,
            1,
            Some(TransportDelayPdr {
                peer: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                dscp: None,
            }),
        );
        let t0 = std::time::Instant::now();
        let (to, _, seq) = m.probes(t0)[0];
        m.on_echo_response(to, seq, t0 + std::time::Duration::from_millis(8));
    });
    let session = dp.sessions.find_by_seid(SEID).unwrap();
    let mut qer = DataPlaneQer::new(77);
    qer.ul_gate_open = false;
    session.qers.write().unwrap().insert(77, qer);
    for p in session.pdrs.write().unwrap().iter_mut() {
        if p.pdr_id == 1 {
            p.qer_ids = vec![77].into();
        }
    }
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);
    let pkt = gpdu(UL_TEID, &ran_ul(Some(2), Some(3), Some(7)), &inner_ul());
    dp.handle_uplink_packet(&pkt, "127.0.0.1:2152".parse().unwrap(), fd)
        .await;
    assert_eq!(dp.stats.drops(DropReason::QerGate), 1);
    assert!(
        reports.try_recv().is_err(),
        "no sample from a dropped packet"
    );
}

/// #2197 review m2 (PSA): directly on N3 (the preceding peer is the gNB), an
/// N3/N9 Delay Result the gNB put in is ignored: the delay is the PSA's own.
///
/// REVERT-VERIFIED: with the received field trusted, DL reads 504 + 2.
#[tokio::test]
async fn a_psa_on_n3_ignores_an_n3_n9_value_from_the_ran() {
    let (dp, _gnb, gnb_ip, mut reports) = psa().await;
    gtpupm_control(&dp, 1);
    dp.with_transport_delay(|m| {
        m.set_pdr(
            SEID,
            1,
            Some(TransportDelayPdr {
                peer: IpAddr::V4(gnb_ip),
                dscp: None,
            }),
        );
        let t0 = std::time::Instant::now();
        let (to, _, seq) = m.probes(t0)[0];
        m.on_echo_response(to, seq, t0 + std::time::Duration::from_millis(8));
    });
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);
    let from = SocketAddr::new(IpAddr::V4(gnb_ip), GTPU_PORT);
    let pkt = gpdu(UL_TEID, &ran_ul(Some(2), Some(3), Some(500)), &inner_ul());
    dp.handle_uplink_packet(&pkt, from, fd).await;
    let Ok(UpfReportEvent::QosMonitoringReport { reports: r, .. }) = reports.try_recv() else {
        panic!("a report");
    };
    assert_eq!(
        r[0].1.qos_monitoring_measurement.downlink_packet_delay,
        Some(4 + 2)
    );
}

/// The DSCP the IE names marks the probe's outer IPv4 header (Table 7.5.2.2-6),
/// read here from the received datagram's TOS (IP_RECVTOS); the socket itself
/// carries no marking (#2197: per-datagram `sendmsg` control message).
///
/// REVERT-VERIFIED: with the probe not marked, the TOS reads 0.
#[tokio::test]
async fn a_probe_carries_the_dscp_the_ie_names() {
    let r = i_upf().await;
    // A receiver of its own on another loopback address, with IP_RECVTOS.
    let (peer, peer_ip) = {
        let mut found = None;
        for x in 1..=254u8 {
            let ip = Ipv4Addr::new(127, 17, x, 1);
            if let Ok(s) = std::net::UdpSocket::bind((ip, GTPU_PORT)) {
                found = Some((s, ip));
                break;
            }
        }
        found.expect("a free 127.17.x.1:2152")
    };
    let on: libc::c_int = 1;
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&peer);
    // SAFETY: a valid socket and a c_int option value.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_RECVTOS,
            &on as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);
    peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    r.dp.with_transport_delay(|m| {
        m.set_pdr(
            SEID,
            1,
            Some(TransportDelayPdr {
                peer: IpAddr::V4(peer_ip),
                dscp: Some(46),
            }),
        )
    });
    assert_eq!(r.dp.transport_delay_round().await, 1);
    let tos = tokio::task::spawn_blocking(move || recv_tos(&peer))
        .await
        .unwrap();
    assert_eq!(tos, Some(46 << 2), "DSCP EF in the outer TOS");
    assert_eq!(
        crate::data_plane::tos_test_support::socket_marking(
            r.dp.gtpu_socket.as_ref().unwrap(),
            false
        ),
        0,
        "marked on the datagram, not the socket (#2197)"
    );
}

/// The TOS octet of the next datagram on `s` (IP_RECVTOS control message).
fn recv_tos(s: &std::net::UdpSocket) -> Option<u8> {
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(s);
    let mut buf = [0u8; 2048];
    let mut ctrl = [0u8; 64];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: msghdr is plain data; every pointer below outlives the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = ctrl.len() as _;
    // SAFETY: a valid fd and msghdr.
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return None;
    }
    // SAFETY: walking the control buffer recvmsg filled, with the libc macros.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::IPPROTO_IP && (*c).cmsg_type == libc::IP_TOS {
                return Some(*libc::CMSG_DATA(c));
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    None
}

/// #2197 review (R43 minor 2): a PSA downlink on an N9 TEID this I-UPF does not
/// hold, whose inner source is a UE of this I-UPF (UE-to-UE traffic), does not
/// find that UE's session by address: it is an unknown TEID, answered with an
/// Error Indication (TS 29.281 §7.3.1), and nothing goes back up to the PSA.
///
/// REVERT-VERIFIED: with the UE-address lookup applied to I-UPF sessions (as before
/// #2197; #2234 removed it for every session), the packet passes anti-spoofing
/// and the PSA receives it as this UE's uplink.
#[tokio::test]
async fn a_psa_downlink_on_an_unknown_n9_teid_is_not_found_by_ue_address() {
    let ue = Ipv4Addr::new(10, 45, 14, 51);
    let r = i_upf_with_ue(Some(ue)).await;
    let mut inner = inner_ul();
    inner[12..16].copy_from_slice(&ue.octets()); // UE A to UE B
    inner[16..20].copy_from_slice(&[10, 45, 14, 52]);
    r.send_as_psa(&gpdu(0x0dea_d197, &PduSessionContainer::dl(QFI), &inner))
        .await;
    let back = recv(&r.psa).await.expect("an answer to the PSA");
    assert_eq!(back[1], 26, "an Error Indication, not a relayed G-PDU");
    assert!(recv(&r.psa).await.is_none(), "nothing else goes up");
    assert_eq!(r.dp.stats.drops(DropReason::UnknownTeid), 1);
}

/// #2745 (TS 23.501 §5.8.2.9.1, TS 29.281 §7.3.2): the I-UPF sends an End Marker from
/// the PSA on to the NG-RAN after the G-PDUs before it, once for each N3 tunnel, and
/// one from the NG-RAN on to the PSA. One on an unknown TEID, or whose FAR buffers, is
/// ignored: no Error Indication and no report.
///
/// REVERT-VERIFIED: with the End Marker only logged, neither side receives one.
#[tokio::test]
async fn an_i_upf_sends_the_end_marker_on_2745() {
    let mut r = i_upf().await;
    let session = r.dp.sessions.find_by_seid(SEID).unwrap();
    // A second downlink PDR on the same F-TEID and FAR: still one End Marker.
    session.pdrs.write().unwrap().push(pdr(3, SRC_INTF_CORE, 2));
    Arc::make_mut(&mut session.pdr_teids.write().unwrap()).insert(3, N9_TEID);

    let c = PduSessionContainer::dl(QFI);
    r.send_as_psa(&gpdu(N9_TEID, &c, &inner_ul())).await;
    r.send_as_psa(&build_gtpu_end_marker(N9_TEID)).await;
    let first = recv(&r.gnb).await.expect("the G-PDU");
    assert_eq!(first[1], gtpu_msg_type::GPDU);
    let golden = [0x30, 254, 0, 0, 0x00, 0x01, 0x45, 0x03];
    assert_eq!(recv(&r.gnb).await.as_deref(), Some(&golden[..]));
    assert!(recv(&r.gnb).await.is_none(), "one for each tunnel");

    r.send_as_gnb(&build_gtpu_end_marker(UL_TEID)).await;
    assert_eq!(recv(&r.psa).await, Some(build_gtpu_end_marker(PSA_TEID)));

    r.send_as_psa(&build_gtpu_end_marker(0x7777)).await;
    session
        .fars
        .write()
        .unwrap()
        .get_mut(&2)
        .unwrap()
        .apply_action = FAR_ACTION_BUFF | FAR_ACTION_NOCP;
    r.send_as_psa(&build_gtpu_end_marker(N9_TEID)).await;
    assert!(recv(&r.psa).await.is_none());
    assert!(recv(&r.gnb).await.is_none());
    assert!(r._reports.try_recv().is_err());
    assert_eq!(r.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
}

/// #2757 (TS 29.244 §5.4.13): the I-UPF marks the outer header on N3 and on N9 with the
/// DSCP of the FAR's Transport Level Marking, also an End Marker's, and with
/// `--default-dscp` for a FAR without one.
#[tokio::test]
async fn an_i_upf_marks_n3_and_n9_as_the_far_says_2757() {
    use super::tos_test_support::{enable_recv_marking, recv_marked};
    let mut r = i_upf().await;
    r.dp.default_dscp = 10;
    let session = r.dp.sessions.find_by_seid(SEID).unwrap();
    session.fars.write().unwrap().get_mut(&2).unwrap().dscp = Some(46);
    for sock in [&r.gnb, &r.psa] {
        enable_recv_marking(sock.as_raw_fd(), false);
    }
    let wait = std::time::Duration::from_secs(1);
    let down = gpdu(N9_TEID, &PduSessionContainer::dl(QFI), &inner_ul());
    r.send_as_psa(&down).await;
    r.send_as_psa(&build_gtpu_end_marker(N9_TEID)).await;
    for _ in 0..2 {
        let (_, tos) = recv_marked(&r.gnb, wait).await.expect("on N3");
        assert_eq!(tos, Some(46 << 2));
    }
    let up = gpdu(UL_TEID, &PduSessionContainer::ul(QFI), &inner_ul());
    r.send_as_gnb(&up).await;
    let (_, tos) = recv_marked(&r.psa, wait).await.expect("on N9");
    assert_eq!(tos, Some(10 << 2), "the default");
}

/// A G-PDU with an extension header of each of `types`, 4 octets long.
fn with_headers(teid: u32, types: &[u8], inner: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0x34, gtpu_msg_type::GPDU, 0, 0];
    pkt.extend_from_slice(&teid.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0]);
    for ext in types {
        // 0x10 and the QFI are a UL PDU Session Container.
        pkt.extend_from_slice(&[*ext, 1, 0x10, QFI]);
    }
    pkt.push(0);
    pkt.extend_from_slice(inner);
    let length = pkt.len() as u16 - 8;
    pkt[2..4].copy_from_slice(&length.to_be_bytes());
    pkt
}

/// #2764: an I-UPF is an intermediate node (TS 29.281 §5.2.1), and so is a UPF with an indirect
/// forwarding tunnel: it sends a G-PDU on whose unknown extension header it need not know, also
/// one that only the end of the tunnel must, and the PDCP PDU Number of a handover. It refuses
/// the one that every node must know, telling the sender on port 2152.
#[tokio::test]
async fn an_i_upf_refuses_only_what_every_node_must_know_2764() {
    let r = i_upf().await;
    let session = r.dp.sessions.find_by_seid(SEID).unwrap();
    for tunnel in ["N3 to N9", "indirect forwarding"] {
        if tunnel == "indirect forwarding" {
            let to_access = far(1, SRC_INTF_ACCESS, PSA_TEID, r.psa_ip);
            session.fars.write().unwrap().insert(1, to_access);
        }
        let before = r.dp.stats.drops(DropReason::ExtensionHeader);
        for types in [
            &[0x85, 0x04][..],
            &[0x85, 0x40],
            &[0x85, 0x84],
            &[0x85, 0xC0],
            &[0xC0, 0x85],
            &[0xC0],
        ] {
            r.send_as_gnb(&with_headers(UL_TEID, types, &inner_ul()))
                .await;
            let got = recv(&r.psa).await;
            let got = got.unwrap_or_else(|| panic!("{tunnel}: {types:x?} is sent on"));
            assert!(got.ends_with(&inner_ul()), "{tunnel}: {types:x?}");
        }
        assert_eq!(r.dp.stats.drops(DropReason::ExtensionHeader), before);

        for types in [&[0xC1][..], &[0x85, 0xC2], &[0xC0, 0xC1]] {
            r.send_as_gnb(&with_headers(UL_TEID, types, &inner_ul()))
                .await;
            let notification = recv(&r.gnb).await.expect("the sender is told");
            let want = [0x32, 31, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 141, 1, 0x85];
            assert_eq!(notification, want);
        }
        assert!(recv(&r.psa).await.is_none(), "{tunnel}: not sent on");
        assert_eq!(r.dp.stats.drops(DropReason::ExtensionHeader), before + 3);
    }
    // N9 to N3.
    r.send_as_psa(&with_headers(N9_TEID, &[0x85, 0xC0], &inner_ul()))
        .await;
    assert!(recv(&r.gnb).await.expect("sent on").ends_with(&inner_ul()));
}

/// #2764: where the tunnel ends, the UPF must know both kinds, in an Echo Request too. An End
/// Marker or an Error Indication with one is discarded without an answer. Of many only some are
/// answered.
#[tokio::test]
async fn a_psa_refuses_unknown_extension_headers_at_a_limited_rate_2764() {
    let r = i_upf_with_ue(Some(Ipv4Addr::new(10, 45, 14, 50))).await;
    let session = r.dp.sessions.find_by_seid(SEID).unwrap();
    // The PSA's uplink goes to the data network, not into another tunnel.
    session.fars.write().unwrap().get_mut(&1).unwrap().ohc_teid = None;
    let drops = || r.dp.stats.drops(DropReason::ExtensionHeader);
    r.send_as_gnb(&with_headers(UL_TEID, &[0x85, 0x40], &inner_ul()))
        .await;
    assert_eq!(
        (drops(), r.dp.stats.ul_packets.load(Ordering::Relaxed)),
        (0, 1)
    );

    let mut echo = with_headers(0, &[0x84], &[]);
    echo[1] = gtpu_msg_type::ECHO_REQUEST;
    let refused = [
        with_headers(UL_TEID, &[0x85, 0x84], &inner_ul()),
        with_headers(UL_TEID, &[0x85, 0xC0], &inner_ul()),
        with_headers(UL_TEID, &[0x85, 0xC1], &inner_ul()),
        echo,
    ];
    for pkt in &refused {
        r.send_as_gnb(pkt).await;
        assert_eq!(recv(&r.gnb).await.expect("told")[1], 31);
    }
    assert_eq!(drops(), 4);
    for kind in [gtpu_msg_type::END_MARKER, gtpu_msg_type::ERROR_INDICATION] {
        let mut pkt = with_headers(UL_TEID, &[0xC0], &[]);
        pkt[1] = kind;
        r.send_as_gnb(&pkt).await;
    }
    assert_eq!(drops(), 6);
    assert!(recv(&r.gnb).await.is_none(), "not answered");
    assert_eq!(r.dp.stats.ul_packets.load(Ordering::Relaxed), 1);

    for _ in 0..100 {
        r.send_as_gnb(&refused[0]).await;
    }
    let mut told = 0;
    while recv(&r.gnb).await.is_some() {
        told += 1;
    }
    assert!((15..60).contains(&told), "{told} of 100 told");
    assert_eq!(drops(), 106);
}

/// #2764: a G-PDU whose extension header does not fit is malformed, and nothing of it is sent
/// on. Its header was sent to the PSA as the packet of the UE.
#[tokio::test]
async fn a_cut_extension_header_is_not_sent_on_2764() {
    let r = i_upf().await;
    let good = gpdu(UL_TEID, &PduSessionContainer::ul(QFI), &inner_ul());
    let mut empty = good.clone();
    empty[12] = 0;
    let mut too_long = good.clone();
    too_long[12] = 0xff;
    let mut short = good.clone();
    short[3] -= 1;
    for bad in [empty, too_long, short] {
        r.send_as_gnb(&bad).await;
    }
    assert!(recv(&r.psa).await.is_none());
    assert_eq!(r.dp.stats.drops(DropReason::MalformedGtpu), 3);
    r.send_as_gnb(&good).await;
    assert!(recv(&r.psa).await.is_some());
}
