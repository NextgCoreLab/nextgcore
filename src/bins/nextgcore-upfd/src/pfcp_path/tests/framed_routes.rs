//! #3563: framed routes from the N4 request to the packets (TS 29.244 §5.16).

use super::*;
use crate::data_plane::{DataPlane, DropReason};
use crate::nat_exclude::Outcome;
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

const V4: u16 = pfcp_ie::FRAMED_ROUTE;
const V6: u16 = pfcp_ie::FRAMED_IPV6_ROUTE;
const UL_TEID: u32 = 0x3563;

struct Rig {
    server: Arc<PfcpServer>,
    dp: Arc<DataPlane>,
    smf: UdpSocket,
    addr: SocketAddr,
    events: mpsc::Receiver<PfcpSessionEvent>,
    gtpu: UdpSocket,
    /// The commands of `ip`, but for the questions.
    kernel: std_mpsc::Receiver<String>,
    seq: u32,
}

async fn rig() -> Rig {
    let (server, smf, addr, events) = spawn_test_server().await;
    let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
    let (tx, kernel) = std_mpsc::channel();
    let ip = move |args: &[&str]| {
        if !args.contains(&"show") && !args.contains(&"flush") {
            let _ = tx.send(args.join(" "));
        }
        Ok(Outcome {
            ok: true,
            ..Default::default()
        })
    };
    let pool = crate::framed_routes::Route::subnet("10.45.0.0/16");
    let pools = pool.into_iter().collect();
    dp.kernel_routes.start("ogstun", pools, ip).unwrap();
    let dp = Arc::new(dp);
    server.set_data_plane(dp.clone());
    associate(&smf, addr, Ipv4Addr::new(127, 0, 0, 9), 1, None).await;
    Rig {
        server,
        dp,
        smf,
        addr,
        events,
        gtpu: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        kernel,
        seq: 1,
    }
}

/// A PDI: Access on the F-TEID `teid`, or Core without one; the UE's address; framed routes; an
/// SDF filter.
fn pdi(teid: Option<u32>, ue: Option<[u8; 4]>, routes: &[(u16, &str)], fd: &str) -> Vec<u8> {
    let mut b = crate::n4_build::PfcpMessageBuilder::new();
    b.add_u8(pfcp_ie::SOURCE_INTERFACE, u8::from(teid.is_none()));
    if let Some(teid) = teid {
        b.add_f_teid(&crate::n4_build::FTeid {
            teid,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
            ipv6: None,
            choose: false,
            choose_id: None,
        });
    }
    if let Some(ue) = ue {
        let flags = if teid.is_none() { 0x06 } else { 0x02 };
        b.add_tlv(pfcp_ie::UE_IP_ADDRESS, &[&[flags][..], &ue].concat());
    }
    if !fd.is_empty() {
        b.add_tlv(pfcp_ie::SDF_FILTER, &sdf_filter_2392(fd));
    }
    for (ie, text) in routes {
        b.add_tlv(*ie, text.as_bytes());
    }
    b.build()
}

/// A Create PDR of `id` with `pdi` and the FAR `id`.
fn pdr(id: u16, precedence: u32, pdi: &[u8]) -> (u16, Vec<u8>) {
    let mut b = crate::n4_build::PfcpMessageBuilder::new();
    b.add_pdr_id(id);
    b.add_u32(pfcp_ie::PRECEDENCE, precedence);
    b.add_tlv(pfcp_ie::PDI, pdi);
    b.add_u32(pfcp_ie::FAR_ID, u32::from(id));
    (pfcp_ie::CREATE_PDR, b.build())
}

fn new_pdi(id: u16, pdi: &[u8]) -> (u16, Vec<u8>) {
    let mut b = crate::n4_build::PfcpMessageBuilder::new();
    b.add_pdr_id(id);
    b.add_tlv(pfcp_ie::PDI, pdi);
    (pfcp_ie::UPDATE_PDR, b.build())
}

/// A FAR to the access side on the tunnel `teid` of `gnb`.
fn to_gnb(id: u32, teid: u32, gnb: Ipv4Addr) -> Vec<u8> {
    let mut fp = crate::n4_build::PfcpMessageBuilder::new();
    fp.add_u8(pfcp_ie::DESTINATION_INTERFACE, 0);
    let ohc = [&[1, 0][..], &teid.to_be_bytes(), &gnb.octets()].concat();
    fp.add_tlv(pfcp_ie::OUTER_HEADER_CREATION, &ohc);
    let mut b = crate::n4_build::PfcpMessageBuilder::new();
    b.add_u32(pfcp_ie::FAR_ID, id);
    b.add_tlv(pfcp_ie::APPLY_ACTION, &[0x02, 0x00]);
    b.add_tlv(pfcp_ie::FORWARDING_PARAMETERS, &fp.build());
    b.build()
}

/// The rules of a session: an uplink PDR 1, a downlink PDR 2 with `routes`.
fn rules(ue: [u8; 4], teid: u32, gnb: Ipv4Addr, routes: &[(u16, &str)]) -> Vec<(u16, Vec<u8>)> {
    vec![
        pdr(1, 100, &pdi(Some(teid), Some(ue), &[], "")),
        pdr(2, 100, &pdi(None, Some(ue), routes, "")),
        (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
        (pfcp_ie::CREATE_FAR, to_gnb(2, teid, gnb)),
    ]
}

/// The Cause, the Failed Rule ID and the Offending IE of an answer.
fn answer(resp: &[u8]) -> (u8, Option<Vec<u8>>, Option<Vec<u8>>) {
    let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
    let ies = ParsedIe::parse_all(body);
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::OFFENDING_IE).map(|ie| ie.value.clone());
    (response_cause(resp), failed_rule_id(resp), ie)
}

fn refused(pdr_id: u16, ie: u16) -> (u8, Option<Vec<u8>>, Option<Vec<u8>>) {
    let rule = crate::n4_build::FailedRule::Pdr(pdr_id).encode_value();
    let cause = PfcpCause::RuleCreationModificationFailure as u8;
    (cause, Some(rule), Some(ie.to_be_bytes().to_vec()))
}

const GNB: Ipv4Addr = Ipv4Addr::new(127, 0, 35, 63);

impl Rig {
    async fn establish(&mut self, cp_seid: u64, rules: &[(u16, Vec<u8>)]) -> Vec<u8> {
        self.seq += 1;
        establish_2394(&self.smf, self.addr, self.seq, cp_seid, rules).await
    }

    /// Establish a session: its UPF SEID.
    async fn session(&mut self, cp_seid: u64, rules: &[(u16, Vec<u8>)]) -> u64 {
        let resp = self.establish(cp_seid, rules).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut self.events, &self.dp).await;
        seid_of_2424(&self.server, cp_seid).await.unwrap()
    }

    async fn modify(&mut self, seid: u64, ies: &[(u16, Vec<u8>)]) -> Vec<u8> {
        self.seq += 1;
        modify_2392(&self.smf, self.addr, seid, self.seq, ies).await
    }

    async fn modified(&mut self, seid: u64, ies: &[(u16, Vec<u8>)]) {
        let resp = self.modify(seid, ies).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut self.events, &self.dp).await;
    }

    async fn delete(&mut self, seid: u64) {
        self.seq += 1;
        let request = encode_pfcp(54, Some(seid), self.seq, &[]);
        let resp = exchange(&self.smf, self.addr, &request).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        while seid_in_data_plane(&self.dp, seid) {
            apply_next(&mut self.events, &self.dp).await;
        }
    }

    fn command(&self) -> String {
        let limit = Duration::from_secs(10);
        self.kernel.recv_timeout(limit).expect("a command of `ip`")
    }

    /// The TEID on which a downlink packet comes out at `gnb`; `None` when it is dropped, which
    /// is seen in the counters.
    async fn downlink(&self, gnb: &UdpSocket, packet: &[u8]) -> Option<u32> {
        let sent = || self.dp.stats.dl_packets.load(Ordering::Relaxed);
        let before = sent();
        self.dp.handle_downlink_packet(packet, &self.gtpu).await;
        if sent() == before {
            return None;
        }
        let mut buf = [0u8; 2048];
        let limit = Duration::from_secs(10);
        let got = tokio::time::timeout(limit, gnb.recv_from(&mut buf)).await;
        let (len, _) = got.expect("a G-PDU").unwrap();
        assert!(buf[..len].ends_with(packet), "the packet as it was");
        Some(u32::from_be_bytes(buf[4..8].try_into().unwrap()))
    }

    /// Whether an uplink packet on `teid` goes on: not when its source is none of the UE.
    async fn uplink(&self, teid: u32, packet: &[u8]) -> bool {
        let sink = std::fs::OpenOptions::new().write(true).open("/dev/null");
        let sink = sink.unwrap();
        let mut gpdu = vec![0x30, 0xFF];
        gpdu.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        gpdu.extend_from_slice(&teid.to_be_bytes());
        gpdu.extend_from_slice(packet);
        let counts = || {
            let sent = self.dp.stats.ul_packets.load(Ordering::Relaxed);
            (sent, self.dp.stats.drops(DropReason::Spoofed))
        };
        let before = counts();
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);
        let gnb = SocketAddr::new(GNB.into(), 2152);
        self.dp.handle_uplink_packet(&gpdu, gnb, fd).await;
        let after = counts();
        match (after.0 - before.0, after.1 - before.1) {
            (1, 0) => true,
            (0, 1) => false,
            other => panic!("(forwarded, spoofed): {other:?}"),
        }
    }
}

fn seid_in_data_plane(dp: &DataPlane, seid: u64) -> bool {
    dp.sessions.find_by_seid(seid).is_some()
}

const DN: [u8; 4] = [198, 51, 100, 1];

fn to(ip: [u8; 4], port: u16) -> Vec<u8> {
    ipv4_packet_2392(17, DN, port, ip, 40000)
}

fn from(ip: [u8; 4]) -> Vec<u8> {
    ipv4_packet_2392(17, ip, 40000, DN, 5000)
}

fn to6(ip: &str) -> Vec<u8> {
    ipv6_packet_2396(17, &[], "2001:db8:ff::9", 5000, ip, 40000)
}

fn from6(ip: &str) -> Vec<u8> {
    ipv6_packet_2396(17, &[], ip, 40000, "2001:db8:ff::9", 5000)
}

/// The packets of a network behind a UE go both ways, each by the PDR that has its address: PDR
/// 2 has the UE's own, PDR 3 only the framed routes, PDR 4 both and an SDF filter. A new PDI
/// takes the routes away, and so does the end of the session, also in the kernel.
#[tokio::test]
async fn a_network_behind_a_ue_is_reached_3563() {
    let mut rig = rig().await;
    let gnb = UdpSocket::bind((GNB, 2152)).await.unwrap();
    let ue = [10, 45, 35, 1];
    let routes = [(V4, "203.0.113.0/24 0.0.0.0 1"), (V6, "2001:db8:f::/48")];
    let filter = "permit out 17 from 198.51.100.1 7000 to assigned";
    let seid = rig
        .session(
            0xA,
            &[
                pdr(1, 100, &pdi(Some(UL_TEID), Some(ue), &[], "")),
                pdr(2, 100, &pdi(None, Some(ue), &[], "")),
                pdr(3, 50, &pdi(None, None, &routes, "")),
                pdr(4, 10, &pdi(None, Some(ue), &routes, filter)),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                (pfcp_ie::CREATE_FAR, to_gnb(2, 0x200, GNB)),
                (pfcp_ie::CREATE_FAR, to_gnb(3, 0x300, GNB)),
                (pfcp_ie::CREATE_FAR, to_gnb(4, 0x400, GNB)),
            ],
        )
        .await;
    let mut added = [rig.command(), rig.command()];
    added.sort();
    assert_eq!(
        added,
        [
            "-4 route add 203.0.113.0/24 dev ogstun proto 153",
            "-6 route add 2001:db8:f::/48 dev ogstun proto 153",
        ]
    );
    for (packet, teid) in [
        (to(ue, 5000), Some(0x200)),
        (to(ue, 7000), Some(0x400)),
        (to([203, 0, 113, 77], 5000), Some(0x300)),
        (to([203, 0, 113, 77], 7000), Some(0x400)),
        (to([203, 0, 114, 1], 5000), None),
        (to([10, 45, 35, 2], 5000), None),
        (to6("2001:db8:f:9::1"), Some(0x300)),
        (to6("2001:db8:e::1"), None),
    ] {
        let to = crate::data_plane::PacketTuple::from_ip_packet(&packet).unwrap();
        assert_eq!(rig.downlink(&gnb, &packet).await, teid, "{to:?}");
    }
    assert!(rig.uplink(UL_TEID, &from(ue)).await);
    assert!(rig.uplink(UL_TEID, &from([203, 0, 113, 5])).await);
    assert!(rig.uplink(UL_TEID, &from6("2001:db8:f::5")).await);
    assert!(!rig.uplink(UL_TEID, &from([203, 0, 114, 5])).await);
    assert!(!rig.uplink(UL_TEID, &from6("2001:db8:e::5")).await);
    let metrics = rig.dp.render_framed_routes();
    assert!(metrics.contains("\nupf_framed_routes 2\n"), "{metrics}");
    assert!(metrics.contains("\nupf_framed_routes_not_installed_total 0\n"));

    // One worker has all packets of the session.
    for packet in [to(ue, 1), to([203, 0, 113, 77], 1), to6("2001:db8:f::7")] {
        assert_eq!(rig.dp.downlink_key(&packet), seid);
    }

    // PDR 4 keeps its routes when PDR 3 goes, and a new PDI has those it names.
    let mut remove = crate::n4_build::PfcpMessageBuilder::new();
    remove.add_pdr_id(3);
    rig.modified(seid, &[(pfcp_ie::REMOVE_PDR, remove.build())])
        .await;
    let behind = to([203, 0, 113, 77], 7000);
    assert_eq!(rig.downlink(&gnb, &behind).await, Some(0x400));
    let other = to([203, 0, 113, 77], 5000);
    assert_eq!(rig.downlink(&gnb, &other).await, None, "no PDR has it");
    let one = pdi(None, Some(ue), &[(V4, "203.0.113.0/24")], "");
    rig.modified(seid, &[new_pdi(4, &one)]).await;
    assert_eq!(
        rig.command(),
        "-6 route del 2001:db8:f::/48 dev ogstun proto 153"
    );
    assert_eq!(rig.downlink(&gnb, &other).await, Some(0x400));
    assert!(!rig.uplink(UL_TEID, &from6("2001:db8:f::5")).await);

    rig.delete(seid).await;
    assert_eq!(
        rig.command(),
        "-4 route del 203.0.113.0/24 dev ogstun proto 153"
    );
    assert_eq!(rig.dp.sessions.framed_route_count(), 0);
    // Another session may have the route now.
    let again = rules(ue, UL_TEID + 1, GNB, &routes);
    rig.session(0xB, &again).await;
    assert_eq!(rig.downlink(&gnb, &behind).await, Some(UL_TEID + 1));
}

/// A framed route that cannot be applied refuses the request, which then changes nothing; the
/// answer has the PDR and the IE, so that the SMF can do without the routes.
#[tokio::test]
async fn a_route_that_cannot_be_is_refused_by_its_ie_3563() {
    let mut rig = rig().await;
    let peer = Ipv4Addr::new(192, 0, 2, 66);
    let held = [(V4, "203.0.113.0/24"), (V6, "2001:db8:f::/48")];
    let a = rules([10, 45, 35, 1], UL_TEID, peer, &held);
    let a = rig.session(0xA, &a).await;
    let b = rules([10, 45, 35, 2], UL_TEID + 1, GNB, &[(V4, "198.18.1.0/24")]);
    let b = rig.session(0xB, &b).await;
    (0..3).for_each(|_| drop(rig.command()));

    let too_many: Vec<String> = (0..=crate::framed_routes::MAX_PER_SESSION)
        .map(|i| format!("198.18.0.{i}/32"))
        .collect();
    let too_many: Vec<(u16, &str)> = too_many.iter().map(|r| (V4, r.as_str())).collect();
    let cases: Vec<(&str, Vec<(u16, &str)>, u16)> = vec![
        ("no prefix", vec![(V4, "the office")], V4),
        ("no IPv6 length", vec![(V6, "2001:db8:a::")], V6),
        ("all of IPv4", vec![(V4, "0.0.0.0/0 0.0.0.0 1")], V4),
        ("all of IPv6", vec![(V6, "::/0")], V6),
        ("this host", vec![(V4, "127.0.0.1/32")], V4),
        ("a gNB", vec![(V4, "192.0.2.0/24")], V4),
        ("other UEs", vec![(V4, "10.45.36.0/24")], V4),
        ("another session's", vec![(V4, "203.0.113.0/24")], V4),
        (
            "the second of two",
            vec![(V4, "198.18.2.0/24"), (V6, "2001:db8:f::/48")],
            V6,
        ),
        ("too many", too_many, V4),
    ];
    let sessions = rig.server.sessions.read().await.len();
    for (what, routes, ie) in &cases {
        let new = rules([10, 45, 35, 3], UL_TEID + 2, GNB, routes);
        let resp = rig.establish(0xC, &new).await;
        assert_eq!(answer(&resp), refused(2, *ie), "establishment: {what}");
        let update = new_pdi(2, &pdi(None, Some([10, 45, 35, 2]), routes, ""));
        let resp = rig.modify(b, &[update]).await;
        assert_eq!(answer(&resp), refused(2, *ie), "modification: {what}");
    }
    assert!(rig.events.try_recv().is_err(), "nothing applied");
    assert_eq!(rig.server.sessions.read().await.len(), sessions);
    let holder = |ip: &str| {
        let session = rig.dp.sessions.find_by_destination(ip.parse().unwrap());
        session.map(|s| s.upf_seid)
    };
    assert_eq!(holder("203.0.113.1"), Some(a));
    assert_eq!(holder("198.18.1.1"), Some(b));
    assert_eq!(holder("198.18.2.1"), None);

    // The same without the route is accepted, on the F-TEID the refused ones named; and the
    // refused modification left the session's own route with it.
    let new = rules([10, 45, 35, 3], UL_TEID + 2, GNB, &[]);
    rig.session(0xC, &new).await;
    let new = rules([10, 45, 35, 4], UL_TEID + 3, GNB, &[(V4, "198.18.1.0/24")]);
    let resp = rig.establish(0xD, &new).await;
    assert_eq!(answer(&resp), refused(2, V4));
}

/// The same CP F-SEID again is the same session, so its routes are free for it.
#[tokio::test]
async fn a_session_established_again_keeps_its_route_3563() {
    let mut rig = rig().await;
    let routes = [(V4, "203.0.113.0/24")];
    let one = rules([10, 45, 35, 1], UL_TEID, GNB, &routes);
    let first = rig.session(0xA, &one).await;
    let two = rules([10, 45, 35, 2], UL_TEID + 1, GNB, &routes);
    let resp = rig.establish(0xA, &two).await;
    assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    apply_next(&mut rig.events, &rig.dp).await;
    apply_next(&mut rig.events, &rig.dp).await;
    let second = seid_of_2424(&rig.server, 0xA).await.unwrap();
    assert_ne!(first, second);
    let behind = IpAddr::from([203, 0, 113, 1]);
    let holder = rig.dp.sessions.find_by_destination(behind).unwrap();
    assert_eq!(holder.upf_seid, second);
    let want = ["add", "del", "add"];
    let want = want.map(|c| format!("-4 route {c} 203.0.113.0/24 dev ogstun proto 153"));
    assert_eq!([rig.command(), rig.command(), rig.command()], want);
}

/// A UE's own address counts more than any framed route, and the longer route more than the
/// shorter one, for the source of uplink packets too.
#[tokio::test]
async fn an_address_is_that_of_one_session_3563() {
    let mut rig = rig().await;
    let gnb = UdpSocket::bind((Ipv4Addr::new(127, 0, 35, 64), 2152));
    let gnb = gnb.await.unwrap();
    let at = Ipv4Addr::new(127, 0, 35, 64);
    // A's route has its own UE's address, and that of C.
    let a = [(V4, "10.45.35.0/24"), (V4, "203.0.113.0/24")];
    let b = [(V4, "203.0.113.128/25")];
    rig.session(0xA, &rules([10, 45, 35, 1], 0xA0, at, &a))
        .await;
    rig.session(0xB, &rules([10, 45, 36, 1], 0xB0, at, &b))
        .await;
    rig.session(0xC, &rules([10, 45, 35, 9], 0xC0, at, &[]))
        .await;
    for (ip, teid) in [
        ([10, 45, 35, 1], 0xA0),
        ([10, 45, 35, 7], 0xA0),
        ([10, 45, 35, 9], 0xC0),
        ([203, 0, 113, 1], 0xA0),
        ([203, 0, 113, 200], 0xB0),
    ] {
        let sent = rig.downlink(&gnb, &to(ip, 5000)).await;
        assert_eq!(sent, Some(teid), "to {ip:?}");
        for from_teid in [0xA0, 0xB0, 0xC0] {
            let passed = rig.uplink(from_teid, &from(ip)).await;
            assert_eq!(passed, teid == from_teid, "{ip:?} on {from_teid:#x}");
        }
    }
}

/// A gNB that a session moves to, or an SMF that associates, with an address in a framed route:
/// the kernel stops to send its packets to the TUN device.
#[tokio::test]
async fn a_new_peer_in_a_framed_route_stays_reachable_3563() {
    let mut rig = rig().await;
    let routes = [(V4, "203.0.113.0/24"), (V4, "198.18.0.0/16")];
    let a = rules([10, 45, 35, 1], UL_TEID, GNB, &routes);
    rig.session(0xA, &a).await;
    (0..2).for_each(|_| drop(rig.command()));
    let b = rules([10, 45, 35, 2], UL_TEID + 1, GNB, &[]);
    let b = rig.session(0xB, &b).await;

    let mut fp = crate::n4_build::PfcpMessageBuilder::new();
    let ohc = [&[1, 0][..], &7u32.to_be_bytes(), &[203, 0, 113, 9]].concat();
    fp.add_tlv(pfcp_ie::OUTER_HEADER_CREATION, &ohc);
    let mut far = crate::n4_build::PfcpMessageBuilder::new();
    far.add_u32(pfcp_ie::FAR_ID, 2);
    far.add_tlv(pfcp_ie::UPDATE_FORWARDING_PARAMETERS, &fp.build());
    rig.modified(b, &[(pfcp_ie::UPDATE_FAR, far.build())]).await;
    assert_eq!(
        rig.command(),
        "-4 route del 203.0.113.0/24 dev ogstun proto 153"
    );
    rig.dp.keep_reachable([198, 18, 0, 1].into());
    assert_eq!(
        rig.command(),
        "-4 route del 198.18.0.0/16 dev ogstun proto 153"
    );
    let metrics = rig.dp.render_framed_routes();
    assert!(metrics.contains("\nupf_framed_routes 2\n"), "{metrics}");
    assert!(metrics.contains("\nupf_framed_routes_not_installed_total 2\n"));
}

/// A PDR that names only a framed route can be matched, so it needs no UE address and no F-TEID;
/// and an uplink PDR with framed routes takes the packets from them alone.
#[tokio::test]
async fn a_pdr_of_a_framed_route_alone_3563() {
    let mut rig = rig().await;
    let gnb = UdpSocket::bind((Ipv4Addr::new(127, 0, 35, 65), 2152));
    let gnb = gnb.await.unwrap();
    let routes = [(V4, "203.0.113.0/24")];
    let far = to_gnb(2, 0x200, Ipv4Addr::new(127, 0, 35, 65));
    let rules = [
        pdr(1, 100, &pdi(Some(UL_TEID), None, &routes, "")),
        pdr(2, 100, &pdi(None, None, &routes, "")),
        (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
        (pfcp_ie::CREATE_FAR, far),
    ];
    rig.session(0xA, &rules).await;
    let behind = to([203, 0, 113, 1], 5000);
    assert_eq!(rig.downlink(&gnb, &behind).await, Some(0x200));
    assert!(rig.uplink(UL_TEID, &from([203, 0, 113, 1])).await);
    assert!(!rig.uplink(UL_TEID, &from([203, 0, 114, 1])).await);
}

/// An SMF that associates later, with an address in a framed route, gets its answers.
#[tokio::test]
async fn an_smf_in_a_framed_route_is_answered_3563() {
    let mut rig = rig().await;
    let routes = [(V4, "192.0.2.0/24")];
    let a = rules([10, 45, 35, 1], UL_TEID, GNB, &routes);
    rig.session(0xA, &a).await;
    let added = "-4 route add 192.0.2.0/24 dev ogstun proto 153";
    assert_eq!(rig.command(), added);
    // Its Node ID is an address that it speaks from too.
    let peers = PeerAllowlist::parse("127.0.0.1, 127.0.0.9, 192.0.2.7").unwrap();
    rig.server.set_allowed_peers(peers);
    let smf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    associate(&smf, rig.addr, Ipv4Addr::new(192, 0, 2, 7), 2, None).await;
    let gone = "-4 route del 192.0.2.0/24 dev ogstun proto 153";
    assert_eq!(rig.command(), gone);
    // And no other session gets such a route.
    let b = rules([10, 45, 35, 2], UL_TEID + 1, GNB, &[(V4, "192.0.2.4/30")]);
    let resp = rig.establish(0xB, &b).await;
    assert_eq!(answer(&resp), refused(2, V4));
}

/// An uplink PDR with framed routes alone is not for the packets of the UE itself: they go by the
/// next PDR, here one that forwards them.
#[tokio::test]
async fn an_uplink_pdr_is_for_its_own_sources_3563() {
    let mut rig = rig().await;
    let ue = [10, 45, 35, 1];
    let routes = [(V4, "203.0.113.0/24")];
    let mut rules = rules(ue, UL_TEID, GNB, &routes);
    rules.push(pdr(3, 10, &pdi(Some(UL_TEID), None, &routes, "")));
    // It drops what it matches.
    rules.push((pfcp_ie::CREATE_FAR, far_body(3, 0x01)));
    rig.session(0xA, &rules).await;
    assert!(rig.uplink(UL_TEID, &from(ue)).await);
}

/// A modification gives a route back, which another session can have then, and takes a new one,
/// which no other session can have.
#[tokio::test]
async fn a_modification_changes_whose_a_route_is_3563() {
    let mut rig = rig().await;
    let (old, new) = ([(V4, "203.0.113.0/24")], [(V4, "198.18.0.0/16")]);
    let ue = [10, 45, 35, 1];
    let a = rig.session(0xA, &rules(ue, UL_TEID, GNB, &old)).await;
    let b = |routes| rules([10, 45, 35, 2], UL_TEID + 1, GNB, routes);
    let resp = rig.establish(0xB, &b(&old)).await;
    assert_eq!(answer(&resp), refused(2, V4));
    rig.modified(a, &[new_pdi(2, &pdi(None, Some(ue), &new, ""))])
        .await;
    let resp = rig.establish(0xB, &b(&new)).await;
    assert_eq!(answer(&resp), refused(2, V4));
    rig.session(0xB, &b(&old)).await;
}
