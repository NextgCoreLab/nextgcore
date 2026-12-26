//! #2668: the tunnel between the UPF and the SMF (TS 29.244 §5.3.1), through the UPF as the
//! binary runs it: PFCP bytes from an SMF, G-PDUs from a gNB, N6 on a datagram socket.
//! The gNB and the SMF have GTP-U port 2152 of loopback addresses of their own, so this needs
//! Linux, which has all of 127.0.0.0/8.
#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nextgcore_upfd::data_plane::{DataPlane, DropReason};
use nextgcore_upfd::pfcp_path::PfcpServer;
use nextgcore_upfd::runtime;
use tokio::net::UdpSocket;

const ACCESS: u8 = 0;
const CORE: u8 = 1;
/// SGi-LAN/N6-LAN: where our SMF has the uplink go.
const N6_LAN: u8 = 2;
const CP: u8 = 3;
/// The tunnels at the SMF and the gNB.
const SMF_TEID: u32 = 0x2668_0003;
const GNB_TEID: u32 = 0x2668_0002;
const QFI: u8 = 9;

fn tlv(t: u16, v: &[u8]) -> Vec<u8> {
    [&t.to_be_bytes()[..], &(v.len() as u16).to_be_bytes(), v].concat()
}

fn parse_ies(mut d: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    while d.len() >= 4 {
        let len = usize::from(u16::from_be_bytes([d[2], d[3]]));
        out.push((u16::from_be_bytes([d[0], d[1]]), d[4..4 + len].to_vec()));
        d = &d[4 + len..];
    }
    out
}

fn value(ies: &[(u16, Vec<u8>)], t: u16) -> Option<Vec<u8>> {
    ies.iter().find(|(of, _)| *of == t).map(|(_, v)| v.clone())
}

/// The F-TEID that the UPF is to choose: one for all uplink PDRs, by CHOOSE ID, and another.
const UPLINK: &[u8] = &[0x0d, 7];
const OWN: &[u8] = &[0x05];
const NO_TUNNEL: &[u8] = &[];

fn pdi(source: u8, tunnel: &[u8], ue: &[u8], filters: &[&str]) -> Vec<u8> {
    let mut pdi = tlv(20, &[source]);
    if !tunnel.is_empty() {
        pdi.extend(tlv(21, tunnel));
    }
    if !ue.is_empty() {
        pdi.extend(tlv(93, ue));
    }
    for f in filters {
        let head = [&[1, 0][..], &(f.len() as u16).to_be_bytes()].concat();
        pdi.extend(tlv(23, &[&head, f.as_bytes()].concat()));
    }
    tlv(2, &pdi)
}

/// Create PDR `id`, with precedence and FAR of the same number, and QER 1.
fn pdr(id: u8, pdi: &[u8]) -> Vec<u8> {
    let body = [
        tlv(56, &[0, id]),
        tlv(29, &[0, 0, 0, id]),
        pdi.to_vec(),
        tlv(95, &[0]),
        tlv(108, &[0, 0, 0, id]),
        tlv(109, &[0, 0, 0, 1]),
    ];
    tlv(1, &body.concat())
}

fn ohc(teid: u32, to: Ipv4Addr) -> Vec<u8> {
    let v = [&[1, 0][..], &teid.to_be_bytes(), &to.octets()].concat();
    tlv(84, &v)
}

/// Create FAR `id`: forward to `interface`.
fn far(id: u8, interface: u8, tunnel: &[u8]) -> Vec<u8> {
    let to = [&tlv(42, &[interface])[..], tunnel].concat();
    let body = [tlv(108, &[0, 0, 0, id]), tlv(44, &[2, 0]), tlv(4, &to)];
    tlv(3, &body.concat())
}

/// Update FAR `id` with these Update Forwarding Parameters.
fn new_far(id: u8, to: &[u8]) -> Vec<u8> {
    tlv(10, &[tlv(108, &[0, 0, 0, id]), tlv(11, to)].concat())
}

fn v6(a: &str) -> Ipv6Addr {
    a.parse().unwrap()
}

/// UE IP Address: V6, a /64.
fn ue6(prefix: &str) -> Vec<u8> {
    [&[1][..], &v6(prefix).octets()].concat()
}

/// An ICMPv6 packet with the message type `kind`.
fn icmp6(src: &str, dst: &str, kind: u8) -> Vec<u8> {
    let head = [0x60, 0, 0, 0, 0, 8, 58, 255];
    let body = [kind, 0, 0, 0, 0, 0, 0, 0];
    [&head[..], &v6(src).octets(), &v6(dst).octets(), &body].concat()
}

fn router_solicitation() -> Vec<u8> {
    icmp6("fe80::7", "ff02::2", 133)
}

/// A G-PDU with a PDU Session Container: `downlink` or uplink, QoS flow 9.
fn gpdu(teid: u32, downlink: bool, inner: &[u8]) -> Vec<u8> {
    let kind = if downlink { 0 } else { 0x10 };
    let len = (inner.len() as u16 + 8).to_be_bytes();
    let head = [&[0x34, 0xff][..], &len, &teid.to_be_bytes()].concat();
    [&head[..], &[0, 0, 0, 0x85, 1, kind, QFI, 0], inner].concat()
}

/// A socket on port 2152 of a loopback address that is free.
async fn gtpu_socket(net: u8) -> (UdpSocket, Ipv4Addr) {
    for x in 1..255 {
        let ip = Ipv4Addr::new(127, 26, net, x);
        if let Ok(s) = UdpSocket::bind((ip, 2152)).await {
            return (s, ip);
        }
    }
    panic!("no free address in 127.26.{net}.0/24");
}

/// A GTP-U Echo Request, which the UPF sends on its own to each peer.
fn is_echo(packet: &[u8]) -> bool {
    packet[..2] == [0x32, 1]
}

/// The next datagram that is no Echo Request, if there is one soon.
async fn next(s: &UdpSocket) -> Option<Vec<u8>> {
    let mut buf = [0; 2048];
    loop {
        let got = tokio::time::timeout(Duration::from_secs(3), s.recv(&mut buf)).await;
        let packet = &buf[..got.ok()?.unwrap()];
        if !is_echo(packet) {
            return Some(packet.to_vec());
        }
    }
}

struct Net {
    dp: Arc<DataPlane>,
    rt: runtime::Runtime,
    shutdown: Arc<AtomicBool>,
    pfcp: SocketAddr,
    n3: SocketAddr,
    n4: UdpSocket,
    n6: UnixDatagram,
    _upf_n6: UnixDatagram,
    gnb: (UdpSocket, Ipv4Addr),
    smf: (UdpSocket, Ipv4Addr),
    seq: u8,
}

/// A session: its SEID at the UPF and the TEIDs of its PDRs.
struct Session(u64, Vec<(u8, u32)>);

impl Session {
    fn teid(&self, pdr: u8) -> u32 {
        self.1.iter().find(|(id, _)| *id == pdr).expect("a PDR").1
    }
}

/// The PDRs with their F-TEIDs in a response.
fn tunnels(ies: &[(u16, Vec<u8>)]) -> Vec<(u8, u32)> {
    let created = ies.iter().filter(|(t, _)| *t == 8);
    let teid = |ie: &[u8]| {
        let ie = parse_ies(ie);
        let at = value(&ie, 21)?;
        let teid = u32::from_be_bytes(at[1..5].try_into().unwrap());
        Some((value(&ie, 56)?[1], teid))
    };
    created.filter_map(|(_, v)| teid(v)).collect()
}

impl Net {
    async fn new() -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::mpsc::channel(100);
        let any = "127.0.0.1:0".parse().unwrap();
        let server = PfcpServer::new(any, shutdown.clone(), tx).await.unwrap();
        let peers = nextgcore_pfcp::peer_policy::PeerAllowlist::parse("127.0.0.1").unwrap();
        server.set_allowed_peers(peers);
        let pfcp = server.local_addr().unwrap();
        let mut dp = DataPlane::new(shutdown.clone());
        dp.bind_gtpu(any).await.unwrap();
        let n3 = dp.gtpu_socket.as_ref().unwrap().local_addr().unwrap();
        let dp = Arc::new(dp);
        let (upf_n6, n6) = UnixDatagram::pair().unwrap();
        upf_n6.set_nonblocking(true).unwrap();
        n6.set_nonblocking(true).unwrap();
        let options = runtime::RuntimeOptions {
            n6: runtime::N6::Fd(std::os::fd::AsRawFd::as_raw_fd(&upf_n6)),
            path_qos_probe_interval: None,
            qos_flow_monitoring: None,
            n6_delay_probe_interval: None,
        };
        let rt = runtime::start(Arc::new(server), dp.clone(), rx, shutdown.clone(), options);
        let mut net = Net {
            dp,
            rt,
            shutdown,
            pfcp,
            n3,
            n4: UdpSocket::bind(any).await.unwrap(),
            n6,
            _upf_n6: upf_n6,
            gnb: gtpu_socket(1).await,
            smf: gtpu_socket(2).await,
            seq: 0,
        };
        let node = [tlv(60, &[0, 127, 0, 0, 1]), tlv(96, &[0xe8, 0xa0, 0, 0])];
        let ies = net.asks(5, None, &node.concat()).await;
        assert_eq!(value(&ies, 19), Some(vec![1]), "associated");
        net
    }

    /// The IEs of the response to a request.
    async fn asks(&mut self, kind: u8, seid: Option<u64>, body: &[u8]) -> Vec<(u16, Vec<u8>)> {
        self.seq += 1;
        let after = [&[0, 0, self.seq, 0][..], body].concat();
        let seid_octets = seid.map(|s| s.to_be_bytes().to_vec()).unwrap_or_default();
        let len = (seid_octets.len() + after.len()) as u16;
        let first = if seid.is_some() { 0x21 } else { 0x20 };
        let head = [&[first, kind][..], &len.to_be_bytes()].concat();
        let request = [head, seid_octets, after].concat();
        self.n4.send_to(&request, self.pfcp).await.unwrap();
        loop {
            let answer = next(&self.n4).await.expect("the UPF answers");
            if answer[1] == kind + 1 {
                return parse_ies(&answer[if answer[0] & 1 == 1 { 16 } else { 8 }..]);
            }
        }
    }

    async fn establishes(&mut self, cp_seid: u8, rules: &[Vec<u8>]) -> Vec<(u16, Vec<u8>)> {
        let fseid = [2, 0, 0, 0, 0, 0, 0, 0, cp_seid, 127, 0, 0, 1];
        let own = [tlv(60, &[0, 127, 0, 0, 1]), tlv(57, &fseid)].concat();
        self.asks(50, Some(0), &[own, rules.concat()].concat())
            .await
    }

    /// PDR 1 for what the UE sends to the SMF, 2 for what the SMF sends to it, 3 for what the
    /// data network sends, and 9 for the rest of the uplink.
    fn rules(&self, ue: &[u8]) -> Vec<Vec<u8>> {
        let solicitations = [
            "permit out 58 from ff02::2/128 to assigned",
            "permit out 58 from ff02::1:ff00:0/104 to assigned",
        ];
        vec![
            pdr(9, &pdi(ACCESS, UPLINK, ue, &[])),
            pdr(1, &pdi(ACCESS, UPLINK, ue, &solicitations)),
            pdr(3, &pdi(CORE, NO_TUNNEL, ue, &[])),
            pdr(2, &pdi(CP, OWN, &[], &[])),
            far(9, N6_LAN, &[]),
            far(3, ACCESS, &ohc(GNB_TEID, self.gnb.1)),
            far(2, ACCESS, &ohc(GNB_TEID, self.gnb.1)),
            far(1, CP, &ohc(SMF_TEID, self.smf.1)),
            tlv(
                7,
                &[tlv(109, &[0, 0, 0, 1]), tlv(25, &[0]), tlv(124, &[QFI])].concat(),
            ),
        ]
    }

    async fn session(&mut self, cp_seid: u8, rules: &[Vec<u8>]) -> Session {
        let ies = self.establishes(cp_seid, rules).await;
        assert_eq!(value(&ies, 19), Some(vec![1]), "established");
        let seid = value(&ies, 57).expect("an F-SEID")[1..9]
            .try_into()
            .unwrap();
        Session(u64::from_be_bytes(seid), tunnels(&ies))
    }

    async fn gnb_sends(&self, teid: u32, inner: &[u8]) {
        let packet = gpdu(teid, false, inner);
        self.gnb.0.send_to(&packet, self.n3).await.unwrap();
    }

    /// The next packet on N6, if there is one soon.
    async fn on_n6(&self) -> Option<Vec<u8>> {
        let mut buf = [0; 2048];
        for _ in 0..20 {
            if let Ok(n) = self.n6.recv(&mut buf) {
                return Some(buf[..n].to_vec());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }

    /// Where a packet of the UE comes out: `smf`, `n6`, or the reason it was dropped for.
    async fn outcome(&self, teid: u32, inner: &[u8]) -> &'static str {
        let before = DropReason::ALL.map(|r| self.dp.stats.drops(r));
        self.gnb_sends(teid, inner).await;
        for _ in 0..150 {
            let mut buf = [0; 2048];
            let arrived = self.smf.0.try_recv(&mut buf);
            if let Some(n) = arrived.ok().filter(|n| !is_echo(&buf[..*n])) {
                assert_eq!(buf[..n], gpdu(SMF_TEID, false, inner));
                return "smf";
            }
            if let Ok(n) = self.n6.recv(&mut buf) {
                assert_eq!(&buf[..n], inner);
                return "n6";
            }
            for (reason, before) in DropReason::ALL.into_iter().zip(before) {
                if self.dp.stats.drops(reason) > before {
                    return reason.label();
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the packet is nowhere");
    }

    /// Has the gNB send a packet `n` times, or the data network when `teid` is `None`: how
    /// many come to the SMF, and how many could at most, for the time it took. Each is waited
    /// for, so that none is lost in a full socket buffer.
    async fn many(&self, n: u64, teid: Option<u32>, inner: &[u8]) -> (u64, u64) {
        let start = std::time::Instant::now();
        let before = self.dp.stats.drops(DropReason::CpLimit);
        let want = gpdu(SMF_TEID, teid.is_none(), inner);
        let mut arrived = 0;
        for sent in 1..=n {
            match teid {
                Some(teid) => self.gnb_sends(teid, inner).await,
                None => assert_eq!(self.n6.send(inner).unwrap(), inner.len()),
            }
            while arrived + self.dp.stats.drops(DropReason::CpLimit) - before < sent {
                assert!(start.elapsed().as_secs() < 30, "packet {sent} is nowhere");
                let mut buf = [0; 2048];
                match self.smf.0.try_recv(&mut buf) {
                    Ok(n) if is_echo(&buf[..n]) => {}
                    Ok(n) => {
                        assert_eq!(buf[..n], want);
                        arrived += 1;
                    }
                    Err(_) => tokio::time::sleep(Duration::from_micros(200)).await,
                }
            }
        }
        (arrived, 21 + start.elapsed().as_millis() as u64 / 100)
    }

    fn end(self) {
        self.rt.abort();
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

/// The UE's solicitations go to the SMF, on its tunnel. All else goes where it went, and
/// only with an address of the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_solicitations_of_a_ue_go_to_the_smf_2668() {
    let mut net = Net::new().await;
    let rules = net.rules(&ue6("2001:db8:7:1::"));
    let s = net.session(1, &rules).await;
    let (ours, foreign) = ("2001:db8:7:1::5", "2001:db8:7:2::5");
    for (src, dst, kind, want) in [
        ("fe80::7", "ff02::2", 133, "smf"),
        ("::", "ff02::1:ff00:5", 135, "smf"),
        (ours, "ff02::1:ff00:1", 135, "smf"),
        (ours, "2001:db8:ff::1", 128, "n6"),
        // Another UE's address, whatever the packet is.
        (foreign, "2001:db8:ff::1", 128, "spoofed"),
        (foreign, "ff02::2", 133, "spoofed"),
        ("fec0::1", "ff02::2", 133, "spoofed"),
        // What the SMF has no PDR for stays on the link: a multicast listener report.
        ("fe80::7", "ff02::16", 143, "ul_link_local"),
        ("::", "2001:db8:ff::1", 128, "ul_link_local"),
    ] {
        let got = net.outcome(s.teid(1), &icmp6(src, dst, kind)).await;
        assert_eq!(got, want, "{src} to {dst}");
    }
    net.end();
}

/// What the SMF sends on its tunnel goes to the gNB, on the QoS flow of the PDR's QER.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answer_of_the_smf_goes_to_the_ue_2668() {
    let mut net = Net::new().await;
    let rules = net.rules(&ue6("2001:db8:7:1::"));
    let s = net.session(1, &rules).await;
    assert_ne!(s.teid(2), s.teid(1));
    let held = net.dp.sessions.find_by_seid(s.0).unwrap();
    assert_eq!(held.ul_teid, s.teid(9), "the uplink tunnel is the UE's");
    assert_eq!(held.dl_tunnel(), (GNB_TEID, (net.gnb.1, 2152).into()));
    let advertisement = icmp6("fe80::1", "fe80::7", 134);
    let head = [&[0x30, 0xff, 0, 48][..], &s.teid(2).to_be_bytes()].concat();
    let sent = [head, advertisement.clone()].concat();
    net.smf.0.send_to(&sent, net.n3).await.unwrap();
    let got = next(&net.gnb.0).await.expect("at the gNB");
    assert_eq!(got, gpdu(GNB_TEID, true, &advertisement));
    // It is no uplink, so not on N6; and the uplink tunnel is still that of the UE.
    assert_eq!(net.on_n6().await, None);
    let uplink = icmp6("2001:db8:7:1::5", "2001:db8:ff::1", 128);
    assert_eq!(net.outcome(s.teid(9), &uplink).await, "n6");
    net.end();
}

/// One UE cannot keep the SMF busy, and does not take the share of another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_sends_the_smf_so_many_packets_2668() {
    let mut net = Net::new().await;
    let rules = net.rules(&ue6("2001:db8:7:1::"));
    let one = net.session(1, &rules).await;
    let rules = net.rules(&ue6("2001:db8:7:2::"));
    let other = net.session(2, &rules).await;
    let solicitation = router_solicitation();
    let (arrived, most) = net.many(300, Some(one.teid(1)), &solicitation).await;
    assert!((20..=most).contains(&arrived), "{arrived} of {most}");
    let got = net.outcome(other.teid(1), &router_solicitation()).await;
    assert_eq!(got, "smf");
    // The rest of its traffic is not limited.
    let packet = icmp6("2001:db8:7:1::5", "2001:db8:ff::1", 128);
    assert_eq!(net.outcome(one.teid(1), &packet).await, "n6");
    net.end();
}

/// A session with an IPv4 address alone has no IPv6 source to use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv4_session_sends_no_ipv6_2668() {
    let mut net = Net::new().await;
    let ue = [2, 10, 45, 0, 7];
    let rules = [
        pdr(9, &pdi(ACCESS, UPLINK, &ue, &[])),
        far(9, CORE, &[]),
        tlv(7, &[tlv(109, &[0, 0, 0, 1]), tlv(25, &[0])].concat()),
    ];
    let s = net.session(1, &rules).await;
    let mut v4 = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0];
    v4.extend([10, 45, 0, 7, 192, 0, 2, 1]);
    assert_eq!(net.outcome(s.teid(9), &v4).await, "n6");
    v4[15] = 8;
    assert_eq!(net.outcome(s.teid(9), &v4).await, "spoofed");
    let foreign = icmp6("2001:db8:7:2::5", "2001:db8:ff::1", 128);
    assert_eq!(net.outcome(s.teid(9), &foreign).await, "spoofed");
    let got = net.outcome(s.teid(9), &router_solicitation()).await;
    assert_eq!(got, "ul_link_local");
    net.end();
}

/// The cause and the Failed Rule ID of a response.
fn refusal(ies: &[(u16, Vec<u8>)]) -> (u8, Vec<u8>) {
    let cause = value(ies, 19).expect("a cause")[0];
    (cause, value(ies, 114).unwrap_or_default())
}

/// A rule for an interface that the UPF does not have, or for the SMF without a tunnel, is
/// refused as "Rule creation/modification Failure" (73) with its ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_without_a_tunnel_to_the_smf_is_refused_2668() {
    let mut net = Net::new().await;
    let ue = ue6("2001:db8:7:1::");
    let rules = net.rules(&ue);
    let (pdr_4, far_4) = (vec![0, 0, 4], vec![1, 0, 0, 0, 4]);
    let smf = net.smf.1;
    let wrong_pdr = |pdi: Vec<u8>| vec![pdr(4, &pdi), far(4, ACCESS, &ohc(9, smf))];
    let wrong = [
        (wrong_pdr(pdi(CP, NO_TUNNEL, &ue, &[])), &pdr_4),
        (wrong_pdr(pdi(2, OWN, &ue, &[])), &pdr_4),
        (wrong_pdr(pdi(4, OWN, &ue, &[])), &pdr_4),
        (wrong_pdr(pdi(15, OWN, &ue, &[])), &pdr_4),
        (vec![far(4, CP, &[])], &far_4),
        (vec![far(4, CP, &ohc(0, smf))], &far_4),
        (vec![far(4, 4, &[])], &far_4),
        (vec![far(4, 5, &ohc(9, smf))], &far_4),
    ];
    for (n, (added, failed)) in wrong.iter().enumerate() {
        let ies = net.establishes(1, &[&rules[..], added].concat()).await;
        assert_eq!(refusal(&ies), (73, failed.to_vec()), "{n}");
        assert_eq!(net.dp.sessions.session_count(), 0, "{n}");
    }
    let s = net.session(1, &rules).await;
    for (n, (added, failed)) in wrong.iter().enumerate() {
        let ies = net.asks(52, Some(s.0), &added.concat()).await;
        assert_eq!(refusal(&ies), (73, failed.to_vec()), "{n}");
    }
    // The spare bits of the octet are not looked at.
    let spare = [
        pdr(5, &pdi(0xf0 | CP, OWN, &[], &[])),
        far(5, 0xf0, &ohc(9, smf)),
        // The data network is Core as well as SGi-LAN/N6-LAN.
        far(6, CORE, &[]),
    ];
    let ies = net.asks(52, Some(s.0), &spare.concat()).await;
    assert_eq!(refusal(&ies), (1, vec![]));
    let got = net.outcome(s.teid(1), &router_solicitation()).await;
    assert_eq!(got, "smf", "the session is as it was");
    net.end();
}

/// The tunnel to the SMF comes and moves with modifications, and the gNB's stays where it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tunnel_to_the_smf_is_not_the_downlink_2668() {
    let mut net = Net::new().await;
    let ue = ue6("2001:db8:7:1::");
    let rules = net.rules(&ue);
    // Without the tunnel at first: the rules of the uplink and the downlink.
    let first = [&rules[0], &rules[2], &rules[4], &rules[5], &rules[8]].map(Vec::clone);
    let s = net.session(1, &first).await;
    let solicitation = router_solicitation();
    assert_eq!(net.outcome(s.teid(9), &solicitation).await, "ul_link_local");
    let more = [&rules[1], &rules[3], &rules[6], &rules[7]].map(Vec::clone);
    let ies = net.asks(52, Some(s.0), &more.concat()).await;
    assert_eq!(refusal(&ies), (1, vec![]));
    let s = Session(s.0, [s.1, tunnels(&ies)].concat());
    assert_eq!(net.outcome(s.teid(1), &solicitation).await, "smf");

    // Nor is it the downlink before the gNB's tunnel is known.
    let mut waiting = net.rules(&ue6("2001:db8:7:3::"));
    (waiting[5], waiting[6]) = (far(3, ACCESS, &[]), far(2, ACCESS, &[]));
    let waiting = net.session(2, &waiting).await;
    let held = net.dp.sessions.find_by_seid(waiting.0).unwrap();
    assert_eq!(held.dl_tunnel().0, 0);

    // An SMF that took over has another TEID.
    let moved = new_far(1, &ohc(77, net.smf.1));
    let ies = net.asks(52, Some(s.0), &moved).await;
    assert_eq!(refusal(&ies), (1, vec![]));
    net.gnb_sends(s.teid(1), &solicitation).await;
    let got = next(&net.smf.0).await.expect("at the SMF");
    assert_eq!(got, gpdu(77, false, &solicitation));
    let held = net.dp.sessions.find_by_seid(s.0).unwrap();
    assert_eq!(held.dl_tunnel(), (GNB_TEID, (net.gnb.1, 2152).into()));

    // Nor is one that no PDR has yet.
    let unused = far(6, CP, &ohc(78, net.smf.1));
    let ies = net.asks(52, Some(s.0), &unused).await;
    assert_eq!(refusal(&ies), (1, vec![]));
    assert_eq!(held.dl_tunnel(), (GNB_TEID, (net.gnb.1, 2152).into()));

    // It cannot lose the tunnel, and a FAR of the UE does not become one to the SMF by name.
    for far in [new_far(1, &tlv(84, &[])), new_far(3, &tlv(42, &[CP]))] {
        let ies = net.asks(52, Some(s.0), &far).await;
        assert_eq!(refusal(&ies).0, 73);
    }
    net.end();
}

/// Of the downlink too, a session sends the SMF only so much (TS 29.244 §5.3.3, a PDR with
/// Source Interface Core). On N9 the UE's solicitations go on to the PSA.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn downlink_packets_for_the_smf_are_limited_too_2668() {
    let mut net = Net::new().await;
    let ue = ue6("2001:db8:7:1::");
    let mut rules = net.rules(&ue);
    rules[5] = far(3, CP, &ohc(SMF_TEID, net.smf.1));
    rules[1] = Vec::new();
    rules[7] = Vec::new();
    rules[4] = far(9, CORE, &ohc(SMF_TEID, net.smf.1));
    let s = net.session(1, &rules).await;
    let got = net.outcome(s.teid(9), &router_solicitation()).await;
    assert_eq!(got, "smf", "the PSA in this test");
    let packet = icmp6("2001:db8:ff::1", "2001:db8:7:1::5", 128);
    let (arrived, most) = net.many(300, None, &packet).await;
    // The solicitation to the PSA was none of the 20.
    assert!((20..=most).contains(&arrived), "{arrived} of {most}");
    let held = net.dp.sessions.find_by_seid(s.0).unwrap();
    assert_eq!(held.dl_tunnel(), (GNB_TEID, (net.gnb.1, 2152).into()));
    net.end();
}

/// A PDR that sends what comes from the SMF back to it: how an SMF finds out that the tunnel
/// works in both directions, with a session of its own or in that of a UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_can_try_the_tunnel_2668() {
    let mut net = Net::new().await;
    let back = pdr(4, &pdi(CP, OWN, &[], &[]));
    let to_smf = far(4, CP, &ohc(SMF_TEID, net.smf.1));
    let qer = tlv(7, &[tlv(109, &[0, 0, 0, 1]), tlv(25, &[0])].concat());
    let alone = vec![back.clone(), to_smf.clone(), qer];
    let of_a_ue = [net.rules(&ue6("2001:db8:7:1::")), vec![back, to_smf]].concat();
    // Its source is the SMF, whatever addresses the UE has.
    let packet = icmp6("2001:db8:ff::1", "2001:db8:ff::1", 128);
    for (n, rules) in [(1, alone), (2, of_a_ue)] {
        let s = net.session(n, &rules).await;
        let len = [0, packet.len() as u8];
        let sent = [&[0x30, 0xff][..], &len, &s.teid(4).to_be_bytes(), &packet].concat();
        net.smf.0.send_to(&sent, net.n3).await.unwrap();
        let got = next(&net.smf.0).await.expect("back at the SMF");
        assert_eq!(got[4..8], SMF_TEID.to_be_bytes(), "{n}");
        assert!(got.ends_with(&packet), "{n}");
    }
    net.end();
}
