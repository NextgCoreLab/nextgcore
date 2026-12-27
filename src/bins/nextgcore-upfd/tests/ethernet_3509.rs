//! #3509: Ethernet PDU sessions through the UPF as the binary runs it: PFCP bytes from an SMF,
//! G-PDUs from a gNB, and a datagram socket in place of the TAP device. The gNB has GTP-U port
//! 2152 of a loopback address of its own, so this needs Linux, which has all of 127.0.0.0/8.
#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nextgcore_upfd::data_plane::{DataPlane, DropReason, TunDevice};
use nextgcore_upfd::ethernet::{render_prometheus, Settings, Switch};
use nextgcore_upfd::pfcp_path::PfcpServer;
use nextgcore_upfd::runtime;
use tokio::net::UdpSocket;

type Ies = Vec<(u16, Vec<u8>)>;
type Mac = [u8; 6];

const ACCESS: u8 = 0;
const CORE: u8 = 1;
const QFI: u8 = 9;
const ALL: Mac = [0xff; 6];
const A: Mac = [2, 0, 0, 0, 0, 0xa];
const B: Mac = [2, 0, 0, 0, 0, 0xb];
const HOST: Mac = [2, 0, 0, 0, 1, 1];
const ACCEPTED: (u8, Vec<u8>) = (1, Vec::new());

fn tlv(t: u16, v: &[u8]) -> Vec<u8> {
    [&t.to_be_bytes()[..], &(v.len() as u16).to_be_bytes(), v].concat()
}

fn parse_ies(mut d: &[u8]) -> Ies {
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

/// The cause and the Failed Rule ID of a response.
fn outcome(ies: &[(u16, Vec<u8>)]) -> (u8, Vec<u8>) {
    let cause = value(ies, 19).expect("a cause")[0];
    (cause, value(ies, 114).unwrap_or_default())
}

/// Create PDR `id` with this PDI, precedence and FAR of the same number, and QER 1.
fn pdr(id: u8, pdi: &[Vec<u8>]) -> Vec<u8> {
    let body = [
        tlv(56, &[0, id]),
        tlv(29, &[0, 0, 0, id]),
        tlv(2, &pdi.concat()),
        tlv(95, &[0]),
        tlv(108, &[0, 0, 0, id]),
        tlv(109, &[0, 0, 0, 1]),
    ];
    tlv(1, &body.concat())
}

/// Update PDR `id` with this PDI.
fn new_pdi(id: u8, pdi: &[Vec<u8>]) -> Vec<u8> {
    tlv(9, &[tlv(56, &[0, id]), tlv(2, &pdi.concat())].concat())
}

/// The PDI for the frames from the UE: on an F-TEID that the UPF chooses.
fn uplink(more: &[Vec<u8>]) -> Vec<Vec<u8>> {
    [&[tlv(20, &[ACCESS]), tlv(21, &[5]), tlv(22, b"n3")], more].concat()
}

/// The PDI for the frames to the UE: Ethernet PDU Session Information with ETHI.
fn downlink(network: &[u8], more: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let own = [tlv(20, &[CORE]), tlv(22, network), tlv(142, &[1])];
    [&own[..], more].concat()
}

/// Create FAR `id`: `action` toward `interface`.
fn far(id: u8, action: u8, interface: u8, tunnel: &[u8]) -> Vec<u8> {
    let to = [&tlv(42, &[interface])[..], tunnel].concat();
    let body = [tlv(108, &[0, 0, 0, id]), tlv(44, &[action, 0]), tlv(4, &to)];
    tlv(3, &body.concat())
}

const FORW: u8 = 2;
const BUFF: u8 = 4;

/// Create QER 1, with this gate status.
fn qer(gate: u8) -> Vec<u8> {
    let body = [tlv(109, &[0, 0, 0, 1]), tlv(25, &[gate]), tlv(124, &[QFI])];
    tlv(7, &body.concat())
}

/// An Ethernet Packet Filter.
fn filter(ies: &[Vec<u8>]) -> Vec<u8> {
    tlv(132, &ies.concat())
}

/// A MAC address with DEST: as for the downlink, the address of the UE.
fn of_ue(mac: Mac) -> Vec<u8> {
    tlv(133, &[&[2][..], &mac].concat())
}

fn c_vid(vid: u8) -> Vec<u8> {
    tlv(134, &[4, 0, vid])
}

fn frame(to: Mac, from: Mac) -> Vec<u8> {
    // An Ethertype for experiments (IEEE 802).
    [&to[..], &from, &[0x88, 0xb5], b"payload"].concat()
}

fn in_vlan(vid: u8, frame: &[u8]) -> Vec<u8> {
    [&frame[..12], &[0x81, 0, 0, vid], &frame[12..]].concat()
}

fn gpdu(teid: u32, downlink: bool, inner: &[u8]) -> Vec<u8> {
    let kind = if downlink { 0 } else { 0x10 };
    let len = (inner.len() as u16 + 8).to_be_bytes();
    let head = [&[0x34, 0xff][..], &len, &teid.to_be_bytes()].concat();
    [&head[..], &[0, 0, 0, 0x85, 1, kind, QFI, 0], inner].concat()
}

async fn gtpu_socket() -> (UdpSocket, Ipv4Addr) {
    for x in 1..255 {
        let ip = Ipv4Addr::new(127, 35, 9, x);
        if let Ok(s) = UdpSocket::bind((ip, 2152)).await {
            return (s, ip);
        }
    }
    panic!("no free address in 127.35.9.0/24");
}

struct Net {
    dp: Arc<DataPlane>,
    rt: runtime::Runtime,
    shutdown: Arc<AtomicBool>,
    pfcp: SocketAddr,
    n3: SocketAddr,
    n4: UdpSocket,
    /// The data network of the network instance `factory`, and that of the IP sessions.
    lan: UnixDatagram,
    n6: UnixDatagram,
    _upf_n6: UnixDatagram,
    gnb: (UdpSocket, Ipv4Addr),
    seq: u8,
    features: Ies,
    /// The Session Report Requests that came while waiting for something else.
    reports: Vec<Vec<u8>>,
}

/// A Usage Report: the SEID of the SMF, the URR ID, the Usage Report Trigger, whether it has a
/// Volume Measurement, and what is in its Ethernet Traffic Information.
type Report = (u8, u8, Vec<u8>, bool, Ies);

/// A session: its SEID at the UPF, its uplink TEID, and its TEID at the gNB.
#[derive(Clone, Copy)]
struct Session {
    seid: u64,
    teid: u32,
    gnb: u32,
}

impl Session {
    /// The PDI for its frames from the UE, on the F-TEID that it has.
    fn uplink(&self, more: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let teid = [&[1][..], &self.teid.to_be_bytes(), &[127, 0, 0, 1]].concat();
        [&[tlv(20, &[ACCESS]), tlv(21, &teid)], more].concat()
    }
}

fn pair() -> (UnixDatagram, UnixDatagram) {
    let (upf, other) = UnixDatagram::pair().unwrap();
    upf.set_nonblocking(true).unwrap();
    other.set_nonblocking(true).unwrap();
    (upf, other)
}

impl Net {
    async fn new(settings: Settings) -> Self {
        let (tap, lan) = pair();
        Self::with(Some((settings, tap.into())), lan).await
    }

    async fn with(ethernet: Option<(Settings, OwnedFd)>, lan: UnixDatagram) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::mpsc::channel(100);
        let any = "127.0.0.1:0".parse().unwrap();
        let server = PfcpServer::new(any, shutdown.clone(), tx).await.unwrap();
        let peers = nextgcore_pfcp::peer_policy::PeerAllowlist::parse("127.0.0.1").unwrap();
        server.set_allowed_peers(peers);
        let pfcp = server.local_addr().unwrap();
        let mut dp = DataPlane::new(shutdown.clone());
        dp.workers = 3;
        dp.bind_gtpu(any).await.unwrap();
        if let Some((settings, tap)) = ethernet {
            dp.set_switches(vec![Switch::new("factory", settings, tap)]);
        }
        let n3 = dp.gtpu_socket.as_ref().unwrap().local_addr().unwrap();
        let dp = Arc::new(dp);
        let (upf_n6, n6) = pair();
        let options = runtime::RuntimeOptions {
            n6: runtime::N6::Fd(upf_n6.as_raw_fd()),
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
            lan,
            n6,
            _upf_n6: upf_n6,
            gnb: gtpu_socket().await,
            seq: 0,
            features: Vec::new(),
            reports: Vec::new(),
        };
        let node = [tlv(60, &[0, 127, 0, 0, 1]), tlv(96, &[0xe8, 0xa0, 0, 0])];
        net.features = net.asks(5, None, &node.concat()).await;
        assert_eq!(outcome(&net.features), ACCEPTED, "associated");
        net
    }

    /// The IEs of the response to a request.
    async fn asks(&mut self, kind: u8, seid: Option<u64>, body: &[u8]) -> Ies {
        self.seq += 1;
        let after = [&[0, 0, self.seq, 0][..], body].concat();
        let seid_octets = seid.map(|s| s.to_be_bytes().to_vec()).unwrap_or_default();
        let len = (seid_octets.len() + after.len()) as u16;
        let first = if seid.is_some() { 0x21 } else { 0x20 };
        let head = [&[first, kind][..], &len.to_be_bytes()].concat();
        let request = [head, seid_octets, after].concat();
        self.n4.send_to(&request, self.pfcp).await.unwrap();
        let mut buf = [0; 2048];
        loop {
            let answer = tokio::time::timeout(Duration::from_secs(10), self.n4.recv(&mut buf));
            let n = answer.await.expect("the UPF answers").unwrap();
            let answer = &buf[..n];
            if answer[1] == kind + 1 {
                return parse_ies(&answer[if answer[0] & 1 == 1 { 16 } else { 8 }..]);
            }
            if answer[1] == 56 {
                self.reports.push(answer.to_vec());
            }
        }
    }

    /// The usage reports of the next Session Report Request, answered with `cause`.
    async fn reported(&mut self, s: Session, cause: u8) -> Vec<Report> {
        let mut buf = [0; 2048];
        while self.reports.is_empty() {
            let request = tokio::time::timeout(Duration::from_secs(20), self.n4.recv(&mut buf));
            let n = request.await.expect("a report").unwrap();
            if buf[1] == 56 {
                self.reports.push(buf[..n].to_vec());
            }
        }
        let request = self.reports.remove(0);
        let answer = [
            &s.seid.to_be_bytes()[..],
            &request[12..16],
            &tlv(19, &[cause]),
        ]
        .concat();
        let head = [0x21, 57, 0, answer.len() as u8];
        let answer = [&head[..], &answer].concat();
        self.n4.send_to(&answer, self.pfcp).await.unwrap();
        let ies = parse_ies(&request[16..]);
        let usage = ies.iter().filter(|(t, _)| *t == 80);
        let usage = usage.map(|(_, v)| {
            let ies = parse_ies(v);
            let urr = value(&ies, 81).unwrap()[3];
            let trigger = value(&ies, 63).unwrap();
            let macs = value(&ies, 143).map(|v| parse_ies(&v));
            let volume = value(&ies, 66).is_some();
            (request[11], urr, trigger, volume, macs.unwrap_or_default())
        });
        usage.collect()
    }

    async fn establishes(&mut self, cp_seid: u8, rules: &[Vec<u8>]) -> Ies {
        let fseid = [2, 0, 0, 0, 0, 0, 0, 0, cp_seid, 127, 0, 0, 1];
        let own = [tlv(60, &[0, 127, 0, 0, 1]), tlv(57, &fseid)].concat();
        self.asks(50, Some(0), &[own, rules.concat()].concat())
            .await
    }

    async fn modifies(&mut self, s: Session, rules: &[Vec<u8>]) -> (u8, Vec<u8>) {
        outcome(&self.asks(52, Some(s.seid), &rules.concat()).await)
    }

    /// The Outer Header Creation of the tunnel to the gNB.
    fn tunnel(&self, teid: u32) -> Vec<u8> {
        let v = [&[1, 0][..], &teid.to_be_bytes(), &self.gnb.1.octets()].concat();
        tlv(84, &v)
    }

    /// PDR 1 for the uplink and PDR 2 for the downlink, with these PDIs.
    fn rules(&self, gnb: u32, up: &[Vec<u8>], down: &[Vec<u8>]) -> Vec<Vec<u8>> {
        vec![
            pdr(1, up),
            pdr(2, down),
            far(1, FORW, CORE, &tlv(22, b"factory")),
            far(2, FORW, ACCESS, &self.tunnel(gnb)),
            qer(0),
        ]
    }

    async fn session(&mut self, cp_seid: u8, rules: &[Vec<u8>]) -> Session {
        let ies = self.establishes(cp_seid, rules).await;
        assert_eq!(outcome(&ies), ACCEPTED);
        let seid = value(&ies, 57).expect("an F-SEID")[1..9]
            .try_into()
            .unwrap();
        let created = ies.iter().filter(|(t, _)| *t == 8);
        let teid = created.filter_map(|(_, v)| value(&parse_ies(v), 21)).next();
        let teid = teid.expect("an F-TEID")[1..5].try_into().unwrap();
        Session {
            seid: u64::from_be_bytes(seid),
            teid: u32::from_be_bytes(teid),
            gnb: cp_seid.into(),
        }
    }

    /// A session with these filters in both directions.
    async fn ethernet(&mut self, n: u8, filters: &[Vec<u8>]) -> Session {
        let rules = self.rules(n.into(), &uplink(filters), &downlink(b"Factory", filters));
        self.session(n, &rules).await
    }

    async fn ue_sends(&self, s: Session, inner: &[u8]) {
        let packet = gpdu(s.teid, false, inner);
        self.gnb.0.send_to(&packet, self.n3).await.unwrap();
    }

    /// Where the next frame comes out, until it is at `most` places or dropped: 0 is the data
    /// network, any other number the TEID at the gNB; or the reason for the drop.
    async fn arrives(&self, inner: &[u8], most: usize, before: &[u64]) -> Result<Vec<u32>, String> {
        let mut at = Vec::new();
        let mut buf = [0; 4096];
        for _ in 0..500 {
            if let Ok(n) = self.lan.recv(&mut buf) {
                assert_eq!(&buf[..n], inner, "on the data network");
                at.push(0);
            }
            if let Ok(n) = self.gnb.0.try_recv(&mut buf) {
                // The UPF sends an Echo Request on its own.
                if buf[1] == 0xff {
                    let teid = u32::from_be_bytes(buf[4..8].try_into().unwrap());
                    assert_eq!(buf[..n], gpdu(teid, true, inner), "at the gNB");
                    at.push(teid);
                }
            }
            if at.len() >= most {
                at.sort();
                return Ok(at);
            }
            for (reason, before) in DropReason::ALL.into_iter().zip(before) {
                if self.dp.stats.drops(reason) > *before {
                    return Err(reason.label().into());
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("only at {at:?} of {most}");
    }

    fn drops(&self) -> Vec<u64> {
        DropReason::ALL.map(|r| self.dp.stats.drops(r)).to_vec()
    }

    /// The UE of `s` sends a frame that is to arrive at `most` places.
    async fn up(&self, s: Session, inner: &[u8], most: usize) -> Result<Vec<u32>, String> {
        let before = self.drops();
        self.ue_sends(s, inner).await;
        self.arrives(inner, most, &before).await
    }

    /// The same for the data network.
    async fn down(&self, inner: &[u8], most: usize) -> Result<Vec<u32>, String> {
        let before = self.drops();
        self.lan.send(inner).unwrap();
        self.arrives(inner, most, &before).await
    }

    fn end(self) {
        let mut buf = [0; 4096];
        assert!(self.lan.recv(&mut buf).is_err(), "one more frame");
        self.rt.abort();
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

fn dropped(reason: &str) -> Result<Vec<u32>, String> {
    Err(reason.into())
}

/// The SMF hears of Ethernet with a TAP device, and only then (TS 29.244 §8.2.250).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_hears_whether_there_is_ethernet_3509() {
    let net = Net::new(Settings::default()).await;
    assert_eq!(value(&net.features, 360), Some(vec![3]), "IPBD and MACD");
    net.end();
    let mut net = Net::with(None, pair().1).await;
    assert_eq!(value(&net.features, 360), None);
    // And a session is refused as it was before there was any: for its first PDR with an IE for
    // Ethernet.
    let filters = [filter(&[of_ue(A)])];
    let rules = net.rules(1, &uplink(&filters), &downlink(b"factory", &filters));
    let ies = net.establishes(1, &rules).await;
    assert_eq!(outcome(&ies), (73, vec![0, 0, 1]));
    let rules = net.rules(1, &uplink(&[]), &downlink(b"factory", &[]));
    let ies = net.establishes(1, &rules).await;
    assert_eq!(outcome(&ies), (73, vec![0, 0, 2]));
    let metrics = net.dp.stats.render_prometheus();
    assert!(!metrics.contains("eth_"), "{metrics}");
    net.end();
}

/// TS 23.501 §5.8.2.5.3.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frames_go_both_ways_and_between_sessions_3509() {
    let mut net = Net::new(Settings::default()).await;
    let one = net.ethernet(1, &[]).await;
    let two = net.ethernet(2, &[]).await;
    net.ethernet(3, &[]).await;
    // Broadcast: to the data network and to the other sessions.
    assert_eq!(net.up(one, &frame(ALL, A), 3).await, Ok(vec![0, 2, 3]));
    assert_eq!(net.up(two, &frame(ALL, B), 3).await, Ok(vec![0, 1, 3]));
    assert_eq!(net.down(&frame(ALL, HOST), 3).await, Ok(vec![1, 2, 3]));
    // Known addresses.
    assert_eq!(net.up(one, &frame(HOST, A), 1).await, Ok(vec![0]));
    assert_eq!(net.down(&frame(A, HOST), 1).await, Ok(vec![1]));
    assert_eq!(net.up(one, &frame(B, A), 1).await, Ok(vec![2]));
    // Not known, and not known in a VLAN.
    assert_eq!(net.down(&frame([2; 6], HOST), 3).await, Ok(vec![1, 2, 3]));
    let tagged = in_vlan(7, &frame(HOST, A));
    assert_eq!(net.up(one, &tagged, 1).await, Ok(vec![0]));
    assert_eq!(
        net.down(&in_vlan(7, &frame(ALL, HOST)), 1).await,
        Ok(vec![1])
    );
    // Addresses that read as an IPv4 or an IPv6 packet of 46 octets.
    for first in [0x46, 0x62] {
        let odd = [first, 0, 0, 46, 0, 0];
        let inner = [frame(HOST, odd), vec![0; 40]].concat();
        assert_eq!(net.up(one, &inner, 1).await, Ok(vec![0]));
        let inner = [frame(odd, HOST), vec![0; 40]].concat();
        assert_eq!(net.down(&inner, 1).await, Ok(vec![1]));
    }
    let same = net.up(one, &frame(A, [2, 9, 9, 9, 9, 9]), 1).await;
    assert_eq!(same, dropped("eth_no_port"));
    assert_eq!(net.down(&frame(HOST, B), 1).await, dropped("eth_no_port"));
    assert_eq!(
        net.up(one, &frame(HOST, A)[..13], 1).await,
        dropped("eth_malformed")
    );
    assert_eq!(
        net.down(&frame(A, HOST)[..13], 1).await,
        dropped("eth_malformed")
    );
    let long = |n: usize| [frame(HOST, A), vec![0; n - 7]].concat();
    assert_eq!(net.up(one, &long(1400), 1).await, Ok(vec![0]));
    assert_eq!(net.up(one, &long(1401), 1).await, dropped("oversize"));
    net.end();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_are_apart_with_the_setting_3509() {
    let settings = Settings {
        ue_to_ue: false,
        ..Default::default()
    };
    let mut net = Net::new(settings).await;
    let one = net.ethernet(1, &[]).await;
    let two = net.ethernet(2, &[]).await;
    assert_eq!(net.up(one, &frame(ALL, A), 1).await, Ok(vec![0]));
    assert_eq!(net.up(two, &frame(A, B), 1).await, dropped("eth_no_port"));
    // The next frame at the gNB is this one: the broadcast did not go there.
    assert_eq!(net.down(&frame(ALL, HOST), 2).await, Ok(vec![1, 2]));
    net.end();
}

/// The allowed MAC addresses of a session (TS 29.244 §5.13.8).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_allowed_addresses_3509() {
    let mut net = Net::new(Settings::default()).await;
    let one = net.ethernet(1, &[filter(&[of_ue(A)])]).await;
    let two = net.ethernet(2, &[]).await;
    // The source of the uplink is the destination of the downlink filter.
    assert_eq!(net.up(one, &frame(ALL, A), 2).await, Ok(vec![0, 2]));
    let other = net.up(one, &frame(ALL, B), 2).await;
    assert_eq!(other, dropped("no_pdr_match"));
    assert_eq!(
        net.up(two, &frame(ALL, A), 2).await,
        dropped("eth_source_taken")
    );
    // A tunnel for the frames that the source NG-RAN node of a handover sends back takes any,
    // and leaves the list as it is.
    let relay = [pdr(3, &uplink(&[])), far(3, FORW, ACCESS, &net.tunnel(1))];
    assert_eq!(net.modifies(one, &relay).await, ACCEPTED);
    assert_eq!(
        net.up(two, &frame(ALL, A), 2).await,
        dropped("eth_source_taken")
    );
    assert_eq!(net.down(&frame(A, HOST), 1).await, Ok(vec![1]));
    // A broadcast is for it, a frame for an unknown address is not.
    assert_eq!(net.down(&frame(ALL, HOST), 2).await, Ok(vec![1, 2]));
    assert_eq!(net.down(&frame([2; 6], HOST), 1).await, Ok(vec![2]));
    // The list changes with the PDI; what was learned with the old one is gone.
    let filters = [filter(&[of_ue(B)])];
    let up = one.uplink(&filters);
    let new = [new_pdi(1, &up), new_pdi(2, &downlink(b"factory", &filters))];
    assert_eq!(net.modifies(one, &new).await, ACCEPTED);
    assert_eq!(
        net.up(one, &frame(ALL, A), 1).await,
        dropped("no_pdr_match")
    );
    assert_eq!(net.up(two, &frame(ALL, A), 2).await, Ok(vec![0, 1]));
    assert_eq!(
        net.up(two, &frame(ALL, B), 1).await,
        dropped("eth_source_taken")
    );
    net.end();
}

/// #3626 (TS 29.244 §5.4.7): a connection to a web server is answered in a frame of the same VLAN
/// that seems to come from there. The FAR forwards to Access, and still the PDR is for what the
/// UE sends: its addresses stay its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirection_is_answered_in_a_frame_3626() {
    let mut net = Net::new(Settings::default()).await;
    let filters = [filter(&[of_ue(A)])];
    let mut rules = net.rules(1, &uplink(&filters), &downlink(b"factory", &filters));
    let url = tlv(38, b"\x02\x00\x09http://p/");
    rules[2] = far(1, FORW, ACCESS, &url);
    let one = net.session(1, &rules).await;
    let two = net.ethernet(2, &[]).await;
    assert_eq!(
        net.up(two, &frame(ALL, A), 1).await,
        dropped("eth_source_taken")
    );
    // The first packet of a Linux host for http://198.51.100.1/.
    let syn = b"\x45\x00\x00\x3c\x4b\x46\x40\x00\x40\x06\xbb\x12\x0a\x2d\x00\x02\xc6\x33\x64\x01\
        \xcc\x66\x00\x50\xcd\x12\x7f\x25\x00\x00\x00\x00\xa0\x02\xfa\xf0\xc8\x6c\x00\x00\
        \x02\x04\x05\xb4\x04\x02\x08\x0a\x79\x99\xbd\xb3\x00\x00\x00\x00\x01\x03\x03\x0a";
    let head = |to: Mac, from: Mac| [&to[..], &from, &[0x81, 0, 0, 7, 8, 0]].concat();
    // With padding, as in a short frame.
    let sent = [&head(HOST, A)[..], syn, &[0; 6]].concat();
    net.ue_sends(one, &sent).await;
    let mut buf = [0; 2048];
    let answer = loop {
        let received = tokio::time::timeout(Duration::from_secs(10), net.gnb.0.recv(&mut buf));
        let n = received.await.expect("an answer").unwrap();
        if buf[1] == 0xff {
            break buf[..n].to_vec();
        }
    };
    let inner = &answer[16..];
    assert_eq!(answer, gpdu(1, true, inner));
    assert_eq!(inner[..18], head(A, HOST));
    let ip = &inner[18..];
    assert_eq!((ip.len(), &ip[..4]), (44, &[0x45, 0, 0, 44][..]));
    assert_eq!(
        ip[12..24],
        [&syn[16..20], &syn[12..16], &[0, 80, 0xcc, 0x66]].concat()
    );
    // SYN and ACK, for the number of the UE.
    assert_eq!((&ip[28..32], ip[33]), (&[0xcd, 0x12, 0x7f, 0x26][..], 0x12));

    assert_eq!(net.up(one, &frame(HOST, A), 1).await, dropped("far_drop"));
    // The downlink goes on. No frame of A was let through, so its address is not learned and
    // the frame goes to both sessions.
    assert_eq!(net.down(&frame(A, HOST), 2).await, Ok(vec![1, 2]));
    net.end();
}

/// The allowed VLANs of a session (TS 29.244 §5.13.7), with a filter that both PDRs name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_a_vlan_3509() {
    let mut net = Net::new(Settings::default()).await;
    let id = tlv(138, &[0, 0, 0, 5]);
    let defined = |vid| [filter(&[id.clone(), tlv(139, &[1]), c_vid(vid)])];
    let named = [filter(std::slice::from_ref(&id))];
    let rules = net.rules(1, &uplink(&named), &downlink(b"factory", &defined(7)));
    let one = net.session(1, &rules).await;
    net.ethernet(2, &[]).await;
    let (seven, eight) = (in_vlan(7, &frame(ALL, HOST)), in_vlan(8, &frame(ALL, HOST)));
    // It has the VLAN by its filter, without a frame of its own. Session 2 has neither.
    assert_eq!(net.down(&seven, 1).await, Ok(vec![1]));
    assert_eq!(net.down(&eight, 1).await, dropped("eth_no_port"));
    assert_eq!(net.down(&frame(ALL, HOST), 1).await, Ok(vec![2]));
    assert_eq!(
        net.up(one, &in_vlan(7, &frame(ALL, A)), 1).await,
        Ok(vec![0])
    );
    assert_eq!(
        net.up(one, &frame(ALL, A), 1).await,
        dropped("no_pdr_match")
    );
    // The downlink PDR brings another definition, and the uplink PDR has it too.
    let new = [new_pdi(2, &downlink(b"factory", &defined(8)))];
    assert_eq!(net.modifies(one, &new).await, ACCEPTED);
    assert_eq!(
        net.up(one, &in_vlan(8, &frame(ALL, A)), 1).await,
        Ok(vec![0])
    );
    assert_eq!(
        net.up(one, &in_vlan(7, &frame(ALL, A)), 1).await,
        dropped("no_pdr_match")
    );
    // The session has it from now on.
    let new = [new_pdi(1, &one.uplink(&named))];
    assert_eq!(net.modifies(one, &new).await, ACCEPTED);
    let got = net.up(one, &in_vlan(8, &frame(ALL, A)), 1).await;
    assert_eq!(got, Ok(vec![0]));
    // One that nobody defines.
    let unknown = [filter(&[tlv(138, &[0, 0, 0, 6])])];
    let new = [new_pdi(2, &downlink(b"factory", &unknown))];
    assert_eq!(net.modifies(one, &new).await, (73, vec![0, 0, 2]));
    assert_eq!(net.down(&eight, 1).await, Ok(vec![1]), "as it was");
    net.end();
}

/// A frame that the rules stop teaches the switch nothing, and a session that ends leaves
/// nothing behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_comes_and_goes_with_its_session_3509() {
    let mut net = Net::new(Settings::default()).await;
    let mut rules = net.rules(1, &uplink(&[]), &downlink(b"factory", &[]));
    rules[4] = qer(4); // the uplink gate is closed
    let one = net.session(1, &rules).await;
    let two = net.ethernet(2, &[]).await;
    assert_eq!(net.up(one, &frame(ALL, A), 1).await, dropped("qer_gate"));
    assert_eq!(
        net.down(&frame(A, HOST), 2).await,
        Ok(vec![1, 2]),
        "not known"
    );
    assert_eq!(net.up(two, &frame(ALL, A), 2).await, Ok(vec![0, 1]));
    assert_eq!(net.down(&frame(A, HOST), 1).await, Ok(vec![2]));
    let ended = net.asks(54, Some(two.seid), &[]).await;
    assert_eq!(outcome(&ended), ACCEPTED);
    assert_eq!(
        net.down(&frame(A, HOST), 1).await,
        Ok(vec![1]),
        "not known any more"
    );
    net.end();
}

/// A frame that the switch refuses is not charged: the quota is for those that go somewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_frame_is_not_charged_3509() {
    let mut net = Net::new(Settings::default()).await;
    net.ethernet(2, &[filter(&[of_ue(B)])]).await;
    let mut rules = net.rules(1, &uplink(&[]), &downlink(b"factory", &[]));
    let body = [
        tlv(56, &[0, 1]),
        tlv(29, &[0; 4]),
        tlv(2, &uplink(&[]).concat()),
        tlv(95, &[0]),
        tlv(108, &[0, 0, 0, 1]),
        tlv(81, &[0, 0, 0, 1]),
    ];
    rules[0] = tlv(1, &body.concat());
    // 60 octets: the frames have 21.
    let urr = [
        tlv(81, &[0, 0, 0, 1]),
        tlv(62, &[2]),
        tlv(37, &[0, 1]),
        tlv(73, &[1, 0, 0, 0, 0, 0, 0, 0, 60]),
    ];
    rules.push(tlv(6, &urr.concat()));
    let one = net.session(1, &rules).await;
    for _ in 0..5 {
        let got = net.up(one, &frame(HOST, B), 1).await;
        assert_eq!(got, dropped("eth_source_taken"));
    }
    let mut passed = 0;
    // To a group address that session 2 has no downlink rule for.
    while net.up(one, &frame([3; 6], A), 1).await == Ok(vec![0]) {
        passed += 1;
        assert!(passed < 9, "no quota");
    }
    assert!(passed >= 2, "{passed}");
    net.end();
}

/// A frame for an idle UE waits for its tunnel, and goes by the rules of then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_waits_for_the_tunnel_3509() {
    let mut net = Net::new(Settings::default()).await;
    let both = [filter(&[of_ue(A)]), filter(&[of_ue(B)])];
    let mut rules = net.rules(1, &uplink(&both), &downlink(b"factory", &both));
    rules[3] = far(2, BUFF, ACCESS, &[]);
    let one = net.session(1, &rules).await;
    assert_eq!(net.up(one, &frame(HOST, A), 1).await, Ok(vec![0]));
    for to in [B, A] {
        let before = net.dp.dl_buffers.bytes();
        net.lan.send(&frame(to, HOST)).unwrap();
        for _ in 0..500 {
            if net.dp.dl_buffers.bytes() > before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(net.dp.dl_buffers.bytes() > before, "it waits");
    }
    let to = tlv(11, &[tlv(42, &[ACCESS]), net.tunnel(1)].concat());
    let far = [tlv(108, &[0, 0, 0, 2]), tlv(44, &[FORW, 0]), to].concat();
    let new = [tlv(10, &far), new_pdi(2, &downlink(b"factory", &both[..1]))];
    assert_eq!(net.modifies(one, &new).await, ACCEPTED);
    // The one for B came first, and has no rule any more.
    assert_eq!(net.arrives(&frame(A, HOST), 1, &[]).await, Ok(vec![1]));
    net.end();
}

/// An address that is too old goes from the table, and from the metric, by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_address_is_forgotten_3509() {
    let settings = Settings {
        ageing: Duration::from_secs(1),
        ..Default::default()
    };
    let mut net = Net::new(settings).await;
    let one = net.ethernet(1, &[]).await;
    assert_eq!(net.up(one, &frame(ALL, A), 1).await, Ok(vec![0]));
    let none = "interface=\"session\"} 0\n";
    let gone = |net: &Net| render_prometheus(net.dp.switches()).contains(none);
    assert!(!gone(&net));
    for _ in 0..1000 {
        if gone(&net) {
            net.end();
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("still there after 10 s");
}

/// What this UPF cannot do is refused, and leaves nothing behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_the_upf_cannot_have_is_refused_3509() {
    let mut net = Net::new(Settings::default()).await;
    let ue = tlv(93, &[2, 10, 45, 0, 7]);
    let sdf = |rule: &[u8]| tlv(23, &[&[1, 0, 0, rule.len() as u8][..], rule].concat());
    let flow = sdf(b"permit out ip from any to assigned");
    let framed = tlv(153, b"203.0.113.0/24");
    let ours =
        |net: &Net, more: &[Vec<u8>]| net.rules(1, &uplink(&[]), &downlink(b"factory", more));
    // No TAP device for the network instance, or none is named: "Service not supported".
    let elsewhere = net.rules(1, &uplink(&[]), &downlink(b"internet", &[]));
    assert_eq!(outcome(&net.establishes(1, &elsewhere).await), (76, vec![]));
    let nowhere = vec![tlv(20, &[CORE]), tlv(142, &[1])];
    let mut unnamed = net.rules(1, &uplink(&[]), &nowhere);
    unnamed[2] = far(1, FORW, CORE, &[]);
    assert_eq!(outcome(&net.establishes(1, &unnamed).await), (76, vec![]));
    let pdr_2 = (73, vec![0, 0, 2]);
    for (what, wrong) in [
        ("a UE address", &ue),
        ("an SDF filter in the PDI", &flow),
        ("a framed route", &framed),
        ("one that does not compile", &filter(&[sdf(b"nonsense")])),
        ("an unknown filter", &filter(&[tlv(138, &[0, 0, 0, 1])])),
    ] {
        let rules = ours(&net, std::slice::from_ref(wrong));
        assert_eq!(outcome(&net.establishes(1, &rules).await), pdr_2, "{what}");
    }
    // A malformed filter is a mandatory IE that is incorrect.
    let rules = ours(&net, &[filter(&[tlv(133, &[1, 2, 3])])]);
    assert_eq!(outcome(&net.establishes(1, &rules).await).0, 69);
    // VLAN tags to add or to remove.
    let remove = |description| {
        let removal = tlv(95, &[description]);
        let body = [
            tlv(56, &[0, 2]),
            tlv(29, &[0; 4]),
            tlv(2, &downlink(b"factory", &[]).concat()),
        ];
        tlv(
            1,
            &[body.concat(), removal, tlv(108, &[0, 0, 0, 2])].concat(),
        )
    };
    for description in [7, 8] {
        let mut rules = ours(&net, &[]);
        rules[1] = remove(description);
        assert_eq!(outcome(&net.establishes(1, &rules).await), pdr_2);
    }
    let add = |tag: u8| {
        let ohc = tlv(84, &[tag, 0, 4, 0, 7]);
        far(1, FORW, CORE, &[tlv(22, b"factory"), ohc].concat())
    };
    for tag in [0x40, 0x80] {
        let mut rules = ours(&net, &[]);
        rules[2] = add(tag);
        assert_eq!(
            outcome(&net.establishes(1, &rules).await),
            (73, vec![1, 0, 0, 0, 1])
        );
    }
    assert_eq!(net.dp.sessions.session_count(), 0);

    let other = far(3, FORW, CORE, &tlv(22, b"internet"));
    let mut rules = ours(&net, &[]);
    rules.push(other.clone());
    let far_3 = (73, vec![1, 0, 0, 0, 3]);
    assert_eq!(outcome(&net.establishes(1, &rules).await), far_3);

    // The same in a modification, which then changes nothing.
    let one = net.ethernet(1, &[]).await;
    for wrong in [
        downlink(b"internet", &[]),
        downlink(b"factory", std::slice::from_ref(&ue)),
        downlink(b"factory", &[flow]),
    ] {
        assert_eq!(net.modifies(one, &[new_pdi(2, &wrong)]).await, pdr_2);
    }
    let pop = tlv(9, &[tlv(56, &[0, 2]), tlv(95, &[7])].concat());
    assert_eq!(net.modifies(one, &[pop]).await, pdr_2);
    let push = tlv(11, &tlv(84, &[0x40, 0, 4, 0, 7]));
    let push = tlv(10, &[tlv(108, &[0, 0, 0, 1]), push].concat());
    assert_eq!(net.modifies(one, &[push]).await, (73, vec![1, 0, 0, 0, 1]));
    assert_eq!(net.modifies(one, &[other]).await, far_3);
    let to = tlv(11, &[tlv(42, &[CORE]), tlv(22, b"internet")].concat());
    let to = tlv(10, &[tlv(108, &[0, 0, 0, 1]), to].concat());
    assert_eq!(net.modifies(one, &[to]).await, (73, vec![1, 0, 0, 0, 1]));
    assert_eq!(net.up(one, &frame(ALL, A), 1).await, Ok(vec![0]));

    // An IP session beside it has its own way, and gets no Ethernet filter.
    let ip = [tlv(20, &[CORE]), ue.clone()];
    let rules = net.rules(2, &uplink(std::slice::from_ref(&ue)), &ip);
    let two = net.session(2, &rules).await;
    let with_filter = [&ip[..], &[filter(&[of_ue(A)])]].concat();
    assert_eq!(net.modifies(two, &[new_pdi(2, &with_filter)]).await, pdr_2);
    let mut packet = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0];
    packet.extend([10, 45, 0, 7, 192, 0, 2, 1]);
    net.ue_sends(two, &packet).await;
    let mut buf = [0; 64];
    for _ in 0..500 {
        if let Ok(n) = net.n6.recv(&mut buf) {
            assert_eq!(buf[..n], packet);
            net.end();
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the IP packet is not on N6");
}

/// Create URR or Update URR (`kind`) with these IEs.
fn urr(kind: u16, id: u8, ies: &[Vec<u8>]) -> Vec<u8> {
    tlv(kind, &[tlv(81, &[0, 0, 0, id]), ies.concat()].concat())
}

/// The Reporting Trigger MACAR, and the Measurement Method EVENT.
fn macar() -> Vec<u8> {
    [tlv(37, &[0, 8, 0]), tlv(62, &[4])].concat()
}

/// Update PDR `id` with this URR.
fn measured_by(id: u8, urr: u8) -> Vec<u8> {
    tlv(9, &[tlv(56, &[0, id]), tlv(81, &[0, 0, 0, urr])].concat())
}

fn macs_only(s: Session, urr: u8, macs: Ies) -> Vec<Report> {
    vec![(s.gnb as u8, urr, vec![0, 0x40, 0], false, macs)]
}

const DETECTED: u16 = 144;
const REMOVED: u16 = 145;

/// The value of a MAC Addresses Detected or Removed IE without VLAN tags.
fn list(macs: &[Mac]) -> Vec<u8> {
    [&[macs.len() as u8][..], &macs.concat(), &[0, 0]].concat()
}

/// TS 29.244 §5.13.5: the addresses that are known when the SMF asks, then the new ones, with
/// their VLAN tags; for the URR of the uplink PDR.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_hears_of_the_addresses_of_a_ue_3509() {
    let mut net = Net::new(Settings::default()).await;
    let one = net.ethernet(1, &[]).await;
    let two = net.ethernet(2, &[]).await;
    net.up(two, &frame(ALL, [2, 2, 2, 2, 2, 2]), 2)
        .await
        .unwrap();
    net.up(one, &frame(ALL, B), 2).await.unwrap();
    net.up(one, &frame(ALL, A), 2).await.unwrap();
    // In VLAN 0x123, and in VLAN 4 of the service VLAN 5.
    let tagged = [&frame(HOST, A)[..12], &[0x81, 0, 0xe1, 0x23, 0x88, 0xb5, 1]].concat();
    net.up(one, &tagged, 1).await.unwrap();
    let tags = [0x88, 0xa8, 0, 5, 0x81, 0, 0, 4, 0x88, 0xb5, 1];
    let tagged = [&frame(HOST, A)[..12], &tags].concat();
    net.up(one, &tagged, 1).await.unwrap();
    // URR 6 is for the downlink alone.
    let rules = [
        urr(6, 5, &[macar()]),
        urr(6, 6, &[macar()]),
        measured_by(1, 5),
        measured_by(2, 6),
    ];
    assert_eq!(net.modifies(one, &rules).await, ACCEPTED);
    let c_tag = [&[1][..], &A, &[3, 4, 0x10, 0x23, 0]].concat();
    let both = [&[1][..], &A, &[3, 4, 0, 4, 3, 4, 0, 5]].concat();
    let known = vec![
        (DETECTED, list(&[A, B])),
        (DETECTED, c_tag),
        (DETECTED, both),
    ];
    assert_eq!(net.reported(one, 1).await, macs_only(one, 5, known));
    // One that is new.
    let new = [2, 0, 0, 0, 0, 0xc];
    net.up(one, &frame(HOST, A), 1).await.unwrap();
    net.up(one, &frame(HOST, new), 1).await.unwrap();
    let detected = |macs: &[Mac]| macs_only(one, 5, vec![(DETECTED, list(macs))]);
    assert_eq!(net.reported(one, 1).await, detected(&[new]));
    // A report that is refused comes again.
    let more = [2, 0, 0, 0, 0, 0xd];
    net.up(one, &frame(HOST, more), 1).await.unwrap();
    assert_eq!(net.reported(one, 64).await, detected(&[more]));
    assert_eq!(net.reported(one, 1).await, detected(&[more]));
    // Not one that the SMF finds fault with: it would do so again.
    let [odd, last] = [[2, 0, 0, 0, 0, 0xe], [2, 0, 0, 0, 0, 0xf]];
    net.up(one, &frame(HOST, odd), 1).await.unwrap();
    assert_eq!(net.reported(one, 69).await, detected(&[odd]));
    net.up(one, &frame(HOST, last), 1).await.unwrap();
    assert_eq!(net.reported(one, 1).await, detected(&[last]));
    // Stopped, and started again: then with all that are known.
    let stop = urr(13, 5, &[tlv(37, &[0, 0, 0])]);
    assert_eq!(net.modifies(one, &[stop]).await, ACCEPTED);
    let start = urr(13, 5, &[tlv(37, &[0, 8, 0])]);
    assert_eq!(net.modifies(one, &[start]).await, ACCEPTED);
    let again = net.reported(one, 1).await;
    assert_eq!(
        again[0].4[0],
        (DETECTED, list(&[A, B, new, more, odd, last]))
    );
    net.end();
}

/// With the Ethernet Inactivity Timer, which can come later, an address that is not used is
/// reported as removed, and as detected when it is used again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_hears_of_an_address_that_is_not_used_3509() {
    let mut net = Net::new(Settings::default()).await;
    let mut rules = net.rules(1, &uplink(&[]), &downlink(b"factory", &[]));
    rules.push(urr(6, 5, &[macar()]));
    let one = net.session(1, &rules).await;
    assert_eq!(net.modifies(one, &[measured_by(1, 5)]).await, ACCEPTED);
    let changed = |kind| macs_only(one, 5, vec![(kind, list(&[A]))]);
    net.up(one, &frame(HOST, A), 1).await.unwrap();
    assert_eq!(net.reported(one, 1).await, changed(DETECTED));
    let timer = urr(13, 5, &[tlv(146, &[0, 0, 0, 1])]);
    assert_eq!(net.modifies(one, &[timer]).await, ACCEPTED);
    assert_eq!(net.reported(one, 1).await, changed(REMOVED));
    net.up(one, &frame(HOST, A), 1).await.unwrap();
    assert_eq!(net.reported(one, 1).await, changed(DETECTED));
    assert_eq!(net.reported(one, 1).await, changed(REMOVED));
    net.end();
}

type Ip = [u8; 4];
const IP_A: Ip = [10, 0, 0, 1];
const IP_B: Ip = [10, 0, 0, 2];
const IP_HOST: Ip = [10, 0, 0, 9];

/// An ARP packet for Ethernet and IPv4 (RFC 826): a request (1) or a reply (2).
fn arp(to: Mac, op: u8, sender: (Mac, Ip), target: (Mac, Ip)) -> Vec<u8> {
    let head = [&to[..], &sender.0, &[8, 6, 0, 1, 8, 0, 6, 4, 0, op]].concat();
    [&head[..], &sender.0, &sender.1, &target.0, &target.1].concat()
}

/// A request for `target`, and the reply of its holder.
fn asks(sender: (Mac, Ip), target: Ip) -> Vec<u8> {
    arp(ALL, 1, sender, ([0; 6], target))
}

fn answer(holder: (Mac, Ip), to: (Mac, Ip)) -> Vec<u8> {
    arp(to.0, 2, holder, to)
}

/// Proxying (TS 29.244 §8.2.97).
fn proxying(flags: u8) -> Vec<u8> {
    tlv(137, &[flags])
}

impl Net {
    /// The rules of a session whose FARs have the UPF answer ARP requests, or one of them.
    fn proxied(&self, gnb: u32, up: bool, down: bool) -> Vec<Vec<u8>> {
        let mut rules = self.rules(gnb, &uplink(&[]), &downlink(b"factory", &[]));
        let of = |on: bool| if on { proxying(1) } else { Vec::new() };
        rules[2] = far(1, FORW, CORE, &[tlv(22, b"factory"), of(up)].concat());
        rules[3] = far(2, FORW, ACCESS, &[self.tunnel(gnb), of(down)].concat());
        rules
    }

    /// The UE of `s` sends `inner`, and gets `reply` alone.
    async fn is_answered(&self, s: Session, inner: &[u8], reply: &[u8]) {
        let before = self.drops();
        self.ue_sends(s, inner).await;
        assert_eq!(self.arrives(reply, 1, &before).await, Ok(vec![s.gnb]));
    }

    async fn lan_is_answered(&self, inner: &[u8], reply: &[u8]) {
        let before = self.drops();
        self.lan.send(inner).unwrap();
        assert_eq!(self.arrives(reply, 1, &before).await, Ok(vec![0]));
    }

    /// How many ARP requests were answered, and how many frames flooded.
    fn answered(&self) -> (u64, u64) {
        (self.counts("arp_answers"), self.counts("flooded_frames"))
    }

    fn counts(&self, name: &str) -> u64 {
        let metrics = render_prometheus(self.dp.switches());
        let name = format!("upf_ethernet_{name}_total{{network_instance=\"factory\"}} ");
        let line = metrics.lines().find_map(|l| l.strip_prefix(&name));
        line.unwrap().parse().unwrap()
    }
}

/// TS 23.501 §5.6.10.2: the UPF answers for a device that it knows, in both directions and
/// between sessions. Another request is forwarded as any broadcast.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_upf_answers_arp_requests_3554() {
    let mut net = Net::new(Settings::default()).await;
    let (a, b, host) = ((A, IP_A), (B, IP_B), (HOST, IP_HOST));
    let rules = net.proxied(1, true, true);
    let one = net.session(1, &rules).await;
    let rules = net.proxied(2, true, true);
    let two = net.session(2, &rules).await;
    // Nobody has it yet.
    assert_eq!(net.up(one, &asks(a, IP_HOST), 2).await, Ok(vec![0, 2]));
    net.lan_is_answered(&asks(host, IP_A), &answer(a, host))
        .await;
    // The host is known by its reply to a request that all heard.
    assert_eq!(net.up(two, &asks(b, IP_HOST), 2).await, Ok(vec![0, 1]));
    assert_eq!(net.down(&answer(host, b), 1).await, Ok(vec![2]));
    net.is_answered(one, &asks(a, IP_HOST), &answer(host, a))
        .await;
    net.is_answered(two, &asks(b, IP_A), &answer(a, b)).await;
    assert_eq!(net.answered(), (3, 2));
    // A probe and an announcement.
    let probe = asks((B, [0; 4]), IP_A);
    assert_eq!(net.up(two, &probe, 2).await, Ok(vec![0, 1]));
    assert_eq!(net.up(two, &asks(b, IP_B), 2).await, Ok(vec![0, 1]));
    // Two that have the address.
    assert_eq!(net.up(two, &asks((B, IP_A), IP_A), 2).await, Ok(vec![0, 1]));
    assert_eq!(net.down(&asks(host, IP_A), 2).await, Ok(vec![1, 2]));
    // Who asks from an address of another is heard by all, for a known device too.
    let from_other = asks((HOST, IP_A), IP_B);
    assert_eq!(net.down(&from_other, 2).await, Ok(vec![1, 2]));
    // The VLAN of the request is that of the answer, and has its own addresses.
    let tagged = in_vlan(7, &asks(a, IP_HOST));
    assert_eq!(net.up(one, &tagged, 1).await, Ok(vec![0]));
    let reply = in_vlan(7, &answer(a, host));
    net.lan_is_answered(&in_vlan(7, &asks(host, IP_A)), &reply)
        .await;
    assert_eq!(net.answered(), (4, 8));
    net.end();
}

/// Without the IE nothing is answered. The one of the FAR toward the UE is for the requests
/// that would go there, the one of the other FAR for those of the UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fars_say_which_requests_are_answered_3554() {
    let mut net = Net::new(Settings::default()).await;
    let (a, b, host) = ((A, IP_A), (B, IP_B), (HOST, IP_HOST));
    let one = net.ethernet(1, &[]).await;
    let two = net.ethernet(2, &[]).await;
    assert_eq!(net.up(one, &asks(a, IP_HOST), 2).await, Ok(vec![0, 2]));
    assert_eq!(net.up(two, &asks(b, IP_HOST), 2).await, Ok(vec![0, 1]));
    assert_eq!(net.down(&asks(host, IP_A), 2).await, Ok(vec![1, 2]));
    assert_eq!(net.up(two, &asks(b, IP_A), 2).await, Ok(vec![0, 1]));
    assert_eq!(net.answered(), (0, 4));

    let update = |id: u8, more: &[u8]| {
        let body = [tlv(108, &[0, 0, 0, id]), tlv(11, more)].concat();
        [tlv(10, &body)]
    };
    // Toward the UE of session 1.
    assert_eq!(net.modifies(one, &update(2, &proxying(1))).await, ACCEPTED);
    net.lan_is_answered(&asks(host, IP_A), &answer(a, host))
        .await;
    net.is_answered(two, &asks(b, IP_A), &answer(a, b)).await;
    assert_eq!(net.up(one, &asks(a, IP_HOST), 2).await, Ok(vec![0, 2]));
    // From it. An update without the IE changes nothing about it.
    assert_eq!(net.modifies(one, &update(1, &proxying(1))).await, ACCEPTED);
    assert_eq!(
        net.modifies(one, &update(1, &tlv(42, &[CORE]))).await,
        ACCEPTED
    );
    net.is_answered(one, &asks(a, IP_HOST), &answer(host, a))
        .await;
    net.is_answered(one, &asks(a, IP_B), &answer(b, a)).await;
    // And off again, for both.
    for id in [1, 2] {
        assert_eq!(net.modifies(one, &update(id, &proxying(0))).await, ACCEPTED);
    }
    assert_eq!(net.up(one, &asks(a, IP_HOST), 2).await, Ok(vec![0, 2]));
    assert_eq!(net.down(&asks(host, IP_A), 2).await, Ok(vec![1, 2]));
    assert_eq!(net.answered(), (4, 7));
    net.end();
}

/// A Neighbour Discovery message (RFC 4861) between addresses fe80::<last>, with the link-layer
/// address of its sender: a solicitation (135) or an advertisement (136) with these flags.
fn nd(to: (Mac, [u8; 16]), kind: u8, flags: u8, from: (Mac, u8), target: u8) -> Vec<u8> {
    let head = [kind, 0, 0, 0, flags, 0, 0, 0];
    let option = [if kind == 135 { 1 } else { 2 }, 1];
    let mut icmp = [&head[..], &ip6(target), &option, &from.0].concat();
    let len = [0, icmp.len() as u8];
    let counted = [&ip6(from.1)[..], &to.1, &len, &[0, 58], &icmp].concat();
    let words = counted.chunks(2);
    let sum: u32 = words
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    let ethernet = [&to.0[..], &from.0, &[0x86, 0xdd]].concat();
    let header = [&[0x60, 0, 0, 0][..], &len, &[58, 255], &ip6(from.1), &to.1].concat();
    [ethernet, header, icmp].concat()
}

fn ip6(last: u8) -> [u8; 16] {
    let mut ip = [0; 16];
    (ip[0], ip[1], ip[15]) = (0xfe, 0x80, last);
    ip
}

fn solicits(sender: (Mac, u8), target: u8) -> Vec<u8> {
    let mut group = [0; 16];
    (group[0], group[1], group[11], group[12], group[15]) = (0xff, 2, 1, 0xff, target);
    let mac = [0x33, 0x33, 0xff, 0, 0, target];
    nd((mac, group), 135, 0, sender, target)
}

/// The answer to it: solicited, and nothing that overrides.
fn advertises(holder: (Mac, u8), to: (Mac, u8), router: bool) -> Vec<u8> {
    let flags = if router { 0xc0 } else { 0x40 };
    nd((to.0, ip6(to.1)), 136, flags, holder, holder.1)
}

/// The same for IPv6, with PDRs for the application ID of TS 29.244 §5.13.3: their FARs alone
/// have the IE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_upf_answers_neighbour_solicitations_3554() {
    let mut net = Net::new(Settings::default()).await;
    let (a, b, host) = ((A, 1), (B, 2), (HOST, 9));
    let plain = net.ethernet(2, &[]).await;
    let mut rules = net.rules(1, &uplink(&[]), &downlink(b"factory", &[]));
    rules.extend([
        far(3, FORW, CORE, &[tlv(22, b"factory"), proxying(2)].concat()),
        far(4, FORW, ACCESS, &[net.tunnel(1), proxying(2)].concat()),
    ]);
    let one = net.session(1, &rules).await;
    let id = tlv(24, b"ipv6-neighbour-solicitation");
    // PDRs 3 and 4 come before 1 and 2.
    let first = |id: u8, pdi: &[Vec<u8>]| {
        let mut rule = pdr(id, pdi);
        // The last octet of the precedence, after the headers and the PDR ID.
        rule[4 + 6 + 7] = 0;
        rule
    };
    let more = [
        first(3, &one.uplink(std::slice::from_ref(&id))),
        first(4, &downlink(b"factory", &[id])),
    ];
    assert_eq!(net.modifies(one, &more).await, ACCEPTED);

    assert_eq!(net.up(one, &solicits(a, 9), 2).await, Ok(vec![0, 2]));
    let reply = advertises(host, a, true);
    assert_eq!(net.down(&reply, 1).await, Ok(vec![1]));
    net.is_answered(one, &solicits(a, 9), &reply).await;
    // What the UE asked is no proof that it has its address: the first one goes to all.
    assert_eq!(net.down(&solicits(host, 1), 2).await, Ok(vec![1, 2]));
    let reply = advertises(a, host, false);
    assert_eq!(net.up(one, &reply, 1).await, Ok(vec![0]));
    net.lan_is_answered(&solicits(host, 1), &reply).await;
    // Another session asks for the UE; for the host it has no such FAR.
    net.is_answered(plain, &solicits(b, 1), &advertises(a, b, false))
        .await;
    assert_eq!(net.up(plain, &solicits(b, 9), 2).await, Ok(vec![0, 1]));
    assert_eq!(net.counts("nd_answers"), 3);

    // ARP requests take the other rules.
    assert_eq!(
        net.up(one, &asks((A, IP_A), IP_HOST), 2).await,
        Ok(vec![0, 2])
    );
    assert_eq!(
        net.down(&asks((HOST, IP_HOST), IP_A), 2).await,
        Ok(vec![1, 2])
    );
    assert_eq!(net.counts("arp_answers"), 0);
    // A FAR for ARP requests alone leaves a solicitation for a known device.
    let rules = net.proxied(3, true, true);
    let arp = net.session(3, &rules).await;
    let c = ([2, 0, 0, 0, 0, 0x33], 3);
    let heard = net.up(arp, &solicits(c, 9), 3).await;
    assert_eq!(heard, Ok(vec![0, 1, 2]));
    assert_eq!(net.counts("nd_answers"), 3);
    // An application that the UPF does not know.
    let unknown = pdr(5, &one.uplink(&[tlv(24, b"video")]));
    let refused = net.modifies(one, &[unknown]).await;
    assert_eq!(refused, (73, vec![0, 0, 5]));
    net.end();
}

/// An idle UE is not paged for a request that the UPF answers, and is for another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_ue_sleeps_on_3554() {
    let mut net = Net::new(Settings::default()).await;
    let (a, host) = ((A, IP_A), (HOST, IP_HOST));
    let mut rules = net.proxied(1, true, true);
    // As the SMF sets it up: the IE stays when the tunnel comes.
    rules[3] = far(2, BUFF, ACCESS, &proxying(1));
    let one = net.session(1, &rules).await;
    assert_eq!(net.up(one, &asks(a, IP_HOST), 1).await, Ok(vec![0]));
    net.lan_is_answered(&asks(host, IP_A), &answer(a, host))
        .await;
    assert_eq!(net.dp.dl_buffers.bytes(), 0);
    let to = tlv(11, &[tlv(42, &[ACCESS]), net.tunnel(1)].concat());
    let active = [tlv(108, &[0, 0, 0, 2]), tlv(44, &[FORW, 0]), to].concat();
    assert_eq!(net.modifies(one, &[tlv(10, &active)]).await, ACCEPTED);
    net.lan_is_answered(&asks(host, IP_A), &answer(a, host))
        .await;
    let idle = [tlv(108, &[0, 0, 0, 2]), tlv(44, &[BUFF, 0])].concat();
    assert_eq!(net.modifies(one, &[tlv(10, &idle)]).await, ACCEPTED);
    net.lan_is_answered(&asks(host, IP_A), &answer(a, host))
        .await;
    assert_eq!(net.dp.dl_buffers.bytes(), 0);
    net.lan.send(&asks(host, IP_B)).unwrap();
    for _ in 0..500 {
        if net.dp.dl_buffers.bytes() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(net.dp.dl_buffers.bytes() > 0, "it is paged");
    net.end();
}

/// A URR can also measure volume; and MACAR has no effect in an IP session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_urr_for_volume_and_addresses_3509() {
    let mut net = Net::new(Settings::default()).await;
    let period = [tlv(64, &[0, 0, 0, 1])];
    // VOLUM; then PERIO and MACAR.
    let both = [tlv(62, &[2]), tlv(37, &[0, 8, 0])];
    let mut rules = net.rules(1, &uplink(&[]), &downlink(b"factory", &[]));
    rules.push(urr(6, 5, &both));
    let one = net.session(1, &rules).await;
    assert_eq!(net.modifies(one, &[measured_by(1, 5)]).await, ACCEPTED);
    net.up(one, &frame(HOST, A), 1).await.unwrap();
    let detected = vec![(DETECTED, list(&[A]))];
    let report = (1, 5, vec![0, 0x40, 0], true, detected);
    assert_eq!(net.reported(one, 1).await, [report]);

    let ue = tlv(93, &[2, 10, 45, 0, 7]);
    let up = uplink(std::slice::from_ref(&ue));
    let mut rules = net.rules(2, &up, &[tlv(20, &[CORE]), ue]);
    let event = [tlv(62, &[4]), tlv(37, &[1, 8, 0])];
    rules.push(urr(6, 5, &[&event[..], &period].concat()));
    let two = net.session(2, &rules).await;
    assert_eq!(net.modifies(two, &[measured_by(1, 5)]).await, ACCEPTED);
    let report = (2, 5, vec![1, 0, 0], true, vec![]);
    assert_eq!(net.reported(two, 1).await, [report]);
    net.end();
}

/// The kernel answers an ARP request of a UE on a real TAP device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs NET_ADMIN and /dev/net/tun"]
async fn a_tap_device_is_the_data_network_3509() {
    let ip = |args: &[&str]| {
        let done = std::process::Command::new("ip")
            .args(args)
            .status()
            .unwrap();
        assert!(done.success(), "ip {args:?}");
    };
    // One that is there already is opened, and stays.
    ip(&["tuntap", "add", "dev", "eth3509", "mode", "tap"]);
    let tap = TunDevice::create_tap("eth3509").unwrap();
    ip(&["addr", "add", "192.0.2.1/24", "dev", "eth3509"]);
    let mut net = Net::with(Some((Settings::default(), tap)), pair().1).await;
    let one = net.ethernet(1, &[]).await;
    let request = |target: [u8; 4]| {
        let arp = [0, 1, 8, 0, 6, 4, 0, 1];
        let sender = [&A[..], &[192, 0, 2, 7]].concat();
        let arp = [&arp[..], &sender, &[0; 6], &target].concat();
        [&ALL[..], &A, &[8, 6], &arp].concat()
    };
    net.ue_sends(one, &request([192, 0, 2, 1])).await;
    let mut buf = [0; 2048];
    let answered = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = net.gnb.0.recv(&mut buf).await.unwrap();
            let frame = &buf[16.min(n)..n];
            // To A, ARP, an answer for 192.0.2.1.
            if buf[1] == 0xff && frame.starts_with(&A) && frame[12..14] == [8, 6] {
                assert_eq!((frame[21], &frame[28..32]), (2, &[192, 0, 2, 1][..]));
                break;
            }
        }
    });
    answered.await.expect("an answer");
    net.end();
    // A name that is a TUN device, or none that a device can have.
    ip(&["tuntap", "add", "dev", "tun3509", "mode", "tun"]);
    assert!(TunDevice::create_tap("tun3509").is_err());
    ip(&["link", "del", "tun3509"]);
}
