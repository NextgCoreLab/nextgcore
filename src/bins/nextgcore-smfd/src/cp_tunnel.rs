//! The user plane tunnel between this SMF and its UPFs (N4-u, TS 29.244 §5.3.1), over which a
//! UE's Router and Neighbor Solicitations come here and the answers go back (#2668,
//! TS 23.501 §5.8.2.2.3, [`crate::ndp`]).
//!
//! The socket takes a G-PDU only on a TEID that it gave out, from the UPF that has it. It
//! answers Echo Requests, and drops the rest without an answer. The TEIDs are random. How many
//! packets come is limited in the UPF: for each session 20 at once, then 10 in a second. Each
//! gets at most one answer.
//!
//! A UPF need not support the tunnel, has no feature bit for it, and may accept its rules and
//! then forward nothing. So the SMF tries it out ([`watch`]): a session of its own, whose one
//! rule sends what comes from the SMF back to it. Until a UPF has shown that, a session on it
//! has no IPv6.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::Notify;

use crate::n4_build::{self, pfcp_ie, FarParams, PdrParams, PfcpMessageBuilder, QerParams};
use crate::n4_release::Establishment;
use crate::ndp::{self, Advertised};
use crate::pfcp_path::{self, find_ie, pfcp_cause, PfcpClient};

/// Source and Destination Interface CP-function (TS 29.244 §8.2.2, §8.2.24).
pub const CP_FUNCTION: u8 = 3;
/// Outer Header Creation: GTP-U/UDP/IPv4.
pub const GTPU_IPV4: u16 = 0x0100;

const ECHO_REQUEST: u8 = 1;
const ECHO_RESPONSE: u8 = 2;
const G_PDU: u8 = 255;

/// The SMF-side SEID of the session that tries the UPF number n is this plus n: apart from
/// those of PDU sessions (bit 48) and of EPS ones (which count from 1). The same each time, so
/// what a killed SMF has left at a UPF is replaced by the next one.
const PROBE_SEID: u64 = 1 << 49;
/// How many packets a UPF may lose before the answer is no, and how long each is waited for.
const TRIES: u32 = 5;
const WAIT: Duration = Duration::from_secs(1);
/// How long a no holds before the UPF is asked again.
const AGAIN: Duration = Duration::from_secs(60);

/// MAX_INITIAL_RTR_ADVERTISEMENTS (RFC 4861 §10).
const FIRST_ADVERTISEMENTS: u32 = 3;

/// A session's tunnel, both ends. Kept with the session, also in the state file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ends {
    pub smf_teid: u32,
    pub upf_teid: u32,
    pub upf: Ipv4Addr,
}

#[derive(Debug)]
enum Use {
    /// Given out; the UPF has not told its end yet.
    Reserved,
    Session(Ends, Advertised),
    /// The value that has to come back, from where, and who waits for it.
    Probe([u8; 16], Ipv4Addr, Arc<Notify>),
}

/// What a UPF has shown in an association.
#[derive(Debug, Clone, Copy)]
struct Shown {
    generation: u64,
    works: bool,
    at: Instant,
}

pub struct CpTunnel {
    socket: UdpSocket,
    address: Ipv4Addr,
    /// The port of the UPFs, 2152 but in tests.
    upf_port: u16,
    teids: Mutex<HashMap<u32, Use>>,
    /// By [`PfcpClient::recovery_time_stamp_key`].
    upfs: Mutex<HashMap<String, Shown>>,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A TEID that was given out. It is free again when this is dropped, unless a session has it.
pub struct Teid {
    tunnel: Arc<CpTunnel>,
    pub teid: u32,
    kept: bool,
}

impl Teid {
    /// The UPF has the session: `upf_teid` at `upf` is its end.
    pub fn open(mut self, upf_teid: u32, upf: Ipv4Addr, router: Advertised) -> Ends {
        let ends = Ends {
            smf_teid: self.teid,
            upf_teid,
            upf,
        };
        self.kept = true;
        self.tunnel.restore(ends, router);
        ends
    }

    fn set(&self, to: Use) {
        locked(&self.tunnel.teids).insert(self.teid, to);
    }
}

impl Drop for Teid {
    fn drop(&mut self) {
        if !self.kept {
            self.tunnel.close(self.teid);
        }
    }
}

/// The TEID and the T-PDU of a G-PDU, or the sequence number of an Echo Request.
#[derive(Debug, PartialEq, Eq)]
enum Message<'a> {
    GPdu(u32, &'a [u8]),
    Echo(u16),
}

/// Read a GTP-U message (TS 29.281 §5.1, §5.2.1). `None` for another one, and one that is cut
/// off or has an extension header that this node has to understand and does not (§5.2.1:
/// bits 8 and 7 both set).
fn read(d: &[u8]) -> Option<Message<'_>> {
    let (head, rest) = d.split_at_checked(8)?;
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    // Version 1, GTP.
    if head[0] >> 4 != 3 || len > rest.len() {
        return None;
    }
    let mut body = &rest[..len];
    let mut sequence = 0;
    if head[0] & 7 != 0 {
        let (options, after) = body.split_at_checked(4)?;
        if head[0] & 2 != 0 {
            sequence = u16::from_be_bytes([options[0], options[1]]);
        }
        let mut next = if head[0] & 4 != 0 { options[3] } else { 0 };
        body = after;
        while next != 0 {
            // The PDU Session Container (0x85) says nothing that is of use here.
            if next & 0xc0 == 0xc0 {
                return None;
            }
            let len = 4 * usize::from(*body.first()?);
            let (extension, after) = body.split_at_checked(len)?;
            next = *extension.last()?;
            body = after;
        }
    }
    match head[1] {
        ECHO_REQUEST => Some(Message::Echo(sequence)),
        G_PDU => Some(Message::GPdu(
            u32::from_be_bytes(head[4..].try_into().ok()?),
            body,
        )),
        _ => None,
    }
}

fn g_pdu(teid: u32, packet: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30, G_PDU];
    out.extend((packet.len() as u16).to_be_bytes());
    out.extend(teid.to_be_bytes());
    out.extend(packet);
    out
}

/// A random time between two unsolicited advertisements: MIN_DELAY_BETWEEN_RAS to
/// MAX_INITIAL_RTR_ADVERT_INTERVAL (RFC 4861 §10).
pub fn advertisement_gap() -> Duration {
    let [a, b, ..] = random();
    Duration::from_millis(3_000 + u64::from(u16::from_be_bytes([a, b])) % 13_001)
}

fn random() -> [u8; 16] {
    *uuid::Uuid::new_v4().as_bytes()
}

impl CpTunnel {
    /// `address`: this SMF's, to which the UPFs send. `bind`: where the socket listens.
    pub async fn bind(bind: SocketAddr, address: Ipv4Addr) -> std::io::Result<Arc<Self>> {
        Self::bind_toward(bind, address, crate::gtp_path::GTPU_PORT).await
    }

    pub(crate) async fn bind_toward(
        bind: SocketAddr,
        address: Ipv4Addr,
        upf_port: u16,
    ) -> std::io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            socket: UdpSocket::bind(bind).await?,
            address,
            upf_port,
            teids: Default::default(),
            upfs: Default::default(),
        }))
    }

    /// Where a UPF's FAR sends to for `teid`.
    pub fn far(&self, far_id: u32, teid: u32) -> FarParams {
        FarParams {
            far_id,
            apply_action: n4_build::apply_action::FORW,
            destination_interface: Some(CP_FUNCTION),
            outer_header_creation: Some((GTPU_IPV4, teid, Some(self.address.octets()), None)),
            ..Default::default()
        }
    }

    pub fn reserve(self: &Arc<Self>) -> Teid {
        let mut teids = locked(&self.teids);
        let teid = std::iter::repeat_with(random)
            .map(|r| u32::from_be_bytes([r[0], r[1], r[2], r[3]]))
            .find(|t| *t != 0 && !teids.contains_key(t))
            .expect("an endless iterator");
        teids.insert(teid, Use::Reserved);
        Teid {
            tunnel: self.clone(),
            teid,
            kept: false,
        }
    }

    /// The tunnel of a session, or of a restored one.
    pub fn restore(&self, ends: Ends, router: Advertised) {
        locked(&self.teids).insert(ends.smf_teid, Use::Session(ends, router));
    }

    pub fn close(&self, smf_teid: u32) {
        locked(&self.teids).remove(&smf_teid);
    }

    /// The answer to one datagram, and where it goes.
    fn answer(&self, d: &[u8], from: SocketAddr) -> Option<(Vec<u8>, SocketAddr)> {
        let (teid, packet) = match read(d)? {
            Message::Echo(sequence) => {
                let [a, b] = sequence.to_be_bytes();
                // Recovery (§8.2): its value is 0 and says nothing.
                let answer = vec![0x32, ECHO_RESPONSE, 0, 6, 0, 0, 0, 0, a, b, 0, 0, 14, 0];
                return Some((answer, from));
            }
            Message::GPdu(teid, packet) => (teid, packet),
        };
        let teids = locked(&self.teids);
        match teids.get(&teid)? {
            Use::Session(ends, router) if from.ip() == IpAddr::V4(ends.upf) => {
                let answer = ndp::answer(packet, router)?;
                Some((g_pdu(ends.upf_teid, &answer), self.at(ends.upf)))
            }
            Use::Probe(value, upf, came) if from.ip() == IpAddr::V4(*upf) => {
                if packet.ends_with(value) {
                    came.notify_one();
                }
                None
            }
            _ => None,
        }
    }

    fn at(&self, upf: Ipv4Addr) -> SocketAddr {
        (upf, self.upf_port).into()
    }

    /// Answer what comes, until the task ends.
    pub async fn serve(self: Arc<Self>) {
        let mut buf = vec![0u8; 65535];
        loop {
            let (len, from) = match self.socket.recv_from(&mut buf).await {
                Ok(got) => got,
                Err(e) => {
                    log::warn!("N4-u socket: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let from = SocketAddr::new(from.ip().to_canonical(), from.port());
            if let Some((answer, to)) = self.answer(&buf[..len], from) {
                self.send(&answer, to).await;
            }
        }
    }

    async fn send(&self, d: &[u8], to: SocketAddr) {
        if let Err(e) = self.socket.send_to(d, to).await {
            log::warn!("N4-u: cannot send to {to}: {e}");
        }
    }

    /// Tell the UE its prefix without being asked. Call it when the session has a tunnel to
    /// its (R)AN node: the UPF drops what is sent to an idle UE.
    pub async fn advertise(&self, smf_teid: u32) {
        let packet = match locked(&self.teids).get(&smf_teid) {
            Some(Use::Session(ends, router)) => {
                let packet = ndp::router_advertisement(router);
                Some((g_pdu(ends.upf_teid, &packet), self.at(ends.upf)))
            }
            _ => None,
        };
        if let Some((packet, to)) = packet {
            self.send(&packet, to).await;
        }
    }

    /// The first advertisements of a session in EPS (#3542, RFC 4861 §6.2.4): nothing tells
    /// this SMF when the UE can be reached, so there are some, `gap` before each. A UE that asks
    /// is answered at any time.
    pub async fn advertise_first(&self, ends: Ends, gap: impl Fn() -> Duration) {
        for _ in 0..FIRST_ADVERTISEMENTS {
            tokio::time::sleep(gap()).await;
            let open = locked(&self.teids)
                .get(&ends.smf_teid)
                .is_some_and(|u| matches!(u, Use::Session(e, _) if *e == ends));
            if !open {
                return;
            }
            self.advertise(ends.smf_teid).await;
        }
    }

    /// Whether the UPF of `client` has shown, in the association it has now, that the tunnel
    /// works. `false` while that is not known.
    pub async fn works(&self, client: &PfcpClient) -> bool {
        let now = client.association().await;
        let key = client.recovery_time_stamp_key();
        let shown = locked(&self.upfs).get(&key).copied();
        now.associated && shown.is_some_and(|s| s.works && s.generation == now.generation)
    }

    #[cfg(test)]
    pub async fn works_for_test(&self, client: &PfcpClient, works: bool) {
        let shown = Shown {
            generation: client.association().await.generation,
            works,
            at: Instant::now(),
        };
        self.note(client.recovery_time_stamp_key(), shown);
    }

    #[cfg(test)]
    pub fn router_for_test(&self, ends: Ends) -> Advertised {
        match &locked(&self.teids)[&ends.smf_teid] {
            Use::Session(e, router) if *e == ends => router.clone(),
            other => panic!("{other:?}"),
        }
    }

    /// The tunnels of sessions, and the TEIDs given out.
    #[cfg(test)]
    pub fn open_for_test(&self) -> (Vec<Ends>, usize) {
        let teids = locked(&self.teids);
        let ends = |u: &Use| match u {
            Use::Session(ends, _) => Some(*ends),
            _ => None,
        };
        (teids.values().filter_map(ends).collect(), teids.len())
    }

    /// Note what a UPF has shown, with a line in the log when it is not what it was.
    fn note(&self, key: String, shown: Shown) {
        let before = locked(&self.upfs).insert(key.clone(), shown);
        if before.is_some_and(|b| b.works == shown.works) {
            return;
        }
        if shown.works {
            log::info!("UPF {key}: the tunnel to the SMF works; its sessions can have IPv6");
        } else {
            log::warn!(
                "UPF {key}: nothing comes back through its tunnel to the SMF (N4-u, UDP port \
                 {}); its sessions have IPv4 only. Is it an older release, or is the port closed?",
                crate::gtp_path::GTPU_PORT
            );
        }
    }

    /// The gauge, for `/metrics`.
    fn render(&self, out: &mut String) {
        use std::fmt::Write as _;
        let upfs = locked(&self.upfs);
        let _ = write!(
            out,
            "# HELP smf_upf_cp_tunnel_works Whether a UPF has shown that its tunnel to the SMF \
             works, which IPv6 sessions need\n\
             # TYPE smf_upf_cp_tunnel_works gauge\n"
        );
        let sorted: std::collections::BTreeMap<_, _> = upfs.iter().collect();
        for (upf, shown) in sorted {
            let works = u8::from(shown.works);
            let _ = writeln!(out, "smf_upf_cp_tunnel_works{{upf=\"{upf}\"}} {works}");
        }
    }

    /// Try the tunnel with the UPF of `client`, in a session of its own under `seid`, which is
    /// deleted again whatever comes of it.
    async fn probe(
        self: &Arc<Self>,
        client: &Arc<PfcpClient>,
        seid: u64,
        wait: Duration,
        stop: &impl Fn() -> bool,
    ) -> bool {
        // One that the UPF has not confirmed the end of goes first.
        crate::n4_release::retry(client).await;
        if crate::n4_release::is_recorded(seid) {
            return false;
        }
        let teid = self.reserve();
        let body = self.probe_rules(client, seid, teid.teid);
        let record = Establishment::begin_probe(client, seid, &body);
        let works = match record.send(&body).await {
            Ok((_, answer)) => match own_f_teid(&answer) {
                Some((upf_teid, upf)) => self.try_out(&teid, upf_teid, upf, wait, stop).await,
                None => false,
            },
            Err(e) => {
                log::debug!("UPF {}: no session to try the tunnel: {e}", client.peer());
                false
            }
        };
        record.end().await;
        works
    }

    /// PDR 1 for what comes from the SMF, on an F-TEID that the UPF chooses, and FAR 1 back.
    fn probe_rules(&self, client: &PfcpClient, seid: u64, teid: u32) -> Vec<u8> {
        let mut b = PfcpMessageBuilder::new();
        let mut node_id = bytes::BytesMut::new();
        client.node_id().encode(&mut node_id);
        b.add_node_id(&node_id);
        b.add_f_seid(seid, Some(client.node_ip()), None);
        let qer = QerParams {
            qer_id: 1,
            ..Default::default()
        };
        b.add_tlv(pfcp_ie::CREATE_QER, &n4_build::build_create_qer(&qer));
        let pdr = PdrParams {
            f_teid: Some(n4_build::CHOOSE_F_TEID),
            far_id: Some(1),
            qer_id: Some(1),
            ..from_smf(1)
        };
        b.add_tlv(pfcp_ie::CREATE_PDR, &n4_build::build_create_pdr(&pdr));
        let far = n4_build::build_create_far(&self.far(1, teid));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far);
        b.build().to_vec()
    }

    async fn try_out(
        &self,
        teid: &Teid,
        upf_teid: u32,
        upf: Ipv4Addr,
        wait: Duration,
        stop: &impl Fn() -> bool,
    ) -> bool {
        let value = random();
        let came = Arc::new(Notify::new());
        teid.set(Use::Probe(value, upf, came.clone()));
        // Private experimentation (RFC 4443 §2.1): no node answers it.
        let body = [&[200, 0, 0, 0][..], &value].concat();
        let packet = g_pdu(upf_teid, &ndp::packet(ndp::ROUTER, ndp::ROUTER, body));
        for _ in 0..TRIES {
            if stop() {
                return false;
            }
            self.send(&packet, self.at(upf)).await;
            if tokio::time::timeout(wait, came.notified()).await.is_ok() {
                return true;
            }
        }
        false
    }
}

/// The PDR for what the SMF sends into the tunnel, without its FAR.
pub fn from_smf(pdr_id: u16) -> PdrParams {
    PdrParams {
        pdr_id,
        precedence: n4_build::MATCH_ALL_PDR_PRECEDENCE,
        source_interface: CP_FUNCTION,
        outer_header_removal: Some(0),
        ..Default::default()
    }
}

/// The F-TEID of the one Created PDR of an accepted establishment.
fn own_f_teid(answer: &[u8]) -> Option<(u32, Ipv4Addr)> {
    if pfcp_path::parse_cause(answer) != Some(pfcp_cause::REQUEST_ACCEPTED) {
        return None;
    }
    f_teid_of(find_ie(answer, pfcp_ie::CREATED_PDR)?)
}

/// The IPv4 F-TEID of a Created PDR.
pub fn f_teid_of(created_pdr: &[u8]) -> Option<(u32, Ipv4Addr)> {
    let f_teid = find_ie(created_pdr, pfcp_ie::F_TEID)?;
    let has_v4 = f_teid.first()? & 1 != 0;
    let teid = u32::from_be_bytes(f_teid.get(1..5)?.try_into().ok()?);
    let ip: [u8; 4] = f_teid.get(5..9)?.try_into().ok()?;
    (has_v4 && teid != 0).then(|| (teid, ip.into()))
}

/// Try the tunnel in each association that the UPF number `n` has, until `stop`: at once, and
/// again now and then while it does not work.
pub async fn watch(
    tunnel: Arc<CpTunnel>,
    client: Arc<PfcpClient>,
    n: usize,
    stop: impl Fn() -> bool,
) {
    watch_every(tunnel, client, n, stop, WAIT, AGAIN).await
}

async fn watch_every(
    tunnel: Arc<CpTunnel>,
    client: Arc<PfcpClient>,
    n: usize,
    stop: impl Fn() -> bool,
    wait: Duration,
    again: Duration,
) {
    let mut last: Option<Shown> = None;
    while !stop() {
        let now = client.association().await;
        let known =
            |s: Shown| s.generation == now.generation && (s.works || s.at.elapsed() < again);
        if now.associated && !last.is_some_and(known) {
            let works = tunnel
                .probe(&client, PROBE_SEID + n as u64, wait, &stop)
                .await;
            if stop() {
                break;
            }
            let shown = Shown {
                generation: now.generation,
                works,
                at: Instant::now(),
            };
            tunnel.note(client.recovery_time_stamp_key(), shown);
            last = Some(shown);
        }
        tokio::time::sleep(wait.min(Duration::from_millis(250))).await;
    }
}

fn slot() -> &'static RwLock<Option<Arc<CpTunnel>>> {
    static TUNNEL: OnceLock<RwLock<Option<Arc<CpTunnel>>>> = OnceLock::new();
    TUNNEL.get_or_init(Default::default)
}

/// This SMF's tunnel; none unless a DNN has IPv6 sessions.
pub fn global() -> Option<Arc<CpTunnel>> {
    slot()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

pub fn set_global(tunnel: Option<Arc<CpTunnel>>) {
    *slot().write().unwrap_or_else(PoisonError::into_inner) = tunnel;
}

pub fn render(out: &mut String) {
    if let Some(tunnel) = global() {
        tunnel.render(out);
    }
}

#[cfg(test)]
#[path = "tests/cp_tunnel.rs"]
mod tests;
