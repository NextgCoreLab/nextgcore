//! The forwarding workers (#2766): the readers of the GTP-U sockets and of the TUN hand
//! each packet to one of N workers, so one CPU does not limit the user plane.
//!
//! The uplink packets of one tunnel, and the downlink packets of one session, all go to
//! the same worker and stay in order. The uplink and the downlink of a session, and its
//! other tunnels, can be on different workers: what they share in the session has its own
//! lock.
//!
//! A reader never waits for a worker. A full queue costs the packets of the tunnels on
//! that worker, and neither those of the others nor the GTP-U messages about paths.
//!
//! # Lock order
//!
//! A task that holds one of these takes only later ones:
//!
//! 1. the busy lock of a worker, which the worker holds while it handles a packet;
//! 2. a session's PDRs;
//! 3. the session indexes, those by TEID before those by UE address;
//! 4. the session's other rules and addresses: FARs before its downlink tunnel, QERs, URRs;
//! 5. in a QER the buckets, by QER ID and the GBR's before the MBR's; in a URR its meter;
//! 6. the downlink buffer, the monitors, the owed reports before the path table; the table of
//!    an Ethernet switch, which is held for one lookup.
//!
//! The PFCP side takes the busy locks one after the other (`DataPlane::settled`) and
//! holds none of the others then. The sessions and associations of the PFCP server come
//! before all of these; the packet path does not take them.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::data_plane::{
    DataPlane, DropReason, IP_VERSION_4, IP_VERSION_6, MAX_PACKET_SIZE, STATS_LOG_INTERVAL,
};
use crate::dl_buffer::PACKET_OVERHEAD;
use crate::ethernet::Switch;
use crate::gtp_path::gtpu_msg_type;

/// The most bytes that wait for one worker in one direction, with [`PACKET_OVERHEAD`] for
/// each packet: about 1200 packets of full size.
pub const QUEUE_BYTES: usize = 2 << 20;

/// The part of an uplink queue that G-PDUs do not take: an End Marker waits behind the
/// G-PDUs of its tunnel, and losing it costs the receiver its reordering (TS 23.501
/// §5.8.2.9.1).
const END_MARKER_BYTES: usize = 64 << 10;

/// How long a PFCP message waits, over all workers, for the packets they have
/// (`DataPlane::settled`), unless a test sets another limit.
pub(crate) const SETTLE_LIMIT: Duration = Duration::from_millis(100);

/// The way to one worker in one direction.
struct Queue<T> {
    packets: mpsc::UnboundedSender<T>,
    /// What waits, as [`QUEUE_BYTES`] counts it.
    bytes: Arc<AtomicUsize>,
}

impl<T> Queue<T> {
    fn new() -> (Self, mpsc::UnboundedReceiver<T>) {
        let (packets, receiver) = mpsc::unbounded_channel();
        let bytes = Arc::default();
        (Self { packets, bytes }, receiver)
    }

    /// Queue `packet` of `len` bytes, unless more than `limit` would wait then.
    fn push(&self, packet: T, len: usize, limit: usize) -> bool {
        let cost = len + PACKET_OVERHEAD;
        let room = self.bytes.fetch_add(cost, Ordering::Relaxed) + cost <= limit;
        // A worker that has ended takes nothing: `forward` ends with it.
        if !room || self.packets.send(packet).is_err() {
            self.bytes.fetch_sub(cost, Ordering::Relaxed);
        }
        room
    }
}

/// A packet of `len` bytes has left a queue.
fn taken(bytes: &AtomicUsize, len: usize) {
    bytes.fetch_sub(len + PACKET_OVERHEAD, Ordering::Relaxed);
}

/// The queues of one worker.
struct Queues {
    uplink: Queue<(Vec<u8>, SocketAddr)>,
    downlink: Queue<FromN6>,
}

/// What came from N6: an IP packet, or a frame for a network instance with Ethernet (#3509).
struct FromN6 {
    bytes: Vec<u8>,
    network: Option<Arc<Switch>>,
}

/// What the other tasks see of a running worker.
#[derive(Debug, Clone)]
pub(crate) struct Worker {
    /// Held while the worker handles a packet.
    busy: Arc<tokio::sync::Mutex<()>>,
    uplink_bytes: Arc<AtomicUsize>,
    downlink_bytes: Arc<AtomicUsize>,
}

/// The one of `n` workers for the packets with `key`.
fn worker_of(key: u64, n: usize) -> usize {
    // Fibonacci hashing: TEIDs and UE addresses are handed out in sequence.
    let hash = key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    hash as usize % n
}

/// The TEID of a G-PDU or an End Marker, and whether it is the latter. `None` for any
/// other datagram: a message about a path or a tunnel, or no GTP-U.
fn tunnel_packet(pkt: &[u8]) -> Option<(u32, bool)> {
    let end_marker = match *pkt.get(1)? {
        gtpu_msg_type::GPDU => false,
        gtpu_msg_type::END_MARKER => true,
        _ => return None,
    };
    let teid = pkt.get(4..8)?.try_into().ok()?;
    Some((u32::from_be_bytes(teid), end_marker))
}

impl DataPlane {
    /// What picks the worker of a downlink packet: its session, which can have both an IPv4
    /// address and an IPv6 prefix. A packet for no session goes to any worker: it is
    /// dropped there.
    pub(crate) fn downlink_key(&self, pkt: &[u8]) -> u64 {
        let session = match pkt.first().map(|b| b >> 4) {
            Some(IP_VERSION_4) => pkt.get(16..20).and_then(|ip| {
                let ip: [u8; 4] = ip.try_into().ok()?;
                self.sessions.find_by_destination(IpAddr::from(ip))
            }),
            Some(IP_VERSION_6) => pkt.get(24..40).and_then(|ip| {
                let ip: [u8; 16] = ip.try_into().ok()?;
                self.sessions.find_by_destination(IpAddr::from(ip))
            }),
            _ => None,
        };
        session.map_or(0, |s| s.upf_seid)
    }

    /// The bytes that wait for the workers, and the most that can: for `/metrics`.
    pub fn queued_bytes(&self) -> (usize, usize) {
        let running = self.running.read().unwrap();
        let queued = running
            .iter()
            .flat_map(|w| [&w.uplink_bytes, &w.downlink_bytes]);
        let queued = queued.map(|bytes| bytes.load(Ordering::Relaxed)).sum();
        (queued, running.len() * 2 * QUEUE_BYTES)
    }

    /// Forward between the GTP-U sockets and `tun_fd` until the shutdown is requested. An
    /// error when one of the tasks ends before (#3142).
    pub(crate) async fn forward(self: &Arc<Self>, tun_fd: RawFd) -> io::Result<()> {
        let gtpu = self.gtpu_socket.clone().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "GTP-U socket not initialized")
        })?;
        let tun = AsyncFd::with_interest(tun_fd, Interest::READABLE)?;

        // Dropped with this future, it stops the tasks.
        let mut tasks = JoinSet::new();
        let mut names = HashMap::new();
        let mut queues = Vec::new();
        let mut running = Vec::new();
        for _ in 0..self.workers.max(1) {
            let (uplink, ul_rx) = Queue::new();
            let (downlink, dl_rx) = Queue::new();
            let worker = Worker {
                busy: Arc::default(),
                uplink_bytes: uplink.bytes.clone(),
                downlink_bytes: downlink.bytes.clone(),
            };
            running.push(worker.clone());
            queues.push(Queues { uplink, downlink });
            let work = self
                .clone()
                .work(worker, ul_rx, dl_rx, tun_fd, gtpu.clone());
            names.insert(tasks.spawn(work).id(), "forwarding worker");
        }
        log::info!(
            "Forwarding with {} worker(s): {}",
            queues.len(),
            self.workers_from
        );
        *self.running.write().unwrap() = running;

        let queues: Arc<[Queues]> = queues.into();
        for (socket, name) in [
            (Some(gtpu), "GTP-U receive"),
            // #918: the IPv6 GTP-U socket feeds the same queues.
            (self.gtpu_socket6.clone(), "IPv6 GTP-U receive"),
        ] {
            if let Some(socket) = socket {
                let read = self.clone().read_gtpu(socket, queues.clone(), tun_fd);
                names.insert(tasks.spawn(read).id(), name);
            }
        }
        // #3509: and so does the TAP device of each network instance with Ethernet.
        for switch in self.switches() {
            let tap = AsyncFd::with_interest(switch.fd(), Interest::READABLE)?;
            let read = self
                .clone()
                .read_n6(tap, queues.clone(), Some(switch.clone()));
            names.insert(tasks.spawn(read).id(), "TAP read");
        }
        let read = self.clone().read_n6(tun, queues, None);
        names.insert(tasks.spawn(read).id(), "TUN read");

        // #581: ONE interval, created outside the loop: one armed anew on every pass is
        // never over while other events arrive.
        let mut stats_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + STATS_LOG_INTERVAL,
            STATS_LOG_INTERVAL,
        );
        stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // An idle UPF receives nothing that would show it a requested shutdown.
        let mut shutdown_check = tokio::time::interval(std::time::Duration::from_secs(1));

        let ended = loop {
            if self.shutdown.load(Ordering::Relaxed) {
                break None;
            }
            tokio::select! {
                Some(ended) = tasks.join_next_with_id() => break Some(ended),
                _ = shutdown_check.tick() => {}
                _ = stats_tick.tick() => {
                    log::info!("Data plane stats: {}", self.stats.summary());
                }
            }
        };

        // Nothing uses `tun_fd` once this returns.
        tasks.shutdown().await;
        self.running.write().unwrap().clear();
        self.dl_buffers.clear_uplink();

        match ended {
            // #3142: a task that ends while the UPF runs ends the forwarding, or a part
            // of it.
            Some(ended) if !self.shutdown.load(Ordering::Relaxed) => {
                let (id, why) = match ended {
                    Ok((id, ())) => (id, "it returned".to_string()),
                    Err(e) => (e.id(), e.to_string()),
                };
                let task = names.get(&id).copied().unwrap_or("forwarding");
                Err(io::Error::other(format!("the {task} task ended: {why}")))
            }
            _ => Ok(()),
        }
    }

    /// Wait until each worker is done with the packet it has now, so that no packet goes
    /// by the rules, or to the session, a worker found before the call. Without it a G-PDU
    /// could follow the End Marker of its tunnel (TS 23.501 §5.8.2.9.1), or be missing in
    /// the final usage report of its session.
    ///
    /// The caller holds no lock of the packet path. A worker keeps its lock while it waits
    /// for room in a socket's send buffer. The PFCP side does not wait longer than
    /// `settle_limit` for that, and goes on without the guarantee.
    pub(crate) async fn settled(&self) {
        let running = self.running.read().unwrap().clone();
        let all = async {
            for worker in running {
                drop(worker.busy.lock().await);
            }
        };
        if tokio::time::timeout(self.settle_limit, all).await.is_err() {
            log::warn!(
                "A forwarding worker has not finished a packet in {:?}: it may still go by \
                 the rules before this PFCP message",
                self.settle_limit
            );
        }
    }

    /// One worker: it handles the packets of its queues one at a time.
    async fn work(
        self: Arc<Self>,
        worker: Worker,
        mut uplink: mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
        mut downlink: mpsc::UnboundedReceiver<FromN6>,
        tun_fd: RawFd,
        gtpu: Arc<UdpSocket>,
    ) {
        loop {
            tokio::select! {
                Some((pkt, from)) = uplink.recv() => {
                    taken(&worker.uplink_bytes, pkt.len());
                    let _busy = worker.busy.lock().await;
                    self.handle_uplink_packet(&pkt, from, tun_fd).await;
                }
                Some(FromN6 { bytes, network }) = downlink.recv() => {
                    taken(&worker.downlink_bytes, bytes.len());
                    let _busy = worker.busy.lock().await;
                    match network {
                        None => self.handle_downlink_packet(&bytes, &gtpu).await,
                        Some(switch) => self.handle_downlink_frame(&switch, &bytes, &gtpu).await,
                    }
                }
                // The readers are gone.
                else => break,
            }
        }
    }

    /// Read a GTP-U socket. G-PDUs and End Markers go to the worker of their tunnel. The
    /// messages about paths and tunnels (Echo, Error Indication) are handled here: behind
    /// or lost among the G-PDUs of a busy worker, they would make a good path look failed.
    async fn read_gtpu(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
        workers: Arc<[Queues]>,
        tun_fd: RawFd,
    ) {
        let mut buf = vec![0u8; MAX_PACKET_SIZE];
        log::info!("GTP-U receive task started on {:?}", socket.local_addr());
        while !self.shutdown.load(Ordering::Relaxed) {
            let (pkt, from) = match socket.recv_from(&mut buf).await {
                Ok((len, from)) => (&buf[..len], from),
                Err(e) => {
                    if e.kind() != io::ErrorKind::WouldBlock {
                        log::error!("GTP-U recv error: {e}");
                    }
                    continue;
                }
            };
            if pkt.is_empty() {
                continue;
            }
            let Some((teid, end_marker)) = tunnel_packet(pkt) else {
                self.handle_uplink_packet(pkt, from, tun_fd).await;
                continue;
            };
            let queue = &workers[worker_of(teid.into(), workers.len())].uplink;
            if !queue.push((pkt.to_vec(), from), pkt.len(), uplink_limit(end_marker)) {
                self.stats.record_drop(DropReason::QueueFull, || {
                    format!("UL TEID 0x{teid:x} from {from}: its worker is behind")
                });
            }
        }
    }

    /// Read the TUN, or the TAP device of `network`: each packet goes to the worker of its
    /// session. It waits until the device has a packet: a sleep between two polls added about
    /// 1 ms to a downlink packet and woke an idle UPF all the time.
    async fn read_n6(
        self: Arc<Self>,
        tun: AsyncFd<RawFd>,
        workers: Arc<[Queues]>,
        network: Option<Arc<Switch>>,
    ) {
        let mut buf = vec![0u8; MAX_PACKET_SIZE];
        while !self.shutdown.load(Ordering::Relaxed) {
            // A socket's `recv_from` lets other tasks run after some packets; `readable`
            // does not. A worker woken from here waits for this thread: with a TUN that
            // always has a packet it would never run.
            tokio::task::consume_budget().await;
            let mut ready = match tun.readable().await {
                Ok(ready) => ready,
                // The runtime is shutting down.
                Err(e) => {
                    log::error!("N6 wait error: {e}");
                    break;
                }
            };
            let read = ready.try_io(|tun| {
                // SAFETY: `buf` is writable for the length given.
                let n = unsafe { libc::read(*tun.get_ref(), buf.as_mut_ptr().cast(), buf.len()) };
                usize::try_from(n).map_err(|_| io::Error::last_os_error())
            });
            match read {
                // Read empty: wait for the next packet.
                Err(_) => {}
                Ok(Ok(0)) => ready.clear_ready(),
                Ok(Ok(n)) => {
                    let pkt = &buf[..n];
                    let key = match &network {
                        None => self.downlink_key(pkt),
                        Some(switch) => switch.worker_key(pkt),
                    };
                    let queue = &workers[worker_of(key, workers.len())].downlink;
                    let packet = FromN6 {
                        bytes: pkt.to_vec(),
                        network: network.clone(),
                    };
                    if !queue.push(packet, n, QUEUE_BYTES) {
                        self.stats.record_drop(DropReason::QueueFull, || {
                            format!("DL {n}B from N6: its worker is behind")
                        });
                    }
                }
                Ok(Err(e)) => {
                    log::error!("N6 read error: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// The most bytes that wait in an uplink queue once an End Marker, or a G-PDU, is in it.
fn uplink_limit(end_marker: bool) -> usize {
    QUEUE_BYTES - if end_marker { 0 } else { END_MARKER_BYTES }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_plane::{build_gtpu_echo_request, build_gtpu_end_marker, encapsulate_dl_gpdu};
    use std::net::Ipv4Addr;
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    /// An IPv4 packet with the number `n` as its payload.
    fn packet(src: Ipv4Addr, dst: Ipv4Addr, n: u32) -> Vec<u8> {
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x45;
        pkt[3] = 64;
        pkt[8] = 64;
        pkt[9] = 253; // for experiments (RFC 3692)
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..24].copy_from_slice(&n.to_be_bytes());
        pkt
    }

    fn number(ip: &[u8]) -> u32 {
        u32::from_be_bytes(ip[20..24].try_into().unwrap())
    }

    const DN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    fn ue(i: u32) -> Ipv4Addr {
        Ipv4Addr::from(0x0A2D_0002 + i)
    }

    /// A running data plane with a session for each of `ues` UEs: UE `i` has the address
    /// `ue(i)`, the uplink TEID `100 + i` and the downlink TEID `200 + i`.
    struct Rig {
        dp: Arc<DataPlane>,
        run: tokio::task::JoinHandle<io::Result<()>>,
        gnb: UdpSocket,
        upf: SocketAddr,
        n6: UdpSocket,
        _tun: std::net::UdpSocket,
    }

    async fn rig(workers: usize, ues: u32) -> Rig {
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.bind_gtpu("127.0.0.1:0".parse().unwrap()).await.unwrap();
        dp.workers = workers;
        // A worker can lose its CPU for longer than the 100 ms on a loaded machine, and
        // the guarantee with it.
        dp.settle_limit = Duration::from_secs(5);
        let upf = dp.gtpu_socket.as_ref().unwrap().local_addr().unwrap();
        let gnb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = gnb.local_addr().unwrap();
        for i in 0..ues {
            dp.add_session_from_pfcp(i.into(), 1, ue(i), 100 + i, 200 + i, to, None, Some(1));
            let session = dp.sessions.find_by_seid(i.into()).unwrap();
            // The session's tunnel, which has the port of `gnb`.
            for far in session.fars.write().unwrap().values_mut() {
                far.ohc_addr = None;
            }
        }
        // The TUN: a socket that only the data plane registers with the runtime. Linux
        // refuses an fd that is registered twice (EEXIST). Not a pair of Unix sockets: in
        // a container ten datagrams fill one.
        let [tun, n6] = [(); 2].map(|()| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        tun.connect(n6.local_addr().unwrap()).unwrap();
        n6.connect(tun.local_addr().unwrap()).unwrap();
        for socket in [&tun, &n6] {
            socket.set_nonblocking(true).unwrap();
        }
        let gtpu = dp.gtpu_socket.as_ref().unwrap();
        for fd in [tun.as_raw_fd(), n6.as_raw_fd(), gtpu.as_raw_fd()] {
            for option in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                let size: libc::c_int = 1 << 20;
                // SAFETY: `size` is an int, as the option asks for.
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        option,
                        (&raw const size).cast(),
                        std::mem::size_of_val(&size) as libc::socklen_t,
                    )
                };
                assert_eq!(rc, 0);
            }
        }
        let n6 = UdpSocket::from_std(n6).unwrap();
        let dp = Arc::new(dp);
        let (running, fd) = (dp.clone(), tun.as_raw_fd());
        let run = tokio::spawn(async move { running.run_on(fd).await });
        while dp.running.read().unwrap().is_empty() {
            assert!(!run.is_finished(), "the data plane ended at its start");
            tokio::task::yield_now().await;
        }
        Rig {
            dp,
            run,
            gnb,
            upf,
            n6,
            _tun: tun,
        }
    }

    impl Rig {
        async fn uplink(&self, i: u32, n: u32) {
            let gpdu = encapsulate_dl_gpdu(&packet(ue(i), DN, n), 100 + i, None);
            self.gnb.send_to(&gpdu, self.upf).await.unwrap();
        }
        fn queue_full(&self) -> u64 {
            self.dp.stats.drops(DropReason::QueueFull)
        }
        async fn stop(self) {
            self.dp.shutdown.store(true, Ordering::SeqCst);
            within(self.run).await.unwrap().unwrap();
        }
    }

    async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), f)
            .await
            .expect("in time")
    }

    /// **#2766**: G-PDUs and End Markers go by their TEID, messages about paths to no
    /// worker; the packets to one UE have one key, and many UEs use all workers.
    #[test]
    fn a_tunnel_and_a_ue_have_one_worker_2766() {
        let gpdu = encapsulate_dl_gpdu(&packet(ue(0), DN, 0), 0x0102_0304, Some(9));
        assert_eq!(tunnel_packet(&gpdu), Some((0x0102_0304, false)));
        assert_eq!(tunnel_packet(&build_gtpu_end_marker(7)), Some((7, true)));
        assert_eq!(tunnel_packet(&build_gtpu_echo_request(1)), None);
        for short in [&[][..], &[0x30], &[0x30, 255, 0, 0, 1, 2, 3]] {
            assert_eq!(tunnel_packet(short), None);
        }

        let mut load = [0; 4];
        for teid in 1..=1000 {
            load[worker_of(teid, 4)] += 1;
        }
        assert!(load.iter().all(|n| (200..300).contains(n)), "{load:?}");
    }

    /// **#3626**. The uplink packets that wait for a quota leave in their order when it comes. Those
    /// that still wait when the forwarding ends are discarded: the TUN is no longer theirs.
    #[tokio::test]
    async fn uplink_packets_wait_for_a_quota_and_for_no_tun_3626() {
        use crate::data_plane::{DataPlaneFar, DataPlaneUrr, FAR_ACTION_BUFF};
        let rig = rig(2, 1).await;
        let session = rig.dp.sessions.find_by_seid(0).unwrap();
        let urr = Arc::new(DataPlaneUrr::new(1));
        urr.set_quotas(Some(0), None, None, None);
        urr.set_quota_action(Some(20), None);
        session.urrs.write().unwrap().insert(1, urr.clone());
        {
            let mut fars = session.fars.write().unwrap();
            let far = DataPlaneFar {
                far_id: 20,
                apply_action: FAR_ACTION_BUFF,
                ..fars[&1].clone()
            };
            fars.insert(20, far);
        }
        for pdr in session.pdrs.write().unwrap().iter_mut() {
            pdr.urr_ids = vec![1];
        }
        let buffered = |n: usize| {
            let dp = rig.dp.clone();
            within(async move {
                while dp.dl_buffers.len(0) != n {
                    tokio::task::yield_now().await;
                }
            })
        };
        for n in 0..5 {
            rig.uplink(0, n).await;
        }
        buffered(5).await;
        urr.update_quotas(Some(10_000), None, None, None);
        rig.dp.flush_buffered_ul(0).await;
        for n in 0..5 {
            let mut buf = [0; 2048];
            let len = within(rig.n6.recv(&mut buf)).await.unwrap();
            assert_eq!(number(&buf[..len]), n);
        }
        assert_eq!(urr.usage().ul_bytes, 5 * 64);

        urr.update_quotas(Some(0), None, None, None);
        rig.uplink(0, 5).await;
        buffered(1).await;
        let dp = rig.dp.clone();
        rig.stop().await;
        assert_eq!(dp.dl_buffers.len(0), 0);
    }

    /// **#2766**. With several workers the packets of each UE arrive in order, in both
    /// directions at once; so do those with one, and a requested shutdown ends the task.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_packets_of_a_ue_stay_in_order_2766() {
        const UES: u32 = 16;
        const ROUNDS: u32 = 100;
        for workers in [1, 4] {
            let rig = rig(workers, UES).await;
            // Fewer packets on the way than the smallest socket buffer has room for.
            let credit = tokio::sync::Semaphore::new(64);
            let send = async {
                for n in 0..ROUNDS {
                    for i in 0..UES {
                        credit.acquire_many(2).await.unwrap().forget();
                        rig.uplink(i, n).await;
                        rig.n6.send(&packet(DN, ue(i), n)).await.unwrap();
                    }
                }
            };
            let uplink = async {
                let mut next = [0; UES as usize];
                let mut buf = [0; 2048];
                for _ in 0..UES * ROUNDS {
                    let len = rig.n6.recv(&mut buf).await.unwrap();
                    credit.add_permits(1);
                    assert_eq!(len, 64);
                    let i = u32::from_be_bytes(buf[12..16].try_into().unwrap()) - 0x0A2D_0002;
                    assert_eq!(number(&buf), next[i as usize], "uplink of UE {i}");
                    next[i as usize] += 1;
                }
            };
            let downlink = async {
                let mut next = [0; UES as usize];
                let mut buf = [0; 2048];
                for _ in 0..UES * ROUNDS {
                    let len = rig.gnb.recv(&mut buf).await.unwrap();
                    credit.add_permits(1);
                    let i = u32::from_be_bytes(buf[4..8].try_into().unwrap()) - 200;
                    assert_eq!(number(&buf[len - 64..]), next[i as usize], "to UE {i}");
                    next[i as usize] += 1;
                }
            };
            within(async { tokio::join!(send, uplink, downlink) }).await;
            assert_eq!(rig.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
            rig.stop().await;
        }
    }

    /// **#2766**. While one worker is behind and its queue is full, the G-PDUs for it are
    /// dropped and counted. An End Marker still finds room, an Echo Request is answered,
    /// and another worker forwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_worker_that_is_behind_holds_up_nothing_else_2766() {
        let rig = rig(2, 16).await;
        let of = |i: u32| worker_of((100 + i).into(), 2);
        let other = (1..16).find(|i| of(*i) != of(0)).unwrap();
        let behind = rig.dp.running.read().unwrap()[of(0)].busy.clone();
        let held = behind.lock().await;

        within(async {
            for n in 0.. {
                rig.uplink(0, n).await;
                if n % 32 == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                if rig.queue_full() > 0 {
                    break;
                }
            }
        })
        .await;

        // The reader takes these in this order, after all G-PDUs sent above.
        let end_marker = build_gtpu_end_marker(100);
        rig.gnb.send_to(&end_marker, rig.upf).await.unwrap();
        let echo = build_gtpu_echo_request(5);
        rig.gnb.send_to(&echo, rig.upf).await.unwrap();
        let mut buf = [0; 2048];
        within(rig.gnb.recv(&mut buf)).await.unwrap();
        assert_eq!(buf[1], gtpu_msg_type::ECHO_RESPONSE);

        rig.uplink(other, 7).await;
        within(rig.n6.recv(&mut buf)).await.unwrap();
        assert_eq!(number(&buf), 7);

        let (queued, limit) = rig.dp.queued_bytes();
        assert_eq!(limit, 2 * 2 * QUEUE_BYTES);
        assert!((QUEUE_BYTES - END_MARKER_BYTES - 1000..QUEUE_BYTES).contains(&queued));

        let full = rig.queue_full();
        rig.uplink(0, 0).await;
        within(async {
            while rig.queue_full() == full {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert_eq!(
            rig.queue_full(),
            full + 1,
            "of all, only G-PDUs are dropped"
        );
        drop(held);
        rig.stop().await;
    }

    /// **#2766**. A queue is limited in bytes, small packets and large ones, and keeps room
    /// for End Markers. What leaves it makes room again.
    #[test]
    fn a_queue_is_limited_in_bytes_2766() {
        for len in [40, 1400, 60_000] {
            let (queue, mut packets) = Queue::new();
            let limit = uplink_limit(false);
            let count = std::iter::from_fn(|| queue.push(len, len, limit).then_some(())).count();
            assert_eq!(count, limit / (len + PACKET_OVERHEAD));
            assert!(queue.bytes.load(Ordering::Relaxed) <= QUEUE_BYTES);
            assert!(queue.push(8, 8, uplink_limit(true)), "an End Marker");

            taken(&queue.bytes, packets.try_recv().unwrap());
            assert!(queue.push(len, len, limit) || len < 1400);
            drop(packets);
            let before = queue.bytes.load(Ordering::Relaxed);
            queue.push(8, 8, QUEUE_BYTES);
            assert_eq!(
                queue.bytes.load(Ordering::Relaxed),
                before,
                "no one takes it"
            );
        }
    }

    /// **#2766**. The IPv4 and the IPv6 packets of a session have one worker.
    #[tokio::test]
    async fn both_addresses_of_a_session_have_one_worker_2766() {
        let rig = rig(4, 3).await;
        let session = rig.dp.sessions.find_by_seid(2).unwrap();
        let prefix = crate::data_plane::UeIpv6Prefix::new("2001:db8::".parse().unwrap(), 64);
        assert!(rig.dp.sessions.rebind_ue_ipv6(&session, prefix));
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[24..40].copy_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(rig.dp.downlink_key(&v6), 2);
        assert_eq!(rig.dp.downlink_key(&packet(DN, ue(2), 0)), 2);
        for other in [&v6[..39], &packet(DN, DN, 0), &[]] {
            assert_eq!(rig.dp.downlink_key(other), 0);
        }
        rig.stop().await;
    }

    /// **#2766**. Sessions change all the time while packets go both ways: a FAR buffers
    /// and forwards again, on a new tunnel each time. No packet follows the End Marker of
    /// its tunnel, none arrives twice, and each is counted in the URR once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn changes_under_traffic_neither_reorder_nor_recount_2766() {
        const UES: u32 = 4;
        const PACKETS: u32 = 3000;
        const CHANGES: u32 = 150;
        let rig = rig(4, UES).await;
        for i in 0..UES {
            let session = rig.dp.sessions.find_by_seid(i.into()).unwrap();
            let urr = Arc::new(crate::data_plane::DataPlaneUrr::new(1));
            session.urrs.write().unwrap().insert(1, urr);
            for pdr in session.pdrs.write().unwrap().iter_mut() {
                pdr.urr_ids = vec![1];
            }
        }
        // A FAR that forwards goes to the TEID; without one it buffers.
        let change = |i: u32, teid: Option<u32>| {
            let far = crate::n4_build::ParsedUpdateFar {
                far_id: 2,
                apply_action: Some(match teid {
                    Some(_) => crate::data_plane::FAR_ACTION_FORW,
                    None => crate::data_plane::FAR_ACTION_BUFF,
                }),
                outer_header_creation: teid.map(|teid| {
                    Some(crate::n4_build::ParsedOuterHeaderCreation {
                        teid,
                        ..Default::default()
                    })
                }),
                send_end_marker: teid.is_some(),
                ..Default::default()
            };
            crate::pfcp_path::PfcpSessionEvent::SessionModified {
                upf_seid: i.into(),
                dl_teid: None,
                gnb_addr: None,
                removed_pdr_ids: Vec::new(),
                removed_far_ids: Vec::new(),
                removed_qer_ids: Vec::new(),
                removed_urr_ids: Vec::new(),
                created_pdrs: Vec::new(),
                created_fars: Vec::new(),
                created_qers: Vec::new(),
                created_urrs: Vec::new(),
                updated_pdrs: Vec::new(),
                updated_fars: vec![far],
                updated_qers: Vec::new(),
                updated_urrs: Vec::new(),
                removed_bar_ids: Vec::new(),
                updated_bars: Vec::new(),
                drop_buffered: false,
                refiltered_pdrs: Vec::new(),
            }
        };
        let apply =
            |i, teid| crate::session_apply::handle_pfcp_session_event(&rig.dp, change(i, teid));

        // Fewer packets on the way than any buffer has room for.
        let credit = tokio::sync::Semaphore::new(64);
        let send = async {
            for n in 0..PACKETS {
                credit.acquire_many(2).await.unwrap().forget();
                rig.uplink(n % UES, n).await;
                let down = packet(DN, ue(n % UES), n);
                rig.n6.send(&down).await.unwrap();
            }
        };
        let mut reported = 0;
        let changes = async {
            for n in 1..=CHANGES {
                for i in 0..UES {
                    apply(i, None).await;
                    tokio::time::sleep(Duration::from_micros(200)).await;
                    apply(i, Some(1000 * n + i)).await;
                    let reports = rig.dp.take_urr_reports(i.into(), None);
                    reported += reports.iter().map(|r| r.total_bytes).sum::<u64>();
                }
            }
        };
        let uplink = async {
            let mut buf = [0; 2048];
            for _ in 0..PACKETS {
                rig.n6.recv(&mut buf).await.unwrap();
                credit.add_permits(1);
            }
        };
        let downlink = async {
            let mut buf = [0; 2048];
            let (mut seen, mut left) = (HashMap::new(), std::collections::HashSet::new());
            while seen.len() < PACKETS as usize || left.len() < (UES * CHANGES) as usize {
                let len = rig.gnb.recv(&mut buf).await.unwrap();
                let teid = u32::from_be_bytes(buf[4..8].try_into().unwrap());
                if buf[1] == gtpu_msg_type::END_MARKER {
                    assert!(left.insert(teid), "one End Marker for a tunnel");
                    continue;
                }
                credit.add_permits(1);
                let n = number(&buf[len - 64..]);
                assert!(!left.contains(&teid), "packet {n} after the End Marker");
                assert_eq!(seen.insert(n, teid), None, "packet {n} twice");
            }
        };
        within(async { tokio::join!(send, changes, uplink, downlink) }).await;
        for i in 0..UES {
            let reports = rig.dp.take_urr_reports(i.into(), None);
            reported += reports.iter().map(|r| r.total_bytes).sum::<u64>();
        }
        assert_eq!(reported, u64::from(2 * PACKETS * 64));
        assert_eq!(rig.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
        rig.stop().await;
    }

    /// **#2766**. A session is removed, also with all those of a CP function that is gone,
    /// only when no worker has a packet of it any more, so its final usage report misses
    /// none. A worker that is stuck does not stop the PFCP side.
    #[tokio::test]
    async fn an_event_waits_for_the_packets_in_flight_2766() {
        use crate::pfcp_path::PfcpSessionEvent;
        let rig = rig(4, 3).await;
        let busy = rig.dp.running.read().unwrap()[2].busy.clone();
        let peer = rig.upf;
        for event in [
            PfcpSessionEvent::SessionDeleted {
                upf_seid: 0,
                ue_ipv4: None,
            },
            PfcpSessionEvent::PeerFailure {
                peer,
                upf_seids: vec![1],
            },
        ] {
            let held = busy.lock().await;
            let dp = rig.dp.clone();
            let before = dp.sessions.session_count();
            let apply = crate::session_apply::handle_pfcp_session_event(&dp, event);
            tokio::pin!(apply);
            let early = tokio::time::timeout(SETTLE_LIMIT / 4, &mut apply).await;
            assert!(early.is_err(), "a worker still has a packet");
            assert_eq!(dp.sessions.session_count(), before - 1);
            drop(held);
            within(&mut apply).await;
        }
        rig.stop().await;

        let dp = DataPlane::new(Arc::default());
        let worker = Worker {
            busy: Arc::default(),
            uplink_bytes: Arc::default(),
            downlink_bytes: Arc::default(),
        };
        let busy = worker.busy.clone();
        dp.running.write().unwrap().push(worker);
        let _held = busy.lock().await;
        let start = Instant::now();
        within(dp.settled()).await;
        assert!(start.elapsed() >= SETTLE_LIMIT);
    }

    /// **#2766**, #3142: a worker that ends ends the data plane task with an error.
    #[tokio::test]
    async fn an_ended_worker_is_told_2766() {
        let rig = rig(2, 1).await;
        let dp = rig.dp.clone();
        let _ = std::thread::spawn(move || {
            let _guard = dp.local_gtpu_addr.write().unwrap();
            panic!("poisons the lock (expected by the test)");
        })
        .join();
        // A G-PDU on an unknown TEID: its Error Indication needs the address.
        rig.uplink(5, 0).await;
        let e = within(rig.run).await.unwrap().unwrap_err().to_string();
        assert!(e.starts_with("the forwarding worker task ended: "), "{e}");
    }

    /// **#2766**. A reader that always finds a packet lets the workers run. On one thread
    /// it otherwise reads all there is before they do.
    #[tokio::test]
    async fn a_reader_with_many_packets_lets_the_workers_run_2766() {
        const PACKETS: u32 = 300;
        let rig = rig(1, 1).await;
        for uplink in [false, true] {
            for n in 0..PACKETS {
                if uplink {
                    let gpdu = encapsulate_dl_gpdu(&packet(ue(0), DN, n), 100, None);
                    rig.gnb.try_send_to(&gpdu, rig.upf).unwrap();
                } else {
                    rig.n6.try_send(&packet(DN, ue(0), n)).unwrap();
                }
            }
            let stats = &rig.dp.stats;
            let handled = if uplink {
                &stats.ul_packets
            } else {
                &stats.dl_packets
            };
            let read = async {
                loop {
                    tokio::task::yield_now().await;
                    let len = 64 + if uplink { 8 } else { 0 };
                    let queued = rig.dp.queued_bytes().0 / (len + PACKET_OVERHEAD);
                    let read = queued as u64 + handled.load(Ordering::Relaxed);
                    if read > 0 {
                        break read;
                    }
                }
            };
            let read = within(read).await;
            // One can be in the worker's hands and is not in the sum.
            assert!(
                read < u64::from(PACKETS / 2),
                "{read} packets read in one go"
            );
            let all = async {
                while handled.load(Ordering::Relaxed) < PACKETS.into() {
                    tokio::task::yield_now().await;
                }
            };
            within(all).await;
        }
        rig.stop().await;
    }

    /// **#2766**. Packets per second with one worker and with four. Not a check: run it
    /// with `--ignored --nocapture`, on an idle machine, in a release build.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "a measurement"]
    async fn packets_per_second_2766() {
        const TIME: Duration = Duration::from_secs(3);
        for (ues, uplink) in [(64, true), (1, true), (64, false), (1, false)] {
            for workers in [1, 4] {
                let rig = Arc::new(rig(workers, ues).await);
                let sender = rig.clone();
                let send = tokio::spawn(async move {
                    for n in 0u32.. {
                        if uplink {
                            sender.uplink(n % ues, n).await;
                        } else {
                            let pkt = packet(DN, ue(n % ues), n);
                            // macOS has no room at times, and does not say when again.
                            while let Err(e) = sender.n6.send(&pkt).await {
                                assert_eq!(e.raw_os_error(), Some(libc::ENOBUFS));
                                tokio::task::yield_now().await;
                            }
                        }
                    }
                });
                let mut buf = [0; 2048];
                let (mut got, start) = (0u64, Instant::now());
                while start.elapsed() < TIME {
                    let next = async {
                        if uplink {
                            rig.n6.recv(&mut buf).await
                        } else {
                            rig.gnb.recv(&mut buf).await
                        }
                    };
                    got += u64::from(tokio::time::timeout(TIME, next).await.is_ok());
                }
                send.abort();
                assert!(send.await.unwrap_err().is_cancelled(), "the sender failed");
                println!(
                    "{} {ues} UE(s), {workers} worker(s): {:.0} packets/s, {} dropped at a full \
                     queue",
                    if uplink { "uplink" } else { "downlink" },
                    got as f64 / TIME.as_secs_f64(),
                    rig.queue_full(),
                );
                let rig = Arc::into_inner(rig).expect("the sender has ended");
                rig.stop().await;
            }
        }
    }
}
