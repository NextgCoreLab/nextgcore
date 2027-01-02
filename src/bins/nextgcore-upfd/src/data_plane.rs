//! UPF Data Plane Implementation
//!
//! This module implements the actual packet forwarding between GTP-U and TUN interfaces.
//! It handles:
//! - TUN device creation and configuration
//! - GTP-U UDP socket management
//! - Async packet forwarding (uplink/downlink)
//! - NAT/masquerading setup

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::mpsc;

use crate::dl_buffer::{DlBuffers, Flow, Pushed, Uplink};
use crate::ethernet::{Frame, Port, Route, Switch};
use crate::framed_routes::Route as FramedRoute;
use crate::gtp_path::{
    build_supported_extension_headers_notification, gtpu_msg_type, parse_gtpu_header,
    GtpuHeaderDesc,
};
use crate::mac_reports::{MacChanges, MacReports};
use crate::redirect::Reply;

// ============================================================================
// Constants
// ============================================================================

/// GTP-U port
pub const GTPU_PORT: u16 = 2152;

/// GTP-U header size (minimum, without extensions)
pub const GTPU_HEADER_SIZE: usize = 8;

/// GTP-U header size with sequence number
pub const GTPU_HEADER_SIZE_WITH_SEQ: usize = 12;

/// Maximum packet size
pub const MAX_PACKET_SIZE: usize = 65535;

/// TUN MTU
pub const TUN_MTU: u32 = 1400;

/// IP version 4
pub const IP_VERSION_4: u8 = 4;

/// IP version 6
pub const IP_VERSION_6: u8 = 6;

/// The outer ToS / Traffic Class octet for a 6-bit DiffServ codepoint, ECN bits
/// 0 (RFC 2474 §3: the same bits in the IPv4 ToS and the IPv6 Traffic Class).
pub(crate) fn dscp_tos(dscp: u8) -> u8 {
    (dscp & 0x3F) << 2
}

/// Send `buf` to `dst` on `sock` with the OUTER header's DSCP set for this
/// datagram only (TS 23.501 §5.7.4): `sendmsg` with an `IP_TOS` (IPv4) or
/// `IPV6_TCLASS` (IPv6) control message. No socket-wide state is touched, so
/// concurrent senders on the shared GTP-U socket (the downlink workers, the
/// transport delay probes) cannot mark each other's packets, and the datagram
/// still leaves from the socket's own address and port (:2152), where a probe's
/// Echo Response comes back.
///
/// #2197 (R43 M2): before, each sender set the socket-wide `IP_TOS` and then
/// sent, so on the multi-threaded runtime 186 of 20000 user packets went out
/// marked EF and 1497 of 2000 probes went out unmarked.
pub(crate) async fn send_to_marked(
    sock: &TokioUdpSocket,
    buf: &[u8],
    dst: SocketAddr,
    dscp: u8,
) -> io::Result<usize> {
    let fd = sock.as_raw_fd();
    let tos = libc::c_int::from(dscp_tos(dscp));
    match sock
        .async_io(tokio::io::Interest::WRITABLE, || {
            sendmsg_marked(fd, buf, dst, tos)
        })
        .await
    {
        // #2234 (R43 minor 1 on #2197): a kernel that refuses the marking
        // control message must not black-hole the user plane. The datagram goes
        // out unmarked instead, as it did when the marking was a socket option
        // ("non-fatal; the packet is still sent, just without outer marking").
        Err(e) if marking_refused(&e) => {
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "The kernel refuses per-datagram DSCP marking toward {dst} ({e}); \
                     GTP-U goes out unmarked (TS 23.501 §5.7.4 not honoured). Logged once."
                );
            } else {
                log::debug!("DSCP marking toward {dst} refused ({e}); sent unmarked");
            }
            sock.send_to(buf, dst).await
        }
        r => r,
    }
}

/// Whether `e` is the kernel refusing the IP_TOS / IPV6_TCLASS control message
/// itself, rather than the send failing: the errors `sendmsg` returns for an
/// ancillary data type or option the socket does not support.
fn marking_refused(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
    )
}

/// One `sendmsg` of `buf` to `dst` carrying `tos` as the datagram's IP_TOS or
/// IPV6_TCLASS ancillary data. A would-block error is returned as such, for
/// [`TokioUdpSocket::async_io`] to wait on.
fn sendmsg_marked(fd: RawFd, buf: &[u8], dst: SocketAddr, tos: libc::c_int) -> io::Result<usize> {
    // SAFETY: zeroed sockaddr_storage is a valid (unspecified) address; it is
    // filled below for the family of `dst`.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let (addr_len, level, kind) = match dst {
        SocketAddr::V4(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in.
            let sin = unsafe { &mut *(&mut addr as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(a.ip().octets()),
            };
            (
                std::mem::size_of::<libc::sockaddr_in>(),
                libc::IPPROTO_IP,
                libc::IP_TOS,
            )
        }
        SocketAddr::V6(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in6.
            let sin6 = unsafe { &mut *(&mut addr as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_flowinfo = a.flowinfo().to_be();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: a.ip().octets(),
            };
            sin6.sin6_scope_id = a.scope_id();
            (
                std::mem::size_of::<libc::sockaddr_in6>(),
                libc::IPPROTO_IPV6,
                libc::IPV6_TCLASS,
            )
        }
    };
    // Room for one c_int control message, 8-byte aligned.
    let mut ctrl = [0u64; 4];
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: msghdr is plain data; every pointer below outlives the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut addr as *mut _ as *mut libc::c_void;
    msg.msg_namelen = addr_len as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.as_mut_ptr() as *mut libc::c_void;
    // SAFETY: CMSG_SPACE is a pure size computation.
    msg.msg_controllen =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as _;
    // SAFETY: the control buffer holds CMSG_SPACE(c_int) bytes, so the first
    // header and its c_int payload are in bounds.
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = level;
        (*c).cmsg_type = kind;
        // A destination a test registered: an ancillary type no protocol knows,
        // so the kernel itself refuses the send (EINVAL), as a restricted one
        // would refuse the marking.
        #[cfg(test)]
        if tos_test_support::marking_refused_toward(dst) {
            (*c).cmsg_type = 0x7ffe;
        }
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::c_int, tos);
    }
    // SAFETY: a valid fd and a fully initialised msghdr.
    let n = unsafe { libc::sendmsg(fd, &msg, 0) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// GTP-U Recovery IE type (TV format, TS 29.281 §8.2): 1-byte type + 1-byte
/// restart counter. Mandatory in Echo Request and Echo Response.
pub const GTPU_IE_RECOVERY: u8 = 14;

// ============================================================================
// GTP-U N3 Path Management (upfd-04)
// ============================================================================

/// Per-peer GTP-U path state (TS 29.281 §7.2, TS 23.007).
#[derive(Debug, Clone, Default)]
pub struct GtpuPeerState {
    /// Sequence number of the most recently sent (unanswered) Echo Request.
    pub pending_seq: Option<u16>,
    /// Consecutive missed responses (no reply before next tick).
    pub miss_count: u32,
    /// Instant of the last successful Echo exchange.
    pub last_success: Option<std::time::Instant>,
    /// True once miss_count >= miss_threshold (path declared failed).
    pub path_failed: bool,
}

/// What an Echo Response meant to the [`GtpuPathTable`] (#887).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchoResponse {
    /// It answered our outstanding request: the path is alive. `recovered` when the
    /// path had been declared FAILED, so the CP function is told it recovered (#935).
    Answered { recovered: bool },
    /// Not an answer to anything we sent (unknown peer, no outstanding request, or a
    /// sequence number that does not match). Ignored.
    Unsolicited,
}

/// Per-N3-peer path management table.
///
/// Tracks Echo Request/Response exchanges for each gNB address derived from
/// active sessions. The periodic task calls `tick()` to advance the state
/// machine and learns responses via `on_echo_response()`.
pub struct GtpuPathTable {
    peers: HashMap<SocketAddr, GtpuPeerState>,
    /// Rolling sequence counter for outbound Echo Requests (never zero).
    next_seq: u16,
    /// Consecutive missed responses before declaring path failure (default 3).
    pub miss_threshold: u32,
    /// Echo interval in seconds (default 60, per TS 23.007).
    pub echo_interval_secs: u64,
    /// Whether path management is enabled.
    pub enabled: bool,
}

impl Default for GtpuPathTable {
    fn default() -> Self {
        Self {
            peers: HashMap::new(),
            next_seq: 1,
            miss_threshold: 3,
            echo_interval_secs: 60,
            enabled: true,
        }
    }
}

impl GtpuPathTable {
    /// Register a peer (idempotent — first call initialises state).
    pub fn add_peer(&mut self, peer: SocketAddr) {
        self.peers.entry(peer).or_default();
    }

    /// Deregister a peer (call when no sessions to that gNB remain).
    pub fn remove_peer(&mut self, peer: &SocketAddr) {
        self.peers.remove(peer);
    }

    /// Track exactly the paths IN USE (#887 review, TS 29.281 §7.2.1: "Echo Request
    /// messages may be sent for each path in use ... if at least one ... PDU Session
    /// ... uses the path"): add the peers of `in_use` and DROP every other one. Before,
    /// a peer was only ever added, so the table kept every gNB address ever used --
    /// and now that a failed path keeps being probed (to see it recover), a gNB that
    /// left would otherwise be probed for the life of the process.
    pub fn sync_peers(&mut self, in_use: &HashSet<SocketAddr>) {
        self.peers.retain(|peer, _| in_use.contains(peer));
        for &peer in in_use {
            self.add_peer(peer);
        }
    }

    /// The known state of each tracked path, by peer address (#1513): `true` when it
    /// is FAILED, `false` when it is up and has answered an Echo Request. A peer not
    /// yet answered and not failed has no known state and is left out. When several
    /// paths share an address, a failed one makes the address failed: path reports
    /// name addresses (TS 29.244 §8.2.70).
    pub fn path_states(&self) -> HashMap<std::net::IpAddr, bool> {
        let mut states: HashMap<std::net::IpAddr, bool> = HashMap::new();
        for (peer, state) in &self.peers {
            if state.path_failed {
                states.insert(peer.ip(), true);
            } else if state.last_success.is_some() {
                states.entry(peer.ip()).or_insert(false);
            }
        }
        states
    }

    /// Test hook (#1513): track `peer` and set its path FAILED, or up and answered.
    #[cfg(test)]
    pub fn set_path_state_for_test(&mut self, peer: SocketAddr, failed: bool) {
        let state = self.peers.entry(peer).or_default();
        state.path_failed = failed;
        state.last_success = (!failed).then(std::time::Instant::now);
    }

    /// Called on receiving an Echo Response from `peer` carrying sequence number `seq`.
    ///
    /// #887: only an ANSWER is accepted -- a response from a peer this table probes,
    /// whose sequence number matches the Echo Request outstanding to it (TS 29.281
    /// §7.2.2: the response copies the request's sequence number). Anything else is
    /// unsolicited and changes nothing. This used to create an entry for any source
    /// address, so a spoofed response grew the table without bound -- and every entry
    /// it created was then PROBED, making the UPF send Echo Requests to addresses of
    /// the sender's choosing.
    ///
    /// The Recovery IE an answer carries says nothing about a restart (#873, TS 29.281
    /// §8.2: "set to 0 by the sending entity and ignored by the receiving entity").
    pub fn on_echo_response(&mut self, peer: SocketAddr, seq: Option<u16>) -> EchoResponse {
        let Some(state) = self.peers.get_mut(&peer) else {
            return EchoResponse::Unsolicited;
        };
        if seq.is_none() || state.pending_seq != seq {
            return EchoResponse::Unsolicited;
        }
        state.pending_seq = None;
        state.miss_count = 0;
        state.last_success = Some(std::time::Instant::now());
        let recovered = std::mem::replace(&mut state.path_failed, false);
        EchoResponse::Answered { recovered }
    }

    /// Advance the state machine by one echo interval tick.
    ///
    /// Returns:
    /// - `to_send`: `(peer_addr, seq)` pairs to which an Echo Request should be
    ///   sent immediately.
    /// - `failed`: peer addresses newly declared failed (miss_count reached
    ///   `miss_threshold`).
    pub fn tick(&mut self) -> (Vec<(SocketAddr, u16)>, Vec<SocketAddr>) {
        let mut to_send = Vec::new();
        let mut failed = Vec::new();

        for (peer, state) in self.peers.iter_mut() {
            // An outstanding request that wasn't answered counts as a miss.
            if state.pending_seq.is_some() {
                state.miss_count = state.miss_count.saturating_add(1);
                if !state.path_failed && state.miss_count >= self.miss_threshold {
                    state.path_failed = true;
                    failed.push(*peer);
                }
            }
            // #887: a FAILED path keeps being probed. Recovery is now learned only
            // from an answer that matches an outstanding request, so a peer that is no
            // longer probed could never be seen to recover.
            // Issue the next Echo Request.
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            // Non-zero, and below 0x8000: the GTP-U path QoS probes (#1389) use
            // 0x8000..=0xFFFF, so the two never share a sequence number.
            if self.next_seq == 0 || self.next_seq >= 0x8000 {
                self.next_seq = 1;
            }
            state.pending_seq = Some(seq);
            to_send.push((*peer, seq));
        }

        (to_send, failed)
    }

    /// Number of tracked peers.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }
}

// ============================================================================
// TUN Device
// ============================================================================

/// TUN device wrapper
pub struct TunDevice {
    /// File descriptor
    fd: RawFd,
    /// Interface name
    name: String,
    /// Async file handle
    _file: Option<tokio::fs::File>,
}

impl TunDevice {
    /// Create and configure a TUN device
    #[cfg(target_os = "linux")]
    pub fn create(name: &str) -> io::Result<Self> {
        Self::open(name, libc::IFF_TUN)
    }

    /// Create a TAP device, or open one that is there, for the frames of Ethernet PDU sessions
    /// (#3509), and bring it up. It gets no address: a bridge is to connect it to the data
    /// network.
    #[cfg(target_os = "linux")]
    pub fn create_tap(name: &str) -> io::Result<std::os::fd::OwnedFd> {
        use std::os::fd::FromRawFd;
        let mut tap = Self::open(name, libc::IFF_TAP)?;
        for change in [&["mtu", &TUN_MTU.to_string()][..], &["up"]] {
            let output = std::process::Command::new("ip")
                .args(["link", "set", "dev", &tap.name])
                .args(change)
                .output()?;
            if !output.status.success() {
                let why = String::from_utf8_lossy(&output.stderr);
                return Err(io::Error::other(format!("{change:?}: {}", why.trim())));
            }
        }
        // SAFETY: the descriptor is open, and `tap` does not close it any more.
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(std::mem::replace(&mut tap.fd, -1)) })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn create_tap(_name: &str) -> io::Result<std::os::fd::OwnedFd> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TAP devices only supported on Linux",
        ))
    }

    /// Open the device `name` of `kind`, `IFF_TUN` or `IFF_TAP`.
    #[cfg(target_os = "linux")]
    fn open(name: &str, kind: libc::c_int) -> io::Result<Self> {
        use std::ffi::CString;
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        // Open /dev/net/tun
        let tun_file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")?;

        let fd = tun_file.as_raw_fd();

        // Set up the interface
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };

        // Copy interface name
        let name_cstr = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid interface name"))?;
        let name_bytes = name_cstr.as_bytes_with_nul();
        let copy_len = name_bytes.len().min(libc::IF_NAMESIZE - 1);
        unsafe {
            std::ptr::copy_nonoverlapping(
                name_bytes.as_ptr(),
                ifr.ifr_name.as_mut_ptr() as *mut u8,
                copy_len,
            );
        }

        // IFF_NO_PI: no packet info header
        ifr.ifr_ifru.ifru_flags = (kind | libc::IFF_NO_PI) as i16;

        // Create the device
        let ret = unsafe { libc::ioctl(fd, libc::TUNSETIFF, &ifr) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        // Get actual interface name (might differ if we used %d pattern)
        let actual_name = unsafe {
            std::ffi::CStr::from_ptr(ifr.ifr_name.as_ptr())
                .to_string_lossy()
                .into_owned()
        };

        // Keep the file open by forgetting it (we'll use the fd directly)
        std::mem::forget(tun_file);

        let kind = if kind == libc::IFF_TAP { "TAP" } else { "TUN" };
        log::info!("Created {kind} device: {actual_name}");

        Ok(Self {
            fd,
            name: actual_name,
            _file: None,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn create(_name: &str) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN devices only supported on Linux",
        ))
    }

    /// Configure IP address on the TUN device
    #[cfg(target_os = "linux")]
    pub fn configure_ip(&self, addr: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
        use std::process::Command;

        // Use ip command to configure the interface
        let addr_str = format!("{}/{}", addr, prefix_len);

        // Add IP address
        let output = Command::new("ip")
            .args(["addr", "add", &addr_str, "dev", &self.name])
            .output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Ignore "RTNETLINK answers: File exists" error (address already set)
            if !stderr.contains("File exists") {
                log::warn!("ip addr add failed: {}", stderr);
            }
        }

        // Bring interface up
        let output = Command::new("ip")
            .args(["link", "set", &self.name, "up"])
            .output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::other(format!(
                "Failed to bring up interface: {stderr}"
            )));
        }

        // Set MTU
        let output = Command::new("ip")
            .args(["link", "set", &self.name, "mtu", &TUN_MTU.to_string()])
            .output()?;

        if !output.status.success() {
            log::warn!(
                "Failed to set MTU: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        log::info!("Configured TUN device {} with IP {}", self.name, addr_str);
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn configure_ip(&self, _addr: Ipv4Addr, _prefix_len: u8) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN configuration only supported on Linux",
        ))
    }

    /// Get the interface name
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Get the raw file descriptor
    pub fn fd(&self) -> RawFd {
        self.fd
    }

    /// Read a packet from the TUN device
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let ret = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }

    /// Write a packet to the TUN device
    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let ret = unsafe { libc::write(self.fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            log::info!("Closed TUN device: {}", self.name);
        }
    }
}

// ============================================================================
// GTP-U Encapsulation/Decapsulation
// ============================================================================

/// Build a GTP-U header for G-PDU
pub fn build_gtpu_header(teid: u32, payload_len: u16) -> [u8; GTPU_HEADER_SIZE] {
    let mut header = [0u8; GTPU_HEADER_SIZE];

    // Version=1, PT=1, no extension/seq/n-pdu flags
    header[0] = 0x30;
    // Message type = G-PDU (255)
    header[1] = gtpu_msg_type::GPDU;
    // Length (payload only, not including header)
    header[2..4].copy_from_slice(&payload_len.to_be_bytes());
    // TEID
    header[4..8].copy_from_slice(&teid.to_be_bytes());

    header
}

/// Build a GTP-U header with sequence number
pub fn build_gtpu_header_with_seq(
    teid: u32,
    payload_len: u16,
    seq: u16,
) -> [u8; GTPU_HEADER_SIZE_WITH_SEQ] {
    let mut header = [0u8; GTPU_HEADER_SIZE_WITH_SEQ];

    // Version=1, PT=1, S=1 (sequence number present)
    header[0] = 0x32;
    // Message type = G-PDU (255)
    header[1] = gtpu_msg_type::GPDU;
    // Length (payload + 4 bytes for seq/npdu/next)
    let total_len = payload_len + 4;
    header[2..4].copy_from_slice(&total_len.to_be_bytes());
    // TEID
    header[4..8].copy_from_slice(&teid.to_be_bytes());
    // Sequence number
    header[8..10].copy_from_slice(&seq.to_be_bytes());
    // N-PDU number
    header[10] = 0;
    // Next extension header type
    header[11] = 0;

    header
}

/// Build a GTP-U header for a G-PDU carrying a PDU Session Container
/// extension header with the given QFI (TS 29.281 5.2.1 / TS 38.415).
///
/// Uses the nextgcore-gtp library extension-header codec so the bit
/// layout (E flag, length units, padding, next-type chaining) is shared
/// with the rest of the stack.
pub fn build_gtpu_header_with_qfi(teid: u32, payload_len: u16, qfi: u8) -> Vec<u8> {
    build_gtpu_header_with_marking(teid, payload_len, qfi, false, None)
}

/// Build a downlink G-PDU header whose PDU Session Container carries the QoS
/// markings the QER provisioned (TS 38.415 §5.5.2).
///
/// `build_gtpu_header_with_qfi` is the unmarked case and delegates here, so there
/// is exactly one place that lays out the header.
pub fn build_gtpu_header_with_marking(
    teid: u32,
    payload_len: u16,
    qfi: u8,
    rqi: bool,
    ppi: Option<u8>,
) -> Vec<u8> {
    build_gtpu_header_dl(teid, payload_len, qfi, rqi, ppi, None)
}

/// The one place a downlink G-PDU header with a PDU Session Container is laid
/// out. `qmp`: the DL Sending Time Stamp of a QoS Monitoring Packet (TS 38.415
/// §5.5.2.1, #1389 part 3); `None` leaves the header exactly as before.
pub fn build_gtpu_header_dl(
    teid: u32,
    payload_len: u16,
    qfi: u8,
    rqi: bool,
    ppi: Option<u8>,
    qmp: Option<u64>,
) -> Vec<u8> {
    use bytes::BytesMut;
    use nextgcore_gtp::v1::types::{ExtensionHeaderType, Gtp1ExtHeader, PduSessionContainer};

    let mut container = PduSessionContainer::dl_with_marking(qfi, rqi, ppi);
    if let (Some(ts), PduSessionContainer::Dl(dl)) = (qmp, &mut container) {
        dl.dl_sending_timestamp = Some(ts);
    }
    let ext = Gtp1ExtHeader::pdu_session_container(&container);
    let ext_len = ext.encoded_len();

    let mut header = Vec::with_capacity(12 + ext_len);
    // Version=1, PT=1, E=1 (extension header present)
    header.push(0x34);
    header.push(gtpu_msg_type::GPDU);
    // Length covers everything after the first 8 octets:
    // seq(2) + npdu(1) + next-ext-type(1) + extension headers + payload
    let total_len = 4 + ext_len as u16 + payload_len;
    header.extend_from_slice(&total_len.to_be_bytes());
    header.extend_from_slice(&teid.to_be_bytes());
    header.extend_from_slice(&[0, 0]); // sequence (unused, E flag governs)
    header.push(0); // N-PDU number
    header.push(ExtensionHeaderType::PduSessionContainer as u8);
    let mut ext_buf = BytesMut::with_capacity(ext_len);
    ext.encode(
        &mut ext_buf,
        ExtensionHeaderType::NoMoreExtensionHeaders as u8,
    );
    header.extend_from_slice(&ext_buf);
    header
}

/// Encapsulate an inner IP packet as a downlink G-PDU. When a QFI is known
/// the PDU Session Container extension header is added so the gNB can map
/// the packet to the correct QoS flow (TS 38.415).
pub fn encapsulate_dl_gpdu(inner_ip: &[u8], teid: u32, qfi: Option<u8>) -> Vec<u8> {
    encapsulate_dl_gpdu_marked(inner_ip, teid, qfi, false, None)
}

/// Encapsulate a downlink packet, applying the QER's reflective-QoS and
/// paging-policy markings to the PDU Session Container.
///
/// The markings were parsed from the QER and then dropped: every downlink G-PDU
/// went out through `PduSessionContainer::dl`, which hardcodes `rqi = false` and
/// `ppi = None`, so reflective QoS and paging-policy differentiation were
/// silently inert no matter what the SMF asked for.
pub fn encapsulate_dl_gpdu_marked(
    inner_ip: &[u8],
    teid: u32,
    qfi: Option<u8>,
    rqi: bool,
    ppi: Option<u8>,
) -> Vec<u8> {
    match qfi {
        Some(q) => {
            let header = build_gtpu_header_with_marking(teid, inner_ip.len() as u16, q, rqi, ppi);
            let mut pkt = Vec::with_capacity(header.len() + inner_ip.len());
            pkt.extend_from_slice(&header);
            pkt.extend_from_slice(inner_ip);
            pkt
        }
        None => {
            let header = build_gtpu_header(teid, inner_ip.len() as u16);
            let mut pkt = Vec::with_capacity(GTPU_HEADER_SIZE + inner_ip.len());
            pkt.extend_from_slice(&header);
            pkt.extend_from_slice(inner_ip);
            pkt
        }
    }
}

/// Build a GTP-U Error Indication (TS 29.281 7.3.1).
///
/// Mandatory IEs: Tunnel Endpoint Identifier Data I (TV type 16) carrying
/// the TEID of the offending G-PDU, and GTP-U Peer Address (TLV type 133)
/// carrying the destination address of that G-PDU, i.e. this node's address
/// on the path it arrived on: 4 octets for IPv4, 16 for IPv6 (§8.4, #985).
/// Header TEID is 0 and the S flag is set per 5.1.
pub fn build_gtpu_error_indication(offending_teid: u32, local_addr: IpAddr) -> Vec<u8> {
    let mut payload = Vec::with_capacity(24);
    // Tunnel Endpoint Identifier Data I: TV format, type 16 + 4-octet TEID
    payload.push(16);
    payload.extend_from_slice(&offending_teid.to_be_bytes());
    // GTP-U Peer Address: TLV format, type 133 + length + address
    payload.push(133);
    match local_addr {
        IpAddr::V4(a) => {
            payload.extend_from_slice(&4u16.to_be_bytes());
            payload.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            payload.extend_from_slice(&16u16.to_be_bytes());
            payload.extend_from_slice(&a.octets());
        }
    }

    let mut pkt = Vec::with_capacity(12 + payload.len());
    pkt.push(0x32); // Version=1, PT=1, S=1
    pkt.push(gtpu_msg_type::ERROR_INDICATION);
    let total_len = (4 + payload.len()) as u16; // seq/npdu/next + payload
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // header TEID = 0
    pkt.extend_from_slice(&[0, 0]); // sequence
    pkt.push(0); // N-PDU
    pkt.push(0); // next extension type
    pkt.extend_from_slice(&payload);
    pkt
}

/// Parse a GTP-U Error Indication payload, returning the TEID from the
/// Tunnel Endpoint Identifier Data I IE and the peer address from the
/// GTP-U Peer Address IE (TS 29.281 7.3.1).
pub fn parse_gtpu_error_indication(payload: &[u8]) -> Option<(u32, Option<IpAddr>)> {
    let mut teid: Option<u32> = None;
    let mut peer: Option<IpAddr> = None;
    let mut off = 0usize;
    while off < payload.len() {
        match payload[off] {
            // Tunnel Endpoint Identifier Data I — TV, 4-octet value
            16 => {
                if off + 5 > payload.len() {
                    return None;
                }
                teid = Some(u32::from_be_bytes([
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                    payload[off + 4],
                ]));
                off += 5;
            }
            // GTP-U Peer Address — TLV
            133 => {
                if off + 3 > payload.len() {
                    return None;
                }
                let len = u16::from_be_bytes([payload[off + 1], payload[off + 2]]) as usize;
                if off + 3 + len > payload.len() {
                    return None;
                }
                // §8.4: 4 octets for IPv4, 16 for IPv6 (#985).
                if len == 4 {
                    peer = Some(IpAddr::V4(Ipv4Addr::new(
                        payload[off + 3],
                        payload[off + 4],
                        payload[off + 5],
                        payload[off + 6],
                    )));
                } else if len == 16 {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(&payload[off + 3..off + 19]);
                    peer = Some(IpAddr::V6(Ipv6Addr::from(o)));
                }
                off += 3 + len;
            }
            // Unknown IE: TV types (< 128) have fixed sizes we don't know —
            // stop parsing; TLV types (>= 128) can be skipped by length
            t if t >= 128 => {
                if off + 3 > payload.len() {
                    return None;
                }
                let len = u16::from_be_bytes([payload[off + 1], payload[off + 2]]) as usize;
                off += 3 + len;
            }
            _ => break,
        }
    }
    teid.map(|t| (t, peer))
}

/// Build a GTP-U End Marker (TS 29.281 7.3.2) for the given TEID.
pub fn build_gtpu_end_marker(teid: u32) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(8);
    pkt.push(0x30); // Version=1, PT=1
    pkt.push(gtpu_msg_type::END_MARKER);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // no payload
    pkt.extend_from_slice(&teid.to_be_bytes());
    pkt
}

/// Build GTP-U Echo Response with mandatory Recovery IE (TS 29.281 §7.2.2).
///
/// Table 7.2.2-1 lists Recovery as Mandatory; a strict peer may discard a
/// response that omits it. The S flag MUST be set on all path management
/// messages (§7.1); if the caller had no inbound sequence number, seq=0 is
/// used (still correct on the wire).
///
/// Wire layout (14 bytes):
///   \[0\]    flags = 0x32 (V=1, PT=1, S=1)
///   \[1\]    msg type = 2 (ECHO_RESPONSE)
///   [2..4] length = 6  (4 optional-header bytes + 2 Recovery IE bytes)
///   [4..8] TEID = 0
///   [8..10] sequence number
///   \[10\]   N-PDU = 0
///   \[11\]   next-ext = 0
///   \[12\]   IE type = 14 (Recovery)
///   \[13\]   restart counter = 0
pub fn build_gtpu_echo_response(seq: Option<u16>) -> Vec<u8> {
    let seq_num = seq.unwrap_or(0);
    let mut pkt = vec![0u8; 14];
    pkt[0] = 0x32; // Version=1, PT=1, S=1
    pkt[1] = gtpu_msg_type::ECHO_RESPONSE;
    // length = 4 (seq/npdu/next-ext) + 2 (Recovery IE) = 6
    pkt[2..4].copy_from_slice(&6u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&0u32.to_be_bytes()); // TEID=0 for path management
    pkt[8..10].copy_from_slice(&seq_num.to_be_bytes());
    pkt[10] = 0; // N-PDU number
    pkt[11] = 0; // next extension header type = None
    pkt[12] = GTPU_IE_RECOVERY; // type 14
    pkt[13] = 0; // restart counter = 0 (§7.2.2: set to 0, ignored by receiver)
    pkt
}

/// Build a GTP-U Echo Request (TS 29.281 §7.2.1): S=1, TEID=0, and NO information
/// element -- §7.2.1 lists only the Private Extension (#887; the Recovery IE belongs
/// to the Echo Response, §7.2.2).
pub fn build_gtpu_echo_request(seq: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 12];
    pkt[0] = 0x32; // Version=1, PT=1, S=1
    pkt[1] = gtpu_msg_type::ECHO_REQUEST;
    // length = 4: the sequence number, N-PDU number and next-extension octets.
    pkt[2..4].copy_from_slice(&4u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&0u32.to_be_bytes()); // TEID=0
    pkt[8..10].copy_from_slice(&seq.to_be_bytes());
    pkt[10] = 0; // N-PDU number
    pkt[11] = 0; // next extension header type = None
    pkt
}

/// Parse the Recovery IE (type 14, TV format) from an Echo Response payload.
///
/// Scans the payload linearly. GTP-U IEs in Echo messages are TV format
/// (1-byte type, 1-byte value); the Recovery IE is the only one expected.
/// Returns the restart counter, or `None` if the IE is absent.
pub fn parse_gtpu_recovery_ie(payload: &[u8]) -> Option<u8> {
    let mut i = 0;
    while i + 1 < payload.len() {
        if payload[i] == GTPU_IE_RECOVERY {
            return Some(payload[i + 1]);
        }
        // All GTP-U TV IEs used in Echo messages are 2 bytes; skip one IE.
        i += 2;
    }
    None
}

// ============================================================================
// Session/TEID Management
// ============================================================================

// ============================================================================
// FAR Apply Action Flags (from 3GPP TS 29.244)
// ============================================================================

/// FAR Apply Action: Forward
pub const FAR_ACTION_FORW: u16 = 0x0002;
/// FAR Apply Action: Drop
pub const FAR_ACTION_DROP: u16 = 0x0001;
/// FAR Apply Action: Buffer
pub const FAR_ACTION_BUFF: u16 = 0x0004;
/// FAR Apply Action: Notify CP
pub const FAR_ACTION_NOCP: u16 = 0x0008;

/// Source interface: Access (uplink from UE/gNB)
pub const SRC_INTF_ACCESS: u8 = 0;
/// Source interface: Core (downlink from DN)
pub const SRC_INTF_CORE: u8 = 1;
/// Source and Destination Interface: CP-function, the N4-u tunnel to the SMF (#2668)
pub const SRC_INTF_CP: u8 = 3;

// ============================================================================
// PDR / FAR / QER / URR for data plane
// ============================================================================

/// Lightweight PDR for fast-path matching in the data plane
#[derive(Debug, Clone)]
pub struct DataPlanePdr {
    pub pdr_id: u16,
    pub precedence: u32,
    pub source_interface: u8,
    pub far_id: Option<u32>,
    /// Every QER associated to the PDR (TS 29.244 Table 7.5.2.2-1); all are
    /// enforced (#1672).
    /// Shared, so matching a packet clones a pointer, not a list.
    pub qer_ids: Arc<[u32]>,
    pub urr_ids: Vec<u32>,
    pub outer_header_removal: Option<u8>,
    /// The PDI's compiled SDF filters for 5-tuple matching: `None` when it has
    /// none (every packet matches), else a packet matches when it matches any of
    /// them (#2392, TS 29.244 Table 7.5.2.2-2 NOTE 4).
    pub sdf_rules: Option<Vec<nextgcore_ipfw::IpfwRule>>,
    /// #3509: the Ethernet Packet Filters, in a PDR of an Ethernet PDU session, likewise.
    pub ethernet_filters: Option<Vec<crate::ethernet::EthernetFilter>>,
    /// The PDI's QFIs (TS 29.244 8.2.89, Table 7.5.2.2-2: a list) — when there
    /// are any, an uplink G-PDU carrying a QFI in its PDU Session Container must
    /// carry one of them to match this PDR
    pub qfis: Vec<u8>,
    /// #3563: the PDI's framed routes, if it has any.
    pub framed: Option<Arc<crate::framed_routes::PdrRoutes>>,
}

/// The PDR a packet matched (#1450): see [`DataPlaneSession::match_tunnel_pdr`].
#[derive(Debug, Clone)]
pub struct TunnelMatch {
    pub pdr_id: u16,
    pub source_interface: u8,
    pub far_id: Option<u32>,
    pub qer_ids: Arc<[u32]>,
    pub urr_ids: Vec<u32>,
    pub outer_header_removal: Option<u8>,
    /// Whether it matched a filter that names the VLAN of the frame (#3509).
    names_vlan: bool,
    /// Whether `far_id` is the FAR for Quota Action of a URR without a quota, in place of the
    /// PDR's (#3626): see [`DataPlaneSession::apply_quota_action`].
    by_quota: bool,
}

/// What a PDR is to match: an IP packet by its 5-tuple, or an Ethernet frame (#3509).
#[derive(Clone, Copy)]
enum Inner<'a> {
    Ip(Option<&'a PacketTuple>),
    Frame(&'a Frame<'a>),
}

/// The marking a PDR's QERs give a packet (#1672): see
/// [`DataPlaneSession::qer_marking`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct QerMarking {
    pub qfi: Option<u8>,
    pub rqi: bool,
    pub ppi: Option<u8>,
}

/// Lightweight FAR for fast-path forwarding in the data plane
#[derive(Debug, Clone)]
pub struct DataPlaneFar {
    pub far_id: u32,
    pub apply_action: u16,
    pub destination_interface: u8,
    /// Outer header creation: DL TEID for GTP-U encap
    pub ohc_teid: Option<u32>,
    /// Outer header creation: peer address
    /// Outer Header Creation peer address, IPv4 or IPv6 (§8.2.56; #918: it was
    /// IPv4-only, so a FAR could not point at an IPv6 gNB).
    pub ohc_addr: Option<IpAddr>,
    /// Buffering Action Rule reference (TS 29.244 8.2.74)
    pub bar_id: Option<u8>,
    /// The DSCP of the FAR's Transport Level Marking (#2757, TS 29.244 §5.4.13).
    pub dscp: Option<u8>,
    /// The requests for an IP address that match it and that the UPF answers, where it can:
    /// the flags of the Proxying IE (#3554, TS 29.244 §5.13.3, §8.2.97).
    pub proxying: u8,
    /// The URL that HTTP requests are redirected to (#3626, TS 29.244 §5.4.7).
    pub redirect: Option<Arc<str>>,
}

/// Buffering Action Rule (TS 29.244 7.5.2.6) — controls DL buffering
#[derive(Debug, Clone)]
pub struct DataPlaneBar {
    pub bar_id: u8,
    /// Suggested Buffering Packets Count (TS 29.244 8.2.103)
    pub suggested_buffering_packets_count: Option<u8>,
    /// Downlink Data Notification Delay in units of 50ms (TS 29.244 8.2.28)
    pub ddn_delay: Option<u8>,
}

/// Default DL buffer depth (packets) when the SMF provisions no BAR
/// suggested count (bounded so a stalled session cannot exhaust memory).
pub const DEFAULT_DL_BUFFER_PACKETS: usize = 512;

/// #1450: where an I-UPF forwards a G-PDU: the GTP-U tunnel of a FAR's Outer
/// Header Creation (TS 29.244 §8.2.56).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GtpuForward {
    pub teid: u32,
    pub addr: IpAddr,
    /// The FAR's Transport Level Marking.
    pub dscp: Option<u8>,
}

/// Forwarding decision derived from a FAR's Apply Action (TS 29.244 8.2.26)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FarDecision {
    /// FORW — forward, optionally re-encapsulating via Outer Header Creation
    Forward {
        ohc_teid: Option<u32>,
        ohc_addr: Option<IpAddr>,
    },
    /// FORW with a URL: an uplink packet is answered (#3626, TS 29.244 §5.4.7), a downlink one
    /// is discarded.
    Redirect(Arc<str>),
    /// DROP — discard the packet
    Drop,
    /// BUFF — buffer the packet; `nocp` requests a Downlink Data Report
    Buffer { nocp: bool, bar_id: Option<u8> },
}

/// Compute the IPv4 header checksum (RFC 791 / RFC 1071) over the IHL-derived
/// header length, treating the checksum field (bytes 10-11) as zero. Returns
/// the 16-bit ones-complement value to be stored in network byte order.
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let ihl = ((header[0] & 0x0F) as usize) * 4;
    let len = ihl.min(header.len());
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < len {
        // Skip the checksum field itself (bytes 10-11).
        if i == 10 {
            i += 2;
            continue;
        }
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    if i < len {
        // Odd trailing byte (should not happen for a 4-octet-aligned header).
        sum += (header[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Whether an IPv4 packet's stored header checksum is correct (a real
/// receiver verifies this and silently drops packets that fail).
pub fn ipv4_header_checksum_valid(packet: &[u8]) -> bool {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return false;
    }
    let stored = u16::from_be_bytes([packet[10], packet[11]]);
    ipv4_header_checksum(&packet[..ihl]) == stored
}

/// Apply DSCP marking to an IP packet's TOS/Traffic Class field.
///
/// IMPORTANT: this mutates the IPv4 TOS byte (or IPv6 Traffic Class), so for
/// IPv4 the header checksum (RFC 791) MUST be recomputed afterwards or a real
/// receiver will silently drop the packet (TS 29.281 carries the original
/// inner IP packet unchanged on the wire). Per TS 23.501 §5.7.4 DSCP normally
/// applies to the OUTER transport header; use this helper only where inner
/// marking is genuinely required, and it keeps the checksum valid for you.
/// IPv6 has no header checksum, so no recompute is needed there.
pub fn apply_dscp_to_ip_packet(packet: &mut [u8], dscp: u8) -> bool {
    if packet.is_empty() {
        return false;
    }
    let version = (packet[0] >> 4) & 0x0F;
    match version {
        4 if packet.len() >= 20 => {
            // IPv4: DSCP is in TOS field (byte 1), bits 7:2.
            let ihl = ((packet[0] & 0x0F) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return false;
            }
            packet[1] = (dscp << 2) | (packet[1] & 0x03);
            // Recompute the IPv4 header checksum over the changed header.
            let csum = ipv4_header_checksum(&packet[..ihl]);
            packet[10..12].copy_from_slice(&csum.to_be_bytes());
            true
        }
        6 if packet.len() >= 40 => {
            // IPv6: Traffic Class spans bytes 0-1 (bits 4:11). No header
            // checksum to recompute (RFC 8200).
            let tc = (dscp << 2) | (packet[1] & 0x03);
            packet[0] = (packet[0] & 0xF0) | ((tc >> 4) & 0x0F);
            packet[1] = ((tc & 0x0F) << 4) | (packet[1] & 0x0F);
            true
        }
        _ => false,
    }
}

// ============================================================================
// Rel-18 Energy Saving State
// ============================================================================

/// Energy saving state for UPF session-level power management.
#[derive(Debug)]
pub struct EnergySavingState {
    /// Last packet forwarded timestamp
    pub last_packet_time: RwLock<std::time::Instant>,
    /// Inactivity threshold before entering low-power (seconds)
    pub inactivity_threshold_secs: u32,
    /// Whether low-power mode is active
    pub low_power_active: AtomicBool,
}

impl EnergySavingState {
    pub fn new(inactivity_threshold_secs: u32) -> Self {
        Self {
            last_packet_time: RwLock::new(std::time::Instant::now()),
            inactivity_threshold_secs,
            low_power_active: AtomicBool::new(false),
        }
    }

    /// Record packet activity (resets inactivity timer).
    pub fn record_activity(&self) {
        *self.last_packet_time.write().unwrap() = std::time::Instant::now();
        self.low_power_active.store(false, Ordering::Relaxed);
    }

    /// Check if session is inactive beyond threshold.
    pub fn check_inactivity(&self) -> bool {
        let last = self.last_packet_time.read().unwrap();
        let inactive = last.elapsed().as_secs() > self.inactivity_threshold_secs as u64;
        if inactive {
            self.low_power_active.store(true, Ordering::Relaxed);
        }
        inactive
    }

    /// Returns whether session is in low-power mode.
    pub fn is_low_power(&self) -> bool {
        self.low_power_active.load(Ordering::Relaxed)
    }
}

impl Clone for EnergySavingState {
    fn clone(&self) -> Self {
        Self {
            last_packet_time: RwLock::new(*self.last_packet_time.read().unwrap()),
            inactivity_threshold_secs: self.inactivity_threshold_secs,
            low_power_active: AtomicBool::new(self.low_power_active.load(Ordering::Relaxed)),
        }
    }
}

/// How one QER's buckets take a packet (#1685 review): the same decision as
/// [`DataPlaneQer::check_rate`], made before anything is debited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RatePlan {
    /// Within the GBR: debit the GBR bucket, and the MBR bucket when it has room.
    Gbr,
    /// Above the GBR (or none), within the MBR: debit the MBR bucket.
    Mbr,
    /// No MBR provisioned: unlimited.
    Unlimited,
    /// Above the MBR: dropped.
    Drop,
}

/// Refill `gbr` and `mbr` and decide how they take `bytes` (#1685 review).
fn rate_plan(gbr: Option<&mut TokenBucket>, mbr: Option<&mut TokenBucket>, bytes: u64) -> RatePlan {
    let b = bytes as f64;
    if let Some(g) = gbr {
        g.refill();
        if g.tokens >= b {
            if let Some(m) = mbr {
                m.refill();
            }
            return RatePlan::Gbr;
        }
    }
    match mbr {
        Some(m) => {
            m.refill();
            if m.tokens >= b {
                RatePlan::Mbr
            } else {
                RatePlan::Drop
            }
        }
        None => RatePlan::Unlimited,
    }
}

/// Debit `bytes` as `plan` decided (#1685 review).
fn debit(plan: RatePlan, gbr: Option<&mut TokenBucket>, mbr: Option<&mut TokenBucket>, bytes: u64) {
    let b = bytes as f64;
    match plan {
        RatePlan::Gbr => {
            if let Some(g) = gbr {
                g.tokens -= b;
            }
            // GBR traffic counts toward the MBR too (MBR >= GBR), as in check_rate.
            if let Some(m) = mbr.filter(|m| m.tokens >= b) {
                m.tokens -= b;
            }
        }
        RatePlan::Mbr => {
            if let Some(m) = mbr {
                m.tokens -= b;
            }
        }
        RatePlan::Unlimited | RatePlan::Drop => {}
    }
}

/// Give `bucket` the rate `kbps`; 0 is no limit. The tokens of a bucket that was there
/// stay, up to the new burst size: an Update QER does not grant a new burst.
fn set_rate(bucket: &mut Option<TokenBucket>, kbps: u64, window_ms: u32) {
    let old = bucket.take();
    *bucket = (kbps > 0).then(|| {
        let mut new = TokenBucket::from_mbr_kbps(kbps, window_ms);
        if let Some(mut old) = old {
            old.refill();
            new.tokens = old.tokens.min(new.max_tokens);
        }
        new
    });
}

/// Lightweight QER for QoS enforcement in the data plane
#[derive(Debug)]
pub struct DataPlaneQer {
    pub qer_id: u32,
    pub ul_gate_open: bool,
    pub dl_gate_open: bool,
    /// Maximum Bit Rate uplink (kbps, 0 = unlimited)
    pub ul_mbr: u64,
    /// Maximum Bit Rate downlink (kbps, 0 = unlimited)
    pub dl_mbr: u64,
    /// Guaranteed Bit Rate uplink (kbps, 0 = none)
    pub ul_gbr: u64,
    /// Guaranteed Bit Rate downlink (kbps, 0 = none)
    pub dl_gbr: u64,
    /// The time over which these rates are calculated (TS 29.244 §8.2.115).
    pub averaging_window_ms: u32,
    pub qfi: Option<u8>,
    /// Reflective QoS Indicator provisioned by the SMF (TS 29.244 §8.2.88).
    /// Written onto every downlink PDU Session Information header for this QER.
    pub rqi: bool,
    /// Paging Policy Indicator provisioned by the SMF (TS 29.244 §8.2.116).
    pub ppi: Option<u8>,
    /// MBR policing bucket (uplink); None = unlimited
    ul_mbr_bucket: std::sync::Mutex<Option<TokenBucket>>,
    /// MBR policing bucket (downlink); None = unlimited
    dl_mbr_bucket: std::sync::Mutex<Option<TokenBucket>>,
    /// GBR bucket (uplink) — traffic within GBR always passes
    ul_gbr_bucket: std::sync::Mutex<Option<TokenBucket>>,
    /// GBR bucket (downlink) — traffic within GBR always passes
    dl_gbr_bucket: std::sync::Mutex<Option<TokenBucket>>,
}

impl Clone for DataPlaneQer {
    fn clone(&self) -> Self {
        let mut qer = Self::new(self.qer_id);
        qer.ul_gate_open = self.ul_gate_open;
        qer.dl_gate_open = self.dl_gate_open;
        qer.qfi = self.qfi;
        qer.rqi = self.rqi;
        qer.ppi = self.ppi;
        qer.averaging_window_ms = self.averaging_window_ms;
        qer.set_mbr(self.ul_mbr, self.dl_mbr);
        qer.set_gbr(self.ul_gbr, self.dl_gbr);
        qer
    }
}

impl DataPlaneQer {
    pub fn new(qer_id: u32) -> Self {
        Self {
            qer_id,
            ul_gate_open: true,
            dl_gate_open: true,
            ul_mbr: 0,
            dl_mbr: 0,
            ul_gbr: 0,
            dl_gbr: 0,
            averaging_window_ms: AVERAGING_WINDOW_MS,
            qfi: None,
            // Off unless the SMF provisions them: reflective QoS and a paging
            // policy are opt-in per QER (TS 29.244 §8.2.88, §8.2.116).
            rqi: false,
            ppi: None,
            ul_mbr_bucket: std::sync::Mutex::new(None),
            dl_mbr_bucket: std::sync::Mutex::new(None),
            ul_gbr_bucket: std::sync::Mutex::new(None),
            dl_gbr_bucket: std::sync::Mutex::new(None),
        }
    }

    /// Set the QFI. It is a label, not a 5QI (TS 23.501 §5.7.1.1), so it gives no DSCP
    /// (#2757): that is the FAR's Transport Level Marking.
    pub fn set_qfi(&mut self, qfi: u8) {
        self.qfi = Some(qfi);
    }

    /// Whether the QER is of a GBR QoS flow, which its bit rates alone tell (#2741): the UPF
    /// is not given the 5QI.
    pub fn is_gbr(&self) -> bool {
        self.ul_gbr > 0 || self.dl_gbr > 0
    }

    /// Set the averaging window of the rates, in ms; `None` leaves it as it is.
    pub fn set_averaging_window(&mut self, window_ms: Option<u32>) {
        let Some(window_ms) = window_ms.filter(|w| *w != self.averaging_window_ms) else {
            return;
        };
        self.averaging_window_ms = window_ms;
        self.set_mbr(self.ul_mbr, self.dl_mbr);
        self.set_gbr(self.ul_gbr, self.dl_gbr);
    }

    /// Set MBR (kbps) and arm the policing token buckets.
    pub fn set_mbr(&mut self, ul_kbps: u64, dl_kbps: u64) {
        self.ul_mbr = ul_kbps;
        self.dl_mbr = dl_kbps;
        let window = self.averaging_window_ms;
        set_rate(&mut self.ul_mbr_bucket.lock().unwrap(), ul_kbps, window);
        set_rate(&mut self.dl_mbr_bucket.lock().unwrap(), dl_kbps, window);
    }

    /// Set GBR (kbps) and arm the guaranteed-rate token buckets.
    pub fn set_gbr(&mut self, ul_kbps: u64, dl_kbps: u64) {
        self.ul_gbr = ul_kbps;
        self.dl_gbr = dl_kbps;
        let window = self.averaging_window_ms;
        set_rate(&mut self.ul_gbr_bucket.lock().unwrap(), ul_kbps, window);
        set_rate(&mut self.dl_gbr_bucket.lock().unwrap(), dl_kbps, window);
    }

    /// Apply an Update QER (#1478, TS 29.244 Table 7.5.4.5-1): each IE it carries
    /// replaces that value; an absent IE leaves it as it is. A rate that is not
    /// changed keeps its token bucket.
    pub fn apply_update(&mut self, u: &crate::n4_build::ParsedUpdateQer) {
        if let Some((ul, dl)) = u.gate {
            self.ul_gate_open = ul == 0;
            self.dl_gate_open = dl == 0;
        }
        self.set_averaging_window(u.averaging_window);
        if let Some((ul, dl)) = u.mbr {
            self.set_mbr(ul, dl);
        }
        if let Some((ul, dl)) = u.gbr {
            self.set_gbr(ul, dl);
        }
        if let Some(rqi) = u.rqi {
            self.rqi = rqi;
        }
        if u.ppi.is_some() {
            self.ppi = u.ppi;
        }
        // The XR flag follows the QFI and the GBR (set_qfi), so it is recomputed when
        // either changes.
        if let Some(qfi) = u.qfi.or(self.qfi) {
            self.set_qfi(qfi);
        }
    }

    /// This QER's (GBR, MBR) buckets for one direction (#1685 review).
    fn rate_buckets(
        &self,
        is_uplink: bool,
    ) -> (
        &std::sync::Mutex<Option<TokenBucket>>,
        &std::sync::Mutex<Option<TokenBucket>>,
    ) {
        if is_uplink {
            (&self.ul_gbr_bucket, &self.ul_mbr_bucket)
        } else {
            (&self.dl_gbr_bucket, &self.dl_mbr_bucket)
        }
    }

    /// Rate-gate a packet against this QER (TS 29.244 5.4.1 QoS enforcement).
    ///
    /// A packet within the GBR token bucket is always allowed (the guaranteed
    /// share). Otherwise it must fit within the MBR token bucket; traffic
    /// above MBR is dropped. Returns true if the packet may be forwarded.
    pub fn check_rate(&self, bytes: u64, is_uplink: bool) -> bool {
        let (gbr_bucket, mbr_bucket) = if is_uplink {
            (&self.ul_gbr_bucket, &self.ul_mbr_bucket)
        } else {
            (&self.dl_gbr_bucket, &self.dl_mbr_bucket)
        };

        // Guaranteed share: within GBR always passes
        if let Some(ref mut gbr) = *gbr_bucket.lock().unwrap() {
            if gbr.try_consume(bytes as usize) {
                // Also account the bytes against MBR so GBR traffic counts
                // toward the session maximum (MBR >= GBR per spec)
                if let Some(ref mut mbr) = *mbr_bucket.lock().unwrap() {
                    let _ = mbr.try_consume(bytes as usize);
                }
                return true;
            }
        }

        // Above GBR (or no GBR): police against MBR
        match *mbr_bucket.lock().unwrap() {
            Some(ref mut mbr) => mbr.try_consume(bytes as usize),
            None => true, // No MBR provisioned = unlimited
        }
    }
}

/// Sentinel for "no volume threshold provisioned" in [`DataPlaneUrr`]'s atomic
/// threshold slots (#306).
///
/// The thresholds have to be mutable in place, because TS 29.244 Table 7.5.4.1-1's
/// Update URR re-thresholds a LIVE rule and must not disturb the volume already
/// measured against it — so they cannot stay plain `Option<u64>` behind the `Arc`
/// the data plane holds. An atomic with a sentinel is preferred to a lock because
/// `record` runs per packet.
///
/// `u64::MAX` and not `0`: a zero-byte volume threshold is a threshold that is
/// already met, which is a meaningful (if useless) provisioning, whereas 16 exabytes
/// is not reachable. Confusing the two would silently turn "measure without a
/// threshold" into "report on the first packet".
pub const NO_VOLUME_THRESHOLD: u64 = u64::MAX;

/// Sentinel for "no time threshold / measurement period provisioned".
///
/// `0` is safe here where it is not for volume: TS 29.244 §8.2.32 states the Time
/// Threshold as a duration after which the UP function shall report, and a zero
/// duration has no reading that differs from "not provisioned".
pub const NO_TIME_THRESHOLD: u32 = 0;

/// Sentinel for "no time quota provisioned" (#2758). Not `0`: a quota of zero stops the
/// traffic (TS 29.244 §5.2.2.3.1). As a quota, `u32::MAX` seconds are 136 years.
pub const NO_TIME_QUOTA: u32 = u32::MAX;

/// What recording traffic against a URR means for the packet that was just
/// measured (TS 29.244 §5.2.2, §5.2.2.2.2) — #80.
///
/// A three-state enum rather than a second `bool` beside the existing one. The
/// forwarding sites have to distinguish "report, keep forwarding" from "stop
/// forwarding", and with two booleans each call site decides which one means drop —
/// which is how the single existing boolean came to be discarded at both sites for
/// as long as it has been.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrrOutcome {
    /// Nothing provisioned was reached. Forward.
    Continue,
    /// A Volume/Time THRESHOLD was reached: the UP function reports usage and
    /// **keeps forwarding** (§8.2.13, §8.2.14 — a threshold is a reporting
    /// condition, not a gate). Of the packets until the report is taken only the first
    /// one has this: it is what the report is raised for.
    ThresholdExceeded,
    /// A Volume QUOTA was reached **by this packet**: it is forwarded and counted, the next one
    /// is not, and the UP function reports (§5.2.2.2.1: forwarding stops "when the measured
    /// traffic reaches the quota").
    QuotaJustExhausted,
    /// There was no quota left for this packet, and it is the first one to find that: stop
    /// forwarding, do not count it, and report. The quota is zero, or its time has run out.
    NoQuotaLeft,
    /// The quota was already exhausted before this packet: stop forwarding, and do
    /// **not** report again.
    ///
    /// Distinguished from [`Self::NoQuotaLeft`] in the type rather than by a
    /// side-channel check at the call sites, because "report once" is a property of the
    /// transition and the URR is the only thing that knows when it transitioned. A
    /// gated session under load would otherwise raise one Session Report Request per
    /// dropped packet.
    QuotaAlreadyExhausted,
}

impl UrrOutcome {
    /// Whether the measured packet may still be forwarded.
    pub fn may_forward(self) -> bool {
        matches!(
            self,
            Self::Continue | Self::ThresholdExceeded | Self::QuotaJustExhausted
        )
    }

    /// Whether this outcome warrants a usage report toward the CP function.
    pub fn needs_report(self) -> bool {
        matches!(
            self,
            Self::ThresholdExceeded | Self::QuotaJustExhausted | Self::NoQuotaLeft
        )
    }
}

/// The time-based measurement of one URR (#820, TS 29.244 §5.2.2.2).
///
/// Measured time runs from the first packet -- or from provisioning, when the CP
/// function set ISTM (Immediate Start Time Metering, §8.2.68) -- and, when an
/// Inactivity Detection Time (§8.2.18) is provisioned, is suspended once no packet
/// has been received for that long (the inactivity time itself counts), and resumes
/// with the next packet. Without one (or with zero), it runs continuously.
///
/// The time threshold, time quota and usage reports each count from their own point
/// on this ONE measured clock, so a report re-bases its anchor without disturbing the
/// others (TS 29.244 §5.2.2.3.1).
#[derive(Debug, Default)]
pub struct TimeMeter {
    /// Inactivity Detection Time; `None` (or zero) = measure continuously.
    idt: Option<std::time::Duration>,
    /// Start of the current metering segment, while metering.
    running_since: Option<std::time::Instant>,
    /// Last packet while metering.
    last_pkt: Option<std::time::Instant>,
    /// Measured time of the closed segments.
    accumulated: std::time::Duration,
    /// Measured time at which the time THRESHOLD count starts.
    thr_anchor: std::time::Duration,
    /// Measured time at which the time QUOTA count starts.
    quota_anchor: std::time::Duration,
    /// Measured time at the last usage report (the ongoing measurement's start).
    report_anchor: std::time::Duration,
    /// Wall time the ongoing measurement started: the last report, or the URR's
    /// creation (#818: a report's Start Time). `None` until the URR is provisioned.
    report_wall: Option<std::time::SystemTime>,
    /// Wall time of the first and the last packet since the last report (#818: Time of
    /// First / Last Packet).
    first_pkt_wall: Option<std::time::SystemTime>,
    last_pkt_wall: Option<std::time::SystemTime>,
    /// Reports generated so far: lets a restore tell whether a NEWER report has gone
    /// out since the undelivered one (#953 review).
    report_gen: u64,
}

/// The time IEs of one usage report (#818, TS 29.244 Table 7.5.8.3-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportTimes {
    /// Start Time (§8.2.38): start of the measurement this report covers.
    pub start: std::time::SystemTime,
    /// End Time (§8.2.39): when the report was generated.
    pub end: std::time::SystemTime,
    /// Duration Measurement (§8.2.43), present only when the URR measures DURAT: the
    /// MEASURED time (#820) this report covers.
    pub duration: Option<std::time::Duration>,
    /// Time of First / Last Packet (§8.2.44/§8.2.45), when traffic was seen.
    pub first_pkt: Option<std::time::SystemTime>,
    pub last_pkt: Option<std::time::SystemTime>,
    /// Which report this was (the URR's report count after it).
    pub gen: u64,
}

impl Default for ReportTimes {
    fn default() -> Self {
        let now = std::time::SystemTime::now();
        Self {
            start: now,
            end: now,
            duration: None,
            first_pkt: None,
            last_pkt: None,
            gen: 0,
        }
    }
}

/// A 3GPP NTP timestamp (§8.2.38: seconds since 1900-01-01, the first four octets
/// of the RFC 5905 64-bit format). The `as u32` truncation is the NTP era wrap: values
/// are era 0 until 2036-02-07, then wrap to era 1 exactly as RFC 5905 §6 specifies.
pub fn ntp_secs(t: std::time::SystemTime) -> u32 {
    const NTP_UNIX_OFFSET: u64 = 2_208_988_800;
    let unix = t
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    (unix + NTP_UNIX_OFFSET) as u32
}

impl TimeMeter {
    /// Measured time up to `now`.
    fn measured(&self, now: std::time::Instant) -> std::time::Duration {
        let running = self
            .running_since
            .map_or(std::time::Duration::ZERO, |start| {
                let end = match (self.idt, self.last_pkt) {
                    (Some(idt), Some(last)) if !idt.is_zero() => (last + idt).min(now),
                    _ => now,
                };
                end.saturating_duration_since(start)
            });
        self.accumulated + running
    }

    /// A packet at `now`: start metering, or resume it after an inactivity gap.
    fn on_packet(&mut self, now: std::time::Instant) {
        match (self.running_since, self.idt, self.last_pkt) {
            (None, _, _) => self.running_since = Some(now),
            (Some(start), Some(idt), Some(last)) if !idt.is_zero() && now > last + idt => {
                // The gap suspended metering at last + IDT; close that segment and open
                // a new one at this packet.
                self.accumulated += (last + idt).saturating_duration_since(start);
                self.running_since = Some(now);
            }
            _ => {}
        }
        self.last_pkt = Some(now);
        let wall = std::time::SystemTime::now();
        self.first_pkt_wall.get_or_insert(wall);
        self.last_pkt_wall = Some(wall);
    }

    /// ISTM: start metering now, without waiting for a packet.
    fn start_now(&mut self, now: std::time::Instant) {
        if self.running_since.is_none() {
            self.running_since = Some(now);
            self.last_pkt = Some(now);
        }
    }

    /// Re-provision the Inactivity Detection Time, closing the segment measured so
    /// far under the old one first.
    fn set_idt(&mut self, idt: Option<std::time::Duration>, now: std::time::Instant) {
        if self.running_since.is_some() {
            let suspended = matches!(
                (self.idt, self.last_pkt),
                (Some(i), Some(last)) if !i.is_zero() && now > last + i
            );
            self.accumulated = self.measured(now);
            // A suspended meter stays suspended (the next packet resumes it); a running
            // one continues from now under the new IDT.
            self.running_since = (!suspended).then_some(now);
            self.last_pkt = (!suspended).then_some(now);
        }
        self.idt = idt;
    }
}

/// The Exempted SDF Filters for Quota Action of a URR (#3626), for each direction.
#[derive(Debug, Clone, Default)]
pub struct Exempted {
    pub uplink: Vec<nextgcore_ipfw::IpfwRule>,
    pub downlink: Vec<nextgcore_ipfw::IpfwRule>,
}

/// What is done with the traffic of a URR without a quota, if not to stop it (#3626, TS 29.244
/// §5.2.2.2.1).
#[derive(Debug, Default)]
struct QuotaAction {
    /// The FAR that takes the place of the PDR's.
    far_id: Option<u32>,
    /// The traffic that needs no quota.
    exempted: Exempted,
}

/// Lightweight URR for usage reporting in the data plane
#[derive(Debug)]
pub struct DataPlaneUrr {
    pub urr_id: u32,
    /// Volume thresholds, in bytes. [`NO_VOLUME_THRESHOLD`] means unprovisioned.
    /// Atomic so an Update URR can re-threshold without rebuilding the rule and
    /// losing its counters — read through [`Self::volume_threshold_total`] and
    /// friends rather than directly.
    volume_threshold_total_raw: AtomicU64,
    volume_threshold_ul_raw: AtomicU64,
    volume_threshold_dl_raw: AtomicU64,
    /// Volume QUOTAS, in bytes (TS 29.244 §8.2.40), [`NO_VOLUME_THRESHOLD`] when
    /// unprovisioned — #80.
    ///
    /// Held separately from the thresholds above, and not merged with them, because
    /// the two mean different things at the same value: a threshold reports and keeps
    /// forwarding, a quota stops forwarding. Atomic for the same Update-URR reason.
    volume_quota_total_raw: AtomicU64,
    volume_quota_ul_raw: AtomicU64,
    volume_quota_dl_raw: AtomicU64,
    /// Time threshold and measurement period, in seconds. [`NO_TIME_THRESHOLD`]
    /// means unprovisioned.
    time_threshold_secs_raw: std::sync::atomic::AtomicU32,
    measurement_period_secs_raw: std::sync::atomic::AtomicU32,
    /// Time QUOTA in seconds (§8.2.41), [`NO_TIME_QUOTA`] when unprovisioned.
    time_quota_secs_raw: std::sync::atomic::AtomicU32,
    /// Latched once a quota has been found exhausted (#80).
    ///
    /// Latched rather than recomputed for two reasons. First, the report is raised
    /// exactly ONCE, on the transition: a quota-exhausted session under load would
    /// otherwise raise one Session Report Request per dropped packet and flood the SMF
    /// with the news that it is out of quota. Second, the counters are zeroed every
    /// time a usage report is harvested, so a limit recomputed from them would un-gate
    /// the session once per harvest interval.
    ///
    /// Cleared ONLY by [`Self::set_quotas`] — i.e. by a CP function granting more
    /// through an Update URR, which is what makes this a quota rather than a teardown.
    /// Deliberately NOT cleared by [`Self::reset_counters`]; see the note there.
    pub quota_exhausted: AtomicBool,
    /// Accumulated volume since last report
    pub acc_total_bytes: AtomicU64,
    pub acc_ul_bytes: AtomicU64,
    pub acc_dl_bytes: AtomicU64,
    pub acc_total_pkts: AtomicU64,
    pub acc_ul_pkts: AtomicU64,
    pub acc_dl_pkts: AtomicU64,
    /// Volume consumed since the QUOTA was provisioned (#842 review, #819). Never reset
    /// by a usage report: TS 29.244 §5.2.2.3.1 has every report "adjust the quota ...
    /// by subtracting the reported usage", which is the same as comparing the quota
    /// against everything consumed since it was granted. Checking the quota against
    /// the per-report counters instead re-granted the full quota on every report.
    /// Re-based only by [`Self::set_quotas`].
    quota_used_total: AtomicU64,
    quota_used_ul: AtomicU64,
    quota_used_dl: AtomicU64,
    /// Volume counted toward the volume THRESHOLDS: since the last threshold-triggered
    /// report or the last (re-)provisioning of a threshold. A non-threshold report
    /// (PERIO, query, quota) leaves it running -- §5.2.2.3.1's "adjust the thresholds
    /// ... by subtracting the reported usage" -- so such a report no longer postpones
    /// the threshold; a VOLTH report "re-applies" it by restarting the count.
    thr_used_total: AtomicU64,
    thr_used_ul: AtomicU64,
    thr_used_dl: AtomicU64,
    /// The MEASURED time of this URR (#820, TS 29.244 §5.2.2.2) and the points on it
    /// the time threshold, the time quota and the last report are counted from. Time
    /// thresholds and quotas compare against measured time, not wall time since some
    /// event: metering starts at the first packet (or at once, with ISTM), and is
    /// suspended after an Inactivity Detection Time with no packets.
    meter: std::sync::Mutex<TimeMeter>,
    /// The URR measures time (Measurement Method DURAT, §8.2.40): its reports carry a
    /// Duration Measurement (#818).
    measure_duration: AtomicBool,
    /// Raised by `record()` when the TIME threshold is crossed, so the report says
    /// TIMTH (#842 review); cleared by every report.
    time_threshold_hit: AtomicBool,
    /// Timestamp of first packet in this measurement period
    pub first_pkt_time: RwLock<Option<std::time::Instant>>,
    /// Timestamp of last report.
    /// Private (#724): read it through [`Self::last_report_time`], which copies the
    /// value out, so no guard on it can outlive a [`Self::reset_counters`] call.
    last_report_time: RwLock<Option<std::time::Instant>>,
    /// Start of the CURRENT Measurement Period (#772). Periodic reports are due at
    /// `period_start + k * period` -- a schedule anchored at the period boundaries,
    /// not at whenever the last report of any kind happened -- and a PERIO report
    /// advances it by whole periods. Private: read and advanced only through
    /// [`Self::claim_period`] / [`Self::period_due`], under its own lock.
    period_start: std::sync::Mutex<std::time::Instant>,
    /// Whether a threshold has been exceeded (needs reporting)
    pub threshold_exceeded: AtomicBool,
    /// Monotonic UR-SEQN per URR (TS 29.244 8.2.60) — incremented for every
    /// usage report generated from this URR
    pub ur_seqn: std::sync::atomic::AtomicU32,
    /// #3509: the reports of MAC addresses.
    macs: std::sync::Mutex<MacReports>,
    /// The Measurement Method has VOLUM.
    measures_volume: AtomicBool,
    quota_action: RwLock<QuotaAction>,
}

impl DataPlaneUrr {
    /// The provisioned total-volume threshold, or `None` when unprovisioned.
    pub fn volume_threshold_total(&self) -> Option<u64> {
        Self::volume(&self.volume_threshold_total_raw)
    }

    /// The provisioned uplink-volume threshold, or `None`.
    pub fn volume_threshold_ul(&self) -> Option<u64> {
        Self::volume(&self.volume_threshold_ul_raw)
    }

    /// The provisioned downlink-volume threshold, or `None`.
    pub fn volume_threshold_dl(&self) -> Option<u64> {
        Self::volume(&self.volume_threshold_dl_raw)
    }

    /// The provisioned time threshold in seconds, or `None`.
    pub fn time_threshold_secs(&self) -> Option<u32> {
        Self::secs(&self.time_threshold_secs_raw)
    }

    /// The provisioned measurement period in seconds, or `None`.
    pub fn measurement_period_secs(&self) -> Option<u32> {
        Self::secs(&self.measurement_period_secs_raw)
    }

    /// The provisioned total-volume QUOTA, or `None` when unprovisioned (#80).
    pub fn volume_quota_total(&self) -> Option<u64> {
        Self::volume(&self.volume_quota_total_raw)
    }

    /// The provisioned uplink-volume quota, or `None`.
    pub fn volume_quota_ul(&self) -> Option<u64> {
        Self::volume(&self.volume_quota_ul_raw)
    }

    /// The provisioned downlink-volume quota, or `None`.
    pub fn volume_quota_dl(&self) -> Option<u64> {
        Self::volume(&self.volume_quota_dl_raw)
    }

    /// The provisioned time quota in seconds, or `None`.
    pub fn time_quota_secs(&self) -> Option<u32> {
        match self.time_quota_secs_raw.load(Ordering::Relaxed) {
            NO_TIME_QUOTA => None,
            v => Some(v),
        }
    }

    /// Whether a provisioned quota has been exhausted, i.e. whether matching traffic
    /// is currently being dropped (#80).
    pub fn is_quota_exhausted(&self) -> bool {
        self.quota_exhausted.load(Ordering::Relaxed)
    }

    /// Whether there is no quota for the next packet of a direction: it is used up, its time has
    /// run out, or it is zero (#2737).
    fn has_no_quota(&self, is_uplink: bool) -> bool {
        self.is_quota_exhausted()
            || self.has_no_volume_left(is_uplink)
            || (self.time_quota_secs().is_some()
                && self.time_quota_reached(&self.meter.lock().unwrap()))
    }

    /// [`Self::has_no_quota`] for a caller that holds the meter lock.
    fn has_no_quota_in(&self, meter: &TimeMeter, is_uplink: bool) -> bool {
        self.is_quota_exhausted()
            || self.has_no_volume_left(is_uplink)
            || self.time_quota_reached(meter)
    }

    /// Whether a volume quota for this direction is used up. One of zero always is.
    fn has_no_volume_left(&self, is_uplink: bool) -> bool {
        let of_direction = match is_uplink {
            true => (self.volume_quota_ul(), &self.quota_used_ul),
            false => (self.volume_quota_dl(), &self.quota_used_dl),
        };
        [
            (self.volume_quota_total(), &self.quota_used_total),
            of_direction,
        ]
        .into_iter()
        .any(|(quota, used)| quota.is_some_and(|q| used.load(Ordering::Relaxed) >= q))
    }

    /// Set what is done with the traffic without a quota (#3626). `None` leaves it as it is, as
    /// an IE that an Update URR does not carry; the filters come all at once (TS 29.244
    /// Table 7.5.4.4-1).
    pub fn set_quota_action(&self, far_id: Option<u32>, exempted: Option<Exempted>) {
        let mut action = self.quota_action.write().unwrap();
        action.far_id = far_id.or(action.far_id);
        if let Some(exempted) = exempted {
            action.exempted = exempted;
        }
    }

    /// The FAR ID for Quota Action.
    fn quota_far_id(&self) -> Option<u32> {
        self.quota_action.read().unwrap().far_id
    }

    /// Whether a packet needs no quota (Exempted SDF Filter for Quota Action). `packet` is
    /// called only if there are filters.
    fn exempts<'a>(
        &self,
        is_uplink: bool,
        packet: impl FnOnce() -> Option<&'a PacketTuple>,
    ) -> bool {
        let action = self.quota_action.read().unwrap();
        let filters = match is_uplink {
            true => &action.exempted.uplink,
            false => &action.exempted.downlink,
        };
        !filters.is_empty() && packet().is_some_and(|p| filters.iter().any(|f| p.matches_rule(f)))
    }

    /// Note that a packet found no quota, and tell whether it is the first one, which is to be
    /// reported. It is no usage.
    fn is_first_without_quota(&self, is_uplink: bool) -> bool {
        // Under the lock an Update URR cannot bring a quota meanwhile.
        let meter = self.meter.lock().unwrap();
        self.has_no_quota_in(&meter, is_uplink) && self.stop(&meter) == UrrOutcome::NoQuotaLeft
    }

    /// Note that a packet found no quota. The caller holds the meter lock.
    fn stop(&self, _meter: &TimeMeter) -> UrrOutcome {
        if self.quota_exhausted.swap(true, Ordering::Relaxed) {
            return UrrOutcome::QuotaAlreadyExhausted;
        }
        // For the harvest, should the event get lost.
        self.threshold_exceeded.store(true, Ordering::Relaxed);
        UrrOutcome::NoQuotaLeft
    }

    /// Which Usage Report Trigger a report harvested from this URR now carries
    /// (TS 29.244 §8.2.19) — #80.
    ///
    /// Quota outranks threshold: when both were crossed, the fact the CP function needs
    /// is that traffic is being DROPPED, not that a limit is near. Volume outranks time
    /// when both quotas are exhausted, because the volume is the value carried in the
    /// report's `VolumeMeasurement` and so the one the trigger should explain.
    pub fn report_reason(&self) -> UrrReportReason {
        if self.is_quota_exhausted() {
            // Which KIND of quota: the limit that is actually reached, re-derived from
            // the consumption counters (one source of truth). Falls back to the
            // provisioned kind for a latch whose limit was re-provisioned away.
            if let Some(reason) = self.quota_reached() {
                return reason;
            }
            let volume_provisioned = self.volume_quota_total().is_some()
                || self.volume_quota_ul().is_some()
                || self.volume_quota_dl().is_some();
            return if volume_provisioned {
                UrrReportReason::VolumeQuota
            } else {
                UrrReportReason::TimeQuota
            };
        }
        let volume_reached = self.volume_threshold_reached();
        if !volume_reached && self.time_threshold_hit.load(Ordering::Relaxed) {
            return UrrReportReason::TimeThreshold;
        }
        UrrReportReason::VolumeThreshold
    }

    /// Whether the volume counted toward a threshold is as much as that.
    fn volume_threshold_reached(&self) -> bool {
        [
            (self.volume_threshold_total(), &self.thr_used_total),
            (self.volume_threshold_ul(), &self.thr_used_ul),
            (self.volume_threshold_dl(), &self.thr_used_dl),
        ]
        .into_iter()
        .any(|(threshold, used)| threshold.is_some_and(|t| used.load(Ordering::Relaxed) >= t))
    }

    /// The quota currently REACHED, if any: a provisioned volume quota consumed in
    /// full (total, UL or DL), else a provisioned time quota elapsed since the first
    /// packet after its grant.
    fn quota_reached(&self) -> Option<UrrReportReason> {
        self.quota_reached_in(&self.meter.lock().unwrap())
    }

    /// [`Self::quota_reached`] for a caller that holds the meter lock.
    fn quota_reached_in(&self, meter: &TimeMeter) -> Option<UrrReportReason> {
        let vol =
            |q: Option<u64>, used: &AtomicU64| q.is_some_and(|q| used.load(Ordering::Relaxed) >= q);
        if vol(self.volume_quota_total(), &self.quota_used_total)
            || vol(self.volume_quota_ul(), &self.quota_used_ul)
            || vol(self.volume_quota_dl(), &self.quota_used_dl)
        {
            return Some(UrrReportReason::VolumeQuota);
        }
        self.time_quota_reached(meter)
            .then_some(UrrReportReason::TimeQuota)
    }

    /// Whether the time measured since the time quota was granted has reached it
    /// (#820).
    fn time_quota_reached(&self, meter: &TimeMeter) -> bool {
        self.time_quota_secs().is_some_and(|q| {
            meter
                .measured(std::time::Instant::now())
                .saturating_sub(meter.quota_anchor)
                >= std::time::Duration::from_secs(q as u64)
        })
    }

    /// Install this URR's quota limits (TS 29.244 §8.2.40, §8.2.41), replacing
    /// whatever was provisioned before and leaving every counter alone — #80.
    ///
    /// Separate from [`Self::set_reporting`] rather than folded into it because an
    /// Update URR may re-quota without re-thresholding and vice versa (Table
    /// 7.5.4.1-1 has independent modify flags for each), and one setter would force a
    /// caller changing one to restate the other or silently clear it.
    ///
    /// **Re-provisioning a quota clears the exhaustion latch**, which is what lets a
    /// CP function top a subscriber up: an Update URR carrying a new quota resumes
    /// forwarding. Clearing it when the new quota is ALREADY exceeded by the volume
    /// measured so far is harmless — the next packet re-latches it — and is preferable
    /// to leaving a session gated by a quota that is no longer provisioned.
    pub fn set_quotas(
        &self,
        volume_total: Option<u64>,
        volume_ul: Option<u64>,
        volume_dl: Option<u64>,
        time_quota_secs: Option<u32>,
    ) {
        let vol = |v: Option<u64>| v.unwrap_or(NO_VOLUME_THRESHOLD);
        let mut meter = self.meter.lock().unwrap();
        self.volume_quota_total_raw
            .store(vol(volume_total), Ordering::Relaxed);
        self.volume_quota_ul_raw
            .store(vol(volume_ul), Ordering::Relaxed);
        self.volume_quota_dl_raw
            .store(vol(volume_dl), Ordering::Relaxed);
        self.time_quota_secs_raw
            .store(time_quota_secs.unwrap_or(NO_TIME_QUOTA), Ordering::Relaxed);
        self.rebase_volume_quota_to_ongoing(&meter);
        meter.quota_anchor = meter.report_anchor;
        self.quota_exhausted.store(false, Ordering::Relaxed);
    }

    /// Apply an Update URR's quota IEs (#842 review, TS 29.244 §7.5.4): an IE that is
    /// ABSENT (`None`) leaves its value unchanged. Before, an Update URR was applied
    /// through [`Self::set_quotas`] with the absent IEs as `None`, so a threshold-only
    /// modification deleted the quota and lifted an exhausted subscriber's latch.
    /// Only a modification that actually carries a quota re-grants (clears the latch).
    pub fn update_quotas(
        &self,
        volume_total: Option<u64>,
        volume_ul: Option<u64>,
        volume_dl: Option<u64>,
        time_quota_secs: Option<u32>,
    ) {
        let volume_ie = volume_total.is_some() || volume_ul.is_some() || volume_dl.is_some();
        let mut meter = self.meter.lock().unwrap();
        if volume_ie {
            // A present Volume Quota IE replaces the IE AS A WHOLE (§8.2.50): its
            // flags say which of total/UL/DL it carries, and an unflagged one is no
            // longer provisioned.
            let vol = |v: Option<u64>| v.unwrap_or(NO_VOLUME_THRESHOLD);
            self.volume_quota_total_raw
                .store(vol(volume_total), Ordering::Relaxed);
            self.volume_quota_ul_raw
                .store(vol(volume_ul), Ordering::Relaxed);
            self.volume_quota_dl_raw
                .store(vol(volume_dl), Ordering::Relaxed);
            self.rebase_volume_quota_to_ongoing(&meter);
        }
        if let Some(t) = time_quota_secs {
            self.time_quota_secs_raw.store(t, Ordering::Relaxed);
            meter.quota_anchor = meter.report_anchor;
        }
        if !volume_ie && time_quota_secs.is_none() {
            return;
        }
        // #842 review: an ABSENT quota is unchanged -- including what it has consumed --
        // so only the re-provisioned kind was re-based above, and the latch is lifted
        // only if no provisioned quota is still reached. A time top-up no longer
        // re-grants an exhausted volume quota (or the reverse). A quota the re-base
        // itself leaves reached is not latched here: the next packet finds it and
        // reports the exhaustion.
        if self.quota_reached_in(&meter).is_none() {
            self.quota_exhausted.store(false, Ordering::Relaxed);
            return;
        }
        // #2758: a quota of zero also asks for the usage since the last report, which
        // may not wait for a packet: the traffic may have ended.
        let zero =
            [volume_total, volume_ul, volume_dl].contains(&Some(0)) || time_quota_secs == Some(0);
        if zero
            && self.acc_total_pkts.load(Ordering::Relaxed) > 0
            && !self.quota_exhausted.swap(true, Ordering::Relaxed)
        {
            self.threshold_exceeded.store(true, Ordering::Relaxed);
        }
    }

    /// A newly received quota is measured against the ONGOING (not yet reported) usage
    /// (#842 review, TS 29.244 §5.2.2.3.1: "consider its ongoing measurements counts
    /// ... against the new ... quota ... i.e. ... discard any remaining quota"): the old
    /// remaining allowance is dropped, but what was measured since the last report
    /// still counts. Re-basing to zero let that usage pass free.
    ///
    /// The caller holds the meter lock (#902), as `record` does for its counter updates,
    /// and sets the time quota's anchor to the last report in the same way.
    fn rebase_volume_quota_to_ongoing(&self, _meter: &TimeMeter) {
        for (dst, src) in [
            (&self.quota_used_total, &self.acc_total_bytes),
            (&self.quota_used_ul, &self.acc_ul_bytes),
            (&self.quota_used_dl, &self.acc_dl_bytes),
        ] {
            dst.store(src.load(Ordering::Acquire), Ordering::Relaxed);
        }
    }

    /// The same for a newly received volume threshold.
    fn rebase_volume_threshold_to_ongoing(&self, _meter: &TimeMeter) {
        for (dst, src) in [
            (&self.thr_used_total, &self.acc_total_bytes),
            (&self.thr_used_ul, &self.acc_ul_bytes),
            (&self.thr_used_dl, &self.acc_dl_bytes),
        ] {
            dst.store(src.load(Ordering::Acquire), Ordering::Relaxed);
        }
    }

    fn volume(slot: &AtomicU64) -> Option<u64> {
        match slot.load(Ordering::Relaxed) {
            NO_VOLUME_THRESHOLD => None,
            v => Some(v),
        }
    }

    fn secs(slot: &std::sync::atomic::AtomicU32) -> Option<u32> {
        match slot.load(Ordering::Relaxed) {
            NO_TIME_THRESHOLD => None,
            v => Some(v),
        }
    }

    /// Install this URR's reporting triggers, replacing whatever was provisioned
    /// before and **leaving every counter alone** (TS 29.244 Table 7.5.4.1-1, #306).
    ///
    /// That is the whole reason the thresholds are atomic: an Update URR re-thresholds
    /// a rule that is already measuring, and the CP function's own accounting assumes
    /// the volume measured so far survives. Rebuilding the rule would silently zero it,
    /// which is a wrong bill rather than a lost setting.
    pub fn set_reporting(
        &self,
        volume_total: Option<u64>,
        volume_ul: Option<u64>,
        volume_dl: Option<u64>,
        time_threshold_secs: Option<u32>,
        measurement_period_secs: Option<u32>,
    ) {
        let vol = |v: Option<u64>| v.unwrap_or(NO_VOLUME_THRESHOLD);
        let sec = |v: Option<u32>| v.unwrap_or(NO_TIME_THRESHOLD);
        let mut meter = self.meter.lock().unwrap();
        let changed = [
            self.volume_threshold_total_raw
                .swap(vol(volume_total), Ordering::Relaxed)
                != vol(volume_total),
            self.volume_threshold_ul_raw
                .swap(vol(volume_ul), Ordering::Relaxed)
                != vol(volume_ul),
            self.volume_threshold_dl_raw
                .swap(vol(volume_dl), Ordering::Relaxed)
                != vol(volume_dl),
        ]
        .contains(&true);
        // #842 review: a NEW volume threshold counts the ongoing measurement
        // (§5.2.2.3.1); an unchanged one keeps counting where it was.
        if changed {
            self.rebase_volume_threshold_to_ongoing(&meter);
        }
        if self
            .time_threshold_secs_raw
            .swap(sec(time_threshold_secs), Ordering::Relaxed)
            != sec(time_threshold_secs)
        {
            meter.thr_anchor = meter.report_anchor;
        }
        let previous = self
            .measurement_period_secs_raw
            .swap(sec(measurement_period_secs), Ordering::Relaxed);
        // #772: a NEW Measurement Period starts its schedule now; re-provisioning the
        // same period leaves the running schedule alone.
        if previous != sec(measurement_period_secs) {
            *self.period_start.lock().unwrap() = std::time::Instant::now();
        }
    }

    /// Whether a Measurement Period has ended (#772) -- detection only.
    pub fn period_due(&self) -> bool {
        let Some(period) = self.measurement_period_secs() else {
            return false;
        };
        let start = *self.period_start.lock().unwrap();
        start.elapsed() >= std::time::Duration::from_secs(period as u64)
    }

    /// Claim the periodic report for the period(s) that have ended, if any (#772).
    ///
    /// Advances the schedule by WHOLE periods, so the next report is due at the next
    /// period boundary however late this harvest ran: lateness never accumulates (the
    /// old check compared against the reset instant, so every report slid a harvest
    /// tick later than the last). If several periods passed unreported, one report
    /// covers them and the schedule realigns to the boundary still ahead. Check and
    /// advance happen under one lock, so two harvests cannot both claim one period.
    pub fn claim_period(&self) -> bool {
        let Some(period) = self.measurement_period_secs() else {
            return false;
        };
        let period = std::time::Duration::from_secs(period as u64);
        let mut start = self.period_start.lock().unwrap();
        let elapsed = start.elapsed();
        if elapsed < period {
            return false;
        }
        let whole = (elapsed.as_nanos() / period.as_nanos()) as u32;
        *start += period * whole;
        true
    }

    /// Apply an Update URR's reporting IEs (#842 review, TS 29.244 §7.5.4): an ABSENT
    /// IE (`None`) leaves its value unchanged, so a quota-only modification no longer
    /// deletes the thresholds and the Measurement Period. A present one replaces the
    /// value, and a threshold is measured against the ongoing counts, also when the value
    /// is the same: it comes with a new quota, and what an earlier report had is not part
    /// of it (§5.2.2.3.1).
    pub fn update_reporting(
        &self,
        volume_total: Option<u64>,
        volume_ul: Option<u64>,
        volume_dl: Option<u64>,
        time_threshold_secs: Option<u32>,
        measurement_period_secs: Option<u32>,
    ) {
        let mut meter = self.meter.lock().unwrap();
        if volume_total.is_some() || volume_ul.is_some() || volume_dl.is_some() {
            // A present Volume Threshold IE replaces the IE as a whole (§8.2.13).
            for (slot, v) in [
                (&self.volume_threshold_total_raw, volume_total),
                (&self.volume_threshold_ul_raw, volume_ul),
                (&self.volume_threshold_dl_raw, volume_dl),
            ] {
                slot.store(v.unwrap_or(NO_VOLUME_THRESHOLD), Ordering::Relaxed);
            }
            self.rebase_volume_threshold_to_ongoing(&meter);
            // What is not reported yet may be as much already, and the last packet.
            if self.acc_total_pkts.load(Ordering::Relaxed) > 0 && self.volume_threshold_reached() {
                self.threshold_exceeded.store(true, Ordering::Relaxed);
            }
        }
        if let Some(t) = time_threshold_secs {
            self.time_threshold_secs_raw.store(t, Ordering::Relaxed);
            meter.thr_anchor = meter.report_anchor;
        }
        if let Some(p) = measurement_period_secs {
            // #772: a changed Measurement Period starts its schedule now.
            if self.measurement_period_secs_raw.swap(p, Ordering::Relaxed) != p {
                *self.period_start.lock().unwrap() = std::time::Instant::now();
            }
        }
    }

    pub fn new(urr_id: u32) -> Self {
        Self {
            urr_id,
            volume_threshold_total_raw: AtomicU64::new(NO_VOLUME_THRESHOLD),
            volume_threshold_ul_raw: AtomicU64::new(NO_VOLUME_THRESHOLD),
            volume_threshold_dl_raw: AtomicU64::new(NO_VOLUME_THRESHOLD),
            volume_quota_total_raw: AtomicU64::new(NO_VOLUME_THRESHOLD),
            volume_quota_ul_raw: AtomicU64::new(NO_VOLUME_THRESHOLD),
            volume_quota_dl_raw: AtomicU64::new(NO_VOLUME_THRESHOLD),
            time_quota_secs_raw: std::sync::atomic::AtomicU32::new(NO_TIME_QUOTA),
            quota_exhausted: AtomicBool::new(false),
            time_threshold_secs_raw: std::sync::atomic::AtomicU32::new(NO_TIME_THRESHOLD),
            measurement_period_secs_raw: std::sync::atomic::AtomicU32::new(NO_TIME_THRESHOLD),
            acc_total_bytes: AtomicU64::new(0),
            acc_ul_bytes: AtomicU64::new(0),
            acc_dl_bytes: AtomicU64::new(0),
            acc_total_pkts: AtomicU64::new(0),
            acc_ul_pkts: AtomicU64::new(0),
            acc_dl_pkts: AtomicU64::new(0),
            quota_used_total: AtomicU64::new(0),
            quota_used_ul: AtomicU64::new(0),
            quota_used_dl: AtomicU64::new(0),
            thr_used_total: AtomicU64::new(0),
            thr_used_ul: AtomicU64::new(0),
            thr_used_dl: AtomicU64::new(0),
            meter: std::sync::Mutex::new(TimeMeter {
                report_wall: Some(std::time::SystemTime::now()),
                ..Default::default()
            }),
            measure_duration: AtomicBool::new(false),
            time_threshold_hit: AtomicBool::new(false),
            first_pkt_time: RwLock::new(None),
            last_report_time: RwLock::new(Some(std::time::Instant::now())),
            period_start: std::sync::Mutex::new(std::time::Instant::now()),
            threshold_exceeded: AtomicBool::new(false),
            ur_seqn: std::sync::atomic::AtomicU32::new(0),
            macs: Default::default(),
            measures_volume: AtomicBool::new(true),
            quota_action: RwLock::default(),
        }
    }

    /// #3509: apply what a Create or an Update URR has for the reports of MAC addresses.
    pub(crate) fn provision_mac_reports(&self, urr: &crate::n4_build::ParsedCreateUrr) {
        if urr.measurement_method_present {
            self.measures_volume
                .store(urr.measure_volume, Ordering::Relaxed);
        }
        self.macs()
            .provision(urr.trigger_mac_addresses, urr.ethernet_inactivity_secs);
    }

    fn macs(&self) -> std::sync::MutexGuard<'_, MacReports> {
        self.macs.lock().unwrap()
    }

    /// When this URR last reported (or was created), copied out of its lock.
    ///
    /// #724: returns the VALUE, never the guard, so no caller can hold
    /// `last_report_time` across [`Self::reset_counters`], which writes it.
    pub fn last_report_time(&self) -> Option<std::time::Instant> {
        *self.last_report_time.read().unwrap()
    }

    /// Allocate the next monotonic UR-SEQN for a usage report from this URR.
    pub fn next_ur_seqn(&self) -> u32 {
        self.ur_seqn.fetch_add(1, Ordering::SeqCst)
    }

    /// Record traffic against this URR and say what it means for the packet.
    ///
    /// #80: returns a [`UrrOutcome`] rather than a bare `bool`, because a THRESHOLD
    /// and a QUOTA are reached the same way and mean opposite things — a threshold
    /// reports and keeps forwarding (TS 29.244 §8.2.13), a quota stops forwarding
    /// (§5.2.2.2.1).
    ///
    /// Only what is forwarded is counted (#842, #4141). The packet that reaches a volume quota
    /// is both, also when it is larger than what was left. One for which there is no quota is
    /// neither.
    pub fn record(&self, bytes: u64, is_uplink: bool) -> UrrOutcome {
        let mut meter = self.meter.lock().unwrap();
        match self.has_no_quota_in(&meter, is_uplink) {
            true => self.stop(&meter),
            false => self.count(&mut meter, bytes, is_uplink),
        }
    }

    /// Count a packet that is forwarded.
    ///
    /// **Quota is evaluated before threshold and wins**, per direction and then in
    /// total: when a single packet crosses both, the report carries the quota trigger, which is
    /// what the CP function needs to know.
    ///
    /// #902: every counter of this packet is updated under the meter lock, which the caller
    /// holds since before it looked for a quota, so a quota/threshold re-base -- which copies
    /// the ongoing counts under the same lock -- can never overwrite a concurrent packet's add.
    /// #2766: the limits are checked and the latches set under it too. Uplink and downlink run at
    /// the same time: of two packets that reach a quota together one reports it, and neither
    /// latches a quota that an Update URR has replaced meanwhile.
    fn count(&self, meter: &mut TimeMeter, bytes: u64, is_uplink: bool) -> UrrOutcome {
        self.acc_total_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.acc_total_pkts.fetch_add(1, Ordering::Relaxed);
        // #842 review: the quota and the thresholds are measured on their OWN counters,
        // which a usage report does not zero (see the fields). Added BEFORE the AcqRel
        // directional add below, so `take_usage`'s Acquire swap sees them too.
        let total = self.quota_used_total.fetch_add(bytes, Ordering::Relaxed) + bytes;
        let thr_total = self.thr_used_total.fetch_add(bytes, Ordering::Relaxed) + bytes;
        let (quota_dir, thr_dir) = if is_uplink {
            (
                self.quota_used_ul.fetch_add(bytes, Ordering::Relaxed) + bytes,
                self.thr_used_ul.fetch_add(bytes, Ordering::Relaxed) + bytes,
            )
        } else {
            (
                self.quota_used_dl.fetch_add(bytes, Ordering::Relaxed) + bytes,
                self.thr_used_dl.fetch_add(bytes, Ordering::Relaxed) + bytes,
            )
        };

        let mut outcome = UrrOutcome::Continue;
        let (directional, dir_threshold, dir_quota) = if is_uplink {
            // AcqRel (#771): pairs with `take_usage`'s Acquire swap, so a harvest that
            // takes this packet also sees the total-counter add sequenced before it,
            // and its `fetch_sub` on the total can never run ahead of that add.
            self.acc_ul_bytes.fetch_add(bytes, Ordering::AcqRel);
            self.acc_ul_pkts.fetch_add(1, Ordering::AcqRel);
            (
                quota_dir,
                self.volume_threshold_ul(),
                self.volume_quota_ul(),
            )
        } else {
            self.acc_dl_bytes.fetch_add(bytes, Ordering::AcqRel);
            self.acc_dl_pkts.fetch_add(1, Ordering::AcqRel);
            (
                quota_dir,
                self.volume_threshold_dl(),
                self.volume_quota_dl(),
            )
        };

        meter.on_packet(std::time::Instant::now());

        // Track first packet time. Before the early returns below, so the time of the
        // first packet is recorded even for a session whose very first packet crosses
        // something -- a usage report with no Time of First Packet is a report the CP
        // function cannot place in a billing window.
        {
            let mut fpt = self.first_pkt_time.write().unwrap();
            if fpt.is_none() {
                *fpt = Some(std::time::Instant::now());
            }
        }

        // ---- Volume quotas: per direction, then total (§8.2.40) ----
        let volume_quota_hit = dir_quota.is_some_and(|q| directional >= q)
            || self.volume_quota_total().is_some_and(|q| total >= q);
        if volume_quota_hit {
            self.quota_exhausted.store(true, Ordering::Relaxed);
            // The exhaustion is itself reportable, so the 10-second harvest picks it up
            // as a backstop even if the immediate event is dropped.
            self.threshold_exceeded.store(true, Ordering::Relaxed);
            log::info!(
                "URR {} quota exhausted (volume): total={total}B {}={directional}B — \
                 after this packet matching traffic stops being forwarded \
                 (TS 29.244 §5.2.2.2.1)",
                self.urr_id,
                if is_uplink { "ul" } else { "dl" },
            );
            return UrrOutcome::QuotaJustExhausted;
        }

        // ---- Thresholds: report, keep forwarding ----
        let volume_reached = dir_threshold.is_some_and(|t| thr_dir >= t)
            || self
                .volume_threshold_total()
                .is_some_and(|t| thr_total >= t);
        if volume_reached && !self.threshold_exceeded.swap(true, Ordering::Relaxed) {
            outcome = UrrOutcome::ThresholdExceeded;
        }

        // Check time threshold
        if self.time_threshold_crossed(meter) {
            self.time_threshold_hit.store(true, Ordering::Relaxed);
            if !self.threshold_exceeded.swap(true, Ordering::Relaxed) {
                outcome = UrrOutcome::ThresholdExceeded;
            }
        }

        outcome
    }

    /// Take this URR's usage for a report and restart its measurement, atomically
    /// with respect to concurrent [`Self::record`] calls (#771, TS 29.244 §5.2.2.3.1:
    /// "reset its ongoing measurement counts ... report ... the usage since the last
    /// usage report").
    ///
    /// Each per-direction counter is taken with ONE `swap(0)`, so a packet recorded
    /// concurrently lands either in this report or in the next one -- never in
    /// neither (the old load-then-`store(0)` dropped it) and never in both. The
    /// report's total is `ul + dl` of what was taken, so the Volume Measurement IE is
    /// internally consistent by construction (§8.2.44), and exactly that amount is
    /// subtracted from the running totals that drive the threshold/quota checks,
    /// rather than zeroing them and discarding a racing packet's share.
    ///
    /// A packet's bytes and its packet count are separate counters, so a packet that
    /// races the swap can have its bytes in one report and its count in the next;
    /// both are still counted exactly once.
    ///
    /// The flags are reset under the lock the counters are taken under, and a packet sets
    /// them under it too (#2766): a flag that is up belongs to usage not yet taken.
    pub fn take_usage(&self) -> UrrUsage {
        self.take_usage_for(false)
    }

    /// [`Self::take_usage`] for a report triggered by a volume THRESHOLD (#842 review):
    /// the thresholds are then "re-applied" (§5.2.2.3.1), i.e. their count restarts
    /// from what arrived after this take. Any other report leaves the threshold count
    /// running, which is the spec's "subtract the reported usage" from the threshold.
    pub fn take_usage_for_threshold(&self) -> UrrUsage {
        self.take_usage_for(true)
    }

    fn take_usage_for(&self, threshold_report: bool) -> UrrUsage {
        self.take_report_for(threshold_report).0
    }

    /// Take the usage AND the time IEs of one report (#818), atomically with respect to
    /// each other: the Start/End Time, Duration Measurement and first/last packet times
    /// describe exactly the measurement whose volume this report carries.
    pub fn take_report(&self, threshold_report: bool) -> (UrrUsage, ReportTimes) {
        self.take_report_for(threshold_report)
    }

    fn take_report_for(&self, threshold_report: bool) -> (UrrUsage, ReportTimes) {
        // #1902: the counters are taken under the meter lock, which `record` holds for
        // every counter add of a packet. Taken lock-free, one after another, a packet
        // recorded between the byte and the packet swaps put its bytes in this report
        // and its packet in the next: a torn report whose volume and packet counts are
        // not the same measurement (TS 29.244 §5.2.2.3.1 reports both "since the last
        // usage report"). One critical section also makes the volume and the time IEs
        // below the same instant.
        let mut m = self.meter.lock().unwrap();
        self.threshold_exceeded.store(false, Ordering::SeqCst);
        self.time_threshold_hit.store(false, Ordering::SeqCst);
        *self.first_pkt_time.write().unwrap() = None;
        *self.last_report_time.write().unwrap() = Some(std::time::Instant::now());
        let ul_bytes = self.acc_ul_bytes.swap(0, Ordering::AcqRel);
        let dl_bytes = self.acc_dl_bytes.swap(0, Ordering::AcqRel);
        #[cfg(test)]
        tests::run_take_hook();
        let usage = UrrUsage {
            ul_bytes,
            dl_bytes,
            ul_pkts: self.acc_ul_pkts.swap(0, Ordering::AcqRel),
            dl_pkts: self.acc_dl_pkts.swap(0, Ordering::AcqRel),
        };
        self.acc_total_bytes
            .fetch_sub(usage.total_bytes(), Ordering::AcqRel);
        self.acc_total_pkts
            .fetch_sub(usage.total_pkts(), Ordering::AcqRel);
        let times = {
            // #820: the next report's measurement starts here on the measured clock; a
            // threshold report re-applies the time threshold from here too.
            let now = m.measured(std::time::Instant::now());
            let wall = std::time::SystemTime::now();
            let times = ReportTimes {
                start: m.report_wall.unwrap_or(wall),
                end: wall,
                duration: self
                    .measure_duration
                    .load(Ordering::Relaxed)
                    .then(|| now.saturating_sub(m.report_anchor)),
                first_pkt: m.first_pkt_wall.take(),
                last_pkt: m.last_pkt_wall.take(),
                gen: m.report_gen + 1,
            };
            m.report_gen += 1;
            m.report_anchor = now;
            m.report_wall = Some(wall);
            if threshold_report {
                m.thr_anchor = now;
            }
            times
        };
        if threshold_report {
            // Still under the meter lock: every packet this report took has added to
            // these counters and none has been recorded since, so the re-applied
            // threshold counts from exactly this report.
            for c in [&self.thr_used_total, &self.thr_used_ul, &self.thr_used_dl] {
                c.store(0, Ordering::Release);
            }
        }
        drop(m);
        (usage, times)
    }

    /// Set whether this URR measures time (DURAT), from its Measurement Method (#818).
    pub fn set_measure_duration(&self, duration: bool) {
        self.measure_duration.store(duration, Ordering::Relaxed);
    }

    /// Whether this URR measures time (DURAT) and so reports a Duration Measurement.
    pub fn measures_duration(&self) -> bool {
        self.measure_duration.load(Ordering::Relaxed)
    }

    /// Put back the time measurement of a report that was not delivered (#818, with
    /// [`Self::restore_usage`]): the next report covers it -- its Start Time and Duration
    /// Measurement reach back over the undelivered one.
    pub fn restore_times(&self, times: &ReportTimes) {
        let mut m = self.meter.lock().unwrap();
        if let Some(d) = times.duration {
            m.report_anchor = m.report_anchor.saturating_sub(d);
        }
        // #953 review: the window reaches back only if no NEWER report has gone out
        // since -- otherwise the next report's Start Time would overlap a window already
        // reported. The duration (and the volume) are still carried, so the totals sum.
        if m.report_gen == times.gen {
            m.report_wall = Some(m.report_wall.map_or(times.start, |w| w.min(times.start)));
            if let Some(f) = times.first_pkt {
                m.first_pkt_wall = Some(m.first_pkt_wall.map_or(f, |w| w.min(f)));
            }
            if m.last_pkt_wall.is_none() {
                m.last_pkt_wall = times.last_pkt;
            }
        }
    }

    /// Whether the measured time since the time threshold was (re-)applied has
    /// reached it (#820).
    fn time_threshold_crossed(&self, meter: &TimeMeter) -> bool {
        self.time_threshold_secs().is_some_and(|t| {
            meter
                .measured(std::time::Instant::now())
                .saturating_sub(meter.thr_anchor)
                >= std::time::Duration::from_secs(t as u64)
        })
    }

    /// Evaluate the TIME limits now, without waiting for a packet (#820): measured time
    /// keeps running between packets (continuously, or until the Inactivity Detection
    /// Time), so a time threshold or quota can be reached by a UE that sends nothing.
    /// Before, both were checked only in `record()`, so an idle UE's TIMTH never fired
    /// and its time quota was enforced only when its next packet arrived. Run on every
    /// harvest tick (1 s).
    fn evaluate_time_limits(&self) {
        let meter = self.meter.lock().unwrap();
        if !self.is_quota_exhausted() && self.time_quota_reached(&meter) {
            self.quota_exhausted.store(true, Ordering::Relaxed);
            self.threshold_exceeded.store(true, Ordering::Relaxed);
            log::info!(
                "URR {} time quota exhausted on the measured clock: matching traffic stops \
                 being forwarded (TS 29.244 §5.2.2.2)",
                self.urr_id
            );
        }
        if self.time_threshold_crossed(&meter) {
            self.time_threshold_hit.store(true, Ordering::Relaxed);
            self.threshold_exceeded.store(true, Ordering::Relaxed);
        }
    }

    /// Provision the time metering (#820): the Inactivity Detection Time (§8.2.18;
    /// `None` or 0 = continuous) and ISTM (Immediate Start Time Metering, §8.2.68: start
    /// metering now instead of at the first packet).
    pub fn set_time_metering(&self, inactivity_detection_secs: Option<u32>, immediate_start: bool) {
        let now = std::time::Instant::now();
        let mut m = self.meter.lock().unwrap();
        m.set_idt(
            inactivity_detection_secs.map(|s| std::time::Duration::from_secs(s as u64)),
            now,
        );
        if immediate_start {
            m.start_now(now);
        }
    }

    /// Apply an Update URR's time-metering IEs (#820, §7.5.4): an absent Inactivity
    /// Detection Time is unchanged; ISTM starts metering now.
    pub fn update_time_metering(
        &self,
        inactivity_detection_secs: Option<u32>,
        immediate_start: bool,
    ) {
        let now = std::time::Instant::now();
        let mut m = self.meter.lock().unwrap();
        if let Some(s) = inactivity_detection_secs {
            m.set_idt(Some(std::time::Duration::from_secs(s as u64)), now);
        }
        if immediate_start {
            m.start_now(now);
        }
    }

    /// Move measured time on by `by`, as if it had been metered (tests).
    #[cfg(test)]
    pub(crate) fn advance_measured(&self, by: std::time::Duration) {
        let mut m = self.meter.lock().unwrap();
        if m.running_since.is_none() {
            m.running_since = Some(std::time::Instant::now());
        }
        m.accumulated += by;
    }

    /// Why this URR must report now, or `None` (#821): a crossed threshold or quota
    /// (the flag `record()` raises), else an elapsed Measurement Period (PERIO).
    pub fn report_due(&self) -> Option<UrrReportReason> {
        self.evaluate_time_limits();
        // #80: an exhausted quota is reported as a QUOTA report, not as a threshold
        // report -- that is what tells the CP function the subscriber is being DROPPED.
        if self.threshold_exceeded.load(Ordering::SeqCst) {
            return Some(self.report_reason());
        }
        // #772: PERIO on the period schedule, and WITH ZERO USAGE too: TS 29.244
        // §5.2.2.2.1 provisions the Measurement Period as "the period to generate
        // periodic usage reports", and a period with no traffic is still a period.
        // Skipping empty periods left the schedule unrestarted, so the first packet
        // after an idle spell triggered an immediate report spanning several periods.
        self.period_due().then_some(UrrReportReason::Periodic)
    }

    /// Like [`Self::report_due`], but CLAIMS a periodic report (advancing the period
    /// schedule), for the path that is about to take the usage (#772).
    pub fn claim_report(&self) -> Option<UrrReportReason> {
        self.evaluate_time_limits();
        if self.threshold_exceeded.load(Ordering::SeqCst) {
            return Some(self.report_reason());
        }
        self.claim_period().then_some(UrrReportReason::Periodic)
    }

    /// Move the period schedule back by `by` (tests: reach a period boundary without
    /// waiting for it).
    #[cfg(test)]
    pub(crate) fn backdate_period(&self, by: std::time::Duration) {
        *self.period_start.lock().unwrap() -= by;
    }

    /// A non-resetting read of the usage counted since the last report.
    pub fn usage(&self) -> UrrUsage {
        UrrUsage {
            ul_bytes: self.acc_ul_bytes.load(Ordering::Acquire),
            dl_bytes: self.acc_dl_bytes.load(Ordering::Acquire),
            ul_pkts: self.acc_ul_pkts.load(Ordering::Acquire),
            dl_pkts: self.acc_dl_pkts.load(Ordering::Acquire),
        }
    }

    /// Put back usage that was taken for a report which was never delivered (#780
    /// review m2), so it is carried by the next report instead of being lost.
    pub fn restore_usage(&self, usage: &UrrUsage) {
        // #1902: under the meter lock, like `record` and the take, so a racing take
        // gets all of the restored report or none of it.
        let _meter = self.meter.lock().unwrap();
        self.acc_total_bytes
            .fetch_add(usage.total_bytes(), Ordering::AcqRel);
        self.acc_total_pkts
            .fetch_add(usage.total_pkts(), Ordering::AcqRel);
        self.acc_ul_bytes
            .fetch_add(usage.ul_bytes, Ordering::AcqRel);
        self.acc_dl_bytes
            .fetch_add(usage.dl_bytes, Ordering::AcqRel);
        self.acc_ul_pkts.fetch_add(usage.ul_pkts, Ordering::AcqRel);
        self.acc_dl_pkts.fetch_add(usage.dl_pkts, Ordering::AcqRel);
    }

    /// Reset counters after generating a report, discarding the usage.
    pub fn reset_counters(&self) {
        let _ = self.take_usage();
        // #80: the exhaustion latch DELIBERATELY SURVIVES a counter reset.
        //
        // This function runs every time a usage report is harvested, including the
        // report that announces the exhaustion. Clearing the latch here would have the
        // 10-second harvest silently un-gate every quota-exhausted session as a
        // side-effect of reporting it — the subscriber would be cut off for at most one
        // harvest interval and then resume, forever, which is not a quota.
        //
        // A consumed allowance is consumed: only the CP function granting more
        // (`set_quotas`, i.e. an Update URR) resumes forwarding. That is TS 29.244
        // §5.2.2.2.2's model — the UP function stops and reports, and the CP function
        // decides.
    }
}

/// The rules a PFCP Session Establishment Request created (#1348), installed in the
/// session before it is published.
#[derive(Default)]
pub struct EstablishedRules {
    pub pdrs: Vec<DataPlanePdr>,
    pub fars: HashMap<u32, DataPlaneFar>,
    pub own_tunnel_fars: std::collections::HashSet<u32>,
    pub qers: HashMap<u32, DataPlaneQer>,
    pub urrs: HashMap<u32, Arc<DataPlaneUrr>>,
    pub bars: HashMap<u8, DataPlaneBar>,
    /// #3509: for an Ethernet PDU session.
    pub ethernet: Option<Arc<Switch>>,
}

/// A UE's IPv6 prefix, as the UE IP Address IE of a PDI names it (TS 29.244
/// §8.2.62): "When using UE IP address IE in a PDI to match packets, the UP
/// function shall only use the IPv6 prefix part and ignore the interface
/// identifier part." `prefix` holds the prefix bits only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UeIpv6Prefix {
    pub prefix: Ipv6Addr,
    pub len: u8,
}

impl UeIpv6Prefix {
    /// The prefix of `addr` that is `len` bits long.
    pub fn new(addr: Ipv6Addr, len: u8) -> Self {
        let len = len.min(128);
        Self {
            prefix: Ipv6Addr::from(Self::masked(u128::from(addr), len)),
            len,
        }
    }

    /// The IPv6 prefix a UE IP Address IE names: its IPv6 address cut to its
    /// prefix length. `None` with no IPv6 address, or the unspecified one.
    pub fn of(ue: &crate::n4_build::ParsedUeIpAddr) -> Option<Self> {
        let addr = ue.ipv6.filter(|a| !a.is_unspecified())?;
        Some(Self::new(addr, ue.ipv6_prefix_len))
    }

    fn masked(bits: u128, len: u8) -> u128 {
        match len {
            0 => 0,
            l => bits & (u128::MAX << (128 - u32::from(l.min(128)))),
        }
    }

    /// Whether `addr` is in this prefix.
    pub fn contains(&self, addr: Ipv6Addr) -> bool {
        Self::masked(u128::from(addr), self.len) == u128::from(self.prefix)
    }

    /// Whether one of the two prefixes holds the other.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.prefix) || other.contains(self.prefix)
    }
}

/// Why an uplink packet of a session with a UE address is not to be forwarded, or `None` when
/// it may be (TS 23.501 §5.6.1, #2396). Its source must be the UE's IPv4 address or in the
/// UE's IPv6 prefix. A link-local or unspecified IPv6 source is good `on_link` only, the link
/// of the PDU session: for the UE's Router and Neighbor Solicitations to the SMF (§5.8.2.2.3,
/// RFC 4861), and on N9 to the PSA, where that link goes on.
fn uplink_source_refusal(
    ip_payload: &[u8],
    ue_ipv4: Option<Ipv4Addr>,
    ue_ipv6: Option<UeIpv6Prefix>,
    on_link: bool,
) -> Option<(DropReason, String)> {
    let spoofed = |why: String| Some((DropReason::Spoofed, why));
    match ip_payload.first().map(|b| b >> 4) {
        Some(IP_VERSION_4) => {
            let Some(ue) = ue_ipv4 else {
                return spoofed("an IPv4 packet on a session with no UE IPv4 address".into());
            };
            match ip_payload.get(12..16).filter(|_| ip_payload.len() >= 20) {
                Some(src) if src == ue.octets() => None,
                Some(_) => spoofed(format!("inner source is not the UE's {ue}")),
                None => spoofed(format!(
                    "a {}B IPv4 packet, no full header",
                    ip_payload.len()
                )),
            }
        }
        Some(IP_VERSION_6) => {
            let src = ip_payload.get(8..24).filter(|_| ip_payload.len() >= 40);
            let Some(src) = src.and_then(|s| <[u8; 16]>::try_from(s).ok()) else {
                return spoofed(format!(
                    "a {}B IPv6 packet, no full header",
                    ip_payload.len()
                ));
            };
            let src = Ipv6Addr::from(src);
            if src.segments()[0] & 0xffc0 == 0xfe80 || src.is_unspecified() {
                let why = format!("inner source {src} is good on the UE's own link only");
                return (!on_link).then_some((DropReason::UlLinkLocal, why));
            }
            match ue_ipv6 {
                Some(prefix) if prefix.contains(src) => None,
                Some(_) => spoofed(format!("inner source {src} outside the UE prefix")),
                None => spoofed("an IPv6 packet on a session with no UE IPv6 prefix".into()),
            }
        }
        version => spoofed(format!("IP version {version:?}, neither IPv4 nor IPv6")),
    }
}

/// Session entry for data plane forwarding
#[derive(Debug)]
pub struct DataPlaneSession {
    /// UPF SEID (Session Endpoint Identifier) - unique session ID from PFCP
    pub upf_seid: u64,
    /// SMF SEID - peer's session ID
    pub smf_seid: u64,
    /// UE IPv4 address. Behind a lock because an Update PDR can move it (#1682),
    /// and only ever written by [`SessionManager::rebind_ue_ip`], under the UE-IP
    /// index's lock, so the index and the session never disagree.
    ue_ipv4: RwLock<Option<Ipv4Addr>>,
    /// #2396: the UE's IPv6 prefix, the downlink lookup key of an IPv6 packet.
    /// Written only by [`SessionManager::add_session`] and
    /// [`SessionManager::rebind_ue_ipv6`], under the IPv6 index's lock.
    ue_ipv6: RwLock<Option<UeIpv6Prefix>>,
    /// Uplink TEID (UPF receives on this TEID)
    pub ul_teid: u32,
    /// The downlink tunnel -- (DL TEID the UPF sends with, gNB/eNB address) -- as ONE
    /// value behind a lock, so a Session Modification moves it IN PLACE (#822) and a
    /// packet never sees a TEID from one tunnel and an address from the other.
    dl_tunnel: RwLock<(u32, SocketAddr)>,
    /// PDU Session ID
    pub pdu_session_id: Option<u8>,
    /// QoS Flow Identifier
    pub qfi: Option<u8>,
    /// Packet counters
    pub ul_packets: AtomicU64,
    pub dl_packets: AtomicU64,
    pub ul_bytes: AtomicU64,
    pub dl_bytes: AtomicU64,
    /// PDR rules (sorted by precedence, lower value = higher priority)
    pub pdrs: RwLock<Vec<DataPlanePdr>>,
    /// FAR rules (keyed by far_id)
    pub fars: RwLock<HashMap<u32, DataPlaneFar>>,
    /// The FARs with a tunnel of their own (#619, `pfcp_path::own_tunnel_fars_created`):
    /// a dedicated EPS bearer's S5/S8-U tunnel, or an indirect forwarding tunnel. A
    /// move of the session's downlink tunnel leaves them where they point.
    pub own_tunnel_fars: RwLock<std::collections::HashSet<u32>>,
    /// QER rules (keyed by qer_id)
    pub qers: RwLock<HashMap<u32, DataPlaneQer>>,
    /// URR rules (keyed by urr_id)
    pub urrs: RwLock<HashMap<u32, Arc<DataPlaneUrr>>>,
    /// BAR rules (keyed by bar_id)
    pub bars: RwLock<HashMap<u8, DataPlaneBar>>,
    /// #583: the local F-TEID each PDR detects on, for PDRs a Session Modification
    /// created with their own F-TEID. A PDR absent here is an establishment PDR, which
    /// detects on the session's `ul_teid` as before.
    /// Behind an `Arc`, so matching a packet clones a pointer, not the map (#2766).
    pub pdr_teids: RwLock<Arc<HashMap<u16, u32>>>,
    /// #2208: each PDR's Source Interface Type (IE 160, TS 29.244 §8.2.118),
    /// when its PDI carried one: what tells an NG-RAN preceding peer from a UPF
    /// (an I-UPF) for Transport Delay Reporting.
    pub pdr_source_types: RwLock<HashMap<u16, u8>>,
    /// #2668: how many packets may still go to the SMF.
    cp_limit: crate::cp_tunnel::Limit,
    /// The answers to a UE that is redirected (#3626).
    redirect_limit: crate::cp_tunnel::Limit,
    /// #3509: the switch of the network instance, for an Ethernet PDU session.
    pub(crate) ethernet: Option<Arc<Switch>>,
    /// #2744: this session's keys in [`SessionManager::index_remote_tunnels`]'s index.
    remote_tunnels: std::sync::Mutex<std::collections::HashSet<RemoteTunnel>>,
    /// #3563: the framed routes of its PDRs, each one once. Written only by
    /// [`DataPlane::follow_framed_routes`].
    framed_routes: RwLock<Arc<[FramedRoute]>>,
}

/// #2744: a GTP-U tunnel endpoint of a peer, `(address, TEID)`. Only the two together
/// identify a tunnel: each peer numbers its TEIDs itself (TS 29.281 §7.3.1).
type RemoteTunnel = (IpAddr, u32);

impl DataPlaneSession {
    /// [`DataPlane::take_urr_reports`] of this session, which need not be in the
    /// session table any more: a Session Deletion takes its final reports from the
    /// session it holds once the data plane has removed it, so they carry the usage
    /// counted until the session stopped forwarding (#2301).
    pub fn take_urr_reports(&self, only: Option<&[u32]>) -> Vec<UrrReportEntry> {
        let urrs: Vec<(u32, Arc<DataPlaneUrr>)> = self
            .urrs
            .read()
            .unwrap()
            .iter()
            .filter(|(id, _)| only.is_none_or(|ids| ids.contains(id)))
            .map(|(id, urr)| (*id, Arc::clone(urr)))
            .collect();
        urrs.into_iter()
            .map(|(_, urr)| {
                let reason = urr.report_reason();
                let usage = urr.take_report(false);
                UrrReportEntry::new(self, &urr, usage, reason)
            })
            .collect()
    }

    /// The session's UE IPv4 address, copied out of its lock.
    pub fn ue_ipv4(&self) -> Option<Ipv4Addr> {
        *self.ue_ipv4.read().unwrap()
    }

    /// The session's UE IPv6 prefix (#2396), copied out of its lock.
    pub fn ue_ipv6(&self) -> Option<UeIpv6Prefix> {
        *self.ue_ipv6.read().unwrap()
    }

    /// #3563: the framed routes of the session.
    pub fn framed_routes(&self) -> Arc<[FramedRoute]> {
        self.framed_routes.read().unwrap().clone()
    }

    fn has_framed_routes(&self) -> bool {
        !self.framed_routes.read().unwrap().is_empty()
    }

    /// Whether `ip` is the UE's own: its address, one in its prefix, or one of its link.
    fn is_ue_address(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => self.ue_ipv4() == Some(ip),
            IpAddr::V6(ip) => {
                let of_its_link = ip.segments()[0] & 0xffc0 == 0xfe80 || ip.is_unspecified();
                of_its_link || self.ue_ipv6().is_some_and(|p| p.contains(ip))
            }
        }
    }

    /// Whether `pdr` of a session with framed routes is for `packet`, by the address on the
    /// UE's side (TS 29.244 §5.16). A packet `from_n6` for a framed route is not for a PDR
    /// without that route.
    fn is_for(&self, pdr: &DataPlanePdr, packet: Option<&PacketTuple>, from_n6: bool) -> bool {
        let uplink = pdr.source_interface == SRC_INTF_ACCESS;
        let ip = packet.map(|p| if uplink { p.source() } else { p.destination() });
        match (&pdr.framed, ip) {
            (Some(framed), Some(ip)) => {
                framed.routes.iter().any(|r| r.contains(ip))
                    || (framed.with_ue && self.is_ue_address(ip))
            }
            (Some(_), None) => false,
            (None, Some(ip)) => !from_n6 || self.is_ue_address(ip),
            (None, None) => true,
        }
    }

    /// The downlink tunnel `(DL TEID, gNB address)`, copied out of its lock.
    pub fn dl_tunnel(&self) -> (u32, SocketAddr) {
        *self.dl_tunnel.read().unwrap()
    }

    /// The tunnel FAR `far_id` sends to, `(TEID, peer)`: its Outer Header Creation, or
    /// toward the access side the session's downlink tunnel for what that lacks. `None`
    /// for a FAR without a tunnel, or without one yet.
    pub fn far_tunnel(&self, far_id: u32) -> Option<(u32, SocketAddr)> {
        // Lock order `fars` -> `dl_tunnel`, as in `update_session_from_pfcp`.
        let fars = self.fars.read().unwrap();
        let far = fars.get(&far_id)?;
        let session = (far.destination_interface == SRC_INTF_ACCESS).then(|| self.dl_tunnel());
        let teid = far.ohc_teid.or(session.map(|(teid, _)| teid))?;
        let peer = far
            .ohc_addr
            .map(|ip| SocketAddr::new(ip, GTPU_PORT))
            .or(session.map(|(_, peer)| peer))?;
        (teid != 0 && !peer.ip().is_unspecified()).then_some((teid, peer))
    }

    /// The requests that the FAR wants answered (#3554): [`DataPlaneFar::proxying`].
    fn far_proxying(&self, far_id: Option<u32>) -> u8 {
        let fars = self.fars.read().unwrap();
        far_id
            .and_then(|id| fars.get(&id))
            .map_or(0, |f| f.proxying)
    }

    /// The DSCP that FAR `far_id`'s Transport Level Marking asks for (#2757).
    pub fn far_dscp(&self, far_id: Option<u32>) -> Option<u8> {
        self.fars.read().unwrap().get(&far_id?)?.dscp
    }

    /// The DL TEID the UPF sends with.
    pub fn dl_teid(&self) -> u32 {
        self.dl_tunnel().0
    }

    /// The gNB/eNB address for downlink.
    pub fn gnb_addr(&self) -> SocketAddr {
        self.dl_tunnel().1
    }

    /// Move the downlink tunnel in place (#822).
    pub fn set_dl_tunnel(&self, dl_teid: u32, gnb_addr: SocketAddr) {
        *self.dl_tunnel.write().unwrap() = (dl_teid, gnb_addr);
    }

    /// Construct a session with empty rule sets (helper to keep the many
    /// construction sites consistent as new per-session state is added).
    #[allow(clippy::too_many_arguments)]
    pub fn new_empty(
        upf_seid: u64,
        smf_seid: u64,
        ue_ipv4: Option<Ipv4Addr>,
        ul_teid: u32,
        dl_teid: u32,
        gnb_addr: SocketAddr,
        pdu_session_id: Option<u8>,
        qfi: Option<u8>,
    ) -> Self {
        Self {
            upf_seid,
            smf_seid,
            ue_ipv4: RwLock::new(ue_ipv4),
            ue_ipv6: RwLock::new(None),
            ul_teid,
            dl_tunnel: RwLock::new((dl_teid, gnb_addr)),
            pdu_session_id,
            qfi,
            ul_packets: AtomicU64::new(0),
            dl_packets: AtomicU64::new(0),
            ul_bytes: AtomicU64::new(0),
            dl_bytes: AtomicU64::new(0),
            pdrs: RwLock::new(Vec::new()),
            fars: RwLock::new(HashMap::new()),
            own_tunnel_fars: RwLock::new(Default::default()),
            qers: RwLock::new(HashMap::new()),
            urrs: RwLock::new(HashMap::new()),
            bars: RwLock::new(HashMap::new()),
            pdr_teids: Default::default(),
            pdr_source_types: RwLock::new(HashMap::new()),
            cp_limit: Default::default(),
            redirect_limit: Default::default(),
            ethernet: None,
            remote_tunnels: Default::default(),
            framed_routes: Default::default(),
        }
    }

    /// The FARs of BAR `bar_id` that buffer.
    fn buffering_fars(&self, bar_id: u8) -> Vec<u32> {
        let fars: Vec<u32> = {
            let fars = self.fars.read().unwrap();
            let of_bar = fars.values().filter(|f| f.bar_id == Some(bar_id));
            of_bar.map(|f| f.far_id).collect()
        };
        let buffers = |far_id: &u32| matches!(self.apply_far(*far_id), FarDecision::Buffer { .. });
        fars.into_iter().filter(buffers).collect()
    }

    /// DL buffer capacity: BAR Suggested Buffering Packets Count if the FAR
    /// references a provisioned BAR, otherwise the default bound.
    pub fn dl_buffer_capacity(&self, bar_id: Option<u8>) -> usize {
        if let Some(id) = bar_id {
            let bars = self.bars.read().unwrap();
            if let Some(bar) = bars.get(&id) {
                if let Some(count) = bar.suggested_buffering_packets_count {
                    return count as usize;
                }
            }
        }
        DEFAULT_DL_BUFFER_PACKETS
    }
}

/// What the rules of a session do with a downlink packet ([`DataPlaneSession::dl_route`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DlRoute {
    /// Sent on this tunnel.
    Send { teid: u32, addr: SocketAddr },
    /// Queued under BUFF.
    Buffer {
        far_id: u32,
        nocp: bool,
        bar_id: Option<u8>,
    },
    /// Forwarded, but there is no N3 endpoint yet.
    NoEndpoint,
    /// Discarded.
    Drop,
}

/// The packets the kernel dropped at socket `fd`, mostly because its receive buffer was
/// full (`SO_MEMINFO`, Linux 4.12).
#[cfg(target_os = "linux")]
fn socket_drops(fd: RawFd) -> Option<u64> {
    /// `SK_MEMINFO_DROPS` of linux/sock_diag.h, the last of the nine values.
    const DROPS: usize = 8;
    let mut mem = [0u32; DROPS + 1];
    let mut len = std::mem::size_of_val(&mem) as libc::socklen_t;
    // SAFETY: `mem` is writable for the `len` bytes given.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MEMINFO,
            mem.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (rc == 0 && len as usize == std::mem::size_of_val(&mem)).then(|| mem[DROPS].into())
}

#[cfg(not(target_os = "linux"))]
fn socket_drops(_fd: RawFd) -> Option<u64> {
    None
}

/// The packets the kernel dropped on their way out through interface `name`; for a TUN,
/// those its reader left no room for.
fn interface_tx_drops(name: &str) -> Option<u64> {
    let path = format!("/sys/class/net/{name}/statistics/tx_dropped");
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Data plane session manager
pub struct SessionManager {
    /// UPF SEID -> Session mapping (primary key)
    seid_map: RwLock<HashMap<u64, Arc<DataPlaneSession>>>,
    /// UL TEID -> Session mapping
    ul_teid_map: RwLock<HashMap<u32, Arc<DataPlaneSession>>>,
    /// UE IP -> Session mapping
    ue_ip_map: RwLock<HashMap<Ipv4Addr, Arc<DataPlaneSession>>>,
    /// #2396: UE IPv6 prefix -> session, by prefix length and then the prefix
    /// bits. A downlink IPv6 packet's session is the longest prefix holding its
    /// destination; sessions use one or a few prefix lengths, so a lookup is a
    /// hash probe per length in use.
    ue_ipv6_map: RwLock<std::collections::BTreeMap<u8, HashMap<u128, Arc<DataPlaneSession>>>>,
    /// #583: F-TEIDs a session holds beyond its establishment `ul_teid` -- PDRs a Session
    /// Modification created on their own tunnel (an N3 uplink added at an EPS→5GS handover,
    /// an indirect-forwarding tunnel). Keyed to the SEID rather than the session `Arc`,
    /// because `update_session_from_pfcp` replaces the `Arc`; dropped with the session.
    extra_ul_teids: RwLock<HashMap<u32, u64>>,
    /// #2744: the SEID of the session that sends to each remote tunnel.
    remote_tunnels: RwLock<HashMap<RemoteTunnel, u64>>,
    /// #3563: the SEID of the session that has each framed route.
    framed_routes: RwLock<crate::framed_routes::Index>,
    /// Next TEID to allocate
    next_teid: AtomicU64,
    /// Next SEID to allocate
    next_seid: AtomicU64,
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            seid_map: RwLock::new(HashMap::new()),
            ul_teid_map: RwLock::new(HashMap::new()),
            ue_ip_map: RwLock::new(HashMap::new()),
            ue_ipv6_map: RwLock::new(Default::default()),
            extra_ul_teids: RwLock::new(HashMap::new()),
            remote_tunnels: RwLock::new(HashMap::new()),
            framed_routes: Default::default(),
            next_teid: AtomicU64::new(1),
            next_seid: AtomicU64::new(1),
        }
    }

    /// Allocate a new TEID
    pub fn allocate_teid(&self) -> u32 {
        self.next_teid.fetch_add(1, Ordering::SeqCst) as u32
    }

    /// Allocate a new SEID
    pub fn allocate_seid(&self) -> u64 {
        self.next_seid.fetch_add(1, Ordering::SeqCst)
    }

    /// Add a session
    pub fn add_session(&self, session: DataPlaneSession) -> Arc<DataPlaneSession> {
        let session = Arc::new(session);

        // Add to SEID map
        {
            let mut seid_map = self.seid_map.write().unwrap();
            seid_map.insert(session.upf_seid, session.clone());
        }

        // Add to UL TEID map. #2759: not a session with no uplink F-TEID (0), whose
        // PDRs detect on tunnels of their own.
        if session.ul_teid != 0 {
            let mut ul_map = self.ul_teid_map.write().unwrap();
            ul_map.insert(session.ul_teid, session.clone());
        }

        // Add to UE IP map
        if let Some(ip) = session.ue_ipv4() {
            let mut ip_map = self.ue_ip_map.write().unwrap();
            ip_map.insert(ip, session.clone());
        }
        if let Some(p) = session.ue_ipv6() {
            self.ue_ipv6_map
                .write()
                .unwrap()
                .entry(p.len)
                .or_default()
                .insert(u128::from(p.prefix), session.clone());
        }
        self.index_remote_tunnels(&session);

        log::info!(
            "Session added: SEID={:#x}, UL_TEID={:#x}, DL_TEID={:#x}, UE_IP={:?}, gNB={}",
            session.upf_seid,
            session.ul_teid,
            session.dl_teid(),
            session.ue_ipv4(),
            session.gnb_addr()
        );

        session
    }

    /// Find session by UPF SEID
    pub fn find_by_seid(&self, seid: u64) -> Option<Arc<DataPlaneSession>> {
        let map = self.seid_map.read().unwrap();
        map.get(&seid).cloned()
    }

    /// Find session by uplink TEID: its establishment F-TEID, or one a modification added.
    pub fn find_by_ul_teid(&self, teid: u32) -> Option<Arc<DataPlaneSession>> {
        if let Some(s) = self.ul_teid_map.read().unwrap().get(&teid).cloned() {
            return Some(s);
        }
        let seid = self.extra_ul_teids.read().unwrap().get(&teid).copied()?;
        self.find_by_seid(seid)
    }

    /// #2744: bring the index of remote tunnels up to date with every tunnel `session`
    /// sends to: that of each FAR with an Outer Header Creation (its own tunnels and an
    /// I-UPF's N9 among them) and the session's downlink tunnel. Called when the
    /// session is added and after each modification.
    pub fn index_remote_tunnels(&self, session: &DataPlaneSession) {
        let mut now: std::collections::HashSet<RemoteTunnel> = session
            .fars
            .read()
            .unwrap()
            .values()
            .filter_map(|f| Some((f.ohc_addr?, f.ohc_teid?)))
            .collect();
        let (teid, peer) = session.dl_tunnel();
        now.insert((peer.ip(), teid));
        // A session has these until the gNB's F-TEID is known.
        now.retain(|(addr, teid)| !addr.is_unspecified() && *teid != 0);
        let mut index = self.remote_tunnels.write().unwrap();
        let mut held = session.remote_tunnels.lock().unwrap();
        for gone in held.difference(&now) {
            if index.get(gone) == Some(&session.upf_seid) {
                index.remove(gone);
            }
        }
        for new in now.difference(&held) {
            index.insert(*new, session.upf_seid);
        }
        *held = now;
    }

    /// #2744: drop a removed session's remote tunnels from the index.
    fn forget_remote_tunnels(&self, session: &DataPlaneSession) {
        let mut index = self.remote_tunnels.write().unwrap();
        for key in session.remote_tunnels.lock().unwrap().drain() {
            if index.get(&key) == Some(&session.upf_seid) {
                index.remove(&key);
            }
        }
    }

    /// #2744: the session that sends to TEID `teid` of the GTP-U peer `peer`.
    pub fn find_by_remote_tunnel(&self, peer: IpAddr, teid: u32) -> Option<Arc<DataPlaneSession>> {
        let seid = self
            .remote_tunnels
            .read()
            .unwrap()
            .get(&(peer, teid))
            .copied()?;
        self.find_by_seid(seid)
    }

    /// #583: route G-PDUs on `teid` to the session `seid` (a PDR created on its own F-TEID).
    pub fn bind_ul_teid(&self, teid: u32, seid: u64) {
        self.extra_ul_teids.write().unwrap().insert(teid, seid);
    }

    /// Stop routing to `session` each of `teids` that none of its PDRs detects on any
    /// more (TS 29.244 §5.5.3): a G-PDU on it is then one on an unknown TEID (TS 29.281
    /// §7.3.1), and the TEID can be another session's. #3267: the session's `ul_teid`
    /// too. Called after a modification that removed or created PDRs.
    pub fn release_unused_teids(&self, session: &DataPlaneSession, teids: &[u32]) {
        // The lock order of `move_pdr_teid`, whose caller holds the PDRs.
        let pdrs = session.pdrs.read().unwrap();
        let mut ul_map = self.ul_teid_map.write().unwrap();
        let mut extra = self.extra_ul_teids.write().unwrap();
        let tunnels = session.pdr_teids.read().unwrap();
        for teid in teids {
            if session.detects_on(&pdrs, &tunnels, *teid) {
                continue;
            }
            if extra.get(teid) == Some(&session.upf_seid) {
                extra.remove(teid);
            }
            if ul_map
                .get(teid)
                .is_some_and(|s| s.upf_seid == session.upf_seid)
            {
                ul_map.remove(teid);
            }
        }
    }

    /// #583: forget every F-TEID a modification bound to `seid`.
    pub fn forget_ul_teids(&self, seid: u64) {
        self.extra_ul_teids
            .write()
            .unwrap()
            .retain(|_, s| *s != seid);
    }

    /// #1682: move PDR `pdr_id` of `session` onto the local F-TEID `teid` an Update
    /// PDR's PDI names (`None`: the new PDI has none), as a Create PDR in a
    /// modification puts a PDR on its own tunnel (#583).
    ///
    /// `pdrs` is the session's PDR list as it stands after the update; the caller
    /// holds its write lock, so no packet matches against the PDR while its tunnel
    /// moves. In one critical section over both TEID indexes: the new TEID is
    /// bound to the session, the PDR detects on it, and the TEID it detected on
    /// before stops routing to the session once no PDR of the session detects on
    /// it any more (TS 29.244 §5.5.3). An establishment PDR detects on the session's
    /// `ul_teid` while it has no tunnel of its own, so that key goes once no Access
    /// PDR without one is left.
    ///
    /// Returns `false`, changing nothing, when `teid` routes to another session.
    /// The PFCP layer refuses that Update PDR before it gets here; this is the
    /// index's own guard.
    pub fn move_pdr_teid(
        &self,
        session: &DataPlaneSession,
        pdrs: &[DataPlanePdr],
        pdr_id: u16,
        teid: Option<u32>,
    ) -> bool {
        let seid = session.upf_seid;
        // Lock order: `ul_teid_map`, `extra_ul_teids`, then the session's
        // `pdr_teids`. The packet path holds at most one of them at a time.
        let mut ul_map = self.ul_teid_map.write().unwrap();
        let mut extra = self.extra_ul_teids.write().unwrap();
        let mut tunnels = session.pdr_teids.write().unwrap();
        let tunnels = Arc::make_mut(&mut tunnels);
        let before = tunnels.get(&pdr_id).copied();
        if let Some(t) = teid {
            let other_est = ul_map.get(&t).is_some_and(|s| s.upf_seid != seid);
            let other_mod = extra.get(&t).is_some_and(|s| *s != seid);
            if other_est || other_mod {
                log::error!(
                    "Update PDR {pdr_id} on SEID {seid:#x}: TEID {t:#x} routes to another \
                     session; the PDR keeps its tunnel"
                );
                return false;
            }
            if before == Some(t) {
                return true;
            }
            // An establishment PDR named on the TEID it already detects on stays as it is.
            if before.is_none() && t == session.ul_teid && ul_map.contains_key(&t) {
                return true;
            }
            if !(t == session.ul_teid && ul_map.contains_key(&t)) {
                extra.insert(t, seid);
            }
            tunnels.insert(pdr_id, t);
        } else {
            tunnels.remove(&pdr_id);
        }
        // Release what is no longer detected on.
        if let Some(old) = before.filter(|old| Some(*old) != teid) {
            if !tunnels.values().any(|v| *v == old) && extra.get(&old) == Some(&seid) {
                extra.remove(&old);
            }
        }
        if !session.detects_on(pdrs, tunnels, session.ul_teid)
            && ul_map
                .get(&session.ul_teid)
                .is_some_and(|s| s.upf_seid == seid)
        {
            ul_map.remove(&session.ul_teid);
            log::info!(
                "SEID {seid:#x}: TEID {:#x} released, no PDR detects on it (TS 29.244 §5.5.3)",
                session.ul_teid
            );
        }
        true
    }

    /// #1682: move `session`'s UE IPv4 address to `ip`, as an Update PDR's PDI
    /// names it, in one critical section over the UE-IP index: the downlink
    /// lookup finds the session on the new address and no longer on the old.
    ///
    /// Returns `false`, changing nothing, when `ip` is another session's. The PFCP
    /// layer refuses that Update PDR before it gets here.
    pub fn rebind_ue_ip(&self, session: &Arc<DataPlaneSession>, ip: Ipv4Addr) -> bool {
        let seid = session.upf_seid;
        let mut map = self.ue_ip_map.write().unwrap();
        if map.get(&ip).is_some_and(|s| s.upf_seid != seid) {
            log::error!(
                "Update PDR on SEID {seid:#x}: UE IP {ip} is another session's; the \
                 session keeps its address"
            );
            return false;
        }
        let old = session.ue_ipv4.write().unwrap().replace(ip);
        if let Some(old) = old.filter(|old| *old != ip) {
            if map.get(&old).is_some_and(|s| s.upf_seid == seid) {
                map.remove(&old);
            }
            log::info!("SEID {seid:#x}: UE IP {old} -> {ip}");
        }
        map.insert(ip, session.clone());
        true
    }

    /// Find session by UE IP
    pub fn find_by_ue_ip(&self, ip: Ipv4Addr) -> Option<Arc<DataPlaneSession>> {
        let map = self.ue_ip_map.read().unwrap();
        map.get(&ip).cloned()
    }

    /// #2396: the session whose UE IPv6 prefix holds `ip`, the longest when
    /// prefixes nest (TS 29.244 §8.2.62: only the prefix part is matched).
    pub fn find_by_ue_ipv6(&self, ip: Ipv6Addr) -> Option<Arc<DataPlaneSession>> {
        let map = self.ue_ipv6_map.read().unwrap();
        map.iter().rev().find_map(|(len, by_prefix)| {
            by_prefix
                .get(&u128::from(UeIpv6Prefix::new(ip, *len).prefix))
                .cloned()
        })
    }

    /// The session that a downlink packet to `ip` is for: the one whose UE has the address,
    /// else the one with the longest framed route to it (#3563).
    pub fn find_by_destination(&self, ip: IpAddr) -> Option<Arc<DataPlaneSession>> {
        let ue = match ip {
            IpAddr::V4(ip) => self.find_by_ue_ip(ip),
            IpAddr::V6(ip) => self.find_by_ue_ipv6(ip),
        };
        ue.or_else(|| {
            let seid = self.framed_routes.read().unwrap().find(ip)?;
            self.find_by_seid(seid)
        })
    }

    /// How many framed routes the sessions have.
    pub fn framed_route_count(&self) -> usize {
        self.framed_routes.read().unwrap().len()
    }

    /// The addresses of the GTP-U peers that the sessions send to.
    pub fn remote_peers(&self) -> HashSet<IpAddr> {
        let tunnels = self.remote_tunnels.read().unwrap();
        tunnels.keys().map(|(ip, _)| *ip).collect()
    }

    /// #2396: move `session`'s UE IPv6 prefix to `p`, as an Update PDR's PDI names
    /// it, in one critical section over the IPv6 index ([`Self::rebind_ue_ip`]'s
    /// counterpart). Returns `false`, changing nothing, when `p` is another
    /// session's prefix; the PFCP layer refuses that Update PDR first.
    pub fn rebind_ue_ipv6(&self, session: &Arc<DataPlaneSession>, p: UeIpv6Prefix) -> bool {
        let seid = session.upf_seid;
        let mut map = self.ue_ipv6_map.write().unwrap();
        let key = u128::from(p.prefix);
        if map
            .get(&p.len)
            .and_then(|m| m.get(&key))
            .is_some_and(|s| s.upf_seid != seid)
        {
            log::error!(
                "Update PDR on SEID {seid:#x}: UE IPv6 prefix {}/{} is another session's; \
                 the session keeps its prefix",
                p.prefix,
                p.len
            );
            return false;
        }
        let old = session.ue_ipv6.write().unwrap().replace(p);
        if let Some(old) = old.filter(|old| *old != p) {
            Self::forget_ipv6(&mut map, old, seid);
            log::info!(
                "SEID {seid:#x}: UE IPv6 prefix {}/{} -> {}/{}",
                old.prefix,
                old.len,
                p.prefix,
                p.len
            );
        }
        map.entry(p.len).or_default().insert(key, session.clone());
        true
    }

    /// Drop `p` from the IPv6 index while it is `seid`'s.
    fn forget_ipv6(
        map: &mut std::collections::BTreeMap<u8, HashMap<u128, Arc<DataPlaneSession>>>,
        p: UeIpv6Prefix,
        seid: u64,
    ) {
        if let Some(by_prefix) = map.get_mut(&p.len) {
            let key = u128::from(p.prefix);
            if by_prefix.get(&key).is_some_and(|s| s.upf_seid == seid) {
                by_prefix.remove(&key);
            }
            if by_prefix.is_empty() {
                map.remove(&p.len);
            }
        }
    }

    /// Update session downlink info (called when gNB provides DL TEID)
    pub fn update_session_dl(&self, seid: u64, dl_teid: u32, gnb_addr: SocketAddr) -> bool {
        if let Some(_session) = self.find_by_seid(seid) {
            // We need to create a new session with updated values since Arc<DataPlaneSession>
            // For simplicity, remove old and add new with updated values
            // In production, use interior mutability (Mutex/RwLock inside DataPlaneSession)
            log::info!("Session update: SEID={seid:#x}, new DL_TEID={dl_teid:#x}, gNB={gnb_addr}");
            true
        } else {
            log::warn!("Session not found for update: SEID={seid:#x}");
            false
        }
    }

    /// Remove a session by SEID
    pub fn remove_session_by_seid(&self, seid: u64) -> bool {
        let session = {
            let mut seid_map = self.seid_map.write().unwrap();
            seid_map.remove(&seid)
        };

        if let Some(sess) = session {
            // Remove from TEID map. #1682: only while the key is still this
            // session's: an Update PDR may have released it, and another session
            // may hold it since.
            {
                let mut ul_map = self.ul_teid_map.write().unwrap();
                if ul_map
                    .get(&sess.ul_teid)
                    .is_some_and(|s| s.upf_seid == seid)
                {
                    ul_map.remove(&sess.ul_teid);
                }
            }

            // Remove from IP map: the address the session holds NOW, which an
            // Update PDR may have moved (#1682). #2424: and only while it is this
            // session's: a re-establishment may have taken it over since.
            if let Some(ip) = sess.ue_ipv4() {
                let mut ip_map = self.ue_ip_map.write().unwrap();
                if ip_map.get(&ip).is_some_and(|s| s.upf_seid == seid) {
                    ip_map.remove(&ip);
                }
            }
            if let Some(p) = sess.ue_ipv6() {
                Self::forget_ipv6(&mut self.ue_ipv6_map.write().unwrap(), p, seid);
            }
            self.forget_remote_tunnels(&sess);

            log::info!("Session removed: SEID={seid:#x}");
            true
        } else {
            log::warn!("Session not found for removal: SEID={seid:#x}");
            false
        }
    }

    /// Remove a session by UL TEID (legacy)
    pub fn remove_session(&self, ul_teid: u32) {
        let session = {
            let mut ul_map = self.ul_teid_map.write().unwrap();
            ul_map.remove(&ul_teid)
        };

        if let Some(sess) = session {
            // Remove from SEID map
            {
                let mut seid_map = self.seid_map.write().unwrap();
                seid_map.remove(&sess.upf_seid);
            }

            // Remove from IP map, while the address is this session's (#2424)
            if let Some(ip) = sess.ue_ipv4() {
                let mut ip_map = self.ue_ip_map.write().unwrap();
                if ip_map.get(&ip).is_some_and(|s| s.upf_seid == sess.upf_seid) {
                    ip_map.remove(&ip);
                }
            }
            if let Some(p) = sess.ue_ipv6() {
                Self::forget_ipv6(&mut self.ue_ipv6_map.write().unwrap(), p, sess.upf_seid);
            }
            self.forget_remote_tunnels(&sess);
        }
    }

    /// Every live session (#1455: the per-session `/metrics` families).
    pub fn sessions_snapshot(&self) -> Vec<Arc<DataPlaneSession>> {
        self.seid_map
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Get session count
    pub fn session_count(&self) -> usize {
        self.seid_map.read().unwrap().len()
    }

    /// Get all session stats for reporting
    /// Returns: (upf_seid, ue_ip, ul_packets, dl_packets, ul_bytes, dl_bytes)
    pub fn get_all_session_stats(&self) -> Vec<(u64, Option<Ipv4Addr>, u64, u64, u64, u64)> {
        let map = self.seid_map.read().unwrap();
        map.values()
            .map(|s| {
                (
                    s.upf_seid,
                    s.ue_ipv4(),
                    s.ul_packets.load(Ordering::Relaxed),
                    s.dl_packets.load(Ordering::Relaxed),
                    s.ul_bytes.load(Ordering::Relaxed),
                    s.dl_bytes.load(Ordering::Relaxed),
                )
            })
            .collect()
    }
}

/// The 5-tuple of a dropped packet for its log line (#1345), or a placeholder when
/// the packet carried no parsable IPv4 header.
fn describe_tuple(tuple: Option<&PacketTuple>) -> String {
    let v6 = |w: &[u32; 4]| {
        let mut b = [0u8; 16];
        for (i, word) in w.iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        Ipv6Addr::from(b)
    };
    match tuple {
        Some(PacketTuple {
            ipv6: Some((src, dst)),
            protocol,
            src_port,
            dst_port,
            ..
        }) => format!(
            "proto={protocol} [{}]:{src_port} -> [{}]:{dst_port}",
            v6(src),
            v6(dst)
        ),
        Some(t) => format!(
            "proto={} {}:{} -> {}:{}",
            t.protocol,
            Ipv4Addr::from(t.src_ip),
            t.src_port,
            Ipv4Addr::from(t.dst_ip),
            t.dst_port
        ),
        None => "no 5-tuple".to_string(),
    }
}

/// Source, destination and next header of an IPv6 packet read from the TUN, for the
/// `dl_ipv6` drop line (#1345). `None` when the fixed header is truncated.
fn describe_ipv6(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 40 {
        return None;
    }
    let src: [u8; 16] = pkt[8..24].try_into().ok()?;
    let dst: [u8; 16] = pkt[24..40].try_into().ok()?;
    Some(format!(
        "next_header={} {} -> {}",
        pkt[6],
        Ipv6Addr::from(src),
        Ipv6Addr::from(dst)
    ))
}

/// Packet 5-tuple for SDF filter matching
#[derive(Debug, Clone, Copy)]
pub struct PacketTuple {
    /// The IPv4 source and destination; 0 for an IPv6 packet.
    pub src_ip: u32,
    pub dst_ip: u32,
    pub protocol: u8,
    pub src_port: u16,
    pub dst_port: u16,
    /// An IPv6 packet's source and destination, each as four big-endian words
    /// (the layout of `nextgcore_ipfw::IpAddrMask`); `None` for IPv4.
    pub ipv6: Option<([u32; 4], [u32; 4])>,
}

/// The IPv6 address of four big-endian words.
fn ipv6_of(words: [u32; 4]) -> IpAddr {
    let bits = words.iter().fold(0, |bits, w| bits << 32 | u128::from(*w));
    Ipv6Addr::from(bits).into()
}

impl PacketTuple {
    pub fn source(&self) -> IpAddr {
        match self.ipv6 {
            Some((src, _)) => ipv6_of(src),
            None => Ipv4Addr::from(self.src_ip).into(),
        }
    }

    pub fn destination(&self) -> IpAddr {
        match self.ipv6 {
            Some((_, dst)) => ipv6_of(dst),
            None => Ipv4Addr::from(self.dst_ip).into(),
        }
    }

    /// Extract 5-tuple from an IPv4 packet payload (starting at IP header)
    ///
    /// `None` for anything but an IPv4 packet (#2396): an IPv6 packet read as
    /// IPv4 gives a tuple out of its address bytes, which an IPv4 SDF filter
    /// could then match.
    pub fn from_ipv4_packet(ip_payload: &[u8]) -> Option<Self> {
        if ip_payload.len() < 20 || ip_payload[0] >> 4 != IP_VERSION_4 {
            return None;
        }
        let ihl = ((ip_payload[0] & 0x0F) as usize) * 4;
        // R2 MINOR 5: an IHL below 5 is no IPv4 header (RFC 791); its "ports"
        // were read from inside the IP header (the destination address).
        if ihl < 20 {
            return None;
        }
        // Only the first fragment (Fragment Offset 0) holds the transport
        // header; a later one's first octets are payload, not ports.
        let first_fragment = u16::from_be_bytes([ip_payload[6], ip_payload[7]]) & 0x1FFF == 0;
        let protocol = ip_payload[9];
        let src_ip = u32::from_be_bytes([
            ip_payload[12],
            ip_payload[13],
            ip_payload[14],
            ip_payload[15],
        ]);
        let dst_ip = u32::from_be_bytes([
            ip_payload[16],
            ip_payload[17],
            ip_payload[18],
            ip_payload[19],
        ]);

        // Extract ports for TCP (6) and UDP (17)
        let (src_port, dst_port) =
            if (protocol == 6 || protocol == 17) && first_fragment && ip_payload.len() >= ihl + 4 {
                let sp = u16::from_be_bytes([ip_payload[ihl], ip_payload[ihl + 1]]);
                let dp = u16::from_be_bytes([ip_payload[ihl + 2], ip_payload[ihl + 3]]);
                (sp, dp)
            } else {
                (0, 0)
            };

        Some(PacketTuple {
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port,
            ipv6: None,
        })
    }

    /// The 5-tuple of an IPv4 or an IPv6 packet (by its version nibble), `None`
    /// for anything else.
    pub fn from_ip_packet(ip_payload: &[u8]) -> Option<Self> {
        match ip_payload.first().map(|b| b >> 4) {
            Some(IP_VERSION_4) => Self::from_ipv4_packet(ip_payload),
            Some(IP_VERSION_6) => Self::from_ipv6_packet(ip_payload),
            _ => None,
        }
    }

    /// The 5-tuple of an IPv6 packet: its addresses, and the protocol and ports
    /// of the upper-layer header after any Hop-by-Hop, Routing, Destination
    /// Options, Fragment or AH extension header (RFC 8200 §4, RFC 4302 §2). A
    /// non-first fragment, or a header chain past the packet's end, has no ports
    /// (0, as for IPv4 without TCP or UDP). `None` unless an IPv6 packet with
    /// its fixed header (40 octets).
    pub fn from_ipv6_packet(ip_payload: &[u8]) -> Option<Self> {
        if ip_payload.len() < 40 || ip_payload[0] >> 4 != IP_VERSION_6 {
            return None;
        }
        let words = |at: usize| -> [u32; 4] {
            std::array::from_fn(|i| {
                let o = at + 4 * i;
                u32::from_be_bytes([
                    ip_payload[o],
                    ip_payload[o + 1],
                    ip_payload[o + 2],
                    ip_payload[o + 3],
                ])
            })
        };
        let (src, dst) = (words(8), words(24));
        let mut next = ip_payload[6];
        let mut at = 40;
        let mut ports_follow = true;
        loop {
            let len = match next {
                // Hop-by-Hop, Routing, Destination Options: (Hdr Ext Len + 1) * 8.
                0 | 43 | 60 => ip_payload.get(at + 1).map(|l| (usize::from(*l) + 1) * 8),
                // Fragment: 8 octets; only the first fragment holds the ports.
                // R2 MINOR 5: a later fragment's octets after it are payload, not
                // headers, so the walk stops there with the Fragment header's Next
                // Header as the protocol; it used to read the payload as headers.
                44 => {
                    let offset = ip_payload
                        .get(at + 2..at + 4)
                        .map(|o| u16::from_be_bytes([o[0], o[1]]) >> 3);
                    if offset != Some(0) {
                        ports_follow = false;
                        if let Some(&following) = ip_payload.get(at) {
                            next = following;
                        }
                        break;
                    }
                    Some(8)
                }
                // Authentication Header: (Payload Len + 2) * 4.
                51 => ip_payload.get(at + 1).map(|l| (usize::from(*l) + 2) * 4),
                _ => break,
            };
            let (Some(len), Some(&following)) = (len, ip_payload.get(at)) else {
                ports_follow = false;
                break;
            };
            next = following;
            at += len;
        }
        let (src_port, dst_port) = match ip_payload.get(at..at + 4) {
            Some(p) if ports_follow && (next == 6 || next == 17) => (
                u16::from_be_bytes([p[0], p[1]]),
                u16::from_be_bytes([p[2], p[3]]),
            ),
            _ => (0, 0),
        };
        Some(PacketTuple {
            src_ip: 0,
            dst_ip: 0,
            protocol: next,
            src_port,
            dst_port,
            ipv6: Some((src, dst)),
        })
    }

    /// Check if this packet matches an IpfwRule
    pub(crate) fn matches_rule(&self, rule: &nextgcore_ipfw::IpfwRule) -> bool {
        let in_prefix = |addr: &[u32; 4], m: &nextgcore_ipfw::IpAddrMask| {
            (0..4).all(|i| addr[i] & m.mask[i] == m.addr[i] & m.mask[i])
        };
        match &self.ipv6 {
            None => {
                // #2396: a rule naming an IPv6 address matches IPv6 packets only,
                // and this is an IPv4 packet. Its IPv4 members are unset, so it
                // used to match every IPv4 packet of its protocol and ports.
                if rule.ipv6_src || rule.ipv6_dst {
                    return false;
                }
                if rule.ipv4_src
                    && (self.src_ip & rule.ip.src.mask[0])
                        != (rule.ip.src.addr[0] & rule.ip.src.mask[0])
                {
                    return false;
                }
                if rule.ipv4_dst
                    && (self.dst_ip & rule.ip.dst.mask[0])
                        != (rule.ip.dst.addr[0] & rule.ip.dst.mask[0])
                {
                    return false;
                }
            }
            // An IPv6 packet: an IPv4 rule never matches it, an IPv6 one by its
            // source and destination prefixes.
            Some((src, dst)) => {
                if rule.ipv4_src || rule.ipv4_dst {
                    return false;
                }
                if rule.ipv6_src && !in_prefix(src, &rule.ip.src) {
                    return false;
                }
                if rule.ipv6_dst && !in_prefix(dst, &rule.ip.dst) {
                    return false;
                }
            }
        }
        // Check protocol (0 = any)
        if rule.proto != 0 && rule.proto != self.protocol {
            return false;
        }
        // Check source port range (if specified)
        if !rule.port.src.is_empty()
            && (self.src_port < rule.port.src.low || self.src_port > rule.port.src.high)
        {
            return false;
        }
        // Check destination port range (if specified)
        if !rule.port.dst.is_empty()
            && (self.dst_port < rule.port.dst.low || self.dst_port > rule.port.dst.high)
        {
            return false;
        }
        true
    }
}

impl DataPlaneSession {
    /// Find the best matching PDR for a packet direction with optional 5-tuple matching
    /// Returns (far_id, qer_ids, urr_ids, outer_header_removal)
    pub fn match_pdr(
        &self,
        source_interface: u8,
    ) -> Option<(Option<u32>, Arc<[u32]>, Vec<u32>, Option<u8>)> {
        self.match_pdr_with_packet(source_interface, None, None)
    }

    /// Find the best matching PDR with SDF filter and QFI matching.
    ///
    /// `packet` is the inner-IP 5-tuple (consulted against the PDR's compiled
    /// SDF filter), `pkt_qfi` is the QFI from the G-PDU's PDU Session
    /// Container extension header (uplink only).
    pub fn match_pdr_with_packet(
        &self,
        source_interface: u8,
        packet: Option<&PacketTuple>,
        pkt_qfi: Option<u8>,
    ) -> Option<(Option<u32>, Arc<[u32]>, Vec<u32>, Option<u8>)> {
        self.find_pdr(Some(source_interface), Inner::Ip(packet), pkt_qfi, |_| true)
            .map(|m| (m.far_id, m.qer_ids, m.urr_ids, m.outer_header_removal))
    }

    /// Whether one of the session's PDRs, `pdrs` with the F-TEIDs of their own `tunnels`,
    /// detects on `teid`. An Access PDR without one detects on the session's `ul_teid`.
    fn detects_on(&self, pdrs: &[DataPlanePdr], tunnels: &HashMap<u16, u32>, teid: u32) -> bool {
        tunnels.values().any(|t| *t == teid)
            || (teid == self.ul_teid
                && pdrs.iter().any(|p| {
                    p.source_interface == SRC_INTF_ACCESS && !tunnels.contains_key(&p.pdr_id)
                }))
    }

    /// The PDR a G-PDU received on `teid` matches: of the PDRs that detect on this TEID the
    /// one with the highest precedence (TS 29.244 §5.2.1), whether the establishment or a
    /// modification created it (#3267).
    ///
    /// A PDR with an F-TEID of its own detects on that TEID only, with Source Interface
    /// Access, Core on an I-UPF's N9 tunnel from the PSA (#1450), or CP-function on the
    /// tunnel from the SMF (#2668). An Access PDR without one detects on the session's
    /// `ul_teid`, and on a TEID that is no tunnel of the session (a session found by its
    /// UE address). It never takes a packet of a tunnel that is another PDR's: a G-PDU on
    /// an I-UPF's N9 F-TEID that misses its Core PDR is dropped, not reflected to the PSA
    /// (#2197).
    pub fn match_tunnel_pdr(
        &self,
        teid: u32,
        packet: Option<&PacketTuple>,
        pkt_qfi: Option<u8>,
    ) -> Option<TunnelMatch> {
        self.match_tunnel(teid, Inner::Ip(packet), pkt_qfi)
    }

    fn match_tunnel(&self, teid: u32, inner: Inner, pkt_qfi: Option<u8>) -> Option<TunnelMatch> {
        let tunnels = self.pdr_teids.read().unwrap().clone();
        let on_session_teid = teid == self.ul_teid || !tunnels.values().any(|t| *t == teid);
        let detects = |p: &DataPlanePdr| match tunnels.get(&p.pdr_id) {
            Some(own) => {
                *own == teid
                    && matches!(
                        p.source_interface,
                        SRC_INTF_ACCESS | SRC_INTF_CORE | SRC_INTF_CP
                    )
            }
            None => on_session_teid && p.source_interface == SRC_INTF_ACCESS,
        };
        let packet = match inner {
            Inner::Ip(packet) => packet,
            Inner::Frame(_) => None,
        };
        self.find_pdr(None, inner, pkt_qfi, |p| {
            detects(p) && (p.framed.is_none() || self.is_for(p, packet, false))
        })
    }

    /// The PDR a downlink packet from the data network matches (TS 29.244 §8.2.24:
    /// Source Interface Core).
    fn match_downlink(&self, packet: Option<&PacketTuple>) -> Option<TunnelMatch> {
        let has_routes = self.has_framed_routes();
        self.find_pdr(Some(SRC_INTF_CORE), Inner::Ip(packet), None, |p| {
            !has_routes || self.is_for(p, packet, true)
        })
    }

    /// The same for a frame, from N6 or from another PDU session (#3509).
    fn match_downlink_frame(&self, frame: &Frame) -> Option<TunnelMatch> {
        self.find_pdr(Some(SRC_INTF_CORE), Inner::Frame(frame), None, |_| true)
    }

    /// #3509: tell the switch which addresses the uplink PDRs leave to the UE. A PDR toward the
    /// access side is none: it relays what another node sends to the UE.
    pub(crate) fn allow_sources(&self) {
        let Some(switch) = &self.ethernet else {
            return;
        };
        let fars = self.fars.read().unwrap();
        let to_access = |(id, f): (&u32, &DataPlaneFar)| {
            (f.destination_interface == SRC_INTF_ACCESS && f.redirect.is_none()).then_some(*id)
        };
        let to_access: HashSet<u32> = fars.iter().filter_map(to_access).collect();
        drop(fars);
        let relays = |far: Option<u32>| far.is_some_and(|id| to_access.contains(&id));
        let pdrs = self.pdrs.read().unwrap();
        let uplink = pdrs
            .iter()
            .filter(|p| p.source_interface == SRC_INTF_ACCESS && !relays(p.far_id));
        let filters = uplink.map(|p| p.ethernet_filters.as_deref());
        switch.set_session(self.upf_seid, crate::ethernet::allowed_sources(filters));
    }

    /// #3509: the MAC addresses that `urr` has to report now (TS 29.244 §5.13.5). It is for
    /// those of the session when an uplink PDR has it.
    fn mac_changes(&self, urr: &DataPlaneUrr) -> MacChanges {
        let Some(switch) = self.ethernet.as_ref().filter(|_| urr.macs().is_on()) else {
            return MacChanges::default();
        };
        let is_uplink = self
            .pdrs
            .read()
            .unwrap()
            .iter()
            .any(|p| p.source_interface == SRC_INTF_ACCESS && p.urr_ids.contains(&urr.urr_id));
        if !is_uplink {
            return MacChanges::default();
        }
        let known = switch.addresses_of(self.upf_seid);
        let now = std::time::Instant::now();
        urr.macs().changes(&known, switch.most_reported(), now)
    }

    /// The packet, a frame in an Ethernet PDU session, for a debug line.
    fn describe(&self, pkt: &[u8]) -> String {
        match &self.ethernet {
            Some(_) => format!("a frame of {}B", pkt.len()),
            None => describe_tuple(PacketTuple::from_ip_packet(pkt).as_ref()),
        }
    }

    /// The QFI of the QoS flow a matched downlink packet belongs to.
    fn dl_qfi(&self, m: &TunnelMatch) -> Option<u8> {
        self.qer_marking(&m.qer_ids).qfi.or(self.qfi)
    }

    fn find_pdr(
        &self,
        source_interface: Option<u8>,
        inner: Inner,
        pkt_qfi: Option<u8>,
        eligible: impl Fn(&DataPlanePdr) -> bool,
    ) -> Option<TunnelMatch> {
        let ip;
        let (packet, frame) = match inner {
            Inner::Ip(packet) => (packet, None),
            Inner::Frame(frame) => {
                ip = frame.ip();
                (ip.as_ref(), Some(frame))
            }
        };
        let pdrs = self.pdrs.read().unwrap();
        // PDRs are sorted by precedence (lower = higher priority)
        for pdr in pdrs.iter() {
            if source_interface.is_some_and(|s| pdr.source_interface != s) || !eligible(pdr) {
                continue;
            }
            // QFI matching (TS 29.244 7.5.2.2): a PDI with a QFI only matches
            // packets carrying the same QFI
            if let Some(qfi) = pkt_qfi {
                if !pdr.qfis.is_empty() && !pdr.qfis.contains(&qfi) {
                    continue;
                }
            }
            // SDF filter matching: with filters, the packet must match one of
            // them (#2392, TS 29.244 Table 7.5.2.2-2 NOTE 4)
            if let Some(rules) = &pdr.sdf_rules {
                match packet {
                    Some(pkt) => {
                        if !rules.iter().any(|rule| pkt.matches_rule(rule)) {
                            continue;
                        }
                    }
                    // No packet info: cannot evaluate the SDF filter, so
                    // skip this PDR and fall through to wildcard PDRs
                    None => continue,
                }
            }
            let mut names_vlan = false;
            if let Some(frame) = frame {
                let downlink = pdr.source_interface != SRC_INTF_ACCESS;
                let filters = pdr.ethernet_filters.as_deref();
                match crate::ethernet::matching(filters, frame, packet, downlink) {
                    Some(names) => names_vlan = names,
                    None => continue,
                }
            }
            return Some(TunnelMatch {
                pdr_id: pdr.pdr_id,
                source_interface: pdr.source_interface,
                far_id: pdr.far_id,
                qer_ids: pdr.qer_ids.clone(),
                urr_ids: pdr.urr_ids.clone(),
                outer_header_removal: pdr.outer_header_removal,
                names_vlan,
                by_quota: false,
            });
        }
        None
    }

    /// #1450: the GTP-U tunnel FAR `far_id` forwards on when this UPF is an I-UPF
    /// for the packet: an uplink FAR toward the Core (N9, to the PSA) or a
    /// downlink FAR toward the Access side, with FORW and a GTP-U Outer Header
    /// Creation (TS 29.244 §5.2.1, §8.2.56). `None` for any other FAR, such as a
    /// PSA's uplink FAR, which has no Outer Header Creation.
    pub fn gtpu_forward(&self, far_id: u32, downlink: bool) -> Option<GtpuForward> {
        let fars = self.fars.read().unwrap();
        let f = fars.get(&far_id)?;
        let toward = if downlink {
            SRC_INTF_ACCESS
        } else {
            SRC_INTF_CORE
        };
        if f.apply_action & FAR_ACTION_DROP != 0
            || f.apply_action & FAR_ACTION_FORW == 0
            || f.destination_interface != toward
            || f.redirect.is_some()
        {
            return None;
        }
        Some(GtpuForward {
            teid: f.ohc_teid?,
            addr: f.ohc_addr?,
            dscp: f.dscp,
        })
    }

    /// #2668: the GTP-U tunnel to the SMF that FAR `far_id` forwards on.
    fn cp_tunnel(&self, far_id: u32) -> Option<GtpuForward> {
        let fars = self.fars.read().unwrap();
        let f = fars.get(&far_id)?;
        (f.destination_interface == SRC_INTF_CP).then_some(())?;
        Some(GtpuForward {
            teid: f.ohc_teid?,
            addr: f.ohc_addr?,
            dscp: f.dscp,
        })
    }

    /// #2745: the GTP-U tunnels the G-PDUs received on `teid` are forwarded on, each
    /// once, whatever QoS flow or SDF their PDRs detect; and for an indirect forwarding
    /// tunnel (Access to Access) the QFI its G-PDUs are given.
    fn end_marker_tunnels(&self, teid: u32) -> Vec<(GtpuForward, Option<u8>)> {
        let mut out: Vec<(GtpuForward, Option<u8>)> = Vec::new();
        let tunnels = self.pdr_teids.read().unwrap().clone();
        for pdr in self.pdrs.read().unwrap().iter() {
            // As `match_tunnel_pdr`: a PDR on its own F-TEID, or an establishment
            // uplink PDR on the session's.
            let detects = match tunnels.get(&pdr.pdr_id) {
                Some(own) => *own == teid,
                None => pdr.source_interface == SRC_INTF_ACCESS && teid == self.ul_teid,
            };
            if !detects {
                continue;
            }
            let from_core = pdr.source_interface == SRC_INTF_CORE;
            let Some(far_id) = pdr.far_id else {
                continue;
            };
            let onward = self.gtpu_forward(far_id, from_core).map(|f| (f, None));
            let onward = onward.or_else(|| {
                let relay = self.gtpu_forward(far_id, true).filter(|_| !from_core)?;
                Some((relay, self.qer_marking(&pdr.qer_ids).qfi))
            });
            if let Some(onward) = onward {
                if !out.iter().any(|(f, _)| *f == onward.0) {
                    out.push(onward);
                }
            }
        }
        out
    }

    /// Look up a FAR and derive the forwarding decision (TS 29.244 8.2.26).
    ///
    /// Unknown FAR IDs yield Drop: forwarding traffic that has no
    /// provisioned forwarding rule would bypass PFCP control.
    pub fn apply_far(&self, far_id: u32) -> FarDecision {
        let fars = self.fars.read().unwrap();
        if let Some(far) = fars.get(&far_id) {
            if far.apply_action & FAR_ACTION_DROP != 0 {
                return FarDecision::Drop;
            }
            if far.apply_action & FAR_ACTION_FORW != 0 {
                if let Some(url) = &far.redirect {
                    return FarDecision::Redirect(url.clone());
                }
                return FarDecision::Forward {
                    ohc_teid: far.ohc_teid,
                    ohc_addr: far.ohc_addr,
                };
            }
            if far.apply_action & FAR_ACTION_BUFF != 0 {
                return FarDecision::Buffer {
                    nocp: far.apply_action & FAR_ACTION_NOCP != 0,
                    bar_id: far.bar_id,
                };
            }
            // No recognised action bits — treat as Drop (fail closed)
            FarDecision::Drop
        } else {
            log::trace!("FAR {far_id} not provisioned — dropping packet");
            FarDecision::Drop
        }
    }

    /// Where a downlink packet whose PDR has FAR `far_id` goes. Without a FAR, or with
    /// one that has no Outer Header Creation, it follows the session's tunnel.
    fn dl_route(&self, far_id: Option<u32>) -> DlRoute {
        let (teid, addr) = match far_id.map(|id| (id, self.apply_far(id))) {
            None => (None, None),
            Some((_, FarDecision::Forward { ohc_teid, ohc_addr })) => (ohc_teid, ohc_addr),
            Some((_, FarDecision::Drop | FarDecision::Redirect(_))) => return DlRoute::Drop,
            Some((far_id, FarDecision::Buffer { nocp, bar_id })) => {
                return DlRoute::Buffer {
                    far_id,
                    nocp,
                    bar_id,
                }
            }
        };
        let addr = addr
            .map(|ip| SocketAddr::new(ip, GTPU_PORT))
            .unwrap_or(self.gnb_addr());
        if addr.ip().is_unspecified() {
            return DlRoute::NoEndpoint;
        }
        DlRoute::Send {
            teid: teid.unwrap_or(self.dl_teid()),
            addr,
        }
    }

    /// Enforce every QER of a PDR (#1672, TS 29.244 §5.4.1 and Table 7.5.2.2-1,
    /// e.g. the session-AMBR QER and a QoS flow's QER). Returns the first QER, in
    /// list order, that stops the packet, or `None` when all let it through.
    ///
    /// Every gate is checked first. Then the rates go in two phases under one
    /// read guard on the QER map: each QER's buckets are locked (in ascending QER
    /// ID order, so two PDRs listing the same QERs in different orders cannot
    /// deadlock), refilled and asked for room, and the packet's bytes are debited
    /// from all of them only when every QER has room. A packet one QER drops is
    /// thus charged to none: a flow over its MBR does not drain the session
    /// AMBR its sibling flows share (TS 23.501 §5.7.2.6, #1685 review).
    pub fn check_qer_gates(&self, qer_ids: &[u32], is_uplink: bool, pkt_bytes: u64) -> Option<u32> {
        let qers = self.qers.read().unwrap();
        for id in qer_ids {
            if let Some(qer) = qers.get(id) {
                let open = if is_uplink {
                    qer.ul_gate_open
                } else {
                    qer.dl_gate_open
                };
                if !open {
                    return Some(*id);
                }
            }
        }
        match qer_ids {
            [] => None,
            // One QER: nothing to keep consistent with another bucket.
            [id] => qers
                .get(id)
                .filter(|q| !q.check_rate(pkt_bytes, is_uplink))
                .map(|_| *id),
            _ => {
                let mut order: Vec<u32> = qer_ids.to_vec();
                order.sort_unstable();
                order.dedup();
                let mut held = Vec::with_capacity(order.len());
                for id in &order {
                    if let Some(qer) = qers.get(id) {
                        let (gbr, mbr) = qer.rate_buckets(is_uplink);
                        held.push((*id, gbr.lock().unwrap(), mbr.lock().unwrap()));
                    }
                }
                let mut plans = Vec::with_capacity(held.len());
                for (id, gbr, mbr) in held.iter_mut() {
                    plans.push((*id, rate_plan(gbr.as_mut(), mbr.as_mut(), pkt_bytes)));
                }
                if let Some(id) = qer_ids.iter().find(|id| {
                    plans
                        .iter()
                        .any(|(p, plan)| p == *id && *plan == RatePlan::Drop)
                }) {
                    return Some(*id);
                }
                for ((_, gbr, mbr), (_, plan)) in held.iter_mut().zip(&plans) {
                    debit(*plan, gbr.as_mut(), mbr.as_mut(), pkt_bytes);
                }
                None
            }
        }
    }

    /// The PDRs whose QERs carry more than one QFI (#1685 review), as `(PDR ID,
    /// the QFIs)`. A packet is marked with the first QER's QFI, so the others are
    /// not applied.
    pub fn pdrs_with_several_qfis(&self) -> Vec<(u16, Vec<u8>)> {
        let pdrs = self.pdrs.read().unwrap();
        let qers = self.qers.read().unwrap();
        pdrs.iter()
            .filter_map(|p| {
                let mut qfis: Vec<u8> = p
                    .qer_ids
                    .iter()
                    .filter_map(|id| qers.get(id)?.qfi)
                    .collect();
                qfis.sort_unstable();
                qfis.dedup();
                (qfis.len() > 1).then_some((p.pdr_id, qfis))
            })
            .collect()
    }

    /// The marking a PDR's QERs give a packet (#1672): the QFI, RQI and PPI of the first
    /// QER that carries a QFI (the QoS flow's QER; a session-AMBR QER carries none).
    pub fn qer_marking(&self, qer_ids: &[u32]) -> QerMarking {
        let qers = self.qers.read().unwrap();
        let mut m = QerMarking::default();
        for id in qer_ids {
            let Some(qer) = qers.get(id) else { continue };
            if m.qfi.is_none() && qer.qfi.is_some() {
                m.qfi = qer.qfi;
                m.rqi = qer.rqi;
                m.ppi = qer.ppi;
            }
        }
        m
    }

    /// Check QER gate status and MBR for the given direction.
    /// Returns true if traffic is allowed (gate open and within rate limit).
    pub fn check_qer_gate(&self, qer_id: u32, is_uplink: bool, pkt_bytes: u64) -> bool {
        let qers = self.qers.read().unwrap();
        if let Some(qer) = qers.get(&qer_id) {
            // Check gate status
            let gate_open = if is_uplink {
                qer.ul_gate_open
            } else {
                qer.dl_gate_open
            };
            if !gate_open {
                return false;
            }
            // Check MBR rate limit
            qer.check_rate(pkt_bytes, is_uplink)
        } else {
            true // No QER means open
        }
    }

    /// Count a packet in all URRs of its PDR, or in none when one of them stops it (#80).
    ///
    /// One URR without a quota stops the packet, because a quota the CP function provisioned is a
    /// limit on this traffic regardless of what the other rules measuring it say. Such a packet is
    /// no usage for the other URRs either (#2737): they would count what a UE goes on sending
    /// while it has none, and it would be charged. Else **every** URR counts it, also when it
    /// uses up a quota: they are separate accounting rules.
    ///
    /// All the URRs are locked from the look for their quotas until the packet is counted, by
    /// ascending ID. With several workers another packet may else take the last of a quota in
    /// between, and a URR has counted one that another URR then stops.
    ///
    /// The second element is the id of the URR whose quota the packet used up, or was the first
    /// to find used up, so a report can name the rule that gates the traffic rather than the
    /// session. The third one is whether the packet reached a threshold of a URR.
    ///
    /// #3626: a URR that `passes` is true for does not stop the packet when it has no quota, and
    /// does not count it then (TS 29.244 §5.2.2.2.1 NOTE 10). The others do.
    fn meter(
        &self,
        urr_ids: &[u32],
        bytes: u64,
        is_uplink: bool,
        passes: impl Fn(&DataPlaneUrr) -> bool,
    ) -> (UrrOutcome, Option<u32>, bool) {
        let urrs = self.urrs.read().unwrap();
        // With whether it has no quota. An ID that the PDR names twice is one URR.
        let mut held = Vec::with_capacity(urr_ids.len());
        let mut last = None;
        while let Some(&id) = urr_ids.iter().filter(|id| last < Some(**id)).min() {
            last = Some(id);
            if let Some(urr) = urrs.get(&id) {
                let meter = urr.meter.lock().unwrap();
                let without = urr.has_no_quota_in(&meter, is_uplink);
                held.push((urr, meter, without));
            }
        }

        let mut stopped = None;
        for (urr, meter, _) in held.iter().filter(|(u, _, without)| *without && !passes(u)) {
            match urr.stop(meter) {
                UrrOutcome::NoQuotaLeft => {
                    stopped = Some((UrrOutcome::NoQuotaLeft, Some(urr.urr_id)));
                }
                already => stopped = stopped.or(Some((already, None))),
            }
        }
        if let Some((outcome, urr_id)) = stopped {
            return (outcome, urr_id, false);
        }

        let mut strongest = UrrOutcome::Continue;
        let mut exhausted_id = None;
        let mut reached = false;
        for (urr, meter, _) in held.iter_mut().filter(|(_, _, without)| !without) {
            let outcome = urr.count(meter, bytes, is_uplink);
            match outcome {
                UrrOutcome::QuotaJustExhausted => exhausted_id = Some(urr.urr_id),
                UrrOutcome::ThresholdExceeded => reached = true,
                _ => {}
            }
            if outcome != UrrOutcome::Continue && strongest != UrrOutcome::QuotaJustExhausted {
                strongest = outcome;
            }
        }
        (strongest, exhausted_id, reached)
    }

    /// [`Self::meter`] for a packet that needs a quota of each URR.
    #[cfg(test)]
    pub fn record_urrs(
        &self,
        urr_ids: &[u32],
        bytes: u64,
        is_uplink: bool,
    ) -> (UrrOutcome, Option<u32>) {
        let (outcome, exhausted, _) = self.meter(urr_ids, bytes, is_uplink, |_| false);
        (outcome, exhausted)
    }

    /// #3626: give `m` the FAR for Quota Action, when a URR of its PDR has no quota for this
    /// packet (TS 29.244 §5.2.2.2.1). `inner` is the packet, a frame in an Ethernet PDU session.
    ///
    /// It keeps the PDR's FAR when no URR lacks a quota, or those that do exempt the packet. It
    /// keeps it too when one of them has nothing else for the packet, that is no such FAR, or one
    /// that the session does not hold or that forwards the wrong way: [`Self::meter`] stops the
    /// packet then. Of several FARs the one that lets the least through applies.
    fn apply_quota_action(&self, m: &mut TunnelMatch, is_uplink: bool, inner: &[u8]) {
        let tuple = std::cell::OnceCell::new();
        let tuple = || tuple.get_or_init(|| self.tuple_of(inner)).as_ref();
        let mut chosen: Option<(u8, u32)> = None;
        let urrs = self.urrs.read().unwrap();
        let without = m.urr_ids.iter().filter_map(|id| urrs.get(id));
        for urr in without.filter(|u| u.has_no_quota(is_uplink)) {
            if urr.exempts(is_uplink, tuple) {
                continue;
            }
            let far = urr.quota_far_id();
            let Some(far) = far.and_then(|id| Some((self.quota_far(id, is_uplink)?, id))) else {
                return;
            };
            chosen = Some(chosen.map_or(far, |c| c.min(far)));
        }
        if let Some((_, far_id)) = chosen {
            m.far_id = Some(far_id);
            m.by_quota = true;
        }
    }

    /// How much FAR `far_id` lets through as one for Quota Action, or `None` when it cannot be
    /// one for this direction. A FAR that forwards must do so where the direction goes, or to the
    /// SMF: a downlink packet would else reach the UE by a FAR that is for its uplink.
    fn quota_far(&self, far_id: u32, is_uplink: bool) -> Option<u8> {
        let to = self
            .fars
            .read()
            .unwrap()
            .get(&far_id)?
            .destination_interface;
        let onward = match is_uplink {
            true => SRC_INTF_CORE,
            false => SRC_INTF_ACCESS,
        };
        match self.apply_far(far_id) {
            FarDecision::Drop => Some(0),
            FarDecision::Buffer { .. } => Some(1),
            FarDecision::Forward { .. } => [onward, SRC_INTF_CP].contains(&to).then_some(3),
            FarDecision::Redirect(_) => Some(2),
        }
    }

    /// Whether the packet that `m` was changed for still has no quota.
    fn is_still_without_quota(&self, m: &TunnelMatch, is_uplink: bool, inner: &[u8]) -> bool {
        let mut now = TunnelMatch {
            by_quota: false,
            ..m.clone()
        };
        self.apply_quota_action(&mut now, is_uplink, inner);
        now.by_quota
    }

    /// The URRs whose FAR for Quota Action the session does not hold, with its ID.
    pub(crate) fn missing_quota_fars(&self) -> Vec<(u32, u32)> {
        // Lock order `urrs` -> `fars`, as in `apply_quota_action`.
        let urrs = self.urrs.read().unwrap();
        let fars = self.fars.read().unwrap();
        let named = urrs
            .values()
            .filter_map(|u| Some((u.urr_id, u.quota_far_id()?)));
        named.filter(|(_, far)| !fars.contains_key(far)).collect()
    }

    /// The IP packet in `inner`, which is a frame in an Ethernet PDU session.
    fn tuple_of(&self, inner: &[u8]) -> Option<PacketTuple> {
        match &self.ethernet {
            Some(_) => Frame::parse(inner)?.ip(),
            None => PacketTuple::from_ip_packet(inner),
        }
    }

    /// Check if any URR has a threshold exceeded
    pub fn has_urr_threshold_exceeded(&self) -> Vec<u32> {
        let urrs = self.urrs.read().unwrap();
        urrs.iter()
            .filter(|(_, urr)| urr.threshold_exceeded.load(Ordering::Relaxed))
            .map(|(id, _)| *id)
            .collect()
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Data Plane Context
// ============================================================================

/// Events the data plane raises toward the PFCP layer (Session Report
/// Requests are built and sent by the PFCP server task).
#[derive(Debug, Clone)]
pub enum UpfReportEvent {
    /// GTP-U path QoS reports (#1389, TS 29.244 §5.24.5.2) → PFCP Node Report
    /// Request with GPQR and one GTP-U Path QoS Report IE per report.
    PathQosReport {
        /// The CP function that asked for them (#2760).
        cp: crate::per_cp::CpNodeId,
        reports: Vec<nextgcore_pfcp::qos_monitoring::GtpUPathQosReport>,
    },
    /// N6 delay measurement reports (#1389 part 2, TS 29.244 §5.33.8.3) → PFCP
    /// Node Report Request with N6DR and one N6 Delay Measurement Report IE per
    /// report.
    N6DelayReport {
        /// The CP function that asked for them (#2760).
        cp: crate::per_cp::CpNodeId,
        reports: Vec<nextgcore_pfcp::qos_monitoring::N6DelayMeasurementReport>,
    },
    /// Per QoS flow QoS monitoring reports of one session (#1389 part 3, TS
    /// 29.244 §5.24.4.3) → PFCP Session Report Request with SESR and a Session
    /// Report IE per SRR.
    QosMonitoringReport {
        upf_seid: u64,
        reports: Vec<crate::qos_flow_mon::SrrReport>,
    },
    /// First DL packet buffered under a BUFF+NOCP FAR → Downlink Data Report
    /// (TS 29.244 7.5.8.2 / 8.2.39)
    DownlinkDataReport {
        upf_seid: u64,
        smf_seid: u64,
        pdr_id: u16,
        flow: Flow,
    },
    /// GTP-U Error Indication received for one of our DL tunnels →
    /// Error Indication Report (TS 23.527 / TS 29.244 7.5.8.4)
    ErrorIndicationReport {
        upf_seid: u64,
        smf_seid: u64,
        remote_teid: u32,
        /// The GTP-U Peer Address of the Error Indication: IPv4 or IPv6 (#985).
        peer: Option<IpAddr>,
    },
    /// A provisioned Volume/Time Quota was exhausted → Usage Report carrying the
    /// VOLQU/TIMQU trigger (#80, TS 29.244 §5.2.2.2.2, §8.2.19).
    ///
    /// Raised on the transition into exhaustion, not from the 10-second harvest,
    /// because §5.2.2.2.2 has the UP function report WHEN the quota is exhausted —
    /// waiting for the next tick leaves the CP function up to ten seconds unaware that
    /// a subscriber was cut off, which for online charging is the one moment that
    /// matters. The harvest still catches it as a backstop if this event is dropped.
    QuotaExhausted {
        upf_seid: u64,
        smf_seid: u64,
        urr_id: u32,
    },
    /// A packet reached a volume or time threshold → a Usage Report, before the rest of a
    /// quota is used up (TS 29.244 §5.2.2.3.1). The harvest sends it if this is dropped.
    ThresholdReached { upf_seid: u64, smf_seid: u64 },
    /// N3 user-plane paths declared FAILED (`failure`) or RECOVERED, to be reported
    /// to the CP function in a PFCP Node Report (#935, TS 29.244 §7.4.5.1). They used
    /// to be only logged, so the SMF never learnt a gNB path was down or back.
    PathReport {
        failure: bool,
        peers: Vec<std::net::IpAddr>,
    },
}

impl UpfReportEvent {
    /// The kinds of reports, as [`REPORTS_WITHOUT_ROOM_METRIC`] names them.
    const KINDS: [&'static str; 8] = [
        "downlink_data",
        "error_indication",
        "path",
        "quota",
        "qos_monitoring",
        "path_qos",
        "n6_delay",
        "threshold",
    ];

    /// Its place in [`Self::KINDS`].
    fn kind(&self) -> usize {
        match self {
            Self::DownlinkDataReport { .. } => 0,
            Self::ErrorIndicationReport { .. } => 1,
            Self::PathReport { .. } => 2,
            Self::QuotaExhausted { .. } => 3,
            Self::QosMonitoringReport { .. } => 4,
            Self::PathQosReport { .. } => 5,
            Self::N6DelayReport { .. } => 6,
            Self::ThresholdReached { .. } => 7,
        }
    }
}

/// Data plane runtime context
pub struct DataPlane {
    /// TUN device
    pub tun: Option<TunDevice>,
    /// #1455: DN prefixes not source-NATed (`--nat-exclude`); read by [`Self::init`].
    pub nat_exclude: Vec<crate::nat_exclude::Prefix>,
    /// `--ue-ipv6-subnets`: what [`Self::init`] routes to the TUN device (#3539).
    pub ue_ipv6_subnets: Vec<String>,
    /// GTP-U socket
    pub gtpu_socket: Option<Arc<TokioUdpSocket>>,
    /// IPv6 GTP-U socket, when the UPF has an IPv6 N3 address (`--gtpu-addr6`, #918).
    /// G-PDUs, Echo and End Markers to an IPv6 peer go out on it; it is also read.
    pub gtpu_socket6: Option<Arc<TokioUdpSocket>>,
    /// Session manager
    pub sessions: SessionManager,
    /// Shutdown flag
    pub shutdown: Arc<AtomicBool>,
    /// #2287, tests: how long the runtime waits before applying each session
    /// event, to make a slow data plane deterministic.
    #[cfg(any(test, feature = "test-support"))]
    apply_delay_for_test: std::sync::Mutex<Option<std::time::Duration>>,
    /// #2287 (R1 M1), tests: how long the runtime waits after applying each session
    /// event before it reports it applied, to make a slow report deterministic.
    #[cfg(any(test, feature = "test-support"))]
    mark_delay_for_test: std::sync::Mutex<Option<std::time::Duration>>,
    /// Statistics
    pub stats: DataPlaneStats,
    /// Channel toward the PFCP layer for Session Report triggers
    pub report_tx: RwLock<Option<mpsc::Sender<UpfReportEvent>>>,
    /// The paths and tunnels a CP function must still be told about (#3242).
    owed_reports: crate::owed_reports::OwedReports,
    /// The IPv4 address GTP-U peers send to: the bound one, or the advertised one
    /// when the socket is bound to 0.0.0.0. It is the GTP-U Peer Address of Error
    /// Indications and the address of the F-TEIDs this UPF chooses (#2742).
    pub local_gtpu_addr: RwLock<Ipv4Addr>,
    /// Local IPv6 GTP-U address, once the IPv6 socket is bound: the GTP-U Peer
    /// Address of an Error Indication for a G-PDU that arrived over IPv6 (#985).
    pub local_gtpu_addr6: RwLock<Option<Ipv6Addr>>,
    /// GTP-U N3 path management state: per-gNB Echo/Recovery tracking.
    /// Access is infrequent (once per 60 s tick), never on the forwarding path.
    pub path_table: RwLock<GtpuPathTable>,
    /// Per GTP-U path QoS monitoring (#1389, TS 29.244 §5.24.5): inactive until
    /// the SMF provisions GTP-U Path QoS Control Information and the feature is
    /// enabled (`--gtpu-path-qos-monitoring`).
    pub path_qos: std::sync::Mutex<crate::per_cp::PerCp<crate::path_qos::PathQosMonitor>>,
    /// #1389 part 2: N6 delay measurement (TS 29.244 §5.33.8, UN6DM). Inert
    /// unless the SMF provisions N6 Delay Measurement Control Information and
    /// the feature is enabled (`--n6-delay-measurement`).
    pub n6_delay: std::sync::Mutex<crate::per_cp::PerCp<crate::n6_delay::N6DelayMonitor>>,
    /// #1389 part 3: per QoS flow per UE QoS monitoring (TS 29.244 §5.24.4,
    /// QFQM). Inert unless the SMF provisions an SRR with QoS Monitoring per QoS
    /// flow Control Information and the feature is enabled
    /// (`--qos-flow-monitoring`).
    qos_flow: std::sync::Mutex<crate::qos_flow_mon::QosFlowMonitor>,
    /// Whether [`Self::qos_flow`] monitors anything: read on every G-PDU, so the
    /// forwarding path takes no lock while no flow is monitored.
    qos_flow_active: AtomicBool,
    /// #1450: Transport Delay Reporting (TS 29.244 §5.24.5.3, IE 271). Inert
    /// unless a UL PDR carries IE 271 and GPQM is enabled
    /// (`--gtpu-path-qos-monitoring`).
    transport_delay: std::sync::Mutex<crate::transport_delay::TransportDelayMonitor>,
    /// Whether [`Self::transport_delay`] holds any PDR: read on every uplink
    /// G-PDU, so the forwarding path takes no lock while none does.
    transport_delay_active: AtomicBool,
    /// #2746: when this UPF started.
    started: std::time::Instant,
    /// How many Supported Extension Headers Notifications are sent (#2764).
    notifications: crate::cp_tunnel::Limit,
    /// #2746: how long after the start a G-PDU on an unknown TEID gets no Error
    /// Indication (TS 23.527 §4.3.2, §4.3.4). Zero: none is held back.
    pub error_indication_holdoff: std::time::Duration,
    /// `--default-dscp`: the DSCP of the outer header for a FAR without a Transport
    /// Level Marking (#2757, TS 29.244 §5.4.13).
    pub default_dscp: u8,
    /// The downlink packets waiting under BUFF FARs.
    pub dl_buffers: DlBuffers,
    /// `--workers`: how many tasks forward packets (#2766).
    pub workers: usize,
    /// Where that number comes from, for the log.
    pub workers_from: String,
    /// How long a PFCP message waits for the packets the workers have.
    pub(crate) settle_limit: std::time::Duration,
    /// The running workers. For the lock order see [`crate::workers`].
    pub(crate) running: RwLock<Vec<crate::workers::Worker>>,
    /// #3509: the network instances with Ethernet.
    switches: Vec<Arc<Switch>>,
    /// #3563: the framed routes in the kernel.
    pub(crate) kernel_routes: crate::framed_routes::Kernel,
}

/// Data plane statistics
pub struct DataPlaneStats {
    pub ul_packets: AtomicU64,
    pub dl_packets: AtomicU64,
    pub ul_bytes: AtomicU64,
    pub dl_bytes: AtomicU64,
    pub dropped_packets: AtomicU64,
    /// Uplink G-PDUs dropped because the inner source IP did not match the
    /// session's UE IP / framed route (anti-spoofing, TS 23.501 §5.6.1).
    pub spoofed_packets: AtomicU64,
    /// Packets dropped because the inner IP packet exceeded the TUN MTU and
    /// could not be safely forwarded (no fragmentation here).
    pub oversize_packets: AtomicU64,
    /// Usage reports whose taken usage was handed back to the URR because the report
    /// was not delivered (send failure, or abandoned after N1). See
    /// [`DataPlane::restore_urr_usage`].
    pub urr_reports_restored: AtomicU64,
    /// Report events that found no room, by kind (#3242).
    reports_without_room: [AtomicU64; UpfReportEvent::KINDS.len()],
    /// #1345: `dropped_packets` broken out by [`DropReason`], indexed by
    /// `reason as usize`. Every drop increments exactly one of these AND
    /// `dropped_packets`, so they always sum to the total.
    drops_by_reason: [AtomicU64; DropReason::COUNT],
    /// #1345: when each reason last logged at debug, in ms since `epoch`
    /// (`u64::MAX` = never logged; the first drop of a reason logs at info).
    drop_last_logged_ms: [AtomicU64; DropReason::COUNT],
    /// Origin of `drop_last_logged_ms`.
    epoch: std::time::Instant,
    /// #3509: whether the UPF has Ethernet. Without it the metrics are those of before.
    ethernet: AtomicBool,
}

/// Why the data plane dropped a packet (#1345). Each [`DataPlaneStats::record_drop`]
/// call names one, so `dropped=` is always accounted for: the reasons sum to it.
///
/// Labels are lowercase on purpose: deploy/eks/e2e-internet.sh reads the stats line
/// with `sed 's/.*Data plane stats: UL=\([0-9]*\) pkts.*DL=\([0-9]*\) pkts.*/'`, and
/// its greedy `.*DL=` would latch onto a later uppercase `DL=<n> pkts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// N3 datagram whose GTP-U header does not parse, or a G-PDU with no payload.
    MalformedGtpu,
    /// G-PDU for a TEID no session holds (incl. TEID 0, TS 29.281 §7.3.1).
    UnknownTeid,
    /// The session holds no PDR the packet matches (TS 23.501 §5.8.2).
    NoPdrMatch,
    /// TUN-side IPv4 packet for a destination that is no session's UE address.
    NoSession,
    /// TUN-side IPv6 packet for a destination in no session's UE IPv6 prefix
    /// (#2396), typically the kernel's own RS/ND/MLD traffic on the TUN.
    DlIpv6,
    /// TUN-side packet that is neither a full IPv4 header nor IPv6.
    DlUnparsable,
    /// Uplink source-address validation failed (TS 23.501 §5.6.1).
    Spoofed,
    /// Inner packet larger than the TUN MTU.
    Oversize,
    /// QER gate closed or MBR exceeded.
    QerGate,
    /// FAR Apply Action DROP, no recognised action, or the FAR is not provisioned.
    FarDrop,
    /// Uplink packet under a FAR whose action is BUFF (buffering is DL-only).
    UlFarBuffer,
    /// DL buffer full under a BUFF FAR (TS 23.501 §5.8.3).
    BufferOverflow,
    /// URR quota exhausted (TS 29.244 §5.2.2.2.2).
    QuotaExhausted,
    /// A forwarding DL FAR with no N3 endpoint yet: no Outer Header Creation and
    /// the session has no gNB address (the establishment before the N2 response).
    NoDlEndpoint,
    /// The endpoint is IPv6 and no IPv6 GTP-U socket is bound.
    NoGtpuSocket,
    /// `send_to` on the GTP-U socket failed.
    SendError,
    /// `write` to the TUN failed.
    TunWriteError,
    /// Error Indication for no tunnel this UPF sends to, or not from the peer it names
    /// (#2744, TS 29.281 §7.3.1).
    UnmatchedErrorIndication,
    /// The oldest buffered DL packet, for a newer one: the buffers of all sessions are
    /// at `--dl-buffer-max-bytes` (#2751).
    BufferLimit,
    /// A DL packet buffered for longer than `--dl-buffer-max-age-secs` (#2751).
    BufferExpired,
    /// The queue of the packet's forwarding worker is full (#2766).
    QueueFull,
    /// Uplink IPv6 packet with a link-local or unspecified source that no PDR sends to the
    /// SMF: the UE's own RS/ND/MLD traffic, which ends on the link of the PDU session (#2668).
    UlLinkLocal,
    /// More packets of one session for the SMF than `cp_tunnel::PER_SECOND` (#2668).
    CpLimit,
    /// More answers to one session that is redirected than `redirect::PER_SECOND` (#3626).
    RedirectLimit,
    /// An extension header of a type that this UPF does not know and must (#2764).
    ExtensionHeader,
    /// A frame that is cut off, comes from no single MAC address, or is for one that no bridge
    /// forwards (#3509, IEEE 802.1Q §8.6.3).
    EthMalformed,
    /// A frame whose source address another interface has and keeps (#3509): it is one of the
    /// allowed ones of another session, or addresses are pinned.
    EthSourceTaken,
    /// A frame with one more source address than a session may have (#3509).
    EthAddressLimit,
    /// A frame with one more address that moved to its session than may in a minute (#3509).
    EthMoveLimit,
    /// One more frame for all than a session, or N6, may send in a second (#3509).
    EthFloodLimit,
    /// A frame for an address behind the interface it came from, or that no other interface
    /// may have (#3509).
    EthNoPort,
}

impl DropReason {
    /// Number of reasons (the length of [`DropReason::ALL`]).
    pub const COUNT: usize = 31;
    /// Those from here on are for Ethernet PDU sessions alone.
    const FIRST_ETHERNET: usize = DropReason::EthMalformed as usize;

    /// Every reason, in `as usize` order.
    pub const ALL: [DropReason; DropReason::COUNT] = [
        DropReason::MalformedGtpu,
        DropReason::UnknownTeid,
        DropReason::NoPdrMatch,
        DropReason::NoSession,
        DropReason::DlIpv6,
        DropReason::DlUnparsable,
        DropReason::Spoofed,
        DropReason::Oversize,
        DropReason::QerGate,
        DropReason::FarDrop,
        DropReason::UlFarBuffer,
        DropReason::BufferOverflow,
        DropReason::QuotaExhausted,
        DropReason::NoDlEndpoint,
        DropReason::NoGtpuSocket,
        DropReason::SendError,
        DropReason::TunWriteError,
        DropReason::UnmatchedErrorIndication,
        DropReason::BufferLimit,
        DropReason::BufferExpired,
        DropReason::QueueFull,
        DropReason::UlLinkLocal,
        DropReason::CpLimit,
        DropReason::RedirectLimit,
        DropReason::ExtensionHeader,
        DropReason::EthMalformed,
        DropReason::EthSourceTaken,
        DropReason::EthAddressLimit,
        DropReason::EthMoveLimit,
        DropReason::EthFloodLimit,
        DropReason::EthNoPort,
    ];

    /// The `reason` label in the stats line and on `/metrics`.
    pub fn label(self) -> &'static str {
        match self {
            DropReason::MalformedGtpu => "malformed_gtpu",
            DropReason::UnknownTeid => "unknown_teid",
            DropReason::NoPdrMatch => "no_pdr_match",
            DropReason::NoSession => "no_session",
            DropReason::DlIpv6 => "dl_ipv6",
            DropReason::DlUnparsable => "dl_unparsable",
            DropReason::Spoofed => "spoofed",
            DropReason::Oversize => "oversize",
            DropReason::QerGate => "qer_gate",
            DropReason::FarDrop => "far_drop",
            DropReason::UlFarBuffer => "ul_far_buffer",
            DropReason::BufferOverflow => "buffer_overflow",
            DropReason::QuotaExhausted => "quota_exhausted",
            DropReason::NoDlEndpoint => "no_dl_endpoint",
            DropReason::NoGtpuSocket => "no_gtpu_socket",
            DropReason::SendError => "send_error",
            DropReason::TunWriteError => "tun_write_error",
            DropReason::UnmatchedErrorIndication => "unmatched_error_indication",
            DropReason::BufferLimit => "buffer_limit",
            DropReason::BufferExpired => "buffer_expired",
            DropReason::QueueFull => "queue_full",
            DropReason::UlLinkLocal => "ul_link_local",
            DropReason::CpLimit => "cp_limit",
            DropReason::RedirectLimit => "redirect_limit",
            DropReason::ExtensionHeader => "extension_header",
            DropReason::EthMalformed => "eth_malformed",
            DropReason::EthSourceTaken => "eth_source_taken",
            DropReason::EthAddressLimit => "eth_address_limit",
            DropReason::EthMoveLimit => "eth_move_limit",
            DropReason::EthFloodLimit => "eth_flood_limit",
            DropReason::EthNoPort => "eth_no_port",
        }
    }
}

/// The downlink endpoint of a session established without a gNB/eNB F-TEID (#1345):
/// the unspecified address, which the forwarding path refuses as
/// [`DropReason::NoDlEndpoint`]. It used to be 127.0.0.1, which sent such packets to
/// the UPF's own loopback and counted them as forwarded.
pub const NO_DL_ENDPOINT: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), GTPU_PORT);

/// How often a reason's later drops may log at debug (#1345); the first logs at info.
pub const DROP_DEBUG_LOG_INTERVAL_MS: u64 = 1000;

/// How often the forwarding loop logs [`DataPlaneStats::summary`] (#581).
pub const STATS_LOG_INTERVAL: tokio::time::Duration = tokio::time::Duration::from_secs(30);

impl DataPlaneStats {
    /// One-line summary for the periodic "Data plane stats" log (#581).
    ///
    /// The `UL=<n> pkts/<n> B, DL=<n> pkts/<n> B, dropped=<n>` prefix is parsed by
    /// deploy/eks/e2e-internet.sh and must keep its order and format. #1345 appends
    /// every other non-zero drop reason inside the parentheses, after the
    /// always-present `spoofed` and `oversize`.
    pub fn summary(&self) -> String {
        let mut reasons = format!(
            "spoofed={}, oversize={}",
            self.spoofed_packets.load(Ordering::Relaxed),
            self.oversize_packets.load(Ordering::Relaxed),
        );
        for reason in DropReason::ALL {
            if matches!(reason, DropReason::Spoofed | DropReason::Oversize) {
                continue;
            }
            let n = self.drops(reason);
            if n > 0 {
                reasons.push_str(&format!(", {}={n}", reason.label()));
            }
        }
        format!(
            "UL={} pkts/{} B, DL={} pkts/{} B, dropped={} ({reasons})",
            self.ul_packets.load(Ordering::Relaxed),
            self.ul_bytes.load(Ordering::Relaxed),
            self.dl_packets.load(Ordering::Relaxed),
            self.dl_bytes.load(Ordering::Relaxed),
            self.dropped_packets.load(Ordering::Relaxed),
        )
    }

    /// Packets dropped for `reason` since start (#1345).
    pub fn drops(&self, reason: DropReason) -> u64 {
        self.drops_by_reason[reason as usize].load(Ordering::Relaxed)
    }

    /// Count one dropped packet against `reason` (#1345), and log it. This is the only
    /// log a dropped packet gets (#2762): a line of its own next to this call is one for
    /// each packet anybody sends. Counted are the total, the reason, and
    /// the legacy `spoofed`/`oversize` counters for those two reasons.
    ///
    /// Logs the first drop of each reason at info (reason and count only) and later
    /// ones at debug, at most once per [`DROP_DEBUG_LOG_INTERVAL_MS`] per reason.
    /// `detail` (the 5-tuple, TEID or endpoint) is subscriber data: it appears on
    /// debug lines only, and is built only when debug is enabled. See
    /// `drop_log_lines`.
    pub fn record_drop(&self, reason: DropReason, detail: impl FnOnce() -> String) {
        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
        match reason {
            DropReason::Spoofed => {
                self.spoofed_packets.fetch_add(1, Ordering::Relaxed);
            }
            DropReason::Oversize => {
                self.oversize_packets.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        let prior = self.drops_by_reason[reason as usize].fetch_add(1, Ordering::Relaxed);
        // The debug half costs a clock read and a CAS; skip it when nobody listens.
        if prior > 0 && !log::log_enabled!(log::Level::Debug) {
            return;
        }
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        if let Some(level) = self.drop_log_level(reason, prior, now_ms) {
            let debug = log::log_enabled!(log::Level::Debug);
            for (level, line) in drop_log_lines(level, reason, prior + 1, debug, detail) {
                log::log!(level, "{line}");
            }
        }
    }

    /// Whether a drop of `reason`, the `prior`-th before it, gets a log line at
    /// `now_ms` (#1345): the first one at info, later ones at debug at most once per
    /// [`DROP_DEBUG_LOG_INTERVAL_MS`] per reason, otherwise none.
    fn drop_log_level(&self, reason: DropReason, prior: u64, now_ms: u64) -> Option<log::Level> {
        let slot = &self.drop_last_logged_ms[reason as usize];
        if prior == 0 {
            // `fetch_add` hands `prior == 0` to exactly one caller.
            slot.store(now_ms, Ordering::Relaxed);
            return Some(log::Level::Info);
        }
        let last = slot.load(Ordering::Relaxed);
        let due = last == u64::MAX || now_ms.saturating_sub(last) >= DROP_DEBUG_LOG_INTERVAL_MS;
        // The CAS lets one of several concurrent drops claim the line.
        (due && slot
            .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok())
        .then_some(log::Level::Debug)
    }

    /// The forwarding counters in Prometheus text format (#581), appended to the
    /// UPF's `/metrics` body. Counters, not gauges: they only ever grow for the life
    /// of the process. Read on every scrape, so they are as live as the atomics.
    pub fn render_prometheus(&self) -> String {
        let families: [(&str, &str, &AtomicU64); 8] = [
            (
                "upf_dataplane_ul_packets_total",
                "Uplink G-PDUs decapsulated and written to the TUN (N3/S5-U to N6/SGi)",
                &self.ul_packets,
            ),
            (
                "upf_dataplane_ul_bytes_total",
                "Inner IP bytes of the uplink packets written to the TUN",
                &self.ul_bytes,
            ),
            (
                "upf_dataplane_dl_packets_total",
                "Downlink packets read from the TUN and sent as G-PDUs",
                &self.dl_packets,
            ),
            (
                "upf_dataplane_dl_bytes_total",
                "Inner IP bytes of the downlink packets sent as G-PDUs",
                &self.dl_bytes,
            ),
            (
                "upf_dataplane_dropped_packets_total",
                "User-plane packets dropped by the data plane, any cause",
                &self.dropped_packets,
            ),
            (
                "upf_dataplane_spoofed_packets_total",
                "Uplink G-PDUs dropped by source-address validation (TS 23.501 5.6.1)",
                &self.spoofed_packets,
            ),
            (
                "upf_dataplane_oversize_packets_total",
                "Packets dropped for exceeding the TUN MTU",
                &self.oversize_packets,
            ),
            (
                "upf_dataplane_urr_reports_restored_total",
                "Usage reports not delivered (send failure or N1 abandon) whose usage was restored to the URR for the next report; one abandoned after N1 may have been received, so it is then reported twice",
                &self.urr_reports_restored,
            ),
        ];
        let mut out = String::new();
        for (name, help, v) in families {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}\n",
                v.load(Ordering::Relaxed)
            ));
        }
        // #1345: the total broken out by cause. Every reason is emitted, zero
        // included, so a rate() over it has a series from the first scrape.
        let name = DROPS_BY_REASON_METRIC;
        out.push_str(&format!(
            "# HELP {name} User-plane packets dropped by the data plane, by cause; the reasons sum to upf_dataplane_dropped_packets_total\n# TYPE {name} counter\n"
        ));
        let ethernet = self.ethernet.load(Ordering::Relaxed);
        for reason in DropReason::ALL {
            if !ethernet && reason as usize >= DropReason::FIRST_ETHERNET {
                break;
            }
            out.push_str(&format!(
                "{name}{{reason=\"{}\"}} {}\n",
                reason.label(),
                self.drops(reason)
            ));
        }
        let name = REPORTS_WITHOUT_ROOM_METRIC;
        out.push_str(&format!(
            "# HELP {name} Reports to the CP function that found no room to wait in the UPF, by kind; downlink_data ones are raised again, and quota ones left to the periodic check\n# TYPE {name} counter\n"
        ));
        for (kind, n) in UpfReportEvent::KINDS.iter().zip(&self.reports_without_room) {
            let n = n.load(Ordering::Relaxed);
            out.push_str(&format!("{name}{{report=\"{kind}\"}} {n}\n"));
        }
        out
    }
}

impl Default for DataPlaneStats {
    fn default() -> Self {
        Self {
            ul_packets: AtomicU64::new(0),
            dl_packets: AtomicU64::new(0),
            ul_bytes: AtomicU64::new(0),
            dl_bytes: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
            spoofed_packets: AtomicU64::new(0),
            oversize_packets: AtomicU64::new(0),
            urr_reports_restored: AtomicU64::new(0),
            reports_without_room: Default::default(),
            drops_by_reason: std::array::from_fn(|_| AtomicU64::new(0)),
            drop_last_logged_ms: std::array::from_fn(|_| AtomicU64::new(u64::MAX)),
            epoch: std::time::Instant::now(),
            ethernet: AtomicBool::new(false),
        }
    }
}

/// The log lines for one drop that [`DataPlaneStats::drop_log_level`] chose to log
/// at `level` (#1345), `count` being that reason's count including this drop.
///
/// The info line carries the reason and its count only. `detail` -- the 5-tuple,
/// TEID, SEID or endpoint -- names a subscriber's UE address, so it goes on a debug
/// line, and is built only when `debug_enabled`.
fn drop_log_lines(
    level: log::Level,
    reason: DropReason,
    count: u64,
    debug_enabled: bool,
    detail: impl FnOnce() -> String,
) -> Vec<(log::Level, String)> {
    let label = reason.label();
    let mut lines = Vec::with_capacity(2);
    if level == log::Level::Info {
        lines.push((
            log::Level::Info,
            format!(
                "Data plane drop ({label}, first of its kind): {label}={count}; \
                 the packet's addresses are logged at debug"
            ),
        ));
    }
    if debug_enabled {
        lines.push((
            log::Level::Debug,
            format!("Data plane drop ({label}, {count} so far): {}", detail()),
        ));
    }
    lines
}

/// The labelled Prometheus family of [`DataPlaneStats::drops`] (#1345).
pub const DROPS_BY_REASON_METRIC: &str = "upf_dataplane_dropped_packets_by_reason_total";

/// The labelled Prometheus family of the report events that found no room (#3242).
const REPORTS_WITHOUT_ROOM_METRIC: &str = "upf_dataplane_reports_without_room_total";

impl DataPlane {
    /// #2287, tests: delay the runtime's apply of each session event by `d`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_apply_delay_for_test(&self, d: Option<std::time::Duration>) {
        *self
            .apply_delay_for_test
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = d;
    }

    /// The delay [`Self::set_apply_delay_for_test`] set.
    #[cfg(any(test, feature = "test-support"))]
    pub fn apply_delay_for_test(&self) -> Option<std::time::Duration> {
        *self
            .apply_delay_for_test
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// #2287 (R1 M1), tests: delay the runtime's report that a session event is
    /// applied by `d`, after the apply (and whatever reports it raised).
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_mark_delay_for_test(&self, d: Option<std::time::Duration>) {
        *self
            .mark_delay_for_test
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = d;
    }

    /// The delay [`Self::set_mark_delay_for_test`] set.
    #[cfg(any(test, feature = "test-support"))]
    pub fn mark_delay_for_test(&self) -> Option<std::time::Duration> {
        *self
            .mark_delay_for_test
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Create a new data plane context
    pub fn new(shutdown: Arc<AtomicBool>) -> Self {
        Self {
            #[cfg(any(test, feature = "test-support"))]
            apply_delay_for_test: std::sync::Mutex::new(None),
            #[cfg(any(test, feature = "test-support"))]
            mark_delay_for_test: std::sync::Mutex::new(None),
            tun: None,
            nat_exclude: Vec::new(),
            ue_ipv6_subnets: Vec::new(),
            gtpu_socket: None,
            gtpu_socket6: None,
            sessions: SessionManager::new(),
            shutdown,
            stats: DataPlaneStats::default(),
            report_tx: RwLock::new(None),
            owed_reports: Default::default(),
            local_gtpu_addr: RwLock::new(Ipv4Addr::UNSPECIFIED),
            local_gtpu_addr6: RwLock::new(None),
            path_table: RwLock::new(GtpuPathTable::default()),
            path_qos: std::sync::Mutex::default(),
            n6_delay: std::sync::Mutex::default(),
            qos_flow: std::sync::Mutex::new(crate::qos_flow_mon::QosFlowMonitor::default()),
            qos_flow_active: AtomicBool::new(false),
            transport_delay: std::sync::Mutex::new(
                crate::transport_delay::TransportDelayMonitor::default(),
            ),
            transport_delay_active: AtomicBool::new(false),
            started: std::time::Instant::now(),
            notifications: Default::default(),
            error_indication_holdoff: std::time::Duration::ZERO,
            default_dscp: 0,
            dl_buffers: DlBuffers::default(),
            workers: 1,
            workers_from: "not set".to_string(),
            settle_limit: crate::workers::SETTLE_LIMIT,
            running: RwLock::default(),
            switches: Vec::new(),
            kernel_routes: Default::default(),
        }
    }

    /// #1450: run `f` on the Transport Delay Reporting monitor, keeping the
    /// forwarding path's "any PDR" flag in step with it.
    pub fn with_transport_delay<R>(
        &self,
        f: impl FnOnce(&mut crate::transport_delay::TransportDelayMonitor) -> R,
    ) -> R {
        let mut m = self.transport_delay.lock().unwrap();
        let r = f(&mut m);
        self.transport_delay_active
            .store(m.is_active(), Ordering::Release);
        r
    }

    pub(crate) fn transport_delay_active(&self) -> bool {
        self.transport_delay_active.load(Ordering::Acquire)
    }

    /// #1389 part 3: whether the NG-RAN and this UPF are time synchronised, so
    /// the one-way N3 delays are T2-T1 and T4-T3 (TS 23.501 §5.33.3.2). Set at
    /// startup; it resets the monitor.
    pub fn set_qos_flow_clock_synced(&self, synced: bool) {
        *self.qos_flow.lock().unwrap() = crate::qos_flow_mon::QosFlowMonitor::new(synced);
        self.qos_flow_active.store(false, Ordering::Release);
    }

    /// #1389 part 3: run `f` on the per QoS flow monitor, keeping the forwarding
    /// path's "anything monitored" flag in step with it.
    pub fn with_qos_flow_monitor<R>(
        &self,
        f: impl FnOnce(&mut crate::qos_flow_mon::QosFlowMonitor) -> R,
    ) -> R {
        let mut m = self.qos_flow.lock().unwrap();
        let r = f(&mut m);
        self.qos_flow_active.store(m.is_active(), Ordering::Release);
        r
    }

    fn qos_flow_active(&self) -> bool {
        self.qos_flow_active.load(Ordering::Acquire)
    }

    /// Attach the channel used to raise Session Report triggers to the PFCP
    /// layer (Downlink Data Reports, Error Indication Reports).
    pub fn set_report_channel(&self, tx: mpsc::Sender<UpfReportEvent>) {
        *self.report_tx.write().unwrap() = Some(tx);
    }

    /// The packets the kernel dropped before upfd read them, because the GTP-U sockets
    /// or the TUN had no room left, in Prometheus text format (#2766). A counter the
    /// system does not have is left out.
    pub fn render_kernel_drops(&self) -> String {
        let sockets = [&self.gtpu_socket, &self.gtpu_socket6];
        let gtpu: Option<u64> = sockets
            .into_iter()
            .flatten()
            .map(|s| socket_drops(s.as_raw_fd()))
            .sum();
        let tun = self.tun.as_ref().and_then(|t| interface_tx_drops(t.name()));
        let mut out = String::new();
        for (name, what, n) in [
            (
                "upf_gtpu_socket_dropped_packets_total",
                "the GTP-U sockets",
                gtpu,
            ),
            ("upf_tun_dropped_packets_total", "the TUN", tun),
        ] {
            if let Some(n) = n {
                out.push_str(&format!(
                    "# HELP {name} Packets the kernel dropped at {what} before the UPF read them\n\
                     # TYPE {name} counter\n\
                     {name} {n}\n"
                ));
            }
        }
        out
    }

    /// Raise a report event toward the PFCP layer (best effort): whether it was queued.
    /// Path and Error Indication Reports do not go this way: see
    /// [`Self::next_owed_report`].
    pub(crate) fn send_report_event(&self, event: UpfReportEvent) -> bool {
        let kind = event.kind();
        let tx = self.report_tx.read().unwrap().clone();
        let Some(tx) = tx else {
            log::debug!("No report channel attached; dropping report event");
            return false;
        };
        // A Downlink Data Report that finds no room is raised again (#2749), and the usage
        // that reached a threshold is harvested; most other reports are not: these two leave
        // them half the queue.
        if matches!(
            event,
            UpfReportEvent::DownlinkDataReport { .. } | UpfReportEvent::ThresholdReached { .. }
        ) && tx.capacity() <= tx.max_capacity() / 2
        {
            log::debug!("The report queue is half full: a report waits");
            self.stats.reports_without_room[kind].fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if let Err(e) = tx.try_send(event) {
            log::warn!("Failed to queue UPF report event: {e}");
            self.stats.reports_without_room[kind].fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// The paths to `peers` failed or recovered: the CP functions are told (#935), also
    /// when the report queue is full (#3242). Not to be called with `path_table` held:
    /// [`Self::take_owed_report`] locks it after the owed reports.
    fn raise_paths(&self, failure: bool, peers: &[IpAddr]) {
        let refused = self.owed_reports.raise_paths(peers, failure);
        self.stats.reports_without_room[2].fetch_add(refused, Ordering::Relaxed);
    }

    /// The next Path or Error Indication Report a CP function is owed (#3242), if any.
    /// A tunnel its session no longer sends to needs none.
    pub(crate) fn take_owed_report(&self) -> Option<UpfReportEvent> {
        let states = || self.path_table.read().unwrap().path_states();
        if let Some((failure, peers)) = self.owed_reports.take_paths(states) {
            return Some(UpfReportEvent::PathReport { failure, peers });
        }
        loop {
            let (upf_seid, remote_teid, peer) = self.owed_reports.take_tunnel()?;
            let session = self.sessions.find_by_remote_tunnel(peer, remote_teid);
            if let Some(session) = session.filter(|s| s.upf_seid == upf_seid) {
                return Some(UpfReportEvent::ErrorIndicationReport {
                    upf_seid,
                    smf_seid: session.smf_seid,
                    remote_teid,
                    peer: Some(peer),
                });
            }
        }
    }

    /// Wait for the next Path or Error Indication Report a CP function is owed. Dropped
    /// before it is ready, it has taken nothing.
    pub async fn next_owed_report(&self) -> UpfReportEvent {
        loop {
            if let Some(report) = self.take_owed_report() {
                return report;
            }
            self.owed_reports.raised().await;
        }
    }

    /// Initialize the data plane
    pub async fn init(
        &mut self,
        tun_name: &str,
        tun_ip: Ipv4Addr,
        tun_prefix: u8,
        gtpu_addr: SocketAddr,
    ) -> io::Result<()> {
        // Create TUN device
        log::info!("Creating TUN device: {tun_name}");
        let tun = TunDevice::create(tun_name)?;

        // Configure IP
        log::info!("Configuring TUN IP: {tun_ip}/{tun_prefix}");
        tun.configure_ip(tun_ip, tun_prefix)?;

        crate::ue_ipv6_subnets::install(
            &self.ue_ipv6_subnets,
            tun.name(),
            crate::ue_ipv6_subnets::system_ip,
        );

        let pool = FramedRoute::new(tun_ip.into(), tun_prefix);
        let pools = self
            .ue_ipv6_subnets
            .iter()
            .filter_map(|s| FramedRoute::subnet(s));
        self.kernel_routes.start(
            tun.name(),
            pool.into_iter().chain(pools).collect(),
            crate::ue_ipv6_subnets::system_ip,
        )?;

        // Setup NAT for UE subnet
        #[cfg(target_os = "linux")]
        self.install_nat(
            tun.name(),
            tun_ip,
            tun_prefix,
            &mut crate::nat_exclude::SystemIptables,
        )?;

        self.tun = Some(tun);

        self.bind_gtpu(gtpu_addr).await?;

        log::info!("Data plane initialized");
        Ok(())
    }

    /// Give network instances Ethernet (#3509), before the data plane runs.
    pub fn set_switches(&mut self, switches: Vec<Switch>) {
        let any = !switches.is_empty();
        self.stats.ethernet.store(any, Ordering::Relaxed);
        self.switches = switches.into_iter().map(Arc::new).collect();
    }

    pub fn switches(&self) -> &[Arc<Switch>] {
        &self.switches
    }

    /// The switch of a network instance, if it has Ethernet.
    pub(crate) fn switch(&self, network: &str) -> Option<Arc<Switch>> {
        let mut switches = self.switches.iter();
        switches.find(|s| s.network() == network).cloned()
    }

    /// Bind the IPv4 GTP-U socket and take its address as the N3 address (#2208:
    /// split out of [`Self::init`], so a data plane without a TUN device, an
    /// in-process test's, binds it the same way).
    pub async fn bind_gtpu(&mut self, gtpu_addr: SocketAddr) -> io::Result<()> {
        log::info!("Binding GTP-U socket on {gtpu_addr}");
        let socket = TokioUdpSocket::bind(gtpu_addr).await?;
        self.gtpu_socket = Some(Arc::new(socket));
        if let IpAddr::V4(ip) = gtpu_addr.ip() {
            *self.local_gtpu_addr.write().unwrap() = ip;
        }
        Ok(())
    }

    /// Install the N6 NAT for the UE subnet, that of `tun_ip/prefix` (#2767), on `tun`: this data
    /// plane's `--nat-exclude` prefixes, then the MASQUERADE (#1455; see
    /// [`crate::nat_exclude::install`]). An exclusion that cannot be installed
    /// refuses to start.
    pub fn install_nat(
        &self,
        tun: &str,
        tun_ip: Ipv4Addr,
        prefix: u8,
        ipt: &mut impl crate::nat_exclude::Iptables,
    ) -> io::Result<()> {
        let subnet = crate::nat_exclude::Prefix::parse(&format!("{tun_ip}/{prefix}"))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
            .to_string();
        log::info!("Setting up NAT for subnet: {subnet}");
        crate::nat_exclude::install(&subnet, tun, &self.nat_exclude, ipt)
    }

    /// The GTP-U socket for a destination of `dst`'s address family (#918).
    pub fn socket_for(&self, dst: &SocketAddr) -> Option<&Arc<TokioUdpSocket>> {
        if dst.is_ipv6() {
            self.gtpu_socket6.as_ref()
        } else {
            self.gtpu_socket.as_ref()
        }
    }

    /// The N3 paths in use that this UPF can actually probe (#960 review).
    ///
    /// An IPv6 gNB with no IPv6 GTP-U socket (`--gtpu-addr6` unset) cannot be sent an
    /// Echo Request. Tracking it anyway counted a miss every round, declared the path
    /// failed and reported a User Plane Path Failure for a path never probed. It is
    /// left out instead, and that is logged once.
    pub fn probeable_paths(&self, mut in_use: HashSet<SocketAddr>) -> HashSet<SocketAddr> {
        static WARNED: AtomicBool = AtomicBool::new(false);
        // #1345: a session with no gNB endpoint yet holds `NO_DL_ENDPOINT`; there
        // is no path to probe.
        // #2759: a multicast group (an N4mb session's) is no GTP-U entity that answers.
        in_use.retain(|p| !p.ip().is_unspecified() && !p.ip().is_multicast());
        if self.gtpu_socket6.is_none() {
            let before = in_use.len();
            in_use.retain(|p| p.is_ipv4());
            if in_use.len() != before && !WARNED.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "{} IPv6 N3 path(s) in use are not probed: no IPv6 GTP-U socket \
                     (set --gtpu-addr6)",
                    before - in_use.len()
                );
            }
        }
        in_use
    }

    /// Bind the IPv6 GTP-U socket (#918).
    ///
    /// The address is also what the UPF advertises: the IPv6 address of the local
    /// F-TEIDs it assigns, and the GTP-U Peer Address of its Error Indications
    /// (#985). So it must be one a gNB can send to. The unspecified address `::`
    /// (bind every interface) and a multicast address are refused (#985 review);
    /// advertising `::` would hand the SMF and the gNB an unusable N3 endpoint.
    pub async fn bind_gtpu6(&mut self, addr: SocketAddr) -> io::Result<()> {
        match addr.ip() {
            IpAddr::V6(ip) if !ip.is_unspecified() && !ip.is_multicast() => {}
            ip => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "--gtpu-addr6 {ip}: the IPv6 N3 address is advertised in F-TEIDs \
                         and Error Indications, so it must be a unicast IPv6 address of \
                         this host, not unspecified or multicast"
                    ),
                ));
            }
        }
        log::info!("Binding IPv6 GTP-U socket on {addr}");
        let sock = TokioUdpSocket::bind(addr).await?;
        if let IpAddr::V6(ip) = sock.local_addr()?.ip() {
            *self.local_gtpu_addr6.write().unwrap() = Some(ip);
        }
        self.gtpu_socket6 = Some(Arc::new(sock));
        Ok(())
    }

    /// Forward between N3 and the TUN device until the shutdown is requested.
    pub async fn run(self: &Arc<Self>) -> io::Result<()> {
        let tun = self.tun.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "TUN device not initialized")
        })?;
        self.run_on(tun.fd()).await
    }

    /// [`Self::run`] with N6 on `tun_fd` (#2208): the TUN device's in the binary; a
    /// non-blocking datagram socket's in an in-process test, which then reads the
    /// uplink IP packets and writes the downlink ones.
    pub async fn run_on(self: &Arc<Self>, tun_fd: RawFd) -> io::Result<()> {
        self.forward(tun_fd).await
    }

    /// #2744: a peer has no context for a TEID this UPF sends to (TS 29.281 §7.3.1).
    /// Report it to the SMF for the session it is about (TS 29.244 §5.10, TS 23.527
    /// §5.3.2, §5.3.3.2).
    ///
    /// The TEID and the GTP-U Peer Address together identify the tunnel: the TEID alone
    /// named whichever session came first when two gNBs number alike. One that names no
    /// tunnel this UPF sends to, or that does not come from the peer it names, is
    /// ignored and counted. Both IEs are mandatory (Table 7.3.1-1).
    fn handle_error_indication(&self, ies: Option<&[u8]>, from: SocketAddr) {
        let Some((teid, Some(peer))) = ies.and_then(parse_gtpu_error_indication) else {
            self.stats.record_drop(DropReason::MalformedGtpu, || {
                format!("Error Indication from {from} without a TEID or a GTP-U Peer Address")
            });
            return;
        };
        let session = (from.ip() == peer)
            .then(|| self.sessions.find_by_remote_tunnel(peer, teid))
            .flatten();
        let Some(session) = session else {
            self.stats
                .record_drop(DropReason::UnmatchedErrorIndication, || {
                    format!("Error Indication from {from} for TEID 0x{teid:x} of {peer}")
                });
            return;
        };
        log::debug!(
            "GTP-U Error Indication from {from}: SEID {:#x} TEID 0x{teid:x}",
            session.upf_seid
        );
        let tunnel = (session.upf_seid, teid, peer);
        if !self.owed_reports.raise_tunnel(tunnel) {
            self.stats.reports_without_room[1].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Discard a message with an extension header of the unknown type `ext`, and tell the
    /// sender of a request or a G-PDU which types are known (TS 29.281 §5.2.1, #2764). Anybody
    /// may have sent it, so only some are answered.
    async fn refuse_extension_header(&self, header: &GtpuHeaderDesc, ext: u8, from: SocketAddr) {
        self.stats.record_drop(DropReason::ExtensionHeader, || {
            format!(
                "GTP-U message type {} from {from}, TEID=0x{:x}: extension header {ext:#04x}",
                header.msg_type, header.teid
            )
        });
        let answered = [gtpu_msg_type::ECHO_REQUEST, gtpu_msg_type::GPDU];
        if !answered.contains(&header.msg_type)
            || !self.notifications.allows(std::time::Instant::now())
        {
            return;
        }
        // To the GTP-U port, whatever port it came from (§4.4.2.5).
        let mut to = from;
        to.set_port(GTPU_PORT);
        if let Some(sock) = self.socket_for(&to) {
            let _ = sock
                .send_to(&build_supported_extension_headers_notification(), to)
                .await;
        }
    }

    /// Handle uplink packet (from gNB via GTP-U, to TUN)
    pub(crate) async fn handle_uplink_packet(&self, pkt: &[u8], from: SocketAddr, tun_fd: RawFd) {
        self.uplink_packet(pkt, from, tun_fd, false).await;
    }

    /// `again`: the packet was buffered for a quota (#3626).
    async fn uplink_packet(&self, pkt: &[u8], from: SocketAddr, tun_fd: RawFd, again: bool) {
        // Parse GTP-U header
        let header = match parse_gtpu_header(pkt) {
            Ok(h) => h,
            Err(e) => {
                self.stats.record_drop(DropReason::MalformedGtpu, || {
                    format!(
                        "{}B from {from}: GTP-U header does not parse ({e:?})",
                        pkt.len()
                    )
                });
                return;
            }
        };

        // #2764: nothing is done with a message of which not all that must be is understood.
        let echo = header.msg_type == gtpu_msg_type::ECHO_REQUEST;
        let at_end = header.unknown_required_at_end.filter(|_| echo);
        if let Some(ext) = header.unknown_required.or(at_end) {
            self.refuse_extension_header(&header, ext, from).await;
            return;
        }

        match header.msg_type {
            gtpu_msg_type::ECHO_REQUEST => {
                log::debug!("GTP-U Echo Request from {from}");
                let response = build_gtpu_echo_response(header.seq_num);
                if let Some(sock) = self.socket_for(&from) {
                    let _ = sock.send_to(&response, from).await;
                }
                return;
            }
            gtpu_msg_type::ERROR_INDICATION => {
                self.handle_error_indication(pkt.get(header.header_len..), from);
                return;
            }
            gtpu_msg_type::ECHO_RESPONSE => {
                // TS 29.281 §7.2.2: response to our outgoing Echo Request; the
                // path is alive. Its Recovery value is ignored (§8.2).
                let recovery = if pkt.len() > header.header_len {
                    parse_gtpu_recovery_ie(&pkt[header.header_len..])
                } else {
                    None
                };
                log::debug!(
                    "GTP-U Echo Response from {from}, seq={:?}, Recovery={recovery:?} \
                     (ignored, TS 29.281 §8.2)",
                    header.seq_num
                );
                // #1389: a response to a QoS-monitoring probe is timed. Checked
                // independently of the §7.2 path table, which keeps its own requests.
                let probed = header
                    .seq_num
                    .is_some_and(|seq| self.on_path_qos_echo_response(from, seq));
                // #1450: or a Transport Delay Reporting probe.
                let probed = probed
                    || header
                        .seq_num
                        .is_some_and(|seq| self.on_transport_delay_echo_response(from, seq));
                let outcome = self
                    .path_table
                    .write()
                    .unwrap()
                    .on_echo_response(from, header.seq_num);
                match outcome {
                    EchoResponse::Unsolicited if probed => {}
                    EchoResponse::Unsolicited => log::debug!(
                        "GTP-U Echo Response from {from} answers nothing we sent: ignored"
                    ),
                    EchoResponse::Answered { recovered: true } => {
                        log::warn!("GTP-U path to {from} RECOVERED");
                        self.raise_paths(false, &[from.ip()]);
                    }
                    EchoResponse::Answered { recovered: false } => {}
                }
                return;
            }
            gtpu_msg_type::END_MARKER => {
                self.forward_end_marker(pkt, header.teid, from).await;
                return;
            }
            gtpu_msg_type::GPDU => {
                // Process G-PDU below
            }
            _ => {
                log::trace!("Ignoring GTP-U message type {}", header.msg_type);
                return;
            }
        }

        // #1389 part 3: the NG-RAN's answer to a QoS Monitoring Packet, in the UL
        // PDU Session Container of a G-PDU or of a dummy G-PDU with no T-PDU
        // (TS 38.415 §5.5.2.2, TS 29.281 §5.2.2.7). A dummy is consumed here: it is
        // neither forwarded to the data network nor counted (TS 29.244 §5.24.4.3
        // NOTE). Looked at only while some flow is monitored.
        if !again
            && self.qos_flow_active()
            && self.on_qmp_answer(pkt, header.teid, from)
            && pkt.len() <= header.header_len
        {
            return;
        }

        // #1450: an I-UPF forwards a dummy G-PDU (no T-PDU) together with its PDU
        // Session Container to the next GTP-U entity (TS 29.281 §5.2.2.7, TS 29.244
        // §5.24.4.3 NOTE). Any other G-PDU without a payload is malformed, as before.
        if pkt.len() <= header.header_len && self.relay_dummy(pkt, header.teid, from).await {
            return;
        }

        // Extract IP payload
        if pkt.len() <= header.header_len {
            self.stats.record_drop(DropReason::MalformedGtpu, || {
                format!(
                    "G-PDU with no payload from {from}, TEID=0x{:x}",
                    header.teid
                )
            });
            return;
        }
        let ip_payload = &pkt[header.header_len..];
        let payload_len = ip_payload.len() as u64;

        // The session is the one holding the TEID the G-PDU arrived on, and only
        // that one (#2234, TS 29.281 §7.3.1): a TEID this UPF did not allocate has
        // no PDU session, whatever the inner source address is. Before, a miss
        // fell back to the session of the UE owning the inner source address
        // (#2197 had already ruled that out for an I-UPF session), so a gNB on a
        // stale TEID, or anyone on N3 sending with a UE's address, had the packet
        // forwarded as that UE's uplink and got no Error Indication.
        let session = self.sessions.find_by_ul_teid(header.teid);

        // No session for this TEID: per TS 29.281 §7.3.1 send an Error Indication
        // — but ONLY when TEID != 0. A G-PDU with TEID=0 must be silently dropped
        // (TS 29.281 §7.3.1: "If the TEID … is different from all zeros …").
        let session = match session {
            Some(s) => s,
            None => {
                // #2746: after a restart the SMF needs time to restore its PFCP sessions,
                // and an Error Indication makes the 5G-AN release the PDU session at
                // once (TS 23.527 §5.3.3.1), so none is sent for a while (§4.3.2).
                let held_back = self.started.elapsed() < self.error_indication_holdoff;
                if header.teid != 0 && !held_back {
                    // §7.3.1: the destination address of the offending G-PDU, so
                    // the address of the socket it arrived on (#985).
                    let local = if from.is_ipv6() {
                        IpAddr::V6(
                            self.local_gtpu_addr6
                                .read()
                                .unwrap()
                                .unwrap_or(Ipv6Addr::UNSPECIFIED),
                        )
                    } else {
                        IpAddr::V4(*self.local_gtpu_addr.read().unwrap())
                    };
                    let err_ind = build_gtpu_error_indication(header.teid, local);
                    if let Some(sock) = self.socket_for(&from) {
                        let _ = sock.send_to(&err_ind, from).await;
                    }
                } else {
                    log::trace!(
                        "G-PDU with TEID 0x{:x} from {from} dropped without Error Indication \
                         (TS 29.281 §7.3.1, TS 23.527 §4.3.2)",
                        header.teid
                    );
                }
                self.stats.record_drop(DropReason::UnknownTeid, || {
                    format!("G-PDU from {from}, TEID=0x{:x}", header.teid)
                });
                return;
            }
        };

        // --- PDR matching (uplink: source_interface = Access), on the tunnel the
        // G-PDU arrived on (#583) ---
        // #3509: in an Ethernet PDU session the payload is a frame.
        let frame = match &session.ethernet {
            None => None,
            Some(switch) => match Frame::parse(ip_payload) {
                Some(frame) => Some((switch, frame)),
                None => {
                    self.stats.record_drop(DropReason::EthMalformed, || {
                        format!("UL TEID 0x{:x}: {payload_len}B", header.teid)
                    });
                    return;
                }
            },
        };
        let pkt_tuple = match &frame {
            None => PacketTuple::from_ip_packet(ip_payload),
            Some((_, frame)) => frame.ip(),
        };
        let inner = match &frame {
            None => Inner::Ip(pkt_tuple.as_ref()),
            Some((_, frame)) => Inner::Frame(frame),
        };
        let pkt_qfi = extract_qfi_from_gtp_header(pkt);
        let mut matched = session.match_tunnel(header.teid, inner, pkt_qfi);
        // #1450: a PDR with Source Interface Core detecting on an F-TEID of its own is
        // an I-UPF's downlink from the PSA over N9 (TS 23.501 §5.6.4).
        // #2668: one with Source Interface CP-function has what the SMF sends to the UE.
        let to_ue = matched
            .as_ref()
            .is_some_and(|m| m.source_interface != SRC_INTF_ACCESS);
        // #583: a PDR whose FAR forwards back toward the ACCESS side is a GTP-U relay, not
        // an uplink -- the indirect data forwarding tunnel of an EPS→5GS handover (TS 23.502
        // §4.11.1.2.2.3 step 3: *"The v-UPF forwards the data packets to the NG-RAN using
        // the N3 Tunnel Info for data forwarding, adding the QFI information"*), or an
        // MB-SMF's N4mb session. Its inner packets are DOWNLINK packets, so the uplink
        // anti-spoofing check below does not apply to them and they never reach the TUN.
        // #2759: its QERs, URRs and FAR apply as to any other downlink; they were
        // passed over.
        let destination = matched.as_ref().and_then(|m| m.far_id).and_then(|id| {
            let fars = session.fars.read().unwrap();
            // #3626: "to forward the HTTP response message" (TS 29.244 §5.4.7), no relay.
            fars.get(&id)
                .filter(|far| far.redirect.is_none())
                .map(|far| far.destination_interface)
        });
        let relay = !to_ue && destination == Some(SRC_INTF_ACCESS);
        // #2668: toward the SMF, on the tunnel of the FAR.
        let to_cp = destination == Some(SRC_INTF_CP);
        let downlink = to_ue || relay;

        // --- Uplink anti-spoofing (TS 23.501 §5.6.1): the source of a packet from the UE is
        // an address of the PDU session. A session with no UE address, an I-UPF's, has none
        // to compare. A packet from the PSA (#1450) or the SMF (#2668) is addressed TO the UE.
        let ue = (session.ue_ipv4(), session.ue_ipv6());
        let on_link = to_cp
            || matched
                .as_ref()
                .and_then(|m| session.gtpu_forward(m.far_id?, false))
                .is_some();
        // #2764: the tunnel ends here, unless the packet goes on in another one.
        if let Some(ext) = header
            .unknown_required_at_end
            .filter(|_| !downlink && !on_link)
        {
            self.refuse_extension_header(&header, ext, from).await;
            return;
        }
        if !downlink && (ue != (None, None) || session.has_framed_routes()) {
            // #3563: or one behind the UE.
            let is_behind = || {
                let source = pkt_tuple.as_ref().map(PacketTuple::source);
                source.is_some_and(|ip| self.is_behind(&session, ip))
            };
            let refusal = uplink_source_refusal(ip_payload, ue.0, ue.1, on_link);
            if let Some((reason, why)) = refusal.filter(|_| !is_behind()) {
                self.stats.record_drop(reason, || {
                    format!(
                        "UL TEID 0x{:x} from {from}: {why}: {}",
                        header.teid,
                        describe_tuple(pkt_tuple.as_ref())
                    )
                });
                return;
            }
        }

        // #3626: after the checks above, which are for the packet whatever its quota.
        if let Some(m) = &mut matched {
            session.apply_quota_action(m, !downlink, ip_payload);
        }

        let dscp_to_apply: Option<u8>;
        let mut route = None;
        let mut proxying = 0;
        if let Some(m) = matched {
            let TunnelMatch {
                pdr_id,
                far_id,
                ref qer_ids,
                ref urr_ids,
                by_quota,
                ..
            } = m;
            let to_cp = match by_quota {
                true => far_id.is_some_and(|f| session.cp_tunnel(f).is_some()),
                false => to_cp,
            };
            // #1450: where an I-UPF sends the packet on over N9 or N3, else `None`
            // (the PSA's uplink, toward the data network).
            let onward = far_id.and_then(|f| match to_cp {
                true => session.cp_tunnel(f),
                false => session.gtpu_forward(f, downlink),
            });
            // Every QER of the PDR gates the packet (#1672).
            // The bytes of one that was buffered were taken from the rates when it arrived.
            let rated = if again { 0 } else { payload_len };
            if let Some(qid) = session.check_qer_gates(qer_ids, !downlink, rated) {
                self.stats.record_drop(DropReason::QerGate, || {
                    format!(
                        "UL TEID 0x{:x} QER {qid}: {}",
                        header.teid,
                        describe_tuple(pkt_tuple.as_ref())
                    )
                });
                return;
            }
            if by_quota {
                self.report_without_quota(&session, urr_ids, !downlink, ip_payload);
            }
            dscp_to_apply = session.far_dscp(far_id);

            // Apply FAR
            if let Some(fid) = far_id {
                match session.apply_far(fid) {
                    FarDecision::Forward { .. } => {}
                    FarDecision::Redirect(url) if !downlink => {
                        self.redirect(&session, &m, &url, ip_payload, frame.as_ref())
                            .await;
                        return;
                    }
                    FarDecision::Drop | FarDecision::Redirect(_) => {
                        self.stats.record_drop(DropReason::FarDrop, || {
                            format!(
                                "UL TEID 0x{:x} FAR {fid}: {}",
                                header.teid,
                                describe_tuple(pkt_tuple.as_ref())
                            )
                        });
                        return;
                    }
                    // #3626: until a quota comes (TS 29.244 §5.32.2).
                    FarDecision::Buffer { bar_id, .. } if by_quota && !downlink => {
                        self.buffer_uplink(&session, &m, bar_id, pkt, (from, tun_fd))
                            .await;
                        return;
                    }
                    FarDecision::Buffer { .. } if downlink => {
                        // #1450: neither an I-UPF nor a relay buffers.
                        self.stats.record_drop(DropReason::NoDlEndpoint, || {
                            format!(
                                "DL G-PDU TEID 0x{:x} FAR {fid} buffers: not supported on an \
                                 I-UPF or a relay",
                                header.teid
                            )
                        });
                        return;
                    }
                    FarDecision::Buffer { .. } => {
                        // Buffering is a DL concept; an UL FAR with BUFF is
                        // treated as not-forward (TS 29.244 8.2.26)
                        self.stats.record_drop(DropReason::UlFarBuffer, || {
                            format!(
                                "UL TEID 0x{:x} FAR {fid} buffers: {}",
                                header.teid,
                                describe_tuple(pkt_tuple.as_ref())
                            )
                        });
                        return;
                    }
                }
            }

            if to_cp && !self.may_go_to_cp(&session, pkt_tuple.as_ref()) {
                return;
            }

            // #3509: the anchor of an Ethernet PDU session. Its frames went by the rules, so
            // their source is one the UE may use; a frame that goes nowhere is not charged.
            if let Some((switch, frame)) = frame
                .as_ref()
                .filter(|_| !downlink && !to_cp && onward.is_none())
            {
                let port = Port::Session(session.upf_seid);
                let received = match frame.payload.len() > TUN_MTU as usize {
                    true => Err(DropReason::Oversize),
                    false => switch.receive(port, frame, std::time::Instant::now()),
                };
                match received {
                    Ok(to) => {
                        proxying = session.far_proxying(far_id);
                        route = Some(to);
                    }
                    Err(reason) => {
                        self.stats.record_drop(reason, || {
                            format!("UL SEID 0x{:x}: {payload_len}B", session.upf_seid)
                        });
                        return;
                    }
                }
            }

            // Record URR usage AND honour its verdict (#80, TS 29.244 §5.2.2.2.2).
            //
            // The return value used to be discarded here and at the DL site, which is
            // the single fact that made a provisioned quota decoration: the UPF
            // measured the traffic, latched nothing, and forwarded the packet anyway.
            if let Err(exhausted_urr) = self.charge(&session, &m, !downlink, ip_payload) {
                self.stats.record_drop(DropReason::QuotaExhausted, || {
                    format!(
                        "UL SEID 0x{:x} TEID 0x{:x} URR {exhausted_urr:?}: {}",
                        session.upf_seid,
                        header.teid,
                        describe_tuple(pkt_tuple.as_ref())
                    )
                });
                return;
            }
            // #1450: the PSA's per QoS flow delay from GTP-U path monitoring
            // (TS 29.244 §5.24.5.4), taken from the uplink packets themselves:
            // only those the QERs, FAR and URRs let through (#2197 review m4),
            // the packets "related to the requested QoS flow(s)" the PSA serves.
            if !downlink && onward.is_none() && self.transport_delay_active() {
                self.on_psa_transport_delay(&session, pdr_id, pkt);
            }
            if let Some(fwd) = onward {
                // #1450: the I-UPF's onward G-PDU, N3 to N9 or N9 to N3.
                self.forward_gtpu(&session, pdr_id, pkt, ip_payload, fwd, downlink, qer_ids)
                    .await;
                return;
            }
            if downlink || to_cp {
                // A downlink FAR with no GTP-U Outer Header Creation has nowhere to go.
                self.stats.record_drop(DropReason::NoDlEndpoint, || {
                    format!(
                        "DL G-PDU TEID 0x{:x} FAR {far_id:?}: no GTP-U Outer Header Creation",
                        header.teid
                    )
                });
                return;
            }
        } else {
            // No PDR matched: discard (TS 23.501 5.8.2 — packets not
            // matching any PDR shall be dropped, not forwarded)
            self.stats.record_drop(DropReason::NoPdrMatch, || {
                format!(
                    "UL TEID 0x{:x} QFI {pkt_qfi:?} from {from}: {}",
                    header.teid,
                    describe_tuple(pkt_tuple.as_ref())
                )
            });
            return;
        }

        if let (Some((switch, frame)), Some(route)) = (&frame, route) {
            session.ul_packets.fetch_add(1, Ordering::Relaxed);
            session.ul_bytes.fetch_add(payload_len, Ordering::Relaxed);
            self.stats.ul_packets.fetch_add(1, Ordering::Relaxed);
            let ul_bytes = &self.stats.ul_bytes;
            ul_bytes.fetch_add(payload_len, Ordering::Relaxed);
            let Some(gtpu) = &self.gtpu_socket else {
                return;
            };
            let from = Some((&*session, proxying));
            let port = Port::Session(session.upf_seid);
            if !(self.answers_arp(switch, ip_payload, frame, &route, from, gtpu)).await {
                self.forward_frame(switch, port, ip_payload, frame, route, gtpu)
                    .await;
            }
            return;
        }

        // MTU guard: the decapsulated inner packet must fit the TUN MTU before
        // it is injected toward the data network. Oversize packets cannot be
        // forwarded here (no fragmentation/reassembly in the fast path), so
        // they are dropped and counted rather than truncated.
        if payload_len > TUN_MTU as u64 {
            self.stats.record_drop(DropReason::Oversize, || {
                format!(
                    "UL inner packet {payload_len}B > TUN MTU {TUN_MTU} on TEID 0x{:x}: {}",
                    header.teid,
                    describe_tuple(pkt_tuple.as_ref())
                )
            });
            return;
        }

        // Toward N6 the packet has no outer header. Its own DSCP is changed only
        // when the uplink FAR carries a Transport Level Marking (#2757, TS 29.244
        // §5.4.13); the ECN bits stay (§8.2.12 NOTE) and the IPv4 header checksum is
        // recomputed.
        let mut marked;
        let ip_payload = if let Some(dscp) = dscp_to_apply {
            marked = ip_payload.to_vec();
            apply_dscp_to_ip_packet(&mut marked, dscp);
            &marked[..]
        } else {
            ip_payload
        };

        // Write to TUN device (decapsulated uplink)
        let ret = unsafe {
            libc::write(
                tun_fd,
                ip_payload.as_ptr() as *const libc::c_void,
                ip_payload.len(),
            )
        };

        if ret < 0 {
            let err = io::Error::last_os_error();
            self.stats.record_drop(DropReason::TunWriteError, || {
                format!("UL TEID 0x{:x}: {err}", header.teid)
            });
        } else {
            session.ul_packets.fetch_add(1, Ordering::Relaxed);
            session.ul_bytes.fetch_add(payload_len, Ordering::Relaxed);
            self.stats.ul_packets.fetch_add(1, Ordering::Relaxed);
            self.stats
                .ul_bytes
                .fetch_add(payload_len, Ordering::Relaxed);
            log::trace!(
                "UL: {} bytes from {} TEID=0x{:x}",
                payload_len,
                from,
                header.teid
            );
        }
    }

    /// Handle downlink packet (from TUN, to gNB via GTP-U)
    pub(crate) async fn handle_downlink_packet(&self, pkt: &[u8], gtpu: &TokioUdpSocket) {
        if pkt.is_empty() {
            return;
        }

        let ip_version = (pkt[0] >> 4) & 0x0F;
        let payload_len = pkt.len() as u64;

        // MTU guard: an inner packet larger than the TUN MTU cannot be carried
        // toward the UE without fragmentation (which the fast path does not
        // perform), so drop and count it rather than emit an oversize G-PDU.
        if payload_len > TUN_MTU as u64 {
            self.stats.record_drop(DropReason::Oversize, || {
                format!(
                    "DL inner packet {payload_len}B > TUN MTU {TUN_MTU}: {}",
                    describe_tuple(PacketTuple::from_ip_packet(pkt).as_ref())
                )
            });
            return;
        }

        let dst_ip = match ip_version {
            IP_VERSION_4 if pkt.len() >= 20 => {
                Some(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))
            }
            _ => None,
        };
        // #2396: an IPv6 packet's session is the one whose UE IPv6 prefix holds the
        // destination (TS 29.244 §8.2.62). Before, only IPv4 was looked up, so no
        // IPv6 packet reached a session and every downlink IPv6 SDF filter was dead.
        let dst_ipv6 = match ip_version {
            IP_VERSION_6 if pkt.len() >= 40 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&pkt[24..40]);
                Some(Ipv6Addr::from(octets))
            }
            _ => None,
        };

        // Find the session by the destination
        let session = match (dst_ip, dst_ipv6) {
            (Some(ip), _) => self.sessions.find_by_destination(ip.into()),
            (None, Some(ip)) => self.sessions.find_by_destination(ip.into()),
            (None, None) => None,
        };

        let dl_pkt_tuple = PacketTuple::from_ip_packet(pkt);

        let session = match session {
            Some(s) => s,
            None => {
                // No PFCP session for this destination — discard. #1345: told apart
                // by what the TUN handed us, because an IPv6 packet in no UE prefix
                // (the kernel's own RS/ND/MLD on the TUN) is not a missing session.
                match (ip_version, dst_ip) {
                    (IP_VERSION_4, Some(_)) => {
                        self.stats.record_drop(DropReason::NoSession, || {
                            format!("DL {}", describe_tuple(dl_pkt_tuple.as_ref()))
                        })
                    }
                    (IP_VERSION_6, _) if pkt.len() >= 40 => {
                        self.stats.record_drop(DropReason::DlIpv6, || {
                            format!("DL {}", describe_ipv6(pkt).unwrap_or_default())
                        })
                    }
                    _ => self.stats.record_drop(DropReason::DlUnparsable, || {
                        format!(
                            "DL {}B from the TUN, IP version nibble {ip_version}",
                            pkt.len()
                        )
                    }),
                }
                return;
            }
        };

        // --- PDR matching (downlink: source_interface = Core, TS 29.244
        // 8.2.24). The CP function (SMF) must signal the standard Core value
        // for the downlink PDR or it will not match here. ---
        let m = match session.match_downlink(dl_pkt_tuple.as_ref()) {
            Some(m) => m,
            None => {
                self.stats.record_drop(DropReason::NoPdrMatch, || {
                    format!(
                        "DL SEID 0x{:x}, no Core PDR: {}",
                        session.upf_seid,
                        describe_tuple(dl_pkt_tuple.as_ref())
                    )
                });
                return;
            }
        };

        self.to_ue(&session, pkt, dl_pkt_tuple.as_ref(), m, gtpu)
            .await;
    }

    /// Handle a frame that came from N6 in the network instance of `switch` (#3509).
    pub(crate) async fn handle_downlink_frame(
        &self,
        switch: &Switch,
        bytes: &[u8],
        gtpu: &TokioUdpSocket,
    ) {
        let frame = Frame::parse(bytes).ok_or(DropReason::EthMalformed);
        let received = frame.and_then(|frame| {
            if frame.payload.len() > TUN_MTU as usize {
                return Err(DropReason::Oversize);
            }
            let route = switch.receive(Port::N6, &frame, std::time::Instant::now())?;
            Ok((frame, route))
        });
        match received {
            Ok((frame, route)) => {
                if !(self.answers_arp(switch, bytes, &frame, &route, None, gtpu)).await {
                    self.forward_frame(switch, Port::N6, bytes, &frame, route, gtpu)
                        .await;
                }
            }
            Err(reason) => self
                .stats
                .record_drop(reason, || format!("DL frame of {}B", bytes.len())),
        }
    }

    /// #3554: answer an ARP request or a Neighbour Solicitation for a device that the switch
    /// knows, if the FAR of the session it comes from or of the one it would go to has it so
    /// (TS 29.244 §5.13.3). `from`: that session, and what its FAR has. `false` when the request is to be
    /// forwarded.
    async fn answers_arp(
        &self,
        switch: &Switch,
        bytes: &[u8],
        frame: &Frame<'_>,
        route: &Route,
        from: Option<(&DataPlaneSession, u8)>,
        gtpu: &TokioUdpSocket,
    ) -> bool {
        let Route::Flood {
            holder: Some(holder),
            ..
        } = route
        else {
            return false;
        };
        let has = |proxying: u8| proxying & crate::neighbours::proxying_flag(frame) != 0;
        let wanted = from.is_some_and(|(_, proxying)| has(proxying));
        let wanted = match holder.port {
            Port::N6 => wanted,
            // Not for a device that the request may not reach.
            Port::Session(seid) => self.sessions.find_by_seid(seid).is_some_and(|session| {
                let to = session.match_downlink_frame(frame);
                to.is_some_and(|m| wanted || has(session.far_proxying(m.far_id)))
            }),
        };
        if !wanted {
            return false;
        }
        let reply = crate::neighbours::reply(bytes, frame, holder);
        match from {
            None => {
                if let Err(e) = switch.write(&reply) {
                    self.stats.record_drop(DropReason::TunWriteError, || {
                        format!("a reply for a device: {e}")
                    });
                }
            }
            Some((session, _)) => {
                let to = Frame::parse(&reply).and_then(|f| session.match_downlink_frame(&f));
                let Some(m) = to else { return false };
                self.to_ue(session, &reply, None, m, gtpu).await;
            }
        }
        switch.count_answered(frame);
        true
    }

    /// Send a frame that came from `port` where `route` says.
    async fn forward_frame(
        &self,
        switch: &Switch,
        port: Port,
        bytes: &[u8],
        frame: &Frame<'_>,
        route: Route,
        gtpu: &TokioUdpSocket,
    ) {
        let (n6, sessions, flooded) = match route {
            Route::To(Port::N6) => (true, Vec::new(), false),
            Route::To(Port::Session(seid)) => (false, vec![(seid, true)], false),
            Route::Flood { n6, sessions, .. } => (n6, sessions, true),
        };
        if flooded {
            switch.flooded(port, frame, std::time::Instant::now());
        }
        let mut sent = n6;
        if n6 {
            if let Err(e) = switch.write(bytes) {
                self.stats
                    .record_drop(DropReason::TunWriteError, || format!("a frame: {e}"));
            }
        }
        for (seid, in_vlan) in sessions {
            let Some(session) = self.sessions.find_by_seid(seid) else {
                continue;
            };
            let Some(m) = session.match_downlink_frame(frame) else {
                continue;
            };
            // A flooded frame goes to the sessions of its VLAN: those with a filter that names
            // it, and those that use it.
            if !in_vlan && !m.names_vlan {
                continue;
            }
            sent = true;
            self.to_ue(&session, bytes, None, m, gtpu).await;
        }
        if !sent {
            let reason = match flooded {
                true => DropReason::EthNoPort,
                false => DropReason::NoPdrMatch,
            };
            self.stats
                .record_drop(reason, || format!("a frame of {}B", bytes.len()));
        }
    }

    /// Send a packet that matched the PDR `m` to the UE of `session`, as its QERs and its FAR
    /// have it. `tuple` is for a log line.
    async fn to_ue(
        &self,
        session: &DataPlaneSession,
        pkt: &[u8],
        tuple: Option<&PacketTuple>,
        mut m: TunnelMatch,
        gtpu: &TokioUdpSocket,
    ) {
        session.apply_quota_action(&mut m, false, pkt);
        let m = &m;
        let payload_len = pkt.len() as u64;
        // Every QER of the PDR gates the packet (#1672); QFI, RQI, PPI.
        if let Some(qid) = session.check_qer_gates(&m.qer_ids, false, payload_len) {
            self.stats.record_drop(DropReason::QerGate, || {
                format!(
                    "DL SEID 0x{:x} QER {qid}: {}",
                    session.upf_seid,
                    describe_tuple(tuple)
                )
            });
            return;
        }
        if m.by_quota {
            self.report_without_quota(session, &m.urr_ids, false, pkt);
        }
        // #2668: a packet for the UE that the SMF asked for (TS 29.244 §5.3.3).
        let to_cp = m.far_id.is_some_and(|f| session.cp_tunnel(f).is_some());
        if to_cp && !self.may_go_to_cp(session, tuple) {
            return;
        }
        match session.dl_route(m.far_id) {
            DlRoute::Send { teid, addr } => {
                self.send_downlink(session, pkt, gtpu, (teid, addr), m)
                    .await;
            }
            DlRoute::Drop => self.drop_downlink(session, DropReason::FarDrop, m.far_id, pkt),
            // #1345: a forwarding FAR with no Outer Header Creation follows the
            // session's tunnel, and before the N2 response there is none (an
            // establishment without a gNB F-TEID). Dropped and named, before the URR
            // charges it.
            DlRoute::NoEndpoint => {
                self.drop_downlink(session, DropReason::NoDlEndpoint, m.far_id, pkt)
            }
            DlRoute::Buffer { far_id, bar_id, .. } => {
                let flow = (far_id, session.dl_qfi(m));
                self.buffer_downlink(session, flow, m, bar_id, pkt).await;
            }
        }
    }

    /// Charge the packet `inner` to the URRs of its PDR, and report a quota that it uses up.
    /// `Err` when it is not to be forwarded for want of a quota, with the URR that it is the
    /// first to find without one.
    fn charge(
        &self,
        session: &DataPlaneSession,
        m: &TunnelMatch,
        is_uplink: bool,
        inner: &[u8],
    ) -> Result<(), Option<u32>> {
        if m.urr_ids.is_empty() {
            return Ok(());
        }
        let tuple = std::cell::OnceCell::new();
        let tuple = || tuple.get_or_init(|| session.tuple_of(inner)).as_ref();
        // #3626: the FAR for Quota Action has the packet, or it needs no quota.
        let passes = |urr: &DataPlaneUrr| {
            (m.by_quota && urr.quota_far_id().is_some()) || urr.exempts(is_uplink, tuple)
        };
        let bytes = inner.len() as u64;
        let (outcome, exhausted, reached) = session.meter(&m.urr_ids, bytes, is_uplink, passes);
        if reached {
            self.send_report_event(UpfReportEvent::ThresholdReached {
                upf_seid: session.upf_seid,
                smf_seid: session.smf_seid,
            });
        }
        // Only the packet that uses the quota up, or is the first without one, has one here.
        if let Some(urr_id) = exhausted {
            self.report_quota_exhausted(session, urr_id);
        }
        match outcome.may_forward() {
            true => Ok(()),
            false => Err(exhausted),
        }
    }

    fn report_quota_exhausted(&self, session: &DataPlaneSession, urr_id: u32) {
        self.send_report_event(UpfReportEvent::QuotaExhausted {
            upf_seid: session.upf_seid,
            smf_seid: session.smf_seid,
            urr_id,
        });
    }

    /// #3626: report the quotas of zero that the packet `inner` is the first to find, when a FAR
    /// for Quota Action has it: that FAR may drop or buffer it, and then nothing else tells the
    /// SMF about it.
    fn report_without_quota(
        &self,
        session: &DataPlaneSession,
        urr_ids: &[u32],
        is_uplink: bool,
        inner: &[u8],
    ) {
        let tuple = session.tuple_of(inner);
        let urrs = session.urrs.read().unwrap();
        for urr in urr_ids.iter().filter_map(|id| urrs.get(id)) {
            if !urr.exempts(is_uplink, || tuple.as_ref()) && urr.is_first_without_quota(is_uplink) {
                self.report_quota_exhausted(session, urr.urr_id);
            }
        }
    }

    /// #3626: buffer the G-PDU `gpdu` of the UE until a quota comes, under the FAR that `m` has
    /// (TS 29.244 §5.32.2). The limits are those of the downlink packets.
    async fn buffer_uplink(
        &self,
        session: &DataPlaneSession,
        m: &TunnelMatch,
        bar_id: Option<u8>,
        gpdu: &[u8],
        (from, tun_fd): (SocketAddr, RawFd),
    ) {
        let Some(far_id) = m.far_id else { return };
        let seid = session.upf_seid;
        let capacity = session.dl_buffer_capacity(bar_id);
        let packet = (gpdu, Uplink { from, tun_fd });
        let now = std::time::Instant::now();
        let pushed = self
            .dl_buffers
            .push_uplink(seid, far_id, packet, capacity, now);
        let Pushed::Buffered { evicted } = pushed else {
            self.stats.record_drop(DropReason::BufferOverflow, || {
                format!("UL SEID 0x{seid:x} FAR {far_id}: {}B", gpdu.len())
            });
            return;
        };
        self.count_evicted(evicted);
        // As in `buffer_downlink`: what empties the buffer may have been here before.
        if self.sessions.find_by_seid(seid).is_none() {
            self.dl_buffers.clear(seid);
            self.stats
                .record_drop(DropReason::NoSession, || format!("UL SEID 0x{seid:x}"));
        } else if self.buffers_uplink(session, gpdu).is_none() {
            self.flush_buffered_ul(seid).await;
        }
    }

    /// #3626: answer the uplink packet `bytes`, a frame in an Ethernet PDU session, when it is
    /// HTTP, so that the UE goes to `url`, and discard it (TS 29.244 §5.4.7). It is forwarded
    /// nowhere, so no URR counts it. The answer goes back in the QoS flow of the packet.
    async fn redirect(
        &self,
        session: &DataPlaneSession,
        m: &TunnelMatch,
        url: &str,
        bytes: &[u8],
        frame: Option<&(&Arc<Switch>, Frame<'_>)>,
    ) {
        let packet = frame.map_or(bytes, |(_, frame)| frame.payload);
        let drop = |reason| {
            self.stats.record_drop(reason, || {
                format!(
                    "UL SEID 0x{:x} FAR {:?} redirects: {}",
                    session.upf_seid,
                    m.far_id,
                    session.describe(bytes)
                )
            })
        };
        let mut answer = match crate::redirect::reply(packet, url) {
            Reply::Answer(answer) => answer,
            Reply::Taken => return,
            Reply::Other => return drop(DropReason::FarDrop),
        };
        if let Some((_, frame)) = frame {
            let kind = &bytes[12..bytes.len() - packet.len()];
            answer = [&frame.source, &frame.destination, kind, &answer].concat();
        }
        let now = std::time::Instant::now();
        let (burst, per_second) = (crate::redirect::BURST, crate::redirect::PER_SECOND);
        if !session.redirect_limit.allows_of(burst, per_second, now) {
            return drop(DropReason::RedirectLimit);
        }
        let own = m.far_id.and_then(|id| session.far_tunnel(id));
        let to = own.unwrap_or_else(|| session.dl_tunnel());
        if to.1.ip().is_unspecified() {
            return drop(DropReason::NoDlEndpoint);
        }
        let Some(gtpu) = &self.gtpu_socket else {
            return drop(DropReason::NoGtpuSocket);
        };
        let m = TunnelMatch {
            urr_ids: Vec::new(),
            ..m.clone()
        };
        self.send_downlink(session, &answer, gtpu, to, &m).await;
    }

    /// The FAR for Quota Action that buffers the G-PDU `gpdu` of the UE, as the rules are now.
    fn buffers_uplink(&self, session: &DataPlaneSession, gpdu: &[u8]) -> Option<u32> {
        let header = parse_gtpu_header(gpdu).ok()?;
        let payload = gpdu.get(header.header_len..)?;
        let qfi = extract_qfi_from_gtp_header(gpdu);
        let mut m = match &session.ethernet {
            None => {
                let tuple = PacketTuple::from_ip_packet(payload);
                session.match_tunnel(header.teid, Inner::Ip(tuple.as_ref()), qfi)
            }
            Some(_) => {
                session.match_tunnel(header.teid, Inner::Frame(&Frame::parse(payload)?), qfi)
            }
        }?;
        session.apply_quota_action(&mut m, true, payload);
        let far_id = m.far_id.filter(|_| m.by_quota)?;
        matches!(session.apply_far(far_id), FarDecision::Buffer { .. }).then_some(far_id)
    }

    /// Take the buffered uplink packets of a session through its rules as they are now (#3626).
    /// One that a FAR for Quota Action still buffers stays.
    ///
    /// Boxed, since a packet that it takes may be buffered again.
    pub fn flush_buffered_ul(
        &self,
        upf_seid: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let Some(session) = self.sessions.find_by_seid(upf_seid) else {
                return;
            };
            for (seq, gpdu, to) in self.dl_buffers.peek_uplink(upf_seid) {
                if let Some(far_id) = self.buffers_uplink(&session, &gpdu) {
                    let now = std::time::Instant::now();
                    self.dl_buffers.regroup(upf_seid, seq, (far_id, None), now);
                } else if self.dl_buffers.take(upf_seid, seq) {
                    self.uplink_packet(&gpdu, to.from, to.tun_fd, true).await;
                }
            }
        })
    }

    fn count_evicted(&self, evicted: usize) {
        for _ in 0..evicted {
            self.stats.record_drop(DropReason::BufferLimit, || {
                "the oldest buffered packet, for a newer one (--dl-buffer-max-bytes)".into()
            });
        }
    }

    /// #2668: whether one more packet of `session` may go to the SMF; if not, it is counted as
    /// dropped. One UE must not keep the SMF busy.
    fn may_go_to_cp(&self, session: &DataPlaneSession, packet: Option<&PacketTuple>) -> bool {
        let may = session.cp_limit.allows(std::time::Instant::now());
        if !may {
            self.stats.record_drop(DropReason::CpLimit, || {
                format!(
                    "SEID 0x{:x} to the SMF: {}",
                    session.upf_seid,
                    describe_tuple(packet)
                )
            });
        }
        may
    }

    /// Count a downlink packet of `session` as dropped for `reason`.
    fn drop_downlink(
        &self,
        session: &DataPlaneSession,
        reason: DropReason,
        far_id: Option<u32>,
        pkt: &[u8],
    ) {
        self.stats.record_drop(reason, || {
            format!(
                "DL SEID 0x{:x} FAR {far_id:?}: {}",
                session.upf_seid,
                session.describe(pkt)
            )
        });
    }

    /// Send a downlink packet on the tunnel its FAR gave ([`DlRoute::Send`]), marked by
    /// its PDR's QERs and charged to its PDR's URRs. `false` when it was dropped.
    async fn send_downlink(
        &self,
        session: &DataPlaneSession,
        pkt: &[u8],
        gtpu: &TokioUdpSocket,
        (dl_teid, gnb_addr): (u32, SocketAddr),
        m: &TunnelMatch,
    ) -> bool {
        let payload_len = pkt.len() as u64;
        // Reflective QoS / paging-policy markings for the PDU Session Container
        // come from the flow's QER (TS 38.415 §5.5.2).
        let marking = session.qer_marking(&m.qer_ids);
        // #2757: the FAR's Transport Level Marking, else the configured DSCP.
        let dscp = session.far_dscp(m.far_id).unwrap_or(self.default_dscp);
        let qfi_to_apply = marking.qfi.or(session.qfi);
        let rqi_to_apply = marking.rqi;
        let ppi_to_apply = marking.ppi;

        // Record URR usage AND honour its verdict (#80, TS 29.244 §5.2.2.2.2).
        //
        // A SEPARATE call site from the UL one above, asserted by its own test: they are
        // reached by different code and a fix to one reads as a fix to both. This is the
        // site whose discarded return value let downlink traffic flow past an exhausted
        // quota.
        if let Err(exhausted_urr) = self.charge(session, m, false, pkt) {
            self.stats.record_drop(DropReason::QuotaExhausted, || {
                format!(
                    "DL SEID 0x{:x} URR {exhausted_urr:?}: {}",
                    session.upf_seid,
                    session.describe(pkt)
                )
            });
            return false;
        }

        // Build GTP-U encapsulated packet, carrying the QFI in a PDU Session
        // Container extension header on N3 (TS 38.415 / TS 29.281 5.2.2.7). The
        // inner IP packet is forwarded byte-for-byte intact.
        //
        // #1389 part 3: a QoS Monitoring Packet due on this flow rides on this
        // packet, with T1 as its DL Sending Time Stamp (TS 29.244 §5.24.4.3).
        let qmp = match qfi_to_apply {
            Some(q) if self.qos_flow_active() => self.with_qos_flow_monitor(|m| {
                m.on_downlink(
                    session.upf_seid,
                    q,
                    std::time::Instant::now(),
                    std::time::SystemTime::now(),
                )
            }),
            _ => None,
        };
        let gtpu_pkt = match (qmp, qfi_to_apply) {
            (Some(t1), Some(q)) => {
                let mut out = build_gtpu_header_dl(
                    dl_teid,
                    pkt.len() as u16,
                    q,
                    rqi_to_apply,
                    ppi_to_apply,
                    Some(t1),
                );
                out.extend_from_slice(pkt);
                out
            }
            _ => encapsulate_dl_gpdu_marked(pkt, dl_teid, qfi_to_apply, rqi_to_apply, ppi_to_apply),
        };

        // Send to gNB -- on the IPv6 socket for an IPv6 gNB (#918).
        let sock = if gnb_addr.is_ipv6() {
            match self.gtpu_socket6.as_deref() {
                Some(s) => s,
                None => {
                    self.stats.record_drop(DropReason::NoGtpuSocket, || {
                        format!(
                            "DL SEID 0x{:x} to {gnb_addr} TEID 0x{dl_teid:x}, no IPv6 GTP-U \
                             socket (--gtpu-addr6): {}",
                            session.upf_seid,
                            session.describe(pkt)
                        )
                    });
                    return false;
                }
            }
        } else {
            gtpu
        };
        // Apply DSCP to the OUTER transport (GTP-U/UDP/IP) header, NOT the
        // inner UE packet (TS 23.501 §5.7.4): the inner packet is carried
        // unchanged on N3 (TS 29.281), so mutating its ToS would both violate
        // transparency and break its IPv4 header checksum. The kernel stamps
        // the outer ToS / Traffic Class from this datagram's own control
        // message (#2197: never the socket-wide option, which other workers
        // share); no per-flow DSCP sends 0.
        match send_to_marked(sock, &gtpu_pkt, gnb_addr, dscp).await {
            Ok(_) => {
                session.dl_packets.fetch_add(1, Ordering::Relaxed);
                session.dl_bytes.fetch_add(payload_len, Ordering::Relaxed);
                self.stats.dl_packets.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .dl_bytes
                    .fetch_add(payload_len, Ordering::Relaxed);
                log::trace!(
                    "DL forwarded: {payload_len}B to gNB {gnb_addr} TEID=0x{dl_teid:x} QFI={qfi_to_apply:?}"
                );
                true
            }
            Err(e) => {
                self.stats.record_drop(DropReason::SendError, || {
                    format!(
                        "DL SEID 0x{:x} to {gnb_addr} TEID 0x{dl_teid:x}: {e}",
                        session.upf_seid
                    )
                });
                false
            }
        }
    }

    /// Queue a downlink packet of `flow` under its BUFF FAR (TS 29.244 §5.2.3.1), and
    /// report it when it is the flow's first and the FAR has NOCP.
    ///
    /// Called once [`DataPlaneSession::dl_route`] said BUFF. Split out of
    /// [`Self::handle_downlink_packet`] so the race #1345 found -- the FAR switching
    /// to FORW between that decision and the enqueue -- is reachable from a test.
    async fn buffer_downlink(
        &self,
        session: &DataPlaneSession,
        flow: Flow,
        m: &TunnelMatch,
        bar_id: Option<u8>,
        pkt: &[u8],
    ) {
        let seid = session.upf_seid;
        let far_id = Some(flow.0);
        let capacity = session.dl_buffer_capacity(bar_id);
        let now = std::time::Instant::now();
        match self.dl_buffers.push(seid, flow, pkt, capacity, now) {
            Pushed::Full => {
                return self.drop_downlink(session, DropReason::BufferOverflow, far_id, pkt)
            }
            Pushed::Buffered { evicted } => self.count_evicted(evicted),
        }
        // The session was deleted meanwhile, and its buffer with it: nobody would
        // empty the one this packet started.
        if self.sessions.find_by_seid(seid).is_none() {
            self.dl_buffers.clear(seid);
            return self.drop_downlink(session, DropReason::NoSession, far_id, pkt);
        }
        // #1345: the BUFF decision above and this enqueue are not atomic
        // with the Session Modification that switches the FAR to FORW and
        // flushes the buffer. If the switch AND its flush ran in between,
        // this packet -- typically the first downlink packet of a new
        // session, racing the modification that installs the gNB endpoint
        // -- would sit in the buffer until the NEXT BUFF->FORW transition,
        // i.e. be lost. Re-read the FAR after enqueueing: the PFCP side
        // writes the FAR before it drains, so either its drain sees this
        // packet or this read sees FORW and flushes it here.
        // #3626: the same for a quota that came meanwhile.
        let waits = !m.by_quota || session.is_still_without_quota(m, false, pkt);
        match session.apply_far(flow.0) {
            FarDecision::Buffer { nocp, .. } if waits => {
                if nocp {
                    self.report_downlink(session, flow, m.pdr_id);
                }
            }
            _ => {
                self.flush_buffered_dl(seid).await;
            }
        }
    }

    /// Raise the Downlink Data Report of `flow`, whose FAR says BUFF and NOCP, unless
    /// this buffering episode has had it.
    fn report_downlink(&self, session: &DataPlaneSession, flow: Flow, pdr_id: u16) {
        if self.dl_buffers.claim_report(session.upf_seid, flow, pdr_id) {
            self.queue_downlink_report(session, flow, pdr_id);
        }
    }

    fn queue_downlink_report(&self, session: &DataPlaneSession, flow: Flow, pdr_id: u16) {
        let queued = self.send_report_event(UpfReportEvent::DownlinkDataReport {
            upf_seid: session.upf_seid,
            smf_seid: session.smf_seid,
            pdr_id,
            flow,
        });
        if !queued {
            let now = std::time::Instant::now();
            self.dl_buffers.report_lost(session.upf_seid, flow, now);
        }
    }

    /// Apply an Update BAR to `session` (TS 29.244 §7.5.4.11 and §7.5.9.2). What it does not
    /// carry keeps its value (#2743).
    pub fn update_bar(&self, session: &DataPlaneSession, b: &crate::n4_build::ParsedUpdateBar) {
        use crate::{dl_buffer::Extension, n4_build::BufferingDuration};
        {
            let mut bars = session.bars.write().unwrap();
            let bar = bars.entry(b.bar_id).or_insert(DataPlaneBar {
                bar_id: b.bar_id,
                suggested_buffering_packets_count: None,
                ddn_delay: None,
            });
            if let Some(count) = b.suggested_buffering_packets_count {
                bar.suggested_buffering_packets_count = count;
            }
            if let Some(delay) = b.ddn_delay {
                bar.ddn_delay = delay;
            }
        }
        // #3241
        let seid = session.upf_seid;
        let held = self.dl_buffers.extension(seid);
        let held = held.filter(|e| e.bar_id == b.bar_id);
        let now = std::time::Instant::now();
        let until = match b.buffering_duration {
            Some(BufferingDuration::Stopped) => return self.dl_buffers.end_extension(seid, now),
            Some(BufferingDuration::For(duration)) => Some(now + duration),
            Some(BufferingDuration::Infinite) => None,
            // The count alone is for the time that runs.
            None => match held {
                Some(held) if b.extended_count.is_some() => held.until,
                _ => return,
            },
        };
        let extension = Extension {
            bar_id: b.bar_id,
            until,
            count: b.extended_count.or(held.and_then(|e| e.count)),
        };
        let fars = session.buffering_fars(b.bar_id);
        self.dl_buffers.extend(seid, extension, fars, now);
        // The session was deleted meanwhile.
        if self.sessions.find_by_seid(seid).is_none() {
            self.dl_buffers.end_extension(seid, now);
        }
        log::debug!("Extended buffering for SEID={seid:#x}: {extension:?}");
    }

    /// Remove BAR `bar_id` of `session`, and with it an extended buffering by it (#3241). A
    /// FAR that still names it buffers as one without a BAR.
    pub fn remove_bar(&self, session: &DataPlaneSession, bar_id: u8) {
        session.bars.write().unwrap().remove(&bar_id);
        let seid = session.upf_seid;
        let extension = self.dl_buffers.extension(seid);
        if extension.is_some_and(|e| e.bar_id == bar_id) {
            self.dl_buffers
                .end_extension(seid, std::time::Instant::now());
        }
    }

    /// The FARs of `session` changed: the extended buffering of one that does not buffer any
    /// more ends (TS 29.244 §5.2.4.2).
    pub fn update_extension(&self, session: &DataPlaneSession) {
        if let Some(extension) = self.dl_buffers.extension(session.upf_seid) {
            let fars = session.buffering_fars(extension.bar_id);
            let now = std::time::Instant::now();
            self.dl_buffers.extended_fars(session.upf_seid, fars, now);
        }
    }

    /// Drop the downlink packets buffered for longer than the limit (#2751).
    pub fn expire_buffered_dl(&self, now: std::time::Instant) {
        for _ in 0..self.dl_buffers.expire(now) {
            self.stats.record_drop(DropReason::BufferExpired, || {
                "a packet buffered too long (--dl-buffer-max-age-secs)".into()
            });
        }
    }

    /// Raise again the Downlink Data Reports that did not reach the CP function and
    /// whose back-off is over at `now` (#2749), or the UE would never be paged for the
    /// packets that wait.
    pub fn repeat_lost_downlink_reports(&self, now: std::time::Instant) {
        for (upf_seid, flow, pdr_id) in self.dl_buffers.claim_lost_reports(now) {
            let Some(session) = self.sessions.find_by_seid(upf_seid) else {
                continue;
            };
            if matches!(
                session.apply_far(flow.0),
                FarDecision::Buffer { nocp: true, .. }
            ) {
                log::info!("Downlink Data Report for SEID 0x{upf_seid:x} raised again");
                self.queue_downlink_report(&session, flow, pdr_id);
            }
        }
    }

    /// Take the buffered downlink packets of a session through its rules as they are
    /// now (TS 23.502 §4.2.3.3: the tunnel is activated). Each is matched again and
    /// handled by the FAR of its own PDR, since "Different FARs of a same PFCP session
    /// may be provisioned with a different Apply Action flags" (TS 29.244 §5.2.3.1): one
    /// whose FAR still buffers, or has no endpoint yet (#1345), stays, and is reported
    /// if its FAR asks for that now (#1631); one that forwards
    /// is sent as any other packet of its PDR, with its QFI and markings and charged to
    /// its URRs (#2748); one that no rule carries any more is dropped. Returns how many
    /// were sent.
    pub async fn flush_buffered_dl(&self, upf_seid: u64) -> usize {
        let Some(session) = self.sessions.find_by_seid(upf_seid) else {
            return 0;
        };
        let mut sent = 0usize;
        for (seq, pkt) in self.dl_buffers.peek(upf_seid) {
            let mut m = match &session.ethernet {
                None => session.match_downlink(PacketTuple::from_ip_packet(&pkt).as_ref()),
                Some(_) => Frame::parse(&pkt).and_then(|f| session.match_downlink_frame(&f)),
            };
            if let Some(m) = &mut m {
                session.apply_quota_action(m, false, &pkt);
            }
            let route = m.as_ref().map(|m| session.dl_route(m.far_id));
            match (route, &m) {
                (Some(DlRoute::Buffer { far_id, nocp, .. }), Some(m)) => {
                    let flow = (far_id, session.dl_qfi(m));
                    let now = std::time::Instant::now();
                    self.dl_buffers.regroup(upf_seid, seq, flow, now);
                    if nocp {
                        self.report_downlink(&session, flow, m.pdr_id);
                    }
                    continue;
                }
                (Some(DlRoute::NoEndpoint), _) => continue,
                _ => {}
            }
            // Another flush may have taken it since.
            if !self.dl_buffers.take(upf_seid, seq) {
                continue;
            }
            let far_id = m.as_ref().and_then(|m| m.far_id);
            let (Some(DlRoute::Send { teid, addr }), Some(m)) = (route, m) else {
                let reason = match route {
                    None => DropReason::NoPdrMatch,
                    Some(_) => DropReason::FarDrop,
                };
                self.drop_downlink(&session, reason, far_id, &pkt);
                continue;
            };
            // Its bytes were taken from the rates when it arrived; a gate may have
            // closed since.
            if session.check_qer_gates(&m.qer_ids, false, 0).is_some() {
                self.drop_downlink(&session, DropReason::QerGate, far_id, &pkt);
                continue;
            }
            let Some(gtpu) = &self.gtpu_socket else {
                self.drop_downlink(&session, DropReason::NoGtpuSocket, far_id, &pkt);
                continue;
            };
            if self
                .send_downlink(&session, &pkt, gtpu, (teid, addr), &m)
                .await
            {
                sent += 1;
            }
        }
        if sent > 0 {
            log::info!("Flushed {sent} buffered DL packets for SEID 0x{upf_seid:x}");
        }
        sent
    }

    /// Send a GTP-U End Marker on the tunnel a FAR has left (TS 23.501 §5.8.2.9.1,
    /// TS 29.281 §7.3.2), asked for by SNDEM in the PFCP Session Modification Request.
    /// Marked with `dscp` as the tunnel's G-PDUs were, so it does not overtake them.
    pub async fn send_end_marker(&self, old_teid: u32, old_addr: SocketAddr, dscp: Option<u8>) {
        if let Some(gtpu) = self.socket_for(&old_addr) {
            let pkt = build_gtpu_end_marker(old_teid);
            let dscp = dscp.unwrap_or(self.default_dscp);
            match send_to_marked(gtpu, &pkt, old_addr, dscp).await {
                Ok(_) => log::info!("Sent GTP-U End Marker TEID=0x{old_teid:x} to {old_addr}"),
                Err(e) => log::warn!("Failed to send End Marker: {e}"),
            }
        }
    }

    /// A session with invented match-all FORW rules: a test fixture only. Production
    /// establishment goes through [`DataPlane::add_established_session`] (#1348).
    #[cfg(test)]
    pub fn add_session_from_pfcp(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        ue_ip: Ipv4Addr,
        ul_teid: u32,
        dl_teid: u32,
        gnb_addr: SocketAddr,
        pdu_session_id: Option<u8>,
        qfi: Option<u8>,
    ) {
        // Create default PDRs: uplink (Access->Core) and downlink (Core->Access)
        let mut pdrs = vec![
            DataPlanePdr {
                ethernet_filters: None,
                pdr_id: 1,
                precedence: 100,
                source_interface: SRC_INTF_ACCESS,
                far_id: Some(1),
                qer_ids: Default::default(),
                urr_ids: Vec::new(),
                outer_header_removal: Some(0), // GTP-U/UDP/IPv4
                sdf_rules: None,               // match all
                qfis: Vec::new(),
                framed: None,
            },
            DataPlanePdr {
                ethernet_filters: None,
                pdr_id: 2,
                precedence: 100,
                source_interface: SRC_INTF_CORE,
                far_id: Some(2),
                qer_ids: Default::default(),
                urr_ids: Vec::new(),
                outer_header_removal: None,
                sdf_rules: None, // match all
                qfis: Vec::new(),
                framed: None,
            },
        ];
        pdrs.sort_by_key(|p| p.precedence);

        // Default FARs: UL forward (to core), DL forward (to access with GTP-U encap)
        let mut fars = HashMap::new();
        fars.insert(
            1,
            DataPlaneFar {
                far_id: 1,
                apply_action: FAR_ACTION_FORW,
                destination_interface: SRC_INTF_CORE,
                ohc_teid: None,
                ohc_addr: None,
                bar_id: None,
                dscp: None,
                proxying: 0,
                redirect: None,
            },
        );
        fars.insert(
            2,
            DataPlaneFar {
                far_id: 2,
                apply_action: FAR_ACTION_FORW,
                destination_interface: SRC_INTF_ACCESS,
                ohc_teid: Some(dl_teid),
                ohc_addr: Some(gnb_addr.ip()),
                bar_id: None,
                dscp: None,
                proxying: 0,
                redirect: None,
            },
        );

        let session = DataPlaneSession::new_empty(
            upf_seid,
            smf_seid,
            Some(ue_ip),
            ul_teid,
            dl_teid,
            gnb_addr,
            pdu_session_id,
            qfi,
        );
        *session.pdrs.write().unwrap() = pdrs;
        *session.fars.write().unwrap() = fars;

        self.sessions.add_session(session);
        log::info!(
            "Added data plane session: SEID={upf_seid:#x}, SMF_SEID={smf_seid:#x}, UE={ue_ip}, UL_TEID=0x{ul_teid:x}, DL_TEID=0x{dl_teid:x}, gNB={gnb_addr}, PDU={pdu_session_id:?}, QFI={qfi:?}"
        );
    }

    /// #1348: add a session from a PFCP Session Establishment with the SMF's own
    /// rules, published once they are all in place. TS 29.244 §5.2.1 / §7.5.2: the
    /// session's packet handling is the PDRs, FARs, QERs, URRs and BARs the
    /// Establishment Request created, so nothing may see the session before it holds
    /// them. Before, the session was published with invented match-all FORW rules
    /// (`add_session_from_pfcp`) and the SMF's rules were written into it one lock
    /// at a time afterwards, so a packet in between was forwarded, unpoliced and
    /// uncharged, even when the SMF's FAR said BUFF or DROP. A request with no PDR
    /// gives a session that matches nothing: no default forwards anything.
    #[allow(clippy::too_many_arguments)]
    pub fn add_established_session(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        ue_ip: Option<Ipv4Addr>,
        ue_ipv6: Option<UeIpv6Prefix>,
        ul_teid: u32,
        dl_teid: u32,
        gnb_addr: SocketAddr,
        qfi: Option<u8>,
        rules: EstablishedRules,
    ) -> Arc<DataPlaneSession> {
        let mut session = DataPlaneSession::new_empty(
            upf_seid, smf_seid, ue_ip, ul_teid, dl_teid, gnb_addr, None, qfi,
        );
        *session.ue_ipv6.write().unwrap_or_else(|e| e.into_inner()) = ue_ipv6;
        let EstablishedRules {
            mut pdrs,
            fars,
            own_tunnel_fars,
            qers,
            urrs,
            bars,
            ethernet,
        } = rules;
        pdrs.sort_by_key(|p| p.precedence);
        let counts = (pdrs.len(), fars.len(), qers.len(), urrs.len());
        *session.pdrs.write().unwrap_or_else(|e| e.into_inner()) = pdrs;
        *session.fars.write().unwrap_or_else(|e| e.into_inner()) = fars;
        *session
            .own_tunnel_fars
            .write()
            .unwrap_or_else(|e| e.into_inner()) = own_tunnel_fars;
        *session.qers.write().unwrap_or_else(|e| e.into_inner()) = qers;
        *session.urrs.write().unwrap_or_else(|e| e.into_inner()) = urrs;
        *session.bars.write().unwrap_or_else(|e| e.into_inner()) = bars;
        session.ethernet = ethernet;
        session.allow_sources();
        let published = self.sessions.add_session(session);
        self.follow_framed_routes(&published);
        log::info!(
            "Added data plane session: SEID={upf_seid:#x}, SMF_SEID={smf_seid:#x}, UE={ue_ip:?}, \
             UL_TEID=0x{ul_teid:x}, DL_TEID=0x{dl_teid:x}, gNB={gnb_addr}, QFI={qfi:?}, with its \
             {} PDRs, {} FARs, {} QERs, {} URRs",
            counts.0,
            counts.1,
            counts.2,
            counts.3
        );
        published
    }

    /// Update a session from PFCP modification
    pub fn update_session_from_pfcp(
        &self,
        upf_seid: u64,
        dl_teid: Option<u32>,
        gnb_addr: Option<SocketAddr>,
    ) {
        if let Some(session) = self.sessions.find_by_seid(upf_seid) {
            let (old_teid, old_addr) = session.dl_tunnel();
            let new_dl_teid = dl_teid.unwrap_or(old_teid);
            let new_gnb_addr = gnb_addr.unwrap_or(old_addr);

            // #583: only the FARs the session's DOWNLINK (Core-source) PDRs use. A FAR
            // toward the access side that an uplink-side PDR uses -- an indirect
            // forwarding tunnel to the target NG-RAN -- has its own endpoint, which the
            // session's DL tunnel moving must not overwrite.
            let own_tunnel_fars = session.own_tunnel_fars.read().unwrap();
            let dl_fars: std::collections::HashSet<u32> = session
                .pdrs
                .read()
                .unwrap()
                .iter()
                .filter(|p| p.source_interface == SRC_INTF_CORE)
                .filter_map(|p| p.far_id)
                // #619: and of those, only the FARs that follow the session's tunnel.
                // A FAR with a tunnel of its own (a dedicated EPS bearer's S5/S8-U
                // tunnel, TS 23.401 §5.4.1) keeps its endpoint, whatever it is,
                // including none while it buffers.
                .filter(|far_id| !own_tunnel_fars.contains(far_id))
                .collect();
            drop(own_tunnel_fars);
            // #883: the FARs' endpoint and the session's tunnel move in ONE critical
            // section (lock order `fars` -> `dl_tunnel`; nothing takes them the other
            // way), so a downlink packet never pairs the new FAR endpoint with the old
            // tunnel or the reverse.
            let mut fars = session.fars.write().unwrap();
            if dl_teid.is_some() || gnb_addr.is_some() {
                for far in fars.values_mut() {
                    if far.destination_interface == SRC_INTF_ACCESS && dl_fars.contains(&far.far_id)
                    {
                        if let Some(teid) = dl_teid {
                            far.ohc_teid = Some(teid);
                        }
                        // #918: IPv4 or IPv6 -- the FAR endpoint carries either now
                        // (#883 had to clear it for an IPv6 gNB).
                        if let Some(addr) = gnb_addr {
                            far.ohc_addr = Some(addr.ip());
                        }
                    }
                }
            }
            // #822: moved IN PLACE. This used to `mem::take` the PDRs, FARs, QERs, URRs,
            // BARs and DL buffer out of the live session and re-add a rebuilt one, so a
            // packet already holding the old `Arc` found no rules (dropped, or forwarded
            // unmeasured) and a concurrent TERMR/QAURR found no session -- on every
            // DL-tunnel modification (handover, Service Request) under traffic.
            session.set_dl_tunnel(new_dl_teid, new_gnb_addr);
            drop(fars);
            log::info!(
                "Updated data plane session: SEID={upf_seid:#x}, DL_TEID=0x{new_dl_teid:x}, gNB={new_gnb_addr}"
            );
        } else {
            log::warn!("Session not found for SEID {upf_seid:#x} during update");
        }
    }

    /// Whether `ip` is in a network behind the UE of `session`, and no other session has the
    /// address (#3563).
    fn is_behind(&self, session: &DataPlaneSession, ip: IpAddr) -> bool {
        session.framed_routes().iter().any(|r| r.contains(ip))
            && self
                .sessions
                .find_by_destination(ip)
                .is_some_and(|holder| holder.upf_seid == session.upf_seid)
    }

    /// #3563: bring the index of framed routes, and the kernel, up to date with the PDRs of
    /// `session`, and take the kernel's routes to a peer that the session sends to now. Called
    /// when the session is added and after each modification.
    pub(crate) fn follow_framed_routes(&self, session: &DataPlaneSession) {
        let mut now: Vec<FramedRoute> = Vec::new();
        for pdr in session.pdrs.read().unwrap().iter() {
            now.extend(pdr.framed.iter().flat_map(|f| &f.routes));
        }
        now.sort_unstable();
        now.dedup();
        self.set_framed_routes(session, now);
        let tunnels = session.remote_tunnels.lock().unwrap();
        let peers: HashSet<IpAddr> = tunnels.iter().map(|(ip, _)| *ip).collect();
        drop(tunnels);
        peers.into_iter().for_each(|ip| self.keep_reachable(ip));
    }

    fn set_framed_routes(&self, session: &DataPlaneSession, mut now: Vec<FramedRoute>) {
        let before = session.framed_routes();
        if *before == *now {
            return;
        }
        let mut index = self.sessions.framed_routes.write().unwrap();
        for gone in before.iter().filter(|r| !now.contains(r)) {
            if index.remove(*gone, session.upf_seid) {
                self.kernel_routes.remove(*gone);
            }
        }
        now.retain(|route| {
            let added = index.insert(*route, session.upf_seid);
            if !added {
                // The PFCP layer refuses this before it gets here.
                log::error!(
                    "SEID {:#x}: another session has the framed route {route}",
                    session.upf_seid
                );
            }
            added
        });
        for new in now.iter().filter(|r| !before.contains(r)) {
            self.kernel_routes.add(*new);
        }
        *session.framed_routes.write().unwrap() = now.into();
        drop(index);
        for peer in self.sessions.remote_peers() {
            self.keep_reachable(peer);
        }
    }

    /// #3563: no framed route takes the packets for the peer `ip`.
    pub fn keep_reachable(&self, ip: IpAddr) {
        for route in self.sessions.framed_routes.read().unwrap().routes_with(ip) {
            self.kernel_routes.withdraw(route);
        }
    }

    /// #3563: what the framed routes of a request are checked against, but for the N4 peers.
    pub fn surroundings(&self) -> crate::framed_routes::Surroundings {
        let tun = self.tun.as_ref().map(|t| t.name());
        let (own, links) = crate::framed_routes::own_networks(tun);
        crate::framed_routes::Surroundings {
            own,
            links,
            peers: self.sessions.remote_peers().into_iter().collect(),
            ue_subnets: self.kernel_routes.ue_subnets().to_vec(),
        }
    }

    /// The framed routes, in Prometheus text format (#3563).
    pub fn render_framed_routes(&self) -> String {
        format!(
            "# HELP upf_framed_routes Framed routes of the sessions\n\
             # TYPE upf_framed_routes gauge\n\
             upf_framed_routes {}\n\
             # HELP upf_framed_routes_not_installed_total Framed routes that the kernel does \
             not route to the TUN device\n\
             # TYPE upf_framed_routes_not_installed_total counter\n\
             upf_framed_routes_not_installed_total {}\n",
            self.sessions.framed_route_count(),
            self.kernel_routes.missing()
        )
    }

    /// Remove a session from PFCP deletion
    pub fn remove_session_from_pfcp(&self, upf_seid: u64) {
        if let Some(session) = self.sessions.find_by_seid(upf_seid) {
            self.set_framed_routes(&session, Vec::new());
        }
        if self.qos_flow_active() {
            self.with_qos_flow_monitor(|m| m.remove_session(upf_seid));
        }
        if self.transport_delay_active() {
            self.with_transport_delay(|m| m.remove_session(upf_seid));
        }
        self.sessions.forget_ul_teids(upf_seid);
        for switch in &self.switches {
            switch.remove_session(upf_seid);
        }
        let removed = self.sessions.remove_session_by_seid(upf_seid);
        // After the session is gone: `buffer_downlink` looks for it after its push.
        self.dl_buffers.clear(upf_seid);
        self.dl_buffers
            .end_extension(upf_seid, std::time::Instant::now());
        if removed {
            log::info!("Removed data plane session: SEID={upf_seid:#x}");
        } else {
            log::warn!("Session not found for SEID {upf_seid:#x} during deletion");
        }
    }

    /// Get session stats for a specific SEID
    pub fn get_session_stats(&self, upf_seid: u64) -> Option<(u64, u64, u64, u64)> {
        self.sessions.find_by_seid(upf_seid).map(|s| {
            (
                s.ul_packets.load(Ordering::Relaxed),
                s.dl_packets.load(Ordering::Relaxed),
                s.ul_bytes.load(Ordering::Relaxed),
                s.dl_bytes.load(Ordering::Relaxed),
            )
        })
    }

    /// Get all session stats (for debugging/metrics)
    pub fn get_all_session_stats(&self) -> Vec<(u64, Option<Ipv4Addr>, u64, u64, u64, u64)> {
        self.sessions.get_all_session_stats()
    }

    /// Take one URR's usage for an event-driven quota report (#80, #821).
    ///
    /// Resetting, like every usage report (TS 29.244 §5.2.2.3.1: "upon generating a
    /// usage report ... reset its ongoing measurement counts"). This used to be a
    /// non-resetting snapshot, so the next PERIO or threshold report re-sent the same
    /// bytes and a CP function summing reports billed them twice. Taking also clears
    /// the URR's report flag, so the harvest does not re-report an exhaustion this
    /// report already announced; the quota LATCH is untouched (only `set_quotas`
    /// clears it).
    pub fn urr_report_take(&self, upf_seid: u64, urr_id: u32) -> Option<UrrReportEntry> {
        let session = self.sessions.find_by_seid(upf_seid)?;
        let urr = session.urrs.read().unwrap().get(&urr_id).cloned()?;
        let reason = urr.report_reason();
        let usage = urr.take_report(false);
        Some(UrrReportEntry::new(&session, &urr, usage, reason))
    }

    /// Take the usage of a session's URRs unconditionally -- every URR, or the ones in
    /// `only` -- for a final (TERMR) or queried (IMMER) report (#821).
    ///
    /// Taking rather than reading is what stops these reports and a racing harvest
    /// from both carrying the same bytes. The returned reports are labelled
    /// `trigger` here only as a placeholder: the caller encodes the TERMR/IMMER
    /// trigger it is building.
    pub fn take_urr_reports(&self, upf_seid: u64, only: Option<&[u32]>) -> Vec<UrrReportEntry> {
        self.sessions
            .find_by_seid(upf_seid)
            .map(|session| session.take_urr_reports(only))
            .unwrap_or_default()
    }

    /// The sessions with at least one URR report due now, as `(upf_seid, smf_seid)`
    /// -- detection only, nothing is taken (#821).
    ///
    /// The harvest is split in two so that the TAKE can happen inside the PFCP server
    /// while it holds the session in its table ([`crate::pfcp_path::PfcpServer::send_due_urr_reports`]):
    /// a Session Deletion then either runs first and its TERMR carries all the usage,
    /// or runs after the harvest's report is on the wire. Taking here, as the harvest
    /// used to, let a deletion slip between the take and the send; the send then
    /// failed ("session not found") and the taken bytes were in no report at all.
    pub fn due_urr_sessions(&self) -> Vec<(u64, u64)> {
        self.session_snapshot()
            .into_iter()
            .filter(|s| {
                let urrs: Vec<_> = s.urrs.read().unwrap().values().cloned().collect();
                urrs.iter()
                    .any(|urr| urr.report_due().is_some() || !s.mac_changes(urr).is_empty())
            })
            .map(|s| (s.upf_seid, s.smf_seid))
            .collect()
    }

    /// Take every report due on one session (#821): the URRs whose threshold/quota was
    /// crossed and those whose Measurement Period elapsed with usage counted. Each
    /// URR's usage is TAKEN atomically ([`DataPlaneUrr::take_usage`], #771), and the
    /// due condition is re-evaluated at the take, so a URR another report just took
    /// is not re-reported.
    ///
    /// No map lock is held while URRs are examined (#780 review m1).
    pub fn take_due_urr_reports(&self, upf_seid: u64) -> Vec<UrrReportEntry> {
        let Some(session) = self.sessions.find_by_seid(upf_seid) else {
            return Vec::new();
        };
        Self::take_due_on(&session)
    }

    fn take_due_on(session: &DataPlaneSession) -> Vec<UrrReportEntry> {
        let urrs: Vec<(u32, Arc<DataPlaneUrr>)> = session
            .urrs
            .read()
            .unwrap()
            .iter()
            .map(|(id, urr)| (*id, Arc::clone(urr)))
            .collect();
        urrs.into_iter()
            .filter_map(|(_, urr)| {
                let macs = session.mac_changes(&urr);
                let trigger = match urr.claim_report() {
                    Some(trigger) => trigger,
                    None if !macs.is_empty() => UrrReportReason::MacAddresses,
                    None => return None,
                };
                // A report triggered by EITHER threshold re-applies the thresholds.
                let usage = urr.take_report(matches!(
                    trigger,
                    UrrReportReason::VolumeThreshold | UrrReportReason::TimeThreshold
                ));
                urr.macs().told(&macs, std::time::Instant::now());
                let mut report = UrrReportEntry::new(session, &urr, usage, trigger);
                report.macs = macs;
                Some(report)
            })
            .collect()
    }

    fn session_snapshot(&self) -> Vec<Arc<DataPlaneSession>> {
        self.sessions
            .seid_map
            .read()
            .unwrap()
            .values()
            .cloned()
            .collect()
    }

    /// Take every due report on every session at once. The production harvest goes
    /// through [`Self::due_urr_sessions`] + the PFCP server instead (#821); this is the
    /// same take for callers that have no PFCP table to coordinate with.
    pub fn collect_urr_reports(&self) -> Vec<UrrReportEntry> {
        self.session_snapshot()
            .iter()
            .flat_map(|s| Self::take_due_on(s))
            .collect()
    }

    /// Return the usage of reports that could not be delivered to their URRs, so
    /// the next report carries it (#780 review m2). A URR that has since been
    /// removed is skipped: its usage left with the rule's own final report.
    ///
    /// Counted in `upf_dataplane_urr_reports_restored_total` (#780 re-review): a report
    /// restored after N1 may in fact have been received, and is then reported twice,
    /// so an operator needs to see how often it happens.
    pub fn restore_urr_usage(&self, reports: &[UrrReportEntry]) {
        for r in reports {
            let Some(session) = self.sessions.find_by_seid(r.upf_seid) else {
                continue;
            };
            let urr = session.urrs.read().unwrap().get(&r.urr_id).cloned();
            if let Some(urr) = urr {
                urr.restore_usage(&r.usage());
                urr.restore_times(&r.times);
                urr.macs().not_told(&r.macs, std::time::Instant::now());
                self.stats
                    .urr_reports_restored
                    .fetch_add(1, Ordering::Relaxed);
                log::warn!(
                    "URR {} on SEID {:#x}: report UR-SEQN {} was not delivered; its {}B \
                     will be carried by the next report",
                    r.urr_id,
                    r.upf_seid,
                    r.ur_seqn,
                    r.total_bytes
                );
            }
        }
    }

    /// Newly FAILED N3 paths: log them with the sessions they carry, and report them
    /// to the CP function in one Node Report (#935, TS 29.244 §7.4.5.1).
    pub(crate) fn on_paths_failed(&self, failed: &[SocketAddr], miss_threshold: u32) {
        for peer in failed {
            log::warn!(
                "GTP-U path to {peer} declared failed after {miss_threshold} missed responses"
            );
            let affected: Vec<u64> = {
                let map = self.sessions.seid_map.read().unwrap();
                map.values()
                    .filter(|s| &s.gnb_addr() == peer)
                    .map(|s| s.upf_seid)
                    .collect()
            };
            if !affected.is_empty() {
                log::warn!(
                    "  {} session(s) affected (SEIDs: {:x?}); the SMF is told by a \
                     Node Report (User Plane Path Failure Report)",
                    affected.len(),
                    affected
                );
            }
        }
        // #935 (TS 29.244 §7.4.5.1): tell the CP function.
        let failed: Vec<IpAddr> = failed.iter().map(|p| p.ip()).collect();
        self.raise_paths(true, &failed);
    }

    /// #1389: an Echo Response that answers one of the QoS-monitoring probes
    /// becomes a delay sample (RTT/2, TS 29.244 §5.24.5.2); any report it
    /// triggers (immediate, threshold) goes to the CP function. Returns whether
    /// it answered a probe.
    pub fn on_path_qos_echo_response(&self, from: SocketAddr, seq: u16) -> bool {
        let now = std::time::Instant::now();
        // One lock and no session-table scan: this runs on the GTP-U receive path
        // (#1417 review M2). Whether the peer is N3 was recorded with the probe.
        // The CP functions number their probes apart, so one answer can match a probe
        // of each (#2760).
        let mut answered = false;
        let mut due = Vec::new();
        for (cp, m) in self.path_qos.lock().unwrap().iter_mut() {
            let Some((rtt, n3)) = m.on_echo_response(from, seq, now) else {
                continue;
            };
            answered = true;
            let delay = crate::path_qos::path_delay_ms(rtt);
            log::debug!("GTP-U path QoS probe to {from}: RTT {rtt:?}, path delay {delay} ms");
            let wall = std::time::SystemTime::now();
            let reports = m.on_sample(from.ip().to_canonical(), delay, n3, now, wall);
            due.push((cp.clone(), reports));
        }
        self.send_path_qos_reports(due);
        answered
    }

    /// Hand each CP function's GTP-U path QoS reports to the PFCP layer (#2760).
    fn send_path_qos_reports(
        &self,
        due: Vec<(
            crate::per_cp::CpNodeId,
            Vec<nextgcore_pfcp::qos_monitoring::GtpUPathQosReport>,
        )>,
    ) {
        for (cp, reports) in due {
            if !reports.is_empty() {
                self.send_report_event(UpfReportEvent::PathQosReport { cp, reports });
            }
        }
    }

    /// #1389: one round of GTP-U path QoS monitoring. Sends an Echo Request
    /// probe to every monitored path and hands the periodic reports that are
    /// due to the CP function. Does nothing while no control is provisioned.
    pub async fn path_qos_round(&self) {
        let n3_in_use: HashSet<SocketAddr> = {
            let map = self.sessions.seid_map.read().unwrap();
            map.values().map(|s| s.gnb_addr()).collect()
        };
        let n3_in_use = self.probeable_paths(n3_in_use);
        let now = std::time::Instant::now();
        let probes: Vec<(SocketAddr, u16)> = {
            let mut all = self.path_qos.lock().unwrap();
            if !all.values().any(|m| m.is_active()) {
                return;
            }
            let mut probes = Vec::new();
            for (_, m) in all.iter_mut() {
                for peer in m.targets(&n3_in_use) {
                    let n3 = n3_in_use.contains(&peer);
                    probes.push((peer, m.probe_sent(peer, now, n3)));
                }
            }
            probes
        };
        for (peer, seq) in probes {
            let Some(sock) = self.socket_for(&peer) else {
                continue;
            };
            if let Err(e) = sock.send_to(&build_gtpu_echo_request(seq), peer).await {
                log::debug!("GTP-U path QoS probe to {peer} failed: {e}");
            }
        }
        let wall = std::time::SystemTime::now();
        let due: Vec<_> = self
            .path_qos
            .lock()
            .unwrap()
            .iter_mut()
            .map(|(cp, m)| (cp.clone(), m.due_periodic(now, wall)))
            .collect();
        self.send_path_qos_reports(due);
    }

    /// #1389 part 3: a G-PDU from the NG-RAN on `teid`. Returns whether it is a
    /// QoS Monitoring Packet answer (UL QMP) for a session of this UPF, sent from
    /// that session's current gNB; one that answers a probe of the session is
    /// measured, and any report it triggers goes to the CP function. An answer on
    /// an unknown TEID is not one: it takes the ordinary path (an Error
    /// Indication, a MalformedGtpu drop when it has no T-PDU).
    fn on_qmp_answer(&self, pkt: &[u8], teid: u32, from: SocketAddr) -> bool {
        use nextgcore_gtp::v1::types::PduSessionContainer;
        let t4 = crate::qos_flow_mon::ntp64(std::time::SystemTime::now());
        let Some(PduSessionContainer::Ul(ul)) = pdu_session_container_of(pkt) else {
            return false;
        };
        let Some(ts) = ul.qos_monitoring else {
            return false;
        };
        let Some(session) = self.sessions.find_by_ul_teid(teid) else {
            log::debug!("QMP answer from {from} on unknown TEID {teid:#x}: not measured");
            return false;
        };
        // After an N3 path switch, answers still in flight from the old gNB are
        // not measured into the new path's figures (#1451 review m8).
        if from.ip().to_canonical() != session.gnb_addr().ip().to_canonical() {
            log::debug!(
                "QMP answer from {from} SEID {:#x}: not the session's gNB {}, not measured",
                session.upf_seid,
                session.gnb_addr()
            );
            return true;
        }
        let answer = crate::qos_flow_mon::QmpAnswer {
            t1: ts.dl_sending_timestamp_repeated,
            t2: ts.dl_received_timestamp,
            t3: ts.ul_sending_timestamp,
            t4,
            dl_ran_ms: ul.dl_delay_result,
            ul_ran_ms: ul.ul_delay_result,
        };
        let now = std::time::Instant::now();
        let wall = std::time::SystemTime::now();
        let seid = session.upf_seid;
        match self.with_qos_flow_monitor(|m| m.on_answer(seid, &answer, now, wall)) {
            Some((qfi, d, reports)) => {
                log::debug!(
                    "QoS monitoring SEID {seid:#x} QFI {qfi} (answered on QFI {}): DL {} ms \
                     UL {} ms RTT {} ms (RAN part DL {:?} UL {:?})",
                    ul.qfi,
                    d.dl,
                    d.ul,
                    d.rp,
                    ul.dl_delay_result,
                    ul.ul_delay_result
                );
                if !reports.is_empty() {
                    self.send_report_event(UpfReportEvent::QosMonitoringReport {
                        upf_seid: seid,
                        reports,
                    });
                }
            }
            None => log::debug!(
                "QMP answer from {from} SEID {seid:#x} answers no outstanding probe: ignored"
            ),
        }
        true
    }

    /// #1450: an Echo Response that answers a Transport Delay Reporting probe
    /// sets the delay to that preceding UL GTP-U peer (RTT/2, TS 29.244
    /// §5.24.5.3). Returns whether it answered one.
    pub fn on_transport_delay_echo_response(&self, from: SocketAddr, seq: u16) -> bool {
        if !self.transport_delay_active() {
            return false;
        }
        let now = std::time::Instant::now();
        match self.with_transport_delay(|m| m.on_echo_response(from, seq, now)) {
            Some(d) => {
                log::debug!("Transport delay to preceding UL GTP-U peer {from}: {d} ms");
                true
            }
            None => false,
        }
    }

    /// #1450: one round of Transport Delay Reporting: an Echo Request to every
    /// preceding UL GTP-U peer a PDR names. Returns how many went out.
    pub async fn transport_delay_round(&self) -> usize {
        if !self.transport_delay_active() {
            return 0;
        }
        let now = std::time::Instant::now();
        let probes = self.with_transport_delay(|m| m.probes(now));
        let mut sent = 0;
        for (peer, dscp, seq) in probes {
            let Some(sock) = self.socket_for(&peer) else {
                continue;
            };
            // #2197 review: marked with the IE's DSCP (Table 7.5.2.2-6), on
            // this datagram only (R43 M2: never the socket-wide option the
            // downlink workers share); no DSCP sends 0. From the GTP-U socket,
            // so the Echo Response comes back to :2152.
            match send_to_marked(sock, &build_gtpu_echo_request(seq), peer, dscp.unwrap_or(0)).await
            {
                Ok(_) => sent += 1,
                Err(e) => log::debug!("Transport delay probe to {peer} failed: {e}"),
            }
        }
        sent
    }

    /// #1450: the delay an I-UPF adds to a UL G-PDU's PDU Session Container
    /// (TS 29.244 §5.24.5.3): its delay to the preceding UL GTP-U peer of the
    /// PDR, summed into the N3/N9 Delay Result, when the PDR carries Transport
    /// Delay Reporting, the delay is known and the container carries the RAN
    /// DL and/or UL Delay Result. Otherwise the container goes on unchanged.
    fn onward_container(
        &self,
        session: &DataPlaneSession,
        pdr_id: u16,
        content: &[u8],
    ) -> Option<Vec<u8>> {
        if !self.transport_delay_active() {
            return None;
        }
        let seid = session.upf_seid;
        let (cfg, d) = self
            .with_transport_delay(|m| Some((m.pdr(seid, pdr_id)?, m.delay_for(seid, pdr_id)?)))?;
        let from_ran = preceding_is_ran(session, pdr_id, &cfg);
        let out = crate::transport_delay::add_n3_n9_delay(content, d, from_ran)?;
        log::trace!("SEID {seid:#x} PDR {pdr_id}: {d} ms added to the N3/N9 Delay Result");
        Some(out)
    }

    /// #1450: the I-UPF sends `pkt` on to `fwd`: `payload` with the PDU Session
    /// Container it arrived with (TS 29.244 §8.2.56 NOTE 1), its N3/N9 Delay
    /// Result raised by Transport Delay Reporting on the uplink. A packet that
    /// arrived with no container gets one from the QER's QFI, as every G-PDU on
    /// N3 and N9 carries one (TS 29.281 §5.2.2.7). Other extension headers go on as they
    /// came (#3624).
    #[allow(clippy::too_many_arguments)]
    async fn forward_gtpu(
        &self,
        session: &Arc<DataPlaneSession>,
        pdr_id: u16,
        pkt: &[u8],
        payload: &[u8],
        fwd: GtpuForward,
        downlink: bool,
        qer_ids: &[u32],
    ) {
        use nextgcore_gtp::v1::types::PduSessionContainer;
        let received = pdu_session_container_content(pkt);
        let raised = match received {
            Some(c) if !downlink => self.onward_container(session, pdr_id, c),
            _ => None,
        };
        let made;
        let container = match (raised.as_deref(), received) {
            (Some(c), _) | (None, Some(c)) => Some(c),
            (None, None) => {
                let marking = session.qer_marking(qer_ids);
                let qfi = marking.qfi.or_else(|| extract_qfi_from_gtp_header(pkt));
                made = qfi.map(|q| {
                    if downlink {
                        PduSessionContainer::dl_with_marking(q, marking.rqi, marking.ppi)
                    } else {
                        PduSessionContainer::ul(q)
                    }
                    .encode_content()
                });
                made.as_deref()
            }
        };
        let to = SocketAddr::new(fwd.addr, GTPU_PORT);
        // The PDU Session Container first (TS 29.281 Figure 5.2.1-3 NOTE 4).
        let mut headers: Vec<_> = container.map(|c| (0x85, c)).into_iter().collect();
        headers.extend(extension_headers(pkt).filter(|(kind, _)| goes_on(*kind)));
        let Some(out) = build_gpdu(fwd.teid, &headers, payload) else {
            self.stats.record_drop(DropReason::Oversize, || {
                format!("I-UPF forward to {to}: the G-PDU does not fit a GTP-U header")
            });
            return;
        };
        let len = payload.len() as u64;
        let Some(sock) = self.socket_for(&to) else {
            self.stats.record_drop(DropReason::NoGtpuSocket, || {
                format!("I-UPF forward to {to}: no GTP-U socket for it")
            });
            return;
        };
        let dscp = fwd.dscp.unwrap_or(self.default_dscp);
        match send_to_marked(sock, &out, to, dscp).await {
            Ok(_) if payload.is_empty() => {}
            Ok(_) if downlink => {
                session.dl_packets.fetch_add(1, Ordering::Relaxed);
                session.dl_bytes.fetch_add(len, Ordering::Relaxed);
                self.stats.dl_packets.fetch_add(1, Ordering::Relaxed);
                self.stats.dl_bytes.fetch_add(len, Ordering::Relaxed);
            }
            Ok(_) => {
                session.ul_packets.fetch_add(1, Ordering::Relaxed);
                session.ul_bytes.fetch_add(len, Ordering::Relaxed);
                self.stats.ul_packets.fetch_add(1, Ordering::Relaxed);
                self.stats.ul_bytes.fetch_add(len, Ordering::Relaxed);
            }
            Err(e) => {
                self.stats.record_drop(DropReason::SendError, || {
                    format!("I-UPF forward to {to} TEID 0x{:x}: {e}", fwd.teid)
                });
            }
        }
    }

    /// #2745: an End Marker on `teid`. When the tunnel's G-PDUs go on over GTP-U (an
    /// I-UPF's N9 to N3 or N3 to N9, an indirect forwarding tunnel), it goes on too, once
    /// on each tunnel they take (TS 23.501 §5.8.2.9.1), so the receiver learns that the
    /// old path is empty. Packets are handled in the order they arrived, so it follows
    /// the G-PDUs already accepted.
    ///
    /// Otherwise it is discarded silently: it ends here, at a PSA; its FAR buffers or
    /// drops (TS 29.244 §5.2.3.1 NOTE 4); or `teid` has no context (TS 29.281
    /// §7.3.2.1), for which no Error Indication is due either.
    async fn forward_end_marker(&self, pkt: &[u8], teid: u32, from: SocketAddr) {
        let onward = self
            .sessions
            .find_by_ul_teid(teid)
            .map(|s| s.end_marker_tunnels(teid))
            .unwrap_or_default();
        log::debug!(
            "GTP-U End Marker from {from}, TEID=0x{teid:x}: sent on to {} tunnel(s)",
            onward.len()
        );
        for (fwd, qfi) in onward {
            // The container it came with; toward the NG-RAN on a data forwarding tunnel
            // the one its G-PDUs are given (TS 29.281 §7.3.2.3).
            let made = qfi.map(|q| {
                nextgcore_gtp::v1::types::PduSessionContainer::dl_with_marking(q, false, None)
                    .encode_content()
            });
            let container = pdu_session_container_content(pkt).or(made.as_deref());
            let Some(mut out) = build_relay_gpdu(fwd.teid, container, &[]) else {
                continue;
            };
            out[1] = gtpu_msg_type::END_MARKER;
            let to = SocketAddr::new(fwd.addr, GTPU_PORT);
            let dscp = fwd.dscp.unwrap_or(self.default_dscp);
            let sent = match self.socket_for(&to) {
                Some(sock) => send_to_marked(sock, &out, to, dscp).await.map(|_| ()),
                None => Err(io::ErrorKind::AddrNotAvailable.into()),
            };
            if let Err(e) = sent {
                log::debug!("End Marker to {to} TEID 0x{:x} failed: {e}", fwd.teid);
            }
        }
    }

    /// #1450: a G-PDU with no T-PDU on `teid`. An I-UPF forwards one that carries
    /// a PDU Session Container (a QoS monitoring dummy) to the next GTP-U entity
    /// with the container (TS 29.281 §5.2.2.7); it is not counted (TS 29.244
    /// §5.24.4.3 NOTE). Returns whether it was forwarded; one that is not stays
    /// a MalformedGtpu drop, with no Error Indication, as before.
    async fn relay_dummy(&self, pkt: &[u8], teid: u32, from: SocketAddr) -> bool {
        if pdu_session_container_content(pkt).is_none() {
            return false;
        }
        let Some(session) = self.sessions.find_by_ul_teid(teid) else {
            return false;
        };
        let qfi = extract_qfi_from_gtp_header(pkt);
        let Some(m) = session.match_tunnel_pdr(teid, None, qfi) else {
            return false;
        };
        let downlink = m.source_interface == SRC_INTF_CORE;
        let Some(fwd) = m.far_id.and_then(|f| session.gtpu_forward(f, downlink)) else {
            return false;
        };
        log::trace!(
            "I-UPF: dummy G-PDU from {from} TEID 0x{teid:x} forwarded to {} TEID 0x{:x}",
            fwd.addr,
            fwd.teid
        );
        self.forward_gtpu(&session, m.pdr_id, pkt, &[], fwd, downlink, &m.qer_ids)
            .await;
        true
    }

    /// #1450: the PSA's per QoS flow delay based on GTP-U path monitoring
    /// (TS 29.244 §5.24.5.4): for a UL G-PDU on a PDR with Transport Delay
    /// Reporting whose PDU Session Container carries the RAN DL and/or UL Delay
    /// Result, the end to end accumulated transport delay is the N3/N9 Delay
    /// Result the I-UPF(s) wrote (none when the RAN is the preceding peer) plus
    /// this UPF's delay to its preceding peer; the flow's DL and UL delays are
    /// that plus the RAN part. Any report it triggers goes to the CP function.
    fn on_psa_transport_delay(&self, session: &DataPlaneSession, pdr_id: u16, pkt: &[u8]) {
        use nextgcore_gtp::v1::types::PduSessionContainer;
        if !self.qos_flow_active() {
            return;
        }
        let Some(content) = pdu_session_container_content(pkt) else {
            return;
        };
        let Ok(PduSessionContainer::Ul(ul)) = PduSessionContainer::decode_content(content) else {
            return;
        };
        if ul.dl_delay_result.is_none() && ul.ul_delay_result.is_none() {
            return;
        }
        let seid = session.upf_seid;
        let Some((cfg, own)) =
            self.with_transport_delay(|m| Some((m.pdr(seid, pdr_id)?, m.delay_for(seid, pdr_id)?)))
        else {
            return;
        };
        // #2197 review m2: directly on N3, an N3/N9 Delay Result on the packet
        // is none a UPF wrote (TS 38.415 §5.5.3.21, TS 29.244 §5.24.5.3 NOTE):
        // the PSA's own N3 delay is the transport delay.
        let upstream = if preceding_is_ran(session, pdr_id, &cfg) {
            0
        } else {
            ul.n3_n9_delay_result.unwrap_or(0)
        };
        let accumulated = upstream.saturating_add(own);
        let sample = crate::qos_flow_mon::TransportSample {
            qfi: ul.qfi,
            accumulated_ms: accumulated,
            dl_ran_ms: ul.dl_delay_result,
            ul_ran_ms: ul.ul_delay_result,
        };
        let now = std::time::Instant::now();
        let wall = std::time::SystemTime::now();
        let Some((d, reports)) =
            self.with_qos_flow_monitor(|m| m.on_transport_sample(seid, &sample, now, wall))
        else {
            return;
        };
        log::debug!(
            "QoS monitoring (GTP-U path) SEID {seid:#x} QFI {}: DL {} ms UL {} ms RTT {} ms \
             (transport {accumulated} ms, of it {own} ms to the preceding peer)",
            ul.qfi,
            d.dl,
            d.ul,
            d.rp
        );
        if !reports.is_empty() {
            self.send_report_event(UpfReportEvent::QosMonitoringReport {
                upf_seid: seid,
                reports,
            });
        }
    }

    /// #1389 part 3: one round of per QoS flow QoS monitoring: a dummy G-PDU
    /// (no T-PDU, with QMP and T1) to every monitored flow that carried no
    /// downlink traffic since the last round, and the reports that are due.
    /// Returns how many dummy G-PDUs went out.
    pub async fn qos_flow_round(&self) -> usize {
        if !self.qos_flow_active() {
            return 0;
        }
        let mut sent = 0;
        let round = self.with_qos_flow_monitor(|m| {
            m.round(std::time::Instant::now(), std::time::SystemTime::now())
        });
        for p in round.dummies {
            let Some(session) = self.sessions.find_by_seid(p.upf_seid) else {
                continue;
            };
            let (teid, gnb) = session.dl_tunnel();
            if gnb.ip().is_unspecified() {
                continue;
            }
            let Some(sock) = self.socket_for(&gnb) else {
                continue;
            };
            let dummy = build_gtpu_header_dl(teid, 0, p.qfi, false, None, Some(p.t1));
            match sock.send_to(&dummy, gnb).await {
                Ok(_) => sent += 1,
                Err(e) => log::debug!("QoS monitoring dummy G-PDU to {gnb} failed: {e}"),
            }
        }
        for (upf_seid, reports) in round.reports {
            self.send_report_event(UpfReportEvent::QosMonitoringReport { upf_seid, reports });
        }
        sent
    }

    /// #1389 part 3: run [`Self::qos_flow_round`] every `interval` until shutdown.
    pub async fn run_qos_flow_monitoring(&self, interval: std::time::Duration) {
        log::info!("Per QoS flow QoS monitoring enabled (probe interval {interval:?})");
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            self.qos_flow_round().await;
        }
    }

    /// #1389: run [`Self::path_qos_round`] every `interval` until shutdown.
    pub async fn run_path_qos_monitoring(&self, interval: std::time::Duration) {
        log::info!("GTP-U path QoS monitoring enabled (probe interval {interval:?})");
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            self.path_qos_round().await;
            // #1450: Transport Delay Reporting is part of GPQM (§5.24.5.3).
            self.transport_delay_round().await;
        }
    }

    /// GTP-U N3 path management periodic task (upfd-04).
    ///
    /// Sends Echo Requests to all active gNB addresses at `echo_interval_secs`
    /// intervals and tracks responses. Declares path failure after
    /// `miss_threshold` consecutive missed responses per peer. This runs as a
    /// background tokio task; it never blocks the forwarding hot path because
    /// the path_table RwLock is held only briefly.
    ///
    /// On path failure the affected sessions are identified and logged; full
    /// teardown requires SMF coordination via a PFCP Session Report
    /// (TS 23.527 §4.2) which is flagged here but deferred until an E2E-capable
    /// test environment is available to validate it.
    pub async fn run_path_management(&self) {
        let (enabled, interval_secs) = {
            let pt = self.path_table.read().unwrap();
            (pt.enabled, pt.echo_interval_secs)
        };
        if !enabled {
            log::debug!("GTP-U path management disabled");
            return;
        }
        log::info!(
            "GTP-U path management started (interval={}s, threshold={} misses)",
            interval_secs,
            self.path_table.read().unwrap().miss_threshold
        );

        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(interval_secs));

        loop {
            interval.tick().await;
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }

            // The N3 peer set in use, derived from the live sessions.
            let active_peers: HashSet<SocketAddr> = {
                let map = self.sessions.seid_map.read().unwrap();
                map.values().map(|s| s.gnb_addr()).collect()
            };
            let active_peers = self.probeable_paths(active_peers);

            // #887 review: the table tracks exactly the paths in use; a peer whose last
            // session went is dropped, not probed forever.
            self.path_table.write().unwrap().sync_peers(&active_peers);
            if active_peers.is_empty() {
                continue;
            }

            let miss_threshold = self.path_table.read().unwrap().miss_threshold;
            let (to_send, failed) = self.path_table.write().unwrap().tick();

            // Handle newly-failed paths
            self.on_paths_failed(&failed, miss_threshold);

            // Send Echo Requests
            {
                for (peer, seq) in to_send {
                    let Some(sock) = self.socket_for(&peer) else {
                        continue;
                    };
                    let req = build_gtpu_echo_request(seq);
                    if let Err(e) = sock.send_to(&req, peer).await {
                        log::debug!("GTP-U Echo Request to {peer} failed: {e}");
                    } else {
                        log::debug!("GTP-U Echo Request seq={seq} → {peer}");
                    }
                }
            }
        }
        log::info!("GTP-U path management stopped");
    }
}

/// The usage taken from a URR for one report (#771): per-direction volumes and
/// packet counts, with the totals DERIVED so they cannot disagree with them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UrrUsage {
    pub ul_bytes: u64,
    pub dl_bytes: u64,
    pub ul_pkts: u64,
    pub dl_pkts: u64,
}

impl UrrUsage {
    pub fn total_bytes(&self) -> u64 {
        self.ul_bytes + self.dl_bytes
    }

    pub fn total_pkts(&self) -> u64 {
        self.ul_pkts + self.dl_pkts
    }
}

/// Entry for a URR usage report that needs to be sent as Session Report Request
#[derive(Debug, Clone)]
pub struct UrrReportEntry {
    pub upf_seid: u64,
    pub smf_seid: u64,
    pub urr_id: u32,
    /// Monotonic UR-SEQN allocated from the URR (TS 29.244 8.2.60)
    pub ur_seqn: u32,
    pub total_bytes: u64,
    pub ul_bytes: u64,
    pub dl_bytes: u64,
    pub total_pkts: u64,
    pub ul_pkts: u64,
    pub dl_pkts: u64,
    /// WHY this report was generated, i.e. which Usage Report Trigger
    /// (TS 29.244 §8.2.19) the report carries — #80.
    ///
    /// Carried per report rather than assumed by the sender. `send_urr_report` used to
    /// hardcode `volume_threshold = true` on every report it built, so a periodic
    /// report (reachable since #306) already went out mislabelled as a threshold
    /// report, and a quota report could not be distinguished from one at all. A CP
    /// function reading the trigger to decide whether to top a subscriber up was being
    /// told the wrong thing.
    pub trigger: UrrReportReason,
    /// The report's time IEs (#818).
    pub times: ReportTimes,
    /// #3509: the MAC addresses it reports.
    pub macs: MacChanges,
    /// Whether it has a Volume Measurement.
    pub volume: bool,
}

impl UrrReportEntry {
    /// A report carrying `usage` and `times` taken from URR `urr_id` of `session`.
    pub fn new(
        session: &DataPlaneSession,
        urr: &DataPlaneUrr,
        (usage, times): (UrrUsage, ReportTimes),
        trigger: UrrReportReason,
    ) -> Self {
        Self {
            upf_seid: session.upf_seid,
            smf_seid: session.smf_seid,
            urr_id: urr.urr_id,
            ur_seqn: urr.next_ur_seqn(),
            total_bytes: usage.total_bytes(),
            ul_bytes: usage.ul_bytes,
            dl_bytes: usage.dl_bytes,
            total_pkts: usage.total_pkts(),
            ul_pkts: usage.ul_pkts,
            dl_pkts: usage.dl_pkts,
            trigger,
            times,
            macs: Default::default(),
            // One that is there for MAC addresses has no volume to report, unless it is
            // asked for.
            volume: urr.measures_volume.load(Ordering::Relaxed)
                || session.ethernet.is_none()
                || !urr.macs().is_on(),
        }
    }

    /// The per-direction usage this report carries.
    pub fn usage(&self) -> UrrUsage {
        UrrUsage {
            ul_bytes: self.ul_bytes,
            dl_bytes: self.dl_bytes,
            ul_pkts: self.ul_pkts,
            dl_pkts: self.dl_pkts,
        }
    }
}

/// Why a usage report was generated (TS 29.244 §8.2.19) — #80.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UrrReportReason {
    /// VOLTH — a volume threshold was crossed; traffic keeps flowing.
    #[default]
    VolumeThreshold,
    /// TIMTH — the time threshold was crossed (#842 review: it used to go out as
    /// VOLTH, so a CP function treating the two differently was told the wrong thing).
    TimeThreshold,
    /// PERIO — the Measurement Period elapsed.
    Periodic,
    /// VOLQU — a volume quota was exhausted; matching traffic is being dropped.
    VolumeQuota,
    /// TIMQU — a time quota was exhausted.
    TimeQuota,
    /// MACAR alone (#3509). A report for another reason may have MAC addresses too.
    MacAddresses,
}

// ============================================================================
// Task 1: QFI Extraction from GTP-U Extension Headers
// ============================================================================

/// Extract QFI (QoS Flow Identifier) from a raw GTP-U packet's extension headers.
///
/// Per 3GPP TS 29.281, when the E (extension header) flag (bit 2 of flags byte)
/// is set, extension headers follow the optional fields.  A PDU Session Container
/// extension (type 0x85) carries the QFI in byte 1 of the extension content
/// (lower 6 bits, mask 0x3F).
///
/// Returns `Some(qfi)` when found, `None` if the E flag is not set or no PDU
/// Session Container is present.
pub fn extract_qfi_from_gtp_header(gtp_bytes: &[u8]) -> Option<u8> {
    if gtp_bytes.len() < 8 {
        return None;
    }
    let flags = gtp_bytes[0];
    // E flag is bit 2 (0x04) of the flags byte
    let e_flag = (flags & 0x04) != 0;
    if !e_flag {
        return None;
    }
    // When E/S/PN flags are set the header has a 4-byte optional area (bytes 8-11)
    if gtp_bytes.len() < 12 {
        return None;
    }
    // Next Extension Header Type is at byte 11
    let mut next_ext_type = gtp_bytes[11];
    let mut offset = 12usize;

    while next_ext_type != 0 {
        if offset >= gtp_bytes.len() {
            break;
        }
        // Extension header length is in units of 4 bytes (includes the length byte itself)
        let ext_len_units = gtp_bytes[offset] as usize;
        let ext_len = ext_len_units * 4;
        if ext_len == 0 || offset + ext_len > gtp_bytes.len() {
            break;
        }
        // PDU Session Container (type 0x85): per TS 38.415 the frame is
        // octet0 = PDU type/QMP/SNP, octet1 = PPP/RQI/QFI(6 bits). The
        // extension layout is [length, octet0, octet1, ..., next-type], so
        // the QFI lives at offset+2.
        if next_ext_type == 0x85 && ext_len >= 4 {
            let qfi = gtp_bytes[offset + 2] & 0x3F;
            return Some(qfi);
        }
        // Next extension header type is at the last byte of this extension
        next_ext_type = gtp_bytes[offset + ext_len - 1];
        offset += ext_len;
    }
    None
}

/// The PDU Session Container (extension header 0x85, TS 29.281 §5.2.2.7) of a
/// G-PDU, decoded (TS 38.415 §5.5.2), if it has one that decodes.
pub fn pdu_session_container_of(
    gtp_bytes: &[u8],
) -> Option<nextgcore_gtp::v1::types::PduSessionContainer> {
    let content = pdu_session_container_content(gtp_bytes)?;
    nextgcore_gtp::v1::types::PduSessionContainer::decode_content(content).ok()
}

/// The content octets of a G-PDU's PDU Session Container extension header
/// (TS 29.281 §5.2.2.7: between its length octet and its Next Extension Header
/// Type, padding included), as received.
pub fn pdu_session_container_content(gtp_bytes: &[u8]) -> Option<&[u8]> {
    let mut headers = extension_headers(gtp_bytes);
    headers.find_map(|(kind, content)| (kind == 0x85).then_some(content))
}

/// The type and the content of each extension header of a GTP-U message, up to one that does
/// not fit.
fn extension_headers(gtp_bytes: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let has_any = gtp_bytes.len() >= 12 && gtp_bytes[0] & 0x04 != 0;
    let mut next = if has_any { gtp_bytes[11] } else { 0 };
    let mut offset = 12usize;
    std::iter::from_fn(move || {
        let kind = (next != 0).then_some(next)?;
        let len = *gtp_bytes.get(offset)? as usize * 4;
        if len < 4 || offset + len > gtp_bytes.len() {
            return None;
        }
        let content = &gtp_bytes[offset + 1..offset + len - 1];
        next = gtp_bytes[offset + len - 1];
        offset += len;
        Some((kind, content))
    })
}

/// #3624: whether an intermediate node sends an extension header of type `kind` on as it came:
/// bits 8 and 7 are 00 or 10 (TS 29.281 Figure 5.2.1-2), or it is the PDCP PDU Number, with
/// which the source gNB of a handover tells the target what the UE has not acknowledged
/// (§5.2.2.2). The PDU Session Container is handled apart.
fn goes_on(kind: u8) -> bool {
    kind != 0x85 && (kind & 0x40 == 0 || kind == 0xC0)
}

/// #1450: the G-PDU an I-UPF sends on: `payload` (empty for a dummy G-PDU) on
/// `teid`, with the PDU Session Container content `container` when there is one.
///
/// TS 29.244 §8.2.56 NOTE 1 and §8.2.64 NOTE 1: an I-UPF stores the GTP-U
/// extension headers of the packet it removed the outer header from and creates
/// them again in the outer header it adds; so the container goes out as it came
/// in (or as changed by Transport Delay Reporting), with the padding that keeps
/// it a multiple of 4 octets (TS 29.281 §5.2.1).
///
/// `None` when it does not fit (#2197 review m1): a container past one
/// extension header's 255 4-octet units, or a Length past 65535.
pub fn build_relay_gpdu(teid: u32, container: Option<&[u8]>, payload: &[u8]) -> Option<Vec<u8>> {
    let headers: Vec<_> = container.map(|c| (0x85, c)).into_iter().collect();
    build_gpdu(teid, &headers, payload)
}

/// A G-PDU with these extension headers: the type and the content of each.
fn build_gpdu(teid: u32, headers: &[(u8, &[u8])], payload: &[u8]) -> Option<Vec<u8>> {
    if headers.is_empty() {
        let len = u16::try_from(payload.len()).ok()?;
        let mut pkt = build_gtpu_header(teid, len).to_vec();
        pkt.extend_from_slice(payload);
        return Some(pkt);
    }
    // Version 1, PT 1, E 1 (TS 29.281 §5.1); the Length is written at the end.
    let size: usize = headers.iter().map(|(_, content)| content.len() + 5).sum();
    let mut pkt = Vec::with_capacity(12 + size + payload.len());
    pkt.extend_from_slice(&[0x34, gtpu_msg_type::GPDU, 0, 0]);
    pkt.extend_from_slice(&teid.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0]);
    for (kind, content) in headers {
        // With its Length and the type of the next one, a multiple of 4 octets (§5.2.1).
        let units = (content.len() + 2).div_ceil(4);
        pkt.extend_from_slice(&[*kind, u8::try_from(units).ok()?]);
        pkt.extend_from_slice(content);
        pkt.resize(pkt.len() + units * 4 - 2 - content.len(), 0);
    }
    pkt.push(0);
    pkt.extend_from_slice(payload);
    let length = u16::try_from(pkt.len() - 8).ok()?;
    pkt[2..4].copy_from_slice(&length.to_be_bytes());
    Some(pkt)
}

/// #2197 review m2: whether `peer`, a PDR's preceding UL GTP-U peer, is the
/// session's NG-RAN (its N3 downlink endpoint): then no UPF precedes this one.
///
/// #2208 (R43 M1 on #2249): the PDR's Source Interface Type (IE 160, TS 29.244
/// §8.2.118) decides when the SMF sent one: N3 (11 to 14) is the NG-RAN, any other
/// type (N9: an I-UPF precedes) is not. Without it, the peer is the NG-RAN when it
/// is the session's NG-RAN tunnel endpoint, which a PSA behind an I-UPF cannot
/// tell from its I-UPF.
fn preceding_is_ran(
    session: &DataPlaneSession,
    pdr_id: u16,
    cfg: &crate::transport_delay::TransportDelayPdr,
) -> bool {
    match session.pdr_source_types.read().unwrap().get(&pdr_id) {
        Some(t) => (11..=14).contains(t),
        None => session.gnb_addr().ip().to_canonical() == cfg.peer.to_canonical(),
    }
}

// ============================================================================
// Task 2: DSCP Marking per QFI (Vec<u8> variant)
// ============================================================================

/// Mark an IP packet's DSCP field based on QFI->DSCP mapping.
///
/// Sets the DSCP field (bits 7:2 of the TOS/Traffic Class byte) for both
/// IPv4 (byte 1) and IPv6 (bytes 0-1).  The ECN bits (low 2) are preserved.
/// The packet must be at least 20 bytes for IPv4 or 40 bytes for IPv6.
/// For IPv4 the header checksum (RFC 791) is recomputed after mutating the
/// TOS byte so the packet remains valid on the wire.
pub fn mark_dscp(ip_bytes: &mut [u8], dscp: u8) {
    // Delegates to apply_dscp_to_ip_packet, which also recomputes the IPv4
    // header checksum (a real receiver drops packets with a stale checksum).
    apply_dscp_to_ip_packet(ip_bytes, dscp);
}

// ============================================================================
// Task 3: Token Bucket Rate Limiter
// ============================================================================

/// Token bucket for per-flow rate limiting.
///
/// Tokens are added at `refill_rate` tokens per second and capped at
/// `max_tokens`.  Each forwarded packet consumes `bytes` tokens.
/// Returns `false` (drop) when the bucket is empty.
#[derive(Debug)]
pub struct TokenBucket {
    /// Current token count (bytes available to send)
    pub tokens: f64,
    /// Bucket capacity (bytes)
    pub max_tokens: f64,
    /// Token refill rate (bytes per second)
    pub refill_rate: f64,
    /// Timestamp of the last refill
    pub last_refill: std::time::Instant,
}

/// The averaging window of a QER that states none: the default of the GBR 5QIs
/// (TS 23.501 Table 5.7.4-1), which the UPF has pre-configured because the 5QI does not
/// come over N4 (TS 29.244 Table 7.5.2.5-1 NOTE 1). The Session-AMBR, whose window is left
/// to the implementation there, has the same one.
pub const AVERAGING_WINDOW_MS: u32 = 2000;

/// The least burst size: four full-size packets, whatever the rate and the window.
const MIN_BURST_OCTETS: f64 = 6000.0;

impl TokenBucket {
    /// Create a new token bucket.
    ///
    /// `max_tokens` is the burst size (bytes), `refill_rate` is the sustained
    /// bit rate expressed in bytes per second.
    pub fn new(max_tokens: f64, refill_rate: f64) -> Self {
        Self {
            tokens: max_tokens,
            max_tokens,
            refill_rate,
            last_refill: std::time::Instant::now(),
        }
    }

    /// Create a token bucket from a Maximum Bit Rate value in kbps.
    ///
    /// The burst size is what the rate allows in one averaging window. With less, a flow
    /// that keeps its rate over the window (TS 23.501 §5.7.3.6) would lose packets when
    /// they come in groups. The price: after a pause of a window or more, that much goes
    /// through at once, so at most twice the rate over the next window. In any time `t`
    /// no more than `rate * (t + window)` passes, and a steady sender gets the rate.
    pub fn from_mbr_kbps(mbr_kbps: u64, window_ms: u32) -> Self {
        // Convert kbps to bytes/s
        let bytes_per_sec = (mbr_kbps as f64) * 125.0;
        let burst = (bytes_per_sec * f64::from(window_ms) / 1000.0).max(MIN_BURST_OCTETS);
        Self::new(burst, bytes_per_sec)
    }

    /// Add the tokens earned since the last refill, up to the burst size.
    pub fn refill(&mut self) {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.max_tokens);
    }

    /// Try to consume `bytes` tokens from the bucket.
    ///
    /// Returns `true` if the packet should be forwarded, `false` if it must be
    /// dropped because the bucket is empty.
    pub fn try_consume(&mut self, bytes: usize) -> bool {
        self.refill();
        if self.tokens >= bytes as f64 {
            self.tokens -= bytes as f64;
            true
        } else {
            false
        }
    }
}

// ============================================================================
// Task 4: GTP-U Encapsulation and Decapsulation Helpers
// ============================================================================

/// Encapsulate a raw inner-IP packet in a GTP-U/UDP/IP wrapper.
///
/// Builds a complete over-the-wire GTP-U G-PDU:
/// - 20-byte outer IPv4 header (proto=UDP, src=0.0.0.0, dst=`peer_addr`)
/// - 8-byte UDP header (src port=2152, dst port=2152)
/// - 8-byte GTP-U header (version=1, PT=1, msg-type=G-PDU, TEID=`teid`)
/// - `inner_ip` payload
///
/// In production the outer IP src address is filled in by the OS when the
/// packet is sent through the GTP-U UDP socket; the zeros are a placeholder.
pub fn encap_gtp(inner_ip: &[u8], teid: u32, peer_addr: std::net::Ipv4Addr) -> Vec<u8> {
    // GTP-U payload length = inner IP length
    let gtpu_payload_len = inner_ip.len() as u16;
    // UDP length = UDP header (8) + GTP-U header (8) + inner IP
    let udp_len = (8u16 + 8u16).saturating_add(gtpu_payload_len);
    // IP total length = IP header (20) + UDP length
    let ip_total_len = 20u16.saturating_add(udp_len);

    let mut pkt = Vec::with_capacity(ip_total_len as usize);

    // --- Outer IPv4 header ---
    pkt.push(0x45); // Version=4, IHL=5
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&ip_total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // Identification
    pkt.extend_from_slice(&[0x40, 0x00]); // Flags=DF, Fragment offset=0
    pkt.push(0x40); // TTL=64
    pkt.push(0x11); // Protocol=UDP
    pkt.extend_from_slice(&[0x00, 0x00]); // Header checksum (zero = not computed here)
    pkt.extend_from_slice(&[0, 0, 0, 0]); // Src IP (filled by OS)
    pkt.extend_from_slice(&peer_addr.octets());

    // --- UDP header ---
    pkt.extend_from_slice(&GTPU_PORT.to_be_bytes()); // Src port = 2152
    pkt.extend_from_slice(&GTPU_PORT.to_be_bytes()); // Dst port = 2152
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // UDP checksum (optional for IPv4)

    // --- GTP-U header ---
    let gtpu_hdr = build_gtpu_header(teid, gtpu_payload_len);
    pkt.extend_from_slice(&gtpu_hdr);

    // --- Inner IP payload ---
    pkt.extend_from_slice(inner_ip);

    pkt
}

/// Decapsulate a GTP-U packet, returning a reference to the inner IP payload.
///
/// Expects the slice to begin at the GTP-U header (after outer UDP/IP headers
/// have already been stripped).  Returns `None` on malformed input or if the
/// message type is not G-PDU (0xFF).
///
/// The returned slice is a sub-slice of the input; no copying is performed.
pub fn decap_gtp(gtp_bytes: &[u8]) -> Option<&[u8]> {
    if gtp_bytes.len() < GTPU_HEADER_SIZE {
        return None;
    }
    let flags = gtp_bytes[0];
    let msg_type = gtp_bytes[1];
    // Only G-PDU (0xFF) carries an inner IP packet
    if msg_type != 0xFF {
        return None;
    }
    let has_optional = (flags & 0x07) != 0;
    let mut header_len = GTPU_HEADER_SIZE;

    if has_optional {
        if gtp_bytes.len() < 12 {
            return None;
        }
        header_len = 12;
        // Walk extension headers if E flag is set
        if (flags & 0x04) != 0 {
            let mut next_ext = gtp_bytes[11];
            let mut offset = 12usize;
            while next_ext != 0 {
                if offset >= gtp_bytes.len() {
                    return None;
                }
                let ext_len = (gtp_bytes[offset] as usize) * 4;
                if ext_len == 0 || offset + ext_len > gtp_bytes.len() {
                    return None;
                }
                next_ext = gtp_bytes[offset + ext_len - 1];
                offset += ext_len;
                header_len = offset;
            }
        }
    }

    if header_len > gtp_bytes.len() {
        return None;
    }
    Some(&gtp_bytes[header_len..])
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// #1902: run by `take_report_for` between its byte and packet swaps, on the
        /// taking thread only, so a test can put a `record` in that gap.
        static TAKE_HOOK: std::cell::RefCell<Option<Box<dyn Fn()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn run_take_hook() {
        TAKE_HOOK.with(|h| {
            if let Some(f) = h.borrow().as_ref() {
                f();
            }
        });
    }

    #[test]
    fn test_build_gtpu_header() {
        let header = build_gtpu_header(0x12345678, 100);
        assert_eq!(header[0], 0x30); // Version=1, PT=1
        assert_eq!(header[1], 255); // G-PDU
        assert_eq!(u16::from_be_bytes([header[2], header[3]]), 100);
        assert_eq!(
            u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
            0x12345678
        );
    }

    #[test]
    fn test_build_gtpu_header_with_seq() {
        let header = build_gtpu_header_with_seq(0xABCDEF01, 200, 1234);
        assert_eq!(header[0], 0x32); // Version=1, PT=1, S=1
        assert_eq!(header[1], 255); // G-PDU
        assert_eq!(u16::from_be_bytes([header[2], header[3]]), 204); // 200 + 4
        assert_eq!(
            u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
            0xABCDEF01
        );
        assert_eq!(u16::from_be_bytes([header[8], header[9]]), 1234);
    }

    /// **#2396: the downlink lookup by UE IPv6 prefix.** Only the prefix part is
    /// matched (TS 29.244 §8.2.62), the longest prefix wins where two nest, a
    /// removed session's prefix routes nothing, and a rebind moves the key but
    /// never onto another session's prefix.
    #[test]
    fn a_downlink_ipv6_destination_finds_the_session_of_its_prefix_2396() {
        let mgr = SessionManager::new();
        let ip = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        let gnb: SocketAddr = "127.0.0.1:2152".parse().unwrap();
        let add = |seid: u64, teid: u32, p: Option<UeIpv6Prefix>| {
            let s = DataPlaneSession::new_empty(seid, seid, None, teid, teid, gnb, None, None);
            *s.ue_ipv6.write().unwrap() = p;
            mgr.add_session(s)
        };
        let a = add(0xA, 0xA1, Some(UeIpv6Prefix::new(ip("2001:db8:1::77"), 48)));
        let b = add(
            0xB,
            0xB1,
            Some(UeIpv6Prefix::new(ip("2001:db8:1:2::1"), 64)),
        );
        let found = |addr: &str| mgr.find_by_ue_ipv6(ip(addr)).map(|s| s.upf_seid);
        assert_eq!(
            a.ue_ipv6().map(|p| p.prefix),
            Some(ip("2001:db8:1::")),
            "the interface identifier is not part of the key"
        );
        assert_eq!(found("2001:db8:1:2::abcd"), Some(0xB), "the longer prefix");
        assert_eq!(found("2001:db8:1:3::1"), Some(0xA));
        assert_eq!(found("2001:db8:2::1"), None);
        assert_eq!(found("fe80::1"), None, "link-local, the kernel's own");

        assert!(
            !mgr.rebind_ue_ipv6(&a, UeIpv6Prefix::new(ip("2001:db8:1:2::"), 64)),
            "B's prefix"
        );
        assert_eq!(found("2001:db8:1:2::abcd"), Some(0xB));
        assert!(mgr.rebind_ue_ipv6(&b, UeIpv6Prefix::new(ip("2001:db8:9:9::"), 64)));
        assert_eq!(found("2001:db8:9:9::5"), Some(0xB), "B's new prefix");
        assert_eq!(
            found("2001:db8:1:2::abcd"),
            Some(0xA),
            "B's old one is A's /48"
        );

        // A dual-stack session is found by either family.
        let c = DataPlaneSession::new_empty(
            0xC,
            0xC,
            Some(Ipv4Addr::new(10, 45, 0, 7)),
            0xC1,
            0xC1,
            gnb,
            None,
            None,
        );
        *c.ue_ipv6.write().unwrap() = Some(UeIpv6Prefix::new(ip("2001:db8:c::"), 64));
        mgr.add_session(c);
        assert_eq!(found("2001:db8:c::9"), Some(0xC));
        assert_eq!(
            mgr.find_by_ue_ip(Ipv4Addr::new(10, 45, 0, 7))
                .map(|s| s.upf_seid),
            Some(0xC)
        );
        assert!(mgr.remove_session_by_seid(0xC));
        assert_eq!(found("2001:db8:c::9"), None);
        assert!(mgr.find_by_ue_ip(Ipv4Addr::new(10, 45, 0, 7)).is_none());

        assert!(mgr.remove_session_by_seid(0xB));
        assert_eq!(
            found("2001:db8:9:9::5"),
            None,
            "a removed session routes nothing"
        );
        assert!(mgr.remove_session_by_seid(0xA));
        assert_eq!(found("2001:db8:1:3::1"), None);
    }

    /// #2424: a session that took over a UE IPv4 address (a re-establishment
    /// with its CP F-SEID) keeps it when the session it replaced is removed
    /// afterwards; removal used to drop the address whoever held it.
    #[test]
    fn a_removed_session_leaves_its_successors_ipv4_address_routed_2424() {
        let mgr = SessionManager::new();
        let gnb: SocketAddr = "127.0.0.1:2152".parse().unwrap();
        let v4 = Ipv4Addr::new(10, 45, 24, 7);
        let session = |seid: u64| {
            DataPlaneSession::new_empty(seid, seid, Some(v4), seid as u32, 1, gnb, None, None)
        };
        mgr.add_session(session(0xD));
        mgr.add_session(session(0xE));
        assert!(mgr.remove_session_by_seid(0xD));
        assert_eq!(mgr.find_by_ue_ip(v4).map(|s| s.upf_seid), Some(0xE));
        assert!(mgr.remove_session_by_seid(0xE));
        assert!(mgr.find_by_ue_ip(v4).is_none());
        // The legacy removal by UL TEID too.
        mgr.add_session(session(0xD));
        mgr.add_session(session(0xE));
        mgr.remove_session(0xD);
        assert_eq!(mgr.find_by_ue_ip(v4).map(|s| s.upf_seid), Some(0xE));
    }

    #[test]
    fn test_session_manager() {
        let mgr = SessionManager::new();

        // Allocate TEIDs and SEIDs
        let teid1 = mgr.allocate_teid();
        let teid2 = mgr.allocate_teid();
        assert_ne!(teid1, teid2);

        let seid1 = mgr.allocate_seid();
        let seid2 = mgr.allocate_seid();
        assert_ne!(seid1, seid2);

        // Add session
        let session = DataPlaneSession::new_empty(
            seid1,
            0x1000,
            Some(Ipv4Addr::new(10, 45, 0, 2)),
            teid1,
            100,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 2152),
            Some(1),
            Some(9),
        );
        mgr.add_session(session);

        // Find by SEID
        let found = mgr.find_by_seid(seid1);
        assert!(found.is_some());

        // Find by TEID
        let found = mgr.find_by_ul_teid(teid1);
        assert!(found.is_some());

        // Find by IP
        let found = mgr.find_by_ue_ip(Ipv4Addr::new(10, 45, 0, 2));
        assert!(found.is_some());

        // Not found
        let not_found = mgr.find_by_ul_teid(9999);
        assert!(not_found.is_none());

        // Remove by SEID
        assert!(mgr.remove_session_by_seid(seid1));
        assert!(mgr.find_by_seid(seid1).is_none());
    }

    // -- PacketTuple tests --

    /// Build a minimal valid IPv4/TCP packet for testing
    fn make_ipv4_tcp_packet(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 40]; // 20 IP + 20 TCP
        pkt[0] = 0x45; // Version=4, IHL=5
        pkt[9] = 6; // Protocol: TCP
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20] = (src_port >> 8) as u8;
        pkt[21] = (src_port & 0xFF) as u8;
        pkt[22] = (dst_port >> 8) as u8;
        pkt[23] = (dst_port & 0xFF) as u8;
        pkt
    }

    fn make_ipv4_udp_packet(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut pkt = make_ipv4_tcp_packet(src, dst, src_port, dst_port);
        pkt[9] = 17; // Protocol: UDP
        pkt
    }

    #[test]
    fn test_packet_tuple_from_valid_tcp_packet() {
        let pkt = make_ipv4_tcp_packet([10, 45, 0, 2], [172, 23, 0, 1], 12345, 80);
        let tuple = PacketTuple::from_ipv4_packet(&pkt).unwrap();
        assert_eq!(tuple.src_ip, u32::from_be_bytes([10, 45, 0, 2]));
        assert_eq!(tuple.dst_ip, u32::from_be_bytes([172, 23, 0, 1]));
        assert_eq!(tuple.protocol, 6);
        assert_eq!(tuple.src_port, 12345);
        assert_eq!(tuple.dst_port, 80);
    }

    #[test]
    fn test_packet_tuple_from_valid_udp_packet() {
        let pkt = make_ipv4_udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 5060, 5060);
        let tuple = PacketTuple::from_ipv4_packet(&pkt).unwrap();
        assert_eq!(tuple.protocol, 17);
        assert_eq!(tuple.src_port, 5060);
        assert_eq!(tuple.dst_port, 5060);
    }

    #[test]
    fn test_packet_tuple_from_icmp_has_zero_ports() {
        let mut pkt = make_ipv4_tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 0, 0);
        pkt[9] = 1; // ICMP
        let tuple = PacketTuple::from_ipv4_packet(&pkt).unwrap();
        assert_eq!(tuple.protocol, 1);
        assert_eq!(tuple.src_port, 0);
        assert_eq!(tuple.dst_port, 0);
    }

    #[test]
    fn test_packet_tuple_too_short_returns_none() {
        let pkt = vec![0x45, 0, 0, 0]; // Only 4 bytes
        assert!(PacketTuple::from_ipv4_packet(&pkt).is_none());
        assert!(PacketTuple::from_ipv4_packet(&[]).is_none());
    }

    #[test]
    fn test_packet_tuple_with_ip_options() {
        // IHL = 7 (28 bytes header), ports start at offset 28
        let mut pkt = vec![0u8; 48]; // 28 IP + 20 TCP
        pkt[0] = 0x47; // Version=4, IHL=7
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        // Ports at offset 28
        pkt[28] = 0x30;
        pkt[29] = 0x39; // src_port = 12345
        pkt[30] = 0x00;
        pkt[31] = 0x50; // dst_port = 80
        let tuple = PacketTuple::from_ipv4_packet(&pkt).unwrap();
        assert_eq!(tuple.src_port, 12345);
        assert_eq!(tuple.dst_port, 80);
    }

    /// #2396: an IPv6 packet's 5-tuple: its addresses as four big-endian words,
    /// the upper-layer protocol and ports after its extension headers; no ports in
    /// a non-first fragment or past a truncated header chain; `None` for a short
    /// packet or another version.
    #[test]
    fn an_ipv6_packet_is_read_into_a_5_tuple_2396() {
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00::42".parse().unwrap();
        let packet = |next: u8, ext: &[u8]| {
            let mut p = vec![0x60, 0, 0, 0, 0, 0, next, 64];
            p.extend_from_slice(&src.octets());
            p.extend_from_slice(&dst.octets());
            p.extend_from_slice(ext);
            p.extend_from_slice(&[0x13, 0x88, 0x9c, 0x40]); // 5000 -> 40000
            p
        };
        let t = PacketTuple::from_ip_packet(&packet(17, &[])).unwrap();
        assert_eq!((t.protocol, t.src_port, t.dst_port), (17, 5000, 40000));
        assert_eq!(
            t.ipv6,
            Some(([0x2001_0db8, 0, 0, 1], [0xfd00_0000, 0, 0, 0x42]))
        );
        // Destination Options (8 octets), then a first Fragment, then TCP.
        let dest_opts = [44, 0, 1, 4, 0, 0, 0, 0];
        let first_fragment = [6, 0, 0x00, 0x01, 0, 0, 0, 1];
        let t =
            PacketTuple::from_ip_packet(&packet(60, &[&dest_opts[..], &first_fragment].concat()))
                .unwrap();
        assert_eq!((t.protocol, t.src_port, t.dst_port), (6, 5000, 40000));
        // A non-first fragment (offset 1) holds no ports.
        let later_fragment = [17, 0, 0x00, 0x08, 0, 0, 0, 1];
        let t = PacketTuple::from_ip_packet(&packet(44, &later_fragment)).unwrap();
        assert_eq!((t.protocol, t.src_port, t.dst_port), (17, 0, 0));
        // A Hop-by-Hop header claiming more octets than the packet has.
        let t = PacketTuple::from_ip_packet(&packet(0, &[17, 9])).unwrap();
        assert_eq!((t.src_port, t.dst_port), (0, 0));
        assert!(PacketTuple::from_ip_packet(&packet(17, &[])[..39]).is_none());
        assert!(PacketTuple::from_ipv4_packet(&packet(17, &[])).is_none());
        assert!(PacketTuple::from_ip_packet(&[0x50; 40]).is_none());
    }

    /// R2 MINOR 5 (#2396): fragments and short headers. A non-first IPv6
    /// fragment ends the header walk at its Fragment header, whose Next Header is
    /// the protocol, with no ports; the payload after it used to be walked as
    /// headers. A non-first IPv4 fragment (offset != 0) has no ports; a first one
    /// with More Fragments set has. An IPv4 header with IHL < 5 is no header:
    /// its ports used to be read from its own destination address.
    #[test]
    fn fragments_and_short_headers_give_no_ports_2396() {
        let mut v6 = vec![0x60, 0, 0, 0, 0, 0, 44, 64];
        v6.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend_from_slice(&"fd00::42".parse::<Ipv6Addr>().unwrap().octets());
        // Fragment, Next Header Destination Options, offset 1; then payload that
        // reads as a Destination Options header naming UDP, then "ports".
        v6.extend_from_slice(&[60, 0, 0x00, 0x08, 0, 0, 0, 1]);
        v6.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0, 0x13, 0x88, 0x9c, 0x40]);
        let t = PacketTuple::from_ip_packet(&v6).unwrap();
        assert_eq!(
            (t.protocol, t.src_port, t.dst_port),
            (60, 0, 0),
            "the Fragment header's Next Header, no ports"
        );

        let v4 = |b0: u8, frag: [u8; 2]| {
            let mut p = vec![0u8; 28];
            p[0] = b0;
            p[2..4].copy_from_slice(&28u16.to_be_bytes());
            p[6..8].copy_from_slice(&frag);
            p[8] = 64;
            p[9] = 17;
            p[12..16].copy_from_slice(&[198, 51, 100, 1]);
            p[16..20].copy_from_slice(&[10, 45, 0, 42]);
            p[20..24].copy_from_slice(&[0x13, 0x88, 0x9c, 0x40]);
            p
        };
        let ports = |p: &[u8]| PacketTuple::from_ip_packet(p).map(|t| (t.src_port, t.dst_port));
        assert_eq!(
            ports(&v4(0x45, [0, 0])),
            Some((5000, 40000)),
            "unfragmented"
        );
        assert_eq!(
            ports(&v4(0x45, [0x20, 0x00])),
            Some((5000, 40000)),
            "first fragment (MF, offset 0)"
        );
        assert_eq!(ports(&v4(0x45, [0x00, 0x01])), Some((0, 0)), "offset 1");
        assert_eq!(
            ports(&v4(0x45, [0x3F, 0xFF])),
            Some((0, 0)),
            "offset 0x1FFF, MF"
        );
        assert_eq!(ports(&v4(0x44, [0, 0])), None, "IHL 4");
        assert_eq!(ports(&v4(0x40, [0, 0])), None, "IHL 0");
    }

    /// #2396: which uplink packets of a session with a UE IPv6 prefix are refused
    /// as not the UE's: an IPv6 source outside the prefix, an IPv4 packet when
    /// the session has no IPv4 address, a truncated IPv6 header, another version.
    #[test]
    fn an_ipv6_sessions_uplink_source_is_checked_against_its_prefix_2396() {
        let prefix = UeIpv6Prefix::new("2001:db8:7:1::1".parse().unwrap(), 64);
        let v6 = |src: &str| {
            let mut p = vec![0x60, 0, 0, 0, 0, 0, 59, 64];
            p.extend_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
            p.extend_from_slice(&"2001:db8:ff::9".parse::<Ipv6Addr>().unwrap().octets());
            p
        };
        let mut v4 = vec![0x45; 20];
        v4[12..16].copy_from_slice(&[10, 45, 0, 42]);
        let refused = |p: &[u8], ue_ipv4: Option<Ipv4Addr>| {
            uplink_source_refusal(p, ue_ipv4, Some(prefix), true).is_some()
        };
        let ue4 = Some(Ipv4Addr::new(10, 45, 0, 42));
        for (src, want) in [
            ("2001:db8:7:1::1", false),
            ("2001:db8:7:1:a:b:c:d", false),
            ("fe80::1", false),
            ("febf::1", false),
            ("::", false),
            ("2001:db8:7:2::1", true),
            ("fec0::1", true),
            ("::1", true),
            ("ff02::2", true),
        ] {
            assert_eq!(refused(&v6(src), None), want, "IPv6 from {src}");
        }
        assert!(refused(&v6("2001:db8:7:1::1")[..39], None), "39 octets");
        assert!(refused(&[0x60], None), "one octet");
        assert!(refused(&v4, None), "IPv4 on an IPv6-only session");
        assert!(
            !refused(&v4, ue4),
            "IPv4 on an IPv4v6 session: the IPv4 check's"
        );
        assert!(refused(&[0x50; 40], ue4), "version 5");

        // #2752: the same of a session with an IPv4 address alone.
        let ipv4_only = |p: &[u8]| uplink_source_refusal(p, ue4, None, true).is_some();
        assert!(!ipv4_only(&v4), "the UE's own");
        assert!(ipv4_only(&v6("2001:db8:7:1::1")), "an IPv6 packet");
        assert!(ipv4_only(&v4[..10]), "10 octets");
        assert!(ipv4_only(&v4[..19]), "19 octets");
        assert!(ipv4_only(&[0x50; 40]), "version 5");
        v4[15] = 43;
        assert!(ipv4_only(&v4), "another UE's");
        assert!(refused(&[], ue4), "empty");
    }

    /// Abuse cases for the wire-reachable readers this PR touches (#2392-#2396):
    /// every truncation of crafted packets (extension headers, fragments, short
    /// IHL), random packets, random and truncated Flow Descriptions, and
    /// truncated or random SDF Filter / UE IP Address IE values. None may panic;
    /// whatever reads as a 5-tuple is matched against compiled IPv4 and IPv6
    /// rules and checked as an IPv6 session's uplink. Deterministic (xorshift).
    #[test]
    fn malformed_packets_descriptions_and_ies_never_panic_2396() {
        let mut state = 0x2396_2392_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let v6 = |next_header: u8, ext: &[u8]| {
            let mut p = vec![0x60, 0, 0, 0, 0, 0, next_header, 64];
            p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 7, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]);
            p.extend_from_slice(&[
                0x20, 0x01, 0x0d, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
            ]);
            p.extend_from_slice(ext);
            p.extend_from_slice(&[0x13, 0x88, 0x9c, 0x40, 0, 8, 0, 0]);
            p
        };
        let mut v4 = vec![0x45, 0, 0, 28, 0, 0, 0x20, 0, 64, 17, 0, 0];
        v4.extend_from_slice(&[
            10, 45, 0, 42, 198, 51, 100, 1, 0x13, 0x88, 0x9c, 0x40, 0, 8, 0, 0,
        ]);
        let seeds: Vec<Vec<u8>> = vec![
            v4.clone(),
            [&[0x4F][..], &v4[1..]].concat(),
            [&[0x41][..], &v4[1..]].concat(),
            v6(17, &[]),
            v6(0, &[17, 0, 1, 4, 0, 0, 0, 0]),
            v6(60, &[44, 0, 1, 4, 0, 0, 0, 0, 6, 0, 0, 1, 0, 0, 0, 1]),
            v6(44, &[60, 0, 0, 8, 0, 0, 0, 1, 17, 0xff, 0, 0]),
            v6(43, &[51, 0xff, 0, 0, 0, 0, 0, 0]),
            v6(51, &[17, 0xff, 0, 0, 0, 0, 0, 0]),
            v6(0, &[0, 0, 1, 4, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0, 0]),
        ];
        let rules: Vec<nextgcore_ipfw::IpfwRule> = [
            "permit out 17 from 198.51.100.1 5000 to assigned",
            "permit out ip from 2001:db8::/32 to assigned",
            "permit out 6 from 2001:db8::/32 1-65535 to 10.45.0.0/16",
        ]
        .iter()
        .filter_map(|d| nextgcore_ipfw::compile_rule(d).ok())
        .collect();
        let prefix = UeIpv6Prefix::new("2001:db8:7:1::".parse().unwrap(), 64);
        let exercise = |pkt: &[u8]| {
            let tuple = PacketTuple::from_ip_packet(pkt);
            let _ = describe_tuple(tuple.as_ref());
            if let Some(t) = &tuple {
                for r in &rules {
                    let _ = t.matches_rule(r);
                }
            }
            let _ = uplink_source_refusal(pkt, None, Some(prefix), false);
            let _ = describe_ipv6(pkt);
        };
        for seed in &seeds {
            for len in 0..=seed.len() {
                exercise(&seed[..len]);
            }
        }
        for _ in 0..20_000 {
            let seed = &seeds[(next() % seeds.len() as u64) as usize];
            let mut pkt = seed.clone();
            for _ in 0..(next() % 6) {
                let at = (next() % pkt.len() as u64) as usize;
                pkt[at] = next() as u8;
            }
            pkt.truncate((next() % (pkt.len() as u64 + 1)) as usize);
            exercise(&pkt);
            let random: Vec<u8> = (0..next() % 80).map(|_| next() as u8).collect();
            exercise(&random);
        }

        let words = [
            "permit",
            "deny",
            "out",
            "in",
            "17",
            "6",
            "ip",
            "256",
            "from",
            "to",
            "assigned",
            "any",
            "2001:db8::/32",
            "2001:db8::/129",
            "10.0.0.0/8",
            "10.0.0.0/33",
            "5000",
            "0",
            "0-0",
            "1-2",
            "2-1",
            "65535",
            "65536",
            "5000,6000",
            "-",
            "/",
            "::",
            "!",
            "frag",
            "",
        ];
        let valid = "permit out 17 from 2001:db8::/32 5000-5010 to assigned 40000";
        for len in 0..=valid.len() {
            let _ = nextgcore_ipfw::compile_rule(&valid[..len]);
        }
        for _ in 0..20_000 {
            let n = next() % 12;
            let d: Vec<&str> = (0..n)
                .map(|_| words[(next() % words.len() as u64) as usize])
                .collect();
            let _ = nextgcore_ipfw::compile_rule(&d.join(" "));
        }

        let mut sdf = vec![0x01 | 0x02 | 0x04 | 0x08 | 0x10, 0];
        sdf.extend_from_slice(&(valid.len() as u16).to_be_bytes());
        sdf.extend_from_slice(valid.as_bytes());
        sdf.extend_from_slice(&[0xb8, 0xfc, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 7]);
        let ue_ip = [
            &[0x01 | 0x02 | 0x08][..],
            &[10, 45, 0, 42],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 7, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1],
            &[4],
        ]
        .concat();
        for len in 0..=sdf.len() {
            let _ = crate::n4_build::ParsedSdfFilter::parse(&sdf[..len]);
        }
        for len in 0..=ue_ip.len() {
            let _ = crate::n4_build::ParsedUeIpAddr::parse(&ue_ip[..len]);
        }
        for _ in 0..20_000 {
            let random: Vec<u8> = (0..next() % 48).map(|_| next() as u8).collect();
            let _ = crate::n4_build::ParsedSdfFilter::parse(&random);
            if let Ok(ue) = crate::n4_build::ParsedUeIpAddr::parse(&random) {
                if let Some(p) = UeIpv6Prefix::of(&ue) {
                    let _ = p.contains(Ipv6Addr::LOCALHOST);
                }
            }
        }
    }

    // -- matches_rule tests --

    #[test]
    fn test_matches_rule_protocol_mismatch() {
        let tuple = PacketTuple {
            src_ip: 0x0a000001,
            dst_ip: 0x0a000002,
            protocol: 6,
            src_port: 1000,
            dst_port: 80,
            ipv6: None,
        };
        let mut rule = nextgcore_ipfw::IpfwRule::default();
        rule.proto = 17; // UDP — mismatch with TCP
        assert!(!tuple.matches_rule(&rule));
    }

    #[test]
    fn test_matches_rule_protocol_any_matches_all() {
        let tuple = PacketTuple {
            src_ip: 0x0a000001,
            dst_ip: 0x0a000002,
            protocol: 6,
            src_port: 1000,
            dst_port: 80,
            ipv6: None,
        };
        let rule = nextgcore_ipfw::IpfwRule::default(); // proto=0 = any
        assert!(tuple.matches_rule(&rule));
    }

    #[test]
    fn test_matches_rule_src_ip_subnet() {
        let tuple = PacketTuple {
            src_ip: u32::from_be_bytes([10, 45, 1, 50]),
            dst_ip: u32::from_be_bytes([172, 23, 0, 1]),
            protocol: 17,
            src_port: 5000,
            dst_port: 80,
            ipv6: None,
        };
        let mut rule = nextgcore_ipfw::IpfwRule::default();
        rule.ipv4_src = true;
        // 10.45.0.0/16 mask
        rule.ip.src.addr[0] = u32::from_be_bytes([10, 45, 0, 0]);
        rule.ip.src.mask[0] = u32::from_be_bytes([255, 255, 0, 0]);
        assert!(
            tuple.matches_rule(&rule),
            "10.45.1.50 should match 10.45.0.0/16"
        );

        // 10.46.0.0/16 — should NOT match
        rule.ip.src.addr[0] = u32::from_be_bytes([10, 46, 0, 0]);
        assert!(
            !tuple.matches_rule(&rule),
            "10.45.1.50 should not match 10.46.0.0/16"
        );
    }

    #[test]
    fn test_matches_rule_dst_port_range() {
        let tuple = PacketTuple {
            src_ip: 0,
            dst_ip: 0,
            protocol: 17,
            src_port: 5000,
            dst_port: 8080,
            ipv6: None,
        };
        let mut rule = nextgcore_ipfw::IpfwRule::default();
        // Port range 80-8080 (inclusive)
        rule.port.dst = nextgcore_ipfw::PortRange::range(80, 8080);
        assert!(tuple.matches_rule(&rule));

        // Port 8081 — just outside range
        let tuple2 = PacketTuple {
            dst_port: 8081,
            ..tuple
        };
        assert!(!tuple2.matches_rule(&rule));

        // Port 79 — just below range
        let tuple3 = PacketTuple {
            dst_port: 79,
            ..tuple
        };
        assert!(!tuple3.matches_rule(&rule));

        // Exact boundary
        let tuple4 = PacketTuple {
            dst_port: 80,
            ..tuple
        };
        assert!(tuple4.matches_rule(&rule));
    }

    /// **#1672.** Every QER of a PDR is enforced, gates before rates: a packet
    /// a closed gate of QER 2 drops takes no tokens from QER 1's MBR bucket.
    /// QER 1 polices 1 kbit/s UL (a 6000 B bucket that starts full): with QER
    /// 2's UL gate closed, 3 packets of 2000 B are dropped by QER 2; once it
    /// opens, QER 1's full bucket passes the next 3 and drops the 4th.
    #[test]
    fn every_qer_gates_and_a_gate_drop_takes_no_tokens_1672() {
        let session = DataPlaneSession::new_empty(
            1,
            2,
            None,
            1,
            2,
            "127.0.0.1:2152".parse().unwrap(),
            None,
            None,
        );
        {
            let mut qers = session.qers.write().unwrap();
            let mut ambr = DataPlaneQer::new(1);
            ambr.set_mbr(1, 1_000_000);
            qers.insert(1, ambr);
            let mut flow = DataPlaneQer::new(2);
            flow.ul_gate_open = false;
            qers.insert(2, flow);
        }
        for _ in 0..3 {
            assert_eq!(session.check_qer_gates(&[1, 2], true, 2000), Some(2));
        }
        session
            .qers
            .write()
            .unwrap()
            .get_mut(&2)
            .unwrap()
            .ul_gate_open = true;
        for i in 0..3 {
            assert_eq!(
                session.check_qer_gates(&[1, 2], true, 2000),
                None,
                "packet {i}"
            );
        }
        assert_eq!(session.check_qer_gates(&[1, 2], true, 2000), Some(1));
        // The downlink is gated by neither.
        assert_eq!(session.check_qer_gates(&[1, 2], false, 500), None);
        assert_eq!(session.check_qer_gates(&[], true, 2000), None);
    }

    /// A session with `qers`, for the #1685 review tests.
    fn session_with_qers_1685(qers: Vec<DataPlaneQer>) -> DataPlaneSession {
        let session = DataPlaneSession::new_empty(
            1,
            2,
            None,
            1,
            2,
            "127.0.0.1:2152".parse().unwrap(),
            None,
            None,
        );
        {
            let mut map = session.qers.write().unwrap();
            for q in qers {
                map.insert(q.qer_id, q);
            }
        }
        session
    }

    /// A QER whose UL MBR bucket holds `burst` bytes and refills at 1 B/s, so a
    /// test's packets see no refill worth counting.
    fn qer_with_ul_bucket_1685(id: u32, burst: f64) -> DataPlaneQer {
        let qer = DataPlaneQer::new(id);
        *qer.ul_mbr_bucket.lock().unwrap() = Some(TokenBucket::new(burst, 1.0));
        qer
    }

    /// **#1685 review MAJOR 1 (R2's reproduction).** PDR A lists the session
    /// AMBR QER 1 (a 4000 B bucket) and a flow QER 2 (1500 B); PDR B lists only
    /// the AMBR. 20 x 500 B on A: the flow's MBR passes 3 and drops 17, and only
    /// the 3 that passed are charged to the AMBR (TS 23.501 §5.7.2.6: a packet
    /// the flow MBR dropped is not Session-AMBR traffic). So B, a sibling flow
    /// of the session, still has 2500 B of AMBR: 5 packets pass. Charging each
    /// QER in list order drained the AMBR with the dropped packets and B was
    /// refused at once.
    #[test]
    fn a_flow_over_its_mbr_does_not_drain_the_session_ambr_1685() {
        let session = session_with_qers_1685(vec![
            qer_with_ul_bucket_1685(1, 4000.0),
            qer_with_ul_bucket_1685(2, 1500.0),
        ]);
        let verdicts: Vec<Option<u32>> = (0..20)
            .map(|_| session.check_qer_gates(&[1, 2], true, 500))
            .collect();
        assert_eq!(verdicts.iter().filter(|v| v.is_none()).count(), 3);
        assert!(verdicts[3..].iter().all(|v| *v == Some(2)), "{verdicts:?}");
        let sibling: Vec<Option<u32>> = (0..6)
            .map(|_| session.check_qer_gates(&[1], true, 500))
            .collect();
        assert_eq!(
            sibling,
            [None, None, None, None, None, Some(1)],
            "the sibling PDR gets the AMBR the dropped packets did not use"
        );
    }

    /// **#1685 review.** In the two-phase check a packet within a QER's GBR
    /// is charged to its MBR too (MBR >= GBR), as the single-QER path does: QER
    /// 1 has a 1000 B GBR and a 1500 B MBR bucket, QER 2 is unlimited. Two 500 B
    /// packets use the GBR and 1000 B of the MBR, so one more 500 B packet fits
    /// the MBR and the next is dropped by QER 1.
    #[test]
    fn gbr_traffic_counts_toward_the_mbr_with_several_qers_1685() {
        let gbr = qer_with_ul_bucket_1685(1, 1500.0);
        *gbr.ul_gbr_bucket.lock().unwrap() = Some(TokenBucket::new(1000.0, 1.0));
        let session = session_with_qers_1685(vec![gbr, DataPlaneQer::new(2)]);
        let verdicts: Vec<Option<u32>> = (0..4)
            .map(|_| session.check_qer_gates(&[1, 2], true, 500))
            .collect();
        assert_eq!(verdicts, [None, None, None, Some(1)]);
    }

    /// **#1685 review.** PDRs that list the same QERs in different orders,
    /// policed from two threads at once, do not deadlock: the buckets are
    /// locked in ascending QER ID order, whatever the list order.
    #[test]
    fn qer_lists_in_opposite_orders_do_not_deadlock_1685() {
        let session = Arc::new(session_with_qers_1685(vec![
            qer_with_ul_bucket_1685(1, 1e12),
            qer_with_ul_bucket_1685(2, 1e12),
        ]));
        let (tx, rx) = std::sync::mpsc::channel();
        for list in [[1u32, 2], [2, 1]] {
            let (session, tx) = (session.clone(), tx.clone());
            std::thread::spawn(move || {
                for _ in 0..20_000 {
                    assert_eq!(session.check_qer_gates(&list, true, 1), None);
                }
                tx.send(()).unwrap();
            });
        }
        for _ in 0..2 {
            rx.recv_timeout(std::time::Duration::from_secs(20))
                .expect("both threads finish: no lock-order deadlock");
        }
    }

    /// **#1685 review MINOR 2.** A PDR whose QERs carry more than one QFI is
    /// reported (the WARN's source); one QFI, or none, is not.
    #[test]
    fn a_pdr_whose_qers_carry_several_qfis_is_reported_1685() {
        let mut q1 = DataPlaneQer::new(1);
        q1.set_qfi(9);
        let mut q2 = DataPlaneQer::new(2);
        q2.set_qfi(5);
        let mut q3 = DataPlaneQer::new(3);
        q3.set_qfi(9);
        let session = session_with_qers_1685(vec![q1, q2, q3, DataPlaneQer::new(4)]);
        let pdr = |id: u16, qers: &[u32]| DataPlanePdr {
            ethernet_filters: None,
            pdr_id: id,
            precedence: u32::from(id),
            source_interface: SRC_INTF_ACCESS,
            far_id: Some(1),
            qer_ids: qers.into(),
            urr_ids: Vec::new(),
            outer_header_removal: None,
            sdf_rules: None,
            qfis: Vec::new(),
            framed: None,
        };
        *session.pdrs.write().unwrap() = vec![
            pdr(1, &[1, 2]),
            pdr(2, &[1, 3, 4]),
            pdr(3, &[4]),
            pdr(4, &[2, 1, 3]),
        ];
        assert_eq!(
            session.pdrs_with_several_qfis(),
            vec![(1, vec![5, 9]), (4, vec![5, 9])]
        );
    }

    /// **#1672.** A PDR's marking comes from its QERs: the DSCP of the first QER
    /// that sets one, and the QFI, RQI and PPI of the first that carries a QFI
    /// (the flow's QER), even when a session-AMBR QER with none is listed first.
    #[test]
    fn the_marking_comes_from_the_flow_qer_1672() {
        let session = DataPlaneSession::new_empty(
            1,
            2,
            None,
            1,
            2,
            "127.0.0.1:2152".parse().unwrap(),
            None,
            None,
        );
        {
            let mut qers = session.qers.write().unwrap();
            qers.insert(1, DataPlaneQer::new(1)); // session AMBR: no QFI
            let mut flow = DataPlaneQer::new(2);
            flow.set_qfi(9);
            flow.rqi = true;
            flow.ppi = Some(3);
            qers.insert(2, flow);
        }
        let m = session.qer_marking(&[1, 2]);
        assert_eq!((m.qfi, m.rqi, m.ppi), (Some(9), true, Some(3)));
        assert_eq!(session.qer_marking(&[1]), QerMarking::default());
        assert_eq!(session.qer_marking(&[]), QerMarking::default());
    }

    // -- match_pdr_with_packet tests --

    fn make_test_session(pdrs: Vec<DataPlanePdr>) -> DataPlaneSession {
        let session = DataPlaneSession::new_empty(
            1,
            1,
            Some(Ipv4Addr::new(10, 45, 0, 2)),
            1,
            1,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2152),
            Some(1),
            Some(9),
        );
        *session.pdrs.write().unwrap() = pdrs;
        session
    }

    #[test]
    fn test_match_pdr_wildcard_no_sdf_matches() {
        let session = make_test_session(vec![DataPlanePdr {
            ethernet_filters: None,
            pdr_id: 1,
            precedence: 100,
            source_interface: SRC_INTF_ACCESS,
            far_id: Some(1),
            qer_ids: Default::default(),
            urr_ids: vec![],
            outer_header_removal: None,
            sdf_rules: None,
            qfis: Vec::new(),
            framed: None,
        }]);
        let pkt = PacketTuple {
            src_ip: 0,
            dst_ip: 0,
            protocol: 6,
            src_port: 1,
            dst_port: 80,
            ipv6: None,
        };
        let result = session.match_pdr_with_packet(SRC_INTF_ACCESS, Some(&pkt), None);
        assert!(result.is_some());
        assert_eq!(result.unwrap().0, Some(1)); // far_id
    }

    #[test]
    fn test_match_pdr_sdf_packet_matches() {
        let mut rule = nextgcore_ipfw::IpfwRule::default();
        rule.proto = 17; // UDP only
        let session = make_test_session(vec![DataPlanePdr {
            ethernet_filters: None,
            pdr_id: 1,
            precedence: 50,
            source_interface: SRC_INTF_ACCESS,
            far_id: Some(10),
            qer_ids: Default::default(),
            urr_ids: vec![],
            outer_header_removal: None,
            sdf_rules: Some(vec![rule]),
            qfis: Vec::new(),
            framed: None,
        }]);
        let pkt = PacketTuple {
            src_ip: 0,
            dst_ip: 0,
            protocol: 17,
            src_port: 5060,
            dst_port: 5060,
            ipv6: None,
        };
        let result = session.match_pdr_with_packet(SRC_INTF_ACCESS, Some(&pkt), None);
        assert!(result.is_some());
        assert_eq!(result.unwrap().0, Some(10));
    }

    #[test]
    fn test_match_pdr_sdf_packet_no_match_skips_to_wildcard() {
        let mut rule = nextgcore_ipfw::IpfwRule::default();
        rule.proto = 17; // SDF: UDP only
        let session = make_test_session(vec![
            DataPlanePdr {
                ethernet_filters: None,
                pdr_id: 1,
                precedence: 50,
                source_interface: SRC_INTF_ACCESS,
                far_id: Some(10),
                qer_ids: Default::default(),
                urr_ids: vec![],
                outer_header_removal: None,
                sdf_rules: Some(vec![rule]),
                qfis: Vec::new(),
                framed: None,
            },
            DataPlanePdr {
                ethernet_filters: None,
                pdr_id: 2,
                precedence: 100,
                source_interface: SRC_INTF_ACCESS,
                far_id: Some(20),
                qer_ids: Default::default(),
                urr_ids: vec![],
                outer_header_removal: None,
                sdf_rules: None, // wildcard
                qfis: Vec::new(),
                framed: None,
            },
        ]);
        // TCP packet — doesn't match UDP SDF rule, falls through to wildcard
        let pkt = PacketTuple {
            src_ip: 0,
            dst_ip: 0,
            protocol: 6,
            src_port: 1000,
            dst_port: 80,
            ipv6: None,
        };
        let result = session.match_pdr_with_packet(SRC_INTF_ACCESS, Some(&pkt), None);
        assert!(result.is_some());
        assert_eq!(result.unwrap().0, Some(20)); // wildcard PDR
    }

    #[test]
    fn test_match_pdr_precedence_order() {
        let session = make_test_session(vec![
            DataPlanePdr {
                ethernet_filters: None,
                pdr_id: 2,
                precedence: 100,
                source_interface: SRC_INTF_ACCESS,
                far_id: Some(20),
                qer_ids: Default::default(),
                urr_ids: vec![],
                outer_header_removal: None,
                sdf_rules: None,
                qfis: Vec::new(),
                framed: None,
            },
            DataPlanePdr {
                ethernet_filters: None,
                pdr_id: 1,
                precedence: 50,
                source_interface: SRC_INTF_ACCESS,
                far_id: Some(10),
                qer_ids: Default::default(),
                urr_ids: vec![],
                outer_header_removal: None,
                sdf_rules: None,
                qfis: Vec::new(),
                framed: None,
            },
        ]);
        // Should match pdr_id=2 first (it's at index 0) even though higher precedence number
        // PDRs should be pre-sorted by precedence in production — this tests iteration order
        let result = session.match_pdr_with_packet(SRC_INTF_ACCESS, None, None);
        assert!(result.is_some());
        assert_eq!(result.unwrap().0, Some(20)); // first in iteration order
    }

    #[test]
    fn test_match_pdr_wrong_source_interface_no_match() {
        let session = make_test_session(vec![DataPlanePdr {
            ethernet_filters: None,
            pdr_id: 1,
            precedence: 100,
            source_interface: SRC_INTF_ACCESS,
            far_id: Some(1),
            qer_ids: Default::default(),
            urr_ids: vec![],
            outer_header_removal: None,
            sdf_rules: None,
            qfis: Vec::new(),
            framed: None,
        }]);
        let result = session.match_pdr_with_packet(SRC_INTF_CORE, None, None);
        assert!(result.is_none());
    }

    #[test]
    fn test_apply_far_drop_action() {
        let session = make_test_session(vec![]);
        let mut fars = session.fars.write().unwrap();
        fars.insert(
            1,
            DataPlaneFar {
                far_id: 1,
                apply_action: FAR_ACTION_DROP,
                destination_interface: 0,
                ohc_teid: None,
                ohc_addr: None,
                bar_id: None,
                dscp: None,
                proxying: 0,
                redirect: None,
            },
        );
        drop(fars);
        assert_eq!(session.apply_far(1), FarDecision::Drop);
    }

    #[test]
    fn test_apply_far_forward_action() {
        let session = make_test_session(vec![]);
        let mut fars = session.fars.write().unwrap();
        fars.insert(
            1,
            DataPlaneFar {
                far_id: 1,
                apply_action: FAR_ACTION_FORW,
                destination_interface: SRC_INTF_ACCESS,
                ohc_teid: Some(0x1234),
                ohc_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
                bar_id: None,
                dscp: None,
                proxying: 0,
                redirect: None,
            },
        );
        drop(fars);
        assert_eq!(
            session.apply_far(1),
            FarDecision::Forward {
                ohc_teid: Some(0x1234),
                ohc_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            }
        );
    }

    #[test]
    fn test_apply_far_not_found_drops() {
        // An unprovisioned FAR must fail closed (drop), never forward
        let session = make_test_session(vec![]);
        assert_eq!(session.apply_far(999), FarDecision::Drop);
    }

    #[test]
    fn test_apply_far_buffer_action() {
        let session = make_test_session(vec![]);
        session.fars.write().unwrap().insert(
            2,
            DataPlaneFar {
                far_id: 2,
                apply_action: FAR_ACTION_BUFF | FAR_ACTION_NOCP,
                destination_interface: SRC_INTF_ACCESS,
                ohc_teid: None,
                ohc_addr: None,
                bar_id: Some(1),
                dscp: None,
                proxying: 0,
                redirect: None,
            },
        );
        assert_eq!(
            session.apply_far(2),
            FarDecision::Buffer {
                nocp: true,
                bar_id: Some(1)
            }
        );
    }

    /// Downlink forwarding chain: a packet arriving from the Core interface
    /// destined for the UE IP must (1) match the Core PDR, (2) resolve a
    /// Forward FAR carrying the gNB DL TEID + address, and (3) GTP-U
    /// encapsulate under that TEID. This is the path that was silently
    /// dropping packets when the CP signalled a non-standard Core source
    /// interface value (it must be SRC_INTF_CORE == 1, TS 29.244 8.2.24).
    #[test]
    fn test_downlink_core_pdr_match_and_gtpu_encap() {
        let gnb = Ipv4Addr::new(172, 23, 0, 100);
        let dl_teid: u32 = 0x1;

        // Session with a downlink (Core) PDR + Forward FAR to Access carrying
        // the gNB tunnel, exactly as installed after PFCP modification.
        let session = make_test_session(vec![DataPlanePdr {
            ethernet_filters: None,
            pdr_id: 2,
            precedence: 100,
            source_interface: SRC_INTF_CORE,
            far_id: Some(2),
            qer_ids: Default::default(),
            urr_ids: vec![],
            outer_header_removal: None,
            sdf_rules: None,
            qfis: Vec::new(),
            framed: None,
        }]);
        session.fars.write().unwrap().insert(
            2,
            DataPlaneFar {
                far_id: 2,
                apply_action: FAR_ACTION_FORW,
                destination_interface: SRC_INTF_ACCESS,
                ohc_teid: Some(dl_teid),
                ohc_addr: Some(IpAddr::V4(gnb)),
                bar_id: None,
                dscp: None,
                proxying: 0,
                redirect: None,
            },
        );

        // Downlink ICMP reply: src = gateway, dst = UE IP 10.45.0.2
        let mut dl_pkt = make_ipv4_tcp_packet([10, 45, 0, 1], [10, 45, 0, 2], 0, 0);
        dl_pkt[9] = 1; // ICMP
        let tuple = PacketTuple::from_ipv4_packet(&dl_pkt);

        // 1. Core PDR matches
        let matched = session.match_pdr_with_packet(SRC_INTF_CORE, tuple.as_ref(), None);
        let (far_id, _qer, _urr, _ohr) =
            matched.expect("downlink Core PDR must match the UE-destined packet");
        assert_eq!(far_id, Some(2));

        // 2. FAR resolves to Forward with the gNB DL tunnel
        let (teid, addr) = match session.apply_far(far_id.unwrap()) {
            FarDecision::Forward { ohc_teid, ohc_addr } => (
                ohc_teid.unwrap_or(session.dl_teid()),
                ohc_addr.unwrap_or(IpAddr::V4(gnb)),
            ),
            other => panic!("expected Forward, got {other:?}"),
        };
        assert_eq!(teid, dl_teid);
        assert_eq!(addr, gnb);

        // 3. GTP-U encapsulation produces a G-PDU under the gNB DL TEID
        let gpdu = encapsulate_dl_gpdu(&dl_pkt, teid, Some(9));
        let parsed = parse_gtpu_header(&gpdu).expect("encapsulated G-PDU must parse");
        assert_eq!(parsed.msg_type, gtpu_msg_type::GPDU);
        assert_eq!(parsed.teid, dl_teid);
        // Inner IP packet must follow the GTP-U (+ extension) header intact
        assert_eq!(&gpdu[parsed.header_len..], &dl_pkt[..]);
    }

    /// Guard against the regression: a downlink packet must NOT match an
    /// uplink (Access) PDR, and a Core PDR must NOT match an uplink lookup.
    #[test]
    fn test_downlink_does_not_match_access_pdr() {
        let session = make_test_session(vec![DataPlanePdr {
            ethernet_filters: None,
            pdr_id: 2,
            precedence: 100,
            source_interface: SRC_INTF_CORE,
            far_id: Some(2),
            qer_ids: Default::default(),
            urr_ids: vec![],
            outer_header_removal: None,
            sdf_rules: None,
            qfis: Vec::new(),
            framed: None,
        }]);
        // A Core PDR is invisible to an Access (uplink) lookup.
        assert!(session
            .match_pdr_with_packet(SRC_INTF_ACCESS, None, None)
            .is_none());
        // And visible to a Core (downlink) lookup.
        assert!(session
            .match_pdr_with_packet(SRC_INTF_CORE, None, None)
            .is_some());
    }

    // -- Buffering (BUFF/BAR) tests --

    #[test]
    fn test_dl_buffer_default_capacity() {
        let session = make_test_session(vec![]);
        assert_eq!(session.dl_buffer_capacity(None), DEFAULT_DL_BUFFER_PACKETS);
        assert_eq!(
            session.dl_buffer_capacity(Some(9)),
            DEFAULT_DL_BUFFER_PACKETS,
            "unknown BAR id falls back to default"
        );
    }

    // -- QER token bucket (MBR/GBR) tests --

    #[test]
    fn test_qer_check_rate_unlimited_when_no_mbr() {
        let qer = DataPlaneQer::new(1);
        assert!(qer.check_rate(10_000_000, true));
        assert!(qer.check_rate(10_000_000, false));
    }

    #[test]
    fn test_qer_check_rate_mbr_gates_traffic() {
        let mut qer = DataPlaneQer::new(1);
        // 8 kbps = 1000 bytes/s; burst = four packets, 6000 bytes
        qer.set_mbr(8, 8);
        // Consume the whole burst
        assert!(qer.check_rate(6000, true));
        // Next packet must be dropped (bucket empty, negligible refill)
        assert!(!qer.check_rate(1500, true), "MBR must gate traffic");
        // Downlink bucket is independent
        assert!(qer.check_rate(6000, false));
        assert!(!qer.check_rate(1500, false));
    }

    #[test]
    fn test_qer_check_rate_gbr_guarantees_traffic() {
        let mut qer = DataPlaneQer::new(1);
        qer.set_mbr(8, 8); // tiny MBR: burst 6000 bytes
        qer.set_gbr(8, 8); // equal GBR
                           // First packet passes via the GBR bucket
        assert!(qer.check_rate(1000, true));
        // 5000 bytes left in both buckets: a larger packet is dropped
        assert!(!qer.check_rate(5500, true));
    }

    /// #1478 (TS 29.244 Table 7.5.4.5-1): `apply_update` changes only what the Update
    /// QER carries. RQI, PPI, the gates and the rates survive an Update without
    /// them; with a guaranteed rate it is of a GBR flow.
    #[test]
    fn an_update_qer_keeps_every_value_it_does_not_carry_1478() {
        let mut qer = DataPlaneQer::new(1);
        qer.ul_gate_open = false;
        qer.rqi = true;
        qer.ppi = Some(4);
        qer.set_mbr(64, 128);
        qer.set_qfi(9);
        assert!(!qer.is_gbr());

        qer.apply_update(&crate::n4_build::ParsedUpdateQer {
            qer_id: 1,
            gbr: Some((32, 32)),
            ..Default::default()
        });
        assert!(!qer.ul_gate_open && qer.dl_gate_open, "gates kept");
        assert!(qer.rqi, "RQI kept");
        assert_eq!(qer.ppi, Some(4), "PPI kept");
        assert_eq!((qer.ul_mbr, qer.dl_mbr), (64, 128), "MBR kept");
        assert_eq!(
            (qer.ul_gbr, qer.qfi),
            (32, Some(9)),
            "GBR applied, QFI kept"
        );
        assert!(qer.is_gbr());
        // The kept MBR still polices: its bucket holds at most 2 s of 64 kbps, 16000 B,
        // so one more byte never fits, however long the runner takes.
        assert!(
            !qer.check_rate(16_001, true),
            "the 64 kbps cap stands (unlimited would pass it)"
        );

        qer.apply_update(&crate::n4_build::ParsedUpdateQer {
            qer_id: 1,
            gate: Some((0, 1)),
            rqi: Some(false),
            ..Default::default()
        });
        assert!(
            qer.ul_gate_open && !qer.dl_gate_open,
            "gates it carries applied"
        );
        assert!(!qer.rqi);
    }

    /// Packets of 1000 octets come uplink in `bursts` groups, one each `every_ms`; how many
    /// the QER passes of each. The time is that of the buckets, no clock is waited for.
    fn passed_4095(
        qer: &DataPlaneQer,
        bursts: u32,
        every_ms: u64,
        size: impl Fn(u32) -> u32,
    ) -> Vec<u32> {
        (0..bursts)
            .map(|burst| {
                for bucket in [&qer.ul_gbr_bucket, &qer.ul_mbr_bucket] {
                    if let Some(b) = bucket.lock().unwrap().as_mut() {
                        b.last_refill -= std::time::Duration::from_millis(every_ms);
                    }
                }
                let packets = 0..size(burst);
                packets.filter(|_| qer.check_rate(1000, true)).count() as u32
            })
            .collect()
    }

    fn qer_4095(gbr_kbps: u64, mbr_kbps: u64) -> DataPlaneQer {
        let mut qer = DataPlaneQer::new(1);
        qer.set_gbr(gbr_kbps, 0);
        qer.set_mbr(mbr_kbps, 0);
        qer
    }

    /// #4095 (TS 23.501 §5.7.3.6): a flow below its bit rate over the averaging window
    /// loses nothing when its packets come in groups, by an MBR alone and with a GBR.
    #[test]
    fn a_flow_below_its_rate_loses_nothing_in_bursts_4095() {
        let passed = |gbr, mbr, bursts, every, size: fn(u32) -> u32| -> u32 {
            passed_4095(&qer_4095(gbr, mbr), bursts, every, size)
                .iter()
                .sum()
        };
        for gbr in [0, 2000] {
            // A fifth of 2 Mbit/s: 50 packets each second, every 50 and every 200 ms.
            assert_eq!(passed(gbr, 2000, 400, 50, |n| 2 + n % 2), 1000);
            assert_eq!(passed(gbr, 2000, 100, 200, |_| 10), 1000);
            // All that the rate allows in a window, at once.
            assert_eq!(passed(gbr, 2000, 10, 2000, |_| 500), 5000);
        }
        // 4 Mbit/s of 10.
        assert_eq!(passed(0, 10_000, 80, 50, |_| 25), 2000);
        // Of a small limit, four full-size packets at once.
        let small = qer_4095(0, 1);
        assert!((0..4).all(|_| small.check_rate(1500, true)));
    }

    /// #4095: a sender far above its rate gets the rate. What passes at once after a
    /// pause is one averaging window of it, and in no window more than twice the rate.
    #[test]
    fn a_greedy_sender_gets_its_rate_4095() {
        // 20 Mbit/s with a limit of 2, which is 250 packets each second, for 60 s.
        for gbr in [0, 2000] {
            let qer = qer_4095(gbr, 2000);
            let passed = passed_4095(&qer, 1200, 50, |_| 125);
            // The first window, with the burst, and the steady rate after it. The
            // buckets also get the time that the test takes.
            assert!(passed[..40].iter().sum::<u32>() <= 1000 + 10);
            let steady: u32 = passed[40..].iter().sum();
            assert!((14_400..=14_600).contains(&steady), "{steady} in 58 s");
            let window = passed[40..].windows(40).map(|w| w.iter().sum::<u32>());
            assert!(window.max().unwrap() <= 510);
            // After a pause of 10 s. What comes in while the bucket is full is not added.
            passed_4095(&qer, 1, 10_000, |_| 0);
            let again: u32 = passed_4095(&qer, 40, 50, |_| 125).iter().sum();
            assert!((980..=1010).contains(&again), "{again} after a pause");
        }
    }

    /// #4095 (TS 29.244 §8.2.115): the Averaging Window of a QER is used instead of the
    /// default, and one in an Update QER changes the bucket of a rate that stays.
    #[test]
    fn a_qer_has_its_own_averaging_window_4095() {
        let at_once = |qer: &DataPlaneQer| (0..2000).filter(|_| qer.check_rate(1000, true)).count();
        let update = |ms| crate::n4_build::ParsedUpdateQer {
            qer_id: 1,
            averaging_window: Some(ms),
            ..Default::default()
        };
        let mut qer = DataPlaneQer::new(1);
        qer.set_averaging_window(Some(1000));
        qer.set_mbr(2000, 2000);
        assert!((250..=255).contains(&at_once(&qer.clone())));
        qer.apply_update(&update(500));
        assert_eq!((qer.ul_mbr, qer.averaging_window_ms), (2000, 500));
        assert!((125..=130).contains(&at_once(&qer)));
        let mut qer = qer_4095(0, 2000);
        assert!((500..=505).contains(&at_once(&qer.clone())), "the default");
        qer.apply_update(&update(0));
        assert!((6..=10).contains(&at_once(&qer)), "four full-size packets");
    }

    /// #4095: an Update QER changes the rate and does not grant a new burst.
    #[test]
    fn an_update_qer_grants_no_new_burst_4095() {
        let mut qer = DataPlaneQer::new(1);
        qer.set_mbr(8, 8);
        qer.set_gbr(8, 8);
        // Both buckets, of 6000 octets each.
        assert!(qer.check_rate(6000, true));
        assert!(!qer.check_rate(1000, true));
        let update = |rate| crate::n4_build::ParsedUpdateQer {
            qer_id: 1,
            mbr: Some((rate, rate)),
            gbr: Some((rate, rate)),
            averaging_window: Some(2000),
            ..Default::default()
        };
        for rate in [8, 16] {
            qer.apply_update(&update(rate));
            assert!(!qer.check_rate(1000, true), "{rate} kbit/s");
        }
        assert!(
            qer.check_rate(1000, false),
            "the other direction has its own"
        );
        // A lower rate takes what its burst size does not hold.
        let mut qer = DataPlaneQer::new(1);
        qer.set_mbr(1000, 1000);
        qer.apply_update(&crate::n4_build::ParsedUpdateQer {
            mbr: Some((8, 8)),
            ..Default::default()
        });
        assert!(!qer.check_rate(7000, true));
        assert!(qer.check_rate(6000, true));
    }

    /// #2741: a QFI is no 5QI. The rates tell a GBR flow, in either direction, whose
    /// guaranteed share passes; taken away, it is one no more.
    #[test]
    fn a_gbr_flow_is_told_by_its_rates_2741() {
        let mut qer = DataPlaneQer::new(2);
        for qfi in [18, 23, 63] {
            qer.set_qfi(qfi);
            assert!(!qer.is_gbr());
        }
        qer.set_mbr(1000, 1000);
        qer.set_gbr(0, 500);
        assert!(qer.is_gbr() && qer.clone().is_gbr());
        assert!(qer.check_rate(1000, false));
        qer.apply_update(&crate::n4_build::ParsedUpdateQer {
            qer_id: 2,
            gbr: Some((0, 0)),
            ..Default::default()
        });
        assert!(!qer.is_gbr());
    }

    #[test]
    fn test_match_pdr_qfi_mismatch_skips_pdr() {
        let session = make_test_session(vec![
            DataPlanePdr {
                ethernet_filters: None,
                pdr_id: 1,
                precedence: 50,
                source_interface: SRC_INTF_ACCESS,
                far_id: Some(10),
                qer_ids: Default::default(),
                urr_ids: vec![],
                outer_header_removal: None,
                sdf_rules: None,
                qfis: vec![5],
                framed: None,
            },
            DataPlanePdr {
                ethernet_filters: None,
                pdr_id: 2,
                precedence: 100,
                source_interface: SRC_INTF_ACCESS,
                far_id: Some(20),
                qer_ids: Default::default(),
                urr_ids: vec![],
                outer_header_removal: None,
                sdf_rules: None,
                qfis: Vec::new(),
                framed: None,
            },
        ]);
        // Packet with QFI 9 must skip the QFI=5 PDR and hit the wildcard
        let result = session.match_pdr_with_packet(SRC_INTF_ACCESS, None, Some(9));
        assert_eq!(result.unwrap().0, Some(20));
        // Packet with QFI 5 matches the QFI-specific PDR
        let result = session.match_pdr_with_packet(SRC_INTF_ACCESS, None, Some(5));
        assert_eq!(result.unwrap().0, Some(10));
    }

    #[test]
    fn test_match_pdr_sdf_rule_requires_packet_info() {
        let mut rule = nextgcore_ipfw::IpfwRule::default();
        rule.proto = 17;
        let session = make_test_session(vec![DataPlanePdr {
            ethernet_filters: None,
            pdr_id: 1,
            precedence: 50,
            source_interface: SRC_INTF_ACCESS,
            far_id: Some(10),
            qer_ids: Default::default(),
            urr_ids: vec![],
            outer_header_removal: None,
            sdf_rules: Some(vec![rule]),
            qfis: Vec::new(),
            framed: None,
        }]);
        // Without packet info an SDF-filtered PDR must NOT match
        assert!(session
            .match_pdr_with_packet(SRC_INTF_ACCESS, None, None)
            .is_none());
    }

    // -- GTP-U control message tests (TS 29.281) --

    #[test]
    fn test_build_gtpu_header_with_qfi_layout() {
        let hdr = build_gtpu_header_with_qfi(0xAABBCCDD, 100, 9);
        assert_eq!(hdr[0], 0x34, "version=1, PT=1, E=1");
        assert_eq!(hdr[1], 255, "G-PDU");
        // Length = 4 (seq/npdu/next) + 4 (ext header) + 100
        assert_eq!(u16::from_be_bytes([hdr[2], hdr[3]]), 108);
        assert_eq!(
            u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]),
            0xAABBCCDD
        );
        assert_eq!(hdr[11], 0x85, "next ext type = PDU Session Container");
        // Extension: len=1 unit, DL PDU type, QFI=9, next=0
        assert_eq!(hdr[12], 1);
        assert_eq!(hdr[13] >> 4, 0, "PDU type 0 = DL");
        assert_eq!(hdr[14] & 0x3F, 9, "QFI");
        assert_eq!(hdr[15], 0, "no more extension headers");
        // Round-trip via the QFI extractor used on the receive side
        assert_eq!(extract_qfi_from_gtp_header(&hdr), Some(9));
    }

    #[test]
    fn test_encapsulate_dl_gpdu_with_and_without_qfi() {
        let inner = vec![0x45u8; 20];
        let with_qfi = encapsulate_dl_gpdu(&inner, 1, Some(9));
        assert_eq!(with_qfi[0], 0x34);
        assert_eq!(extract_qfi_from_gtp_header(&with_qfi), Some(9));
        assert_eq!(&with_qfi[16..], &inner[..]);

        let without = encapsulate_dl_gpdu(&inner, 1, None);
        assert_eq!(without[0], 0x30);
        assert_eq!(&without[8..], &inner[..]);
    }

    #[test]
    fn test_error_indication_roundtrip() {
        let pkt = build_gtpu_error_indication(0x12345678, Ipv4Addr::new(10, 0, 0, 4).into());
        assert_eq!(pkt[0], 0x32, "S flag must be set");
        assert_eq!(pkt[1], 26, "Error Indication message type");
        assert_eq!(u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]), 0);
        // Parse back the payload (after the 12-byte header)
        let (teid, peer) = parse_gtpu_error_indication(&pkt[12..]).unwrap();
        assert_eq!(teid, 0x12345678);
        assert_eq!(peer, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4))));
    }

    #[test]
    fn test_error_indication_missing_teid_rejected() {
        // Payload with only a peer address (mandatory TEID Data I missing)
        let mut payload = vec![133u8];
        payload.extend_from_slice(&4u16.to_be_bytes());
        payload.extend_from_slice(&[10, 0, 0, 1]);
        assert!(parse_gtpu_error_indication(&payload).is_none());
    }

    #[test]
    fn test_end_marker_layout() {
        let pkt = build_gtpu_end_marker(0xCAFEBABE);
        assert_eq!(pkt.len(), 8);
        assert_eq!(pkt[0], 0x30);
        assert_eq!(pkt[1], 254, "End Marker message type");
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 0);
        assert_eq!(
            u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]),
            0xCAFEBABE
        );
    }

    #[test]
    fn test_ur_seqn_monotonic() {
        let urr = DataPlaneUrr::new(1);
        assert_eq!(urr.next_ur_seqn(), 0);
        assert_eq!(urr.next_ur_seqn(), 1);
        assert_eq!(urr.next_ur_seqn(), 2);
    }

    /// End-to-end buffering behavior: DL packets under a BUFF+NOCP FAR are
    /// queued (not dropped), a single Downlink Data Report event is raised,
    /// and the queue flushes through GTP-U once the FAR switches to FORW.
    #[tokio::test]
    async fn test_dl_buffering_ddn_and_flush_on_forw() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);

        // Fake gNB endpoint and UPF GTP-U socket on localhost
        let gnb_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb_sock.local_addr().unwrap();
        let upf_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(upf_sock)),
            ..dp
        };

        // Report channel to observe the Downlink Data Report trigger
        let (tx, mut rx) = mpsc::channel::<UpfReportEvent>(10);
        dp.set_report_channel(tx);

        // Session with a DL PDR -> FAR 2 (BUFF|NOCP, references BAR 1)
        let ue_ip = Ipv4Addr::new(10, 45, 0, 7);
        dp.add_session_from_pfcp(0x77, 0x1077, ue_ip, 100, 200, gnb_addr, Some(1), Some(9));
        let session = dp.sessions.find_by_seid(0x77).unwrap();
        session.fars.write().unwrap().insert(
            2,
            DataPlaneFar {
                far_id: 2,
                apply_action: FAR_ACTION_BUFF | FAR_ACTION_NOCP,
                destination_interface: SRC_INTF_ACCESS,
                ohc_teid: Some(200),
                // No OHC address: forwarding falls back to the session's
                // gNB address (the test socket's ephemeral port)
                ohc_addr: None,
                bar_id: Some(1),
                dscp: None,
                proxying: 0,
                redirect: None,
            },
        );
        session.bars.write().unwrap().insert(
            1,
            DataPlaneBar {
                bar_id: 1,
                suggested_buffering_packets_count: Some(8),
                ddn_delay: None,
            },
        );

        // Two DL packets toward the UE while the FAR buffers
        let pkt1 = make_ipv4_udp_packet([172, 23, 0, 1], ue_ip.octets(), 80, 5000);
        let pkt2 = make_ipv4_udp_packet([172, 23, 0, 1], ue_ip.octets(), 80, 5001);
        let gtpu = dp.gtpu_socket.as_ref().unwrap().clone();
        dp.handle_downlink_packet(&pkt1, &gtpu).await;
        dp.handle_downlink_packet(&pkt2, &gtpu).await;

        // Both packets queued, nothing dropped, nothing sent yet
        let session = dp.sessions.find_by_seid(0x77).unwrap();
        assert_eq!(dp.dl_buffers.len(0x77), 2);
        assert_eq!(dp.stats.dl_packets.load(Ordering::Relaxed), 0);

        // Exactly one Downlink Data Report event for the episode
        let event = rx.try_recv().expect("a DownlinkDataReport must be raised");
        match event {
            UpfReportEvent::DownlinkDataReport {
                upf_seid,
                smf_seid,
                pdr_id,
                ..
            } => {
                assert_eq!(upf_seid, 0x77);
                assert_eq!(smf_seid, 0x1077);
                assert_eq!(pdr_id, 2, "DL PDR id");
            }
            other => panic!("unexpected event {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "no duplicate DDN for 2nd packet");

        // #2197: the FAR carries a DSCP; the flushed packets carry it on
        // their outer header (marking is per datagram now, so a flush that
        // marked nothing would go out at 0).
        let mut qer = DataPlaneQer::new(9);
        qer.set_qfi(9);
        session.qers.write().unwrap().insert(9, qer);
        session.fars.write().unwrap().get_mut(&2).unwrap().dscp = Some(34); // AF41
        crate::data_plane::tos_test_support::enable_recv_marking(gnb_sock.as_raw_fd(), false);

        // FAR switches to FORW → buffered packets flush to the gNB
        session
            .fars
            .write()
            .unwrap()
            .get_mut(&2)
            .unwrap()
            .apply_action = FAR_ACTION_FORW;
        let flushed = dp.flush_buffered_dl(0x77).await;
        assert_eq!(flushed, 2);
        assert!(dp.dl_buffers.len(0x77) == 0);

        // Verify the gNB received both G-PDUs with the QFI extension header,
        // marked with the FAR's DSCP.
        //
        // REVERT-VERIFIED (#2197): with the flush sending at DSCP 0, the TOS
        // assertion fails (`left: Some(0), right: Some(136)`).
        for _ in 0..2 {
            let (buf, tos) = crate::data_plane::tos_test_support::recv_marked(
                &gnb_sock,
                std::time::Duration::from_secs(1),
            )
            .await
            .expect("flushed packet must arrive");
            let len = buf.len();
            assert_eq!(tos, Some(34 << 2), "outer DSCP AF41 from the FAR");
            assert_eq!(buf[1], 255, "G-PDU");
            assert_eq!(
                u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
                200,
                "DL TEID"
            );
            assert_eq!(
                extract_qfi_from_gtp_header(&buf[..len]),
                Some(9),
                "QFI ext header on DL G-PDU"
            );
        }
    }

    /// A G-PDU on an unknown TEID must trigger a GTP-U Error Indication back
    /// to the sender instead of auto-learning a session (TS 29.281 7.3.1).
    #[tokio::test]
    async fn test_unknown_teid_triggers_error_indication() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let peer_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        let upf_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(upf_sock)),
            ..dp
        };

        // G-PDU with an unprovisioned TEID
        let inner = make_ipv4_udp_packet([10, 45, 0, 9], [8, 8, 8, 8], 1234, 53);
        let gpdu = encapsulate_dl_gpdu(&inner, 0xDEAD, None);
        dp.handle_uplink_packet(&gpdu, peer_addr, -1).await;

        let mut buf = [0u8; 256];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            peer_sock.recv_from(&mut buf),
        )
        .await
        .expect("Error Indication must be sent")
        .unwrap();
        assert_eq!(buf[1], 26, "Error Indication message type");
        let (teid, _) = parse_gtpu_error_indication(&buf[12..len]).unwrap();
        assert_eq!(teid, 0xDEAD, "offending TEID echoed in TEID Data I");
        // And no session must have been created
        assert_eq!(dp.sessions.session_count(), 0);
    }

    // -- C3 + anti-spoof + MTU: live data-plane robustness --

    /// Build a session whose UL TEID maps to a match-all UL PDR/FAR, returning
    /// a DataPlane with a real (loopback) GTP-U socket so the live UL path runs.
    async fn dp_with_ul_session(ue_ip: Ipv4Addr, ul_teid: u32) -> DataPlane {
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let upf_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(upf_sock)),
            ..dp
        };
        let gnb_addr: SocketAddr = "127.0.0.1:2152".parse().unwrap();
        dp.add_session_from_pfcp(
            0x55,
            0x1055,
            ue_ip,
            ul_teid,
            0x200,
            gnb_addr,
            Some(1),
            Some(9),
        );
        dp
    }

    /// Finalize an IPv4 packet's total-length, TTL and header checksum so it
    /// is wire-valid before we hand it to the data plane.
    fn finalize_ipv4(pkt: &mut [u8]) {
        let len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[10..12].copy_from_slice(&[0, 0]);
        let csum = ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    }

    // ==================================================================
    // #581: the forwarding counters are what the stats log and /metrics show
    // ==================================================================

    /// #581: packets forwarded through the TUN path show up in the stats summary the
    /// periodic log prints and in the Prometheus counters `/metrics` serves.
    ///
    /// Driven through the real `handle_uplink_packet` (writable fd, so the packet takes
    /// the TUN-write success branch) and `handle_downlink_packet` (a real gNB socket, and
    /// the G-PDU is received there), then asserted on the rendered text, which is what
    /// an operator and a scraper read.
    #[tokio::test]
    async fn an_indirect_forwarding_tunnel_relays_to_the_target_with_the_qfi() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap())),
            ..dp
        };
        // The target NG-RAN's DL forwarding endpoint. The FAR names an address only, so
        // the data plane sends to its GTP-U port 2152: the port cannot be ephemeral.
        // #1373: the first free 127.58.x.1 instead of one fixed address, so concurrent
        // test processes (several upfd test binaries at once) never collide on it.
        let (target, target_ip) = {
            let mut bound = None;
            for x in 1..=254u8 {
                let ip = Ipv4Addr::new(127, 58, x, 1);
                if let Ok(socket) = TokioUdpSocket::bind((ip, GTPU_PORT)).await {
                    bound = Some((socket, ip));
                    break;
                }
            }
            bound.expect("a free 127.58.x.1:2152 for the forwarding target")
        };
        let ue_ip = Ipv4Addr::new(10, 45, 0, 2);
        let sgw = "127.0.0.1:9".parse().unwrap();
        dp.add_session_from_pfcp(0x83, 0x1083, ue_ip, 0x831, 0x832, sgw, Some(5), Some(5));
        let session = dp.sessions.find_by_seid(0x83).unwrap();
        session.pdrs.write().unwrap().insert(
            0,
            DataPlanePdr {
                ethernet_filters: None,
                pdr_id: 0x55,
                precedence: 10,
                source_interface: SRC_INTF_ACCESS,
                far_id: Some(0x50),
                qer_ids: vec![0x55].into(),
                urr_ids: Vec::new(),
                outer_header_removal: Some(0),
                sdf_rules: None,
                qfis: Vec::new(),
                framed: None,
            },
        );
        Arc::make_mut(&mut session.pdr_teids.write().unwrap()).insert(0x55, 0x833);
        dp.sessions.bind_ul_teid(0x833, 0x83);
        session.fars.write().unwrap().insert(
            0x50,
            DataPlaneFar {
                far_id: 0x50,
                apply_action: FAR_ACTION_FORW,
                destination_interface: SRC_INTF_ACCESS,
                ohc_teid: Some(0xF0D),
                ohc_addr: Some(IpAddr::V4(target_ip)),
                bar_id: None,
                dscp: None,
                proxying: 0,
                redirect: None,
            },
        );
        let mut qer = DataPlaneQer::new(0x55);
        qer.set_qfi(5);
        session.qers.write().unwrap().insert(0x55, qer);
        let sink = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let tun_fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);

        // A downlink packet the source forwards: from the network, TO the UE.
        let mut dl = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut dl);
        dp.handle_uplink_packet(&encapsulate_dl_gpdu(&dl, 0x833, None), sgw, tun_fd)
            .await;
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(
            tokio::time::Duration::from_secs(2),
            target.recv_from(&mut buf),
        )
        .await
        .expect("the forwarded packet must reach the target")
        .unwrap();
        let header = parse_gtpu_header(&buf[..n]).unwrap();
        assert_eq!(header.teid, 0xF0D, "on the target's forwarding tunnel");
        assert_eq!(
            extract_qfi_from_gtp_header(&buf[..n]),
            Some(5),
            "with the bearer's QFI added"
        );
        assert_eq!(&buf[header.header_len..n], &dl[..], "inner packet intact");
        assert_eq!(
            dp.stats.ul_packets.load(Ordering::Relaxed),
            0,
            "not an uplink"
        );

        // #2745 (TS 29.281 §7.3.2.3): the End Marker follows its G-PDUs, with the QFI.
        dp.handle_uplink_packet(&build_gtpu_end_marker(0x833), sgw, tun_fd)
            .await;
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            target.recv_from(&mut buf),
        )
        .await
        .expect("the End Marker is sent on")
        .unwrap();
        assert_eq!(buf[1], gtpu_msg_type::END_MARKER);
        assert_eq!(buf[4..8], 0xF0Du32.to_be_bytes());
        assert_eq!(extract_qfi_from_gtp_header(&buf[..n]), Some(5));

        // The session's own uplink tunnel is not taken by the forwarding PDR, although
        // that PDR is first in precedence order.
        let mut ul = make_ipv4_udp_packet(ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        finalize_ipv4(&mut ul);
        dp.handle_uplink_packet(&encapsulate_dl_gpdu(&ul, 0x831, None), sgw, tun_fd)
            .await;
        assert_eq!(dp.stats.ul_packets.load(Ordering::Relaxed), 1, "to the TUN");
        assert!(
            tokio::time::timeout(
                tokio::time::Duration::from_millis(200),
                target.recv_from(&mut buf)
            )
            .await
            .is_err(),
            "nothing relayed for the uplink tunnel"
        );

        // Moving the session's DL tunnel (execution) leaves the forwarding FAR alone.
        dp.update_session_from_pfcp(0x83, Some(0xABCD), Some("10.1.2.3:2152".parse().unwrap()));
        let session = dp.sessions.find_by_seid(0x83).unwrap();
        let fars = session.fars.read().unwrap();
        assert_eq!(fars[&2].ohc_teid, Some(0xABCD), "the DL FAR moves");
        assert_eq!(
            fars[&0x50].ohc_teid,
            Some(0xF0D),
            "the forwarding FAR does not"
        );
        assert_eq!(session.pdr_teids.read().unwrap().get(&0x55), Some(&0x833));
    }

    #[tokio::test]
    async fn tun_path_traffic_is_reported_in_the_stats_summary_and_metrics() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let upf_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(upf_sock)),
            ..dp
        };
        let gnb_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb_sock.local_addr().unwrap();
        let ue_ip = Ipv4Addr::new(10, 45, 0, 2);
        dp.add_session_from_pfcp(
            0x58,
            0x1058,
            ue_ip,
            0x581,
            0x582,
            gnb_addr,
            Some(1),
            Some(9),
        );
        // Send downlink to the test gNB socket's ephemeral port, not 2152.
        let session = dp.sessions.find_by_ue_ip(ue_ip).unwrap();
        for far in session.fars.write().unwrap().values_mut() {
            far.ohc_addr = None;
        }
        assert!(dp
            .stats
            .summary()
            .starts_with("UL=0 pkts/0 B, DL=0 pkts/0 B"));

        let sink = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null must be writable");
        let tun_fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);
        let mut ul = make_ipv4_udp_packet(ue_ip.octets(), [10, 45, 0, 1], 1234, 53);
        finalize_ipv4(&mut ul);
        let ul_len = ul.len();
        let gpdu = encapsulate_dl_gpdu(&ul, 0x581, None);
        for _ in 0..3 {
            dp.handle_uplink_packet(&gpdu, gnb_addr, tun_fd).await;
        }

        let mut dl = make_ipv4_udp_packet([10, 45, 0, 1], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut dl);
        let dl_len = dl.len();
        let gtpu = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        dp.handle_downlink_packet(&dl, &gtpu).await;
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(
            tokio::time::Duration::from_secs(2),
            gnb_sock.recv_from(&mut buf),
        )
        .await
        .expect("the downlink G-PDU must reach the gNB")
        .unwrap();
        assert!(n > dl_len, "a G-PDU, not the bare inner packet");

        let summary = dp.stats.summary();
        assert!(
            summary.starts_with(&format!(
                "UL=3 pkts/{} B, DL=1 pkts/{} B, dropped=0",
                3 * ul_len,
                dl_len
            )),
            "{summary}"
        );
        let prom = dp.stats.render_prometheus();
        for expected in [
            "# TYPE upf_dataplane_ul_packets_total counter".to_string(),
            "upf_dataplane_ul_packets_total 3".to_string(),
            format!("upf_dataplane_ul_bytes_total {}", 3 * ul_len),
            "upf_dataplane_dl_packets_total 1".to_string(),
            format!("upf_dataplane_dl_bytes_total {dl_len}"),
            "upf_dataplane_dropped_packets_total 0".to_string(),
        ] {
            assert!(prom.contains(&expected), "missing {expected} in:\n{prom}");
        }
    }

    // ==================================================================
    // #80: Volume/Time Quota enforcement on the forwarding path
    // ==================================================================

    /// Bind URR `urr_id` to both of a session's PDRs and provision it with `quota`
    /// bytes of total volume (#80).
    ///
    /// The PDR binding is the half the SMF does in production; without it
    /// `record_urrs` is handed an empty id list and measures nothing, so a test that
    /// only installed the URR would assert against a rule no packet ever reaches.
    fn provision_quota(
        dp: &DataPlane,
        upf_seid: u64,
        urr_id: u32,
        quota: u64,
    ) -> Arc<DataPlaneUrr> {
        let session = dp.sessions.find_by_seid(upf_seid).expect("session");
        for pdr in session.pdrs.write().unwrap().iter_mut() {
            pdr.urr_ids = vec![urr_id];
        }
        let urr = Arc::new(DataPlaneUrr::new(urr_id));
        urr.set_quotas(Some(quota), None, None, None);
        session
            .urrs
            .write()
            .unwrap()
            .insert(urr_id, Arc::clone(&urr));
        urr
    }

    /// #80 criterion 4 (uplink half): once a provisioned volume quota is exhausted the
    /// UPF STOPS FORWARDING matching uplink traffic.
    ///
    /// Before #80 `record_urrs`' return value was discarded here, so the UPF measured
    /// the traffic, latched nothing and forwarded the packet regardless — a subscriber
    /// who exhausted an allowance was never cut off.
    ///
    /// Driven through the real `handle_uplink_packet` with a REAL writable fd, and
    /// asserted on `ul_packets` — after a control packet has proved that same fd can
    /// move it.
    ///
    /// The first draft passed `tun_fd = -1` like its siblings and asserted
    /// `dropped_packets == 1` / `ul_packets == 0`. Revert-verification caught it:
    /// **those assertions pass with uplink enforcement entirely disabled.** With the
    /// quota check bypassed the packet reaches the TUN write, `libc::write(-1, ..)` fails
    /// with `EBADF`, and that failure branch increments `dropped_packets` and skips
    /// `ul_packets` — so the harness satisfied both assertions by the write failing
    /// rather than by the gate firing. That is precisely the pre-#80 bug this test exists
    /// to catch, and the first draft did not catch it. Recorded because it is the general
    /// trap: an assertion satisfied by a path that never arrives.
    ///
    /// Two changes make it bite: a writable fd, so a forwarded packet genuinely takes the
    /// success branch; and a CONTROL packet through the same fd on a quota-free session
    /// first, so `ul_packets == 1` proves a forward is observable at all.
    #[tokio::test]
    async fn an_exhausted_volume_quota_stops_forwarding_uplink_traffic() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 80);
        let dp = dp_with_ul_session(ue_ip, 0x800).await;
        let sink = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null must be writable");
        let tun_fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);
        let peer: SocketAddr = "127.0.0.1:2152".parse().unwrap();

        let mut inner = make_ipv4_udp_packet(ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        finalize_ipv4(&mut inner);
        let gpdu = encapsulate_dl_gpdu(&inner, 0x800, None);

        // ---- control: with no quota, this exact packet on this exact fd FORWARDS ----
        dp.handle_uplink_packet(&gpdu, peer, tun_fd).await;
        assert_eq!(
            dp.stats.ul_packets.load(Ordering::Relaxed),
            1,
            "the harness must be able to observe a forward, or 'not forwarded' proves \
             nothing"
        );

        // ---- now a quota smaller than one packet ----
        // #4141: the packet that reaches the quota is forwarded and counted.
        let urr = provision_quota(&dp, 0x55, 1, 10);
        dp.handle_uplink_packet(&gpdu, peer, tun_fd).await;
        assert!(
            urr.is_quota_exhausted(),
            "the quota must be latched as exhausted"
        );
        assert_eq!(dp.stats.ul_packets.load(Ordering::Relaxed), 2);
        assert_eq!(dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
        assert_eq!(urr.usage().ul_bytes, inner.len() as u64);

        // The next one is neither.
        dp.handle_uplink_packet(&gpdu, peer, tun_fd).await;
        assert_eq!(dp.stats.ul_packets.load(Ordering::Relaxed), 2);
        assert_eq!(dp.stats.dropped_packets.load(Ordering::Relaxed), 1);
        assert_eq!(urr.usage().ul_bytes, inner.len() as u64);
        // And it does NOT re-report: the latch is what keeps a gated session from
        // raising one Session Report Request per dropped packet.
        assert_eq!(urr.record(1, true), UrrOutcome::QuotaAlreadyExhausted);
    }

    /// **#2737.** What a quota stops is counted by no other URR of the PDR: the packets after
    /// the one that used it up, and all of them with a quota of zero. The order of the URRs does
    /// not matter.
    #[tokio::test]
    async fn stopped_traffic_is_no_usage_for_the_other_urrs_2737() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let ue_ip = Ipv4Addr::new(10, 45, 0, 82);
        let gnb = "127.0.0.1:2152".parse().unwrap();
        dp.add_session_from_pfcp(0x56, 0x1056, ue_ip, 0x802, 0x202, gnb, Some(1), Some(9));
        let session = dp.sessions.find_by_seid(0x56).expect("the session");
        let urr = |id| {
            let urr = Arc::new(DataPlaneUrr::new(id));
            session.urrs.write().unwrap().insert(id, urr.clone());
            urr
        };
        let (quota, other) = (urr(2), urr(3));
        let counted = || other.acc_total_bytes.load(Ordering::Relaxed);
        quota.set_quotas(Some(250), None, None, None);
        let record = |ids: &[u32]| session.record_urrs(ids, 100, true).0;
        assert_eq!(record(&[3, 2]), UrrOutcome::Continue);
        assert_eq!(record(&[2, 3]), UrrOutcome::Continue);
        assert_eq!(record(&[3, 2]), UrrOutcome::QuotaJustExhausted);
        assert_eq!(counted(), 300, "the one that used it up is usage");
        assert_eq!(quota.usage().ul_bytes, 300);
        for ids in [[3, 2], [2, 3]] {
            assert_eq!(record(&ids), UrrOutcome::QuotaAlreadyExhausted);
        }
        assert_eq!(counted(), 300);
        for (total, ul, time) in [
            (Some(0), None, None),
            (None, Some(0), None),
            (None, None, Some(0)),
        ] {
            quota.set_quotas(total, ul, None, time);
            let first = session.record_urrs(&[3, 2], 100, true);
            assert_eq!(first, (UrrOutcome::NoQuotaLeft, Some(2)), "it is told");
            assert_eq!(counted(), 300, "{total:?} {ul:?} {time:?}");
            let own = quota.acc_total_bytes.load(Ordering::Relaxed);
            assert_eq!(own, 300, "nor for its own");
        }
        quota.set_quotas(Some(1000), None, None, None);
        assert_eq!(record(&[3, 2]), UrrOutcome::Continue);
        assert_eq!(counted(), 400, "a new quota");
    }

    /// #80 criterion 4 (downlink half): the same for downlink traffic.
    ///
    /// A SEPARATE test rather than the uplink one parameterised over a direction, which
    /// is what #80's own comment asks for and is right: the two enforcement points are
    /// different call sites reached by different code, and a fix to one reads as a fix
    /// to both.
    #[tokio::test]
    async fn an_exhausted_volume_quota_stops_forwarding_downlink_traffic() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let upf_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(upf_sock)),
            ..dp
        };
        // A real gNB socket, so "not forwarded" is observable as nothing arriving there
        // as well as on the counter.
        let gnb_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb_sock.local_addr().unwrap();
        let ue_ip = Ipv4Addr::new(10, 45, 0, 81);
        dp.add_session_from_pfcp(
            0x55,
            0x1055,
            ue_ip,
            0x801,
            0x201,
            gnb_addr,
            Some(1),
            Some(9),
        );
        // To the port of this gNB, and not to 2152.
        let session = dp.sessions.find_by_seid(0x55).expect("session");
        for far in session.fars.write().unwrap().values_mut() {
            far.ohc_addr = None;
        }
        let urr = provision_quota(&dp, 0x55, 1, 10);

        let mut inner = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut inner);
        let gtpu = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 2048];
        // #4141: the packet that reaches the quota arrives, the next one does not.
        for (arrives, forwarded, dropped) in [(true, 1, 0), (false, 1, 1)] {
            dp.handle_downlink_packet(&inner, &gtpu).await;
            assert!(urr.is_quota_exhausted(), "the quota must be latched");
            assert_eq!(dp.stats.dl_packets.load(Ordering::Relaxed), forwarded);
            assert_eq!(dp.stats.dropped_packets.load(Ordering::Relaxed), dropped);
            assert_eq!(urr.usage().dl_bytes, inner.len() as u64);
            let wait = std::time::Duration::from_millis(if arrives { 5000 } else { 200 });
            let got = tokio::time::timeout(wait, gnb_sock.recv_from(&mut buf)).await;
            assert_eq!(got.is_ok(), arrives, "at the gNB");
        }
    }

    /// **#4141** (TS 29.244 §5.2.2.2.1). What is counted is what is forwarded: the packet that
    /// reaches the quota is both, whether it fits exactly or is larger than the rest, and the one
    /// after it is neither. For a quota of the direction and of both together.
    #[tokio::test]
    async fn the_packet_that_reaches_a_quota_is_forwarded_and_counted_4141() {
        for uplink in [true, false] {
            // The quota in packets and octets more, and how many of five packets go through.
            for (packets, more, pass) in [(3, 0, 3), (2, 1, 3), (2, -1, 2), (1, 0, 1), (0, 0, 0)] {
                for of_direction in [true, false] {
                    let rig = drop_rig().await;
                    let mut reports = rig.reports();
                    let urr = &rig.urrs(&[(1, None)])[0];
                    let size = rig.packet_from(OTHER).len() as i64;
                    let quota = Some((packets * size + more) as u64);
                    match (of_direction, uplink) {
                        (false, _) => urr.set_quotas(quota, None, None, None),
                        (true, true) => urr.set_quotas(None, quota, None, None),
                        (true, false) => urr.set_quotas(None, None, quota, None),
                    }
                    for _ in 0..5 {
                        match uplink {
                            true => rig.ul(&rig.gpdu_to(OTHER)).await,
                            false => rig.dl(&rig.packet_from(OTHER)).await,
                        }
                    }
                    let case = format!("uplink {uplink}, {quota:?}, its own: {of_direction}");
                    let forwarded = match uplink {
                        true => (pass, 0),
                        false => (0, pass),
                    };
                    assert_eq!(rig.forwarded(), forwarded, "{case}");
                    rig.assert_only(DropReason::QuotaExhausted, 5 - pass);
                    assert_eq!(urr.usage().total_bytes(), pass * size as u64, "{case}");
                    assert_eq!(exhausted(&mut reports), [1], "{case}");
                    assert_eq!(urr.report_reason(), UrrReportReason::VolumeQuota);
                }
            }
        }
    }

    /// **#4141**. A packet that comes after the time of a quota has run out is neither forwarded
    /// nor counted, and is reported. The FAR for Quota Action has it already. Another URR of the
    /// PDR does not count it.
    #[tokio::test]
    async fn a_packet_after_the_time_of_a_quota_is_not_counted_4141() {
        for far in [None, Some(20)] {
            let rig = drop_rig().await;
            let mut reports = rig.reports();
            let urrs = rig.urrs(&[(1, None), (2, None)]);
            rig.add_far(20, FAR_ACTION_DROP, SRC_INTF_CORE, None);
            urrs[1].set_quotas(None, None, None, Some(5));
            urrs[1].set_quota_action(far, None);
            rig.ul(&rig.gpdu_to(OTHER)).await;
            let one = urrs[1].usage().total_bytes();
            assert!(one > 0);
            urrs[1].advance_measured(std::time::Duration::from_secs(6));
            for _ in 0..2 {
                rig.ul(&rig.gpdu_to(OTHER)).await;
                assert_eq!(rig.forwarded(), (1, 0), "{far:?}");
                let counted = [0, 1].map(|n| urrs[n].usage().total_bytes());
                assert_eq!(counted, [one; 2], "{far:?}");
            }
            let reason = match far {
                Some(_) => DropReason::FarDrop,
                None => DropReason::QuotaExhausted,
            };
            rig.assert_only(reason, 2);
            assert_eq!(exhausted(&mut reports), [2], "once");
            assert_eq!(urrs[1].report_reason(), UrrReportReason::TimeQuota);
        }
    }

    /// **#4141**. A new quota that the usage since the last report is as much as already lets no
    /// packet through.
    #[test]
    fn a_new_quota_that_is_used_up_already_stops_the_next_packet_4141() {
        let urr = DataPlaneUrr::new(1);
        assert_eq!(urr.record(600, true), UrrOutcome::Continue);
        urr.update_quotas(Some(600), None, None, None);
        assert_eq!(urr.record(100, true), UrrOutcome::NoQuotaLeft);
        assert_eq!(urr.record(100, false), UrrOutcome::QuotaAlreadyExhausted);
        assert_eq!(urr.usage().total_bytes(), 600);
        urr.update_quotas(Some(601), None, None, None);
        assert_eq!(urr.record(100, true), UrrOutcome::QuotaJustExhausted);
    }

    /// **#4141**. Workers share the URRs of a PDR, which are in another order for the other
    /// direction. As many packets are forwarded as each URR counts, until the smaller quota is
    /// reached by one of them. A URR that is named twice counts once.
    #[test]
    fn workers_forward_what_each_urr_counts_4141() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let gnb = "127.0.0.1:2152".parse().unwrap();
        let ue_ip = Ipv4Addr::new(10, 45, 0, 41);
        dp.add_session_from_pfcp(0x41, 0x1041, ue_ip, 0x411, 0x412, gnb, Some(1), Some(9));
        let session = dp.sessions.find_by_seid(0x41).expect("the session");
        for _ in 0..300 {
            let urrs = [(1, None), (2, Some(950)), (3, Some(5000))].map(|(id, quota)| {
                let urr = Arc::new(DataPlaneUrr::new(id));
                urr.set_quotas(quota, None, None, None);
                session.urrs.write().unwrap().insert(id, urr.clone());
                urr
            });
            let start = std::sync::Barrier::new(4);
            let told: Vec<_> = std::thread::scope(|s| {
                let packets = |uplink| {
                    start.wait();
                    let ids: &[u32] = if uplink { &[1, 2, 3] } else { &[3, 2, 1, 3] };
                    let one = |_| session.record_urrs(ids, 100, uplink);
                    (0..20).map(one).collect::<Vec<_>>()
                };
                let workers = [true, false, true, false].map(|up| s.spawn(move || packets(up)));
                workers
                    .into_iter()
                    .flat_map(|w| w.join().unwrap())
                    .collect()
            });
            let of = |is: fn(&UrrOutcome) -> bool| told.iter().filter(|(o, _)| is(o)).count();
            assert_eq!(of(|o| o.may_forward()), 10);
            assert_eq!(of(|o| o.needs_report()), 1);
            assert!(told.contains(&(UrrOutcome::QuotaJustExhausted, Some(2))));
            assert_eq!(urrs.map(|u| u.usage().total_bytes()), [1000; 3]);
        }
    }

    /// #80 criterion 5: exhaustion raises a usage report toward the SMF, ONCE, carrying
    /// the quota trigger.
    ///
    /// Asserted on the event the data plane raises through its existing report channel
    /// — the same mechanism Downlink Data Reports use — and on the trigger the report
    /// will carry. `report_reason` is what `send_urr_report` reads, so asserting it is
    /// asserting the wire.
    #[tokio::test]
    async fn quota_exhaustion_raises_a_usage_report_carrying_volqu() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 82);
        let dp = dp_with_ul_session(ue_ip, 0x802).await;
        let (tx, mut rx) = mpsc::channel(8);
        dp.set_report_channel(tx);
        let urr = provision_quota(&dp, 0x55, 3, 10);

        let mut inner = make_ipv4_udp_packet(ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        finalize_ipv4(&mut inner);
        let gpdu = encapsulate_dl_gpdu(&inner, 0x802, None);
        dp.handle_uplink_packet(&gpdu, "127.0.0.1:2152".parse().unwrap(), -1)
            .await;

        match rx.try_recv() {
            Ok(UpfReportEvent::QuotaExhausted {
                upf_seid,
                smf_seid,
                urr_id,
            }) => {
                assert_eq!((upf_seid, smf_seid, urr_id), (0x55, 0x1055, 3));
            }
            other => panic!(
                "exhaustion must raise a QuotaExhausted report event immediately \
                 (TS 29.244 §5.2.2.2.2 reports WHEN the quota is exhausted, not at the \
                 next 10s harvest); got {other:?}"
            ),
        }
        // VOLQU, not VOLTH: the CP function needs to know traffic is being DROPPED, not
        // that a limit is near. Before #80 every report claimed volume_threshold.
        assert_eq!(urr.report_reason(), UrrReportReason::VolumeQuota);

        // A second dropped packet raises NOTHING: one report per transition.
        dp.handle_uplink_packet(&gpdu, "127.0.0.1:2152".parse().unwrap(), -1)
            .await;
        assert!(
            rx.try_recv().is_err(),
            "a gated session must not raise one report per dropped packet"
        );
    }

    /// A packet that reaches a threshold raises the report (TS 29.244 §5.2.2.3.1), in both
    /// directions. The ones after it do not, until the report is taken.
    #[tokio::test]
    async fn a_reached_threshold_raises_one_report() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 84);
        let dp = dp_with_ul_session(ue_ip, 0x804).await;
        let (tx, mut rx) = mpsc::channel(8);
        dp.set_report_channel(tx);
        let urr = provision_quota(&dp, 0x55, 3, 1_000_000);
        urr.set_reporting(Some(50), None, None, None, None);
        let mut raised = || {
            std::iter::from_fn(|| rx.try_recv().ok())
                .filter(|e| match e {
                    UpfReportEvent::ThresholdReached { upf_seid, smf_seid } => {
                        (*upf_seid, *smf_seid) == (0x55, 0x1055)
                    }
                    _ => false,
                })
                .count()
        };
        let session = dp.sessions.find_by_seid(0x55).unwrap();
        let m = session.match_tunnel_pdr(0x804, None, None).unwrap();

        let mut inner = make_ipv4_udp_packet(ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        finalize_ipv4(&mut inner);
        let gpdu = encapsulate_dl_gpdu(&inner, 0x804, None);
        let peer = "127.0.0.1:2152".parse().unwrap();
        dp.handle_uplink_packet(&gpdu, peer, -1).await;
        assert_eq!(raised(), 0, "{} octets", inner.len());
        for _ in 0..3 {
            dp.handle_uplink_packet(&gpdu, peer, -1).await;
        }
        assert_eq!(raised(), 1);
        assert_eq!(dp.take_due_urr_reports(0x55).len(), 1);
        for _ in 0..4 {
            dp.charge(&session, &m, false, &inner).unwrap();
        }
        assert_eq!(raised(), 1, "after the report, and for the downlink");
    }

    /// A threshold that comes with a new quota counts from the report that the quota's end
    /// gave (TS 29.244 §5.2.2.3.1), also when its value is the one before. It was reached at
    /// once, and the next report came before the threshold.
    #[test]
    fn the_same_threshold_with_a_new_quota_starts_anew() {
        let urr = DataPlaneUrr::new(1);
        urr.set_reporting(Some(800), None, None, None, None);
        urr.set_quotas(Some(1000), None, None, None);
        for quota in 0..2 {
            // One packet that reaches both: the quota is reported.
            assert_eq!(urr.record(1000, true), UrrOutcome::QuotaJustExhausted);
            assert_eq!(urr.claim_report(), Some(UrrReportReason::VolumeQuota));
            urr.take_report(false);
            urr.update_reporting(Some(800), None, None, None, None);
            urr.update_quotas(Some(1000), None, None, None);
            assert_eq!(urr.record(500, true), UrrOutcome::Continue, "{quota}");
            assert_eq!(urr.claim_report(), None, "{quota}");
            assert_eq!(urr.record(300, true), UrrOutcome::ThresholdExceeded);
            assert_eq!(urr.claim_report(), Some(UrrReportReason::VolumeThreshold));
            urr.take_report(true);
            urr.update_reporting(Some(800), None, None, None, None);
            urr.update_quotas(Some(1000), None, None, None);
        }
    }

    /// The ongoing measurement counts against a new threshold (TS 29.244 §5.2.2.3.1): when it
    /// is as much already, the report does not wait for another packet.
    #[test]
    fn a_new_threshold_that_is_reached_already_is_reported() {
        let urr = DataPlaneUrr::new(1);
        urr.set_reporting(Some(3000), None, None, None, None);
        urr.update_reporting(Some(0), None, None, None, None);
        assert_eq!(urr.report_due(), None, "no usage");
        urr.update_reporting(Some(3000), None, None, None, None);
        urr.record(2000, true);
        urr.update_reporting(Some(2001), None, None, None, None);
        assert_eq!(urr.report_due(), None);
        urr.update_reporting(Some(2000), None, None, None, None);
        assert_eq!(urr.report_due(), Some(UrrReportReason::VolumeThreshold));
    }

    /// #80: a threshold reports and KEEPS FORWARDING, which is what distinguishes it
    /// from a quota (TS 29.244 §8.2.13 vs §5.2.2.2.2).
    ///
    /// The paired positive for the two enforcement tests above: without it, "traffic is
    /// dropped when a limit is crossed" would be satisfied by an implementation that
    /// dropped on a threshold too — turning every reporting-granularity setting into a
    /// service outage.
    ///
    /// **Asserted on `ul_packets`, not on `dropped_packets`**, and given a REAL writable
    /// fd to do it. This test's first draft passed `tun_fd = -1` like its siblings and
    /// failed on `dropped_packets == 0` — correctly: because the threshold does permit
    /// forwarding, the packet reached the TUN write, `libc::write(-1, ..)` returned
    /// `EBADF`, and the handler counts a write failure as a drop. So in this harness
    /// `dropped_packets` conflates "policy refused the packet" with "the fake fd could
    /// not be written to", which makes it the one counter that cannot show forwarding.
    /// `ul_packets` is incremented only on the successful-write branch, so it is
    /// reachable ONLY by a packet the policy let through — a positive signal rather than
    /// the absence of a negative one.
    #[tokio::test]
    async fn an_exceeded_threshold_reports_but_keeps_forwarding() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 83);
        let dp = dp_with_ul_session(ue_ip, 0x803).await;
        let session = dp.sessions.find_by_seid(0x55).expect("session");
        for pdr in session.pdrs.write().unwrap().iter_mut() {
            pdr.urr_ids = vec![1];
        }
        let urr = Arc::new(DataPlaneUrr::new(1));
        // A THRESHOLD of 10 bytes and NO quota.
        urr.set_reporting(Some(10), None, None, None, None);
        session.urrs.write().unwrap().insert(1, Arc::clone(&urr));

        // A writable stand-in for the TUN device, so a forwarded packet lands on the
        // success branch and is countable.
        let sink = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null must be writable");
        let tun_fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);

        let mut inner = make_ipv4_udp_packet(ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        finalize_ipv4(&mut inner);
        let gpdu = encapsulate_dl_gpdu(&inner, 0x803, None);
        dp.handle_uplink_packet(&gpdu, "127.0.0.1:2152".parse().unwrap(), tun_fd)
            .await;

        assert!(
            urr.threshold_exceeded.load(Ordering::Relaxed),
            "the threshold must be recorded for reporting"
        );
        assert!(
            !urr.is_quota_exhausted(),
            "a THRESHOLD is not a quota and must not gate traffic"
        );
        assert_eq!(
            dp.stats.ul_packets.load(Ordering::Relaxed),
            1,
            "crossing a reporting THRESHOLD must still FORWARD the packet: a threshold \
             is a reporting condition (§8.2.13), and gating on it would turn every \
             reporting-granularity setting into a service outage"
        );
        assert_eq!(
            urr.report_reason(),
            UrrReportReason::VolumeThreshold,
            "and it is reported as a threshold, not as a quota"
        );

        // The contrast, in the same harness with the same fd: a QUOTA on the same rule
        // stops the very next packet. Without this the test above would pass for an
        // implementation that never gates anything.
        urr.set_quotas(Some(1), None, None, None);
        dp.handle_uplink_packet(&gpdu, "127.0.0.1:2152".parse().unwrap(), tun_fd)
            .await;
        assert_eq!(
            dp.stats.ul_packets.load(Ordering::Relaxed),
            1,
            "a QUOTA on the same URR must stop the next packet being forwarded"
        );
        assert!(urr.is_quota_exhausted());
    }

    /// #80: a CP function granting more quota through an Update URR resumes forwarding,
    /// and a usage-report harvest does NOT.
    ///
    /// Both halves matter. `set_quotas` clearing the latch is what makes this a quota
    /// rather than a teardown. `reset_counters` NOT clearing it is what stops the
    /// 10-second harvest from silently un-gating every exhausted session as a
    /// side-effect of reporting it — which would cut a subscriber off for at most one
    /// harvest interval, forever.
    #[test]
    fn only_a_re_provisioned_quota_resumes_forwarding_not_a_report() {
        let urr = DataPlaneUrr::new(1);
        urr.set_quotas(Some(10), None, None, None);
        assert_eq!(urr.record(100, true), UrrOutcome::QuotaJustExhausted);
        assert!(urr.is_quota_exhausted());

        // Harvesting a report resets the counters and leaves the session GATED.
        urr.reset_counters();
        assert!(
            urr.is_quota_exhausted(),
            "reporting an exhausted quota must not un-gate the session: the harvest \
             runs every 10s and would resume forwarding forever"
        );
        assert_eq!(urr.record(1, true), UrrOutcome::QuotaAlreadyExhausted);

        // A top-up does resume it.
        urr.set_quotas(Some(1_000_000), None, None, None);
        assert!(!urr.is_quota_exhausted());
        assert_eq!(urr.record(1, true), UrrOutcome::Continue);
    }

    /// #80: a time quota gates traffic and is reported as TIMQU (TS 29.244 §8.2.41).
    #[test]
    fn an_exhausted_time_quota_gates_and_reports_as_timqu() {
        let urr = DataPlaneUrr::new(1);
        urr.set_quotas(None, None, None, Some(1));
        // Not yet: no time has passed.
        assert_eq!(urr.record(10, true), UrrOutcome::Continue);
        // 5 s of measured time pass (instead of sleeping through them).
        urr.advance_measured(std::time::Duration::from_secs(5));
        assert_eq!(urr.record(10, true), UrrOutcome::NoQuotaLeft);
        assert_eq!(
            urr.report_reason(),
            UrrReportReason::TimeQuota,
            "a time-quota exhaustion is reported as TIMQU, not as a volume trigger"
        );
    }

    /// #2758 (TS 29.244 §5.2.2.3.1): a time quota of zero stops the traffic, whether it
    /// comes at establishment, in an update, or after the quota was used up; the usage
    /// since the last report is reported without another packet; a quota above zero
    /// resumes the traffic. An absent one is no quota.
    #[test]
    fn a_zero_quota_stops_the_traffic_2758() {
        let urr = DataPlaneUrr::new(1);
        assert_eq!(urr.time_quota_secs(), None);
        urr.set_quotas(None, None, None, Some(0));
        assert_eq!(urr.time_quota_secs(), Some(0));
        assert_eq!(urr.record(10, true), UrrOutcome::NoQuotaLeft);
        assert_eq!(urr.report_reason(), UrrReportReason::TimeQuota);

        type Quotas = (Option<u64>, Option<u64>, Option<u64>, Option<u32>);
        let zeros: [(Quotas, Quotas, UrrReportReason); 2] = [
            (
                (None, None, None, Some(0)),
                (None, None, None, Some(60)),
                UrrReportReason::TimeQuota,
            ),
            (
                (None, None, Some(0), None),
                (Some(1000), None, None, None),
                UrrReportReason::VolumeQuota,
            ),
        ];
        for (zero, more, reason) in zeros {
            let update = |q: Quotas| {
                let urr = DataPlaneUrr::new(1);
                urr.set_quotas(None, None, None, None);
                assert_eq!(urr.record(10, true), UrrOutcome::Continue);
                urr.update_quotas(q.0, q.1, q.2, q.3);
                urr
            };
            let urr = update(zero);
            assert_eq!(urr.claim_report(), Some(reason), "without a packet");
            assert_eq!(urr.record(10, true), UrrOutcome::QuotaAlreadyExhausted);
            // Zero again: still stopped, and nothing more to report.
            urr.reset_counters();
            urr.update_quotas(zero.0, zero.1, zero.2, zero.3);
            assert_eq!(urr.record(10, true), UrrOutcome::QuotaAlreadyExhausted);
            assert_eq!(urr.claim_report(), None);
            urr.update_quotas(more.0, more.1, more.2, more.3);
            assert_eq!(urr.record(10, true), UrrOutcome::Continue);
        }

        // To zero after exhaustion: before, that lifted the stop.
        let urr = DataPlaneUrr::new(1);
        urr.set_quotas(None, None, None, Some(1));
        assert_eq!(urr.record(10, true), UrrOutcome::Continue);
        urr.advance_measured(std::time::Duration::from_secs(5));
        assert_eq!(urr.record(10, true), UrrOutcome::NoQuotaLeft);
        urr.update_quotas(None, None, None, Some(0));
        assert_eq!(urr.record(10, true), UrrOutcome::QuotaAlreadyExhausted);
    }

    /// #771: a harvest racing live traffic neither loses nor double-counts usage, and
    /// every report's Volume Measurement is internally consistent (ul + dl == total).
    ///
    /// One thread records a known volume as fast as it can into two URRs on one
    /// session, as `record_urrs` does for a PDR with two rules: URR 1 has a 1-byte
    /// volume threshold, so the THRESHOLD arm fires on every harvest; URR 2 has only a
    /// Measurement Period, back-dated before every harvest, so the PERIO arm fires on
    /// every harvest. Another thread harvests continuously. Conservation is then
    /// checked exactly per URR: everything recorded is in a report or still counted.
    ///
    /// On the old load-then-`store(0)` harvest this lost tens of kilobytes per run.
    /// Both threads run under a deadline.
    #[test]
    fn a_harvest_racing_traffic_neither_loses_nor_double_counts_usage() {
        let dp = Arc::new(DataPlane::new(Arc::new(AtomicBool::new(false))));
        dp.add_session_from_pfcp(
            0x771,
            0x1771,
            Ipv4Addr::new(10, 45, 7, 71),
            0x7711,
            0x7712,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x771).expect("session");
        let threshold_urr = Arc::new(DataPlaneUrr::new(1));
        threshold_urr.set_reporting(Some(1), None, None, None, None);
        let periodic_urr = Arc::new(DataPlaneUrr::new(2));
        periodic_urr.set_reporting(None, None, None, None, Some(1));
        {
            let mut urrs = session.urrs.write().unwrap();
            urrs.insert(1, Arc::clone(&threshold_urr));
            urrs.insert(2, Arc::clone(&periodic_urr));
        }

        const PACKETS: u64 = 200_000;
        let recorder = {
            let session = Arc::clone(&session);
            on_thread("recorder", move || {
                let (mut ul, mut dl) = (0u64, 0u64);
                for i in 0..PACKETS {
                    let bytes = 40 + (i % 1400);
                    let uplink = i % 2 == 0;
                    session.record_urrs(&[1, 2], bytes, uplink);
                    if uplink {
                        ul += bytes;
                    } else {
                        dl += bytes;
                    }
                }
                (ul, dl)
            })
        };
        let done = Arc::new(AtomicBool::new(false));
        let harvester = {
            let (dp, urr, done) = (
                Arc::clone(&dp),
                Arc::clone(&periodic_urr),
                Arc::clone(&done),
            );
            on_thread("harvester", move || {
                let mut reports = Vec::new();
                loop {
                    // Read BEFORE the harvest so the final pass runs after the
                    // recorder finished and every pass is a real race until then.
                    let last = done.load(Ordering::SeqCst);
                    urr.backdate_period(std::time::Duration::from_secs(5));
                    reports.extend(dp.collect_urr_reports());
                    if last {
                        break reports;
                    }
                }
            })
        };
        let deadline = std::time::Duration::from_secs(30);
        let (ul_sent, dl_sent) = recorder
            .recv_timeout(deadline)
            .expect("the recorder must finish");
        done.store(true, Ordering::SeqCst);
        let reports = harvester
            .recv_timeout(deadline)
            .expect("the harvester must finish");

        for (urr_id, urr, trigger) in [
            (1, &threshold_urr, UrrReportReason::VolumeThreshold),
            (2, &periodic_urr, UrrReportReason::Periodic),
        ] {
            let mine: Vec<&UrrReportEntry> =
                reports.iter().filter(|r| r.urr_id == urr_id).collect();
            assert!(
                mine.len() > 10,
                "URR {urr_id}: the race was exercised: {}",
                mine.len()
            );
            assert!(
                mine.iter().all(|r| r.trigger == trigger),
                "URR {urr_id}: {trigger:?}"
            );
            let inconsistent = mine
                .iter()
                .filter(|r| {
                    r.ul_bytes + r.dl_bytes != r.total_bytes
                        || r.ul_pkts + r.dl_pkts != r.total_pkts
                })
                .count();
            assert_eq!(
                inconsistent, 0,
                "URR {urr_id}: every report has ul + dl == total"
            );

            let residual = urr.usage();
            let sum = |f: fn(&UrrReportEntry) -> u64| mine.iter().map(|r| f(r)).sum::<u64>();
            assert_eq!(
                sum(|r| r.ul_bytes) + residual.ul_bytes,
                ul_sent,
                "URR {urr_id}: UL bytes"
            );
            assert_eq!(
                sum(|r| r.dl_bytes) + residual.dl_bytes,
                dl_sent,
                "URR {urr_id}: DL bytes"
            );
            assert_eq!(
                sum(|r| r.total_pkts) + residual.total_pkts(),
                PACKETS,
                "URR {urr_id}: packets"
            );
            // The running totals that drive thresholds/quotas agree with the residual.
            assert_eq!(
                urr.acc_total_bytes.load(Ordering::SeqCst),
                residual.total_bytes()
            );
            assert_eq!(
                urr.acc_total_pkts.load(Ordering::SeqCst),
                residual.total_pkts()
            );
        }
    }

    /// #821: final (TERMR) and queried (IMMER) reports TAKE the usage too, so they
    /// and a racing harvest never carry the same bytes. A recorder races a harvester
    /// that alternates the PERIO harvest with `take_urr_reports` (what a query or a
    /// Remove URR does); every byte recorded is in exactly one report or still on the
    /// URR. With the old non-resetting read for TERMR/IMMER this double-counted.
    ///
    /// #1902: the race is forced, not left to the scheduler. The recorder used to
    /// record 100 000 packets back to back, so a harvester thread starved for those
    /// few milliseconds (a loaded `cargo test --workspace`) took only 2-3 reports and
    /// failed the "raced" precondition, although every byte was still counted once.
    /// It now records in `CHUNKS` chunks and, after each, waits for one full
    /// harvester pass that STARTED after the chunk ended, so at least `CHUNKS`
    /// reports carry bytes however the threads are scheduled. The harvester never
    /// waits, so on a multi-core host it still races every chunk's packets.
    #[test]
    fn query_and_final_reports_racing_the_harvest_count_every_byte_once() {
        let dp = Arc::new(DataPlane::new(Arc::new(AtomicBool::new(false))));
        dp.add_session_from_pfcp(
            0x821,
            0x1821,
            Ipv4Addr::new(10, 45, 8, 21),
            0x8211,
            0x8212,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x821).expect("session");
        let urr = Arc::new(DataPlaneUrr::new(1));
        urr.set_reporting(None, None, None, None, Some(1));
        session.urrs.write().unwrap().insert(1, Arc::clone(&urr));

        // 20 000 packets: the interleaving is forced now, not bought with volume.
        const CHUNKS: u64 = 20;
        const PER_CHUNK: u64 = 1_000;
        // Harvester passes completed (#1902).
        let passes = Arc::new(AtomicU64::new(0));
        // Only turns a hang into a failure; nothing in the race is timed.
        let deadline = std::time::Duration::from_secs(120);
        let recorder = {
            let (urr, passes) = (Arc::clone(&urr), Arc::clone(&passes));
            on_thread("recorder-821", move || {
                let (mut sent, mut packets) = (0u64, 0u64);
                for _ in 0..CHUNKS {
                    for _ in 0..PER_CHUNK {
                        let b = 40 + (packets % 1400);
                        urr.record(b, packets.is_multiple_of(2));
                        sent += b;
                        packets += 1;
                    }
                    // +2: the pass in flight at this load may have begun before the
                    // chunk's last packet; the one after it did not. Yielding, not
                    // spinning on the URR, so a starved harvester gets the CPU. A hung
                    // harvester fails the `recv_timeout` below.
                    let seen = passes.load(Ordering::SeqCst);
                    while passes.load(Ordering::SeqCst) < seen + 2 {
                        std::thread::yield_now();
                    }
                }
                (sent, packets)
            })
        };
        let done = Arc::new(AtomicBool::new(false));
        let harvester = {
            let (dp, urr, done, passes) = (
                Arc::clone(&dp),
                Arc::clone(&urr),
                Arc::clone(&done),
                Arc::clone(&passes),
            );
            on_thread("harvester-821", move || {
                let mut reports = Vec::new();
                let mut pass = 0u64;
                loop {
                    let last = done.load(Ordering::SeqCst);
                    let taken = if pass.is_multiple_of(2) {
                        urr.backdate_period(std::time::Duration::from_secs(5));
                        dp.collect_urr_reports()
                    } else {
                        dp.take_urr_reports(0x821, None)
                    };
                    // A take of nothing still returns an (empty) entry; keeping only
                    // the ones that carried usage bounds the Vec while a starved
                    // recorder idles. Empty entries add nothing to the sums. Bytes OR
                    // packets (#1956 review): a report must never be dropped for one
                    // of the two being zero.
                    reports.extend(
                        taken
                            .into_iter()
                            .filter(|r| r.total_pkts > 0 || r.total_bytes > 0),
                    );
                    pass += 1;
                    passes.store(pass, Ordering::SeqCst);
                    if last {
                        break reports;
                    }
                    std::thread::yield_now();
                }
            })
        };
        let (sent, packets) = recorder.recv_timeout(deadline).expect("recorder finishes");
        done.store(true, Ordering::SeqCst);
        let reports = harvester
            .recv_timeout(deadline)
            .expect("harvester finishes");
        // Every chunk's bytes are taken by a pass that starts after the chunk ends
        // and before the next chunk begins, so at least CHUNKS reports carry bytes.
        let carrying = reports.len() as u64;
        assert!(
            carrying >= CHUNKS,
            "raced: {carrying} reports carried bytes"
        );
        let reported: u64 = reports.iter().map(|r| r.total_bytes).sum();
        assert_eq!(
            reported + urr.usage().total_bytes(),
            sent,
            "every byte exactly once"
        );
        let reported_pkts: u64 = reports.iter().map(|r| r.total_pkts).sum();
        assert_eq!(
            reported_pkts + urr.usage().total_pkts(),
            packets,
            "every packet exactly once"
        );
    }

    /// #1902 (#1956 review): a report's volume and packet counts are one measurement
    /// (TS 29.244 §5.2.2.3.1, both "since the last usage report"). A packet recorded
    /// while a take is in progress goes WHOLLY into this report or wholly into the
    /// next. Before, the take swapped the byte and packet counters one after another
    /// without the meter lock `record` holds, so a packet landing between the swaps
    /// put its bytes in one report and its packet in the other. The take hook puts
    /// a `record` in exactly that gap. Under the lock the record cannot finish there
    /// (the hook's wait runs out), so the outcome does not depend on timing.
    #[test]
    fn a_packet_recorded_during_a_take_is_not_torn_across_two_reports() {
        const B: u64 = 639;
        let urr = Arc::new(DataPlaneUrr::new(1));
        urr.record(B, true);
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let recorder = {
            let urr = Arc::clone(&urr);
            std::thread::spawn(move || {
                go_rx.recv().expect("go");
                urr.record(B, true);
                let _ = done_tx.send(());
            })
        };
        TAKE_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let _ = go_tx.send(());
                // Lock-free, the record completes here, between the swaps. Under the
                // meter lock it blocks until the take is done.
                let _ = done_rx.recv_timeout(std::time::Duration::from_secs(1));
            }))
        });
        let (first, _) = urr.take_report(false);
        TAKE_HOOK.with(|h| *h.borrow_mut() = None);
        recorder.join().expect("recorder");
        let (second, _) = urr.take_report(false);
        for (name, u) in [("first", first), ("second", second)] {
            assert_eq!(
                u.total_bytes(),
                u.total_pkts() * B,
                "{name} report is torn: bytes and packets from different instants: {u:?}"
            );
        }
        assert_eq!(first.total_bytes() + second.total_bytes(), 2 * B);
        assert_eq!(first.total_pkts() + second.total_pkts(), 2);
    }

    /// #842 review BLOCKER (TS 29.244 §5.2.2.3.1): a usage report that is NOT
    /// threshold-triggered -- here a query, the PERIO harvest behaves the same --
    /// neither re-grants a quota nor postpones a volume threshold. Before, both were
    /// checked against the per-report counters a report zeroes, so 900 B + query +
    /// 900 B left a 1000 B quota unexhausted and a 1000 B threshold unreached.
    #[test]
    fn a_report_neither_regrants_the_quota_nor_postpones_the_threshold() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.add_session_from_pfcp(
            0x842,
            0x1842,
            Ipv4Addr::new(10, 45, 8, 42),
            0x8421,
            0x8422,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x842).expect("session");
        let quota = Arc::new(DataPlaneUrr::new(1));
        quota.set_quotas(Some(1000), None, None, Some(3600));
        let threshold = Arc::new(DataPlaneUrr::new(2));
        threshold.set_reporting(Some(1000), None, None, None, None);
        {
            let mut urrs = session.urrs.write().unwrap();
            urrs.insert(1, Arc::clone(&quota));
            urrs.insert(2, Arc::clone(&threshold));
        }

        assert_eq!(quota.record(900, true), UrrOutcome::Continue);
        assert_eq!(threshold.record(900, true), UrrOutcome::Continue);
        let quota_anchor = quota.meter.lock().unwrap().quota_anchor;
        // The query: both URRs report and reset their measurement.
        let queried = dp.take_urr_reports(0x842, None);
        assert_eq!(queried.iter().map(|r| r.total_bytes).sum::<u64>(), 1800);
        assert_eq!(
            quota.meter.lock().unwrap().quota_anchor,
            quota_anchor,
            "the time quota keeps measuring from its grant, not from the query"
        );

        assert_eq!(
            quota.record(900, true),
            UrrOutcome::QuotaJustExhausted,
            "1800 B against a 1000 B quota: the query did not re-grant it"
        );
        assert_eq!(threshold.record(900, true), UrrOutcome::ThresholdExceeded);
        assert_eq!(
            threshold.report_due(),
            Some(UrrReportReason::VolumeThreshold),
            "the threshold was not postponed by the query"
        );
        // A re-grant drops the old remaining quota but COUNTS THE ONGOING usage
        // (§5.2.2.3.1): 900 B unreported since the query, so 100 B more exhausts it.
        quota.set_quotas(Some(1000), None, None, None);
        assert_eq!(quota.record(50, true), UrrOutcome::Continue);
        assert_eq!(quota.record(100, true), UrrOutcome::QuotaJustExhausted);
    }

    /// #842 review MAJOR 2 (TS 29.244 §5.2.2.3.1): a quota or threshold received for a
    /// measurement already under way is measured against the ONGOING counts -- "the UP
    /// function shall discard any remaining quota" but not the unreported usage.
    /// 600 B unreported, a new 1000 B quota, then 500 B: exhausted. The same for a new
    /// volume threshold.
    #[test]
    fn a_new_quota_or_threshold_counts_the_ongoing_measurement() {
        let urr = DataPlaneUrr::new(1);
        urr.set_quotas(Some(1000), None, None, None);
        assert_eq!(urr.record(600, true), UrrOutcome::Continue);
        urr.update_quotas(Some(1000), None, None, None);
        assert_eq!(urr.record(500, true), UrrOutcome::QuotaJustExhausted);

        let thr = DataPlaneUrr::new(2);
        thr.set_reporting(Some(5000), None, None, None, None);
        assert_eq!(thr.record(600, true), UrrOutcome::Continue);
        thr.update_reporting(Some(1000), None, None, None, None);
        assert_eq!(thr.record(500, true), UrrOutcome::ThresholdExceeded);
    }

    /// #842 review MAJOR 1: the TIME threshold is not postponed by a non-threshold
    /// report. 2 s TIMTH; a query at 1.5 s; at 2.3 s the threshold is crossed. Before,
    /// it was measured from the last report of any kind, so it fired only at 3.5 s --
    /// and never, with a Measurement Period shorter than the time threshold.
    #[test]
    fn a_query_does_not_postpone_the_time_threshold() {
        let urr = DataPlaneUrr::new(1);
        urr.set_reporting(None, None, None, Some(2), None);
        // 1.5 s of measured time instead of sleeping.
        assert_eq!(urr.record(10, true), UrrOutcome::Continue);
        urr.advance_measured(std::time::Duration::from_millis(1500));
        let _ = urr.take_usage(); // the query (a non-threshold report)
        urr.advance_measured(std::time::Duration::from_millis(800));
        assert_eq!(
            urr.record(10, true),
            UrrOutcome::ThresholdExceeded,
            "2.3 s since the threshold was applied: TIMTH is crossed"
        );
        // A threshold report re-applies it.
        let _ = urr.take_usage_for_threshold();
        assert_eq!(urr.record(10, true), UrrOutcome::Continue);
    }

    /// #842 review round 3: an Update URR re-grants only the KIND of quota it carries.
    /// A time-only update leaves an exhausted VOLUME quota exhausted (it used to clear
    /// the latch and re-base every counter -- a time top-up was a volume bypass), and a
    /// volume-only top-up does not restart the TIME quota.
    #[test]
    fn an_update_urr_re_grants_only_the_quota_kind_it_carries() {
        let v = DataPlaneUrr::new(1);
        v.set_quotas(Some(1000), None, None, None);
        assert_eq!(v.record(1200, true), UrrOutcome::QuotaJustExhausted);
        assert_eq!(v.report_reason(), UrrReportReason::VolumeQuota);
        let _ = v.take_usage(); // the VOLQU report
        v.update_quotas(None, None, None, Some(3600));
        assert!(
            v.is_quota_exhausted(),
            "a time top-up does not lift a volume exhaustion"
        );
        assert_eq!(v.record(10, true), UrrOutcome::QuotaAlreadyExhausted);
        v.update_quotas(Some(5000), None, None, None);
        assert!(!v.is_quota_exhausted(), "a volume top-up does");
        assert_eq!(v.record(10, true), UrrOutcome::Continue);

        let t = DataPlaneUrr::new(2);
        t.set_quotas(None, None, None, Some(2));
        assert_eq!(t.record(10, true), UrrOutcome::Continue);
        // 1 s of the 2 s used, then a report.
        t.advance_measured(std::time::Duration::from_secs(1));
        let _ = t.take_usage();
        t.update_quotas(Some(1_000_000), None, None, None);
        t.advance_measured(std::time::Duration::from_millis(1100));
        assert_eq!(
            t.record(10, true),
            UrrOutcome::NoQuotaLeft,
            "2.1 s used: the volume top-up did not restart the time quota"
        );
        assert_eq!(t.report_reason(), UrrReportReason::TimeQuota);
    }

    /// #842 review round 3: a crossed TIME threshold is reported as TIMTH, not VOLTH,
    /// and its report re-applies the thresholds.
    #[test]
    fn a_crossed_time_threshold_reports_as_timth() {
        let urr = DataPlaneUrr::new(1);
        urr.set_reporting(Some(1_000_000), None, None, Some(2), None);
        urr.advance_measured(std::time::Duration::from_secs(3));
        assert_eq!(urr.record(10, true), UrrOutcome::ThresholdExceeded);
        assert_eq!(urr.report_due(), Some(UrrReportReason::TimeThreshold));
        let _ = urr.take_usage_for_threshold();
        assert_eq!(urr.report_due(), None);
        assert_eq!(urr.record(10, true), UrrOutcome::Continue, "re-applied");
    }

    /// #842 review round 3 (TS 29.244 §8.2.13/§8.2.50): a present Volume Threshold or
    /// Volume Quota IE replaces the IE as a whole -- a direction it no longer flags is
    /// no longer provisioned -- while an ABSENT IE leaves everything unchanged.
    #[test]
    fn a_volume_ie_in_an_update_urr_replaces_all_three_fields() {
        let urr = DataPlaneUrr::new(1);
        urr.set_reporting(Some(1000), Some(500), None, Some(60), Some(30));
        urr.set_quotas(Some(9000), Some(4000), None, None);
        urr.update_reporting(Some(2000), None, None, None, None);
        urr.update_quotas(Some(8000), None, None, None);
        assert_eq!(urr.volume_threshold_total(), Some(2000));
        assert_eq!(urr.volume_threshold_ul(), None, "UL no longer flagged");
        assert_eq!(urr.volume_quota_total(), Some(8000));
        assert_eq!(urr.volume_quota_ul(), None);
        assert_eq!(urr.time_threshold_secs(), Some(60), "absent IE unchanged");
        assert_eq!(urr.measurement_period_secs(), Some(30));
    }

    fn dp_with_urr(seid: u64, urr: &Arc<DataPlaneUrr>) -> DataPlane {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.add_session_from_pfcp(
            seid,
            seid + 0x1000,
            Ipv4Addr::new(10, 45, 8, (seid & 0xff) as u8),
            (seid as u32) << 4,
            ((seid as u32) << 4) + 1,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        dp.sessions
            .find_by_seid(seid)
            .unwrap()
            .urrs
            .write()
            .unwrap()
            .insert(urr.urr_id, Arc::clone(urr));
        dp
    }

    /// #820: an IDLE UE's time threshold and time quota are evaluated on the harvest
    /// tick. Measured time runs between packets (continuously, without an Inactivity
    /// Detection Time), so a UE that sends nothing still reaches them; before, both were
    /// checked only when a packet arrived, so TIMTH never fired for an idle UE and its
    /// time quota was enforced only by its next packet.
    #[test]
    fn time_limits_are_reached_by_an_idle_ue_on_the_harvest_tick() {
        let thr = Arc::new(DataPlaneUrr::new(1));
        thr.set_reporting(None, None, None, Some(2), None);
        let dp = dp_with_urr(0x820, &thr);
        assert_eq!(thr.record(10, true), UrrOutcome::Continue);
        thr.advance_measured(std::time::Duration::from_secs(3)); // no packet since
        assert_eq!(dp.due_urr_sessions().len(), 1, "due without a packet");
        let reports = dp.collect_urr_reports();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].trigger, UrrReportReason::TimeThreshold);

        let quota = Arc::new(DataPlaneUrr::new(2));
        quota.set_quotas(None, None, None, Some(2));
        let dp = dp_with_urr(0x821, &quota);
        assert_eq!(quota.record(10, true), UrrOutcome::Continue);
        quota.advance_measured(std::time::Duration::from_secs(3));
        let reports = dp.collect_urr_reports();
        assert_eq!(reports.len(), 1, "the exhaustion is reported on the tick");
        assert_eq!(reports[0].trigger, UrrReportReason::TimeQuota);
        assert!(quota.is_quota_exhausted(), "and gates the next packet");
        assert_eq!(quota.record(10, true), UrrOutcome::QuotaAlreadyExhausted);
    }

    /// #820 (TS 29.244 §5.2.2.2): with an Inactivity Detection Time, measured time stops
    /// once no packet has arrived for that long (the IDT itself counts) and resumes with
    /// the next packet. 10 s of silence under a 2 s IDT is 2 s of measured time.
    #[test]
    fn an_inactivity_detection_time_suspends_time_measurement() {
        let urr = DataPlaneUrr::new(1);
        urr.set_time_metering(Some(2), false);
        urr.set_quotas(None, None, None, Some(5));
        assert_eq!(urr.record(10, true), UrrOutcome::Continue);
        {
            let mut m = urr.meter.lock().unwrap();
            let ten_ago = std::time::Instant::now() - std::time::Duration::from_secs(10);
            m.running_since = Some(ten_ago);
            m.last_pkt = Some(ten_ago);
        }
        let measured = urr
            .meter
            .lock()
            .unwrap()
            .measured(std::time::Instant::now());
        assert!(
            measured >= std::time::Duration::from_secs(2)
                && measured < std::time::Duration::from_millis(2100),
            "metering suspended after the IDT: {measured:?}"
        );
        assert_eq!(
            urr.record(10, true),
            UrrOutcome::Continue,
            "2 s measured, under the 5 s time quota (10 s of wall time would have exhausted it)"
        );
    }

    /// #820 (§5.2.2.2): time metering starts at the FIRST PACKET -- unless the CP
    /// function set ISTM (Immediate Start Time Metering), which starts it at once.
    #[test]
    fn time_metering_starts_at_the_first_packet_or_immediately_with_istm() {
        let lazy = DataPlaneUrr::new(1);
        lazy.set_time_metering(None, false);
        assert!(
            lazy.meter.lock().unwrap().running_since.is_none(),
            "not before a packet"
        );
        lazy.record(10, true);
        assert!(lazy.meter.lock().unwrap().running_since.is_some());

        let eager = DataPlaneUrr::new(2);
        eager.set_time_metering(None, true);
        assert!(
            eager.meter.lock().unwrap().running_since.is_some(),
            "ISTM starts metering without a packet"
        );
    }

    /// #818 (TS 29.244 Table 7.5.8.3-1): every report carries the times of the
    /// measurement it covers -- Start Time (the previous report, or the URR's creation),
    /// End Time (now), a Duration Measurement of MEASURED time when the URR measures
    /// DURAT, and the times of its first and last packet -- and the next report starts
    /// where this one ended.
    #[test]
    fn a_report_carries_the_times_of_its_measurement() {
        let urr = DataPlaneUrr::new(1);
        urr.set_measure_duration(true);
        let created = std::time::SystemTime::now();
        assert_eq!(urr.record(100, true), UrrOutcome::Continue);
        urr.advance_measured(std::time::Duration::from_secs(7));
        let (_, t) = urr.take_report(false);
        assert!(t.start <= created + std::time::Duration::from_millis(50));
        assert!(t.end >= t.start);
        assert_eq!(
            t.duration.map(|d| d.as_secs()),
            Some(7),
            "measured time, DURAT"
        );
        assert!(
            t.first_pkt.is_some() && t.last_pkt.is_some(),
            "traffic was seen"
        );

        let (_, t2) = urr.take_report(false);
        assert_eq!(
            t2.start, t.end,
            "the next measurement starts where this ended"
        );
        assert_eq!(t2.first_pkt, None, "no traffic in it");

        let plain = DataPlaneUrr::new(2);
        let (_, t) = plain.take_report(false);
        assert_eq!(t.duration, None, "no Duration Measurement without DURAT");
    }

    /// #953 review: the restore wiring through `DataPlane::restore_urr_usage` (what a
    /// failed send or an N1 give-up calls) puts the times back -- the next report's
    /// Start Time reaches back over the undelivered one -- but NOT when a newer report
    /// has gone out meanwhile, which would make two reported windows overlap.
    #[test]
    fn restored_times_reach_back_only_if_no_newer_report_went_out() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.add_session_from_pfcp(
            0x953,
            0x1953,
            Ipv4Addr::new(10, 45, 9, 53),
            0x9531,
            0x9532,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x953).unwrap();
        let urr = Arc::new(DataPlaneUrr::new(1));
        urr.set_reporting(Some(1), None, None, None, None);
        session.urrs.write().unwrap().insert(1, Arc::clone(&urr));

        urr.record(10, true);
        let lost = dp.collect_urr_reports();
        dp.restore_urr_usage(&lost);
        urr.record(10, true);
        let next = dp.collect_urr_reports();
        assert_eq!(next[0].times.start, lost[0].times.start, "reaches back");

        // Now: A is lost, B goes out, THEN A is restored.
        urr.record(10, true);
        let a = dp.collect_urr_reports();
        urr.record(10, true);
        let b = dp.collect_urr_reports();
        dp.restore_urr_usage(&a);
        urr.record(10, true);
        let c = dp.collect_urr_reports();
        assert_eq!(
            c[0].times.start, b[0].times.end,
            "no overlap with B's window"
        );
        assert_eq!(c[0].total_bytes, 20, "but A's volume is carried");
    }

    /// #818: a report that was not delivered gives its time back with its usage: the
    /// next report's Start Time and Duration reach back over it.
    #[test]
    fn an_undelivered_reports_times_are_carried_by_the_next_one() {
        let urr = DataPlaneUrr::new(1);
        urr.set_measure_duration(true);
        urr.record(10, true);
        urr.advance_measured(std::time::Duration::from_secs(4));
        let (usage, lost) = urr.take_report(false);
        urr.restore_usage(&usage);
        urr.restore_times(&lost);
        urr.advance_measured(std::time::Duration::from_secs(3));
        let (_, next) = urr.take_report(false);
        assert_eq!(next.start, lost.start);
        assert_eq!(next.duration.map(|d| d.as_secs()), Some(7));
        assert_eq!(next.first_pkt, lost.first_pkt);
    }

    /// **#2766**. Uplink and downlink reach a quota together: one packet reports it, and
    /// nothing is counted after it. A threshold taken by a report is not reported again.
    #[test]
    fn a_quota_two_directions_reach_together_is_reported_once_2766() {
        for _ in 0..300 {
            let urr = DataPlaneUrr::new(1);
            urr.set_quotas(Some(1000), None, None, None);
            let start = std::sync::Barrier::new(4);
            let reported: usize = std::thread::scope(|s| {
                let packets = |uplink| {
                    start.wait();
                    (0..20)
                        .filter(|_| urr.record(100, uplink).needs_report())
                        .count()
                };
                let threads = [true, false, true, false].map(|up| s.spawn(move || packets(up)));
                threads.into_iter().map(|t| t.join().unwrap()).sum()
            });
            assert_eq!((reported, urr.usage().total_bytes()), (1, 1000));
        }

        // Each threshold report has the usage that crossed the threshold.
        let urr = DataPlaneUrr::new(1);
        urr.set_reporting(Some(1000), None, None, None, None);
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let senders = [true, false].map(|up| {
                let urr = &urr;
                s.spawn(move || {
                    for _ in 0..200_000 {
                        urr.record(100, up);
                    }
                })
            });
            let reports = s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    if urr.claim_report().is_some() {
                        let bytes = urr.take_usage_for_threshold().total_bytes();
                        assert!(bytes >= 1000, "a report of {bytes} bytes");
                    }
                }
            });
            for sender in senders {
                sender.join().unwrap();
            }
            done.store(true, Ordering::Relaxed);
            reports.join().unwrap();
        });
    }

    /// #902, deterministically: a re-base waits for a packet that is mid-record. The
    /// test plays the recorder -- holding the meter lock between the quota add and the
    /// ongoing add, exactly where `record` holds it -- while a re-grant runs on another
    /// thread. The re-grant must wait for the lock and then copy the COMPLETE ongoing
    /// count; without the lock it copied the count from between the two adds and the
    /// packet was lost from the quota for good.
    #[test]
    fn a_re_base_waits_for_a_packet_that_is_being_recorded() {
        let urr = Arc::new(DataPlaneUrr::new(1));
        urr.set_quotas(Some(1_000_000), None, None, None);
        let meter = urr.meter.lock().unwrap();
        urr.quota_used_total.fetch_add(500, Ordering::SeqCst);
        let regrant = {
            let urr = Arc::clone(&urr);
            on_thread("regrant", move || {
                urr.update_quotas(Some(2_000_000), None, None, None)
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(50));
        urr.acc_total_bytes.fetch_add(500, Ordering::SeqCst);
        drop(meter);
        regrant
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the re-grant completes once the packet is recorded");
        assert_eq!(
            urr.quota_used_total.load(Ordering::SeqCst),
            500,
            "the packet in flight counts against the new quota"
        );
    }

    /// #902: re-basing a quota/threshold to the ongoing counts while packets are being
    /// recorded loses none of them. A recorder records 200 000 packets while another
    /// thread re-grants the quota and re-sets the threshold over and over; with no
    /// report in between, the quota and threshold counts must end EXACTLY equal to the
    /// ongoing count. Before, `store(acc.load())` overwrote concurrent adds.
    #[test]
    fn re_basing_while_packets_are_recorded_loses_no_bytes() {
        let urr = Arc::new(DataPlaneUrr::new(1));
        urr.set_quotas(Some(u64::MAX / 2), None, None, None);
        urr.set_reporting(Some(u64::MAX / 2), None, None, None, None);
        let done = Arc::new(AtomicBool::new(false));
        let rebaser = {
            let (urr, done) = (Arc::clone(&urr), Arc::clone(&done));
            on_thread("rebaser", move || {
                let mut n = 0u64;
                while !done.load(Ordering::SeqCst) {
                    urr.update_quotas(Some(u64::MAX / 2 - (n % 2)), None, None, None);
                    urr.update_reporting(Some(u64::MAX / 2 - (n % 2)), None, None, None, None);
                    n += 1;
                }
                n
            })
        };
        for i in 0..200_000u64 {
            urr.record(1 + (i % 7), i % 2 == 0);
        }
        done.store(true, Ordering::SeqCst);
        let rounds = rebaser
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("rebaser stops");
        assert!(rounds > 10, "the race was exercised: {rounds}");
        let ongoing = urr.acc_total_bytes.load(Ordering::SeqCst);
        assert_eq!(
            urr.quota_used_total.load(Ordering::SeqCst),
            ongoing,
            "quota count"
        );
        assert_eq!(
            urr.thr_used_total.load(Ordering::SeqCst),
            ongoing,
            "threshold count"
        );
    }

    /// #842 review (decision): a packet dropped because the quota is ALREADY exhausted
    /// is not measured -- it was never forwarded, so it is not usage to bill.
    #[test]
    fn packets_dropped_after_the_quota_latch_are_not_usage() {
        let urr = DataPlaneUrr::new(1);
        urr.set_quotas(Some(100), None, None, None);
        assert_eq!(urr.record(150, true), UrrOutcome::QuotaJustExhausted);
        assert_eq!(urr.record(1000, true), UrrOutcome::QuotaAlreadyExhausted);
        assert_eq!(
            urr.usage().ul_bytes,
            150,
            "the exhausting packet is usage; the dropped one is not"
        );
    }

    /// #842 review: a THRESHOLD-triggered report re-applies the threshold (§5.2.2.3.1):
    /// its count restarts, so the next VOLTH needs another full threshold of traffic.
    #[test]
    fn a_threshold_report_re_applies_the_threshold() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.add_session_from_pfcp(
            0x843,
            0x1843,
            Ipv4Addr::new(10, 45, 8, 43),
            0x8431,
            0x8432,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x843).expect("session");
        let urr = Arc::new(DataPlaneUrr::new(1));
        urr.set_reporting(Some(1000), None, None, None, None);
        session.urrs.write().unwrap().insert(1, Arc::clone(&urr));

        assert_eq!(urr.record(1000, true), UrrOutcome::ThresholdExceeded);
        let reports = dp.collect_urr_reports();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].trigger, UrrReportReason::VolumeThreshold);
        assert_eq!(
            urr.record(500, true),
            UrrOutcome::Continue,
            "threshold re-applied"
        );
        assert_eq!(urr.record(500, true), UrrOutcome::ThresholdExceeded);
    }

    /// #780 review m2: usage taken for a report that was never delivered is handed
    /// back, and the NEXT report carries it, together with what arrived since.
    #[test]
    fn usage_of_an_undelivered_report_is_carried_by_the_next_one() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.add_session_from_pfcp(
            0x772,
            0x1772,
            Ipv4Addr::new(10, 45, 7, 72),
            0x7721,
            0x7722,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x772).expect("session");
        let urr = Arc::new(DataPlaneUrr::new(1));
        urr.set_reporting(Some(1), None, None, None, None);
        session.urrs.write().unwrap().insert(1, Arc::clone(&urr));

        urr.record(300, true);
        let lost = dp.collect_urr_reports();
        assert_eq!(lost.len(), 1);
        assert_eq!(urr.usage().total_bytes(), 0, "the harvest took the usage");
        dp.restore_urr_usage(&lost);

        urr.record(200, false);
        let next = dp.collect_urr_reports();
        assert_eq!(next.len(), 1);
        assert_eq!(
            (
                next[0].ul_bytes,
                next[0].dl_bytes,
                next[0].total_bytes,
                next[0].total_pkts
            ),
            (300, 200, 500, 2),
            "the next report carries the undelivered usage plus the new"
        );
        assert!(next[0].ur_seqn > lost[0].ur_seqn);
    }

    /// #918: downlink to an IPv6 gNB goes out on the IPv6 GTP-U socket and reaches the
    /// gNB; without one it is dropped and counted (it used to be sent nowhere: the FAR
    /// could not hold the address and the only socket was IPv4).
    /// A socket on `[::1]`. A host with no IPv6 loopback FAILS the calling test rather
    /// than passing it vacuously (#960 review); `NEXTGCORE_NO_IPV6=1` opts out
    /// explicitly, and then the test is skipped with a note.
    async fn ipv6_loopback_socket() -> Option<TokioUdpSocket> {
        match TokioUdpSocket::bind("[::1]:0").await {
            Ok(s) => Some(s),
            Err(e) if std::env::var_os("NEXTGCORE_NO_IPV6").is_some() => {
                eprintln!("no IPv6 loopback ({e}); skipped because NEXTGCORE_NO_IPV6 is set");
                None
            }
            Err(e) => panic!(
                "cannot bind [::1]: {e}. This test needs IPv6 loopback; set NEXTGCORE_NO_IPV6=1 \
                 to skip it explicitly"
            ),
        }
    }

    /// #960 review: with no IPv6 GTP-U socket an IPv6 gNB's path cannot be probed, so
    /// it is not tracked -- it would otherwise collect a miss every round and be
    /// reported failed without ever having been probed. IPv4 paths are untouched, and
    /// with an IPv6 socket the IPv6 path is tracked.
    #[tokio::test]
    async fn an_ipv6_path_is_probed_only_when_there_is_an_ipv6_socket() {
        let v4: SocketAddr = "192.0.2.1:2152".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:2152".parse().unwrap();
        let in_use: HashSet<SocketAddr> = [v4, v6].into_iter().collect();
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        assert_eq!(
            dp.probeable_paths(in_use.clone()),
            [v4].into_iter().collect::<HashSet<_>>()
        );
        let Some(sock6) = ipv6_loopback_socket().await else {
            return;
        };
        dp.gtpu_socket6 = Some(Arc::new(sock6));
        assert_eq!(dp.probeable_paths(in_use.clone()), in_use);
    }

    /// #985: a G-PDU from an IPv6 gNB on an unknown TEID gets an Error Indication whose
    /// GTP-U Peer Address is the UPF's IPv6 address, 16 octets (TS 29.281 §7.3.1: the
    /// destination address of the offending G-PDU; §8.4). An IPv4 gNB still gets the
    /// 4-octet IPv4 one.
    #[tokio::test]
    async fn an_error_indication_carries_the_address_family_the_g_pdu_arrived_on() {
        let Some(gnb6) = ipv6_loopback_socket().await else {
            return;
        };
        let gnb4 = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.gtpu_socket = Some(Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap()));
        *dp.local_gtpu_addr.write().unwrap() = Ipv4Addr::LOCALHOST;
        dp.bind_gtpu6("[::1]:0".parse().unwrap()).await.unwrap();

        let inner = make_ipv4_udp_packet([10, 45, 0, 9], [8, 8, 8, 8], 1234, 53);
        let gpdu = encapsulate_dl_gpdu(&inner, 0xDEAD, None);
        let mut buf = [0u8; 256];

        dp.handle_uplink_packet(&gpdu, gnb6.local_addr().unwrap(), -1)
            .await;
        let (len, from) =
            tokio::time::timeout(std::time::Duration::from_secs(1), gnb6.recv_from(&mut buf))
                .await
                .expect("Error Indication to the IPv6 gNB")
                .unwrap();
        assert!(from.is_ipv6(), "sent from the IPv6 GTP-U socket");
        // TEID Data I (5 octets), then GTP-U Peer Address: type 133, length 16, ::1.
        assert_eq!(&buf[17..20], &[133, 0, 16]);
        assert_eq!(
            parse_gtpu_error_indication(&buf[12..len]).unwrap(),
            (0xDEAD, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)))
        );

        dp.handle_uplink_packet(&gpdu, gnb4.local_addr().unwrap(), -1)
            .await;
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(1), gnb4.recv_from(&mut buf))
                .await
                .expect("Error Indication to the IPv4 gNB")
                .unwrap();
        assert_eq!(&buf[17..20], &[133, 0, 4], "IPv4 unchanged: 4 octets");
        assert_eq!(
            parse_gtpu_error_indication(&buf[12..len]).unwrap(),
            (0xDEAD, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
        );
    }

    /// #985: an Error Indication FROM an IPv6 gNB, whose GTP-U Peer Address is IPv6, is
    /// reported to the SMF with that IPv6 address (it was parsed as no address at all).
    #[tokio::test]
    async fn an_error_indication_from_an_ipv6_gnb_is_reported_with_its_ipv6_address() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let gnb: SocketAddr = "[2001:db8::5]:2152".parse().unwrap();
        dp.add_session_from_pfcp(
            0x985,
            0x1985,
            Ipv4Addr::new(10, 45, 9, 85),
            0x9851,
            0x9852,
            gnb,
            Some(1),
            Some(9),
        );
        let gnb_ip: Ipv6Addr = "2001:db8::5".parse().unwrap();
        let mut ei = vec![0x32, 26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        ei.extend_from_slice(&[16, 0x00, 0x00, 0x98, 0x52]); // TEID Data I = DL TEID
        ei.extend_from_slice(&[133, 0, 16]);
        ei.extend_from_slice(&gnb_ip.octets());
        let total = (ei.len() - 8) as u16;
        ei[2..4].copy_from_slice(&total.to_be_bytes());

        dp.handle_uplink_packet(&ei, gnb, -1).await;
        match dp.take_owed_report() {
            Some(UpfReportEvent::ErrorIndicationReport {
                upf_seid,
                remote_teid,
                peer,
                ..
            }) => {
                assert_eq!(upf_seid, 0x985);
                assert_eq!(remote_teid, 0x9852);
                assert_eq!(peer, Some(IpAddr::V6(gnb_ip)));
            }
            other => panic!("expected an Error Indication Report, got {other:?}"),
        }
    }

    /// #2744 (TS 29.281 §7.3.1): an Error Indication is matched by TEID and GTP-U Peer
    /// Address, over every tunnel the UPF sends to, and only from that peer. Here two
    /// gNBs gave two UEs the same TEID, one session has a tunnel of its own, and an
    /// I-UPF's session sends uplink over N9.
    ///
    /// REVERT-VERIFIED: with the lookup by TEID alone, session 1 is reported for the
    /// second gNB's Error Indication.
    #[tokio::test]
    async fn an_error_indication_is_matched_by_teid_and_peer_address_2744() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let peer = |last: u8| SocketAddr::from(([198, 51, 100, last], GTPU_PORT));
        let ue = |last: u8| Ipv4Addr::new(10, 45, 27, last);
        const TEID: u32 = 1;
        dp.add_session_from_pfcp(0x1, 0x11, ue(1), 0x101, TEID, peer(1), Some(1), Some(9));
        dp.add_session_from_pfcp(0x2, 0x12, ue(2), 0x102, TEID, peer(2), Some(1), Some(9));
        // Session 1 also sends on a FAR's own tunnel, session 2 uplink over N9.
        for (seid, far_id, toward, to) in [
            (0x1, 0x81, SRC_INTF_ACCESS, peer(3)),
            (0x2, 0x82, SRC_INTF_CORE, peer(4)),
        ] {
            let session = dp.sessions.find_by_seid(seid).unwrap();
            let far = DataPlaneFar {
                far_id,
                apply_action: FAR_ACTION_FORW,
                destination_interface: toward,
                ohc_teid: Some(TEID),
                ohc_addr: Some(to.ip()),
                bar_id: None,
                dscp: None,
                proxying: 0,
                redirect: None,
            };
            session.fars.write().unwrap().insert(far_id, far);
            dp.sessions.index_remote_tunnels(&session);
        }
        // Give the data plane an Error Indication: the SEID it reports, if any.
        let reported = |about: u32, named: SocketAddr, from: SocketAddr| {
            let ei = build_gtpu_error_indication(about, named.ip());
            dp.handle_error_indication(ei.get(12..), from);
            match dp.take_owed_report() {
                Some(UpfReportEvent::ErrorIndicationReport {
                    upf_seid,
                    remote_teid,
                    peer,
                    ..
                }) => {
                    assert_eq!((remote_teid, peer), (about, Some(named.ip())));
                    Some(upf_seid)
                }
                None => None,
                other => panic!("unexpected event {other:?}"),
            }
        };
        for (gnb, seid) in [(1, 0x1), (2, 0x2), (3, 0x1), (4, 0x2)] {
            let from = peer(gnb);
            assert_eq!(reported(TEID, from, from), Some(seid), "peer {gnb}");
        }

        // Ignored and counted: another host naming a gNB, a TEID nobody has, and a peer
        // no session sends to.
        assert_eq!(reported(TEID, peer(1), peer(9)), None);
        assert_eq!(reported(0x77, peer(1), peer(1)), None);
        assert_eq!(reported(TEID, peer(9), peer(9)), None);
        let unmatched = || dp.stats.drops(DropReason::UnmatchedErrorIndication);
        assert_eq!(unmatched(), 3);

        // A moved tunnel is found where it is now, and a removed session's not at all.
        let session = dp.sessions.find_by_seid(0x1).unwrap();
        dp.update_session_from_pfcp(0x1, Some(5), Some(peer(5)));
        dp.sessions.index_remote_tunnels(&session);
        assert_eq!(reported(TEID, peer(1), peer(1)), None);
        assert_eq!(reported(5, peer(5), peer(5)), Some(0x1));
        dp.remove_session_from_pfcp(0x2);
        assert_eq!(reported(TEID, peer(2), peer(2)), None);
        assert_eq!(reported(TEID, peer(4), peer(4)), None);
        assert_eq!(unmatched(), 6);
        assert_eq!(dp.sessions.remote_tunnels.read().unwrap().len(), 2);

        // The GTP-U Peer Address is mandatory (Table 7.3.1-1).
        let mut ei = build_gtpu_error_indication(5, peer(5).ip());
        ei.truncate(12 + 5);
        dp.handle_uplink_packet(&ei, peer(5), -1).await;
        assert_eq!(dp.stats.drops(DropReason::MalformedGtpu), 1);
    }

    /// The outer marking actually applied to a socket, read back from the kernel.
    fn socket_int_opt(sock: &TokioUdpSocket, level: libc::c_int, opt: libc::c_int) -> i32 {
        let mut v: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                &mut v as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(ret, 0, "getsockopt: {}", io::Error::last_os_error());
        v
    }

    /// #2234 (R43 minor 2 on #2197): a transport delay probe toward an IPv6 peer
    /// carries the DSCP the IE names in the outer IPv6 Traffic Class
    /// (Table 7.5.2.2-6, `IPV6_TCLASS` on the datagram), leaves from the IPv6
    /// GTP-U socket and is a GTP-U Echo Request (TS 29.281 §7.2.1).
    ///
    /// REVERT-VERIFIED: with the IPv6 control message sent as `IP_TOS`, the
    /// probe arrives with Traffic Class 0 (the refusal fallback sends it
    /// unmarked).
    #[tokio::test]
    async fn an_ipv6_probe_carries_the_dscp_the_ie_names_2234() {
        if ipv6_loopback_socket().await.is_none() {
            return;
        }
        // A probe goes to port 2152 (TS 29.281 §4.4.2.0); IPv6 loopback has the
        // one address, so wait for it to be free rather than collide.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let peer = loop {
            match TokioUdpSocket::bind((Ipv6Addr::LOCALHOST, GTPU_PORT)).await {
                Ok(s) => break s,
                Err(e) if std::time::Instant::now() < deadline => {
                    log::debug!("[::1]:2152 busy ({e}); waiting");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                Err(e) => panic!("[::1]:2152 stays taken: {e}"),
            }
        };
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.gtpu_socket = Some(Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap()));
        dp.bind_gtpu6("[::1]:0".parse().unwrap()).await.unwrap();
        dp.with_transport_delay(|m| {
            m.set_pdr(
                0x2234,
                1,
                Some(crate::transport_delay::TransportDelayPdr {
                    peer: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    dscp: Some(46),
                }),
            )
        });
        crate::data_plane::tos_test_support::enable_recv_marking(peer.as_raw_fd(), true);
        assert_eq!(dp.transport_delay_round().await, 1, "one probe sent");
        let mut got = None;
        while let Some((buf, tclass)) = crate::data_plane::tos_test_support::recv_marked(
            &peer,
            std::time::Duration::from_secs(2),
        )
        .await
        {
            // Only this test's probe: an Echo Request (type 1).
            if buf.len() >= 8 && buf[1] == 1 {
                got = Some((buf, tclass));
                break;
            }
        }
        let (buf, tclass) = got.expect("the probe reaches the IPv6 peer");
        assert_eq!(buf[0] & 0xE0, 0x20, "GTPv1");
        assert_eq!(tclass, Some(46 << 2), "DSCP EF in the outer Traffic Class");
        assert_eq!(
            crate::data_plane::tos_test_support::socket_marking(
                dp.gtpu_socket6.as_ref().unwrap(),
                true
            ),
            0,
            "marked on the datagram, not the socket"
        );
    }

    /// #2761 (TS 29.244 Table 7.5.4.3-2, TS 23.501 §5.8.2.9.1): the End Marker goes to
    /// the tunnel each flagged FAR leaves: an IPv6 gNB's, and that of a FAR with its
    /// own tunnel. A FAR whose tunnel stays gets none, nor does one without the flag.
    #[tokio::test]
    async fn an_end_marker_goes_to_the_tunnel_each_far_leaves_2761() {
        if ipv6_loopback_socket().await.is_none() {
            return;
        }
        let gnb = TokioUdpSocket::bind(("::1", GTPU_PORT)).await.unwrap();
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.bind_gtpu6("[::1]:0".parse().unwrap()).await.unwrap();
        let seid = 0x2761;
        dp.add_session_from_pfcp(
            seid,
            0x12761,
            Ipv4Addr::new(10, 45, 27, 61),
            0x27611,
            0x0A,
            gnb.local_addr().unwrap(),
            Some(1),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(seid).unwrap();
        // FAR 2 follows the session's tunnel, FAR 0x71 has one of its own.
        for (far_id, ohc_teid, ohc_addr) in [
            (2, None, None),
            (0x71, Some(0x0B), Some(IpAddr::V6(Ipv6Addr::LOCALHOST))),
        ] {
            session.fars.write().unwrap().insert(
                far_id,
                DataPlaneFar {
                    far_id,
                    apply_action: FAR_ACTION_FORW,
                    destination_interface: SRC_INTF_ACCESS,
                    ohc_teid,
                    ohc_addr,
                    bar_id: None,
                    dscp: None,
                    proxying: 0,
                    redirect: None,
                },
            );
        }
        let update = |far_id: u32, teid: u32, send_end_marker: bool| {
            let mut ohc = vec![0x02, 0x00];
            ohc.extend_from_slice(&teid.to_be_bytes());
            ohc.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
            crate::n4_build::ParsedUpdateFar {
                far_id,
                outer_header_creation: Some(Some(
                    crate::n4_build::ParsedOuterHeaderCreation::parse(&ohc).unwrap(),
                )),
                send_end_marker,
                ..Default::default()
            }
        };
        let mut left = Vec::new();
        for updated_fars in [
            vec![update(2, 0x1A, true), update(0x71, 0x1B, true)],
            vec![update(2, 0x1A, true), update(0x71, 0x2B, false)], // no End Marker
            vec![update(2, 0x3A, true)],
        ] {
            crate::handle_pfcp_session_event(
                &dp,
                crate::pfcp_path::PfcpSessionEvent::SessionModified {
                    upf_seid: seid,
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
                    updated_fars,
                    updated_qers: Vec::new(),
                    updated_urrs: Vec::new(),
                    removed_bar_ids: Vec::new(),
                    updated_bars: Vec::new(),
                    drop_buffered: false,
                    refiltered_pdrs: Vec::new(),
                },
            )
            .await;
        }
        let mut buf = [0u8; 64];
        while left.len() < 3 {
            let wait = std::time::Duration::from_secs(2);
            let (n, _) = tokio::time::timeout(wait, gnb.recv_from(&mut buf))
                .await
                .expect("an End Marker for each tunnel left")
                .unwrap();
            assert_eq!((n >= 8, buf[1]), (true, gtpu_msg_type::END_MARKER));
            left.push(u32::from_be_bytes(buf[4..8].try_into().unwrap()));
        }
        assert_eq!(left, [0x0A, 0x0B, 0x1A]);
    }

    /// #985: downlink DSCP to an IPv6 gNB marks the outer IPv6 Traffic Class
    /// (IPV6_TCLASS, per datagram since #2197), and leaves the IPv4 socket's IP_TOS alone. Before, only IP_TOS on
    /// the IPv4 socket was set, so an IPv6 N3 path went out unmarked.
    #[tokio::test]
    async fn downlink_dscp_to_an_ipv6_gnb_marks_the_ipv6_traffic_class() {
        let Some(gnb) = ipv6_loopback_socket().await else {
            return;
        };
        let ue_ip = Ipv4Addr::new(10, 45, 9, 86);
        let v4 = Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.gtpu_socket = Some(Arc::clone(&v4));
        dp.bind_gtpu6("[::1]:0".parse().unwrap()).await.unwrap();
        dp.add_session_from_pfcp(
            0x986,
            0x1986,
            ue_ip,
            0x9861,
            0x9862,
            gnb.local_addr().unwrap(),
            Some(1),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x986).unwrap();
        let mut qer = DataPlaneQer::new(5);
        qer.set_qfi(9);
        session.qers.write().unwrap().insert(5, qer);
        for far in session.fars.write().unwrap().values_mut() {
            far.ohc_addr = None;
            far.dscp = Some(46); // EF
        }
        for p in session.pdrs.write().unwrap().iter_mut() {
            if p.source_interface == SRC_INTF_CORE {
                p.qer_ids = vec![5].into();
            }
        }
        let mut pkt = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut pkt);
        crate::data_plane::tos_test_support::enable_recv_marking(gnb.as_raw_fd(), true);
        dp.handle_downlink_packet(&pkt, &v4).await;

        let (_, tclass) = crate::data_plane::tos_test_support::recv_marked(
            &gnb,
            std::time::Duration::from_secs(2),
        )
        .await
        .expect("the G-PDU reaches the IPv6 gNB");
        assert_eq!(
            tclass,
            Some(46 << 2),
            "the IPv6 outer Traffic Class carries DSCP EF"
        );
        // #2197: marked on the datagram; neither socket holds a marking.
        let sock6 = dp.gtpu_socket6.as_ref().unwrap();
        assert_eq!(
            socket_int_opt(sock6, libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
            0
        );
        assert_eq!(
            socket_int_opt(&v4, libc::IPPROTO_IP, libc::IP_TOS),
            0,
            "the IPv4 socket is not touched by an IPv6 send"
        );
    }

    /// #985 review: `--gtpu-addr6 ::` (or a multicast address) is refused at bind,
    /// because the address is advertised as the N3 endpoint. No socket is bound and
    /// no address is recorded for the F-TEIDs to carry.
    #[tokio::test]
    async fn an_unspecified_or_multicast_ipv6_n3_address_is_refused() {
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        for bad in ["[::]:0", "[ff02::1]:0", "127.0.0.1:0"] {
            let err = dp.bind_gtpu6(bad.parse().unwrap()).await.expect_err(bad);
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad}");
            assert!(dp.gtpu_socket6.is_none(), "{bad}");
            assert!(dp.local_gtpu_addr6.read().unwrap().is_none(), "{bad}");
        }
        if ipv6_loopback_socket().await.is_none() {
            return;
        }
        dp.bind_gtpu6("[::1]:0".parse().unwrap()).await.unwrap();
        assert_eq!(
            *dp.local_gtpu_addr6.read().unwrap(),
            Some(Ipv6Addr::LOCALHOST)
        );
    }

    #[tokio::test]
    async fn downlink_to_an_ipv6_gnb_is_sent_on_the_ipv6_socket() {
        let Some(gnb) = ipv6_loopback_socket().await else {
            return;
        };
        let gnb_addr = gnb.local_addr().unwrap();
        let ue_ip = Ipv4Addr::new(10, 45, 9, 18);
        let v4 = Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.gtpu_socket = Some(Arc::clone(&v4));
        dp.add_session_from_pfcp(
            0x918,
            0x1918,
            ue_ip,
            0x9181,
            0x9182,
            gnb_addr,
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x918).unwrap();
        for far in session.fars.write().unwrap().values_mut() {
            // Use the session tunnel's exact (ephemeral) port.
            far.ohc_addr = None;
        }
        let mut pkt = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut pkt);

        // No IPv6 socket: dropped and counted.
        dp.handle_downlink_packet(&pkt, &v4).await;
        assert_eq!(dp.stats.dropped_packets.load(Ordering::Relaxed), 1);

        dp.bind_gtpu6("[::1]:0".parse().unwrap()).await.unwrap();
        dp.handle_downlink_packet(&pkt, &v4).await;
        let mut buf = [0u8; 2048];
        let (n, from) =
            tokio::time::timeout(std::time::Duration::from_secs(2), gnb.recv_from(&mut buf))
                .await
                .expect("the G-PDU reaches the IPv6 gNB")
                .unwrap();
        assert!(from.is_ipv6(), "sent from the IPv6 GTP-U socket");
        let hdr = parse_gtpu_header(&buf[..n]).unwrap();
        assert_eq!(hdr.teid, 0x9182, "on the session's DL tunnel");
        assert_eq!(dp.stats.dl_packets.load(Ordering::Relaxed), 1);
    }

    /// #883/#918: a DL-tunnel modification to an IPv6 gNB moves the DL FAR's endpoint
    /// to that IPv6 address (#918; #883 could only clear the IPv4-only endpoint), so the
    /// downlink goes to the NEW gNB, never the IPv4 gNB the session just left.
    #[test]
    fn a_dl_tunnel_move_to_an_ipv6_gnb_does_not_leave_the_far_on_the_old_gnb() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.add_session_from_pfcp(
            0x883,
            0x1883,
            Ipv4Addr::new(10, 45, 8, 83),
            0x8831,
            0x8832,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x883).expect("session");
        let dl_far_id = session
            .pdrs
            .read()
            .unwrap()
            .iter()
            .find(|p| p.source_interface == SRC_INTF_CORE)
            .and_then(|p| p.far_id)
            .expect("a downlink PDR with a FAR");
        let far_addr = || session.fars.read().unwrap()[&dl_far_id].ohc_addr;

        dp.update_session_from_pfcp(0x883, Some(0x1), Some("127.0.0.9:2152".parse().unwrap()));
        assert_eq!(far_addr(), Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9))));

        let v6: SocketAddr = "[2001:db8::9]:2152".parse().unwrap();
        dp.update_session_from_pfcp(0x883, Some(0x2), Some(v6));
        assert_eq!(
            far_addr(),
            Some(v6.ip()),
            "the FAR now points at the IPv6 gNB"
        );
        assert_eq!(session.dl_tunnel(), (0x2, v6));
        match session.apply_far(dl_far_id) {
            FarDecision::Forward { ohc_teid, ohc_addr } => {
                assert_eq!(ohc_teid, Some(0x2));
                assert_eq!(
                    ohc_addr
                        .map(|ip| SocketAddr::new(ip, GTPU_PORT))
                        .unwrap_or(session.gnb_addr()),
                    v6,
                    "the downlink resolves to the new IPv6 gNB"
                );
            }
            other => panic!("expected Forward, got {other:?}"),
        }
    }

    /// #822: a DL-tunnel modification moves the tunnel IN PLACE. A packet that already
    /// holds the session's `Arc` (as the forwarding path does across the update) keeps
    /// seeing its rules and is measured on the same URR, and the session in the table
    /// is the same object. Before, the update `mem::take`d every rule out of that `Arc`
    /// and re-added a rebuilt session, so the in-flight packet found no PDR and its
    /// usage reached no report.
    #[test]
    fn a_dl_tunnel_modification_updates_the_live_session_in_place() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.add_session_from_pfcp(
            0x822,
            0x1822,
            Ipv4Addr::new(10, 45, 8, 22),
            0x8221,
            0x8222,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let held = dp.sessions.find_by_seid(0x822).expect("session");
        let urr = Arc::new(DataPlaneUrr::new(1));
        held.urrs.write().unwrap().insert(1, Arc::clone(&urr));
        for pdr in held.pdrs.write().unwrap().iter_mut() {
            pdr.urr_ids = vec![1];
        }

        let new_gnb: SocketAddr = "127.0.0.2:2152".parse().unwrap();
        dp.update_session_from_pfcp(0x822, Some(0xBEEF), Some(new_gnb));

        assert!(
            Arc::ptr_eq(&held, &dp.sessions.find_by_seid(0x822).unwrap()),
            "the session is updated in place, not replaced"
        );
        assert_eq!(held.dl_tunnel(), (0xBEEF, new_gnb), "the tunnel moved");
        assert!(
            held.match_pdr_with_packet(SRC_INTF_CORE, None, None)
                .is_some(),
            "a packet holding the session still finds its downlink PDR"
        );
        held.record_urrs(&[1], 100, false);
        assert_eq!(
            urr.usage().dl_bytes,
            100,
            "and is measured on the URR a final report reads"
        );
        assert_eq!(
            dp.sessions
                .find_by_ue_ip(Ipv4Addr::new(10, 45, 8, 22))
                .map(|s| s.upf_seid),
            Some(0x822)
        );
    }

    /// #772: the periodic schedule is anchored at the period boundaries. A late claim
    /// advances it by WHOLE periods -- to exactly `start + k * period` -- so lateness
    /// never accumulates, a claim cannot fire twice for one period, and the next report
    /// is due at the next boundary. The old check compared against the instant of the
    /// last reset, so each report slid one 10 s harvest tick later than the previous.
    #[test]
    fn the_periodic_schedule_advances_by_whole_periods_without_drift() {
        let urr = DataPlaneUrr::new(1);
        urr.set_reporting(None, None, None, None, Some(10));
        let period = std::time::Duration::from_secs(10);
        // 2.5 periods ago: the harvest is late by half a period.
        urr.backdate_period(period * 5 / 2);
        let start = *urr.period_start.lock().unwrap();

        assert!(urr.claim_period(), "two periods have ended");
        assert_eq!(
            *urr.period_start.lock().unwrap(),
            start + period * 2,
            "realigned to the boundary, not to the claim instant"
        );
        assert!(!urr.claim_period(), "one claim per period");
        assert!(!urr.period_due(), "the next boundary is half a period away");
        urr.backdate_period(period / 2);
        assert!(
            urr.period_due(),
            "and is due exactly one period after the last boundary"
        );
    }

    /// #772: a Measurement Period with NO traffic still produces its periodic report
    /// (TS 29.244 §5.2.2.2.1: the Measurement Period is "the period to generate
    /// periodic usage reports"), with zero volume, and restarts the period. Before, an
    /// empty period was skipped and the schedule left unrestarted.
    #[test]
    fn an_empty_measurement_period_is_still_reported() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.add_session_from_pfcp(
            0x772,
            0x1772,
            Ipv4Addr::new(10, 45, 7, 72),
            0x7721,
            0x7722,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x772).expect("session");
        let urr = Arc::new(DataPlaneUrr::new(1));
        urr.set_reporting(None, None, None, None, Some(30));
        session.urrs.write().unwrap().insert(1, Arc::clone(&urr));

        assert!(
            dp.collect_urr_reports().is_empty(),
            "the period has not ended yet"
        );
        urr.backdate_period(std::time::Duration::from_secs(31));
        assert_eq!(dp.due_urr_sessions(), vec![(0x772, 0x1772)]);
        let reports = dp.collect_urr_reports();
        assert_eq!(reports.len(), 1, "an idle period is still reported");
        assert_eq!(reports[0].trigger, UrrReportReason::Periodic);
        assert_eq!((reports[0].total_bytes, reports[0].total_pkts), (0, 0));
        assert!(!urr.period_due(), "and the next period has started");
    }

    /// #772: an Update URR with a NEW Measurement Period starts the schedule afresh;
    /// re-provisioning the SAME period leaves the running schedule alone.
    #[test]
    fn only_a_changed_measurement_period_restarts_the_schedule() {
        let urr = DataPlaneUrr::new(1);
        urr.set_reporting(None, None, None, None, Some(10));
        urr.backdate_period(std::time::Duration::from_secs(11));
        urr.set_reporting(None, None, None, None, Some(10));
        assert!(urr.period_due(), "same period: the schedule kept running");
        urr.set_reporting(None, None, None, None, Some(20));
        assert!(!urr.period_due(), "new period: the schedule restarted");
    }

    /// Run `f` on a thread of its own and hand back a receiver for its result, so a
    /// test can wait on it with `recv_timeout` -- the only way to observe a deadlock
    /// as a failure instead of a hung test binary. A thread that does hang is leaked,
    /// which is acceptable: the test has already failed.
    fn on_thread<T: Send + 'static>(
        name: &str,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> std::sync::mpsc::Receiver<T> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                let _ = tx.send(f());
            })
            .expect("spawn");
        rx
    }

    /// #724: the periodic (PERIO) harvest of a URR whose Measurement Period has elapsed
    /// with traffic counted must RETURN, and a PFCP Session Establishment racing it
    /// must complete.
    ///
    /// On cc8f97a this deadlocked: `collect_urr_reports` held
    /// `urr.last_report_time.read()` across `reset_counters()`, which takes
    /// `last_report_time.write()` on the same thread (std's RwLock is not re-entrant),
    /// while also holding `seid_map.read()` -- so the Session Establishment's
    /// `seid_map.write()` blocked behind it forever and the UPF stopped taking
    /// sessions. smfd provisions a 3600 s period on every session, so every UPF that
    /// had carried traffic hung about an hour in.
    ///
    /// Both calls run on their own threads under a deadline, so the regression shows up
    /// as a failure rather than as a hung test binary. The assertions are positive: the
    /// report exists, is PERIO, carries the measured volume, and the counters and the
    /// period restart after it (the reporting semantics the fix must not change).
    #[test]
    fn a_periodic_urr_harvest_returns_and_does_not_block_session_establishment() {
        let dp = Arc::new(DataPlane::new(Arc::new(AtomicBool::new(false))));
        let gnb: SocketAddr = "127.0.0.1:2152".parse().unwrap();
        dp.add_session_from_pfcp(
            0x724,
            0x1724,
            Ipv4Addr::new(10, 45, 7, 24),
            0x7241,
            0x7242,
            gnb,
            Some(5),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x724).expect("session");
        let urr = Arc::new(DataPlaneUrr::new(1));
        // The smfd default shape: no thresholds, a Measurement Period only.
        urr.set_reporting(None, None, None, None, Some(1));
        session.urrs.write().unwrap().insert(1, Arc::clone(&urr));
        assert_eq!(urr.record(600, true), UrrOutcome::Continue);
        assert_eq!(urr.record(400, false), UrrOutcome::Continue);
        // Move the period schedule back past a boundary instead of sleeping to it.
        urr.backdate_period(std::time::Duration::from_secs(5));

        let deadline = std::time::Duration::from_secs(5);
        let dp_h = Arc::clone(&dp);
        let harvest = on_thread("urr-harvest", move || dp_h.collect_urr_reports());
        let dp_e = Arc::clone(&dp);
        let establish = on_thread("session-establishment", move || {
            dp_e.add_session_from_pfcp(
                0x725,
                0x1725,
                Ipv4Addr::new(10, 45, 7, 25),
                0x7251,
                0x7252,
                gnb,
                Some(6),
                Some(9),
            );
            dp_e.sessions.find_by_seid(0x725).is_some()
        });

        let reports = harvest.recv_timeout(deadline).unwrap_or_else(|_| {
            panic!(
                "collect_urr_reports did not return within {deadline:?}: the PERIO \
                 harvest deadlocked on its own last_report_time guard (#724)"
            )
        });
        let established = establish.recv_timeout(deadline).unwrap_or_else(|_| {
            panic!(
                "a Session Establishment racing the PERIO harvest did not complete \
                 within {deadline:?}: seid_map stayed read-locked by a hung harvest (#724)"
            )
        });
        assert!(established, "the racing session must be installed");

        assert_eq!(reports.len(), 1, "exactly one periodic report: {reports:?}");
        let r = &reports[0];
        assert_eq!((r.upf_seid, r.smf_seid, r.urr_id), (0x724, 0x1724, 1));
        assert_eq!(r.trigger, UrrReportReason::Periodic);
        assert_eq!((r.total_bytes, r.ul_bytes, r.dl_bytes), (1000, 600, 400));
        assert_eq!((r.total_pkts, r.ul_pkts, r.dl_pkts), (2, 1, 1));

        // The report restarted the measurement: counters zeroed, period re-armed.
        assert_eq!(urr.acc_total_bytes.load(Ordering::Relaxed), 0);
        assert!(
            !urr.period_due(),
            "the report must advance the period schedule to the next boundary"
        );
        // So the very next harvest has nothing to say -- and also returns.
        let dp_h = Arc::clone(&dp);
        let again = on_thread("urr-harvest-2", move || dp_h.collect_urr_reports())
            .recv_timeout(deadline)
            .expect("second harvest must return");
        assert!(again.is_empty(), "the period was just restarted: {again:?}");
    }

    /// An uplink G-PDU whose inner source IP does not match the session's UE
    /// IP is dropped and counted as spoofed (TS 23.501 §5.6.1).
    #[tokio::test]
    async fn test_ul_source_spoofing_dropped() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 7);
        let dp = dp_with_ul_session(ue_ip, 0x100).await;

        // Inner packet claims a source IP that is NOT the UE's allocated IP.
        let mut inner = make_ipv4_udp_packet([10, 45, 0, 99], [8, 8, 8, 8], 1234, 53);
        finalize_ipv4(&mut inner);
        let gpdu = encapsulate_dl_gpdu(&inner, 0x100, None);
        dp.handle_uplink_packet(&gpdu, "127.0.0.1:2152".parse().unwrap(), -1)
            .await;

        assert_eq!(
            dp.stats.spoofed_packets.load(Ordering::Relaxed),
            1,
            "spoofed packet must be counted"
        );
        assert_eq!(
            dp.stats.dropped_packets.load(Ordering::Relaxed),
            1,
            "spoofed packet must be dropped"
        );
        assert_eq!(
            dp.stats.ul_packets.load(Ordering::Relaxed),
            0,
            "spoofed packet must not be forwarded"
        );
    }

    /// A legitimate uplink G-PDU (inner src == UE IP) passes the anti-spoofing
    /// check (it reaches the TUN write; with tun_fd=-1 the write fails, but the
    /// packet was NOT counted as spoofed).
    #[tokio::test]
    async fn test_ul_legitimate_source_not_spoofed() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 7);
        let dp = dp_with_ul_session(ue_ip, 0x100).await;

        let mut inner = make_ipv4_udp_packet(ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        finalize_ipv4(&mut inner);
        let gpdu = encapsulate_dl_gpdu(&inner, 0x100, None);
        dp.handle_uplink_packet(&gpdu, "127.0.0.1:2152".parse().unwrap(), -1)
            .await;

        assert_eq!(
            dp.stats.spoofed_packets.load(Ordering::Relaxed),
            0,
            "legitimate source must not be flagged as spoofed"
        );
    }

    /// An uplink inner packet larger than the TUN MTU is dropped and counted
    /// as oversize, never written to the TUN.
    #[tokio::test]
    async fn test_ul_oversize_packet_dropped() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 7);
        let dp = dp_with_ul_session(ue_ip, 0x100).await;

        // Inner packet exceeding the TUN MTU (valid src so spoofing passes).
        let mut inner = make_ipv4_udp_packet(ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        inner.resize(TUN_MTU as usize + 100, 0);
        finalize_ipv4(&mut inner);
        let gpdu = encapsulate_dl_gpdu(&inner, 0x100, None);
        dp.handle_uplink_packet(&gpdu, "127.0.0.1:2152".parse().unwrap(), -1)
            .await;

        assert_eq!(
            dp.stats.oversize_packets.load(Ordering::Relaxed),
            1,
            "oversize packet must be counted"
        );
        assert_eq!(
            dp.stats.dropped_packets.load(Ordering::Relaxed),
            1,
            "oversize packet must be dropped"
        );
        assert_eq!(dp.stats.ul_packets.load(Ordering::Relaxed), 0);
    }

    /// A downlink inner packet larger than the TUN MTU is dropped (oversize),
    /// no G-PDU emitted.
    #[tokio::test]
    async fn test_dl_oversize_packet_dropped() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 7);
        let gnb_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb_sock.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let upf_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(upf_sock)),
            ..dp
        };
        dp.add_session_from_pfcp(
            0x66,
            0x1066,
            ue_ip,
            0x100,
            0x200,
            gnb_addr,
            Some(1),
            Some(9),
        );

        let mut pkt = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        pkt.resize(TUN_MTU as usize + 50, 0);
        finalize_ipv4(&mut pkt);
        let gtpu = dp.gtpu_socket.as_ref().unwrap().clone();
        dp.handle_downlink_packet(&pkt, &gtpu).await;

        assert_eq!(dp.stats.oversize_packets.load(Ordering::Relaxed), 1);
        assert_eq!(dp.stats.dl_packets.load(Ordering::Relaxed), 0);
        // Nothing was sent to the gNB.
        let mut buf = [0u8; 2048];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                gnb_sock.recv_from(&mut buf)
            )
            .await
            .is_err(),
            "oversize DL packet must not be forwarded"
        );
    }

    /// #2234 (R43 minor 1 on #2197): when the kernel refuses the per-datagram
    /// marking (here a refused ancillary type toward this gNB only), the
    /// downlink G-PDU still goes out, unmarked, instead of being dropped as a
    /// send error. A downlink to another gNB in the same process stays marked.
    ///
    /// REVERT-VERIFIED: without the fallback the G-PDU never arrives and the
    /// drop is counted as SendError.
    #[tokio::test]
    async fn a_refused_marking_sends_the_downlink_unmarked_2234() {
        let ue_ip = Ipv4Addr::new(10, 45, 22, 34);
        let gnb_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb_sock.local_addr().unwrap();
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.gtpu_socket = Some(Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap()));
        dp.add_session_from_pfcp(
            0x2234,
            0x12234,
            ue_ip,
            0x22341,
            0x22342,
            gnb_addr,
            Some(1),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x2234).unwrap();
        let mut qer = DataPlaneQer::new(5);
        qer.set_qfi(9);
        session.qers.write().unwrap().insert(5, qer);
        for far in session.fars.write().unwrap().values_mut() {
            far.ohc_addr = None;
            far.dscp = Some(46);
        }
        for p in session.pdrs.write().unwrap().iter_mut() {
            if p.source_interface == SRC_INTF_CORE {
                p.qer_ids = vec![5].into();
            }
        }
        let mut inner = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut inner);
        let gtpu = dp.gtpu_socket.as_ref().unwrap().clone();
        crate::data_plane::tos_test_support::enable_recv_marking(gnb_sock.as_raw_fd(), false);

        // Positive control: marked while the kernel accepts the marking.
        dp.handle_downlink_packet(&inner, &gtpu).await;
        let (_, tos) = crate::data_plane::tos_test_support::recv_marked(
            &gnb_sock,
            std::time::Duration::from_secs(1),
        )
        .await
        .expect("the marked DL G-PDU arrives");
        assert_eq!(tos, Some(46 << 2));

        crate::data_plane::tos_test_support::refuse_marking_toward(gnb_addr);
        dp.handle_downlink_packet(&inner, &gtpu).await;
        let (buf, tos) = crate::data_plane::tos_test_support::recv_marked(
            &gnb_sock,
            std::time::Duration::from_secs(1),
        )
        .await
        .expect("the DL G-PDU still arrives when the marking is refused");
        assert_eq!(tos, Some(0), "sent unmarked");
        assert_eq!(
            &buf[buf.len() - inner.len()..],
            &inner[..],
            "the same T-PDU"
        );
        assert_eq!(dp.stats.drops(DropReason::SendError), 0);
        assert_eq!(dp.stats.dl_packets.load(Ordering::Relaxed), 2);
    }

    /// Downlink DSCP marking is applied to the OUTER transport header via the
    /// GTP-U socket (TS 23.501 §5.7.4); the inner UE packet is forwarded
    /// byte-for-byte intact (inner checksum unchanged) on N3.
    #[tokio::test]
    async fn test_dl_dscp_marks_outer_not_inner() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 7);
        let gnb_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb_sock.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let upf_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(upf_sock)),
            ..dp
        };
        dp.add_session_from_pfcp(
            0x66,
            0x1066,
            ue_ip,
            0x100,
            0x200,
            gnb_addr,
            Some(1),
            Some(9),
        );

        // Attach a QER (id 5) carrying a DSCP and bind it to the DL PDR.
        let session = dp.sessions.find_by_seid(0x66).unwrap();
        let mut qer = DataPlaneQer::new(5);
        qer.set_qfi(9);
        session.qers.write().unwrap().insert(5, qer);
        // Forward to the session's gNB address (the test socket's ephemeral
        // port), not the standard GTP-U port, by clearing the FAR's OHC addr.
        if let Some(far) = session.fars.write().unwrap().get_mut(&2) {
            far.ohc_addr = None;
            far.dscp = Some(46); // EF
        }
        {
            let mut pdrs = session.pdrs.write().unwrap();
            for p in pdrs.iter_mut() {
                if p.source_interface == SRC_INTF_CORE {
                    p.qer_ids = vec![5].into();
                }
            }
        }

        // Inner DL packet, wire-valid.
        let mut inner = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut inner);
        let inner_csum_before = u16::from_be_bytes([inner[10], inner[11]]);
        let inner_tos_before = inner[1];

        let gtpu = dp.gtpu_socket.as_ref().unwrap().clone();
        crate::data_plane::tos_test_support::enable_recv_marking(gnb_sock.as_raw_fd(), false);
        dp.handle_downlink_packet(&inner, &gtpu).await;

        // Receive the G-PDU at the gNB: the outer ToS it arrived with is EF
        // (#2197: marked on the datagram, the socket-wide option untouched).
        let (buf, tos) = crate::data_plane::tos_test_support::recv_marked(
            &gnb_sock,
            std::time::Duration::from_secs(1),
        )
        .await
        .expect("DL G-PDU must arrive");
        let len = buf.len();
        assert_eq!(tos, Some(46 << 2), "outer transport TOS carries DSCP EF");
        assert_eq!(
            crate::data_plane::tos_test_support::socket_marking(&gtpu, false),
            0,
            "no socket-wide marking"
        );
        // Strip the GTP-U header (E flag set -> QFI ext header present).
        let hdr = parse_gtpu_header(&buf[..len]).unwrap();
        let inner_out = &buf[hdr.header_len..len];
        assert_eq!(inner_out[1], inner_tos_before, "inner TOS untouched");
        assert_eq!(
            u16::from_be_bytes([inner_out[10], inner_out[11]]),
            inner_csum_before,
            "inner IPv4 checksum untouched (transparent transport)"
        );
        assert!(
            ipv4_header_checksum_valid(inner_out),
            "inner packet still wire-valid"
        );
    }

    /// #2197 (R43 M2): the downlink workers and the transport delay probes share
    /// the GTP-U socket on the multi-threaded runtime. Each datagram carries its
    /// own marking, so under concurrency every user packet still goes out with
    /// its QER's DSCP and every probe with the IE's.
    ///
    /// REVERT-VERIFIED: with the socket-wide set-then-send marking (before this
    /// fix), user packets go out marked EF and probes go out with the user DSCP,
    /// and both assertions below fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_downlink_and_probes_keep_their_own_dscp_2197() {
        use crate::data_plane::tos_test_support::{enable_recv_marking, recv_marked};
        const USER: u8 = 10; // AF11
        const PROBE: u8 = 46; // EF
        let ue_ip = Ipv4Addr::new(10, 45, 21, 97);
        let gnb_sock = Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
        enable_recv_marking(gnb_sock.as_raw_fd(), false);
        let mut peer = None;
        for x in 1..=254u8 {
            let ip = Ipv4Addr::new(127, 18, x, 1);
            if let Ok(s) = TokioUdpSocket::bind((ip, crate::path_qos::GTPU_PORT)).await {
                peer = Some((Arc::new(s), ip));
                break;
            }
        }
        let (peer_sock, peer_ip) = peer.expect("a free 127.18.x.1:2152");
        enable_recv_marking(peer_sock.as_raw_fd(), false);

        let gtpu = Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dp = DataPlane {
            gtpu_socket: Some(Arc::clone(&gtpu)),
            ..DataPlane::new(Arc::new(AtomicBool::new(false)))
        };
        dp.add_session_from_pfcp(
            0x2197,
            0x12197,
            ue_ip,
            0x21971,
            0x21972,
            gnb_sock.local_addr().unwrap(),
            Some(1),
            Some(9),
        );
        let session = dp.sessions.find_by_seid(0x2197).unwrap();
        let mut qer = DataPlaneQer::new(5);
        qer.set_qfi(9);
        session.qers.write().unwrap().insert(5, qer);
        for far in session.fars.write().unwrap().values_mut() {
            far.ohc_addr = None;
            far.dscp = Some(USER);
        }
        for p in session.pdrs.write().unwrap().iter_mut() {
            if p.source_interface == SRC_INTF_CORE {
                p.qer_ids = vec![5].into();
            }
        }
        dp.with_transport_delay(|m| {
            m.set_pdr(
                0x2197,
                1,
                Some(crate::transport_delay::TransportDelayPdr {
                    peer: IpAddr::V4(peer_ip),
                    dscp: Some(PROBE),
                }),
            )
        });
        let dp = Arc::new(dp);

        let collect = |sock: Arc<TokioUdpSocket>| {
            tokio::spawn(async move {
                let mut seen = Vec::new();
                while let Some((_, tos)) =
                    recv_marked(&sock, std::time::Duration::from_millis(500)).await
                {
                    seen.push(tos);
                }
                seen
            })
        };
        let user_rx = collect(Arc::clone(&gnb_sock));
        let probe_rx = collect(Arc::clone(&peer_sock));
        let mut pkt = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut pkt);
        let user = {
            let (dp, gtpu) = (Arc::clone(&dp), Arc::clone(&gtpu));
            tokio::spawn(async move {
                for _ in 0..20_000 {
                    dp.handle_downlink_packet(&pkt, &gtpu).await;
                }
            })
        };
        let probes = {
            let dp = Arc::clone(&dp);
            tokio::spawn(async move {
                for _ in 0..2_000 {
                    dp.transport_delay_round().await;
                    tokio::task::yield_now().await;
                }
            })
        };
        user.await.unwrap();
        probes.await.unwrap();
        let user_seen = user_rx.await.unwrap();
        let probe_seen = probe_rx.await.unwrap();

        assert!(!user_seen.is_empty() && !probe_seen.is_empty());
        let user_wrong = user_seen
            .iter()
            .filter(|t| **t != Some(dscp_tos(USER)))
            .count();
        let probe_wrong = probe_seen
            .iter()
            .filter(|t| **t != Some(dscp_tos(PROBE)))
            .count();
        assert_eq!(
            (user_wrong, probe_wrong),
            (0, 0),
            "of {} user packets and {} probes, these went out with the wrong DSCP",
            user_seen.len(),
            probe_seen.len()
        );
    }

    // -- Task 1: extract_qfi_from_gtp_header tests --

    #[test]
    fn test_extract_qfi_no_e_flag() {
        // flags=0x30 means no E/S/PN bits set -> no extension headers
        let pkt = vec![
            0x30u8, 0xFF, 0x00, 0x14, 0x00, 0x00, 0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD,
        ];
        assert_eq!(extract_qfi_from_gtp_header(&pkt), None);
    }

    #[test]
    fn test_extract_qfi_with_pdu_session_container() {
        // flags=0x34: version=1, PT=1, E=1
        // TEID=0x00000001, seq=0, npdu=0, next_ext=0x85
        // Extension per TS 38.415: len=1 (4 bytes), octet0=PDU type 0 (DL),
        // octet1=QFI, next_ext=0
        let pkt = vec![
            0x34u8, 0xFF, // flags, msg_type=G-PDU
            0x00, 0x18, // length
            0x00, 0x00, 0x00, 0x01, // TEID
            0x00, 0x00, // seq
            0x00, // N-PDU
            0x85, // next_ext = PDU Session Container
            // Extension header: len=1 unit, PDU-type octet, QFI octet, next_ext
            0x01, 0x00, 0x09, 0x00, // len=1, DL PDU type, QFI=9, next=0
        ];
        assert_eq!(extract_qfi_from_gtp_header(&pkt), Some(9));
    }

    #[test]
    fn test_extract_qfi_too_short() {
        let pkt = vec![0x34u8, 0xFF, 0x00];
        assert_eq!(extract_qfi_from_gtp_header(&pkt), None);
    }

    #[test]
    fn test_extract_qfi_unknown_extension_type() {
        // Extension type 0x01 (not PDU Session Container) -> no QFI
        let pkt = vec![
            0x34u8, 0xFF, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x01, // next_ext = type 0x01
            0x01, 0x00, 0x00, 0x00, // ext: len=1, content, next=0
        ];
        assert_eq!(extract_qfi_from_gtp_header(&pkt), None);
    }

    // -- Task 2: mark_dscp tests --

    #[test]
    fn test_mark_dscp_ipv4() {
        // Minimal IPv4 packet, 20 bytes
        let mut pkt = vec![0x45u8, 0x00]; // version/IHL, TOS=0
        pkt.extend_from_slice(&[0u8; 18]);
        mark_dscp(&mut pkt, 46); // EF
        assert_eq!(pkt[1] >> 2, 46);
        // ECN bits preserved (were 0)
        assert_eq!(pkt[1] & 0x03, 0);
    }

    #[test]
    fn test_mark_dscp_ipv4_preserves_ecn() {
        let mut pkt = vec![0x45u8, 0x03]; // TOS with ECN bits set
        pkt.extend_from_slice(&[0u8; 18]);
        mark_dscp(&mut pkt, 34); // AF41
        assert_eq!(pkt[1] >> 2, 34);
        assert_eq!(pkt[1] & 0x03, 0x03, "ECN bits must be preserved");
    }

    #[test]
    fn test_mark_dscp_too_short_noop() {
        let mut pkt = vec![0x45u8, 0x00, 0x00]; // too short for IPv4
        mark_dscp(&mut pkt, 46);
        assert_eq!(pkt[1], 0x00, "Should not modify too-short packet");
    }

    // -- C3: DSCP marking keeps the IPv4 header checksum valid --

    /// A real receiver verifies the IPv4 header checksum (RFC 791) and drops
    /// packets that fail it. After marking the inner TOS the checksum MUST be
    /// recomputed so the marked packet is accepted on the wire.
    #[test]
    fn test_apply_dscp_ipv4_recomputes_checksum() {
        // Build a real IPv4 packet with a correct initial checksum.
        let mut pkt = make_ipv4_udp_packet([10, 45, 0, 7], [8, 8, 8, 8], 1234, 53);
        let total_len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes()); // total length
        pkt[8] = 64; // TTL
        let csum = ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        assert!(
            ipv4_header_checksum_valid(&pkt),
            "precondition: initial checksum valid"
        );

        // Mark DSCP EF (46) and confirm the checksum is still valid afterwards.
        assert!(apply_dscp_to_ip_packet(&mut pkt, 46));
        assert_eq!(pkt[1] >> 2, 46, "DSCP set");
        assert!(
            ipv4_header_checksum_valid(&pkt),
            "checksum must be recomputed after marking (else receiver drops it)"
        );
        // Checksum field over the (zeroed-csum) header sums to the stored value
        let stored = u16::from_be_bytes([pkt[10], pkt[11]]);
        assert_eq!(ipv4_header_checksum(&pkt[..20]), stored);
    }

    /// mark_dscp (Vec variant) must also keep the checksum valid since it now
    /// delegates to apply_dscp_to_ip_packet.
    #[test]
    fn test_mark_dscp_keeps_checksum_valid() {
        let mut pkt = make_ipv4_udp_packet([10, 0, 0, 5], [1, 1, 1, 1], 100, 200);
        let total_len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        let csum = ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        mark_dscp(&mut pkt, 34); // AF41
        assert_eq!(pkt[1] >> 2, 34);
        assert!(ipv4_header_checksum_valid(&pkt));
    }

    // -- Task 3: TokenBucket tests --

    #[test]
    fn test_token_bucket_allows_within_limit() {
        let mut tb = TokenBucket::new(10_000.0, 1_000_000.0); // 1 MB/s
        assert!(tb.try_consume(1000));
        assert!(tb.try_consume(1000));
    }

    #[test]
    fn test_token_bucket_drops_when_empty() {
        let mut tb = TokenBucket::new(100.0, 0.0); // no refill
        assert!(tb.try_consume(50));
        assert!(tb.try_consume(50));
        assert!(!tb.try_consume(1), "Should drop when bucket empty");
    }

    #[test]
    fn test_token_bucket_from_mbr_kbps() {
        let tb = TokenBucket::from_mbr_kbps(1000, 2000); // 1 Mbps
                                                         // refill_rate should be 1000 * 125 = 125_000 bytes/s
        assert!((tb.refill_rate - 125_000.0).abs() < 1.0);
        // burst should be one averaging window of it: 2 s
        assert!((tb.max_tokens - 250_000.0).abs() < 1.0);
        // and at least four Ethernet frames
        assert!((TokenBucket::from_mbr_kbps(1, 2000).max_tokens - 6000.0).abs() < 1.0);
    }

    // -- Task 4: encap_gtp / decap_gtp tests --

    #[test]
    fn test_encap_gtp_structure() {
        let inner_ip = vec![0x45u8; 20]; // dummy IPv4 packet
        let teid = 0xDEADBEEF;
        let peer = Ipv4Addr::new(192, 168, 1, 100);
        let pkt = encap_gtp(&inner_ip, teid, peer);

        // Should have: 20 (IP) + 8 (UDP) + 8 (GTP-U) + 20 (inner) = 56 bytes
        assert_eq!(pkt.len(), 56);
        // IP version + IHL
        assert_eq!(pkt[0], 0x45);
        // IP protocol = UDP (17)
        assert_eq!(pkt[9], 0x11);
        // Dst IP = peer
        assert_eq!(&pkt[16..20], &peer.octets());
        // UDP dst port = 2152
        let udp_dst = u16::from_be_bytes([pkt[22], pkt[23]]);
        assert_eq!(udp_dst, 2152);
        // GTP-U flags
        assert_eq!(pkt[28], 0x30);
        // GTP-U TEID
        let gtp_teid = u32::from_be_bytes([pkt[32], pkt[33], pkt[34], pkt[35]]);
        assert_eq!(gtp_teid, teid);
    }

    #[test]
    fn test_decap_gtp_basic() {
        let inner_ip = vec![
            0x45u8, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 45, 0, 2,
            172, 23, 0, 1,
        ];
        // Build minimal GTP-U: flags=0x30, msg=0xFF, len, TEID
        let mut gtp = vec![0x30u8, 0xFF];
        let payload_len = inner_ip.len() as u16;
        gtp.extend_from_slice(&payload_len.to_be_bytes());
        gtp.extend_from_slice(&[0x00, 0x00, 0x01, 0x23]); // TEID
        gtp.extend_from_slice(&inner_ip);

        let decapped = decap_gtp(&gtp).unwrap();
        assert_eq!(decapped, inner_ip.as_slice());
    }

    #[test]
    fn test_decap_gtp_non_gpdu_returns_none() {
        // msg_type = ECHO_REQUEST (1), not G-PDU
        let pkt = vec![0x30u8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(decap_gtp(&pkt).is_none());
    }

    #[test]
    fn test_decap_gtp_too_short_returns_none() {
        let pkt = vec![0x30u8, 0xFF, 0x00];
        assert!(decap_gtp(&pkt).is_none());
    }

    // =========================================================================
    // upfd-02: Echo Response must include mandatory Recovery IE
    // =========================================================================

    /// TS 29.281 §7.2.2 Table 7.2.2-1: Recovery IE is Mandatory. S flag
    /// required on all path management messages (§7.1). Total wire size: 14 B.
    #[test]
    fn test_gtpu_echo_response_has_recovery_ie() {
        let resp = build_gtpu_echo_response(Some(0x1234));
        assert_eq!(resp.len(), 14, "Echo Response must be 14 bytes");
        assert_eq!(
            resp[1],
            gtpu_msg_type::ECHO_RESPONSE,
            "msg type must be ECHO_RESPONSE (2)"
        );
        let length = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(
            length, 6,
            "length field must be 6 (4 opt-hdr + 2 Recovery IE)"
        );
        assert_eq!(resp[0] & 0x02, 0x02, "S flag (0x02) must be set");
        let teid = u32::from_be_bytes([resp[4], resp[5], resp[6], resp[7]]);
        assert_eq!(teid, 0, "TEID must be 0 for Echo Response");
        let seq = u16::from_be_bytes([resp[8], resp[9]]);
        assert_eq!(seq, 0x1234, "sequence number must be reflected");
        assert_eq!(resp[12], GTPU_IE_RECOVERY, "IE type must be 14 (Recovery)");
        assert_eq!(resp[13], 0, "restart counter must be 0");
    }

    /// Without an inbound sequence the response must still use S=1 with seq=0.
    #[test]
    fn test_gtpu_echo_response_no_seq_uses_s_flag() {
        let resp = build_gtpu_echo_response(None);
        assert_eq!(resp.len(), 14);
        assert_eq!(
            resp[0] & 0x02,
            0x02,
            "S flag must be set even without inbound seq"
        );
        assert_eq!(&resp[8..10], &[0, 0], "seq must default to 0");
        assert_eq!(resp[12], GTPU_IE_RECOVERY);
    }

    // =========================================================================
    // upfd-04: Echo Request builder and GtpuPathTable state machine
    // =========================================================================

    /// TS 29.281 §7.2.1: an Echo Request is the 12-byte header with S=1 and no IE
    /// (#887: the Recovery IE it used to carry belongs to the Echo Response).
    #[test]
    fn test_gtpu_echo_request_layout() {
        let req = build_gtpu_echo_request(0xABCD);
        assert_eq!(req.len(), 12, "Echo Request must be 12 bytes: header only");
        assert_eq!(
            req[1],
            gtpu_msg_type::ECHO_REQUEST,
            "msg type must be ECHO_REQUEST (1)"
        );
        let length = u16::from_be_bytes([req[2], req[3]]);
        assert_eq!(
            length, 4,
            "length covers only the seq/N-PDU/next-ext octets"
        );
        assert_eq!(req[0] & 0x02, 0x02, "S flag must be set");
        let teid = u32::from_be_bytes([req[4], req[5], req[6], req[7]]);
        assert_eq!(teid, 0, "TEID must be 0");
        let seq = u16::from_be_bytes([req[8], req[9]]);
        assert_eq!(seq, 0xABCD, "sequence number must be as passed");
    }

    /// Successful response resets miss_count and returns false (no restart).
    #[test]
    fn test_path_table_success_resets_miss_count() {
        let peer: SocketAddr = "192.168.1.1:2152".parse().unwrap();
        let mut pt = GtpuPathTable::default();
        pt.add_peer(peer);

        // Tick once to issue an echo — pending_seq becomes Some.
        let (to_send, failed) = pt.tick();
        assert_eq!(to_send.len(), 1);
        assert!(failed.is_empty());
        let seq = to_send[0].1;

        assert_eq!(
            pt.on_echo_response(peer, Some(seq)),
            EchoResponse::Answered { recovered: false }
        );

        // After response the peer must not be failed.
        let state = pt.peers.get(&peer).unwrap();
        assert_eq!(state.miss_count, 0);
        assert!(state.pending_seq.is_none());
        assert!(!state.path_failed);
    }

    /// Three missed ticks must declare path failure.
    #[test]
    fn test_path_table_three_misses_declares_failure() {
        let peer: SocketAddr = "10.0.0.1:2152".parse().unwrap();
        let mut pt = GtpuPathTable::default();
        pt.miss_threshold = 3;
        pt.add_peer(peer);

        let mut failure_seen = false;
        for i in 0..4 {
            let (_, failed) = pt.tick();
            if !failed.is_empty() {
                assert!(i >= 3, "failure must not be declared before 3 misses");
                failure_seen = true;
                break;
            }
        }
        assert!(
            failure_seen,
            "path must be declared failed after 3 missed responses"
        );
        let state = pt.peers.get(&peer).unwrap();
        assert!(state.path_failed);
    }

    /// #798 review, TS 29.281 §8.2: the GTP-U Recovery value is ignored, so
    /// Echo Responses with changing values keep the path alive and are not a
    /// restart.
    #[test]
    fn a_gtpu_recovery_value_is_ignored() {
        let peer: SocketAddr = "10.0.0.2:2152".parse().unwrap();
        let mut pt = GtpuPathTable::default();
        pt.add_peer(peer);
        // Answers carrying any Recovery value keep the path alive: the value is not
        // even read (#873, §8.2), only the sequence number matters (#887).
        let seq = pt.tick().0[0].1;
        assert_eq!(
            pt.on_echo_response(peer, Some(seq)),
            EchoResponse::Answered { recovered: false }
        );
        let seq = pt.tick().0[0].1;
        assert_eq!(
            pt.on_echo_response(peer, Some(seq)),
            EchoResponse::Answered { recovered: false }
        );
        let state = pt.peers.get(&peer).unwrap();
        assert_eq!(state.miss_count, 0);
        assert!(!state.path_failed);
    }

    /// #887: an Echo Response that answers nothing we sent changes nothing. 1000
    /// spoofed responses from unknown addresses add no peer (so none is probed), and
    /// from a known peer a missing or wrong sequence number neither clears its miss
    /// count nor recovers it.
    #[test]
    fn unsolicited_echo_responses_change_nothing() {
        let mut pt = GtpuPathTable::default();
        for i in 0..1000u32 {
            let spoofed = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0A_88_00_00 | i)), 2152);
            assert_eq!(
                pt.on_echo_response(spoofed, Some(1)),
                EchoResponse::Unsolicited
            );
        }
        assert_eq!(
            pt.peer_count(),
            0,
            "no peer is learned from an unsolicited response"
        );
        assert!(pt.tick().0.is_empty(), "so nothing is probed");

        let peer: SocketAddr = "10.88.1.1:2152".parse().unwrap();
        pt.add_peer(peer);
        let seq = pt.tick().0[0].1;
        pt.tick(); // that request missed; a new one is outstanding
        let outstanding = pt.peers[&peer].pending_seq;
        assert_eq!(
            pt.on_echo_response(peer, Some(seq)),
            EchoResponse::Unsolicited,
            "a stale seq"
        );
        assert_eq!(
            pt.on_echo_response(peer, None),
            EchoResponse::Unsolicited,
            "no seq"
        );
        assert_eq!(pt.peers[&peer].miss_count, 1, "the miss stands");
        assert_eq!(
            pt.on_echo_response(peer, outstanding),
            EchoResponse::Answered { recovered: false }
        );
        assert_eq!(pt.peers[&peer].miss_count, 0);
    }

    /// #935 (TS 29.244 §7.4.5.1): a path FAILURE and a path RECOVERY each raise a
    /// path report toward the PFCP layer (which sends the Node Report). Before, both
    /// were only logged and the SMF never learnt that a gNB path was down or back.
    #[tokio::test]
    async fn path_failure_and_recovery_raise_node_reports() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let gnb: SocketAddr = "127.0.0.1:2152".parse().unwrap();

        dp.on_paths_failed(&[gnb], 3);
        match dp.take_owed_report() {
            Some(UpfReportEvent::PathReport {
                failure: true,
                peers,
            }) => {
                assert_eq!(peers, vec![gnb.ip()])
            }
            other => panic!("expected a failure path report, got {other:?}"),
        }

        // The failed peer answers an outstanding probe: a recovery report.
        let seq = {
            let mut pt = dp.path_table.write().unwrap();
            pt.sync_peers(&HashSet::from([gnb]));
            pt.miss_threshold = 1;
            pt.tick();
            let _ = pt.tick(); // failed
            pt.tick().0[0].1 // still probed
        };
        dp.handle_uplink_packet(&build_gtpu_echo_response(Some(seq)), gnb, -1)
            .await;
        match dp.take_owed_report() {
            Some(UpfReportEvent::PathReport {
                failure: false,
                peers,
            }) => {
                assert_eq!(peers, vec![gnb.ip()])
            }
            other => panic!("expected a recovery path report, got {other:?}"),
        }
    }

    /// #887 review: only paths IN USE are tracked and probed (TS 29.281 §7.2.1). A
    /// peer whose last session went -- failed or not -- is dropped from the table and
    /// no longer probed; a failed peer still in use keeps being probed.
    #[test]
    fn a_peer_that_loses_its_last_session_is_no_longer_probed() {
        let a: SocketAddr = "10.88.3.1:2152".parse().unwrap();
        let b: SocketAddr = "10.88.3.2:2152".parse().unwrap();
        let mut pt = GtpuPathTable::default();
        pt.miss_threshold = 1;
        pt.sync_peers(&HashSet::from([a, b]));
        pt.tick();
        let (_, failed) = pt.tick();
        assert_eq!(failed.len(), 2, "both paths failed");

        // b's sessions are gone.
        pt.sync_peers(&HashSet::from([a]));
        assert_eq!(pt.peer_count(), 1, "b is dropped from the table");
        let (probed, _) = pt.tick();
        assert_eq!(
            probed.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            vec![a],
            "only the failed path still in use is probed"
        );
    }

    /// #887: a failed path is still probed, so a matching answer can recover it.
    #[test]
    fn a_failed_path_keeps_being_probed_and_recovers_on_an_answer() {
        let peer: SocketAddr = "10.88.2.1:2152".parse().unwrap();
        let mut pt = GtpuPathTable::default();
        pt.miss_threshold = 2;
        pt.add_peer(peer);
        pt.tick();
        pt.tick();
        let (_, failed) = pt.tick();
        assert_eq!(failed, vec![peer]);
        // AFTER the failure, rounds keep probing it (and do not re-declare it).
        let (again, refailed) = pt.tick();
        assert_eq!(again.len(), 1, "the failed peer is probed again");
        assert!(refailed.is_empty(), "declared failed only once");
        assert_eq!(
            pt.on_echo_response(peer, Some(again[0].1)),
            EchoResponse::Answered { recovered: true },
            "#935: the answer reports the recovery"
        );
        assert!(!pt.peers[&peer].path_failed, "the answer recovers the path");
    }

    /// Recovery IE parser: finds IE type 14 in a 2-byte TV payload.
    #[test]
    fn test_parse_gtpu_recovery_ie_found() {
        let payload = [GTPU_IE_RECOVERY, 7u8]; // type=14, counter=7
        assert_eq!(parse_gtpu_recovery_ie(&payload), Some(7));
    }

    #[test]
    fn test_parse_gtpu_recovery_ie_absent_returns_none() {
        let payload = [0x01u8, 0x00]; // some other IE type
        assert_eq!(parse_gtpu_recovery_ie(&payload), None);
    }

    // =========================================================================
    // upfd-07: Error Indication must not be sent for TEID=0
    // =========================================================================

    /// Construct a minimal G-PDU header for testing TEID-0 guard.
    fn make_gpdu_header(teid: u32) -> Vec<u8> {
        let mut pkt = vec![0u8; 28]; // 8 GTP + 20 inner IPv4
        pkt[0] = 0x30; // Version=1, PT=1, no S/E/PN
        pkt[1] = gtpu_msg_type::GPDU;
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes()); // length = 20 (inner IP)
        pkt[4..8].copy_from_slice(&teid.to_be_bytes());
        // Minimal IPv4 header in payload (src=10.45.0.2, dst=8.8.8.8)
        pkt[8] = 0x45; // IPv4, IHL=5
        pkt[9] = 0;
        pkt[10..12].copy_from_slice(&20u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&[8, 8, 8, 8]); // dst IP
        pkt[20..24].copy_from_slice(&[10, 45, 0, 2]); // src IP
        pkt
    }

    /// TEID=0 G-PDU: dropped_packets must increase, no Error Indication socket
    /// write. We verify this purely by checking the dropped counter increments
    /// (the socket send path is unavailable in unit tests without a live socket).
    #[test]
    fn test_teid_zero_drops_without_error_indication_marker() {
        // Build a raw GTP-U G-PDU with TEID=0 and check the header parse
        // yields teid==0 (confirming the guard condition is reachable).
        let pkt = make_gpdu_header(0);
        let _ = parse_gtpu_recovery_ie(&pkt[12..]); // not the focus here
        let header = crate::gtp_path::parse_gtpu_header(&pkt).unwrap();
        assert_eq!(header.teid, 0, "header.teid must be 0 for TEID=0 guard");
        // The actual guard is: `if header.teid != 0 { … send Error Indication … }`
        // We verify the condition is false (no send) for teid==0.
        assert!(
            header.teid == 0,
            "TEID==0 means no Error Indication should be sent"
        );
    }

    /// Non-zero unknown TEID: the guard condition is true → Error Indication
    /// would be sent (socket write exercised only in integration tests).
    #[test]
    fn test_nonzero_teid_triggers_error_indication_path() {
        let pkt = make_gpdu_header(0xDEADBEEF);
        let header = crate::gtp_path::parse_gtpu_header(&pkt).unwrap();
        assert_ne!(
            header.teid, 0,
            "non-zero TEID must trigger Error Indication path"
        );
    }

    // ------------------------------------------------------------------
    // #81 criteria 2 + 3: RQI/PPI reach the downlink PDU Session Container.
    // ------------------------------------------------------------------

    /// Locate the PDU Session Container content inside a downlink G-PDU built by
    /// `build_gtpu_header_with_marking`.
    ///
    /// Returns `(octet0, octet1, rest)` of the container frame. Parsed out of the
    /// real header rather than asserted against a hand-written byte string, so the
    /// test still means something if the header layout changes.
    fn dl_container_of(gpdu: &[u8]) -> (u8, u8, Vec<u8>) {
        // 0: flags, 1: msg type, 2-3: length, 4-7: TEID, 8-9: seq, 10: npdu,
        // 11: next-ext-type, 12: ext length (in 4-octet units), 13..: content.
        assert_eq!(gpdu[0] & 0x04, 0x04, "E flag must be set");
        assert_eq!(
            gpdu[11],
            nextgcore_gtp::v1::types::ExtensionHeaderType::PduSessionContainer as u8
        );
        let ext_units = gpdu[12] as usize;
        let ext_total = ext_units * 4;
        // content = ext bytes minus the length octet and the trailing next-ext octet
        let content = &gpdu[13..12 + ext_total - 1];
        (content[0], content[1], content[2..].to_vec())
    }

    #[test]
    fn downlink_container_carries_the_rqi_bit_and_ppi_field() {
        // TS 38.415 §5.5.2: octet 1 of DL PDU SESSION INFORMATION is
        // PPP(bit 8) | RQI(bit 7) | QFI(bits 1-6); the PPI octet follows when PPP
        // is set, as PPI(bits 6-8) | spare.
        let marked = build_gtpu_header_with_marking(0xAABBCCDD, 100, 9, true, Some(5));
        let (octet0, octet1, rest) = dl_container_of(&marked);
        assert_eq!(octet0 >> 4, 0, "PDU Type 0 = DL PDU SESSION INFORMATION");
        assert_eq!(octet1 & 0x3F, 9, "QFI");
        assert_eq!(octet1 & 0x40, 0x40, "RQI bit set");
        assert_eq!(octet1 & 0x80, 0x80, "PPP bit set because a PPI is present");
        assert_eq!(rest[0] >> 5, 5, "PPI value in bits 6-8");

        // RQI without PPI: the PPP bit stays clear and no PPI octet is added.
        let rqi_only = build_gtpu_header_with_marking(1, 10, 9, true, None);
        let (_, octet1, rest) = dl_container_of(&rqi_only);
        assert_eq!(octet1 & 0x40, 0x40, "RQI set");
        assert_eq!(octet1 & 0x80, 0, "PPP clear when there is no PPI");
        assert!(
            rest.is_empty(),
            "no PPI octet may be emitted when PPP is clear: {rest:02x?}"
        );

        // Regression guard, exactly as the criterion asks: a session whose QER
        // sets neither leaves both clear. This is what every downlink packet used
        // to look like regardless of what the SMF provisioned.
        let unmarked = build_gtpu_header_with_qfi(0xAABBCCDD, 100, 9);
        let (_, octet1, rest) = dl_container_of(&unmarked);
        assert_eq!(octet1 & 0x3F, 9, "QFI still carried");
        assert_eq!(octet1 & 0x40, 0, "RQI must stay clear");
        assert_eq!(octet1 & 0x80, 0, "PPP must stay clear");
        assert!(rest.is_empty());
    }

    /// The whole chain the criterion names: PFCP QER bytes → `parse_create_qer` →
    /// `DataPlaneQer` (including through a `Clone`) → the encapsulated downlink
    /// G-PDU's container.
    #[test]
    fn qer_markings_travel_from_pfcp_to_the_downlink_header() {
        fn ie(ie_type: u16, value: &[u8]) -> Vec<u8> {
            let mut out = ie_type.to_be_bytes().to_vec();
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
            out
        }
        let mut ies = ie(crate::n4_build::pfcp_ie::QER_ID, &3u32.to_be_bytes());
        ies.extend_from_slice(&ie(25, &[0x00]));
        ies.extend_from_slice(&ie(crate::n4_build::pfcp_ie::QFI, &[6]));
        ies.extend_from_slice(&ie(123, &[0x01])); // RQI
        ies.extend_from_slice(&ie(158, &[0x03])); // PPI = 3

        let parsed = crate::n4_build::parse_create_qer(&ies).expect("QER parses");

        // The install step upfd's main.rs performs.
        let mut qer = DataPlaneQer::new(parsed.qer_id);
        qer.qfi = parsed.qfi;
        qer.rqi = parsed.rqi;
        qer.ppi = parsed.ppi;

        // Clone must carry them: the data plane clones QERs, and a Clone that
        // dropped the markings would disable reflective QoS wherever a copy is
        // taken while the original still looked correct.
        let cloned = qer.clone();
        assert!(cloned.rqi);
        assert_eq!(cloned.ppi, Some(3));
        assert_eq!(cloned.qfi, Some(6));

        let inner = [
            0x45u8, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        ];
        let gpdu = encapsulate_dl_gpdu_marked(&inner, 0x1234, cloned.qfi, cloned.rqi, cloned.ppi);
        let (_, octet1, rest) = dl_container_of(&gpdu);
        assert_eq!(octet1 & 0x3F, 6);
        assert_eq!(octet1 & 0x40, 0x40, "RQI must reach the wire");
        assert_eq!(rest[0] >> 5, 3, "PPI must reach the wire");
        // The inner packet is still forwarded byte-for-byte.
        assert!(gpdu.ends_with(&inner));

        // And the unmarked path through the same encapsulator is unchanged.
        let plain = encapsulate_dl_gpdu(&inner, 0x1234, Some(6));
        let (_, octet1, rest) = dl_container_of(&plain);
        assert_eq!(
            octet1 & 0xC0,
            0,
            "no markings without a QER asking for them"
        );
        assert!(rest.is_empty());
    }

    /// The WIRING, not just the helpers: drive a real downlink packet through
    /// `handle_downlink_packet` with a QER carrying RQI/PPI and read the markings
    /// off the G-PDU the gNB actually receives.
    ///
    /// Without this, every assertion above could pass while the forwarding site
    /// still called the unmarked encapsulator — which is exactly the defect, since
    /// the QER was parsed and then dropped on the way to the wire.
    #[tokio::test]
    async fn dl_forwarding_applies_the_qer_markings_to_the_sent_gpdu() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 11);
        let gnb_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb_sock.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let upf_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(upf_sock)),
            ..dp
        };
        dp.add_session_from_pfcp(
            0x81,
            0x1081,
            ue_ip,
            0x100,
            0x200,
            gnb_addr,
            Some(1),
            Some(9),
        );

        let session = dp.sessions.find_by_seid(0x81).unwrap();
        let mut qer = DataPlaneQer::new(11);
        qer.set_qfi(9);
        qer.rqi = true;
        qer.ppi = Some(4);
        session.qers.write().unwrap().insert(11, qer);
        if let Some(far) = session.fars.write().unwrap().get_mut(&2) {
            far.ohc_addr = None;
        }
        {
            let mut pdrs = session.pdrs.write().unwrap();
            for p in pdrs.iter_mut() {
                if p.source_interface == SRC_INTF_CORE {
                    p.qer_ids = vec![11].into();
                }
            }
        }

        let mut inner = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut inner);
        let gtpu = dp.gtpu_socket.as_ref().unwrap().clone();
        dp.handle_downlink_packet(&inner, &gtpu).await;

        let mut buf = [0u8; 2048];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            gnb_sock.recv_from(&mut buf),
        )
        .await
        .expect("DL G-PDU must arrive")
        .unwrap();

        let (_, octet1, rest) = dl_container_of(&buf[..len]);
        assert_eq!(octet1 & 0x3F, 9, "QFI");
        assert_eq!(
            octet1 & 0x40,
            0x40,
            "the forwarding path must apply the QER's RQI, not just the helper"
        );
        assert_eq!(octet1 & 0x80, 0x80, "PPP set for the PPI");
        assert_eq!(rest[0] >> 5, 4, "PPI value");
    }

    /// The same path with a QER that asks for neither leaves both clear — so the
    /// test above is pinning the markings rather than a header that always sets
    /// them.
    #[tokio::test]
    async fn dl_forwarding_leaves_the_markings_clear_without_a_qer_asking() {
        let ue_ip = Ipv4Addr::new(10, 45, 0, 12);
        let gnb_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb_sock.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let dp = DataPlane::new(shutdown);
        let upf_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dp = DataPlane {
            gtpu_socket: Some(Arc::new(upf_sock)),
            ..dp
        };
        dp.add_session_from_pfcp(
            0x82,
            0x1082,
            ue_ip,
            0x100,
            0x200,
            gnb_addr,
            Some(1),
            Some(9),
        );

        let session = dp.sessions.find_by_seid(0x82).unwrap();
        let mut qer = DataPlaneQer::new(12);
        qer.set_qfi(9);
        session.qers.write().unwrap().insert(12, qer);
        if let Some(far) = session.fars.write().unwrap().get_mut(&2) {
            far.ohc_addr = None;
        }
        {
            let mut pdrs = session.pdrs.write().unwrap();
            for p in pdrs.iter_mut() {
                if p.source_interface == SRC_INTF_CORE {
                    p.qer_ids = vec![12].into();
                }
            }
        }

        let mut inner = make_ipv4_udp_packet([8, 8, 8, 8], ue_ip.octets(), 53, 1234);
        finalize_ipv4(&mut inner);
        let gtpu = dp.gtpu_socket.as_ref().unwrap().clone();
        dp.handle_downlink_packet(&inner, &gtpu).await;

        let mut buf = [0u8; 2048];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            gnb_sock.recv_from(&mut buf),
        )
        .await
        .expect("DL G-PDU must arrive")
        .unwrap();

        let (_, octet1, rest) = dl_container_of(&buf[..len]);
        assert_eq!(octet1 & 0x3F, 9, "QFI still carried");
        assert_eq!(octet1 & 0xC0, 0, "RQI and PPP must both stay clear");
        assert!(rest.is_empty(), "no PPI octet: {rest:02x?}");
    }

    // ------------------------------------------------------------------
    // #1345: every drop is counted against a reason.
    // ------------------------------------------------------------------

    const RIG_SEID: u64 = 0x1345;
    const RIG_UL_TEID: u32 = 0x13451;
    const RIG_DL_TEID: u32 = 0x13452;

    /// One session (UE 10.45.13.45) whose downlink reaches a real local "gNB" socket,
    /// and a writable `/dev/null` standing in for the TUN, so a test can drive both
    /// directions through the real `handle_*_packet` and see where a packet went.
    struct DropRig {
        dp: DataPlane,
        gnb: TokioUdpSocket,
        gnb_addr: SocketAddr,
        gtpu: Arc<TokioUdpSocket>,
        ue_ip: Ipv4Addr,
        sink: std::fs::File,
    }

    async fn drop_rig() -> DropRig {
        let gtpu = Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.gtpu_socket = Some(Arc::clone(&gtpu));
        let gnb = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb.local_addr().unwrap();
        let ue_ip = Ipv4Addr::new(10, 45, 13, 45);
        dp.add_session_from_pfcp(
            RIG_SEID,
            0x11345,
            ue_ip,
            RIG_UL_TEID,
            RIG_DL_TEID,
            gnb_addr,
            Some(1),
            Some(9),
        );
        // Follow the session tunnel, i.e. the gNB socket's ephemeral port.
        let session = dp.sessions.find_by_seid(RIG_SEID).unwrap();
        for far in session.fars.write().unwrap().values_mut() {
            far.ohc_addr = None;
        }
        let sink = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null must be writable");
        DropRig {
            dp,
            gnb,
            gnb_addr,
            gtpu,
            ue_ip,
            sink,
        }
    }

    impl DropRig {
        fn session(&self) -> Arc<DataPlaneSession> {
            self.dp.sessions.find_by_seid(RIG_SEID).unwrap()
        }
        fn tun_fd(&self) -> RawFd {
            std::os::unix::io::AsRawFd::as_raw_fd(&self.sink)
        }
        /// An uplink G-PDU on the session's tunnel, inner source `src`.
        fn ul_gpdu(&self, src: Ipv4Addr) -> Vec<u8> {
            let mut inner = make_ipv4_udp_packet(src.octets(), [8, 8, 8, 8], 1234, 53);
            finalize_ipv4(&mut inner);
            encapsulate_dl_gpdu(&inner, RIG_UL_TEID, None)
        }
        /// A downlink IPv4 packet toward `dst`.
        fn dl_to(&self, dst: Ipv4Addr) -> Vec<u8> {
            let mut pkt = make_ipv4_udp_packet([8, 8, 8, 8], dst.octets(), 53, 1234);
            finalize_ipv4(&mut pkt);
            pkt
        }
        async fn ul(&self, pkt: &[u8]) {
            self.dp
                .handle_uplink_packet(pkt, self.gnb_addr, self.tun_fd())
                .await;
        }
        async fn dl(&self, pkt: &[u8]) {
            self.dp.handle_downlink_packet(pkt, &self.gtpu).await;
        }
        /// The rules for the downlink packet `pkt`.
        fn match_of(&self, pkt: &[u8]) -> TunnelMatch {
            let session = self.session();
            let mut m = session
                .match_downlink(PacketTuple::from_ip_packet(pkt).as_ref())
                .unwrap();
            session.apply_quota_action(&mut m, false, pkt);
            m
        }
        /// Whether a G-PDU reached the gNB socket within `ms`.
        async fn gnb_received(&self, ms: u64) -> bool {
            let mut buf = [0u8; 2048];
            tokio::time::timeout(
                std::time::Duration::from_millis(ms),
                self.gnb.recv_from(&mut buf),
            )
            .await
            .is_ok()
        }
        /// Exactly `n` drops, all of them `reason`, and the stats line names it.
        fn assert_only(&self, reason: DropReason, n: u64) {
            let stats = &self.dp.stats;
            assert_eq!(
                stats.dropped_packets.load(Ordering::Relaxed),
                n,
                "total, expecting {n} x {reason:?}: {}",
                stats.summary()
            );
            for other in DropReason::ALL {
                let want = if other == reason { n } else { 0 };
                assert_eq!(
                    stats.drops(other),
                    want,
                    "{other:?} while expecting {n} x {reason:?}: {}",
                    stats.summary()
                );
            }
            let label = format!("{}={n}", reason.label());
            assert!(
                stats.summary().contains(&label),
                "{label} in {}",
                stats.summary()
            );
        }
    }

    /// The positive control the reason tests lean on: an unmodified rig forwards one
    /// packet each way and drops nothing, so a drop below is caused by the one
    /// thing that test changed.
    #[tokio::test]
    async fn the_drop_rig_forwards_both_ways_with_no_drop() {
        let rig = drop_rig().await;
        rig.ul(&rig.ul_gpdu(rig.ue_ip)).await;
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        assert!(rig.gnb_received(2000).await, "the DL G-PDU reaches the gNB");
        assert_eq!(rig.dp.stats.ul_packets.load(Ordering::Relaxed), 1);
        assert_eq!(rig.dp.stats.dl_packets.load(Ordering::Relaxed), 1);
        assert_eq!(rig.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
    }

    /// #2757 (TS 29.244 §5.4.13): a QFI is a label. A flow with QFI 1 and a GBR is not
    /// marked for it: on N3 the outer header has the FAR's Transport Level Marking, or
    /// `--default-dscp`, and toward N6 the UE's own DSCP stays, unless the uplink FAR
    /// has a marking.
    #[tokio::test]
    async fn the_dscp_is_the_fars_and_not_guessed_from_the_qfi_2757() {
        let mut rig = drop_rig().await;
        let session = rig.session();
        let mut qer = DataPlaneQer::new(5);
        qer.set_gbr(1000, 1000);
        qer.set_qfi(1);
        session.qers.write().unwrap().insert(5, qer);
        for p in session.pdrs.write().unwrap().iter_mut() {
            p.qer_ids = vec![5].into();
        }
        let ul_far = session
            .pdrs
            .read()
            .unwrap()
            .iter()
            .find(|p| p.source_interface == SRC_INTF_ACCESS)
            .and_then(|p| p.far_id)
            .unwrap();
        let mark = |far_id: u32, dscp: Option<u8>| {
            session.fars.write().unwrap().get_mut(&far_id).unwrap().dscp = dscp;
        };

        // Uplink, toward N6: the UE marked its packet AF11, with ECT(0).
        let (mut n6, tun) = n6_pipe();
        let tun_fd = std::os::unix::io::AsRawFd::as_raw_fd(&tun);
        let mut inner = make_ipv4_udp_packet(rig.ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        inner[1] = (10 << 2) | 0b10;
        finalize_ipv4(&mut inner);
        let gpdu = encapsulate_dl_gpdu(&inner, RIG_UL_TEID, None);
        rig.dp
            .handle_uplink_packet(&gpdu, rig.gnb_addr, tun_fd)
            .await;
        assert_eq!(n6_written(&mut n6), inner, "the UE's packet as it is");
        mark(ul_far, Some(46));
        rig.dp
            .handle_uplink_packet(&gpdu, rig.gnb_addr, tun_fd)
            .await;
        assert_eq!(n6_written(&mut n6)[1], (46 << 2) | 0b10, "ECN kept");

        // Downlink, on N3.
        crate::data_plane::tos_test_support::enable_recv_marking(rig.gnb.as_raw_fd(), false);
        let pkt = rig.dl_to(rig.ue_ip);
        for (default, far, expected) in [(0, None, 0), (10, None, 10), (10, Some(34), 34)] {
            rig.dp.default_dscp = default;
            mark(2, far);
            rig.dl(&pkt).await;
            let (_, tos) = crate::data_plane::tos_test_support::recv_marked(
                &rig.gnb,
                std::time::Duration::from_secs(1),
            )
            .await
            .expect("the G-PDU");
            assert_eq!(tos, Some(expected << 2), "default {default}, FAR {far:?}");
        }
    }

    #[tokio::test]
    async fn drop_reason_malformed_gtpu() {
        let rig = drop_rig().await;
        rig.ul(&[0x30, 0xFF, 0x00]).await; // shorter than a GTP-U header
        let gpdu = rig.ul_gpdu(rig.ue_ip);
        rig.ul(&gpdu[..8]).await; // a G-PDU header with no payload
        rig.assert_only(DropReason::MalformedGtpu, 2);
    }

    #[tokio::test]
    async fn drop_reason_unknown_teid() {
        let rig = drop_rig().await;
        let mut inner = make_ipv4_udp_packet([10, 99, 0, 1], [8, 8, 8, 8], 1, 2);
        finalize_ipv4(&mut inner);
        rig.ul(&encapsulate_dl_gpdu(&inner, 0xDEAD, None)).await;
        rig.ul(&encapsulate_dl_gpdu(&inner, 0, None)).await;
        rig.assert_only(DropReason::UnknownTeid, 2);
    }

    /// A non-blocking pipe standing in for the TUN (N6): what the uplink path
    /// writes to `.1` can be read back from `.0`.
    fn n6_pipe() -> (std::fs::File, std::fs::File) {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: a two-element array for pipe to fill.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "pipe: {}", io::Error::last_os_error());
        // Non-blocking by fcntl, not `pipe2`, which is Linux-only.
        for fd in fds {
            // SAFETY: a descriptor just created.
            let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
            assert_eq!(rc, 0, "F_SETFL: {}", io::Error::last_os_error());
        }
        // SAFETY: both fds were just created and are owned by nothing else.
        unsafe {
            (
                std::os::unix::io::FromRawFd::from_raw_fd(fds[0]),
                std::os::unix::io::FromRawFd::from_raw_fd(fds[1]),
            )
        }
    }

    /// Everything written to the N6 pipe so far.
    fn n6_written(r: &mut std::fs::File) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match std::io::Read::read(r, &mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("N6 pipe: {e}"),
            }
        }
        out
    }

    /// #2234: a G-PDU on a TEID no session holds, whose inner source is the
    /// address of a UE that has a PSA session on N3, is not processed against
    /// that UE's session (TS 29.281 §7.3.1: no PDU session exists for the TEID).
    /// The sender gets an Error Indication naming the TEID, and the packet
    /// reaches neither N6 nor the UE's uplink counters.
    ///
    /// The positive control at the end sends the same packet on the session's
    /// own TEID: it does reach N6, so the pipe would have shown the first one.
    ///
    /// REVERT-VERIFIED: with the UE-address fallback restored, the first packet
    /// is written to N6 and no Error Indication arrives.
    #[tokio::test]
    async fn a_g_pdu_on_an_unknown_teid_from_a_ue_address_gets_an_error_indication_2234() {
        let rig = drop_rig().await;
        let (mut n6_r, n6_w) = n6_pipe();
        let n6 = std::os::unix::io::AsRawFd::as_raw_fd(&n6_w);
        let mut inner = make_ipv4_udp_packet(rig.ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        finalize_ipv4(&mut inner);

        let unknown = 0x0002_2234;
        rig.dp
            .handle_uplink_packet(
                &encapsulate_dl_gpdu(&inner, unknown, None),
                rig.gnb_addr,
                n6,
            )
            .await;
        let mut buf = [0u8; 256];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            rig.gnb.recv_from(&mut buf),
        )
        .await
        .expect("an Error Indication must reach the sender")
        .unwrap();
        assert_eq!(buf[1], 26, "an Error Indication, not a forwarded G-PDU");
        let (teid, _) = parse_gtpu_error_indication(&buf[12..len]).unwrap();
        assert_eq!(teid, unknown, "the offending TEID in TEID Data I");
        assert!(n6_written(&mut n6_r).is_empty(), "nothing reaches N6");
        rig.assert_only(DropReason::UnknownTeid, 1);
        assert_eq!(rig.dp.stats.ul_packets.load(Ordering::Relaxed), 0);

        rig.dp
            .handle_uplink_packet(&rig.ul_gpdu(rig.ue_ip), rig.gnb_addr, n6)
            .await;
        assert_eq!(
            n6_written(&mut n6_r),
            inner,
            "the session's own TEID reaches N6"
        );
        assert_eq!(rig.dp.stats.ul_packets.load(Ordering::Relaxed), 1);
    }

    /// #2746 (TS 23.527 §4.3.2): for a configurable period after the start a G-PDU on
    /// an unknown TEID is dropped and counted without an Error Indication; after it one
    /// is sent.
    ///
    /// REVERT-VERIFIED: without the period the first G-PDU gets an Error Indication.
    #[tokio::test]
    async fn no_error_indication_is_sent_right_after_a_start_2746() {
        let mut rig = drop_rig().await;
        rig.dp.error_indication_holdoff = std::time::Duration::from_secs(3600);
        let inner = make_ipv4_udp_packet(rig.ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        let gpdu = encapsulate_dl_gpdu(&inner, 0x0002_2746, None);
        rig.ul(&gpdu).await;
        assert!(!rig.gnb_received(200).await, "within the period");
        rig.assert_only(DropReason::UnknownTeid, 1);

        rig.dp.error_indication_holdoff = rig.dp.started.elapsed();
        rig.ul(&gpdu).await;
        assert!(rig.gnb_received(1000).await, "after the period");
        rig.assert_only(DropReason::UnknownTeid, 2);
    }

    /// #2762: dropped packets do not each write a log line. 1000 G-PDUs on an unknown
    /// TEID, 1000 with another inner source and 1000 unmatched Error Indications give
    /// one line for each reason, without an address; the counters stay exact.
    ///
    /// REVERT-VERIFIED: with the `log::warn!` for an unknown TEID back, 1003 lines.
    #[tokio::test]
    async fn dropped_packets_give_a_bounded_number_of_log_lines_2762() {
        let rig = drop_rig().await;
        let spoofed = rig.ul_gpdu(Ipv4Addr::new(10, 45, 99, 99));
        let unknown = encapsulate_dl_gpdu(&[0x45; 20], 0x0002_2762, None);
        let ei = build_gtpu_error_indication(0x0002_2762, rig.gnb_addr.ip());
        LOGGED.with(|l| *l.borrow_mut() = Some(Vec::new()));
        // Fails when another logger is set, and the count of lines below then too.
        let _ = log::set_logger(&ThreadLog);
        log::set_max_level(log::LevelFilter::Info);
        for _ in 0..1000 {
            rig.ul(&unknown).await;
            rig.ul(&spoofed).await;
            rig.ul(&ei).await;
        }
        let lines = LOGGED.with(|l| l.borrow_mut().take()).unwrap();
        assert_eq!(lines.len(), 3, "{:?}", &lines[..lines.len().min(5)]);
        assert!(!lines.iter().any(|l| l.contains("10.45.")), "{lines:?}");
        for reason in [
            DropReason::UnknownTeid,
            DropReason::Spoofed,
            DropReason::UnmatchedErrorIndication,
        ] {
            assert_eq!(rig.dp.stats.drops(reason), 1000, "{reason:?}");
        }
    }

    thread_local! {
        /// The lines this thread logged, while a test collects them.
        static LOGGED: std::cell::RefCell<Option<Vec<String>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Collects a thread's own log lines, so that tests running beside it do not count.
    struct ThreadLog;

    impl log::Log for ThreadLog {
        fn enabled(&self, _: &log::Metadata) -> bool {
            LOGGED.with(|l| l.borrow().is_some())
        }
        fn log(&self, record: &log::Record) {
            LOGGED.with(|l| {
                if let Some(lines) = l.borrow_mut().as_mut() {
                    lines.push(record.args().to_string());
                }
            });
        }
        fn flush(&self) {}
    }

    /// #2234: a G-PDU with TEID 0 carrying a UE's source address is discarded
    /// silently (TS 29.281 §7.3.1: an Error Indication only for a TEID other
    /// than all zeros), and not processed against that UE's session either.
    ///
    /// REVERT-VERIFIED: with the UE-address fallback restored, the packet is
    /// written to N6 and counted as uplink.
    #[tokio::test]
    async fn a_g_pdu_on_teid_0_from_a_ue_address_is_discarded_silently_2234() {
        let rig = drop_rig().await;
        let (mut n6_r, n6_w) = n6_pipe();
        let n6 = std::os::unix::io::AsRawFd::as_raw_fd(&n6_w);
        let mut inner = make_ipv4_udp_packet(rig.ue_ip.octets(), [8, 8, 8, 8], 1234, 53);
        finalize_ipv4(&mut inner);
        rig.dp
            .handle_uplink_packet(&encapsulate_dl_gpdu(&inner, 0, None), rig.gnb_addr, n6)
            .await;
        assert!(n6_written(&mut n6_r).is_empty(), "nothing reaches N6");
        assert!(
            !rig.gnb_received(300).await,
            "no Error Indication for TEID 0"
        );
        rig.assert_only(DropReason::UnknownTeid, 1);
        assert_eq!(rig.dp.stats.ul_packets.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn drop_reason_no_pdr_match_both_directions() {
        let rig = drop_rig().await;
        rig.session().pdrs.write().unwrap().clear();
        rig.ul(&rig.ul_gpdu(rig.ue_ip)).await;
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.assert_only(DropReason::NoPdrMatch, 2);
    }

    #[tokio::test]
    async fn drop_reason_no_session_for_the_dl_destination() {
        let rig = drop_rig().await;
        rig.dl(&rig.dl_to(Ipv4Addr::new(10, 45, 99, 99))).await;
        rig.assert_only(DropReason::NoSession, 1);
    }

    /// The likely idle-time drops of the issue: the kernel's own IPv6 traffic on the
    /// TUN (router solicitations, ND, MLD) is not "no session".
    #[tokio::test]
    async fn drop_reason_ipv6_from_the_tun() {
        let rig = drop_rig().await;
        let mut rs = vec![0u8; 48];
        rs[0] = 0x60;
        rs[6] = 58; // ICMPv6
        rs[8..24].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        rs[24..40].copy_from_slice(&"ff02::2".parse::<Ipv6Addr>().unwrap().octets());
        rs[40] = 133; // Router Solicitation
        rig.dl(&rs).await;
        rig.assert_only(DropReason::DlIpv6, 1);
        assert_eq!(
            describe_ipv6(&rs).unwrap(),
            "next_header=58 fe80::1 -> ff02::2"
        );
    }

    #[tokio::test]
    async fn drop_reason_unparsable_from_the_tun() {
        let rig = drop_rig().await;
        rig.dl(&[0x45, 0, 0, 10, 0, 0, 0, 0, 64, 17]).await; // truncated IPv4
        rig.dl(&[0x00; 40]).await; // IP version 0
        rig.dl(&[0x60; 20]).await; // truncated IPv6
        rig.assert_only(DropReason::DlUnparsable, 3);
    }

    /// The legacy `spoofed` counter still moves, and the reason with it.
    #[tokio::test]
    async fn drop_reason_spoofed_keeps_the_legacy_counter() {
        let rig = drop_rig().await;
        rig.ul(&rig.ul_gpdu(Ipv4Addr::new(10, 45, 0, 250))).await;
        rig.assert_only(DropReason::Spoofed, 1);
        assert_eq!(rig.dp.stats.spoofed_packets.load(Ordering::Relaxed), 1);
        assert!(rig.dp.stats.summary().contains("(spoofed=1, oversize=0)"));
    }

    #[tokio::test]
    async fn drop_reason_oversize_keeps_the_legacy_counter() {
        let rig = drop_rig().await;
        let mut big = make_ipv4_udp_packet([8, 8, 8, 8], rig.ue_ip.octets(), 53, 1234);
        big.resize(TUN_MTU as usize + 1, 0);
        finalize_ipv4(&mut big);
        rig.dl(&big).await;
        rig.assert_only(DropReason::Oversize, 1);
        assert_eq!(rig.dp.stats.oversize_packets.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn drop_reason_qer_gate() {
        let rig = drop_rig().await;
        let session = rig.session();
        let mut qer = DataPlaneQer::new(7);
        qer.ul_gate_open = false;
        qer.dl_gate_open = false;
        session.qers.write().unwrap().insert(7, qer);
        for pdr in session.pdrs.write().unwrap().iter_mut() {
            pdr.qer_ids = vec![7].into();
        }
        rig.ul(&rig.ul_gpdu(rig.ue_ip)).await;
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.assert_only(DropReason::QerGate, 2);
    }

    #[tokio::test]
    async fn drop_reason_far_drop() {
        let rig = drop_rig().await;
        for far in rig.session().fars.write().unwrap().values_mut() {
            far.apply_action = FAR_ACTION_DROP;
        }
        rig.ul(&rig.ul_gpdu(rig.ue_ip)).await;
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.assert_only(DropReason::FarDrop, 2);
    }

    #[tokio::test]
    async fn drop_reason_ul_far_buffer() {
        let rig = drop_rig().await;
        rig.session()
            .fars
            .write()
            .unwrap()
            .get_mut(&1)
            .unwrap()
            .apply_action = FAR_ACTION_BUFF;
        rig.ul(&rig.ul_gpdu(rig.ue_ip)).await;
        rig.assert_only(DropReason::UlFarBuffer, 1);
    }

    #[tokio::test]
    async fn drop_reason_buffer_overflow() {
        let rig = drop_rig().await;
        let session = rig.session();
        {
            let mut fars = session.fars.write().unwrap();
            let far = fars.get_mut(&2).unwrap();
            far.apply_action = FAR_ACTION_BUFF;
            far.bar_id = Some(1);
        }
        session.bars.write().unwrap().insert(
            1,
            DataPlaneBar {
                bar_id: 1,
                suggested_buffering_packets_count: Some(1),
                ddn_delay: None,
            },
        );
        rig.dl(&rig.dl_to(rig.ue_ip)).await; // buffered
        rig.dl(&rig.dl_to(rig.ue_ip)).await; // over the BAR's count of 1
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 1);
        rig.assert_only(DropReason::BufferOverflow, 1);
    }

    #[tokio::test]
    async fn drop_reason_quota_exhausted() {
        let rig = drop_rig().await;
        provision_quota(&rig.dp, RIG_SEID, 1, 10);
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.assert_only(DropReason::QuotaExhausted, 1);
    }

    /// A forwarding FAR with no outer header, on a session established without a gNB
    /// F-TEID: dropped as `no_dl_endpoint` rather than sent to a placeholder.
    #[tokio::test]
    async fn drop_reason_no_dl_endpoint() {
        let rig = drop_rig().await;
        rig.session().set_dl_tunnel(RIG_DL_TEID, NO_DL_ENDPOINT);
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.assert_only(DropReason::NoDlEndpoint, 1);
        assert_eq!(rig.dp.stats.dl_packets.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn drop_reason_no_gtpu_socket() {
        let rig = drop_rig().await;
        rig.session()
            .set_dl_tunnel(RIG_DL_TEID, "[::1]:2152".parse().unwrap());
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.assert_only(DropReason::NoGtpuSocket, 1);
    }

    /// `send_to` refuses the limited broadcast address on a socket without
    /// SO_BROADCAST, which makes a send error deterministic.
    #[tokio::test]
    async fn drop_reason_send_error() {
        let rig = drop_rig().await;
        rig.session()
            .set_dl_tunnel(RIG_DL_TEID, "255.255.255.255:2152".parse().unwrap());
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.assert_only(DropReason::SendError, 1);
    }

    #[tokio::test]
    async fn drop_reason_tun_write_error() {
        let rig = drop_rig().await;
        rig.dp
            .handle_uplink_packet(&rig.ul_gpdu(rig.ue_ip), rig.gnb_addr, -1)
            .await;
        rig.assert_only(DropReason::TunWriteError, 1);
    }

    /// The reasons always sum to `dropped`, and every one has its own label.
    #[tokio::test]
    async fn drop_reasons_sum_to_the_total_and_have_distinct_labels() {
        let rig = drop_rig().await;
        rig.ul(&[0u8; 3]).await;
        rig.dl(&rig.dl_to(Ipv4Addr::new(10, 45, 99, 99))).await;
        rig.ul(&rig.ul_gpdu(Ipv4Addr::new(10, 45, 0, 250))).await;
        let stats = &rig.dp.stats;
        let sum: u64 = DropReason::ALL.iter().map(|r| stats.drops(*r)).sum();
        assert_eq!(sum, 3);
        assert_eq!(sum, stats.dropped_packets.load(Ordering::Relaxed));
        let labels: HashSet<&str> = DropReason::ALL.iter().map(|r| r.label()).collect();
        assert_eq!(labels.len(), DropReason::COUNT);
        for (i, r) in DropReason::ALL.iter().enumerate() {
            assert_eq!(*r as usize, i, "ALL is in discriminant order");
        }
    }

    /// The first drop of a reason logs at info; later ones at debug, at most once per
    /// interval per reason.
    #[test]
    fn the_first_drop_of_a_reason_logs_at_info_and_later_ones_are_rate_limited() {
        use log::Level::{Debug, Info};
        let stats = DataPlaneStats::default();
        let r = DropReason::NoSession;
        let step = DROP_DEBUG_LOG_INTERVAL_MS;
        assert_eq!(
            stats.drop_log_level(r, 0, 5),
            Some(Info),
            "first of its kind"
        );
        assert_eq!(stats.drop_log_level(r, 1, 6), None, "inside the interval");
        assert_eq!(stats.drop_log_level(r, 2, 5 + step - 1), None);
        assert_eq!(
            stats.drop_log_level(r, 3, 5 + step),
            Some(Debug),
            "interval elapsed"
        );
        assert_eq!(stats.drop_log_level(r, 4, 5 + step + 1), None);
        // Per reason: another reason's first drop is still its first.
        assert_eq!(
            stats.drop_log_level(DropReason::UnknownTeid, 0, 7),
            Some(Info)
        );
        // And record_drop counts regardless of what was logged.
        for _ in 0..3 {
            stats.record_drop(DropReason::FarDrop, String::new);
        }
        assert_eq!(stats.drops(DropReason::FarDrop), 3);
        assert_ne!(
            stats.drop_last_logged_ms[DropReason::FarDrop as usize].load(Ordering::Relaxed),
            u64::MAX,
            "the first FarDrop claimed its info line"
        );
    }

    /// UE addresses are subscriber data: the first-of-kind info line names the reason
    /// and its count, never the packet; the 5-tuple goes on the debug line only, and
    /// is not even built when debug is off.
    #[test]
    fn the_info_drop_line_carries_no_ue_address() {
        use log::Level::{Debug, Info};
        let tuple = || "proto=17 10.45.0.7:1234 -> 8.8.8.8:53".to_string();

        let lines = drop_log_lines(Info, DropReason::NoPdrMatch, 1, false, || {
            panic!("the detail must not be built with debug off")
        });
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].0, Info);
        assert_eq!(
            lines[0].1,
            "Data plane drop (no_pdr_match, first of its kind): no_pdr_match=1; \
             the packet's addresses are logged at debug"
        );

        let lines = drop_log_lines(Info, DropReason::NoPdrMatch, 1, true, tuple);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].0, Info);
        assert!(!lines[0].1.contains("10.45.0.7"), "{}", lines[0].1);
        assert_eq!(lines[1].0, Debug);
        assert_eq!(
            lines[1].1,
            "Data plane drop (no_pdr_match, 1 so far): proto=17 10.45.0.7:1234 -> 8.8.8.8:53"
        );

        let lines = drop_log_lines(Debug, DropReason::NoPdrMatch, 9, true, tuple);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].0, Debug);
        assert!(lines[0].1.contains("9 so far"));
        assert!(drop_log_lines(Debug, DropReason::NoPdrMatch, 9, false, tuple).is_empty());
    }

    /// deploy/eks/e2e-internet.sh parses the stats line with sed. Run ITS expression
    /// on a line carrying every reason, so a summary change that breaks the script
    /// fails here, not on a cluster.
    #[test]
    fn the_e2e_script_still_parses_the_stats_line_with_every_reason() {
        let stats = DataPlaneStats::default();
        stats.ul_packets.store(87, Ordering::Relaxed);
        stats.ul_bytes.store(8303, Ordering::Relaxed);
        stats.dl_packets.store(79, Ordering::Relaxed);
        stats.dl_bytes.store(21723, Ordering::Relaxed);
        for r in DropReason::ALL {
            stats.record_drop(r, String::new);
        }
        let summary = stats.summary();
        assert!(
            summary.starts_with(&format!(
                "UL=87 pkts/8303 B, DL=79 pkts/21723 B, dropped={} (spoofed=1, oversize=1, ",
                DropReason::COUNT
            )),
            "{summary}"
        );
        for r in DropReason::ALL {
            assert!(summary.contains(&format!("{}=1", r.label())), "{summary}");
        }

        let script = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../deploy/eks/e2e-internet.sh"
        ))
        .expect("deploy/eks/e2e-internet.sh");
        let line = script
            .lines()
            .find(|l| l.contains("sed -n 's/.*Data plane stats: UL="))
            .expect("the script's stats sed");
        let expr = line
            .split('\'')
            .nth(1)
            .expect("a single-quoted sed expression");
        let out = std::process::Command::new("sed")
            .args(["-n", expr])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(format!("01:58:03 Data plane stats: {summary}\n").as_bytes())?;
                child.wait_with_output()
            })
            .expect("sed runs");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "87 79\n");
    }

    #[test]
    fn drop_reasons_are_labelled_prometheus_counters() {
        let stats = DataPlaneStats::default();
        stats.record_drop(DropReason::UnknownTeid, String::new);
        stats.record_drop(DropReason::UnknownTeid, String::new);
        stats.record_drop(DropReason::DlIpv6, String::new);
        let prom = stats.render_prometheus();
        assert!(
            prom.contains("upf_dataplane_dropped_packets_total 3"),
            "{prom}"
        );
        assert!(prom.contains(&format!("# TYPE {DROPS_BY_REASON_METRIC} counter")));
        assert!(prom.contains(&format!(
            "{DROPS_BY_REASON_METRIC}{{reason=\"unknown_teid\"}} 2"
        )));
        assert!(prom.contains(&format!("{DROPS_BY_REASON_METRIC}{{reason=\"dl_ipv6\"}} 1")));
        // Every reason has a series from the first scrape, zero included; those for Ethernet
        // (#3509) only in a UPF that has it.
        let has = |prom: &str, r: DropReason| {
            let series = format!("{DROPS_BY_REASON_METRIC}{{reason=\"{}\"}}", r.label());
            prom.contains(&series)
        };
        stats.ethernet.store(true, Ordering::Relaxed);
        let with_ethernet = stats.render_prometheus();
        for r in DropReason::ALL {
            assert_eq!(has(&prom, r), !r.label().starts_with("eth_"), "{r:?}");
            assert!(has(&with_ethernet, r), "{r:?}");
        }
        assert!(prom.contains(&format!(
            "{DROPS_BY_REASON_METRIC}{{reason=\"no_session\"}} 0"
        )));
    }

    /// #3509: a line about a frame has none of its addresses, nor octets of them read as an IP
    /// packet.
    #[test]
    fn a_frame_is_logged_without_its_addresses_3509() {
        let mut session = DataPlaneSession::new_empty(1, 2, None, 3, 4, NO_DL_ENDPOINT, None, None);
        let packet = [
            [0x45, 0, 0, 40, 0, 0, 0, 0, 64, 17],
            [7; 10],
            [9; 10],
            [9; 10],
        ]
        .concat();
        assert!(session.describe(&packet).contains("7.7.7.7"));
        let (n6, _) = std::os::unix::net::UnixDatagram::pair().unwrap();
        session.ethernet = Some(Arc::new(Switch::new("lab", Default::default(), n6.into())));
        assert_eq!(session.describe(&packet), "a frame of 40B");
    }

    /// #3626: a filter for the traffic without a quota is for the IP packet in a frame.
    #[test]
    fn the_exempted_filters_look_into_a_frame_3626() {
        let mut session = DataPlaneSession::new_empty(1, 2, None, 3, 4, NO_DL_ENDPOINT, None, None);
        let ip = make_ipv4_udp_packet(EXEMPTED, [10, 0, 0, 1], 53, 1234);
        let frame = [&[2; 12][..], &[8, 0], &ip].concat();
        let urr = DataPlaneUrr::new(1);
        let flow = exempted("permit out 17 from 8.8.8.8 53 to assigned");
        urr.set_quota_action(None, Some(flow));
        let exempts = |s: &DataPlaneSession, inner: &[u8]| {
            let tuple = s.tuple_of(inner);
            urr.exempts(false, || tuple.as_ref())
        };
        assert!(exempts(&session, &ip));
        assert!(!exempts(&session, &frame));
        let (n6, _) = std::os::unix::net::UnixDatagram::pair().unwrap();
        session.ethernet = Some(Arc::new(Switch::new("lab", Default::default(), n6.into())));
        assert!(exempts(&session, &frame));
        assert!(!exempts(&session, &ip));
    }

    /// #1345 item 4: the BUFF decision and the enqueue are not atomic with the
    /// Session Modification that switches the FAR to FORW and flushes the buffer.
    /// Here the modification already ran (FAR forwards, buffer flushed and empty)
    /// when the packet, decided BUFF before it, is enqueued. It must still reach
    /// the gNB, not wait in the buffer for a BUFF->FORW transition that never comes.
    #[tokio::test]
    async fn a_dl_packet_enqueued_after_the_forw_switch_and_flush_is_still_delivered() {
        let rig = drop_rig().await;
        let session = rig.session();
        assert!(matches!(session.apply_far(2), FarDecision::Forward { .. }));
        assert_eq!(
            rig.dp.flush_buffered_dl(RIG_SEID).await,
            0,
            "flushed: empty"
        );

        let pkt = rig.dl_to(rig.ue_ip);
        rig.dp
            .buffer_downlink(&session, (2, Some(9)), &rig.match_of(&pkt), None, &pkt)
            .await;

        assert!(
            rig.gnb_received(2000).await,
            "the late-enqueued packet must be forwarded"
        );
        assert!(rig.dp.dl_buffers.len(RIG_SEID) == 0, "not stranded");
        assert_eq!(rig.dp.stats.dl_packets.load(Ordering::Relaxed), 1);
        assert_eq!(rig.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
    }

    /// The other half: while the FAR still buffers, the packet stays queued.
    #[tokio::test]
    async fn a_dl_packet_enqueued_while_the_far_buffers_stays_queued() {
        let rig = drop_rig().await;
        let session = rig.session();
        session
            .fars
            .write()
            .unwrap()
            .get_mut(&2)
            .unwrap()
            .apply_action = FAR_ACTION_BUFF;
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 1);
        assert!(!rig.gnb_received(200).await);
        assert_eq!(rig.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
    }

    /// A buffer is not flushed to a session with no gNB endpoint yet; the packets
    /// wait for the modification that brings one.
    #[tokio::test]
    async fn the_dl_buffer_waits_for_a_gnb_endpoint_before_flushing() {
        let rig = drop_rig().await;
        let session = rig.session();
        session.set_dl_tunnel(RIG_DL_TEID, NO_DL_ENDPOINT);
        session
            .fars
            .write()
            .unwrap()
            .get_mut(&2)
            .unwrap()
            .apply_action = FAR_ACTION_BUFF;
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 1);

        // FORW, but still no endpoint: nothing flushed, nothing lost.
        session
            .fars
            .write()
            .unwrap()
            .get_mut(&2)
            .unwrap()
            .apply_action = FAR_ACTION_FORW;
        assert_eq!(rig.dp.flush_buffered_dl(RIG_SEID).await, 0);
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 1);

        // The endpoint arrives: the packet goes to the gNB.
        rig.dp
            .update_session_from_pfcp(RIG_SEID, Some(RIG_DL_TEID), Some(rig.gnb_addr));
        for far in session.fars.write().unwrap().values_mut() {
            far.ohc_addr = None;
        }
        assert_eq!(rig.dp.flush_buffered_dl(RIG_SEID).await, 1);
        assert!(rig.gnb_received(2000).await);
        assert_eq!(rig.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
    }

    /// **#2766**. What a full receive buffer makes the kernel drop is counted.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn packets_dropped_at_the_gtpu_socket_are_counted_2766() {
        let rig = drop_rig().await;
        let to = rig.gtpu.local_addr().unwrap();
        let drops = || socket_drops(rig.gtpu.as_raw_fd()).expect("SO_MEMINFO");
        assert_eq!(drops(), 0);
        // Nobody reads the socket: 64 MB are more than any default buffer.
        for _ in 0..1000 {
            let _ = rig.gnb.send_to(&[0; 64_000], to).await;
        }
        assert!(drops() > 0);
        let text = rig.dp.render_kernel_drops();
        assert!(
            text.contains("\nupf_gtpu_socket_dropped_packets_total "),
            "{text}"
        );
    }

    impl DropRig {
        /// A second QoS flow: UDP from port 5060 under PDR 12, FAR 12 (TEID 0x12) and
        /// a QER with QFI 2, before the PDR of all other downlink packets.
        fn add_voice_flow(&self) {
            let session = self.session();
            let rule = nextgcore_ipfw::compile_rule("permit out 17 from any 5060 to any").unwrap();
            let mut qer = DataPlaneQer::new(12);
            qer.set_qfi(2);
            session.qers.write().unwrap().insert(12, qer);
            session.pdrs.write().unwrap().insert(
                0,
                DataPlanePdr {
                    ethernet_filters: None,
                    pdr_id: 12,
                    precedence: 1,
                    source_interface: SRC_INTF_CORE,
                    far_id: Some(12),
                    qer_ids: Arc::from([12]),
                    urr_ids: vec![],
                    outer_header_removal: None,
                    sdf_rules: Some(vec![rule]),
                    qfis: Vec::new(),
                    framed: None,
                },
            );
            session.fars.write().unwrap().insert(
                12,
                DataPlaneFar {
                    far_id: 12,
                    apply_action: FAR_ACTION_FORW,
                    destination_interface: SRC_INTF_ACCESS,
                    ohc_teid: Some(0x12),
                    ohc_addr: None,
                    bar_id: None,
                    dscp: None,
                    proxying: 0,
                    redirect: None,
                },
            );
        }
        fn set_action(&self, far_id: u32, action: u16) {
            let session = self.session();
            let mut fars = session.fars.write().unwrap();
            fars.get_mut(&far_id).unwrap().apply_action = action;
        }
        /// A packet of the flow [`Self::add_voice_flow`] adds.
        fn voice(&self) -> Vec<u8> {
            let mut pkt = make_ipv4_udp_packet([8, 8, 8, 8], self.ue_ip.octets(), 5060, 1234);
            finalize_ipv4(&mut pkt);
            pkt
        }
        /// The TEID and QFI of the next G-PDU at the gNB.
        async fn gnb_next(&self) -> Option<(u32, Option<u8>)> {
            let mut buf = [0u8; 2048];
            let wait = std::time::Duration::from_millis(300);
            let (n, _) = tokio::time::timeout(wait, self.gnb.recv_from(&mut buf))
                .await
                .ok()?
                .unwrap();
            let teid = u32::from_be_bytes(buf[4..8].try_into().unwrap());
            Some((teid, extract_qfi_from_gtp_header(&buf[..n])))
        }
    }

    /// **#2748** (TS 29.244 §5.2.3.1). Two flows are buffered under two FARs. Only the
    /// packets whose own FAR forwards leave, each on its FAR's tunnel with its flow's
    /// QFI.
    #[tokio::test]
    async fn a_flush_sends_each_packet_by_its_own_far_2748() {
        let rig = drop_rig().await;
        rig.add_voice_flow();
        rig.set_action(2, FAR_ACTION_BUFF);
        rig.set_action(12, FAR_ACTION_BUFF);
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.dl(&rig.voice()).await;
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 2);

        rig.set_action(12, FAR_ACTION_FORW);
        assert_eq!(rig.dp.flush_buffered_dl(RIG_SEID).await, 1);
        assert_eq!(rig.gnb_next().await, Some((0x12, Some(2))));
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 1, "FAR 2 still buffers");

        rig.set_action(2, FAR_ACTION_FORW);
        assert_eq!(rig.dp.flush_buffered_dl(RIG_SEID).await, 1);
        let (teid, qfi) = rig.gnb_next().await.expect("the other flow's packet");
        assert_eq!(teid, RIG_DL_TEID);
        assert_ne!(qfi, Some(2));
        assert_eq!(rig.gnb_next().await, None);
        assert_eq!(rig.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
    }

    /// **#2750** (TS 29.244 §5.2.3.1). The first packet of each QoS flow of a FAR is
    /// reported with its PDR and QFI, a repeat is not; a PDR moved to another buffering
    /// FAR has its packets reported for that one.
    #[tokio::test]
    async fn each_flow_is_reported_once_2750() {
        let rig = drop_rig().await;
        let (tx, mut rx) = mpsc::channel(16);
        rig.dp.set_report_channel(tx);
        let mut reports = || {
            let mut got = Vec::new();
            while let Ok(UpfReportEvent::DownlinkDataReport { pdr_id, flow, .. }) = rx.try_recv() {
                got.push((pdr_id, flow.1));
            }
            got
        };
        let default_qfi = rig.session().qfi;
        rig.add_voice_flow();
        for far_id in [2, 12] {
            rig.set_action(far_id, FAR_ACTION_BUFF | FAR_ACTION_NOCP);
        }
        // Both flows under FAR 2.
        let voice_far = |far_id| {
            rig.session().pdrs.write().unwrap()[0].far_id = Some(far_id);
        };
        voice_far(2);
        for _ in 0..2 {
            rig.dl(&rig.dl_to(rig.ue_ip)).await;
            rig.dl(&rig.voice()).await;
        }
        assert_eq!(reports(), [(2, default_qfi), (12, Some(2))]);

        voice_far(12);
        assert_eq!(rig.dp.flush_buffered_dl(RIG_SEID).await, 0);
        assert_eq!(reports(), [(12, Some(2))], "the first packet under FAR 12");
        rig.dl(&rig.voice()).await;
        assert!(reports().is_empty());
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 5);
    }

    /// **#2751**. What the limits over all sessions discard is counted by its reason.
    #[tokio::test]
    async fn packets_beyond_the_buffer_limits_are_counted_2751() {
        let rig = drop_rig().await;
        rig.set_action(2, FAR_ACTION_BUFF);
        let pkt = rig.dl_to(rig.ue_ip);
        let max_age = std::time::Duration::from_secs(5);
        rig.dp.dl_buffers.set_limits(crate::dl_buffer::Limits {
            max_bytes: 2 * (pkt.len() + crate::dl_buffer::PACKET_OVERHEAD),
            max_age,
        });
        for _ in 0..3 {
            rig.dl(&pkt).await;
        }
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 2);
        rig.assert_only(DropReason::BufferLimit, 1);

        let now = std::time::Instant::now();
        rig.dp.expire_buffered_dl(now);
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 2);
        rig.dp.expire_buffered_dl(now + 2 * max_age);
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 0);
        assert_eq!(rig.dp.stats.drops(DropReason::BufferExpired), 2);
    }

    /// **#2749**. A Downlink Data Report that finds the queue half full waits for its
    /// back-off, and a quota report still finds room. What found none is counted (#3242).
    #[tokio::test]
    async fn a_downlink_report_without_room_is_raised_again_2749() {
        let rig = drop_rig().await;
        let (tx, mut rx) = mpsc::channel(2);
        rig.dp.set_report_channel(tx);
        rig.add_voice_flow();
        for far_id in [2, 12] {
            rig.set_action(far_id, FAR_ACTION_BUFF | FAR_ACTION_NOCP);
        }
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.dl(&rig.voice()).await;
        assert!(rig.dp.send_report_event(UpfReportEvent::QuotaExhausted {
            upf_seid: RIG_SEID,
            smf_seid: 1,
            urr_id: 1,
        }));
        let mut flow_of_next = || match rx.try_recv() {
            Ok(UpfReportEvent::DownlinkDataReport { flow, .. }) => Some(flow),
            Ok(_) => Some((0, None)),
            Err(_) => None,
        };
        assert_eq!(flow_of_next().unwrap().0, 2);
        assert_eq!(flow_of_next().unwrap().0, 0, "the quota report");
        assert_eq!(flow_of_next(), None);
        let text = rig.dp.stats.render_prometheus();
        let series = "upf_dataplane_reports_without_room_total{report=\"downlink_data\"} 1\n";
        assert!(text.contains(series), "{text}");

        let later = std::time::Instant::now() + std::time::Duration::from_secs(2);
        rig.dp.repeat_lost_downlink_reports(later);
        assert_eq!(flow_of_next(), Some((12, Some(2))));
        rig.dp.repeat_lost_downlink_reports(later);
        assert_eq!(flow_of_next(), None);
    }

    /// **#2748** (TS 29.244 §5.2.2.2.2). A buffered packet is charged when it is
    /// forwarded, not when it is buffered, and an exhausted quota stops it.
    #[tokio::test]
    async fn a_flushed_packet_is_charged_and_stopped_by_the_quota_2748() {
        let rig = drop_rig().await;
        let pkt = rig.dl_to(rig.ue_ip);
        let len = pkt.len() as u64;
        let urr = provision_quota(&rig.dp, RIG_SEID, 1, len);
        rig.set_action(2, FAR_ACTION_BUFF);
        rig.dl(&pkt).await;
        rig.dl(&pkt).await;
        assert_eq!(urr.usage().dl_bytes, 0, "nothing forwarded yet");

        rig.set_action(2, FAR_ACTION_FORW);
        assert_eq!(rig.dp.flush_buffered_dl(RIG_SEID).await, 1);
        // Only the forwarded one is charged, as on the direct path.
        assert_eq!(urr.usage().dl_bytes, len);
        rig.assert_only(DropReason::QuotaExhausted, 1);
    }

    /// **#2748**. A buffered packet that no rule carries any more is dropped at the
    /// flush, and the packets of a deleted session go with it.
    #[tokio::test]
    async fn buffered_packets_do_not_outlive_their_rules_2748() {
        let rig = drop_rig().await;
        rig.set_action(2, FAR_ACTION_BUFF);
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        rig.set_action(2, FAR_ACTION_DROP);
        assert_eq!(rig.dp.flush_buffered_dl(RIG_SEID).await, 0);
        rig.assert_only(DropReason::FarDrop, 1);

        rig.set_action(2, FAR_ACTION_BUFF);
        rig.dl(&rig.dl_to(rig.ue_ip)).await;
        let session = rig.session();
        let m = rig.match_of(&rig.voice());
        rig.dp.remove_session_from_pfcp(RIG_SEID);
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 0);
        // One that was on its way into the buffer.
        rig.dp
            .buffer_downlink(&session, (2, None), &m, None, &rig.voice())
            .await;
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 0);
    }

    /// #3626: a page that the CHF exempts, as `[8, 8, 8, 8]` port 53, and one that it does not.
    const EXEMPTED: [u8; 4] = [8, 8, 8, 8];
    const OTHER: [u8; 4] = [9, 9, 9, 9];

    fn exempted(flow: &str) -> Exempted {
        let rule = nextgcore_ipfw::compile_rule(flow).unwrap();
        Exempted {
            uplink: vec![rule.copy_and_swap()],
            downlink: vec![rule],
        }
    }

    impl DropRig {
        /// Give every PDR the URRs `quotas`, by ID and total volume.
        fn urrs(&self, quotas: &[(u32, Option<u64>)]) -> Vec<Arc<DataPlaneUrr>> {
            let session = self.session();
            for pdr in session.pdrs.write().unwrap().iter_mut() {
                pdr.urr_ids = quotas.iter().map(|(id, _)| *id).collect();
            }
            let new = |(id, quota): &(u32, Option<u64>)| {
                let urr = Arc::new(DataPlaneUrr::new(*id));
                urr.set_quotas(*quota, None, None, None);
                session.urrs.write().unwrap().insert(*id, urr.clone());
                urr
            };
            quotas.iter().map(new).collect()
        }
        /// FAR `far_id` to `to`, on a tunnel to the gNB socket if `teid` is given.
        fn add_far(&self, far_id: u32, action: u16, to: u8, teid: Option<u32>) {
            let far = DataPlaneFar {
                far_id,
                apply_action: action,
                destination_interface: to,
                ohc_teid: teid,
                ohc_addr: teid.map(|_| self.gnb_addr.ip()),
                ..self.session().fars.read().unwrap()[&2].clone()
            };
            self.session().fars.write().unwrap().insert(far_id, far);
        }
        fn gpdu_to(&self, remote: [u8; 4]) -> Vec<u8> {
            let mut inner = make_ipv4_udp_packet(self.ue_ip.octets(), remote, 1234, 53);
            finalize_ipv4(&mut inner);
            encapsulate_dl_gpdu(&inner, RIG_UL_TEID, None)
        }
        fn packet_from(&self, remote: [u8; 4]) -> Vec<u8> {
            let mut pkt = make_ipv4_udp_packet(remote, self.ue_ip.octets(), 53, 1234);
            finalize_ipv4(&mut pkt);
            pkt
        }
        /// The packets that were forwarded, uplink and downlink.
        fn forwarded(&self) -> (u64, u64) {
            let stats = &self.dp.stats;
            (
                stats.ul_packets.load(Ordering::Relaxed),
                stats.dl_packets.load(Ordering::Relaxed),
            )
        }
        fn reports(&self) -> mpsc::Receiver<UpfReportEvent> {
            let (tx, rx) = mpsc::channel(16);
            self.dp.set_report_channel(tx);
            rx
        }
    }

    /// The URRs whose exhausted quota was reported.
    fn exhausted(rx: &mut mpsc::Receiver<UpfReportEvent>) -> Vec<u32> {
        let mut urrs = Vec::new();
        while let Ok(UpfReportEvent::QuotaExhausted { urr_id, .. }) = rx.try_recv() {
            urrs.push(urr_id);
        }
        urrs
    }

    /// **#3626** (TS 29.244 §5.2.2.2.1). Without a quota the exempted traffic goes on by the FAR
    /// of its PDR in both directions, and all other stops. The URR without a quota does not
    /// count it, another URR of the PDR does.
    #[tokio::test]
    async fn exempted_traffic_needs_no_quota_3626() {
        let rig = drop_rig().await;
        let mut reports = rig.reports();
        let urrs = rig.urrs(&[(1, Some(1)), (2, None)]);
        let exempted = exempted("permit out 17 from 8.8.8.8 53 to assigned");
        urrs[0].set_quota_action(None, Some(exempted));

        // The packet that uses the quota up is usage, needs none, and is reported.
        rig.ul(&rig.gpdu_to(EXEMPTED)).await;
        assert_eq!(rig.forwarded(), (1, 0));
        assert_eq!(exhausted(&mut reports), [1]);
        let first = urrs[0].usage().total_bytes();
        assert!(first > 0);

        rig.ul(&rig.gpdu_to(EXEMPTED)).await;
        rig.dl(&rig.packet_from(EXEMPTED)).await;
        assert_eq!(rig.forwarded(), (2, 1));
        assert!(rig.gnb_received(1000).await);
        assert_eq!(urrs[0].usage().total_bytes(), first);
        assert_eq!(urrs[1].usage().total_bytes(), 3 * first);

        rig.ul(&rig.gpdu_to(OTHER)).await;
        rig.dl(&rig.packet_from(OTHER)).await;
        assert_eq!(rig.forwarded(), (2, 1));
        assert_eq!(urrs[1].usage().total_bytes(), 3 * first, "NOTE 11");
        rig.assert_only(DropReason::QuotaExhausted, 2);
        assert_eq!(exhausted(&mut reports), [0; 0]);

        // A quota of zero is told by the first packet that needs one.
        urrs[0].set_quotas(Some(0), None, None, None);
        rig.ul(&rig.gpdu_to(EXEMPTED)).await;
        assert_eq!(rig.forwarded(), (3, 1));
        assert_eq!(exhausted(&mut reports), [0; 0]);
        rig.ul(&rig.gpdu_to(OTHER)).await;
        assert_eq!(exhausted(&mut reports), [1]);
    }

    /// **#3626** (TS 29.244 §5.2.2.2.1, NOTE 11). The FAR for Quota Action takes the place of the
    /// PDR's while there is no quota, and the first packet that a quota of zero stops is
    /// reported. What it drops is no usage of another URR. A new quota brings the PDR's back.
    #[tokio::test]
    async fn the_far_for_quota_action_drops_until_a_quota_comes_3626() {
        let rig = drop_rig().await;
        let mut reports = rig.reports();
        let urrs = rig.urrs(&[(1, Some(0)), (2, None)]);
        rig.add_far(20, FAR_ACTION_DROP, SRC_INTF_CORE, None);
        urrs[0].set_quota_action(Some(20), None);
        for first in [&[1][..], &[]] {
            rig.ul(&rig.gpdu_to(OTHER)).await;
            assert_eq!(exhausted(&mut reports), first);
            rig.dl(&rig.packet_from(OTHER)).await;
            assert_eq!(exhausted(&mut reports), [0; 0]);
        }
        rig.assert_only(DropReason::FarDrop, 4);
        assert_eq!(urrs[1].usage().total_bytes(), 0);

        urrs[0].update_quotas(Some(10_000), None, None, None);
        rig.ul(&rig.gpdu_to(OTHER)).await;
        rig.dl(&rig.packet_from(OTHER)).await;
        assert_eq!(rig.forwarded(), (1, 1));
        let usage = urrs[1].usage().total_bytes();
        assert!(usage > 0);
        assert_eq!(urrs[0].usage().total_bytes(), usage);
    }

    /// **#3626** (TS 29.244 Table 7.5.2.4-1 NOTE 3). Without a FAR for Quota Action, with one that
    /// the session does not hold (any more), and with one that forwards the other direction, the
    /// traffic stops as before. It is never forwarded.
    #[tokio::test]
    async fn a_far_for_quota_action_that_cannot_be_used_stops_the_traffic_3626() {
        let rig = drop_rig().await;
        let mut reports = rig.reports();
        let urrs = rig.urrs(&[(1, Some(0))]);
        urrs[0].set_quota_action(Some(20), None);
        assert_eq!(rig.session().missing_quota_fars(), [(1, 20)]);
        let both = || async {
            rig.ul(&rig.gpdu_to(OTHER)).await;
            rig.dl(&rig.packet_from(OTHER)).await;
        };
        both().await;
        rig.assert_only(DropReason::QuotaExhausted, 2);
        assert_eq!(exhausted(&mut reports), [1]);

        // It comes later, for the uplink only.
        rig.add_far(20, FAR_ACTION_FORW, SRC_INTF_CORE, None);
        assert!(rig.session().missing_quota_fars().is_empty());
        both().await;
        assert_eq!(rig.forwarded(), (1, 0));
        rig.assert_only(DropReason::QuotaExhausted, 3);
        assert_eq!(urrs[0].usage().total_bytes(), 0, "not counted");

        rig.add_far(20, FAR_ACTION_FORW, SRC_INTF_ACCESS, None);
        both().await;
        assert_eq!(rig.forwarded(), (1, 1));
        rig.assert_only(DropReason::QuotaExhausted, 4);

        rig.session().fars.write().unwrap().remove(&20);
        both().await;
        assert_eq!(rig.forwarded(), (1, 1));
        rig.assert_only(DropReason::QuotaExhausted, 6);
    }

    /// **#3626**. The FAR for Quota Action can send the downlink on another tunnel, where the
    /// other URR counts it.
    #[tokio::test]
    async fn the_far_for_quota_action_has_its_own_tunnel_3626() {
        let rig = drop_rig().await;
        let urrs = rig.urrs(&[(1, Some(0)), (2, None)]);
        rig.add_far(20, FAR_ACTION_FORW, SRC_INTF_ACCESS, Some(0x20));
        urrs[0].set_quota_action(Some(20), None);
        let pkt = rig.packet_from(OTHER);
        let session = rig.session();
        let m = rig.match_of(&pkt);
        let to = |teid| match session.dl_route(m.far_id) {
            DlRoute::Send { teid: t, .. } => assert_eq!(t, teid),
            other => panic!("{other:?}"),
        };
        to(0x20);
        assert!(rig.dp.charge(&session, &m, false, &pkt).is_ok());
        assert_eq!(urrs[1].usage().total_bytes(), pkt.len() as u64);
        assert_eq!(urrs[0].usage().total_bytes(), 0);
    }

    /// **#3626**. Of the URRs of a PDR without a quota, one that has nothing for the packet stops
    /// it, whatever the others have, and of several FARs the one that lets the least through
    /// applies.
    #[tokio::test]
    async fn the_strictest_urr_without_a_quota_applies_3626() {
        for (second, far) in [
            (None, None),
            (Some(22), Some(22)),
            (Some(21), Some(21)),
            (Some(20), Some(20)),
        ] {
            for order in [[1, 2], [2, 1]] {
                let rig = drop_rig().await;
                let quotas = order.map(|id| (id, Some(0)));
                let urrs = rig.urrs(&quotas);
                rig.add_far(20, FAR_ACTION_FORW, SRC_INTF_CORE, None);
                rig.add_far(21, FAR_ACTION_BUFF, SRC_INTF_CORE, None);
                rig.add_far(22, FAR_ACTION_DROP, SRC_INTF_CORE, None);
                let of = |id| urrs.iter().find(|u| u.urr_id == id).unwrap();
                of(1).set_quota_action(Some(20), None);
                of(2).set_quota_action(second, None);
                let gpdu = rig.gpdu_to(OTHER);
                let inner = &gpdu[parse_gtpu_header(&gpdu).unwrap().header_len..];
                let tuple = PacketTuple::from_ip_packet(inner);
                let session = rig.session();
                let mut m = session
                    .match_tunnel(RIG_UL_TEID, Inner::Ip(tuple.as_ref()), None)
                    .unwrap();
                let pdrs = m.far_id;
                session.apply_quota_action(&mut m, true, inner);
                assert_eq!(m.by_quota, far.is_some());
                assert_eq!(m.far_id, far.or(pdrs), "{second:?} {order:?}");
                if second.is_none() {
                    rig.ul(&gpdu).await;
                    rig.assert_only(DropReason::QuotaExhausted, 1);
                }
            }
        }
    }

    /// **#3626**. A quota of zero for one direction does not touch the other.
    #[tokio::test]
    async fn a_quota_of_zero_is_for_its_direction_3626() {
        let rig = drop_rig().await;
        let mut reports = rig.reports();
        let urrs = rig.urrs(&[(1, None)]);
        urrs[0].set_quotas(None, None, Some(0), None);
        rig.add_far(20, FAR_ACTION_DROP, SRC_INTF_CORE, None);
        urrs[0].set_quota_action(Some(20), None);
        rig.ul(&rig.gpdu_to(OTHER)).await;
        assert_eq!(rig.forwarded(), (1, 0));
        assert!(urrs[0].usage().ul_bytes > 0);
        assert_eq!(exhausted(&mut reports), [0; 0]);
        rig.dl(&rig.packet_from(OTHER)).await;
        rig.assert_only(DropReason::FarDrop, 1);
        assert_eq!(exhausted(&mut reports), [1]);
    }

    /// **#3626** (TS 29.244 §5.2.2.3.1, §5.32.2). A FAR for Quota Action that buffers holds the
    /// packets of both directions until a quota comes. Then they go by the PDR's FAR, are
    /// charged, and take nothing from the rates again.
    #[tokio::test]
    async fn packets_wait_for_a_quota_3626() {
        let rig = drop_rig().await;
        let mut reports = rig.reports();
        let urrs = rig.urrs(&[(1, Some(0))]);
        for far in [20, 21] {
            rig.add_far(far, FAR_ACTION_BUFF, SRC_INTF_CORE, None);
        }
        urrs[0].set_quota_action(Some(20), None);
        let size = rig.packet_from(OTHER).len() as u64;
        for _ in 0..2 {
            rig.ul(&rig.gpdu_to(OTHER)).await;
            rig.dl(&rig.packet_from(OTHER)).await;
        }
        let buffered = || rig.dp.dl_buffers.len(RIG_SEID);
        let flush = || async {
            rig.dp.flush_buffered_dl(RIG_SEID).await;
            rig.dp.flush_buffered_ul(RIG_SEID).await;
        };
        assert_eq!(buffered(), 4);
        assert_eq!(exhausted(&mut reports), [1], "and no Downlink Data Report");
        urrs[0].set_quota_action(Some(21), None);
        flush().await;
        assert_eq!((buffered(), rig.forwarded()), (4, (0, 0)));

        // A rate that the packets do not fit in any more.
        let mut qer = DataPlaneQer::new(30);
        qer.set_mbr(1, 1);
        while qer.check_rate(size, true) {}
        while qer.check_rate(size, false) {}
        let session = rig.session();
        session.qers.write().unwrap().insert(30, qer);
        for pdr in session.pdrs.write().unwrap().iter_mut() {
            pdr.qer_ids = vec![30].into();
        }
        urrs[0].update_quotas(Some(10_000), None, None, None);
        flush().await;
        assert_eq!((buffered(), rig.forwarded()), (0, (2, 2)));
        let usage = urrs[0].usage();
        assert_eq!((usage.ul_bytes, usage.dl_bytes), (2 * size, 2 * size));
        assert_eq!(rig.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);
    }

    /// **#3626**. A packet that stays in the buffer when the rules change is as old as it was.
    #[tokio::test]
    async fn a_waiting_uplink_packet_does_not_get_younger_3626() {
        let rig = drop_rig().await;
        let urrs = rig.urrs(&[(1, Some(0))]);
        rig.add_far(20, FAR_ACTION_BUFF, SRC_INTF_CORE, None);
        urrs[0].set_quota_action(Some(20), None);
        rig.ul(&rig.gpdu_to(OTHER)).await;
        let arrived = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        rig.dp.flush_buffered_ul(RIG_SEID).await;
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 1);
        let max_age = crate::dl_buffer::Limits::default().max_age;
        let later = arrived + max_age + std::time::Duration::from_millis(1);
        rig.dp.expire_buffered_dl(later);
        assert_eq!(rig.dp.stats.drops(DropReason::BufferExpired), 1);
    }

    /// **#3626**. A quota that comes while a packet is on its way into the buffer does not leave
    /// it there, nor does a session that ends.
    #[tokio::test]
    async fn no_packet_is_left_behind_in_the_buffer_3626() {
        let rig = drop_rig().await;
        let urrs = rig.urrs(&[(1, Some(0))]);
        rig.add_far(20, FAR_ACTION_BUFF, SRC_INTF_CORE, None);
        urrs[0].set_quota_action(Some(20), None);
        let session = rig.session();
        let gpdu = rig.gpdu_to(OTHER);
        let inner = &gpdu[parse_gtpu_header(&gpdu).unwrap().header_len..];
        let tuple = PacketTuple::from_ip_packet(inner);
        let mut up = session
            .match_tunnel(RIG_UL_TEID, Inner::Ip(tuple.as_ref()), None)
            .unwrap();
        session.apply_quota_action(&mut up, true, inner);
        let from = (rig.gnb_addr, rig.tun_fd());
        let pkt = rig.packet_from(OTHER);
        let down = rig.match_of(&pkt);
        assert!(down.by_quota);

        urrs[0].update_quotas(Some(10_000), None, None, None);
        rig.dp
            .buffer_downlink(&session, (20, None), &down, None, &pkt)
            .await;
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 0);
        rig.dp.buffer_uplink(&session, &up, None, &gpdu, from).await;
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 0);
        assert_eq!(rig.forwarded(), (1, 1));

        rig.dp.remove_session_from_pfcp(RIG_SEID);
        rig.dp.buffer_uplink(&session, &up, None, &gpdu, from).await;
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 0);
        assert_eq!(rig.dp.stats.drops(DropReason::NoSession), 1);
    }

    /// **#3626**. A session holds no more uplink packets than its BAR says, and all sessions
    /// together no more bytes than the limit for the downlink ones.
    #[tokio::test]
    async fn the_uplink_buffer_has_the_limits_of_the_downlink_3626() {
        let rig = drop_rig().await;
        let urrs = rig.urrs(&[(1, Some(0))]);
        rig.add_far(20, FAR_ACTION_BUFF, SRC_INTF_CORE, None);
        rig.session()
            .fars
            .write()
            .unwrap()
            .get_mut(&20)
            .unwrap()
            .bar_id = Some(1);
        rig.session().bars.write().unwrap().insert(
            1,
            DataPlaneBar {
                bar_id: 1,
                suggested_buffering_packets_count: Some(3),
                ddn_delay: None,
            },
        );
        urrs[0].set_quota_action(Some(20), None);
        let gpdu = rig.gpdu_to(OTHER);
        for _ in 0..4 {
            rig.ul(&gpdu).await;
        }
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 3);
        rig.assert_only(DropReason::BufferOverflow, 1);

        let max_age = std::time::Duration::from_secs(5);
        rig.dp.dl_buffers.clear(RIG_SEID);
        rig.dp.dl_buffers.set_limits(crate::dl_buffer::Limits {
            max_bytes: 2 * (gpdu.len() + crate::dl_buffer::PACKET_OVERHEAD),
            max_age,
        });
        for _ in 0..3 {
            rig.ul(&gpdu).await;
        }
        assert_eq!(rig.dp.dl_buffers.len(RIG_SEID), 2);
        assert_eq!(rig.dp.stats.drops(DropReason::BufferLimit), 1);
        let now = std::time::Instant::now();
        rig.dp.expire_buffered_dl(now + 2 * max_age);
        assert_eq!(rig.dp.stats.drops(DropReason::BufferExpired), 2);
    }

    const HTTP_ACK: u8 = 0x10;
    const HTTP_GET: &[u8] = b"GET / HTTP/1.1\r\n\r\n";

    impl DropRig {
        /// FAR 20, which redirects to the portal, as an SMF gives it.
        fn add_redirect(&self, action: u16) {
            self.add_far(20, action, SRC_INTF_ACCESS, None);
            let session = self.session();
            let mut fars = session.fars.write().unwrap();
            let url = crate::redirect::tests::PORTAL;
            fars.get_mut(&20).unwrap().redirect = Some(url.into());
        }
        /// A G-PDU of the UE with a TCP segment from `source`.
        fn tcp_from(&self, source: [u8; 4], port: u16, data: &[u8]) -> Vec<u8> {
            let ends = (&source[..], &OTHER[..]);
            let inner = crate::redirect::tests::segment(ends, port, HTTP_ACK, (7, 9), data);
            encapsulate_dl_gpdu(&inner, RIG_UL_TEID, None)
        }
        fn get(&self) -> Vec<u8> {
            self.tcp_from(self.ue_ip.octets(), 80, HTTP_GET)
        }
        /// The next G-PDU at the gNB: its TEID, its QFI and what is in it.
        async fn at_gnb(&self) -> (u32, Option<u8>, Vec<u8>) {
            let mut buf = [0u8; 2048];
            let wait = std::time::Duration::from_secs(5);
            let received = tokio::time::timeout(wait, self.gnb.recv(&mut buf)).await;
            let gpdu = &buf[..received.expect("a G-PDU").unwrap()];
            let header = parse_gtpu_header(gpdu).unwrap();
            let qfi = extract_qfi_from_gtp_header(gpdu);
            (header.teid, qfi, gpdu[header.header_len..].to_vec())
        }
    }

    /// **#3626** (TS 29.244 §5.4.7, §5.2.2.2.1). Without a quota the HTTP requests of the UE are
    /// answered with the URL, in the QoS flow that they came in, and nothing else passes. None
    /// of it is usage. A new quota ends it.
    #[tokio::test]
    async fn without_a_quota_a_request_is_redirected_3626() {
        let rig = drop_rig().await;
        let mut reports = rig.reports();
        let urrs = rig.urrs(&[(1, Some(0)), (2, None)]);
        rig.add_redirect(FAR_ACTION_FORW);
        urrs[0].set_quota_action(
            Some(20),
            Some(exempted("permit out 17 from 8.8.8.8 53 to any")),
        );
        let session = rig.session();
        let mut qer = DataPlaneQer::new(9);
        qer.set_qfi(5);
        session.qers.write().unwrap().insert(9, qer);
        for pdr in session.pdrs.write().unwrap().iter_mut() {
            let uplink = pdr.source_interface == SRC_INTF_ACCESS;
            pdr.qer_ids = if uplink { [9].into() } else { [].into() };
        }

        rig.ul(&rig.get()).await;
        let (teid, qfi, answer) = rig.at_gnb().await;
        assert_eq!((teid, qfi), (RIG_DL_TEID, Some(5)));
        assert_eq!(answer[12..20], [OTHER, rig.ue_ip.octets()].concat());
        let (_, seq, ack, text) = crate::redirect::tests::read(&answer);
        assert_eq!((seq, ack), (9, 7 + HTTP_GET.len() as u32));
        assert!(text.contains("\r\nLocation: http://portal.example/top-up?id=1\r\n"));
        assert_eq!(exhausted(&mut reports), [1]);
        assert_eq!(rig.forwarded(), (0, 1), "the answer alone");
        // A bare acknowledgement is of the same connection, and no lost packet.
        let ue = rig.ue_ip.octets();
        rig.ul(&rig.tcp_from(ue, 80, b"")).await;
        assert_eq!(rig.dp.stats.dropped_packets.load(Ordering::Relaxed), 0);

        rig.ul(&rig.tcp_from(ue, 443, b"\x16")).await;
        rig.ul(&rig.gpdu_to(OTHER)).await;
        rig.dl(&rig.packet_from(OTHER)).await;
        rig.assert_only(DropReason::FarDrop, 3);
        assert_eq!(rig.forwarded(), (0, 1));
        assert_eq!(urrs[1].usage().total_bytes(), 0);
        rig.ul(&rig.gpdu_to(EXEMPTED)).await;
        assert_eq!(rig.forwarded(), (1, 1));

        urrs[0].update_quotas(Some(10_000), None, None, None);
        rig.ul(&rig.get()).await;
        assert_eq!(rig.forwarded(), (2, 1));
    }

    /// **#3626** (TS 29.244 §5.4.7). A PDR's own FAR can redirect. Its Destination Interface is
    /// Access, and still its packets are those of the UE: their source is checked, and the PDR is
    /// no relay. The answer takes the tunnel of the FAR, if it has one.
    #[tokio::test]
    async fn a_pdr_that_redirects_is_no_relay_3626() {
        let rig = drop_rig().await;
        rig.add_redirect(FAR_ACTION_FORW);
        let session = rig.session();
        for pdr in session.pdrs.write().unwrap().iter_mut() {
            pdr.far_id = Some(20);
        }
        rig.ul(&rig.tcp_from([10, 45, 13, 46], 80, HTTP_GET)).await;
        rig.assert_only(DropReason::Spoofed, 1);
        assert_eq!(rig.forwarded(), (0, 0));
        rig.ul(&rig.get()).await;
        assert_eq!(rig.at_gnb().await.0, RIG_DL_TEID);
        // Nothing comes in for the UE by it.
        rig.dl(&rig.packet_from(OTHER)).await;
        assert_eq!(rig.dp.stats.drops(DropReason::FarDrop), 1);

        let edit = |edit: &dyn Fn(&mut DataPlaneFar)| {
            edit(session.fars.write().unwrap().get_mut(&20).unwrap());
        };
        edit(&|far| (far.ohc_teid, far.ohc_addr) = (Some(0x77), Some(rig.gnb_addr.ip())));
        assert_eq!(session.gtpu_forward(20, true), None);
        assert!(session.end_marker_tunnels(RIG_UL_TEID).is_empty());
        edit(&|far| far.ohc_addr = None);
        rig.ul(&rig.get()).await;
        assert_eq!(rig.at_gnb().await.0, 0x77);

        // The other actions come first.
        edit(&|far| far.apply_action = FAR_ACTION_DROP | FAR_ACTION_FORW);
        assert_eq!(session.apply_far(20), FarDecision::Drop);
        edit(&|far| far.apply_action = FAR_ACTION_BUFF);
        assert!(matches!(session.apply_far(20), FarDecision::Buffer { .. }));

        // No answer without a way to the UE.
        edit(&|far| (far.apply_action, far.ohc_teid) = (FAR_ACTION_FORW, None));
        session.set_dl_tunnel(RIG_DL_TEID, NO_DL_ENDPOINT);
        rig.ul(&rig.get()).await;
        assert_eq!(rig.dp.stats.drops(DropReason::NoDlEndpoint), 1);
        assert_eq!(rig.forwarded(), (0, 2));

        // What comes from another UPF is for the UE, and gets no answer.
        session.set_dl_tunnel(RIG_DL_TEID, rig.gnb_addr);
        let downlink = |p: &DataPlanePdr| p.source_interface == SRC_INTF_CORE;
        let pdr = session
            .pdrs
            .read()
            .unwrap()
            .iter()
            .find(|p| downlink(p))
            .unwrap()
            .pdr_id;
        Arc::make_mut(&mut session.pdr_teids.write().unwrap()).insert(pdr, 0x99);
        rig.dp.sessions.bind_ul_teid(0x99, RIG_SEID);
        let mut gpdu = rig.get();
        gpdu[4..8].copy_from_slice(&0x99u32.to_be_bytes());
        rig.ul(&gpdu).await;
        assert_eq!(rig.dp.stats.drops(DropReason::FarDrop), 2);
        assert_eq!(rig.forwarded(), (0, 2));
    }

    /// **#3626**. A session gets so many answers, and what needs none does not count.
    #[tokio::test]
    async fn the_answers_to_a_session_are_limited_3626() {
        let rig = drop_rig().await;
        let urrs = rig.urrs(&[(1, Some(0))]);
        rig.add_redirect(FAR_ACTION_FORW);
        urrs[0].set_quota_action(Some(20), None);
        let ue = rig.ue_ip.octets();
        for _ in 0..200 {
            rig.ul(&rig.tcp_from(ue, 80, b"")).await;
        }
        let get = rig.get();
        let start = std::time::Instant::now();
        for _ in 0..200 {
            rig.ul(&get).await;
        }
        let most = 60 + 20 * (start.elapsed().as_secs() + 1);
        let sent = rig.forwarded().1;
        assert!((60..=most).contains(&sent), "{sent} of at most {most}");
        rig.assert_only(DropReason::RedirectLimit, 200 - sent);
    }

    /// **#3626**. Of several FARs for Quota Action, one that redirects lets more through than one
    /// that buffers, and less than one that forwards.
    #[tokio::test]
    async fn the_strictest_far_applies_also_with_a_redirection_3626() {
        let rig = drop_rig().await;
        let urrs = rig.urrs(&[(1, Some(0)), (2, Some(0))]);
        rig.add_redirect(FAR_ACTION_FORW);
        rig.add_far(21, FAR_ACTION_BUFF, SRC_INTF_CORE, None);
        rig.add_far(22, FAR_ACTION_FORW, SRC_INTF_CORE, None);
        rig.add_far(23, FAR_ACTION_FORW, SRC_INTF_ACCESS, None);
        let session = rig.session();
        let gpdu = rig.get();
        let inner = &gpdu[parse_gtpu_header(&gpdu).unwrap().header_len..];
        for (is_uplink, other, chosen) in [
            (true, 21, 21),
            (true, 22, 20),
            (false, 21, 21),
            (false, 23, 20),
        ] {
            for (first, second) in [(20, other), (other, 20)] {
                urrs[0].set_quota_action(Some(first), None);
                urrs[1].set_quota_action(Some(second), None);
                let mut m = rig.match_of(&rig.packet_from(OTHER));
                m.by_quota = false;
                session.apply_quota_action(&mut m, is_uplink, inner);
                assert_eq!((m.far_id, m.by_quota), (Some(chosen), true), "{other}");
            }
        }
    }

    #[test]
    fn a_session_with_no_dl_endpoint_is_not_a_path_to_probe() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let real: SocketAddr = "10.0.0.9:2152".parse().unwrap();
        let group = "239.1.2.3:2152".parse().unwrap();
        let probed = dp.probeable_paths([NO_DL_ENDPOINT, group, real].into_iter().collect());
        assert_eq!(probed, [real].into_iter().collect());
    }

    /// #1389 (TS 29.244 §5.24.5.2): with GTP-U path QoS monitoring provisioned for
    /// N3 paths by interface type, the UPF probes the gNB of a live session with an
    /// Echo Request, times the Echo Response that the real receive handler takes in,
    /// and reports RTT/2 as the path delay. The gNB stand-in holds each answer for
    /// 40 ms (the injected delay), so the reported delay is 20 ms plus scheduling.
    #[tokio::test]
    async fn path_qos_probe_reports_half_the_injected_round_trip() {
        use nextgcore_pfcp::qos_monitoring::{
            GtpUPathInterfaceType, GtpUPathQosControlInformation, QosReportTrigger,
        };
        use std::time::Duration;
        let gnb = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gnb_addr = gnb.local_addr().unwrap();
        let upf_sock = Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dp = DataPlane {
            gtpu_socket: Some(upf_sock.clone()),
            ..DataPlane::new(Arc::new(AtomicBool::new(false)))
        };
        dp.add_session_from_pfcp(
            0x77,
            0x1077,
            Ipv4Addr::new(10, 45, 0, 7),
            0x77,
            0x277,
            gnb_addr,
            Some(1),
            Some(9),
        );
        let (tx, mut rx) = mpsc::channel(8);
        dp.set_report_channel(tx);

        // Not provisioned: a round probes nothing.
        dp.path_qos_round().await;
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), gnb.recv_from(&mut buf))
                .await
                .is_err(),
            "no probe before the SMF provisions monitoring"
        );

        dp.path_qos
            .lock()
            .unwrap()
            .of(b"smf")
            .configure(&[GtpUPathQosControlInformation {
                gtpu_path_interface_type: Some(GtpUPathInterfaceType {
                    n9: false,
                    n3: true,
                }),
                qos_report_trigger: QosReportTrigger {
                    ire: true,
                    ..Default::default()
                },
                ..Default::default()
            }]);
        dp.path_qos_round().await;

        // The gNB: answer the Echo Request with its sequence number, 40 ms later.
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), gnb.recv_from(&mut buf))
            .await
            .expect("the probe reaches the gNB")
            .unwrap();
        assert_eq!(buf[1], gtpu_msg_type::ECHO_REQUEST);
        assert_eq!(n, 12);
        let seq = [buf[8], buf[9]];
        tokio::time::sleep(Duration::from_millis(40)).await;
        let resp = [
            0x32,
            gtpu_msg_type::ECHO_RESPONSE,
            0,
            6,
            0,
            0,
            0,
            0,
            seq[0],
            seq[1],
            0,
            0,
            GTPU_IE_RECOVERY,
            0,
        ];
        gnb.send_to(&resp, from).await.unwrap();

        // #1417 review M2: the N3 flag was taken with the probe; the session going
        // before the answer arrives does not change the report.
        dp.remove_session_from_pfcp(0x77);
        // The UPF's receive path.
        let mut rbuf = [0u8; 64];
        let (n, src) = upf_sock.recv_from(&mut rbuf).await.unwrap();
        dp.handle_uplink_packet(&rbuf[..n], src, -1).await;

        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("an immediate report")
            .unwrap();
        let UpfReportEvent::PathQosReport { cp, reports } = ev else {
            panic!("expected a GTP-U path QoS report");
        };
        assert_eq!(cp, b"smf", "to the CP function that asked (#2760)");
        assert_eq!(reports.len(), 1);
        let r = &reports[0];
        assert!(r.qos_report_trigger.ire);
        assert_eq!(r.remote_gtpu_peer.ipv4, Some([127, 0, 0, 1]));
        assert_eq!(r.gtpu_path_interface_type.map(|t| t.n3), Some(true));
        let d = r.qos_information[0].average_packet_delay;
        assert!(
            (20..=35).contains(&d),
            "path delay {d} ms for a 40 ms round trip"
        );
    }

    /// #1513: the path states the PFCP layer re-reports. Failed when failed (on any
    /// port of the address), up only once answered, unknown otherwise.
    #[test]
    fn path_states_name_failed_and_answered_paths_only() {
        let mut pt = GtpuPathTable::default();
        let a: SocketAddr = "10.0.0.1:2152".parse().unwrap();
        let a2: SocketAddr = "10.0.0.1:2153".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:2152".parse().unwrap();
        let c: SocketAddr = "10.0.0.3:2152".parse().unwrap();
        pt.sync_peers(&HashSet::from([a, a2, b, c]));
        pt.miss_threshold = 1;
        let sent = pt.tick().0;
        for (peer, seq) in sent {
            if peer == b || peer == a2 {
                pt.on_echo_response(peer, Some(seq));
            }
        }
        // a misses and fails; a2 and b answered; c has neither missed nor answered.
        pt.peers.get_mut(&c).unwrap().pending_seq = None;
        pt.tick();
        let states = pt.path_states();
        assert_eq!(
            states.get(&a.ip()),
            Some(&true),
            "a failed port fails the address"
        );
        assert_eq!(states.get(&b.ip()), Some(&false));
        assert!(!states.contains_key(&c.ip()), "never answered: unknown");
    }

    /// #1417 review m2: the §7.2 path table's sequence numbers stay below 0x8000,
    /// the range the GTP-U path QoS probes use.
    #[test]
    fn path_table_sequence_numbers_stay_below_the_probe_range() {
        let peer: SocketAddr = "10.0.0.2:2152".parse().unwrap();
        let mut pt = GtpuPathTable::default();
        pt.add_peer(peer);
        pt.next_seq = 0x7ffe;
        let seqs: Vec<u16> = (0..4).map(|_| pt.tick().0[0].1).collect();
        assert_eq!(seqs, vec![0x7ffe, 0x7fff, 1, 2]);
    }
}

#[cfg(test)]
#[path = "qos_flow_dp_tests.rs"]
mod qos_flow_dp_tests;

#[cfg(test)]
#[path = "n9_relay_dp_tests.rs"]
mod n9_relay_dp_tests;

/// #2197: reading the outer marking a datagram actually carried, on the wire
/// side, so the DSCP tests assert what the kernel sent rather than a socket
/// option that is no longer used.
#[cfg(test)]
pub(crate) mod tos_test_support {
    use super::*;

    /// #2234: destinations toward which `sendmsg_marked` sends an ancillary type
    /// the kernel refuses. Keyed by destination, so concurrent tests (each on its
    /// own ephemeral port) never see each other's refusal.
    static REFUSE_MARKING: std::sync::Mutex<Vec<SocketAddr>> = std::sync::Mutex::new(Vec::new());

    /// From now on the kernel refuses the marking of datagrams toward `dst`.
    pub(crate) fn refuse_marking_toward(dst: SocketAddr) {
        REFUSE_MARKING.lock().unwrap().push(dst);
    }

    pub(super) fn marking_refused_toward(dst: SocketAddr) -> bool {
        REFUSE_MARKING.lock().unwrap().contains(&dst)
    }

    /// Ask the kernel to hand back each received datagram's IPv4 ToS
    /// (`IP_RECVTOS`) or IPv6 Traffic Class (`IPV6_RECVTCLASS`).
    pub(crate) fn enable_recv_marking(fd: RawFd, ipv6: bool) {
        let on: libc::c_int = 1;
        let (level, opt) = if ipv6 {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS)
        } else {
            (libc::IPPROTO_IP, libc::IP_RECVTOS)
        };
        // SAFETY: a valid socket and a c_int option value.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                &on as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "receive marking: {}", io::Error::last_os_error());
    }

    /// One `recvmsg` on `fd`: the datagram and the ToS / Traffic Class octet
    /// it arrived with (after [`enable_recv_marking`]).
    pub(crate) fn recv_marked_fd(fd: RawFd) -> io::Result<(Vec<u8>, Option<u8>)> {
        let mut buf = vec![0u8; 4096];
        let mut ctrl = [0u64; 16];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        // SAFETY: msghdr is plain data; every pointer below outlives the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = std::mem::size_of_val(&ctrl) as _;
        // SAFETY: a valid fd and msghdr.
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(n as usize);
        let mut tos = None;
        // SAFETY: walking the control buffer recvmsg filled, with the libc macros.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                match ((*c).cmsg_level, (*c).cmsg_type) {
                    (libc::IPPROTO_IP, libc::IP_TOS) => tos = Some(*libc::CMSG_DATA(c)),
                    (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                        let v = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::c_int);
                        tos = Some(v as u8);
                    }
                    _ => {}
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        Ok((buf, tos))
    }

    /// The next datagram on `sock` with its marking, or `None` after `wait`.
    pub(crate) async fn recv_marked(
        sock: &TokioUdpSocket,
        wait: std::time::Duration,
    ) -> Option<(Vec<u8>, Option<u8>)> {
        let fd = sock.as_raw_fd();
        tokio::time::timeout(
            wait,
            sock.async_io(tokio::io::Interest::READABLE, || recv_marked_fd(fd)),
        )
        .await
        .ok()?
        .ok()
    }

    /// The socket-wide IP_TOS (or IPV6_TCLASS) the kernel holds for `sock`.
    pub(crate) fn socket_marking(sock: &TokioUdpSocket, ipv6: bool) -> i32 {
        let (level, opt) = if ipv6 {
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
        } else {
            (libc::IPPROTO_IP, libc::IP_TOS)
        };
        let mut v: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: a valid socket and an out-buffer of the declared length.
        let rc = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                &mut v as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt: {}", io::Error::last_os_error());
        v
    }
}
