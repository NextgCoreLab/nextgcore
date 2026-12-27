//! GTP-U Path — Control-Plane Stubs and Shared Types
//!
//! ## Division of responsibility
//!
//! | Concern | Module |
//! |---------|--------|
//! | **Live GTP-U forwarding** (encap/decap, session lookup, PDR/FAR/QER) | `data_plane.rs` |
//! | **GTP-U path management** (Echo, Recovery, path-failure) | `data_plane::GtpuPathTable` |
//! | **Lifecycle stubs** (init/open/close/final called from `main.rs`) | **this file** |
//! | **Shared constants + types** used by arp_nd.rs and data_plane.rs | **this file** |
//!
//! The forwarding stubs that used to live here (`gtpv1_tun_recv_cb`,
//! `gtpv1_u_recv_cb`, `handle_gpdu`, etc.) were non-functional duplicates of
//! the live `data_plane.rs` path.  They have been removed (upfd-06) to
//! eliminate dead code and prevent accidental use of a divergent implementation.

// ============================================================================
// Constants — shared with arp_nd.rs and data_plane.rs
// ============================================================================

/// Proxy MAC address for ARP/ND responses
pub const PROXY_MAC_ADDR: [u8; 6] = [0x0e, 0x00, 0x00, 0x00, 0x00, 0x01];

/// Ethernet header length
pub const ETHER_HDR_LEN: usize = 14;

/// Ethernet address length
pub const ETHER_ADDR_LEN: usize = 6;

/// Ethertype for IPv4
pub const ETHERTYPE_IP: u16 = 0x0800;

/// Ethertype for IPv6
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

/// Ethertype for ARP
pub const ETHERTYPE_ARP: u16 = 0x0806;

/// Maximum packet length
pub const MAX_PKT_LEN: usize = 65535;

/// TUN maximum headroom for encapsulation
pub const TUN_MAX_HEADROOM: usize = 64;

/// GTP-U handled result sentinel (kept for source-level compatibility)
pub const GTP_HANDLED: i32 = 1;

// ============================================================================
// Ethernet Header — used by arp_nd.rs
// ============================================================================

/// Ethernet header structure
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct EtherHeader {
    /// Destination MAC address
    pub dst_addr: [u8; ETHER_ADDR_LEN],
    /// Source MAC address
    pub src_addr: [u8; ETHER_ADDR_LEN],
    /// Ethertype (network byte order)
    pub ether_type: u16,
}

impl EtherHeader {
    /// Get ethertype in host byte order
    #[inline]
    pub fn get_ether_type(&self) -> u16 {
        u16::from_be(self.ether_type)
    }
}

// ============================================================================
// GTP-U Message Types — shared with data_plane.rs
// ============================================================================

/// GTP-U message type constants (TS 29.281 §8.1)
pub mod gtpu_msg_type {
    pub const ECHO_REQUEST: u8 = 1;
    pub const ECHO_RESPONSE: u8 = 2;
    pub const ERROR_INDICATION: u8 = 26;
    pub const SUPPORTED_EXTENSION_HEADERS_NOTIFICATION: u8 = 31;
    pub const END_MARKER: u8 = 254;
    pub const GPDU: u8 = 255;
}

// ============================================================================
// GTP-U Header Descriptor + Parser — used by data_plane.rs
// ============================================================================

/// Parsed GTP-U header fields
#[derive(Debug, Clone, Default)]
pub struct GtpuHeaderDesc {
    /// Message type
    pub msg_type: u8,
    /// TEID
    pub teid: u32,
    /// Sequence number (present when S=1)
    pub seq_num: Option<u16>,
    /// The first extension header of a type that this UPF does not know and must (#2764).
    pub unknown_required: Option<u8>,
    /// The first one that it must know only where the GTP-U tunnel ends. In a G-PDU this is
    /// also the PDCP PDU Number: the source gNB of a handover sends it on an indirect
    /// forwarding tunnel (§5.2.2.2, and NOTE 1 of Figure 5.2.1-3 for the SGW in that role).
    pub unknown_required_at_end: Option<u8>,
    /// Total header length in bytes (including optional fields and extensions)
    pub header_len: usize,
}

/// The only extension header that this UPF reads (TS 29.281 §5.2.2.7).
const PDU_SESSION_CONTAINER: u8 = 0x85;

const PDCP_PDU_NUMBER: u8 = 0xC0;

/// Parse GTP-U header from packet data.
///
/// Handles the 8-byte mandatory header, the optional 4-byte seq/N-PDU/next-ext fields (when
/// any of the E/S/PN flags is set) and the extension headers (§5.2.1). A Length that is not
/// that of the packet, or an extension header that is empty or does not fit, is an error
/// (#2764): what is left of such a header is not the inner packet.
pub fn parse_gtpu_header(data: &[u8]) -> Result<GtpuHeaderDesc, GtpPathError> {
    if data.len() < 8 {
        return Err(GtpPathError::PacketTooShort);
    }

    let flags = data[0];
    let version = (flags >> 5) & 0x07;
    if version != 1 {
        return Err(GtpPathError::InvalidVersion(version));
    }
    if usize::from(u16::from_be_bytes([data[2], data[3]])) + 8 != data.len() {
        return Err(GtpPathError::WrongLength);
    }

    let mut header = GtpuHeaderDesc {
        msg_type: data[1],
        teid: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        header_len: 8,
        ..Default::default()
    };
    if flags & 0x07 == 0 {
        return Ok(header);
    }
    if data.len() < 12 {
        return Err(GtpPathError::PacketTooShort);
    }
    header.seq_num = Some(u16::from_be_bytes([data[8], data[9]]));
    // data[10] = N-PDU number; data[11] = next extension header type, meaningful with E only
    header.header_len = 12;
    let mut next = if flags & 0x04 != 0 { data[11] } else { 0 };
    while next != 0 {
        let at = header.header_len;
        let length = data.get(at).map_or(0, |units| usize::from(*units) * 4);
        if length == 0 || at + length > data.len() {
            return Err(GtpPathError::WrongLength);
        }
        // Bits 8 and 7 tell who must know the type (Figure 5.2.1-2).
        match next >> 6 {
            _ if next == PDU_SESSION_CONTAINER => {}
            0b11 if next != PDCP_PDU_NUMBER || header.msg_type != gtpu_msg_type::GPDU => {
                header.unknown_required = header.unknown_required.or(Some(next));
            }
            0b10 | 0b11 => {
                header.unknown_required_at_end = header.unknown_required_at_end.or(Some(next));
            }
            _ => {}
        }
        header.header_len = at + length;
        next = data[header.header_len - 1];
    }
    Ok(header)
}

/// The Supported Extension Headers Notification (§7.2.3). The Length of its one IE, the
/// Extension Header Type List, is one octet (Figure 8.5-1).
pub fn build_supported_extension_headers_notification() -> [u8; 15] {
    let mut message = [0; 15];
    // Version 1, PT and S (§5.1), the Length and the TEID 0.
    message[0] = 0x32;
    message[1] = gtpu_msg_type::SUPPORTED_EXTENSION_HEADERS_NOTIFICATION;
    message[3] = 7;
    message[12..].copy_from_slice(&[141, 1, PDU_SESSION_CONTAINER]);
    message
}

// ============================================================================
// Control-Plane Lifecycle Stubs — called from main.rs
// ============================================================================
//
// These stubs keep the main.rs call-chain intact while the live GTP-U I/O is
// owned by `data_plane::DataPlane`. They will be wired to real socket
// management if/when a control-plane GTP-U path separate from the data plane
// is needed.

use std::sync::OnceLock;
use std::sync::RwLock;

/// Minimal GTP path state (lifecycle only; no socket FDs at present)
pub struct GtpPath {
    initialized: bool,
    /// Optional raw socket FDs reserved for a future control-plane GTP-U path.
    gtpu_sock4: Option<i32>,
    gtpu_sock6: Option<i32>,
}

impl Default for GtpPath {
    fn default() -> Self {
        Self::new()
    }
}

impl GtpPath {
    pub fn new() -> Self {
        Self {
            initialized: false,
            gtpu_sock4: None,
            gtpu_sock6: None,
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }
}

static GTP_PATH: OnceLock<RwLock<GtpPath>> = OnceLock::new();

/// Get the global GTP path singleton
pub fn gtp_path() -> &'static RwLock<GtpPath> {
    GTP_PATH.get_or_init(|| RwLock::new(GtpPath::new()))
}

/// Initialise the GTP-U path (called once at startup from main.rs).
pub fn upf_gtp_init() -> Result<(), GtpPathError> {
    let mut path = gtp_path().write().map_err(|_| GtpPathError::LockError)?;
    if path.initialized {
        log::warn!("GTP path already initialized");
        return Ok(());
    }
    path.initialized = true;
    log::info!("GTP-U path initialized");
    Ok(())
}

/// Finalise the GTP-U path (called at shutdown from main.rs).
pub fn upf_gtp_final() -> Result<(), GtpPathError> {
    let mut path = gtp_path().write().map_err(|_| GtpPathError::LockError)?;
    if !path.initialized {
        log::warn!("GTP path not initialized");
        return Ok(());
    }
    path.initialized = false;
    log::info!("GTP-U path finalized");
    Ok(())
}

/// Open GTP-U sockets (control-plane stub; real I/O is in DataPlane::init).
pub fn upf_gtp_open() -> Result<(), GtpPathError> {
    let path = gtp_path().read().map_err(|_| GtpPathError::LockError)?;
    if !path.initialized {
        return Err(GtpPathError::NotInitialized);
    }
    // Live socket creation is handled by DataPlane::init() (data_plane.rs).
    log::info!("GTP-U path opened (live socket owned by DataPlane)");
    Ok(())
}

/// Close GTP-U sockets (control-plane stub).
pub fn upf_gtp_close() -> Result<(), GtpPathError> {
    let mut path = gtp_path().write().map_err(|_| GtpPathError::LockError)?;
    if let Some(fd) = path.gtpu_sock4.take() {
        if fd >= 0 {
            unsafe {
                libc::close(fd);
            }
        }
    }
    if let Some(fd) = path.gtpu_sock6.take() {
        if fd >= 0 {
            unsafe {
                libc::close(fd);
            }
        }
    }
    log::info!("GTP-U path closed");
    Ok(())
}

// ============================================================================
// Error Types
// ============================================================================

/// GTP path errors
#[derive(Debug, Clone)]
pub enum GtpPathError {
    NotInitialized,
    LockError,
    PacketTooShort,
    /// A length in the header that does not fit the packet (#2764).
    WrongLength,
    EmptyPacket,
    InvalidVersion(u8),
    InvalidMessageType(u8),
    InvalidIfname,
    SyscallError(String),
    NotSupported,
    IoError(String),
}

impl std::fmt::Display for GtpPathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GtpPathError::NotInitialized => write!(f, "GTP path not initialized"),
            GtpPathError::LockError => write!(f, "Failed to acquire lock"),
            GtpPathError::PacketTooShort => write!(f, "Packet too short"),
            GtpPathError::WrongLength => write!(f, "Length does not fit"),
            GtpPathError::EmptyPacket => write!(f, "Empty packet"),
            GtpPathError::InvalidVersion(v) => write!(f, "Invalid GTP version: {v}"),
            GtpPathError::InvalidMessageType(t) => write!(f, "Invalid message type: {t}"),
            GtpPathError::InvalidIfname => write!(f, "Invalid interface name"),
            GtpPathError::SyscallError(msg) => write!(f, "System call error: {msg}"),
            GtpPathError::NotSupported => write!(f, "Not supported on this platform"),
            GtpPathError::IoError(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for GtpPathError {}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_gtpu_header_basic() {
        let data = [
            0x30, // Version=1, PT=1, no optional flags
            0xFF, // Message type = G-PDU
            0x00, 0x00, // Length = 0
            0x12, 0x34, 0x56, 0x78, // TEID
        ];
        let result = parse_gtpu_header(&data).unwrap();
        assert_eq!(result.msg_type, gtpu_msg_type::GPDU);
        assert_eq!(result.teid, 0x12345678);
        assert_eq!(result.header_len, 8);
        assert!(result.seq_num.is_none());
    }

    #[test]
    fn test_parse_gtpu_header_with_seq() {
        let data = [
            0x32, // Version=1, PT=1, S=1
            0xFF, // G-PDU
            0x00, 0x04, // Length = 4
            0x12, 0x34, 0x56, 0x78, // TEID
            0xAB, 0xCD, // Sequence number
            0x00, // N-PDU
            0x00, // Next ext = none
        ];
        let result = parse_gtpu_header(&data).unwrap();
        assert_eq!(result.msg_type, gtpu_msg_type::GPDU);
        assert_eq!(result.teid, 0x12345678);
        assert_eq!(result.seq_num, Some(0xABCD));
        assert_eq!(result.header_len, 12);
    }

    #[test]
    fn test_parse_gtpu_header_invalid_version() {
        let data = [0x00, 0xFF, 0x00, 0x10, 0x12, 0x34, 0x56, 0x78];
        let result = parse_gtpu_header(&data);
        assert!(matches!(result, Err(GtpPathError::InvalidVersion(0))));
    }

    #[test]
    fn test_parse_gtpu_header_too_short() {
        let data = [0x30, 0xFF, 0x00, 0x10]; // only 4 bytes
        let result = parse_gtpu_header(&data);
        assert!(matches!(result, Err(GtpPathError::PacketTooShort)));
    }

    /// A G-PDU with these octets after the TEID.
    fn with_extensions(rest: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0x34, 0xFF, 0, rest.len() as u8, 0, 0, 0, 1];
        pkt.extend_from_slice(rest);
        pkt
    }

    /// #2764: what is asked of the receiver of an extension header by each of the four values
    /// of bits 8 and 7 of its type, alone and behind the PDU Session Container.
    #[test]
    fn unknown_extension_headers_are_told_apart_2764() {
        for (ext, everywhere, at_end) in [
            (0x04, None, None),
            (0x40, None, None),
            (0x84, None, Some(0x84)),
            (0xC0, None, Some(0xC0)),
            (0xC1, Some(0xC1), None),
            (0xC2, Some(0xC2), None),
            (0x85, None, None),
        ] {
            let alone = with_extensions(&[0, 0, 0, ext, 1, 0, 9, 0, 0x45]);
            let behind =
                with_extensions(&[0, 0, 0, 0x85, 1, 0, 9, ext, 2, 0, 0, 0, 0, 0, 0, 0, 0x45]);
            for (pkt, header_len) in [(alone, 16), (behind, 24)] {
                let h = parse_gtpu_header(&pkt).unwrap();
                assert_eq!(h.header_len, header_len, "{ext:#x}");
                let unknown = (h.unknown_required, h.unknown_required_at_end);
                assert_eq!(unknown, (everywhere, at_end), "{ext:#x}");
            }
        }
        // The PDCP PDU Number is an exception in a G-PDU only.
        let mut echo = with_extensions(&[0, 0, 0, 0xC0, 1, 0, 9, 0]);
        echo[1] = gtpu_msg_type::ECHO_REQUEST;
        let h = parse_gtpu_header(&echo).unwrap();
        assert_eq!(h.unknown_required, Some(0xC0));
        // Of two the first is named.
        let two = with_extensions(&[0, 0, 0, 0xC1, 1, 0, 0, 0xC2, 1, 0, 0, 0]);
        assert_eq!(
            parse_gtpu_header(&two).unwrap().unknown_required,
            Some(0xC1)
        );
        // Without the E flag the type is not one (§5.1).
        let mut no_e = with_extensions(&[0, 7, 0, 0xC1, 0x45]);
        no_e[0] = 0x32;
        let h = parse_gtpu_header(&no_e).unwrap();
        assert_eq!((h.unknown_required, h.header_len), (None, 12));
    }

    /// #2764: an extension header that is empty, cut or missing, and a Length that is not that
    /// of the packet.
    #[test]
    fn a_header_that_does_not_fit_is_refused_2764() {
        for (what, rest) in [
            ("empty", &[0, 0, 0, 0x85, 0, 0, 9, 0][..]),
            ("cut", &[0, 0, 0, 0x85, 2, 0, 9, 0]),
            ("missing", &[0, 0, 0, 0x85]),
            ("the second is missing", &[0, 0, 0, 0x85, 1, 0, 9, 0x40]),
            (
                "the second is empty",
                &[0, 0, 0, 0x85, 1, 0, 9, 0x40, 0, 0, 0, 0],
            ),
        ] {
            let result = parse_gtpu_header(&with_extensions(rest));
            assert!(matches!(result, Err(GtpPathError::WrongLength)), "{what}");
        }
        let good = with_extensions(&[0, 0, 0, 0x85, 1, 0, 9, 0, 0x45, 0]);
        assert_eq!(parse_gtpu_header(&good).unwrap().header_len, 16);
        for length in [0, 9, 11] {
            let mut wrong = good.clone();
            wrong[3] = length;
            let result = parse_gtpu_header(&wrong);
            assert!(matches!(result, Err(GtpPathError::WrongLength)), "{length}");
        }
        let cut = parse_gtpu_header(&with_extensions(&[0, 0, 0]));
        assert!(matches!(cut, Err(GtpPathError::PacketTooShort)));
    }

    #[test]
    fn test_gtp_path_init_final() {
        // Use a fresh static via the singleton — idempotent in test runs.
        let _ = upf_gtp_init();
        {
            let path = gtp_path().read().unwrap();
            assert!(path.is_initialized());
        }
        let _ = upf_gtp_final();
        {
            let path = gtp_path().read().unwrap();
            assert!(!path.is_initialized());
        }
    }

    #[test]
    fn test_ether_header_size() {
        assert_eq!(std::mem::size_of::<EtherHeader>(), ETHER_HDR_LEN);
    }

    #[test]
    fn test_constants() {
        assert_eq!(ETHER_HDR_LEN, 14);
        assert_eq!(ETHER_ADDR_LEN, 6);
        assert_eq!(ETHERTYPE_IP, 0x0800);
        assert_eq!(ETHERTYPE_IPV6, 0x86DD);
        assert_eq!(ETHERTYPE_ARP, 0x0806);
    }
}
