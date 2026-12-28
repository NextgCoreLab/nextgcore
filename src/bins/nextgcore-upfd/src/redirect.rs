//! Traffic redirection to a URL (#3626, TS 29.244 §5.4.7, §8.2.20): the UPF itself answers the
//! HTTP requests of a UE with a redirect.
//!
//! It answers as the server that the UE asked, on TCP port 80, and keeps no connection: each
//! answer follows from the packet of the UE alone. The first sequence number is a keyed hash of
//! the addresses and ports, all others are the acknowledgement numbers of the UE. A request on a
//! connection that the UE has with the real server is answered in the same way.
//!
//! Every answer goes to the UE that sent the packet, on the tunnel of its session. Nothing of the
//! packet but its addresses, ports and numbers goes into it. A request with TLS cannot be
//! answered.

use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, LazyLock};

const HTTP_PORT: u16 = 80;
const TCP: u8 = 6;
const TCP_HEADER: usize = 20;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

/// With it an answer stays below 1280 octets, which every IPv6 link carries.
const MAX_URL: usize = 1000;

/// How many answers a session gets at once, and then in a second. A browser that opens six
/// connections needs 18.
pub(crate) const BURST: f64 = 60.0;
pub(crate) const PER_SECOND: f64 = 20.0;

/// The URL of a Redirect Information IE, or why this UP function cannot redirect to it.
pub(crate) fn url_of(ie: &[u8]) -> Result<Arc<str>, &'static str> {
    // Table 8.2.20-1.
    const URL: u8 = 2;
    let (kind, rest) = ie.split_first().ok_or("Redirect Information is empty")?;
    if kind & 0x0F != URL {
        return Err("Redirect Information without a URL");
    }
    let address = rest.split_first_chunk().and_then(|(len, rest)| {
        let len = usize::from(u16::from_be_bytes(*len));
        rest.get(..len)
    });
    let address = address.ok_or("Redirect Information shorter than its address")?;
    is_safe(address)
        .then(|| std::str::from_utf8(address).ok().map(Arc::from))
        .flatten()
        .ok_or("Redirect Information with a URL that is too long or not proper http or https")
}

/// Whether a URL can stand in a header line. RFC 3986 has no spaces, control characters or
/// characters beyond ASCII in it.
fn is_safe(url: &[u8]) -> bool {
    let after = |scheme: &str| {
        let (start, rest) = url.split_at_checked(scheme.len())?;
        start
            .eq_ignore_ascii_case(scheme.as_bytes())
            .then_some(rest)
    };
    let host = after("http://").or_else(|| after("https://"));
    host.and_then(|rest| rest.first())
        .is_some_and(|first| !b"/?#:".contains(first))
        && url.len() <= MAX_URL
        && url.iter().all(u8::is_ascii_graphic)
}

/// What the redirection does with a packet.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    /// This IP packet goes back to the UE.
    Answer(Vec<u8>),
    /// It belongs to a connection with the UPF, and needs no answer.
    Taken,
    /// Nothing that can be redirected.
    Other,
}

/// A TCP segment that came in one IP packet.
struct Segment<'a> {
    source: &'a [u8],
    destination: &'a [u8],
    tcp: &'a [u8],
    data: &'a [u8],
}

impl<'a> Segment<'a> {
    /// `None` for all but a whole segment with the right checksum.
    fn parse(packet: &'a [u8]) -> Option<Self> {
        let u16_at = |at: usize| Some(u16::from_be_bytes(*packet.get(at..)?.first_chunk()?));
        let (protocol, addresses, tcp) = match packet.first()? >> 4 {
            4 => {
                let header = usize::from(packet[0] & 0x0F) * 4;
                // Neither "more fragments" nor an offset.
                if header < 20 || u16_at(6)? & 0x3FFF != 0 {
                    return None;
                }
                let tcp = packet.get(header..usize::from(u16_at(2)?))?;
                (packet[9], packet.get(12..20)?, tcp)
            }
            6 => {
                let len = usize::from(u16_at(4)?);
                (
                    *packet.get(6)?,
                    packet.get(8..40)?,
                    packet.get(40..40 + len)?,
                )
            }
            _ => return None,
        };
        let (source, destination) = addresses.split_at(addresses.len() / 2);
        let header = usize::from(tcp.get(12)? >> 4) * 4;
        if protocol != TCP || header < TCP_HEADER || checksum(addresses, tcp) != 0 {
            return None;
        }
        Some(Self {
            source,
            destination,
            tcp,
            data: tcp.get(header..)?,
        })
    }

    fn u16_at(&self, at: usize) -> u16 {
        u16::from_be_bytes([self.tcp[at], self.tcp[at + 1]])
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32::from(self.u16_at(at)) << 16 | u32::from(self.u16_at(at + 2))
    }

    /// The packet back to the UE, with `data` after a header of whole words.
    fn answer(&self, flags: u8, seq: u32, options: &[u8], data: &[u8]) -> Vec<u8> {
        let of = |flag: u8| u32::from(self.tcp[13] & flag != 0);
        let taken = self.data.len() as u32 + of(FIN);
        // The data of a SYN is not taken: the UE sends it again.
        let taken = if of(SYN) == 1 { 1 } else { taken };
        let ack = self.u32_at(4).wrapping_add(taken);
        let words = ((TCP_HEADER + options.len()) / 4) as u8;
        let mut tcp = [&self.tcp[2..4], &self.tcp[..2]].concat();
        tcp.extend(seq.to_be_bytes());
        tcp.extend(ack.to_be_bytes());
        // The window, the checksum and the urgent pointer.
        tcp.extend([words << 4, flags | ACK, 0xFF, 0xFF, 0, 0, 0, 0]);
        tcp.extend(options);
        tcp.extend(data);
        let addresses = [self.destination, self.source].concat();
        let sum = checksum(&addresses, &tcp);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());

        let len = tcp.len() as u16;
        const HOP_LIMIT: u8 = 64;
        let mut packet = if self.source.len() == 4 {
            let mut header = vec![0x45, 0];
            header.extend((len + 20).to_be_bytes());
            // No identification, "don't fragment".
            header.extend([0, 0, 0x40, 0, HOP_LIMIT, TCP, 0, 0]);
            header.extend(&addresses);
            let sum = crate::data_plane::ipv4_header_checksum(&header);
            header[10..12].copy_from_slice(&sum.to_be_bytes());
            header
        } else {
            let mut header = vec![0x60, 0, 0, 0];
            header.extend(len.to_be_bytes());
            header.extend([TCP, HOP_LIMIT]);
            header.extend(&addresses);
            header
        };
        packet.extend(tcp);
        packet
    }

    /// Our first sequence number of the connection (RFC 6528).
    fn first_number(&self) -> u32 {
        static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        KEY.hash_one((self.source, self.destination, &self.tcp[..4])) as u32
    }
}

/// The TCP checksum of a segment between `addresses` (RFC 9293 §3.1, RFC 8200 §8.1): 0 for one
/// that holds its own.
fn checksum(addresses: &[u8], tcp: &[u8]) -> u16 {
    let words = |bytes: &[u8]| -> u64 {
        let word = |w: &[u8]| u64::from(w[0]) << 8 | w.get(1).map_or(0, |b| u64::from(*b));
        bytes.chunks(2).map(word).sum()
    };
    let mut sum = words(addresses) + u64::from(TCP) + tcp.len() as u64 + words(tcp);
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Whether a request begins here (RFC 9110 §9.3, RFC 5789).
fn is_request(data: &[u8]) -> bool {
    const METHODS: [&str; 9] = [
        "GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "CONNECT ", "OPTIONS ", "TRACE ", "PATCH ",
    ];
    METHODS.iter().any(|m| data.starts_with(m.as_bytes()))
}

/// What becomes of `packet`, an IP packet of a UE that is redirected to `url`.
pub(crate) fn reply(packet: &[u8], url: &str) -> Reply {
    let Some(segment) = Segment::parse(packet).filter(|s| s.u16_at(2) == HTTP_PORT) else {
        return Reply::Other;
    };
    let flags = segment.tcp[13] & (SYN | ACK | FIN | RST);
    // Where the UE expects our next octet.
    let next = segment.u32_at(8);
    let answer = if flags == SYN {
        // The largest segment that the UE is to send.
        let options = [&[2, 4][..], &1220u16.to_be_bytes()].concat();
        segment.answer(SYN, segment.first_number(), &options, &[])
    } else if flags & (SYN | RST | ACK) != ACK {
        return Reply::Taken;
    } else if is_request(segment.data) {
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: {url}\r\nCache-Control: no-store\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        segment.answer(PSH | FIN, next, &[], response.as_bytes())
    } else if flags & FIN != 0 {
        // Our own FIN is there already, or this is the first; the UE takes both.
        segment.answer(FIN, next, &[], &[])
    } else if segment.data.is_empty() {
        return Reply::Taken;
    } else {
        // The rest of a long request, or no HTTP. It is not acknowledged: what came before it
        // may be lost, and then the UE has to send that again. The FIN of the UE ends it.
        return Reply::Other;
    };
    Reply::Answer(answer)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const PORTAL: &str = "http://portal.example/top-up?id=1";

    /// The value of a Redirect Information IE.
    pub(crate) fn information(kind: u8, address: &[u8]) -> Vec<u8> {
        let len = address.len() as u16;
        [&[kind][..], &len.to_be_bytes(), address].concat()
    }

    /// An IP packet with a TCP segment from port 40000 of `from` to `port` of `to`.
    pub(crate) fn segment(
        (from, to): (&[u8], &[u8]),
        port: u16,
        flags: u8,
        (seq, ack): (u32, u32),
        data: &[u8],
    ) -> Vec<u8> {
        let mut tcp = [40000u16.to_be_bytes(), port.to_be_bytes()].concat();
        tcp.extend([seq.to_be_bytes(), ack.to_be_bytes()].concat());
        tcp.extend([0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]);
        tcp.extend(data);
        let sum = checksum(&[from, to].concat(), &tcp);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        let len = tcp.len() as u16;
        let mut packet = match from.len() {
            4 => {
                let mut h = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, TCP, 0, 0];
                h[2..4].copy_from_slice(&(len + 20).to_be_bytes());
                h.extend([from, to].concat());
                let sum = crate::data_plane::ipv4_header_checksum(&h);
                h[10..12].copy_from_slice(&sum.to_be_bytes());
                h
            }
            _ => {
                let mut h = vec![0x60, 0, 0, 0, 0, 0, TCP, 64];
                h[4..6].copy_from_slice(&len.to_be_bytes());
                h.extend([from, to].concat());
                h
            }
        };
        packet.extend(tcp);
        packet
    }

    /// What an answer says: its flags, both numbers and its data.
    pub(crate) fn read(answer: &[u8]) -> (u8, u32, u32, String) {
        let s = Segment::parse(answer).expect("a proper segment");
        let data = String::from_utf8(s.data.to_vec()).unwrap();
        (s.tcp[13], s.u32_at(4), s.u32_at(8), data)
    }

    fn answered(packet: &[u8]) -> Vec<u8> {
        match reply(packet, PORTAL) {
            Reply::Answer(answer) => answer,
            other => panic!("{other:?}"),
        }
    }

    const UE: [u8; 4] = [10, 45, 0, 2];
    const SERVER: [u8; 4] = [198, 51, 100, 1];
    const UE6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0x45, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    const SERVER6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    /// The first packet of a Linux host for `http://198.51.100.1/`.
    #[test]
    fn a_connection_of_a_real_host_is_taken_3626() {
        let syn: [u8; 60] = [
            0x45, 0x00, 0x00, 0x3c, 0x4b, 0x46, 0x40, 0x00, 0x40, 0x06, 0xbb, 0x12, 0x0a, 0x2d,
            0x00, 0x02, 0xc6, 0x33, 0x64, 0x01, 0xcc, 0x66, 0x00, 0x50, 0xcd, 0x12, 0x7f, 0x25,
            0x00, 0x00, 0x00, 0x00, 0xa0, 0x02, 0xfa, 0xf0, 0xc8, 0x6c, 0x00, 0x00, 0x02, 0x04,
            0x05, 0xb4, 0x04, 0x02, 0x08, 0x0a, 0x79, 0x99, 0xbd, 0xb3, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x03, 0x03, 0x0a,
        ];
        let answer = answered(&syn);
        assert!(crate::data_plane::ipv4_header_checksum_valid(&answer));
        assert_eq!(answer.len(), 44);
        assert_eq!(answer[2..4], [0, 44]);
        assert_eq!(answer[12..20], [SERVER, UE].concat());
        assert_eq!(answer[20..24], [0x00, 0x50, 0xcc, 0x66]);
        let (flags, _, ack, _) = read(&answer);
        assert_eq!((flags, ack), (SYN | ACK, 0xcd12_7f26));
        assert_eq!(answer[40..], [2, 4, 0x04, 0xc4], "the largest segment");
        // The UE did not get it and asks again; another connection has another number.
        assert_eq!(answered(&syn), answer);
        let other = segment((&UE, &SERVER), 80, SYN, (0xcd12_7f25, 0), b"");
        assert_ne!(read(&answered(&other)).1, read(&answer).1);
    }

    /// A whole connection, IPv4 and IPv6, with numbers that wrap around.
    #[test]
    fn a_request_is_answered_with_the_url_3626() {
        let connections: [(&[u8], &[u8]); 2] = [(&UE, &SERVER), (&UE6, &SERVER6)];
        for ends in connections {
            let get = b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n";
            let start = u32::MAX - 5;
            // The data of a SYN is not taken.
            let answer = answered(&segment(ends, 80, SYN, (start, 0), b"GET / "));
            let (flags, first, ack, data) = read(&answer);
            assert_eq!((flags, ack, data.as_str()), (SYN | ACK, start + 1, ""));
            let (seq, ack) = (start + 1, first.wrapping_add(1));
            let bare = segment(ends, 80, ACK, (seq, ack), b"");
            assert_eq!(reply(&bare, PORTAL), Reply::Taken);

            let answer = answered(&segment(ends, 80, ACK | PSH, (seq, ack), get));
            assert!(answer.len() < 1280);
            let addresses = [ends.1, ends.0].concat();
            let at = answer.windows(addresses.len()).position(|w| w == addresses);
            assert_eq!(at, Some(if ends.0.len() == 4 { 12 } else { 8 }));
            let (flags, own, taken, data) = read(&answer);
            let end = seq.wrapping_add(get.len() as u32);
            assert_eq!((flags, own, taken), (ACK | PSH | FIN, ack, end));
            assert_eq!(
                data,
                "HTTP/1.1 302 Found\r\nLocation: http://portal.example/top-up?id=1\r\n\
                 Cache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );

            // The UE ends it, here with the last octets of a long request.
            let after = ack.wrapping_add(data.len() as u32 + 1);
            let answer = answered(&segment(ends, 80, ACK | FIN, (end, after), b"xy"));
            let (flags, own, taken, data) = read(&answer);
            assert_eq!((flags, own, data.as_str()), (ACK | FIN, after, ""));
            assert_eq!(taken, end.wrapping_add(3));
            // A request and the end in one.
            let answer = answered(&segment(ends, 80, ACK | FIN, (end, after), b"HEAD / "));
            assert_eq!(read(&answer).2, end.wrapping_add(8));
        }
    }

    #[test]
    fn what_is_no_http_request_is_not_answered_3626() {
        let ends = (&UE[..], &SERVER[..]);
        let of = |port, flags, data: &[u8]| segment(ends, port, flags, (7, 9), data);
        let get = of(80, ACK, b"GET / HTTP/1.1\r\n\r\n");
        answered(&get);
        for (flags, data) in [
            (RST, &b""[..]),
            (RST | ACK, b""),
            (RST | ACK, b"GET / "),
            (SYN | ACK, b""),
            (SYN | FIN, b""),
            (SYN | RST, b""),
            (0, b"GET / "),
            (FIN, b""),
            (ACK, b""),
        ] {
            let taken = reply(&of(80, flags, data), PORTAL);
            assert_eq!(taken, Reply::Taken, "{flags:#x} {data:?}");
        }
        let changed = |packet: &[u8], at: usize, to: u8| {
            let mut packet = packet.to_vec();
            packet[at] = to;
            packet
        };
        let get6 = segment((&UE6, &SERVER6), 80, ACK, (7, 9), b"GET / ");
        answered(&get6);
        let mut checksum_off = get.clone();
        *checksum_off.last_mut().unwrap() ^= 1;
        for (what, packet) in [
            ("TLS", of(443, SYN, b"")),
            ("another port", of(8080, ACK, b"GET / ")),
            ("the rest of a request", of(80, ACK, b"Cookie: GET / ")),
            ("a method that is none", of(80, ACK, b"get / ")),
            ("UDP", changed(&get, 9, 17)),
            ("the first fragment", changed(&get, 6, 0x20)),
            ("a later fragment", changed(&get, 7, 1)),
            ("a header length of 16", changed(&get, 0, 0x44)),
            ("longer than it is", changed(&get, 3, 0xFF)),
            ("shorter than its header", changed(&get, 3, 19)),
            ("an IPv6 extension header", changed(&get6, 6, 0)),
            ("another IP version", changed(&get, 0, 0x55)),
            ("a wrong checksum", checksum_off),
        ] {
            assert_eq!(reply(&packet, PORTAL), Reply::Other, "{what}");
        }
        // Cut off anywhere, or with any octet changed: no panic.
        for packet in [&get, &get6] {
            for at in 0..packet.len() {
                assert_eq!(reply(&packet[..at], PORTAL), Reply::Other, "{at}");
                for to in [0, 0x0F, 0xF0, 0xFF] {
                    let _ = reply(&changed(packet, at, to), PORTAL);
                }
            }
        }
        // The same with an IPv4 header of 16 octets, so that the segment begins with the address.
        let mut short = of(80, ACK, b"GET / ");
        short.drain(16..20);
        (short[0], short[3]) = (0x44, short[3] - 4);
        short.splice(16..20, [198, 51, 0, 80]);
        short[32..34].fill(0);
        let sum = checksum(&short[12..20], &short[16..]);
        short[32..34].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(reply(&short, PORTAL), Reply::Other);
        // A TCP header longer than the segment, with the checksum of it.
        let mut long = of(80, ACK, b"");
        long[32] = 0xF0;
        long[36..38].fill(0);
        let sum = checksum(&long[12..20], &long[20..]);
        long[36..38].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(reply(&long, PORTAL), Reply::Other);
    }

    #[test]
    fn only_a_safe_url_is_taken_3626() {
        let longest = format!("http://a/{}", "b".repeat(MAX_URL - 9));
        for url in [
            PORTAL,
            "HTTPS://10.0.0.1:8443",
            "http://[2001:db8::1]/",
            &longest,
        ] {
            let ie = information(2, url.as_bytes());
            assert_eq!(url_of(&ie).as_deref(), Ok(url));
            // What an extension of the IE or its spare bits hold is not ours to read.
            let more = [&[0xF2][..], &ie[1..], &[0, 0, 1]].concat();
            assert_eq!(url_of(&more).as_deref(), Ok(url));
        }
        let ends = (&UE6[..], &SERVER6[..]);
        let get = segment(ends, 80, ACK, (1, 1), b"GET / ");
        let Reply::Answer(answer) = reply(&get, &longest) else {
            panic!("the longest URL");
        };
        assert!(answer.len() <= 1280, "{}", answer.len());

        let too_long = format!("{longest}b");
        for url in [
            "",
            "http://",
            "http:///path",
            "http://?q",
            "http://#f",
            "http://:80/",
            "ftp://a/",
            "javascript:alert(1)",
            "portal.example",
            "sip:a@b",
            " http://a/",
            "http://a/ b",
            "http://a/\tb",
            "http://a/\r\nSet-Cookie: a=b",
            "http://a/\nb",
            "http://a/\0",
            "http://a/\u{7f}",
            "http://\u{fc}.example/",
            &too_long,
        ] {
            assert!(url_of(&information(2, url.as_bytes())).is_err(), "{url:?}");
        }
        assert!(url_of(&information(2, b"http://a/\xff")).is_err());
        for kind in [0, 1, 3, 4, 5, 6, 7, 8, 15] {
            assert!(url_of(&information(kind, b"http://a/")).is_err(), "{kind}");
        }
        for ie in [&[][..], &[2], &[2, 0], &[2, 0, 9, b'h']] {
            assert!(url_of(ie).is_err(), "{ie:?}");
        }
    }
}
