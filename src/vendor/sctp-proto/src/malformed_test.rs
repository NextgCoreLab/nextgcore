//! nextgcore patch: packets whose chunks and parameters are shorter or longer than their
//! fields, or hold unexpected values. Each is an error or is handled.
use crate::association::Association;
use crate::packet::{Packet, PartialDecode};
use crate::queue::received_tsns::FARTHEST;
use crate::shared::{AssociationEvent, AssociationEventInner};
use crate::util::generate_packet_checksum;
use crate::{
    ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Payload, ServerConfig, Transmit,
    TransportConfig,
};
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

/// One valid chunk of each type an endpoint can receive.
const CHUNKS: &[(&str, &[u8])] = &[
    (
        "DATA",
        &[0, 3, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 60, 1, 2, 3, 4],
    ),
    (
        "INIT with a supported-extensions and a state-cookie parameter",
        &[
            1, 0, 0, 34, 0, 0, 0, 9, 0, 1, 0, 0, 0, 2, 0, 2, 0, 0, 0, 1, 0x80, 0x08, 0, 6, 192,
            130, 0, 0, 0, 7, 0, 6, 1, 2, 0, 0,
        ],
    ),
    (
        "INIT ACK with a state-cookie parameter",
        &[
            2, 0, 0, 28, 0, 0, 0, 9, 0, 1, 0, 0, 0, 2, 0, 2, 0, 0, 0, 1, 0, 7, 0, 8, 1, 2, 3, 4,
        ],
    ),
    (
        "SACK with a gap block and a duplicate TSN",
        &[
            3, 0, 0, 24, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 2, 0, 3, 0, 0, 0, 1,
        ],
    ),
    ("HEARTBEAT", &[4, 0, 0, 12, 0, 1, 0, 8, 1, 2, 3, 4]),
    ("HEARTBEAT ACK", &[5, 0, 0, 12, 0, 1, 0, 8, 1, 2, 3, 4]),
    (
        "ABORT with a cause",
        &[6, 0, 0, 12, 0, 13, 0, 8, 1, 2, 3, 4],
    ),
    ("SHUTDOWN", &[7, 0, 0, 8, 0, 0, 0, 1]),
    ("SHUTDOWN ACK", &[8, 0, 0, 4]),
    (
        "ERROR with two causes",
        &[9, 0, 0, 16, 0, 1, 0, 8, 0, 1, 0, 0, 0, 9, 0, 4],
    ),
    ("COOKIE ECHO", &[10, 0, 0, 8, 1, 2, 3, 4]),
    ("COOKIE ACK", &[11, 0, 0, 4]),
    ("SHUTDOWN COMPLETE", &[14, 0, 0, 4]),
    (
        "RE-CONFIG with an outgoing reset request",
        &[
            130, 0, 0, 22, 0, 13, 0, 18, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 1, 0, 0,
        ],
    ),
    (
        "RE-CONFIG with a response",
        &[130, 0, 0, 16, 0, 16, 0, 12, 0, 0, 0, 1, 0, 0, 0, 1],
    ),
    (
        "RE-CONFIG with two parameters",
        &[
            130, 0, 0, 34, 0, 16, 0, 12, 0, 0, 0, 1, 0, 0, 0, 1, 0, 13, 0, 18, 0, 0, 0, 1, 0, 0, 0,
            2, 0, 0, 0, 3, 0, 1, 0, 0,
        ],
    ),
    (
        "INIT with a random, a chunk-list and a requested-HMAC parameter",
        &[
            1, 0, 0, 44, 0, 0, 0, 9, 0, 1, 0, 0, 0, 2, 0, 2, 0, 0, 0, 1, 0x80, 0x02, 0, 7, 1, 2, 3,
            0, 0x80, 0x03, 0, 5, 192, 0, 0, 0, 0x80, 0x04, 0, 8, 0, 1, 0, 3,
        ],
    ),
    (
        "INIT with a forward-TSN-supported, a heartbeat-info and an unknown parameter",
        &[
            1, 0, 0, 40, 0, 0, 0, 9, 0, 1, 0, 0, 0, 2, 0, 2, 0, 0, 0, 1, 0xC0, 0, 0, 4, 0, 1, 0, 8,
            1, 2, 3, 4, 0xC0, 0x7F, 0, 8, 1, 2, 3, 4,
        ],
    ),
    (
        "FORWARD TSN with a stream",
        &[192, 0, 0, 12, 0, 0, 0, 1, 0, 0, 0, 1],
    ),
];

/// `chunk` cut short, followed by zeros or by another chunk, under each length it can
/// claim, and with each byte changed.
fn altered(chunk: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![chunk.to_vec()];
    out.extend((0..chunk.len()).map(|n| chunk[..n].to_vec()));
    for tail in [&[][..], &[0; 24][..], &[11, 0, 0, 4][..]] {
        for len in 0..chunk.len() + 32 {
            let mut c = [chunk, tail].concat();
            c[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            out.push(c.clone());
            // Cut to what it claims, so that nothing follows the short chunk.
            c.truncate(len.max(4));
            out.push(c);
        }
        for at in 0..chunk.len() {
            for value in [0, 1, 3, 4, 5, 0x7F, 0x80, 0xFF] {
                let mut c = [chunk, tail].concat();
                c[at] = value;
                out.push(c);
            }
        }
    }
    out
}

pub(crate) fn packet(tag: u32, chunk: &[u8]) -> Bytes {
    let mut p = vec![0x13, 0x88, 0x13, 0x88];
    p.extend_from_slice(&tag.to_be_bytes());
    p.extend_from_slice(&[0; 4]);
    p.extend_from_slice(chunk);
    let sum = generate_packet_checksum(&Bytes::from(p.clone()));
    p[8..12].copy_from_slice(&sum.to_le_bytes());
    Bytes::from(p)
}

pub(crate) fn drain(a: &mut Association, now: Instant) -> Vec<Bytes> {
    let mut out = vec![];
    while let Some(t) = a.poll_transmit(now) {
        if let Payload::RawEncode(packets) = t.payload {
            out.extend(packets);
        }
    }
    out
}

/// The client's and the server's association after the handshake.
pub(crate) fn connected(now: Instant) -> [Association; 2] {
    connected_with(now, TransportConfig::default())
}

pub(crate) fn connected_with(now: Instant, config: TransportConfig) -> [Association; 2] {
    let transport = Arc::new(config);
    let addr: SocketAddr = "192.0.2.1:5000".parse().unwrap();
    let mut client_ep = Endpoint::new(Arc::new(EndpointConfig::new()), None);
    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::new()),
        Some(Arc::new(ServerConfig {
            transport: transport.clone(),
            ..Default::default()
        })),
    );
    let (_, mut client) = client_ep.connect(ClientConfig { transport }, addr).unwrap();
    let mut server: Option<Association> = None;
    for _ in 0..4 {
        for p in drain(&mut client, now) {
            match server_ep.handle(now, addr, None, None, p) {
                Some((_, DatagramEvent::NewAssociation(a))) => server = Some(a),
                Some((_, DatagramEvent::AssociationEvent(e))) => {
                    server.as_mut().unwrap().handle_event(e)
                }
                None => {}
            }
        }
        let mut to_client: Vec<Bytes> = vec![];
        while let Some(t) = server_ep.poll_transmit() {
            if let Payload::RawEncode(packets) = t.payload {
                to_client.extend(packets);
            }
        }
        to_client.extend(server.iter_mut().flat_map(|s| drain(s, now)));
        for p in to_client {
            if let Some((_, DatagramEvent::AssociationEvent(e))) =
                client_ep.handle(now, addr, None, None, p)
            {
                client.handle_event(e);
            }
        }
    }
    let server = server.expect("the server's association");
    assert!(!client.is_handshaking() && !server.is_handshaking());
    [client, server]
}

#[test]
fn altered_chunks_at_the_parsers_and_an_endpoint() {
    let now = Instant::now();
    let from: SocketAddr = "192.0.2.1:5000".parse().unwrap();
    for (name, chunk) in CHUNKS {
        let valid = packet(0, chunk);
        assert_eq!(chunk.len() % 4, 0, "{name}");
        PartialDecode::unmarshal(&valid)
            .and_then(PartialDecode::finish)
            .unwrap_or_else(|e| panic!("{name} is valid: {e}"));
        Packet::unmarshal(&valid).unwrap_or_else(|e| panic!("{name} is valid: {e}"));
        for server in [None, Some(Arc::new(ServerConfig::new()))] {
            for c in altered(chunk) {
                let p = packet(0, &c);
                // What parses can also be written to a log.
                let _ = Packet::unmarshal(&p).map(|p| p.to_string());
                let _ = PartialDecode::unmarshal(&p).and_then(PartialDecode::finish);
                let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::new()), server.clone());
                let _ = endpoint.handle(now, from, None, None, p);
            }
        }
    }
}

/// `chunks` as one packet to the association `a`, with what its owner does after it.
pub(crate) fn deliver(a: &mut Association, now: Instant, chunks: &[u8]) -> Vec<Bytes> {
    let sent = packet(a.my_tag(), chunks);
    receive(a, now, &sent);
    while a.poll().is_some() {}
    drain(a, now)
}

pub(crate) fn receive(a: &mut Association, now: Instant, packet: &Bytes) {
    let Ok(decoded) = PartialDecode::unmarshal(packet) else {
        return;
    };
    a.handle_event(AssociationEvent(AssociationEventInner::Datagram(
        Transmit {
            now,
            remote: a.remote_addr(),
            ecn: None,
            local_ip: None,
            payload: Payload::PartialDecode(decoded),
        },
    )));
}

/// Reads what is complete on the streams the peer opened.
pub(crate) fn read(a: &mut Association) {
    let mut ids = vec![0, 1, 2];
    while let Some(s) = a.accept_stream() {
        ids.push(s.stream_identifier());
    }
    for id in ids {
        let Ok(mut s) = a.stream(id) else { continue };
        while let Ok(Some(chunks)) = s.read() {
            let mut buf = vec![0; chunks.len()];
            chunks.read(&mut buf).unwrap();
        }
    }
}

#[test]
fn altered_chunks_at_an_association() {
    let now = Instant::now();
    for (_, chunk) in CHUNKS {
        for c in altered(chunk) {
            for mut a in connected(now) {
                deliver(&mut a, now, &c);
                read(&mut a);
                if let Some(at) = a.poll_timeout() {
                    a.handle_timeout(at);
                }
            }
        }
    }
}

/// xorshift64*: the same sequence in every run.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
    }

    pub(crate) fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }

    /// A serial number near `from`, half the number space away, or anywhere.
    fn serial(&mut self, from: u32) -> u32 {
        match self.below(12) {
            0 => from.wrapping_add((1 << 31) - 1),
            1 => from.wrapping_add(1 << 31),
            2 => self.next(),
            _ => from.wrapping_add(self.below(8)).wrapping_sub(1),
        }
    }
}

pub(crate) fn data(tsn: u32, stream: u16, ssn: u16, flags: u8, user_data: &[u8]) -> Vec<u8> {
    let mut c = vec![0, flags];
    c.extend_from_slice(&(16 + user_data.len() as u16).to_be_bytes());
    c.extend_from_slice(&tsn.to_be_bytes());
    c.extend_from_slice(&stream.to_be_bytes());
    c.extend_from_slice(&ssn.to_be_bytes());
    c.extend_from_slice(&60u32.to_be_bytes());
    c.extend_from_slice(user_data);
    c.resize(c.len().next_multiple_of(4), 0);
    c
}

pub(crate) fn forward_tsn(new_cumulative_tsn: u32, streams: &[(u16, u16)]) -> Vec<u8> {
    let mut c = vec![192, 0];
    c.extend_from_slice(&(8 + 4 * streams.len() as u16).to_be_bytes());
    c.extend_from_slice(&new_cumulative_tsn.to_be_bytes());
    for (id, ssn) in streams {
        c.extend_from_slice(&id.to_be_bytes());
        c.extend_from_slice(&ssn.to_be_bytes());
    }
    c
}

/// A chunk whose fields are plausible to `a`, so that it gets past the first checks.
fn random_chunk(rng: &mut Rng, a: &Association) -> Vec<u8> {
    let (received, acknowledged) = a.tsns();
    match rng.below(100) {
        0..=41 => {
            let tsn = rng.serial(received);
            let ssn = rng.serial(0) as u16;
            let (stream, flags) = (rng.below(3) as u16, rng.below(16) as u8);
            // One without user data ends the association.
            let len = if rng.below(200) == 0 {
                0
            } else {
                1 + rng.below(9) as usize
            };
            data(tsn, stream, ssn, flags, &[7; 9][..len])
        }
        42..=66 => {
            // Most name chunks in flight only: any other one ends the association.
            let wild = rng.below(40) == 0;
            let in_flight = a.in_flight();
            let ahead = rng.below(in_flight + 1);
            let left = if wild { 4 } else { in_flight - ahead };
            let blocks = if left > 1 { rng.below(4) as u16 } else { 0 };
            let mut c = vec![3, 0];
            c.extend_from_slice(&(16 + 4 * blocks).to_be_bytes());
            let ack = if wild {
                rng.serial(acknowledged)
            } else {
                acknowledged.wrapping_add(ahead)
            };
            c.extend_from_slice(&ack.to_be_bytes());
            let window = [0, 1, 1500, u32::MAX][rng.below(4) as usize];
            c.extend_from_slice(&window.to_be_bytes());
            c.extend_from_slice(&blocks.to_be_bytes());
            c.extend_from_slice(&[0, 0]);
            for _ in 0..blocks {
                let start = 1 + rng.below(left);
                let end = if wild {
                    rng.next()
                } else {
                    start + rng.below(left + 1 - start)
                };
                c.extend_from_slice(&(start as u16).to_be_bytes());
                c.extend_from_slice(&(end as u16).to_be_bytes());
            }
            c
        }
        67..=79 => {
            let new = rng.serial(received);
            let ssn = rng.serial(0) as u16;
            forward_tsn(new, &[(rng.below(3) as u16, ssn), (9, 9)])
        }
        80..=91 => {
            let mut c = vec![130, 0, 0, 24, 0, 13, 0, 20];
            c.extend_from_slice(&rng.serial(a.next_reset_request()).to_be_bytes());
            c.extend_from_slice(&rng.below(5).to_be_bytes());
            c.extend_from_slice(&rng.serial(received).to_be_bytes());
            c.extend_from_slice(&(rng.below(3) as u16).to_be_bytes());
            c.extend_from_slice(&(rng.below(3) as u16).to_be_bytes());
            c
        }
        // A HEARTBEAT or a HEARTBEAT ACK.
        92..=98 => vec![4 + rng.below(2) as u8, 0, 0, 8, 0, 1, 0, 4],
        _ => {
            let mut c = CHUNKS[rng.below(CHUNKS.len() as u32) as usize].1.to_vec();
            for _ in 0..rng.below(4) {
                let at = rng.below(c.len() as u32) as usize;
                c[at] = rng.next() as u8;
            }
            c
        }
    }
}

/// Sequences of random packets, of up to four chunks each, to associations that send and
/// read data in between. In half of them the TSNs of both sides wrap around.
#[test]
fn random_sequences_at_an_association() {
    let mut rng = Rng(0x9260);
    let (mut packets, mut longest) = (0, 0);
    for round in 0..600 {
        let mut now = Instant::now();
        for mut a in connected(now) {
            if round % 2 == 0 {
                a.set_tsns(u32::MAX - 3, u32::MAX - 5);
            }
            let mut length = 0;
            while length < 200 && !a.is_closed() {
                if rng.below(3) == 0 {
                    let id = rng.below(3) as u16;
                    if a.stream(id).is_err() {
                        let _ = a.open_stream(id, 60.into());
                    }
                    if let Ok(mut s) = a.stream(id) {
                        let _ = s.write(&[5; 3000][..1 + rng.below(3000) as usize]);
                    }
                }
                let mut chunks = vec![];
                for _ in 0..1 + rng.below(4) {
                    chunks.extend(random_chunk(&mut rng, &a));
                    chunks.resize(chunks.len().next_multiple_of(4), 0);
                }
                deliver(&mut a, now, &chunks);
                if rng.below(4) == 0 {
                    read(&mut a);
                }
                assert_eq!(a.held(), a.counted());
                if rng.below(8) == 0 {
                    if let Some(at) = a.poll_timeout() {
                        now = now.max(at);
                        a.handle_timeout(now);
                        let _ = drain(&mut a, now);
                    }
                }
                length += 1;
            }
            packets += length;
            longest = longest.max(length);
        }
    }
    // The associations live long enough for the sequences to mean something.
    assert!(packets > 20_000 && longest == 200, "{packets} {longest}");
}

/// Stream sequence numbers and TSNs half the number space apart have no order between
/// them (RFC 1982 section 3.2). Sorting them must not depend on one.
#[test]
fn numbers_half_the_space_apart_are_queued() {
    let now = Instant::now();
    let mut rng = Rng(0x1982);
    for by_tsn in [false, true] {
        for _ in 0..200 {
            let [_, mut a] = connected(now);
            let first = a.tsns().0.wrapping_add(1);
            deliver(&mut a, now, &data(first, 0, 0, 2, &[1]));
            for i in 1..80 {
                let far = match rng.below(4) {
                    0 => 1 << 31,
                    1 => rng.below(64) + 1,
                    // The farthest that a gap block can report.
                    _ if by_tsn => rng.below(FARTHEST) + 1,
                    _ => rng.below(1 << 31) + 1,
                };
                let c = if by_tsn {
                    data(first.wrapping_add(far), 0, 0, 0, &[1])
                } else {
                    data(first.wrapping_add(i), 0, (far >> 16) as u16, 2, &[1])
                };
                deliver(&mut a, now, &c);
            }
            let taken = a.received() as u32 + a.tsns().0.wrapping_sub(first) + 1;
            assert!(taken > 40 && !a.is_closed(), "{by_tsn} {taken}");
        }
    }
}

/// A FORWARD TSN moves the cumulative TSN as far as a serial number can go, at once, and
/// what was received beyond the old one goes with it.
#[test]
fn a_forward_tsn_over_half_the_space_is_handled_at_once() {
    let now = Instant::now();
    let [_, mut a] = connected(now);
    let last = a.tsns().0;
    deliver(&mut a, now, &data(last.wrapping_add(5), 0, 0, 3, &[1]));
    let far = last.wrapping_add((1 << 31) - 1);
    // Too far to be reported in a gap block, so not kept.
    deliver(
        &mut a,
        now,
        &data(last.wrapping_add(1 << 31), 0, 1, 3, &[1]),
    );
    let started = Instant::now();
    deliver(&mut a, now, &forward_tsn(far, &[]));
    let took = started.elapsed();
    assert_eq!((a.tsns().0, a.received()), (far, 0));
    assert!(took.as_millis() < 500, "{took:?}");
}

/// A FORWARD TSN moves the next expected stream sequence number past complete messages that
/// were not read yet. After a few of them the numbers in the queue go around the whole
/// number space.
#[test]
fn messages_from_around_the_number_space_are_queued() {
    let now = Instant::now();
    let mut rng = Rng(0x3758);
    for _ in 0..300 {
        let [_, mut a] = connected(now);
        let mut next = 0u16;
        for i in 0..200 {
            let tsn = a.tsns().0.wrapping_add(1);
            if i % 10 == 9 {
                next = next.wrapping_add(rng.below(32_000) as u16);
                let to = next.wrapping_sub(1);
                deliver(&mut a, now, &forward_tsn(tsn, &[(0, to)]));
            } else {
                let ssn = next.wrapping_add(1 + rng.below(32_000) as u16);
                deliver(&mut a, now, &data(tsn, 0, ssn, 3, &[1]));
            }
        }
        assert!(!a.is_closed());
        read(&mut a);
    }
}
