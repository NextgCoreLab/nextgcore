//! The server side of the handshake (#2674): nothing is kept for an INIT, the COOKIE ECHO
//! sets the association up, and a live association changes only for a peer that restarted.
use super::cookie::COOKIE_LIFE;
use super::*;
use crate::association::Event;
use crate::chunk::chunk_cookie_ack::ChunkCookieAck;
use crate::chunk::chunk_cookie_echo::ChunkCookieEcho;
use crate::chunk::chunk_payload_data::ChunkPayloadData;
use std::time::Duration;

const PORT: u16 = 38412;
const WINDOW: u32 = 70_000;
const TSN: u32 = 1000;

fn host(n: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, n], 9899))
}

fn server(limit: u32) -> Endpoint {
    let config = ServerConfig::new().with_concurrent_associations(limit);
    Endpoint::new(Arc::new(EndpointConfig::new()), Some(Arc::new(config)))
}

fn raw(tag: u32, chunks: Vec<Box<dyn Chunk + Send + Sync>>) -> Bytes {
    let common_header = CommonHeader {
        source_port: PORT,
        destination_port: PORT,
        verification_tag: tag,
    };
    let packet = Packet {
        common_header,
        chunks,
    };
    packet.marshal().unwrap()
}

fn init(tag: u32) -> Bytes {
    let mut init = ChunkInit {
        initiate_tag: tag,
        initial_tsn: TSN,
        num_outbound_streams: 3,
        num_inbound_streams: 5,
        advertised_receiver_window_credit: WINDOW,
        ..Default::default()
    };
    init.set_supported_extensions();
    raw(0, vec![Box::new(init)])
}

fn echo(cookie: &Bytes) -> Box<dyn Chunk + Send + Sync> {
    Box::new(ChunkCookieEcho {
        cookie: cookie.clone(),
    })
}

fn data(tsn: u32) -> Box<dyn Chunk + Send + Sync> {
    Box::new(ChunkPayloadData {
        tsn,
        stream_sequence_number: (tsn - TSN) as u16,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"NGAP"),
        ..Default::default()
    })
}

/// The one packet the endpoint has to send, if any.
fn sent(server: &mut Endpoint) -> Option<Packet> {
    let transmit = server.poll_transmit()?;
    assert!(server.poll_transmit().is_none(), "one answer at most");
    let Payload::RawEncode(raw) = transmit.payload else {
        panic!("not a packet to send");
    };
    assert_eq!(raw.len(), 1);
    Some(Packet::unmarshal(&raw[0]).unwrap())
}

fn chunk<T: 'static>(packet: &Packet) -> &T {
    assert_eq!(packet.chunks.len(), 1);
    packet.chunks[0].as_any().downcast_ref().unwrap()
}

/// INIT from a peer; the server's tag and the cookie from the INIT ACK.
fn ask(server: &mut Endpoint, now: Instant, from: SocketAddr, tag: u32) -> (u32, Bytes) {
    assert!(server.handle(now, from, None, None, init(tag)).is_none());
    let answer = sent(server).expect("an INIT ACK");
    assert_eq!(answer.common_header.verification_tag, tag);
    let ack: &ChunkInit = chunk(&answer);
    assert!(ack.is_ack);
    let cookie = ack
        .params
        .iter()
        .find_map(|p| p.as_any().downcast_ref::<ParamStateCookie>());
    (ack.initiate_tag, cookie.unwrap().cookie.clone())
}

fn accepted(
    server: &mut Endpoint,
    now: Instant,
    from: SocketAddr,
    packet: Bytes,
) -> Option<(AssociationHandle, Association)> {
    match server.handle(now, from, None, None, packet) {
        Some((ch, DatagramEvent::NewAssociation(a))) => Some((ch, a)),
        Some(_) => panic!("went to a live association"),
        None => None,
    }
}

fn connect(
    server: &mut Endpoint,
    now: Instant,
    from: SocketAddr,
    tag: u32,
) -> (AssociationHandle, Association, u32, Bytes) {
    let (local_tag, cookie) = ask(server, now, from, tag);
    let packet = raw(local_tag, vec![echo(&cookie)]);
    let (ch, mut a) = accepted(server, now, from, packet).expect("a new association");
    assert_eq!(cookie_acks(&mut a, now), 1);
    (ch, a, local_tag, cookie)
}

/// Hands a packet to a live association, as its owner does.
fn deliver(
    server: &mut Endpoint,
    now: Instant,
    from: SocketAddr,
    packet: Bytes,
    ch: AssociationHandle,
    a: &mut Association,
) {
    match server.handle(now, from, None, None, packet) {
        Some((to, DatagramEvent::AssociationEvent(event))) if to == ch => a.handle_event(event),
        _ => panic!("not handed to the live association"),
    }
}

fn cookie_acks(a: &mut Association, now: Instant) -> usize {
    let mut n = 0;
    while let Some(transmit) = a.poll_transmit(now) {
        let Payload::RawEncode(packets) = transmit.payload else {
            continue;
        };
        for raw in packets {
            let packet = Packet::unmarshal(&raw).unwrap();
            n += packet
                .chunks
                .iter()
                .filter(|c| c.as_any().is::<ChunkCookieAck>())
                .count();
        }
    }
    n
}

fn read(a: &mut Association) -> Option<Bytes> {
    let mut stream = a.stream(0).ok()?;
    let chunks = stream.read().ok()??;
    let mut buf = vec![0; chunks.len()];
    chunks.read(&mut buf).unwrap();
    Some(buf.into())
}

fn cause(packet: &Packet) -> ErrorCause {
    let causes = if let Some(abort) = packet.chunks[0].as_any().downcast_ref::<ChunkAbort>() {
        &abort.error_causes
    } else {
        &chunk::<ChunkError>(packet).error_causes
    };
    assert_eq!(causes.len(), 1);
    causes[0].clone()
}

#[test]
fn an_init_leaves_nothing_behind() {
    let now = Instant::now();
    let mut server = server(10);
    let mut tags = std::collections::HashSet::new();
    for n in 1..=5000 {
        let (tag, _) = ask(&mut server, now, host((n % 250) as u8), n);
        assert_ne!(tag, 0);
        tags.insert(tag);
    }
    assert!(tags.len() > 4990, "random tags");
    assert_eq!(server.associations.len(), 0);
    assert!(server.association_ids.is_empty());
    assert!(server.association_ids_init.is_empty());
    assert!(server.peers.is_empty());
    assert_eq!(server.num_refused(), 0);
}

#[test]
fn the_cookie_echo_sets_the_association_up_and_its_data_arrives() {
    let now = Instant::now();
    let mut server = server(10);
    let (tag, cookie) = ask(&mut server, now, host(1), 7);
    let packet = raw(tag, vec![echo(&cookie), data(TSN)]);
    let (ch, mut a) = accepted(&mut server, now, host(1), packet).unwrap();
    assert_eq!(a.replaces(), None);
    assert!(matches!(a.poll(), Some(Event::Connected)));
    assert_eq!(cookie_acks(&mut a, now), 1);
    assert_eq!(read(&mut a).unwrap(), &b"NGAP"[..]);
    deliver(
        &mut server,
        now,
        host(1),
        raw(tag, vec![data(TSN + 1)]),
        ch,
        &mut a,
    );
    assert_eq!(read(&mut a).unwrap(), &b"NGAP"[..]);
}

#[test]
fn a_retransmitted_cookie_echo_is_answered_and_changes_nothing() {
    let now = Instant::now();
    let mut server = server(10);
    let (ch, mut a, tag, cookie) = connect(&mut server, now, host(1), 7);
    while a.poll().is_some() {}
    // Also when the cookie is too old by now (section 5.2.4, step 3).
    for later in [Duration::ZERO, COOKIE_LIFE * 2] {
        let now = now + later;
        let packet = raw(tag, vec![echo(&cookie)]);
        deliver(&mut server, now, host(1), packet, ch, &mut a);
        assert_eq!(cookie_acks(&mut a, now), 1);
        assert!(a.poll().is_none(), "nothing to report");
        assert!(sent(&mut server).is_none());
    }
    // Under the same tag, but not the cookie of this association.
    let mut other = cookie.to_vec();
    other[0] ^= 1;
    let packet = raw(tag, vec![echo(&other.into())]);
    deliver(&mut server, now, host(1), packet, ch, &mut a);
    assert_eq!(cookie_acks(&mut a, now), 0);
    assert_eq!(server.associations.len(), 1);
}

#[test]
fn an_init_never_touches_a_live_association() {
    let now = Instant::now();
    let mut server = server(10);
    let (ch, mut a, tag, _) = connect(&mut server, now, host(1), 7);
    // From its own address, and with its local tag as the Initiate Tag from another one.
    for (from, initiate_tag) in [(host(1), 8), (host(1), tag), (host(2), tag)] {
        let (new_tag, _) = ask(&mut server, now, from, initiate_tag);
        assert_ne!(new_tag, tag);
    }
    assert_eq!(server.associations.len(), 1);
    let packet = raw(tag, vec![data(TSN)]);
    deliver(&mut server, now, host(1), packet, ch, &mut a);
    assert_eq!(read(&mut a).unwrap(), &b"NGAP"[..]);
}

#[test]
fn a_restarted_peer_replaces_its_association() {
    let now = Instant::now();
    let mut server = server(10);
    let (old, mut old_a, old_tag, _) = connect(&mut server, now, host(1), 7);
    let (new, new_a, new_tag, _) = connect(&mut server, now, host(1), 8);
    assert_ne!(new, old);
    assert_ne!(new_tag, old_tag);
    assert_eq!(new_a.replaces(), Some(old));
    // Another peer replaces nothing.
    let (_, other, ..) = connect(&mut server, now, host(2), 8);
    assert_eq!(other.replaces(), None);

    old_a.close().unwrap();
    let ended = old_a.poll_endpoint_event().unwrap();
    server.handle_event(old, ended);
    assert_eq!(server.associations.len(), 2);
    // The end of the old one did not make the server forget the new one.
    let (_, third, ..) = connect(&mut server, now, host(1), 9);
    assert_eq!(third.replaces(), Some(new));
}

#[test]
fn a_late_cookie_is_discarded() {
    let now = Instant::now();
    let mut server = server(10);
    // Two INITs before the association is up: the second cookie names no association.
    let (first_tag, first) = ask(&mut server, now, host(1), 7);
    let (late_tag, late) = ask(&mut server, now, host(1), 7);
    let up = raw(first_tag, vec![echo(&first)]);
    accepted(&mut server, now, host(1), up).unwrap();
    let packet = raw(late_tag, vec![echo(&late)]);
    assert!(accepted(&mut server, now, host(1), packet).is_none());
    assert!(sent(&mut server).is_none());
    assert_eq!(server.associations.len(), 1);
}

#[test]
fn a_cookie_counts_only_from_its_peer_with_its_tag() {
    let now = Instant::now();
    let mut server = server(10);
    let (tag, cookie) = ask(&mut server, now, host(1), 7);
    let mut forged = cookie.to_vec();
    forged[12] ^= 1;
    let mut from_port = raw(tag, vec![echo(&cookie)]).to_vec();
    from_port[1] ^= 1;
    from_port[8..12].fill(0);
    let sum = crate::util::generate_packet_checksum(&Bytes::from(from_port.clone()));
    from_port[8..12].copy_from_slice(&sum.to_le_bytes());
    for (what, from, packet) in [
        ("changed", host(1), raw(tag, vec![echo(&forged.into())])),
        ("empty", host(1), raw(tag, vec![echo(&Bytes::new())])),
        ("other host", host(2), raw(tag, vec![echo(&cookie)])),
        ("other tag", host(1), raw(tag ^ 1, vec![echo(&cookie)])),
        ("other port", host(1), from_port.into()),
    ] {
        assert!(accepted(&mut server, now, from, packet).is_none(), "{what}");
        assert!(sent(&mut server).is_none(), "{what}: no answer");
    }
    assert_eq!(server.associations.len(), 0);
    let packet = raw(tag, vec![echo(&cookie)]);
    assert!(accepted(&mut server, now, host(1), packet).is_some());
}

#[test]
fn a_stale_cookie_is_reported() {
    let now = Instant::now();
    let mut server = server(10);
    let (tag, cookie) = ask(&mut server, now, host(1), 7);
    let late = now + COOKIE_LIFE + Duration::from_millis(5);
    let packet = raw(tag, vec![echo(&cookie)]);
    assert!(accepted(&mut server, late, host(1), packet).is_none());
    let answer = sent(&mut server).expect("an ERROR");
    assert_eq!(answer.common_header.verification_tag, 7);
    assert_eq!(cause(&answer).code, STALE_COOKIE_ERROR);
    assert_eq!(cause(&answer).raw, &5000u32.to_be_bytes()[..]);
    assert_eq!(server.associations.len(), 0);
}

#[test]
fn above_the_limit_a_handshake_is_refused() {
    let now = Instant::now();
    let mut server = server(2);
    let (early_tag, early) = ask(&mut server, now, host(3), 9);
    let (first, mut first_a, ..) = connect(&mut server, now, host(1), 7);
    let (second, ..) = connect(&mut server, now, host(2), 7);

    // An INIT is still answered, and the COOKIE ECHO refused.
    ask(&mut server, now, host(3), 9);
    let early = raw(early_tag, vec![echo(&early)]);
    assert!(accepted(&mut server, now, host(3), early.clone()).is_none());
    let answer = sent(&mut server).expect("an ABORT");
    assert_eq!(answer.common_header.verification_tag, 9);
    assert_eq!(cause(&answer).code, OUT_OF_RESOURCE);
    assert_eq!(server.num_refused(), 1);
    assert_eq!(server.associations.len(), 2);

    // A restarted peer takes the place it had.
    let (_, again, ..) = connect(&mut server, now, host(1), 8);
    assert_eq!(again.replaces(), Some(first));
    first_a.close().unwrap();
    server.handle_event(first, first_a.poll_endpoint_event().unwrap());
    assert_eq!(server.associations.len(), 2);
    assert_eq!(server.num_refused(), 1);

    // The one the owner names ends for a new peer; one that is gone already does not count.
    server.set_yielding(Some(first));
    assert!(accepted(&mut server, now, host(3), early.clone()).is_none());
    assert!(sent(&mut server).is_some());
    server.set_yielding(Some(second));
    let (_, new) = accepted(&mut server, now, host(3), early).expect("takes its place");
    assert_eq!(new.replaces(), Some(second));
}
