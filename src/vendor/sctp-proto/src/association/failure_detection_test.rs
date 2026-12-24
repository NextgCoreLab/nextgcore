//! nextgcore #2673: HEARTBEAT, the error counter and Association.Max.Retrans
//! (RFC 9260 §8.1, §8.3). Time is passed in, so nothing here waits.
use super::*;
use crate::packet::PartialDecode;
use crate::{DatagramEvent, Endpoint, EndpointConfig};

const INTERVAL_MS: u64 = 5_000;
const RTO_MS: u64 = 1_000;
const RTO_MAX_MS: u64 = 5_000;
const MAX_RETRANS: usize = 5;

/// Two associations that completed the four-way handshake at `now`. Only `a` watches its
/// peer: `b` has the crate's defaults, like a peer that knows nothing of this patch.
fn pair(now: Instant) -> (Association, Association) {
    let watching = TransportConfig::default()
        .with_heartbeat_interval_ms(Some(INTERVAL_MS))
        .with_max_association_retransmits(Some(MAX_RETRANS))
        .with_rto_initial_ms(RTO_MS)
        .with_rto_max_ms(RTO_MAX_MS);
    let addr = SocketAddr::from_str("192.0.2.1:5000").unwrap();
    let mut a = Association::new(None, Arc::new(watching), 1200, 0xA, addr, None, now);
    let mut server = Endpoint::new(
        Arc::new(EndpointConfig::new()),
        Some(Arc::new(ServerConfig::new())),
    );
    let mut b = None;
    while b.is_none() {
        for p in sent(&mut a, now) {
            if let Some((_, DatagramEvent::NewAssociation(new))) =
                server.handle(now, addr, None, None, p)
            {
                b = Some(new);
            }
        }
        while let Some(t) = server.poll_transmit() {
            if let Payload::RawEncode(packets) = t.payload {
                packets.iter().for_each(|p| deliver(&mut a, p, now));
            }
        }
    }
    let mut b = b.unwrap();
    exchange(&mut a, &mut b, now);
    assert_eq!(a.state(), AssociationState::Established);
    assert_eq!(b.state(), AssociationState::Established);
    while a.poll().is_some() {}
    while b.poll().is_some() {}
    (a, b)
}

/// Everything `from` has to send at `now`.
fn sent(from: &mut Association, now: Instant) -> Vec<Bytes> {
    let mut out = vec![];
    while let Some(t) = from.poll_transmit(now) {
        if let Payload::RawEncode(packets) = t.payload {
            out.extend(packets);
        }
    }
    out
}

fn deliver(to: &mut Association, packet: &Bytes, now: Instant) {
    to.handle_event(AssociationEvent(AssociationEventInner::Datagram(
        Transmit {
            now,
            remote: to.remote_addr,
            ecn: None,
            local_ip: None,
            payload: Payload::PartialDecode(PartialDecode::unmarshal(packet).unwrap()),
        },
    )));
}

fn exchange(a: &mut Association, b: &mut Association, now: Instant) {
    loop {
        let (to_b, to_a) = (sent(a, now), sent(b, now));
        if to_b.is_empty() && to_a.is_empty() {
            return;
        }
        to_b.iter().for_each(|p| deliver(b, p, now));
        to_a.iter().for_each(|p| deliver(a, p, now));
    }
}

/// Run `a`'s next timer; the time it ran at.
fn next_timer(a: &mut Association) -> Instant {
    let at = a.poll_timeout().expect("a timer runs");
    a.handle_timeout(at);
    at
}

fn count(packets: &[Bytes], chunk_type: u8) -> usize {
    packets.iter().filter(|p| p[12] == chunk_type).count()
}

fn lost(a: &mut Association) -> Vec<AssociationError> {
    std::iter::from_fn(|| a.poll())
        .filter_map(|e| match e {
            Event::AssociationLost { reason } => Some(reason),
            _ => None,
        })
        .collect()
}

#[test]
fn an_answered_heartbeat_keeps_an_idle_association() {
    let start = Instant::now();
    let (mut a, mut b) = pair(start);
    let mut last = start;
    for _ in 0..10 * MAX_RETRANS {
        let at = next_timer(&mut a);
        let waited = (at - last).as_millis() as u64;
        // HB.interval plus the RTO with +/- 50% jitter.
        assert!(
            (INTERVAL_MS + RTO_MS / 2..=INTERVAL_MS + RTO_MS * 3 / 2 + 1).contains(&waited),
            "{waited} ms"
        );
        last = at;
        let packets = sent(&mut a, at);
        assert_eq!(count(&packets, 4), 1, "one HEARTBEAT");
        packets.iter().for_each(|p| deliver(&mut b, p, at));
        let answers = sent(&mut b, at);
        assert_eq!(count(&answers, 5), 1, "one HEARTBEAT ACK");
        assert_eq!(packets[0][16..], answers[0][16..], "the same information");
        answers.iter().for_each(|p| deliver(&mut a, p, at));
        assert_eq!(a.error_count, 0);
    }
    assert_eq!(a.state(), AssociationState::Established);
    assert!(lost(&mut a).is_empty());
}

#[test]
fn a_silent_peer_of_an_idle_association_is_given_up_in_bounded_time() {
    let start = Instant::now();
    let (mut a, _b) = pair(start);
    let mut heartbeats = 0;
    let mut at = start;
    let mut two_unanswered = None;
    while !a.is_closed() {
        at = next_timer(&mut a);
        if a.num_unanswered() == 2 {
            two_unanswered.get_or_insert(at - start);
        }
        heartbeats += count(&sent(&mut a, at), 4);
        assert!(heartbeats <= MAX_RETRANS + 1, "never given up");
    }
    assert_eq!(heartbeats, MAX_RETRANS + 1);
    assert_eq!(lost(&mut a), [AssociationError::TimedOut]);
    // Seven waits of HB.interval, and RTOs of 1, 1, 2, 4, 5, 5 and 5 s, jittered by half.
    let took = (at - start).as_millis() as u64;
    assert!((46_500..=69_600).contains(&took), "{took} ms");
    assert!(a.poll_timeout().is_none(), "no timer is left");
    // Three waits and RTOs of 1, 1 and 2 s. From then on it can end for a new peer (#2674).
    let took = two_unanswered.unwrap().as_millis() as u64;
    assert!((17_000..=21_000).contains(&took), "{took} ms");
}

/// Single losses do not add up: the limit is on HEARTBEATs in a row without an answer.
#[test]
fn an_answered_heartbeat_clears_the_ones_lost_before_it() {
    let (mut a, mut b) = pair(Instant::now());
    for round in 0..4 * MAX_RETRANS {
        let at = next_timer(&mut a);
        let packets = sent(&mut a, at);
        assert_eq!(count(&packets, 4), 1, "one HEARTBEAT");
        if round % 2 == 1 {
            packets.iter().for_each(|p| deliver(&mut b, p, at));
            let answers = sent(&mut b, at);
            answers.iter().for_each(|p| deliver(&mut a, p, at));
            assert_eq!(a.error_count, 0);
        }
    }
    assert!(lost(&mut a).is_empty());
}

#[test]
fn only_the_answer_to_the_outstanding_heartbeat_counts() {
    let start = Instant::now();
    let (mut a, mut b) = pair(start);
    // The answer to the first HEARTBEAT, replayed after every later one.
    let at = next_timer(&mut a);
    sent(&mut a, at).iter().for_each(|p| deliver(&mut b, p, at));
    let old_answer = sent(&mut b, at);
    old_answer.iter().for_each(|p| deliver(&mut a, p, at));
    assert!(
        a.outstanding_heartbeat.is_none(),
        "the real answer is taken"
    );
    let mut rounds = 0;
    while !a.is_closed() {
        let at = next_timer(&mut a);
        let _ = sent(&mut a, at);
        old_answer.iter().for_each(|p| deliver(&mut a, p, at));
        rounds += 1;
        assert!(
            rounds <= MAX_RETRANS + 2,
            "a stray HEARTBEAT ACK keeps a dead peer"
        );
    }
    assert_eq!(lost(&mut a), [AssociationError::TimedOut]);
}

fn write(a: &mut Association, data: &'static [u8]) {
    let ppi = PayloadProtocolIdentifier::Other(60);
    if a.stream(0).is_err() {
        a.open_stream(0, ppi).unwrap();
    }
    let bytes = Bytes::from_static(data);
    a.stream(0).unwrap().write_sctp(&bytes, ppi).unwrap();
}

#[test]
fn a_silent_peer_with_data_outstanding_is_given_up_by_t3_rtx() {
    let start = Instant::now();
    let (mut a, _b) = pair(start);
    write(&mut a, b"downlink");
    let _ = sent(&mut a, start);
    let (mut at, mut heartbeats) = (start, 0);
    while !a.is_closed() {
        at = next_timer(&mut a);
        heartbeats += count(&sent(&mut a, at), 4);
        assert!(at - start < Duration::from_secs(60), "never given up");
    }
    assert_eq!(lost(&mut a), [AssociationError::TimedOut]);
    assert_eq!(heartbeats, 0, "the DATA probes the peer");
    // RTO 1 s, doubled to at most 5 s: 1 + 2 + 4 + 5 + 5 + 5.
    assert_eq!((at - start).as_secs(), 22);
}

#[test]
fn acknowledged_data_and_a_closed_window_reset_the_counter() {
    let start = Instant::now();
    let (mut a, mut b) = pair(start);
    let mut at = start;
    // More expiries in all than Association.Max.Retrans, never more than two in a row.
    for _ in 0..MAX_RETRANS {
        write(&mut a, b"downlink");
        let _ = sent(&mut a, at);
        for _ in 0..10 {
            if a.error_count < 2 {
                at = next_timer(&mut a);
            }
        }
        assert_eq!(a.error_count, 2, "each expiry counts");
        exchange(&mut a, &mut b, at);
        let ack = at + Duration::from_millis(ACK_INTERVAL + 1);
        b.handle_timeout(ack);
        exchange(&mut a, &mut b, ack);
        assert_eq!(a.error_count, 0, "a SACK that acknowledges data");
        at = ack;
    }
    a.error_count = MAX_RETRANS;
    let sack = ChunkSelectiveAck {
        cumulative_tsn_ack: a.cumulative_tsn_ack_point,
        ..Default::default()
    };
    a.handle_sack(&sack, at).unwrap();
    assert_eq!(a.error_count, 0, "a SACK that closes the window");
    assert!(lost(&mut a).is_empty());
}

#[test]
fn without_the_two_settings_nothing_is_sent_and_nobody_is_given_up() {
    let start = Instant::now();
    let (_a, mut b) = pair(start);
    assert!(
        b.poll_timeout().is_none(),
        "an idle association has no timer"
    );
    write(&mut b, b"uplink");
    let _ = sent(&mut b, start);
    for _ in 0..50 {
        let at = next_timer(&mut b);
        assert_eq!(count(&sent(&mut b, at), 4), 0);
    }
    assert_eq!(b.state(), AssociationState::Established);
}

/// RFC 9260 §3.3.10: an ERROR chunk is not fatal in and of itself.
#[test]
fn an_error_chunk_does_not_end_an_established_association() {
    let now = Instant::now();
    let (mut a, _b) = pair(now);
    let error = |code| ChunkError {
        error_causes: vec![crate::chunk::ErrorCause {
            code,
            raw: Bytes::new(),
        }],
    };
    let chunk: Box<dyn Chunk + Send + Sync> = Box::new(error(STALE_COOKIE_ERROR));
    let packet = a.create_packet(vec![]);
    a.handle_chunk(&packet, &chunk, now).unwrap();
    assert_eq!(a.state(), AssociationState::Established);
    // The handshake a "Stale Cookie" answers is over (§5.2.6).
    a.set_state(AssociationState::CookieEchoed);
    assert!(a.handle_chunk(&packet, &chunk, now).is_err());
}

fn drained(a: &mut Association) -> usize {
    std::iter::from_fn(|| a.poll_endpoint_event()).count()
}

/// Each way to end reports one `AssociationLost` with its reason and one `Drained`, and
/// nothing after it does so again.
#[test]
fn every_end_is_reported_once_and_released_once() {
    let now = Instant::now();
    let abort = |a: &Association, code| {
        let packet = a.create_packet(vec![]);
        let error_causes = vec![crate::chunk::ErrorCause {
            code,
            raw: Bytes::new(),
        }];
        let chunk: Box<dyn Chunk + Send + Sync> = Box::new(ChunkAbort { error_causes });
        Packet {
            common_header: CommonHeader {
                source_port: packet.common_header.destination_port,
                destination_port: packet.common_header.source_port,
                verification_tag: a.my_verification_tag,
            },
            chunks: vec![chunk],
        }
        .marshal()
        .unwrap()
    };
    for (code, reason) in [
        (USER_INITIATED_ABORT, AssociationError::ApplicationClosed),
        (
            crate::chunk::OUT_OF_RESOURCE,
            AssociationError::AssociationClosed,
        ),
    ] {
        let (mut a, _b) = pair(now);
        let packet = abort(&a, code);
        deliver(&mut a, &packet, now);
        deliver(&mut a, &packet, now);
        a.close().unwrap();
        assert!(a.is_closed());
        assert_eq!(lost(&mut a), [reason]);
        assert_eq!(drained(&mut a), 1);
    }

    // The peer's SHUTDOWN, seen from both sides.
    let (mut a, mut b) = pair(now);
    b.shutdown().unwrap();
    assert_eq!(drained(&mut b), 0, "not over before the peer answered");
    exchange(&mut a, &mut b, now);
    assert!(a.is_closed() && b.is_closed());
    assert_eq!(lost(&mut a), [AssociationError::ApplicationClosed]);
    assert_eq!(lost(&mut b), [AssociationError::LocallyClosed]);
    assert_eq!((drained(&mut a), drained(&mut b)), (1, 1));

    // `close` is the application's own doing: it is released, not reported.
    let (mut a, _b) = pair(now);
    a.close().unwrap();
    a.close().unwrap();
    assert!(lost(&mut a).is_empty());
    assert_eq!(drained(&mut a), 1);
}

/// RFC 9260 §9.2: a SHUTDOWN, or a SHUTDOWN ACK, that nobody answers is repeated at most
/// Association.Max.Retrans times.
#[test]
fn an_unanswered_shutdown_ends() {
    let now = Instant::now();
    for peer_first in [false, true] {
        let (mut a, mut b) = pair(now);
        if peer_first {
            b.shutdown().unwrap();
            sent(&mut b, now)
                .iter()
                .for_each(|p| deliver(&mut a, p, now));
        } else {
            a.shutdown().unwrap();
        }
        let chunk_type = if peer_first { 8 } else { 7 };
        let mut repeated = count(&sent(&mut a, now), chunk_type) - 1;
        while !a.is_closed() {
            let at = next_timer(&mut a);
            repeated += count(&sent(&mut a, at), chunk_type);
            assert!(repeated <= MAX_RETRANS, "repeated without an end");
        }
        assert_eq!(repeated, MAX_RETRANS);
        assert_eq!(lost(&mut a), [AssociationError::TimedOut]);
        assert_eq!(drained(&mut a), 1);
    }
}
