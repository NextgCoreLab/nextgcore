//! nextgcore patch: what an association stores of the data it receives has a limit, and a
//! peer that keeps to the protocol loses nothing by it.
use crate::association::{Association, AssociationError, Event};
use crate::malformed_test::{connected, connected_with, data, deliver, drain, forward_tsn};
use crate::malformed_test::{packet, read, receive, Rng};
use crate::queue::reassembly_queue::{Held, CHUNK_COST};
use crate::queue::received_tsns::{ReceivedTsns, FARTHEST};
use crate::{
    ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Payload, ServerConfig, StreamEvent,
    Transmit, TransportConfig,
};
use bytes::Bytes;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Counts what a thread has allocated and not freed.
struct Counting;

thread_local! {
    static ALLOCATED: Cell<isize> = const { Cell::new(0) };
}

fn count(bytes: isize) {
    let _ = ALLOCATED.try_with(|a| a.set(a.get() + bytes));
}

// SAFETY: hands everything to the system's allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        System.dealloc(at, layout)
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

const BUFFER: u32 = 32 * 1024;
const LIMIT: usize = 2 * BUFFER as usize;
/// Data flags: the end and the beginning of a message, and unordered.
const E: u8 = 1;
const B: u8 = 2;
const U: u8 = 4;

fn small(now: Instant) -> [Association; 2] {
    connected_with(
        now,
        TransportConfig::default().with_max_receive_buffer_size(BUFFER),
    )
}

fn check(a: &Association, limit: usize) {
    assert_eq!(a.held(), a.counted());
    assert!(a.held().cost() <= limit, "{:?}", a.held());
}

/// The chunks of a packet: their types, flags and values.
fn chunks(packet: &Bytes) -> Vec<(u8, u8, Bytes)> {
    let (mut found, mut at) = (vec![], 12);
    while at + 4 <= packet.len() {
        let len = usize::from(u16::from_be_bytes([packet[at + 2], packet[at + 3]]));
        found.push((packet[at], packet[at + 1], packet.slice(at + 4..at + len)));
        at += len.next_multiple_of(4);
    }
    found
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(b[at..at + 2].try_into().unwrap())
}

/// Cumulative TSN, window and gap blocks.
type Sack = (u32, u32, Vec<(u16, u16)>);

/// The last SACK in `packets`.
fn sack(packets: &[Bytes]) -> Option<Sack> {
    let all: Vec<_> = packets.iter().flat_map(chunks).collect();
    let (_, _, v) = all.iter().rfind(|c| c.0 == 3)?;
    let blocks = (0..usize::from(u16_at(v, 8)))
        .map(|i| (u16_at(v, 12 + 4 * i), u16_at(v, 14 + 4 * i)))
        .collect();
    Some((u32_at(v, 0), u32_at(v, 4), blocks))
}

fn lost(a: &mut Association) -> Vec<AssociationError> {
    let mut reasons = vec![];
    while let Some(event) = a.poll() {
        if let Event::AssociationLost { reason } = event {
            reasons.push(reason);
        }
    }
    reasons
}

/// The gaps make every way of storing a chunk come up: messages of one chunk and of many,
/// ordered and unordered, complete and not, a few and as many as there is room for.
#[test]
fn a_stored_chunk_costs_no_more_than_counted() {
    let now = Instant::now();
    let mut most = 0;
    for flags in [B | E, B, E, 0, U | B | E, U | B, U | E, U] {
        for (len, one_message) in [(1, false), (1, true), (100, false), (1000, true)] {
            let [_, mut a] = connected(now);
            let first = a.tsns().0.wrapping_add(2);
            // The stream and the bits for the TSNs are there once.
            deliver(&mut a, now, &data(first, 0, 1, B, &[1]));
            let (allocated, held) = (ALLOCATED.get(), a.held());
            for i in 1..1000 {
                let ssn = if one_message { 1 } else { 1 + i as u16 };
                let c = data(first.wrapping_add(2 * i), 0, ssn, flags, &[7; 1000][..len]);
                // As the owner hands packets in: in a buffer of their own.
                deliver(&mut a, now, &c);
                drop(c);
                check(&a, usize::MAX);
                let chunks = a.held().chunks - held.chunks;
                if chunks == 0 {
                    continue;
                }
                let took = (ALLOCATED.get() - allocated) as usize;
                let counted = a.held().cost() - held.cost();
                // The first vectors of the stream.
                assert!(
                    took <= counted + 512,
                    "{flags} {len} {one_message} {chunks}: {took} {counted}"
                );
                if chunks >= 64 {
                    most = most.max((took - (a.held().bytes - held.bytes)) / chunks);
                }
            }
        }
    }
    println!("at most {most} bytes for a chunk besides its user data");
    // The rest is for what the allocator rounds up. More would be room for nothing.
    assert!((CHUNK_COST * 2 / 3..CHUNK_COST).contains(&most), "{most}");
}

/// The lowest TSN is missing: nothing can be read, and what comes after it is kept up to the
/// limit. The missing chunk and all others are taken as soon as they come.
#[test]
fn what_waits_for_a_missing_chunk_is_limited() {
    let now = Instant::now();
    let [_, mut a] = small(now);
    let first = a.tsns().0.wrapping_add(1);
    let mut closed = 0;
    for i in 1..5000u32 {
        let c = data(first.wrapping_add(i), 0, i as u16, B | E, &[1; 20]);
        let (cumulative, window, _) = sack(&deliver(&mut a, now, &c)).unwrap();
        assert_eq!(cumulative, first.wrapping_sub(1));
        check(&a, LIMIT / 4 * 3);
        closed += u32::from(window == 0);
    }
    assert!(closed > 4000, "{closed}");
    let waiting = a.received() as u32;
    assert!(waiting > 100, "{waiting}");
    deliver(&mut a, now, &data(first, 0, 0, B | E, &[1; 20]));
    assert_eq!(a.tsns().0, first.wrapping_add(waiting));
    read(&mut a);
    assert_eq!(a.held(), Held::default());
    // The window is what fits in chunks like these.
    let window = LIMIT / 4 * 3 / (20 + CHUNK_COST) * 20;
    assert_eq!(sack(&drain(&mut a, now)).unwrap().1, window as u32);
}

/// The last quarter is for chunks before the highest TSN. When it is used up too, the highest
/// ones make room, and are not reported any more.
#[test]
fn lower_tsns_take_the_place_of_higher_ones() {
    let now = Instant::now();
    let [_, mut a] = small(now);
    let first = a.tsns().0.wrapping_add(1);
    let mut chunk = |i: u32| {
        let c = data(first.wrapping_add(i), 0, i as u16, B | E, &[1; 20]);
        let answer = deliver(&mut a, now, &c);
        check(&a, LIMIT);
        (sack(&answer).unwrap(), a.held().cost(), a.received() as u32)
    };
    // Every fourth one, as far as the window goes.
    let (_, _, high) = (1..200).map(|i| chunk(4 * i)).last().unwrap();
    let top = 4 * high;
    let mut stored = 0;
    for i in (1..top).filter(|i| i % 4 != 0) {
        let ((_, _, blocks), cost, n) = chunk(i);
        let reported = |b: &(u16, u16)| u32::from(b.0) <= i + 1 && i < u32::from(b.1);
        if !blocks.iter().any(reported) {
            // There is no higher one left to make room.
            assert_eq!((blocks, n), (vec![(2, i as u16)], i - 1));
            assert!(cost > LIMIT - 400, "{cost}");
            stored = i - 1;
            break;
        }
    }
    assert!(stored > high, "{stored} {high}");
    // The next one in sequence always gets its place.
    deliver(&mut a, now, &data(first, 0, 0, B | E, &[1; 20]));
    check(&a, LIMIT);
    let last = a.tsns().0.wrapping_sub(first);
    assert_eq!((a.received(), last), (0, stored - 1));
}

/// A message longer than all there is room for never becomes complete. The peer is told, and
/// the owner, once.
#[test]
fn a_message_that_does_not_fit_ends_the_association() {
    let now = Instant::now();
    for flags in [0, U] {
        let [_, mut a] = small(now);
        let first = a.tsns().0.wrapping_add(1);
        let mut end = None;
        for i in 0..5000u32 {
            let begins = if i == 0 { B } else { 0 };
            let c = data(first.wrapping_add(i), 0, 0, flags | begins, &[1; 20]);
            let c = packet(a.my_tag(), &c);
            receive(&mut a, now, &c);
            check(&a, LIMIT);
            if a.is_closed() {
                end = Some(i);
                break;
            }
            let _ = drain(&mut a, now);
        }
        assert!(end.unwrap() > 100, "{end:?}");
        assert_eq!(lost(&mut a), [AssociationError::OutOfRoom]);
        let sent: Vec<_> = drain(&mut a, now).iter().flat_map(chunks).collect();
        assert_eq!(sent.len(), 1);
        // An ABORT, "Out of Resource".
        assert_eq!((sent[0].0, &sent[0].2[..]), (6, &[0, 4, 0, 4][..]));
        assert_eq!(a.held(), Held::default());
        assert!(a.poll_endpoint_event().is_some() && a.poll_endpoint_event().is_none());
        assert!(lost(&mut a).is_empty() && drain(&mut a, now).is_empty());
    }
}

/// Complete messages that nobody reads close the window and end nothing. Reading opens it, and
/// the peer is told.
#[test]
fn unread_messages_close_the_window() {
    let now = Instant::now();
    for (len, reads) in [(20, 100), (1000, 30)] {
        let [_, mut a] = small(now);
        let first = a.tsns().0.wrapping_add(1);
        for i in 0..5000u32 {
            let next = a.tsns().0.wrapping_add(1);
            let ssn = next.wrapping_sub(first) as u16;
            let answer = deliver(&mut a, now, &data(next, 0, ssn, B | E, &[1; 1000][..len]));
            check(&a, LIMIT / 4 * 3);
            if i > 200 {
                assert_eq!(sack(&answer).unwrap(), (next.wrapping_sub(1), 0, vec![]));
            }
        }
        let mut read_one = || {
            let mut s = a.stream(0).unwrap();
            assert_eq!(s.read().unwrap().unwrap().len(), len);
            sack(&drain(&mut a, now))
        };
        // One small message is not worth an update.
        let updates: Vec<_> = (0..reads).filter_map(|_| read_one()).collect();
        assert_eq!(updates.len(), 1, "{len}: {updates:?}");
        assert!(updates[0].1 > 1000, "{len}: {updates:?}");
    }
}

#[test]
fn data_without_user_data_ends_the_association() {
    let now = Instant::now();
    let [_, mut a] = small(now);
    let tsn = a.tsns().0.wrapping_add(1);
    let empty = packet(a.my_tag(), &data(tsn, 0, 0, B | E, &[]));
    receive(&mut a, now, &empty);
    assert_eq!(lost(&mut a), [AssociationError::TransportError]);
    let sent: Vec<_> = drain(&mut a, now).iter().flat_map(chunks).collect();
    let mut cause = vec![0, 9, 0, 8];
    cause.extend_from_slice(&tsn.to_be_bytes());
    assert_eq!((sent.len(), sent[0].0, &sent[0].2[..]), (1, 6, &cause[..]));
}

/// RFC 9260 section 6.5: acknowledged, reported once for a packet, not kept.
#[test]
fn data_on_a_stream_that_was_not_negotiated_is_refused() {
    let now = Instant::now();
    let config = TransportConfig::default().with_max_num_inbound_streams(2);
    let [_, mut a] = connected_with(now, config);
    let first = a.tsns().0.wrapping_add(1);
    let mut three = vec![];
    for (i, stream) in [2, 7, 1].into_iter().enumerate() {
        three.extend(data(
            first.wrapping_add(i as u32),
            stream,
            0,
            B | E,
            &[1; 4],
        ));
    }
    let sent = deliver(&mut a, now, &three);
    let errors: Vec<_> = (sent.iter().flat_map(chunks))
        .filter(|c| c.0 == 9)
        .map(|c| c.2.to_vec())
        .collect();
    assert_eq!(errors, [[0, 1, 0, 8, 0, 2, 0, 0]]);
    assert_eq!(a.tsns().0, first.wrapping_add(2));
    assert_eq!((a.held().chunks, a.held().bytes), (1, 4));
    assert!(a.stream(2).is_err() && a.stream(7).is_err() && a.stream(1).is_ok());
}

/// Fragments of unordered messages that the peer gave up go with its FORWARD TSN.
#[test]
fn abandoned_fragments_are_dropped() {
    let now = Instant::now();
    for flags in [0, U] {
        let [_, mut a] = small(now);
        for i in 0..3000 {
            let tsn = a.tsns().0.wrapping_add(1);
            deliver(&mut a, now, &data(tsn, 0, i, flags | B, &[1; 20]));
            assert_eq!(a.held().chunks, 1);
            deliver(&mut a, now, &forward_tsn(tsn.wrapping_add(1), &[(0, i)]));
            assert_eq!(a.held(), Held::default(), "{flags} {i}");
        }
        assert!(!a.is_closed());
    }
}

/// A message that waited for an abandoned one is announced, or nobody would read it.
#[test]
fn a_message_behind_an_abandoned_one_is_announced() {
    let now = Instant::now();
    let [_, mut a] = small(now);
    let first = a.tsns().0.wrapping_add(1);
    let mut events = |chunk: &[u8]| {
        let p = packet(a.my_tag(), chunk);
        receive(&mut a, now, &p);
        std::iter::from_fn(|| a.poll())
            .filter(|e| matches!(e, Event::Stream(StreamEvent::Readable { id: 0 })))
            .count()
    };
    assert_eq!(events(&data(first.wrapping_add(1), 0, 1, B | E, &[1])), 0);
    assert_eq!(events(&forward_tsn(first, &[(0, 0)])), 1);
}

/// RFC 6525 section 5.2: the numbers follow each other, one request waits at most, and the
/// same request again has the same answer and resets nothing again.
#[test]
fn reset_requests_are_taken_one_at_a_time() {
    let now = Instant::now();
    let [_, mut a] = connected(now);
    let first = a.next_reset_request();
    let last = a.tsns().0;
    let mut request = |number: u32, tsn: u32| {
        let mut c = vec![130, 0, 0, 22, 0, 13, 0, 18];
        for v in [first.wrapping_add(number), 0, last.wrapping_add(tsn)] {
            c.extend_from_slice(&v.to_be_bytes());
        }
        c.extend_from_slice(&[0, 5, 0, 0]);
        let sent = deliver(&mut a, now, &c);
        let results: Vec<_> = (sent.iter().flat_map(chunks))
            .filter(|c| c.0 == 130 && u16_at(&c.2, 0) == 16)
            .map(|c| (u32_at(&c.2, 4).wrapping_sub(first), u32_at(&c.2, 8)))
            .collect();
        assert_eq!(results.len(), 1);
        results[0]
    };
    const PERFORMED: u32 = 1;
    const ALREADY_IN_PROGRESS: u32 = 4;
    const BAD_NUMBER: u32 = 5;
    const IN_PROGRESS: u32 = 6;
    assert_eq!(request(1, 0), (1, BAD_NUMBER));
    assert_eq!(request(0, 0), (0, PERFORMED));
    assert_eq!(request(0, 0), (0, PERFORMED));
    assert_eq!(request(1, 1), (1, IN_PROGRESS));
    assert_eq!(request(1, 1), (1, IN_PROGRESS));
    for number in 2..100 {
        let result = if number == 2 {
            ALREADY_IN_PROGRESS
        } else {
            BAD_NUMBER
        };
        assert_eq!(request(number, 1), (number, result));
    }
    // The data it waits for.
    let sent = deliver(&mut a, now, &data(last.wrapping_add(1), 5, 0, B | E, &[1]));
    let answers = sent.iter().flat_map(chunks).filter(|c| c.0 == 130).count();
    assert_eq!(answers, 1);
    assert!(a.stream(5).is_err());
    let mut request = |number: u32| {
        let mut c = vec![130, 0, 0, 22, 0, 13, 0, 18];
        for v in [first.wrapping_add(number), 0, last] {
            c.extend_from_slice(&v.to_be_bytes());
        }
        c.extend_from_slice(&[0, 6, 0, 0]);
        let sent = deliver(&mut a, now, &c);
        let all: Vec<_> = sent.iter().flat_map(chunks).collect();
        u32_at(&all.iter().find(|c| c.0 == 130).unwrap().2, 8)
    };
    assert_eq!(request(1), PERFORMED);
    assert_eq!(request(2), PERFORMED);
}

/// This side has one request outstanding too, also when it resets stream by stream.
#[test]
fn streams_are_reset_with_one_request_at_a_time() {
    let mut now = Instant::now();
    let [mut a, mut b] = connected(now);
    for id in 0..20 {
        a.open_stream(id, 60.into()).unwrap().write(&[1]).unwrap();
        let _ = a.stream(id).unwrap().stop();
        // Packets of `a` gather on the way.
        if id % 3 == 0 {
            now += Duration::from_millis(1);
        }
        for p in drain(&mut a, now) {
            receive(&mut b, now, &p);
        }
    }
    for _ in 0..50 {
        for p in drain(&mut b, now) {
            receive(&mut a, now, &p);
        }
        for p in drain(&mut a, now) {
            receive(&mut b, now, &p);
        }
        let next = [&mut a, &mut b]
            .into_iter()
            .filter_map(|x| x.poll_timeout());
        let Some(at) = next.min() else { break };
        now = now.max(at);
        a.handle_timeout(now);
        b.handle_timeout(now);
    }
    assert!((0..20).all(|id| b.stream(id).is_err()));
    assert!(!a.is_closed() && !b.is_closed());
}

/// Against a set of numbers: the cumulative TSN moves on by data and by jumps, over the end of
/// the number space, and TSNs are taken back.
#[test]
fn received_tsns_are_reported() {
    let mut rng = Rng(0x6b6);
    for start in [0u32, u32::MAX - 40_000, 77] {
        let mut set = ReceivedTsns::default();
        let mut model = BTreeSet::new();
        let mut last = 0u64;
        let tsn = |at: u64| start.wrapping_add(at as u32);
        for step in 0..60_000u32 {
            let near = if rng.below(2) == 0 { 90 } else { FARTHEST + 9 };
            let at = last + u64::from(rng.below(near));
            let new = at > last && at - last <= u64::from(FARTHEST) && !model.contains(&at);
            assert_eq!(set.is_new(tsn(at), tsn(last)), new);
            assert_eq!(set.insert(tsn(at), tsn(last)), new);
            if new {
                model.insert(at);
            }
            if rng.below(9) == 0 {
                let highest = model.pop_last();
                assert_eq!(set.highest(), highest.map(tsn));
                if let Some(at) = highest {
                    set.take_back(tsn(at), tsn(last));
                }
            }
            if rng.below(400) == 0 {
                let to = last + 1 + u64::from(rng.below(near));
                set.forget_through(tsn(to), tsn(last));
                model = model.split_off(&(to + 1));
                last = to;
            }
            while set.take_next(tsn(last)) {
                last += 1;
                assert!(model.remove(&last));
            }
            assert!(!model.contains(&(last + 1)));
            assert_eq!(set.len(), model.len());
            assert_eq!(set.highest(), model.last().map(|at| tsn(*at)));
            if step % 64 == 0 {
                let mut blocks: Vec<(u16, u16)> = vec![];
                for at in &model {
                    let at = (at - last) as u16;
                    match blocks.last_mut() {
                        Some(b) if b.1 + 1 == at => b.1 = at,
                        _ => blocks.push((at, at)),
                    }
                }
                let reported = |most| -> Vec<_> {
                    let blocks = set.gap_ack_blocks(tsn(last), most);
                    blocks.iter().map(|b| (b.start, b.end)).collect()
                };
                assert_eq!(reported(usize::MAX), blocks);
                blocks.truncate(5);
                assert_eq!(reported(5), blocks);
            }
        }
    }
}

/// What a network does to the packets: per cent lost and doubled, and how late they can be.
#[derive(Clone, Copy, Debug)]
struct Network {
    lost: u32,
    doubled: u32,
    late_ms: u32,
}

const PERFECT: Network = Network {
    lost: 0,
    doubled: 0,
    late_ms: 0,
};
const BAD: Network = Network {
    lost: 10,
    doubled: 5,
    late_ms: 40,
};

/// `a` sends the messages, and `b` reads them, but nothing in the first `pause`. Checks what `b`
/// stores after each packet. Returns how long it took.
fn transfer(
    network: Network,
    limit: usize,
    [a, b]: &mut [Association; 2],
    messages: &[Vec<u8>],
    ordered: bool,
    pause: Duration,
) -> Duration {
    let mut rng = Rng(0x5c7b);
    let start = Instant::now();
    let mut now = start;
    let mut on_the_way: Vec<(Instant, usize, Bytes)> = vec![];
    a.open_stream(0, 60.into()).unwrap();
    for m in messages {
        let mut s = a.stream(0).unwrap();
        if !ordered {
            s.set_reliability_params(true, Default::default(), 0)
                .unwrap();
        }
        assert_eq!(s.write(m).unwrap(), m.len());
    }
    let mut got: Vec<Vec<u8>> = vec![];
    while got.len() < messages.len() {
        assert!(now - start < Duration::from_secs(3600), "{}", got.len());
        for (to, x) in [(1, &mut *a), (0, &mut *b)] {
            for p in drain(x, now) {
                let copies = u32::from(rng.below(100) >= network.lost)
                    + u32::from(rng.below(100) < network.doubled);
                for _ in 0..copies {
                    let late = 5 + rng.below(network.late_ms + 1);
                    on_the_way.push((now + Duration::from_millis(late.into()), to, p.clone()));
                }
            }
        }
        let reads = now - start >= pause;
        let next = (on_the_way.iter().map(|p| p.0))
            .chain(a.poll_timeout())
            .chain(b.poll_timeout())
            .chain((!reads).then_some(start + pause))
            .min();
        now = now.max(next.expect("somebody has to go on"));
        // Stable: packets due at the same time keep their order.
        on_the_way.sort_by_key(|p| p.0);
        let due = on_the_way.partition_point(|p| p.0 <= now);
        for (_, to, p) in on_the_way.drain(..due) {
            let to = if to == 0 { &mut *a } else { &mut *b };
            receive(to, now, &p);
            check(to, limit);
            assert_eq!(lost(to), [], "after {:?}, {}", now - start, got.len());
        }
        a.handle_timeout(now);
        b.handle_timeout(now);
        assert_eq!((lost(a), lost(b)), (vec![], vec![]));
        if now - start >= pause {
            let Ok(mut s) = b.stream(0) else { continue };
            while let Ok(Some(c)) = s.read() {
                let mut m = vec![0; c.len()];
                c.read(&mut m).unwrap();
                got.push(m);
            }
            check(b, limit);
        }
    }
    if !ordered {
        got.sort();
        let mut messages = messages.to_vec();
        messages.sort();
        assert!(got == messages);
    } else {
        assert!(got == messages);
    }
    assert_eq!(b.held(), Held::default());
    now - start
}

fn numbered(n: u32, len: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| {
            let mut m = vec![i as u8; len];
            m[..4].copy_from_slice(&i.to_be_bytes());
            m
        })
        .collect()
}

fn failing_after(now: Instant, buffer: u32, retransmissions: usize) -> [Association; 2] {
    let config = TransportConfig::default()
        .with_max_receive_buffer_size(buffer)
        .with_heartbeat_interval_ms(Some(5000))
        .with_max_association_retransmits(Some(retransmissions))
        .with_rto_max_ms(5000);
    connected_with(now, config)
}

/// A reader that stops for a minute under a flood of small messages and then goes on: none
/// is lost or doubled, the order stays, and the peer is not given up, though it repeats data
/// for longer than the failure detection takes.
#[test]
fn a_reader_that_pauses_loses_nothing() {
    // BAD can lose six attempts in a row, but not the more than 10 probes of the pause.
    for (network, limit) in [(PERFECT, 5), (BAD, 10)] {
        for (n, len) in [(20_000, 20), (400, 5000)] {
            let mut pair = failing_after(Instant::now(), BUFFER, limit);
            let pause = Duration::from_secs(60);
            let took = transfer(network, LIMIT, &mut pair, &numbered(n, len), true, pause);
            println!("{network:?} {n} x {len}: {took:?}");
        }
    }
}

/// Messages of all sizes up to the largest over a bad network, with little room.
#[test]
fn all_messages_arrive_with_little_room() {
    let mut rng = Rng(0xa11);
    let mut messages = numbered(600, 40);
    for m in &mut messages {
        let len = match rng.below(20) {
            0 => 30_000,
            1..=4 => 3000,
            _ => 4 + rng.below(200) as usize,
        };
        m.resize(len, 9);
    }
    for (ordered, network) in [(true, BAD), (false, BAD), (true, PERFECT)] {
        let mut pair = failing_after(Instant::now(), BUFFER, 10);
        let took = transfer(
            network,
            LIMIT,
            &mut pair,
            &messages,
            ordered,
            Duration::ZERO,
        );
        println!("ordered {ordered}, {network:?}: {took:?}");
    }
}

/// The largest message, its first fragment last.
#[test]
fn the_largest_message_fits_with_its_first_fragment_last() {
    let now = Instant::now();
    let buffer = 262_144;
    let config = TransportConfig::default().with_max_receive_buffer_size(buffer);
    let [_, mut a] = connected_with(now, config);
    let first = a.tsns().0.wrapping_add(1);
    let last = 65_536 / 1100;
    for i in (0..=last).rev() {
        let flags = u8::from(i == last) * E + u8::from(i == 0) * B;
        deliver(
            &mut a,
            now,
            &data(first.wrapping_add(i), 1, 0, flags, &[3; 1100]),
        );
        check(&a, 2 * buffer as usize);
    }
    let message = a.stream(1).unwrap().read().unwrap().unwrap();
    assert_eq!(message.len(), 1100 * (last as usize + 1));
}

/// A peer takes a chunk back that it had reported in a gap block (RFC 9260 section 6.2) and
/// acknowledges truthfully all the time. The sender has to repeat the chunk; if it cannot, the
/// peer waits for it and the sender gives the peer up.
#[test]
fn a_chunk_taken_back_does_not_stall_the_association() {
    let start = Instant::now();
    let mut now = start;
    let [mut a, b] = failing_after(now, 262_144, 5);
    let first = b.tsns().0.wrapping_add(1);
    a.open_stream(0, 60.into()).unwrap();
    for i in 0..3 {
        a.stream(0).unwrap().write(&[i; 100]).unwrap();
    }
    let _ = drain(&mut a, now);
    let tag = a.my_tag();
    let sack = |next: u32, blocks: &[(u16, u16)]| {
        let mut c = vec![3, 0];
        c.extend_from_slice(&(16 + 4 * blocks.len() as u16).to_be_bytes());
        c.extend_from_slice(&first.wrapping_add(next).wrapping_sub(1).to_be_bytes());
        c.extend_from_slice(&50_000u32.to_be_bytes());
        c.extend_from_slice(&(blocks.len() as u16).to_be_bytes());
        c.extend_from_slice(&[0, 0]);
        for (from, to) in blocks {
            c.extend_from_slice(&from.to_be_bytes());
            c.extend_from_slice(&to.to_be_bytes());
        }
        packet(tag, &c)
    };
    // The first is lost, the others arrive; then the last one is dropped again.
    receive(&mut a, now, &sack(0, &[(2, 3)]));
    receive(&mut a, now, &sack(0, &[(2, 2)]));
    let mut next = 0;
    while next < 3 {
        now = now.max(a.poll_timeout().expect("data is outstanding"));
        a.handle_timeout(now);
        for p in drain(&mut a, now) {
            let mut at = 12;
            while at + 4 <= p.len() {
                let len = usize::from(u16::from_be_bytes([p[at + 2], p[at + 3]]));
                if p[at] == 0 {
                    let tsn = u32::from_be_bytes(p[at + 4..at + 8].try_into().unwrap());
                    // The second one is still there.
                    next = match tsn.wrapping_sub(first) {
                        0 if next == 0 => 2,
                        2 if next == 2 => 3,
                        _ => next,
                    };
                }
                at += len.next_multiple_of(4);
            }
            receive(&mut a, now, &sack(next, &[]));
        }
        assert_eq!(lost(&mut a), [], "{:?}: waiting for {next}", now - start);
    }
}

fn sack_chunk(cumulative: u32, window: u32, blocks: &[(u16, u16)]) -> Vec<u8> {
    let mut c = vec![3, 0];
    c.extend_from_slice(&(16 + 4 * blocks.len() as u16).to_be_bytes());
    c.extend_from_slice(&cumulative.to_be_bytes());
    c.extend_from_slice(&window.to_be_bytes());
    c.extend_from_slice(&(blocks.len() as u16).to_be_bytes());
    c.extend_from_slice(&[0, 0]);
    for (start, end) in blocks {
        c.extend_from_slice(&start.to_be_bytes());
        c.extend_from_slice(&end.to_be_bytes());
    }
    c
}

/// The TSNs of the DATA chunks in `packets`, counted from `first`.
fn sent_after(first: u32, packets: &[Bytes]) -> Vec<u32> {
    (packets.iter().flat_map(chunks))
        .filter(|c| c.0 == 0)
        .map(|c| u32_at(&c.2, 0).wrapping_sub(first))
        .collect()
}

/// A chunk that is taken back is in flight again and waits for T3 or fast retransmit like any
/// other: the SACK itself sends nothing.
#[test]
fn a_chunk_taken_back_is_in_flight_again() {
    let mut now = Instant::now();
    let [mut a, b] = connected(now);
    let first = b.tsns().0.wrapping_add(1);
    let before = first.wrapping_sub(1);
    a.open_stream(0, 60.into()).unwrap();
    for i in 0..3 {
        a.stream(0).unwrap().write(&[i; 100]).unwrap();
    }
    assert_eq!(sent_after(first, &drain(&mut a, now)), [0, 1, 2]);
    let all = Held {
        bytes: 300,
        chunks: 3,
    };
    for (blocks, in_flight) in [(&[(2, 3)], 100), (&[(2, 2)], 200), (&[(2, 3)], 100)] {
        let sent = deliver(&mut a, now, &sack_chunk(before, 50_000, blocks));
        assert_eq!(sent_after(first, &sent), []);
        assert_eq!(a.sent(), (in_flight, all));
    }
    // A cumulative TSN before the last one is an old SACK and changes nothing.
    let sent = deliver(&mut a, now, &sack_chunk(first, 50_000, &[(1, 1)]));
    assert_eq!(sent_after(first, &sent), []);
    deliver(&mut a, now, &sack_chunk(before, 50_000, &[]));
    assert_eq!(a.sent().0, 100);
    now = a.poll_timeout().unwrap();
    a.handle_timeout(now);
    assert_eq!(sent_after(first, &drain(&mut a, now)), [2]);
}

/// A chunk that was sent once and is taken back gives no second round trip time when it is
/// reported again: a SACK that came late took it back, and the time since it was sent says
/// nothing.
#[test]
fn a_chunk_taken_back_is_not_measured_again() {
    let mut now = Instant::now();
    let [mut a, b] = connected(now);
    let before = b.tsns().0;
    a.open_stream(0, 60.into()).unwrap();
    for i in 0..2 {
        a.stream(0).unwrap().write(&[i; 100]).unwrap();
    }
    assert_eq!(sent_after(before, &drain(&mut a, now)), [1, 2]);
    now += Duration::from_millis(10);
    let reported = sack_chunk(before, 50_000, &[(2, 2)]);
    deliver(&mut a, now, &reported);
    let measured = a.congestion().3;
    assert!(measured > 0);
    deliver(&mut a, now, &sack_chunk(before, 50_000, &[]));
    now += Duration::from_millis(400);
    deliver(&mut a, now, &reported);
    assert_eq!(a.congestion().3, measured);
}

/// When the cumulative TSN covers chunks that were taken back, the windows are as if they had
/// not been taken back.
#[test]
fn chunks_taken_back_do_not_open_the_congestion_window_twice() {
    let [once, twice] = [false, true].map(|taken_back| {
        let mut now = Instant::now();
        let [mut a, b] = connected(now);
        let before = b.tsns().0;
        a.open_stream(0, 60.into()).unwrap();
        for _ in 0..200 {
            a.stream(0).unwrap().write(&[1; 1000]).unwrap();
        }
        let sent = sent_after(before, &drain(&mut a, now)).len() as u16;
        assert!(sent > 2, "{sent}");
        now += Duration::from_millis(10);
        let tag = a.my_tag();
        let mut sack = |after: u16, blocks: &[(u16, u16)]| {
            let sack = sack_chunk(before.wrapping_add(after.into()), 100_000, blocks);
            receive(&mut a, now, &packet(tag, &sack));
        };
        sack(0, &[(2, sent)]);
        if taken_back {
            sack(0, &[]);
        }
        sack(sent, &[]);
        a.congestion()
    });
    assert_eq!(once, twice);
}

/// A peer that reports the same chunks again and again, with and without them in between, does
/// not get a larger congestion window, no round trip is measured, and it is given up in the
/// time of one that does not answer.
#[test]
fn reporting_a_chunk_again_does_not_count_again() {
    let start = Instant::now();
    let mut now = start;
    let [mut a, b] = failing_after(now, 262_144, 5);
    let before = b.tsns().0;
    a.open_stream(0, 60.into()).unwrap();
    for _ in 0..200 {
        a.stream(0).unwrap().write(&[1; 1000]).unwrap();
    }
    let sent = sent_after(before.wrapping_add(1), &drain(&mut a, now)).len() as u16;
    assert!(sent > 2, "{sent}");
    now += Duration::from_millis(10);
    let with = sack_chunk(before, 100_000, &[(2, sent)]);
    let without = sack_chunk(before, 100_000, &[]);
    deliver(&mut a, now, &with);
    let (counted, mut t3) = (a.congestion(), 0);
    while !a.is_closed() {
        for sack in [&without, &with] {
            now += Duration::from_millis(7);
            let p = packet(a.my_tag(), sack);
            receive(&mut a, now, &p);
            let _ = drain(&mut a, now);
            // Fast retransmit and T3 may only make the windows smaller.
            let is = a.congestion();
            assert!(is.0 <= counted.0 && is.2 <= counted.2, "{is:?} {counted:?}");
            assert!(is.4 >= t3, "{is:?}: the error counter goes up only");
            assert_eq!(is.3, counted.3, "the smoothed round trip time");
            t3 = is.4;
        }
        if a.poll_timeout().is_some_and(|at| at <= now) {
            a.handle_timeout(now);
            let _ = drain(&mut a, now);
        }
        assert!(now - start < Duration::from_secs(60), "{t3}");
    }
    assert_eq!(lost(&mut a), [AssociationError::TimedOut]);
}

/// A peer that reports everything in gap blocks and never the first chunk: what is kept for it
/// is limited, and it is given up.
#[test]
fn what_is_kept_for_the_peer_is_limited() {
    let start = Instant::now();
    for len in [20, 1000] {
        let mut now = start;
        let [mut a, b] = failing_after(now, BUFFER, 5);
        let before = b.tsns().0;
        a.open_stream(0, 60.into()).unwrap();
        for _ in 0..5000 {
            a.stream(0).unwrap().write(&[1; 1000][..len]).unwrap();
        }
        let mut highest = 0;
        while !a.is_closed() {
            let sent = sent_after(before, &drain(&mut a, now));
            highest = highest.max(sent.into_iter().max().unwrap_or(0));
            let kept = a.sent().1;
            assert!(kept.cost() <= LIMIT, "{len}: {kept:?}");
            now += Duration::from_millis(5);
            let sack = match highest {
                0 | 1 => sack_chunk(before, u32::MAX, &[]),
                _ => sack_chunk(before, u32::MAX, &[(2, highest as u16)]),
            };
            let p = packet(a.my_tag(), &sack);
            receive(&mut a, now, &p);
            if a.poll_timeout().is_some_and(|at| at <= now) {
                a.handle_timeout(now);
            }
            assert!(now - start < Duration::from_secs(60), "{len}");
        }
        let most = LIMIT / (len + CHUNK_COST);
        assert!(highest as usize > most / 2, "{len}: {highest} {most}");
        assert_eq!(lost(&mut a), [AssociationError::TimedOut]);
    }
}

/// One association of a server is never read. It stays, within its limit, for as long as its
/// peer goes on, and the messages of another one arrive meanwhile.
#[test]
fn an_unread_association_does_not_disturb_another() {
    let start = Instant::now();
    let mut now = start;
    let transport = Arc::new(
        TransportConfig::default()
            .with_max_receive_buffer_size(BUFFER)
            .with_heartbeat_interval_ms(Some(5000))
            .with_max_association_retransmits(Some(5))
            .with_rto_max_ms(5000),
    );
    let here: SocketAddr = "192.0.2.1:38412".parse().unwrap();
    let config = ServerConfig {
        transport: transport.clone(),
        ..Default::default()
    };
    let mut server = Endpoint::new(Arc::new(EndpointConfig::new()), Some(Arc::new(config)));
    let mut served = HashMap::new();
    let mut clients: Vec<_> = (0..2)
        .map(|i| {
            let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::new()), None);
            let config = ClientConfig {
                transport: transport.clone(),
            };
            let (_, a) = endpoint.connect(config, here).unwrap();
            let from: SocketAddr = format!("192.0.2.{}:5000", 10 + i).parse().unwrap();
            (endpoint, a, from)
        })
        .collect();
    let (mut written, mut got) = (0u32, 0u32);
    while now - start < Duration::from_secs(600) {
        for (i, (_, a, _)) in clients.iter_mut().enumerate() {
            if a.is_handshaking() {
                continue;
            }
            let _ = a.open_stream(0, 60.into());
            let mut s = a.stream(0).unwrap();
            if i == 0 {
                // Always more to send than there is room for.
                while s.buffered_amount().unwrap() < 3 * BUFFER as usize {
                    s.write(&[1; 200]).unwrap();
                }
            } else {
                s.write(&written.to_be_bytes()).unwrap();
                written += 1;
            }
        }
        for _ in 0..3 {
            for (_, a, from) in &mut clients {
                for p in drain(a, now) {
                    match server.handle(now, *from, None, None, p) {
                        Some((h, DatagramEvent::NewAssociation(a))) => {
                            served.insert(h, a);
                        }
                        Some((h, DatagramEvent::AssociationEvent(e))) => {
                            served.get_mut(&h).unwrap().handle_event(e);
                        }
                        None => {}
                    }
                }
            }
            let mut back = vec![];
            let mut add = |t: Transmit| {
                if let Payload::RawEncode(packets) = t.payload {
                    back.extend(packets.into_iter().map(|p| (t.remote, p)));
                }
            };
            while let Some(t) = server.poll_transmit() {
                add(t);
            }
            for a in served.values_mut() {
                check(a, LIMIT);
                if a.remote_addr() == clients[1].2 {
                    if let Ok(mut s) = a.stream(0) {
                        while let Some(c) = s.read().unwrap() {
                            let mut m = [0; 4];
                            assert_eq!(c.read(&mut m), Ok(4));
                            assert_eq!(u32::from_be_bytes(m), got);
                            got += 1;
                        }
                    }
                }
                while let Some(t) = a.poll_transmit(now) {
                    add(t);
                }
                assert_eq!(lost(a), []);
            }
            for (to, p) in back {
                let (endpoint, a, _) = clients.iter_mut().find(|c| c.2 == to).unwrap();
                if let Some((_, DatagramEvent::AssociationEvent(e))) =
                    endpoint.handle(now, here, None, None, p)
                {
                    a.handle_event(e);
                }
            }
        }
        // All that was written has arrived in the same turn.
        assert_eq!(got, written);
        now += Duration::from_millis(100);
        for a in served
            .values_mut()
            .chain(clients.iter_mut().map(|c| &mut c.1))
        {
            a.handle_timeout(now);
            assert_eq!(lost(a), []);
        }
    }
    assert!(got > 5000, "{got}");
    let unread = served.values().find(|a| a.remote_addr() == clients[0].2);
    assert!(unread.unwrap().held().bytes > BUFFER as usize / 2);
}

/// A peer that takes back what it reported (RFC 9260 section 6.2) gets it again.
#[test]
fn a_chunk_taken_back_is_sent_again() {
    let mut now = Instant::now();
    let [mut a, b] = connected(now);
    let first = b.tsns().0.wrapping_add(1);
    a.open_stream(0, 60.into()).unwrap();
    for i in 0..3 {
        a.stream(0).unwrap().write(&[i; 100]).unwrap();
    }
    assert!(!drain(&mut a, now).is_empty());
    let buffered = a.stream(0).unwrap().buffered_amount().unwrap();
    let sack = |cumulative: u32, blocks: &[(u16, u16)]| {
        let mut c = vec![3, 0];
        c.extend_from_slice(&(16 + 4 * blocks.len() as u16).to_be_bytes());
        c.extend_from_slice(&cumulative.to_be_bytes());
        c.extend_from_slice(&50_000u32.to_be_bytes());
        c.extend_from_slice(&(blocks.len() as u16).to_be_bytes());
        c.extend_from_slice(&[0, 0]);
        for (start, end) in blocks {
            c.extend_from_slice(&start.to_be_bytes());
            c.extend_from_slice(&end.to_be_bytes());
        }
        c
    };
    // All but the first, then all but the last as well.
    deliver(&mut a, now, &sack(first.wrapping_sub(1), &[(2, 3)]));
    assert_eq!(a.stream(0).unwrap().buffered_amount().unwrap(), 100);
    deliver(&mut a, now, &sack(first.wrapping_sub(1), &[(2, 2)]));
    assert_eq!(a.stream(0).unwrap().buffered_amount().unwrap(), 100);
    let mut sent = BTreeSet::new();
    for _ in 0..3 {
        now = now.max(a.poll_timeout().unwrap());
        a.handle_timeout(now);
        for (_, _, v) in (drain(&mut a, now).iter().flat_map(chunks)).filter(|c| c.0 == 0) {
            let i = u32_at(&v, 0).wrapping_sub(first);
            assert!(v[12..] == [i as u8; 100], "{i}");
            sent.insert(i);
        }
    }
    assert_eq!(sent.into_iter().collect::<Vec<_>>(), [0, 2]);
    deliver(&mut a, now, &sack(first.wrapping_add(2), &[]));
    assert_eq!(a.stream(0).unwrap().buffered_amount().unwrap(), 0);
    assert_eq!((buffered, a.poll_timeout()), (300, None));
}
