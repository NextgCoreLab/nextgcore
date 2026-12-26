use super::*;

fn ip(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn router() -> Advertised {
    Advertised {
        prefix: ip("2001:db8:7:1::"),
        mtu: Some(1400),
        dns: vec![ip("2001:db8::53")],
    }
}

fn solicitation(src: &str) -> Vec<u8> {
    packet(ip(src), ip("ff02::2"), vec![133, 0, 0, 0, 0, 0, 0, 0])
}

fn neighbor(src: &str, dst: &str, target: &str) -> Vec<u8> {
    let mut body = vec![135, 0, 0, 0, 0, 0, 0, 0];
    body.extend(ip(target).octets());
    packet(ip(src), ip(dst), body)
}

/// The octets, written out by hand from RFC 4861 §4.2, §4.6 and RFC 8106 §5.1.
#[test]
fn the_advertisement_has_the_prefix_2668() {
    let got = router_advertisement(&router());
    let mut want = vec![0x60, 0, 0, 0, 0, 80, 58, 255];
    want.extend(ip("fe80::1").octets());
    want.extend(ip("ff02::1").octets());
    want.extend([134, 0, got[42], got[43], 64, 0, 0xff, 0xff]);
    want.extend([0; 8]);
    want.extend([5, 1, 0, 0, 0, 0, 0x05, 0x78]);
    want.extend([3, 4, 64, 0x40]);
    want.extend([0xff; 8]);
    want.extend([0; 4]);
    want.extend(ip("2001:db8:7:1::").octets());
    want.extend([25, 3, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    want.extend(ip("2001:db8::53").octets());
    assert_eq!(got, want);
    assert_eq!(checksum(ROUTER, ALL_NODES, &got[40..]), 0);
    // A checksum worked out apart from this code: fe80::7 to ff02::2, type 133.
    assert_eq!(&solicitation("fe80::7")[42..44], [0x7d, 0x30]);

    let bare = Advertised {
        mtu: None,
        dns: Vec::new(),
        ..router()
    };
    assert_eq!(router_advertisement(&bare).len(), 40 + 16 + 32);
}

#[test]
fn a_router_solicitation_is_answered_2668() {
    for (src, dst) in [
        ("fe80::2", "fe80::2"),
        ("::", "ff02::1"),
        ("2001:db8:7:1::5", "2001:db8:7:1::5"),
    ] {
        let got = answer(&solicitation(src), &router()).expect(src);
        assert_eq!(got, advertisement_to(&router(), ip(dst)), "{src}");
    }
    // Another UE's address, and the router's own.
    for src in ["2001:db8:7:2::5", "fe80::1", "ff02::1"] {
        assert_eq!(answer(&solicitation(src), &router()), None, "{src}");
    }
}

#[test]
fn a_neighbor_solicitation_for_the_router_is_answered_2668() {
    for (src, to, flags) in [("fe80::2", "fe80::2", 0xe0), ("::", "ff02::1", 0xa0)] {
        let asked = neighbor(src, "ff02::1:ff00:1", "fe80::1");
        let got = answer(&asked, &router()).expect(src);
        assert_eq!(got[24..40], ip(to).octets());
        assert_eq!((got[40], got[44]), (136, flags));
        assert_eq!(got[48..64], ip("fe80::1").octets());
        assert_eq!(checksum(ROUTER, ip(to), &got[40..]), 0);
    }
    // The UE looks whether its own address is free: silence says yes.
    let own = neighbor("::", "ff02::1:ff00:1", "2001:db8:7:1::1");
    assert_eq!(answer(&own, &router()), None);
}

/// What RFC 4861 §6.1.1 has a router discard.
#[test]
fn a_solicitation_that_is_not_valid_is_not_answered_2668() {
    let good = solicitation("fe80::2");
    let changed = |at: usize, to: u8| {
        let mut p = good.clone();
        p[at] = to;
        p
    };
    let with = |body: &[u8], src: &str| packet(ip(src), ip("ff02::2"), body.to_vec());
    let source_option = [133, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0];
    assert!(answer(&with(&source_option, "fe80::2"), &router()).is_some());
    for (what, p) in [
        ("hop limit", changed(7, 254)),
        ("checksum", changed(43, 0)),
        ("version", changed(0, 0x40)),
        ("next header", changed(6, 17)),
        ("payload length", changed(5, 9)),
        ("code", with(&[133, 1, 0, 0, 0, 0, 0, 0], "fe80::2")),
        ("type", with(&[128, 0, 0, 0, 0, 0, 0, 0], "fe80::2")),
        ("short", with(&[133, 0, 0, 0], "fe80::2")),
        (
            "option of length 0",
            with(&[133, 0, 0, 0, 0, 0, 0, 0, 1, 0], "fe80::2"),
        ),
        (
            "option cut off",
            with(&[133, 0, 0, 0, 0, 0, 0, 0, 1, 1], "fe80::2"),
        ),
        (
            "one octet of an option",
            with(&[133, 0, 0, 0, 0, 0, 0, 0, 1], "fe80::2"),
        ),
        ("source option without a source", with(&source_option, "::")),
    ] {
        assert_eq!(answer(&p, &router()), None, "{what}");
    }
}

/// Every cut and every changed octet, also with a checksum made right again: no panic.
#[test]
fn malformed_packets_end_nothing_2668() {
    let whole = neighbor("fe80::2", "ff02::1:ff00:1", "fe80::1");
    for p in [solicitation("fe80::2"), whole] {
        for len in 0..p.len() {
            assert_eq!(answer(&p[..len], &router()), None, "{len}");
        }
        for at in 0..p.len() {
            for to in 0..=255 {
                let mut p = p.clone();
                p[at] = to;
                let _ = answer(&p, &router());
                let address = |at: usize| ip6(&p[at..at + 16]);
                let _ = answer(
                    &packet(address(8), address(24), p[40..].to_vec()),
                    &router(),
                );
            }
        }
    }
}

fn ip6(octets: &[u8]) -> Ipv6Addr {
    <[u8; 16]>::try_from(octets).unwrap().into()
}
