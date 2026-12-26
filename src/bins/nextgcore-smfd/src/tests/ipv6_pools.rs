use super::*;

fn ip(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn pool(subnet: &str, dnn: Option<&str>) -> Result<Ipv6PoolConfig, String> {
    let (net, len) = subnet.split_once('/').unwrap();
    Ipv6PoolConfig::new(
        ip(net),
        len.parse().unwrap(),
        None,
        dnn.map(Into::into),
        None,
    )
}

fn pools(subnets: &[(&str, Option<&str>)]) -> Ipv6Pools {
    let entries: Vec<_> = subnets.iter().map(|(s, d)| pool(s, *d).unwrap()).collect();
    Ipv6Pools::new(&entries)
}

#[test]
fn a_subnet_is_checked_2668() {
    for (subnet, right) in [
        ("2001:db8::/48", true),
        ("2001:db8::/63", true),
        ("2000::/16", true),
        ("2001:db8::/64", false),
        ("::/0", false),
        ("2001:db8::1/48", false),
        ("2001:db8:0:1::/48", false),
    ] {
        assert_eq!(pool(subnet, None).is_ok(), right, "{subnet}");
    }
    let with = |gateway| Ipv6PoolConfig::new(ip("2001:db8::"), 62, Some(gateway), None, None);
    assert!(with("2001:db8:0:3::1").is_ok());
    for wrong in ["2001:db8:0:4::1", "10.45.0.1", ""] {
        assert!(with(wrong).is_err(), "{wrong}");
    }
    let a = pool("2001:db8::/48", None).unwrap();
    assert!(a.overlaps(&pool("2001:db8:0:8::/61", None).unwrap()));
    assert!(!a.overlaps(&pool("2001:db8:1::/48", None).unwrap()));
}

/// The gateway's /64 is not given out; a DNN takes from its own pool alone.
#[test]
fn a_session_gets_a_prefix_of_its_own_dnn_2668() {
    let pools = pools(&[("2001:db8:1::/62", Some("ims")), ("2001:db8:2::/48", None)]);
    let of = |dnn| pools.allocate_for(dnn, Some((1, None)));
    assert_eq!(of("internet"), Ok(ip("2001:db8:2:1::")));
    for n in 1..=3 {
        assert_eq!(of("IMS"), Ok(ip(&format!("2001:db8:1:{n}::"))));
    }
    assert_eq!(of("ims"), Err(NoAddress::Exhausted));
    let only_ims = super::tests::pools(&[("2001:db8:1::/62", Some("ims"))]);
    let none = only_ims.allocate_for("internet", None);
    assert_eq!(none, Err(NoAddress::NoPool));
}

#[test]
fn a_released_prefix_rests_2668() {
    let pools = pools(&[("2001:db8::/63", None)]);
    let at = |now| pools.allocate_at("internet", None, now);
    let the_one = ip("2001:db8:0:1::");
    assert_eq!(at(1000), Ok(the_one));
    assert!(pools.release_at(the_one, 2000));
    assert!(!pools.release_at(the_one, 2000), "released once");
    assert_eq!(at(2000 + REST - 1), Err(NoAddress::Exhausted));
    assert_eq!(at(2000 + REST), Ok(the_one));
    // The clock goes back: it rests from then on, not until the old time comes again.
    assert!(pools.release_at(the_one, 9000));
    assert_eq!(at(3000), Err(NoAddress::Exhausted));
    assert_eq!(at(3000 + REST), Ok(the_one));
}

/// The prefix released last is the last one that is given out again.
#[test]
fn the_other_prefixes_come_first_2668() {
    let pools = pools(&[("2001:db8::/61", None)]);
    let at = |now| pools.allocate_at("internet", None, now).unwrap();
    let first = at(0);
    assert!(pools.release_at(first, 0));
    let later: Vec<_> = (0..7).map(|_| at(REST)).collect();
    assert_eq!(later.last(), Some(&first));
}

/// While a UPF may still forward for it, the rest has not begun.
#[test]
fn a_held_prefix_rests_after_the_last_hold_2668() {
    let pools = pools(&[("2001:db8::/63", None)]);
    let the_one = pools.allocate_at("internet", None, 0).unwrap();
    assert!(pools.hold(the_one) && pools.hold(the_one));
    assert!(!pools.hold(ip("2001:db8:9::")), "nobody has it");
    assert!(pools.release_at(the_one, 0));
    pools.end_hold_at(the_one, 5000);
    assert_eq!(pools.allocated(), [the_one]);
    assert!(pools.resting().is_empty());
    pools.end_hold_at(the_one, 6000);
    assert_eq!(pools.resting(), [(the_one, 6000)]);
    let at = |now| pools.allocate_at("internet", None, now);
    assert_eq!(at(5999 + REST), Err(NoAddress::Exhausted));
    assert_eq!(at(6000 + REST), Ok(the_one));
    // A hold that ends while the session goes on frees nothing.
    assert!(pools.hold(the_one));
    pools.end_hold_at(the_one, 7000);
    assert_eq!(at(7000 + 2 * REST), Err(NoAddress::Exhausted));
}

/// A restart: what sessions have stays theirs, also outside the subnets, and what rested
/// rests on.
#[test]
fn a_restart_gives_no_prefix_twice_2668() {
    let before = pools(&[("2001:db8::/62", None)]);
    let at = |p: &Ipv6Pools, now| p.allocate_at("internet", None, now);
    let (a, b) = (at(&before, 0).unwrap(), at(&before, 0).unwrap());
    assert!(before.release_at(a, 100));

    let after = pools(&[("2001:db8::/62", None)]);
    let stray = ip("2001:db8:77::");
    assert!(after.reserve(b) && after.reserve(stray) && !after.reserve(b));
    after.restore_resting(&before.resting());
    // One that a session has is not taken from it.
    after.restore_resting(&[(b, 0)]);
    assert_eq!(after.allocated(), [b, stray]);
    assert_eq!(at(&after, 100), Ok(ip("2001:db8:0:3::")));
    assert_eq!(at(&after, 100), Err(NoAddress::Exhausted));
    assert_eq!(at(&after, 100 + REST), Ok(a));
    assert!(after.release_at(stray, 0));
}
