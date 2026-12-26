use super::*;

fn parsed(yaml: &str) -> Result<Vec<PoolConfig>, String> {
    let entries: Vec<SessionYaml> = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
    parse(&entries, false).map(|(v4, _)| v4)
}

fn pools(yaml: &str) -> Ipv4Pools {
    Ipv4Pools::new(&parsed(yaml).unwrap())
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

/// Nothing configured, or only an IPv6 subnet: 10.45.0.0/16 for every session.
#[test]
fn without_an_ipv4_subnet_the_default_pool_serves_all_2669() {
    for yaml in [
        "[]",
        "[{subnet: '2001:db8:cafe::/48', gateway: '2001:db8:cafe::1'}]",
    ] {
        let pools = pools(yaml);
        assert_eq!(
            pools.allocate_for("ims", Some((1, None))),
            Ok(ip("10.45.0.2"))
        );
        assert_eq!(pools.allocate_for("internet", None), Ok(ip("10.45.0.3")));
    }
}

/// The session's address comes from the entry that names it most closely, and from no
/// other DNN's when that one is exhausted.
#[test]
fn a_session_takes_its_address_from_its_own_pool_2669() {
    let shared = "
- {subnet: 10.60.0.0/16, gateway: 10.60.0.2}
- {subnet: 10.61.0.0/29, dnn: internet, dev: ogstun}
- {subnet: 10.62.0.0/24, dnn: internet, s_nssai: {sst: 1, sd: 00000A}}
- {subnet: 10.63.0.0/24, s_nssai: {sst: 2}}
";
    let pools = pools(shared);
    let first = |dnn, slice| pools.allocate_for(dnn, slice);
    assert_eq!(first("ims", Some((1, None))), Ok(ip("10.60.0.1")));
    assert_eq!(first("ims", None), Ok(ip("10.60.0.3")), "not the gateway");
    assert_eq!(first("ims", Some((2, Some("000001")))), Ok(ip("10.63.0.2")));
    let slice = Some((1, Some("00000a")));
    assert_eq!(first("Internet", slice), Ok(ip("10.62.0.2")));
    assert_eq!(first("internet", Some((2, None))), Ok(ip("10.61.0.2")));
    // The full DNN names the same network.
    let full = "internet.mnc001.mcc001.gprs";
    for last in 3..=6 {
        assert_eq!(first(full, None), Ok(Ipv4Addr::new(10, 61, 0, last)));
    }
    assert_eq!(first(full, None), Err(NoAddress::Exhausted));
    assert!(pools.release(ip("10.61.0.4")));
    assert_eq!(first(full, None), Ok(ip("10.61.0.4")));
    assert!(!pools.release(ip("10.61.0.1")), "the gateway is not freed");
    assert!(!pools.release(ip("10.61.0.7")), "nor the broadcast address");
    assert_eq!(pools.active_count(), 9);
}

#[test]
fn a_dnn_without_a_pool_gets_no_address_2669() {
    let pools = pools("[{subnet: 10.61.0.0/24, dnn: internet}]");
    assert_eq!(pools.allocate_for("ims", None), Err(NoAddress::NoPool));
    assert_eq!(pools.allocate(), None);
}

/// Two entries for one DNN are one pool of two subnets.
#[test]
fn a_dnn_can_have_two_subnets_2669() {
    let pools =
        pools("[{subnet: 10.61.0.0/29, dnn: internet}, {subnet: 172.16.0.0/29, dnn: internet}]");
    let given: Vec<_> = (0..10)
        .map(|_| pools.allocate_for("internet", None).unwrap())
        .collect();
    assert_eq!(given[4], ip("10.61.0.6"));
    assert_eq!(given[5], ip("172.16.0.2"));
    assert_eq!(
        pools.allocate_for("internet", None),
        Err(NoAddress::Exhausted)
    );
}

#[test]
fn an_unusable_entry_is_refused_2669() {
    for (yaml, why) in [
        ("[{subnet: 10.45.0.0}]", "not a subnet"),
        ("[{subnet: 10.45.0.0/x}]", "no prefix length"),
        ("[{subnet: ten/16}]", "not an address"),
        ("[{subnet: 10.45.0.1/16}]", "that is 10.45.0.0"),
        ("[{subnet: 10.45.0.0/30}]", "8 to 29"),
        ("[{subnet: 10.0.0.0/7}]", "8 to 29"),
        ("[{subnet: '2001:db8::/129'}]", "16 to 63"),
        ("[{subnet: 10.45.0.0/16, gateway: 10.46.0.1}]", "gateway"),
        ("[{subnet: 10.45.0.0/16, dnn: ' '}]", "DNN is empty"),
        (
            "[{subnet: 10.45.0.0/16, s_nssai: {sst: 1, sd: '1'}}]",
            "six hex",
        ),
        (
            "[{subnet: 10.45.0.0/16, range: 10.45.0.5}]",
            "unknown field",
        ),
        (
            "[{subnet: 10.45.0.0/16}, {subnet: 10.45.3.0/24, dnn: ims}]",
            "10.45.3.0/24 DNN ims overlaps 10.45.0.0/16",
        ),
    ] {
        let error = parsed(yaml).expect_err(yaml);
        assert!(error.contains(why), "{yaml}: {error}");
    }
}

/// An address of no pool stays with its restored session, is in the state file, and is
/// gone once its session and the UPF have dropped it.
#[test]
fn an_address_outside_the_pools_is_kept_until_its_release_2669() {
    let pools = pools("[{subnet: 10.60.0.0/24}]");
    let old = ip("10.45.0.7");
    assert!(!pools.reserve(old));
    assert!(pools.keep_outside(old));
    assert!(!pools.keep_outside(old), "once");
    assert!(!pools.keep_outside(ip("10.60.0.9")), "a pool has it");
    assert!(pools.allocated_addrs().contains(&old));

    assert!(pools.hold(old));
    assert!(pools.release(old));
    assert!(!pools.release(old), "released once");
    assert_eq!(pools.held_after_release(), 1);
    pools.end_hold(old);
    assert_eq!((pools.held_after_release(), pools.active_count()), (0, 0));
    assert!(!pools.hold(old), "it is gone");
}
