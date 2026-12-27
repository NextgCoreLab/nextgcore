use super::*;
use Gtp2Cause::{
    NewPdnTypeDueToNetworkPreference as C18, NewPdnTypeDueToSingleAddressBearerOnly as C19,
    PreferredPdnTypeNotSupported as C83, RequestAccepted as C16,
};

fn allowed(types: &str) -> Allowed {
    let entry = format!("[{{allowed: [{types}]}}]");
    let types = crate::session_types::parse(serde_yaml::from_str(&entry).unwrap()).unwrap();
    Allowed::configured(&types, "internet", None)
}

/// TS 23.401 §5.3.1.1, TS 29.274 §8.4: the type and the cause, when there is all it takes.
#[test]
fn the_type_follows_from_the_request_and_the_apn_3542() {
    let of = |types, requested, dual| {
        let asked = Asked::new(requested, dual, allowed(types))?;
        Ok(asked.choose(asked.may_have_ipv4(), true).unwrap())
    };
    for (types, requested, dual, want) in [
        ("IPV4", IPV4, false, Ok((IPV4, C16))),
        ("IPV4", IPV6, false, Err(C83)),
        ("IPV4", IPV4V6, true, Ok((IPV4, C18))),
        ("IPV4", IPV4V6, false, Ok((IPV4, C18))),
        ("IPV6", IPV4, false, Err(C83)),
        ("IPV6", IPV6, false, Ok((IPV6, C16))),
        ("IPV6", IPV4V6, true, Ok((IPV6, C18))),
        ("IPV4V6", IPV4, false, Ok((IPV4, C16))),
        ("IPV4V6", IPV6, false, Ok((IPV6, C16))),
        ("IPV4V6", IPV4V6, true, Ok((IPV4V6, C16))),
        // Without the flag, and where the APN has no connection with both: one of the two.
        ("IPV4V6", IPV4V6, false, Ok((IPV4, C19))),
        ("IPV4, IPV6", IPV4V6, true, Ok((IPV4, C19))),
        ("ETHERNET", IPV4, false, Err(C83)),
        // Non-IP, Ethernet, and numbers that are none.
        ("IPV4V6, ETHERNET", 4, false, Err(C83)),
        ("IPV4V6, ETHERNET", 5, false, Err(C83)),
        ("IPV4V6", 0, false, Err(C83)),
        ("IPV4V6", 7, false, Err(C83)),
    ] {
        let got = of(types, requested, dual);
        assert_eq!(got, want, "{types}: {requested} {dual}");
    }
}

/// With cause 19 the UE asks for a second connection, so it is told that only when it can have
/// one.
#[test]
fn a_shortage_is_no_reason_to_ask_again_3542() {
    for (types, dual) in [("IPV4V6", true), ("IPV4V6", false), ("IPV4, IPV6", true)] {
        let asked = Asked::new(IPV4V6, dual, allowed(types)).unwrap();
        assert!(asked.may_use_ipv6() && asked.wants_ipv6(false));
        assert_eq!(asked.choose(true, false), Some((IPV4, C18)), "{types}");
        assert_eq!(asked.choose(false, true), Some((IPV6, C18)), "{types}");
        assert_eq!(asked.choose(false, false), None);
    }
    let v6 = Asked::new(IPV6, false, allowed("IPV4V6")).unwrap();
    assert!(!v6.may_have_ipv4());
    assert_eq!(v6.choose(false, false), None);
    let v4 = Asked::new(IPV4, false, allowed("IPV4V6")).unwrap();
    assert!(!v4.may_use_ipv6());
    assert_eq!(v4.choose(false, true), None);
}
