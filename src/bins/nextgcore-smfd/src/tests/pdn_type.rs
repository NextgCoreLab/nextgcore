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

/// A PDU session goes to EPS with all its addresses, or its UE asks for a new connection (#3818).
#[test]
fn a_session_goes_with_all_its_addresses_3818() {
    use crate::context::PduSessionType::{Ethernet, Ipv4, Ipv4v6, Ipv6};
    use Gtp2Cause::ContextNotFound as C64;
    let (four, six) = ([10, 45, 0, 2].into(), "2001:db8:45::".parse().unwrap());
    let sess = |session_type, v4: bool, v6: bool| SmfSess {
        session_type,
        ipv4_addr: v4.then_some(four),
        ipv6_prefix: v6.then_some((64, six)),
        ..Default::default()
    };
    let (v4, v6) = (sess(Ipv4, true, false), sess(Ipv6, false, true));
    let both = sess(Ipv4v6, true, true);
    for (sess, pdn_type, dual_address_bearer, either, want) in [
        (&v4, IPV4, false, true, Ok(C16)),
        (&v4, IPV4V6, true, false, Ok(C18)),
        (&v4, IPV4V6, false, true, Ok(C19)),
        (&v4, IPV6, false, true, Err(C64)),
        (&v6, IPV6, false, false, Ok(C16)),
        (&v6, IPV4V6, true, false, Ok(C18)),
        (&v6, IPV4V6, true, true, Ok(C19)),
        (&v6, IPV4, false, false, Err(C64)),
        (&both, IPV4V6, true, true, Ok(C16)),
        (&both, IPV4V6, false, true, Err(C64)),
        (&both, IPV4, true, true, Err(C64)),
        (&both, IPV6, true, true, Err(C64)),
        // Non-IP, Ethernet, and numbers that are none.
        (&both, 4, true, true, Err(C83)),
        (&both, 5, true, true, Err(C83)),
        (&both, 0, true, true, Err(C83)),
        // A session without an address, or not with those of its type.
        (&sess(Ethernet, false, false), IPV4, false, false, Err(C64)),
        (&sess(Ipv4, false, false), IPV4, false, false, Err(C64)),
        (&sess(Ipv4v6, true, false), IPV4V6, true, false, Err(C64)),
    ] {
        let req = CreateSessionRequest {
            pdn_type,
            dual_address_bearer,
            ..Default::default()
        };
        let got = of_session(sess, &req, either);
        let what = format!("{:?}: {pdn_type} {dual_address_bearer}", sess.session_type);
        assert_eq!(got, want, "{what}");
    }
}
