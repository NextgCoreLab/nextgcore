use super::*;
use pdu_session_type::{ETHERNET, IPV4, IPV4V6, IPV6, UNSTRUCTURED};

fn parsed(yaml: &str) -> Result<Vec<DnnTypes>, String> {
    parse(serde_yaml::from_str(yaml).map_err(|e| e.to_string())?)
}

/// Without an entry a DNN has IPv4 alone; the closest entry counts.
#[test]
fn ipv6_is_off_until_a_dnn_names_it_2668() {
    let types =
        parsed("[{dnn: ims, allowed: [IPV6]}, {dnn: ims, s_nssai: {sst: 2}, allowed: [IPV4V6]}]")
            .unwrap();
    let of = |dnn, sst| Allowed::configured(&types, dnn, Some((sst, None)));
    assert_eq!(of("internet", 1), Allowed::IPV4);
    assert_eq!(of("IMS", 1), Allowed::of(false, true, false));
    assert_eq!(of("ims", 2), Allowed::of(true, true, true));
    for wrong in [
        "[{dnn: ims, allowed: []}]",
        "[{dnn: ims, allowed: [UNSTRUCTURED]}]",
        "[{dnn: '', allowed: [IPV4]}]",
        "[{dnn: ims}]",
        "[{dnn: ims, allowed: [IPV4], type: IPV6}]",
        "[{allowed: [IPV4]}, {allowed: [IPV6]}]",
        "[{s_nssai: {sst: 1, sd: 12}, allowed: [IPV4]}]",
    ] {
        assert!(parsed(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn the_type_is_one_that_is_allowed_2668() {
    let v4 = Allowed::IPV4;
    let v6 = Allowed::of(false, true, false);
    let either = Allowed::of(true, true, false);
    let both = Allowed::of(false, false, true);
    for (allowed, requested, want) in [
        (v4, Some(IPV4), Ok((IPV4, None))),
        (v4, Some(IPV4V6), Ok((IPV4, Some(50)))),
        (v4, Some(IPV6), Err(50)),
        (v4, None, Ok((IPV4, None))),
        (v6, Some(IPV4), Err(51)),
        (v6, Some(IPV4V6), Ok((IPV6, Some(51)))),
        (v6, Some(IPV6), Ok((IPV6, None))),
        (v6, None, Ok((IPV6, None))),
        (either, Some(IPV6), Ok((IPV6, None))),
        (either, Some(IPV4V6), Ok((IPV4, None))),
        (both, Some(IPV4V6), Ok((IPV4V6, None))),
        (both, Some(IPV4), Ok((IPV4, None))),
        (both, Some(IPV6), Ok((IPV6, None))),
        // The subscription takes IPv6 away.
        (both.and(v4), Some(IPV4V6), Ok((IPV4, Some(50)))),
        (both.and(v4), Some(IPV6), Err(50)),
    ] {
        assert_eq!(allowed.select(requested), want, "{allowed:?} {requested:?}");
    }
}

/// #2672, TS 24.501 §6.4.1.4.1: #28 for a type that is not IP, whatever the DNN has, and for
/// each request when the DNN and the subscription have no IP version in common.
#[test]
fn an_unknown_type_is_refused_with_28_2672() {
    let v4 = Allowed::IPV4;
    let v6 = Allowed::of(false, true, false);
    let both = Allowed::of(false, false, true);
    let none = v4.and(v6);
    for allowed in [v4, v6, both, none] {
        for requested in [UNSTRUCTURED, ETHERNET, 7] {
            assert_eq!(allowed.select(Some(requested)), Err(28), "{allowed:?}");
        }
    }
    for requested in [Some(IPV4), Some(IPV6), Some(IPV4V6), None] {
        assert_eq!(none.select(requested), Err(28), "{requested:?}");
    }
}

/// What is only not there now is no limit: the accept has no cause for it, and the refusal is
/// told from a lasting one.
#[test]
fn a_shortage_is_no_limit_2668() {
    let v4 = Allowed::IPV4;
    let v6 = Allowed::of(false, true, false);
    let either = Allowed::of(true, true, false);
    let both = Allowed::of(false, false, true);
    let (all, no_v4, no_v6, none) = ((true, true), (false, true), (true, false), (false, false));
    let short = Err(Refused::NoneLeft);
    let limited = |cause| Err(Refused::NotAllowed(cause));
    for (allowed, requested, there, want) in [
        (both, Some(IPV4V6), all, Ok((IPV4V6, None))),
        (both, Some(IPV4V6), no_v6, Ok((IPV4, None))),
        (both, Some(IPV4V6), no_v4, Ok((IPV6, None))),
        (both, Some(IPV4V6), none, short),
        (both, Some(IPV6), no_v6, short),
        (both, Some(IPV4), no_v4, short),
        (both, None, no_v4, short),
        (either, Some(IPV4V6), all, Ok((IPV4, None))),
        (either, Some(IPV4V6), no_v4, Ok((IPV6, None))),
        // Limited, whatever there is.
        (v4, Some(IPV4V6), no_v6, Ok((IPV4, Some(50)))),
        (v4, Some(IPV4V6), no_v4, short),
        (v4, Some(IPV6), no_v6, limited(50)),
        (v6, Some(IPV4V6), no_v4, Ok((IPV6, Some(51)))),
        (v6, Some(IPV4V6), no_v6, short),
        (v6, Some(IPV4), none, limited(51)),
    ] {
        let got = allowed.choose(requested, there.0, there.1, false);
        assert_eq!(got, want, "{allowed:?} {requested:?} {there:?}");
    }
    // A prefix is taken only when it is of use.
    for (allowed, requested, has_v4, want) in [
        (both, Some(IPV4V6), true, true),
        (both, Some(IPV6), false, true),
        (both, Some(IPV4), false, false),
        (both, None, false, false),
        (either, Some(IPV4V6), true, false),
        (either, Some(IPV4V6), false, true),
        (v4, Some(IPV4V6), false, false),
        (v4, Some(IPV6), false, false),
    ] {
        let got = allowed.wants_ipv6(requested, has_v4);
        assert_eq!(got, want, "{allowed:?} {requested:?} {has_v4}");
    }
}

#[test]
fn a_subscription_names_types_2668() {
    let of = |types: &[&str]| {
        let types: Vec<String> = types.iter().map(ToString::to_string).collect();
        Allowed::subscribed(&types)
    };
    let all_ip = Allowed::of(true, true, true);
    let or_ethernet = |allowed| Allowed {
        ethernet: true,
        ..allowed
    };
    assert_eq!(of(&[]), or_ethernet(all_ip));
    assert_eq!(of(&["IPV4V6"]), all_ip);
    assert_eq!(of(&["IPV4", "ETHERNET"]), or_ethernet(Allowed::IPV4));
    assert!(!of(&["ETHERNET"]).has_ipv6());
}

/// #3509: Ethernet is for a DNN whose entry names it, and never what a UE gets that asks for
/// an IP type. One that names no type gets it where there is no other.
#[test]
fn ethernet_is_off_until_a_dnn_names_it_3509() {
    let types = "[{dnn: factory, allowed: [ETHERNET]}, {dnn: both, allowed: [IPV4V6, ETHERNET]}]";
    let types = parsed(types).unwrap();
    let of = |dnn| Allowed::configured(&types, dnn, None);
    let any = Allowed::subscribed(&[]);
    let (factory, both, internet) = (of("factory"), of("both"), of("internet"));
    let made = Ok((ETHERNET, None));
    for (allowed, requested, want) in [
        (factory.and(any), Some(ETHERNET), made),
        (factory.and(any), None, made),
        (factory.and(any), Some(IPV4), Err(28)),
        (factory.and(any), Some(IPV4V6), Err(28)),
        (factory.and(any), Some(UNSTRUCTURED), Err(28)),
        (both.and(any), Some(ETHERNET), made),
        (both.and(any), None, Ok((IPV4, None))),
        (both.and(any), Some(IPV4V6), Ok((IPV4V6, None))),
        (internet.and(any), Some(ETHERNET), Err(28)),
        (both.and(Allowed::IPV4), Some(ETHERNET), Err(28)),
    ] {
        assert_eq!(allowed.select(requested), want, "{allowed:?} {requested:?}");
        let ethernet = want == made;
        let with = allowed.choose(requested, true, true, true);
        assert_eq!(with.is_ok_and(|c| c == (ETHERNET, None)), ethernet);
        // No UPF for it is no lasting refusal, and gives the UE no other type.
        let without = allowed.choose(requested, true, true, false);
        assert_eq!(without == Err(Refused::NoneLeft), ethernet, "{requested:?}");
        assert!(allowed.may_be_ethernet(requested) || !ethernet);
        assert!(!allowed.wants_ipv6(requested, true) || !ethernet);
    }
    assert!(!both.may_be_ethernet(Some(IPV4)) && !internet.may_be_ethernet(None));
}
