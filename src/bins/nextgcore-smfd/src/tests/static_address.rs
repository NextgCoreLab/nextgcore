//! The static address of a subscription (#2732).

use super::ipv6_sessions::{accepted, create, in_use, short_timer, Configured};
use super::session_release::contexts_of;
use super::subscription::{configured, outcome, udm_answering, Answer};
use super::*;
use crate::cp_tunnel::CpTunnel;
use crate::static_address::StaticAddress;
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use serde_json::json;
use std::net::{Ipv4Addr, Ipv6Addr};

const POOLS: &str = "[{subnet: 10.60.0.0/16}, {subnet: '2001:db8:7::/48'}]";
const BOTH: &str = "[{dnn: internet, allowed: [IPV4V6]}]";
const NEW: &str = "INITIAL_REQUEST";

#[test]
fn a_static_address_is_read_2732() {
    let v4 = |a: &str| StaticAddress {
        v4: Some(a.parse().unwrap()),
        v6: None,
    };
    let v6 = |a: &str| StaticAddress {
        v4: None,
        v6: Some(a.parse().unwrap()),
    };
    let (one, net) = (v4("192.0.2.7"), v6("2001:db8:9:1::"));
    let both = StaticAddress {
        v4: one.v4,
        v6: net.v6,
    };
    for (value, expected) in [
        (json!(null), StaticAddress::default()),
        (json!([]), StaticAddress::default()),
        (json!([{ "ipv4Addr": "192.0.2.7" }]), one),
        (json!([{ "ipv6Prefix": "2001:db8:9:1::/64" }]), net),
        // The UE chooses the second half itself.
        (json!([{ "ipv6Addr": "2001:db8:9:1::5" }]), net),
        (
            json!([{ "ipv6Addr": "2001:db8:9:1::5" }, { "ipv4Addr": "192.0.2.7" }]),
            both,
        ),
    ] {
        assert_eq!(StaticAddress::of(&value), Ok(expected), "{value}");
        assert_eq!(expected.is_none(), expected == StaticAddress::default());
    }
    for refused in [
        json!("192.0.2.7"),
        json!([{}]),
        json!([{ "ipv4Addr": "192.0.2" }]),
        json!([{ "ipv4Addr": "0.0.0.0" }]),
        json!([{ "ipv4Addr": "127.0.0.1" }]),
        json!([{ "ipv4Addr": "224.0.0.1" }]),
        json!([{ "ipv4Addr": "255.255.255.255" }]),
        json!([{ "ipv4Addr": "192.0.2.7" }, { "ipv4Addr": "192.0.2.8" }]),
        json!([{ "ipv6Prefix": "2001:db8:9::/56" }]),
        json!([{ "ipv6Prefix": "2001:db8:9:1::" }]),
        json!([{ "ipv6Addr": "::" }]),
        json!([{ "ipv6Addr": "fe80::1" }]),
        json!([{ "ipv6Addr": "ff02::1" }]),
        json!([{ "ipv6Addr": "2001:db8:9:1::5", "ipv6Prefix": "2001:db8:9:1::/64" }]),
        json!([{ "ipv6Addr": "2001:db8:9:1::5" }, { "ipv6Addr": "2001:db8:9:2::5" }]),
    ] {
        assert!(StaticAddress::of(&refused).is_err(), "{refused}");
    }
    let of_type = |t| both.for_type(t);
    assert_eq!(
        [IPV4, IPV6, IPV4V6].map(of_type),
        [one, net, both],
        "what a session of the type has"
    );
    assert!(both.for_type(policy::pdu_session_type::ETHERNET).is_none());
}

/// Another static address differs; one that the session has no part for does not.
#[test]
fn another_static_address_is_noticed_2732() {
    let ue = |v4: [u8; 4], v6: Option<&str>| {
        crate::session_address::SessionAddress::of(v4, v6.map(|a| a.parse().unwrap()))
    };
    let of = |value| StaticAddress::of(&value).unwrap();
    let v4 = of(json!([{ "ipv4Addr": "192.0.2.7" }]));
    let v6 = of(json!([{ "ipv6Addr": "2001:db8:9:1::5" }]));
    let (a, b) = ("2001:db8:9:1::", "2001:db8:9:2::");
    for (fixed, ue, differs) in [
        (v4, ue([192, 0, 2, 7], None), false),
        (v4, ue([192, 0, 2, 8], None), true),
        (v4, ue([0; 4], Some(a)), false),
        (v6, ue([192, 0, 2, 8], Some(a)), false),
        (v6, ue([192, 0, 2, 8], Some(b)), true),
        (v6, ue([192, 0, 2, 8], None), false),
        (StaticAddress::default(), ue([192, 0, 2, 8], Some(b)), false),
    ] {
        assert_eq!(fixed.differs_from(&ue), differs, "{fixed:?} {ue:?}");
    }
}

/// The subscription with these static addresses, for every IP type.
fn with_addresses(addresses: serde_json::Value) -> (u16, String) {
    configured(
        "internet",
        json!({
            "pduSessionTypes": {
                "defaultSessionType": "IPV4",
                "allowedSessionTypes": ["IPV4", "IPV6", "IPV4V6"],
            },
            "sscModes": { "defaultSscMode": "SSC_MODE_1" },
            "staticIpAddress": addresses,
        }),
    )
}

struct Rig {
    upf: pfcp_path::stand_in::StandInUpf,
    peers: nextgcore_sbi::server::SbiServer,
    seen: Seen1874,
    udm: nextgcore_sbi::server::SbiServer,
    answer: Answer,
    _config: Configured,
    _seeded: crate::context::SeededState,
}

/// A UPF with a tunnel for IPv6, a PCF, and a UDM whose answer the test sets.
async fn rig(_held: &crate::context::AmbientRestore<'_>, pools: &str) -> Rig {
    let seeded = crate::context::SeededState::track();
    let upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let config = Configured::new(pools, BOTH);
    let any = "127.0.0.1:0".parse().unwrap();
    let tunnel = CpTunnel::bind(any, Ipv4Addr::new(127, 0, 0, 9)).await;
    let tunnel = tunnel.unwrap();
    tunnel.works_for_test(&upf.client, true).await;
    cp_tunnel::set_global(Some(tunnel));
    let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    let (udm, _, answer, _) = udm_answering().await;
    Rig {
        upf,
        peers,
        seen,
        udm,
        answer,
        _config: config,
        _seeded: seeded,
    }
}

impl Rig {
    fn subscribed(&self, addresses: serde_json::Value) {
        *self.answer.lock().unwrap() = with_addresses(addresses);
    }

    async fn end(self) {
        side_effects_settled().await;
        self.peers.stop().await.ok();
        self.udm.stop().await.ok();
    }
}

async fn make(supi: &str, psi: u8, kind: u8) -> SbiResponse {
    handle_sm_context_create(&create(supi, psi, Some(kind), NEW)).await
}

async fn release(supi: &str) {
    for (reference, _) in contexts_of(supi) {
        let released = handle_sm_context_release(&reference, None).await;
        assert_eq!(released.status, 204);
    }
    side_effects_settled().await;
}

fn refused_for_now(resp: &SbiResponse) {
    let why = (500, "INSUFFICIENT_RESOURCES".to_string(), Some(26));
    assert_eq!(outcome(resp), why);
    assert!(short_timer(resp));
}

/// The UE, the UPF and the PCF are told the static address, and it is free after the session,
/// for the next one at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_gets_its_static_address_2732() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, POOLS).await;
    let supi = "imsi-001010000027321";
    let v4 = |a: &str| json!([{ "ipv4Addr": a }]);
    let both = json!([{ "ipv4Addr": "192.0.2.7" }, { "ipv6Addr": "2001:db8:9:1::5" }]);
    let in_a_pool = json!([{ "ipv6Prefix": "2001:db8:7:77::/64" }]);
    // The first address of the pool: the session has it already when the subscription is read.
    let first = Ipv4Addr::new(10, 60, 0, 2);
    // (subscription, type, IPv4 address, prefix); a prefix of `::` is one of the pool.
    let cases = [
        (v4("10.60.9.9"), IPV4, Some("10.60.9.9"), None),
        (v4("192.0.2.7"), IPV4, Some("192.0.2.7"), None),
        (v4("10.60.0.2"), IPV4, Some("10.60.0.2"), None),
        (
            both.clone(),
            IPV4V6,
            Some("192.0.2.7"),
            Some("2001:db8:9:1::"),
        ),
        (both.clone(), IPV4, Some("192.0.2.7"), None),
        (both, IPV6, None, Some("2001:db8:9:1::")),
        (in_a_pool, IPV6, None, Some("2001:db8:7:77::")),
        (v4("192.0.2.7"), IPV6, None, Some("::")),
    ];
    for (addresses, kind, v4, v6) in cases {
        let v4: Option<Ipv4Addr> = v4.map(|a| a.parse().unwrap());
        let v6: Option<Ipv6Addr> = v6.map(|a| a.parse().unwrap());
        rig.subscribed(addresses.clone());
        // Twice: the address is not kept back after the first session.
        for time in 0..2 {
            let what = format!("{addresses} {kind} {time}");
            rig.upf.clear_seen();
            rig.seen.lock().unwrap().clear();
            let resp = make(supi, 5, kind).await;
            let (got, cause, address) = accepted(&resp);
            assert_eq!((got, cause), (kind, None), "{what}");
            let binding = contexts_of(supi).remove(0).1;
            assert_eq!(binding.ue_ip, v4.map_or([0; 4], |a| a.octets()), "{what}");
            let prefix = match v6 {
                Some(any) if any.is_unspecified() => {
                    assert!(binding.ue_ipv6.is_some(), "{what}");
                    binding.ue_ipv6
                }
                other => other,
            };
            assert_eq!(binding.ue_ipv6, prefix, "{what}");
            let count = u32::from(v4.is_some());
            assert_eq!(in_use(), (count, Vec::from_iter(prefix)), "{what}");

            let policy = rig.seen.lock().unwrap().clone();
            let policy = policy.iter().find(|(_, u, _)| u.ends_with("/sm-policies"));
            let policy: serde_json::Value = serde_json::from_str(&policy.unwrap().2).unwrap();
            let told = v4.map_or(json!(null), |a| a.to_string().into());
            assert_eq!(policy["ipv4Address"], told, "{what}");
            let told = prefix.map_or(json!(null), |a| format!("{a}/64").into());
            assert_eq!(policy["ipv6AddressPrefix"], told, "{what}");

            let n4 = rig.upf.establishment_bodies().remove(0);
            let has = |part: &[u8]| n4.windows(part.len()).any(|w| w == part);
            if let Some(v4) = v4 {
                assert!(address.ends_with(&v4.octets()), "{what}");
                assert!(has(&v4.octets()), "{what}");
            }
            if v4 != Some(first) {
                assert!(!has(&first.octets()), "{what}: the one of the pool");
            }
            if let Some(v6) = prefix {
                assert!(has(&v6.octets()[..8]), "{what}");
            }
            release(supi).await;
            assert_eq!(in_use(), (0, vec![]), "{what}");
        }
    }
    rig.end().await;
}

/// A static address is with one session at a time. The next one is refused for a short time and
/// leaves nothing behind; the same session made again has the address again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_static_address_is_with_one_session_2732() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, POOLS).await;
    let (a, b) = ("imsi-001010000027322", "imsi-001010000027323");
    let fixed = Ipv4Addr::new(10, 60, 9, 9);
    let prefix: Ipv6Addr = "2001:db8:9:1::".parse().unwrap();
    let of_both = || (1, vec![prefix]);
    rig.subscribed(json!([{ "ipv4Addr": fixed }, { "ipv6Addr": prefix }]));

    assert_eq!(accepted(&make(a, 5, IPV4V6).await).0, IPV4V6);
    for kind in [IPV4, IPV6, IPV4V6] {
        refused_for_now(&make(b, 5, kind).await);
        side_effects_settled().await;
        assert!(contexts_of(b).is_empty());
        assert_eq!(in_use(), of_both(), "type {kind}");
    }
    // The IPv4 address alone is in use: the prefix that was taken first is free again.
    release(a).await;
    assert_eq!(accepted(&make(a, 5, IPV4).await).0, IPV4);
    refused_for_now(&make(b, 5, IPV4V6).await);
    side_effects_settled().await;
    assert_eq!(in_use(), (1, vec![]));

    // The other way round: IPv4 alone would not be what is subscribed.
    release(a).await;
    assert_eq!(accepted(&make(a, 5, IPV6).await).0, IPV6);
    refused_for_now(&make(b, 5, IPV4V6).await);
    side_effects_settled().await;
    assert_eq!(in_use(), (0, vec![prefix]));
    release(a).await;
    assert_eq!(accepted(&make(a, 5, IPV4).await).0, IPV4);

    // The same PDU session, made again.
    let again = make(a, 5, IPV4).await;
    assert_eq!(accepted(&again).2[1..], fixed.octets());
    side_effects_settled().await;
    assert_eq!(in_use(), (1, vec![]));
    assert_eq!(contexts_of(a).len(), 1);

    release(a).await;
    assert_eq!(accepted(&make(b, 5, IPV4V6).await).0, IPV4V6);
    assert_eq!(in_use(), of_both());
    release(b).await;
    rig.end().await;
}

/// A session with a static address does not need one of the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_static_address_needs_no_free_one_2732() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    // Five addresses for UEs.
    let rig = rig(&ambient, "[{subnet: 10.60.0.0/29}]").await;
    let (a, b) = ("imsi-001010000027324", "imsi-001010000027325");
    rig.subscribed(json!([]));
    for psi in 1..=5 {
        assert_eq!(accepted(&make(a, psi, IPV4).await).0, IPV4);
    }
    refused_for_now(&make(b, 5, IPV4).await);
    side_effects_settled().await;
    rig.subscribed(json!([{ "ipv4Addr": "192.0.2.7" }]));
    let made = make(b, 5, IPV4).await;
    assert_eq!(accepted(&made).2, [IPV4, 192, 0, 2, 7]);
    release(a).await;
    release(b).await;
    assert_eq!(in_use(), (0, vec![]));
    rig.end().await;
}

/// TS 23.501 §5.6.9.3: the SSC mode is 1 with a static address, whatever is subscribed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_static_address_means_ssc_mode_1_2732() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, POOLS).await;
    let supi = "imsi-001010000027326";
    let only_mode_2 = |addresses| {
        let (status, data) = with_addresses(addresses);
        *rig.answer.lock().unwrap() = (status, data.replace("SSC_MODE_1", "SSC_MODE_2"));
    };
    only_mode_2(json!([]));
    assert_eq!(make(supi, 5, IPV4).await.status, 403);
    side_effects_settled().await;
    only_mode_2(json!([{ "ipv4Addr": "192.0.2.7" }]));
    let made = make(supi, 5, IPV4).await;
    assert_eq!(accepted(&made).2, [IPV4, 192, 0, 2, 7]);
    let n1 = super::session_modification::part(&made, "n1SmMsg").unwrap();
    assert_eq!(n1[4] >> 4, 1, "the selected SSC mode");
    release(supi).await;
    rig.end().await;
}

/// A subscription whose static address cannot be read gives no session: another address would
/// be wrong, and nobody would notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unusable_static_address_refuses_the_session_2732() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, POOLS).await;
    let supi = "imsi-001010000027327";
    rig.subscribed(json!([{ "ipv4Addr": "none" }]));
    let refused = make(supi, 5, IPV4).await;
    assert!(refused.status >= 400, "{}", refused.status);
    side_effects_settled().await;
    assert!(contexts_of(supi).is_empty());
    assert_eq!(in_use(), (0, vec![]));
    rig.end().await;
}

/// A session of the state file keeps its static address, also one that no pool has.
#[tokio::test]
async fn a_static_address_survives_a_restart_2732() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let mut b = context::PolicyBinding::snapshot_default();
    b.supi = "imsi-001010000027328".into();
    b.psi = 5;
    b.pdu_session_type = IPV4V6;
    let fixed = Ipv4Addr::new(192, 0, 2, 7);
    let prefix: Ipv6Addr = "2001:db8:9:1::".parse().unwrap();
    (b.ue_ip, b.ue_ipv6) = (fixed.octets(), Some(prefix));
    b.dnn = "internet".into();
    b.sst = 1;
    let doc = json!({
        "version": 2,
        "pfcpSessions": { "27328-a": 0x2732u64 },
        "policyBindings": { "27328-a": b },
        "ipv4Allocations": [fixed],
    });
    let path = std::env::temp_dir().join(format!("smf-2732-{}.json", std::process::id()));
    std::fs::write(&path, doc.to_string()).unwrap();
    let mut ctx = context::SmfContext::default();
    let read = ctx.set_state_file(path.clone());
    let _ = std::fs::remove_file(&path);
    read.unwrap();
    assert!(!ctx.ipv4_pool.take(fixed));
    assert!(!ctx.ipv6_pool.take(prefix));
    assert!(ctx.ipv4_pool.take(Ipv4Addr::new(192, 0, 2, 8)));
}
