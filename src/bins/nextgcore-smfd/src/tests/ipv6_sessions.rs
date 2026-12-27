//! PDU sessions with IPv6 (#2668, #3052): their type, their prefix, and what each peer of the
//! SMF is told. The last test has a real UPF and packets both ways.

use super::iupf_e2e_tests::{bind_2152, has_net, n6_read, upf};
use super::session_modification::part;
use super::subscription::{configured, outcome, udm_answering};
use super::*;
use crate::cp_tunnel::CpTunnel;
use crate::pfcp_path::stand_in::{self, create_pdrs, StandInUpf, N4_STAND_IN_TEID};
use crate::pfcp_path::{find_ie, PfcpClient};
use n4_build::pfcp_ie as ie;
use serde_json::json;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

pub(super) const POOLS: &str = "[{subnet: 10.60.0.0/16}, {subnet: '2001:db8:7::/48'}]";
pub(super) const BOTH: &str = "[{dnn: internet, allowed: [IPV4V6]}]";
pub(super) const EITHER: &str = "[{dnn: internet, allowed: [IPV4, IPV6]}]";
pub(super) const V6_ONLY: &str = "[{dnn: internet, allowed: [IPV6]}]";
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};

fn prefix(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 7, n, 0, 0, 0, 0)
}

type Config = (
    address_pools::Ipv4Pools,
    ipv6_pools::Ipv6Pools,
    Vec<session_types::DnnTypes>,
);

/// `smf.session` and `smf.pdu_session_types` of a test, until this is dropped.
pub(super) struct Configured(Config);

impl Configured {
    pub(super) fn new(pools: &str, types: &str) -> Self {
        let pools = serde_yaml::from_str::<Vec<address_pools::SessionYaml>>(pools).unwrap();
        let (v4, v6) = address_pools::parse(&pools, true).unwrap();
        let types = session_types::parse(serde_yaml::from_str(types).unwrap()).unwrap();
        let mut new = Self((
            address_pools::Ipv4Pools::new(&v4),
            ipv6_pools::Ipv6Pools::new(&v6),
            types,
        ));
        new.swap();
        new
    }

    fn swap(&mut self) {
        let ctx = smf_self();
        let mut ctx = ctx.write().unwrap();
        std::mem::swap(&mut ctx.ipv4_pool, &mut self.0 .0);
        std::mem::swap(&mut ctx.ipv6_pool, &mut self.0 .1);
        std::mem::swap(&mut ctx.session_types, &mut self.0 .2);
    }
}

impl Drop for Configured {
    fn drop(&mut self) {
        self.swap();
        cp_tunnel::set_global(None);
    }
}

pub(super) fn types(yaml: &str) {
    let types = session_types::parse(serde_yaml::from_str(yaml).unwrap()).unwrap();
    smf_self().write().unwrap().session_types = types;
}

/// The IPv4 addresses and the prefixes that sessions have.
pub(super) fn in_use() -> (u32, Vec<Ipv6Addr>) {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    (ctx.ipv4_pool.active_count(), ctx.ipv6_pool.allocated())
}

/// A tunnel whose UPF has shown that it works, or not.
pub(super) async fn tunnel_to(client: &PfcpClient, works: bool) -> Arc<CpTunnel> {
    let any = "127.0.0.1:0".parse().unwrap();
    let tunnel = CpTunnel::bind(any, Ipv4Addr::new(127, 0, 0, 9)).await;
    let tunnel = tunnel.unwrap();
    tunnel.works_for_test(client, works).await;
    cp_tunnel::set_global(Some(tunnel.clone()));
    tunnel
}

/// A create with the PDU session type `requested`, or none.
pub(super) fn create(supi: &str, psi: u8, requested: Option<u8>, kind: &str) -> SbiRequest {
    let establish = gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST;
    let ies: Vec<u8> = [0xFF, 0xFF]
        .into_iter()
        .chain(requested.map(|t| 0x90 | t))
        .collect();
    let mut request = create_request(supi, psi, &n1(psi, 1, establish, &ies));
    let body = request.http.content.as_deref().unwrap();
    let mut body: serde_json::Value = serde_json::from_str(body).unwrap();
    body["requestType"] = kind.into();
    request.http.content = Some(body.to_string());
    request
}

/// The type, the 5GSM cause and the PDU address of an accept.
pub(super) fn accepted(resp: &SbiResponse) -> (u8, Option<u8>, Vec<u8>) {
    assert_eq!(resp.status, 201);
    let n1 = part(resp, "n1SmMsg").unwrap();
    assert_eq!(n1[3], 0xC2);
    let rules = usize::from(u16::from_be_bytes([n1[5], n1[6]]));
    let ambr = 7 + rules;
    let mut at = ambr + 1 + usize::from(n1[ambr]);
    let cause = (n1[at] == 0x59).then(|| n1[at + 1]);
    at += if cause.is_some() { 2 } else { 0 };
    assert_eq!(n1[at], 0x29);
    let len = usize::from(n1[at + 1]);
    (n1[4] & 7, cause, n1[at + 2..at + 2 + len].to_vec())
}

/// Whether a reject has the back-off timer of a shortage: 30 to 62 s, in units of 2 s.
pub(super) fn short_timer(resp: &SbiResponse) -> bool {
    let n1 = part(resp, "n1SmMsg").unwrap();
    n1.len() == 8 && n1[5..7] == [0x37, 1] && n1[7] >> 5 == 0b011 && n1[7] & 0x1F >= 15
}

/// The shortages counted so far: IPv4 addresses, prefixes, tunnels, UPFs for frames.
pub(super) fn shortages() -> [u64; 4] {
    let mut out = String::new();
    crate::session_metrics::render(&mut out);
    let of = |why: session_types::Shortage| {
        let series = format!(
            "smf_session_ip_shortages_total{{reason=\"{}\"}} ",
            why.name()
        );
        let line = out.lines().find_map(|l| l.strip_prefix(&series));
        line.unwrap().parse().unwrap()
    };
    session_types::Shortage::ALL.map(of)
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Is {
    /// The type, and the cause when it is not what the UE asked for.
    Made(u8, Option<u8>),
    Refused(u16, &'static str, u8),
}

/// The type of a session comes from what the DNN has, the UPF can and the subscription
/// allows; the UE is told its addresses, and why it does not have the type it wanted. What a
/// session does not have in the end is free again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_gets_the_type_it_may_have_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, "[]");
    let tunnel = tunnel_to(&stand_in.client, true).await;
    let (srv, _, answer, _) = udm_answering().await;

    use Is::*;
    let all = "IPV4 IPV6 IPV4V6";
    let not_supported = |cause| Refused(403, "PDUTYPE_NOT_SUPPORTED", cause);
    let not_subscribed = |cause| Refused(403, "PDUTYPE_DENIED", cause);
    let not_now = Refused(500, "INSUFFICIENT_RESOURCES", 26);
    let (v4, v6, both, no_type) = (Some(IPV4), Some(IPV6), Some(IPV4V6), None);
    let cases = [
        // The DNN has IPv4 alone without an entry.
        ("[]", true, all, both, Made(IPV4, Some(50))),
        ("[]", true, all, no_type, Made(IPV4, None)),
        ("[]", true, all, v6, not_supported(50)),
        // #2672: Unstructured and Ethernet are no IP types, also where all IP types are.
        ("[]", true, all, Some(4), not_supported(28)),
        ("[]", true, all, Some(5), not_supported(28)),
        (BOTH, true, all, Some(5), not_supported(28)),
        (V6_ONLY, true, all, Some(4), not_supported(28)),
        (BOTH, true, all, both, Made(IPV4V6, None)),
        (BOTH, true, all, v6, Made(IPV6, None)),
        (BOTH, true, all, v4, Made(IPV4, None)),
        (BOTH, true, all, no_type, Made(IPV4, None)),
        (V6_ONLY, true, all, both, Made(IPV6, Some(51))),
        (V6_ONLY, true, all, no_type, Made(IPV6, None)),
        (V6_ONLY, true, all, v4, not_supported(51)),
        (EITHER, true, all, both, Made(IPV4, None)),
        (EITHER, true, all, v6, Made(IPV6, None)),
        // An older UPF, or one that has not shown its tunnel to work yet. That is no limit of
        // the DNN: no #50, but what the subscription does not allow lasts.
        (BOTH, false, all, both, Made(IPV4, None)),
        (BOTH, false, all, v4, Made(IPV4, None)),
        (BOTH, false, all, v6, not_now),
        (V6_ONLY, false, all, v6, not_now),
        (V6_ONLY, false, all, both, not_now),
        (V6_ONLY, false, all, v4, not_supported(51)),
        (BOTH, false, "IPV4", both, Made(IPV4, Some(50))),
        (BOTH, false, "IPV4", v6, not_subscribed(50)),
        (BOTH, false, "IPV6", v4, not_subscribed(51)),
        ("[]", false, all, both, Made(IPV4, Some(50))),
        ("[]", false, all, v6, not_supported(50)),
        (BOTH, false, "IPV6", both, not_now),
        // The subscription narrows it, and does not widen it.
        (BOTH, true, "IPV4", both, Made(IPV4, Some(50))),
        (BOTH, true, "IPV4", v6, not_subscribed(50)),
        (BOTH, true, "IPV6", both, Made(IPV6, Some(51))),
        (BOTH, true, "IPV6", v4, not_subscribed(51)),
        // #2672: the DNN and the subscription have no IP version in common.
        ("[]", true, "IPV6", both, not_subscribed(28)),
        ("[]", true, "IPV6", v4, not_subscribed(28)),
        (V6_ONLY, true, "IPV4", v6, not_subscribed(28)),
        (BOTH, true, "ETHERNET", v4, not_subscribed(28)),
        (BOTH, true, "ETHERNET", v6, not_subscribed(28)),
    ];
    for (n, (config, works, subscribed, requested, expected)) in (0u16..).zip(cases) {
        let what = format!("{n}: {config} {works} {subscribed} {requested:?}");
        types(config);
        tunnel.works_for_test(&stand_in.client, works).await;
        let mut allowed = subscribed.split(' ');
        let data = json!({ "pduSessionTypes": {
            "defaultSessionType": allowed.next(),
            "allowedSessionTypes": allowed.collect::<Vec<_>>(),
        }});
        *answer.lock().unwrap() = configured("internet", data);
        let before = in_use();
        let supi = format!("imsi-0010100000268{n:02}");
        let request = create(&supi, 5, requested, "INITIAL_REQUEST");
        let resp = handle_sm_context_create(&request).await;
        let Made(kind, cause) = expected else {
            let (status, error, gsm) = outcome(&resp);
            assert_eq!(short_timer(&resp), expected == not_now, "{what}");
            assert_eq!(
                Refused(status, leaked(error), gsm.unwrap()),
                expected,
                "{what}"
            );
            assert_eq!(in_use(), before, "{what}");
            assert_eq!(tunnel.open_for_test().1, 0, "{what}");
            continue;
        };
        let (reference, binding) = super::session_release::contexts_of(&supi).remove(0);
        let (v4, v6) = (Ipv4Addr::from(binding.ue_ip), binding.ue_ipv6);
        let interface = [&[kind][..], &ndp::UE_INTERFACE_ID].concat();
        let address = match kind {
            IPV4 => [&[IPV4][..], &v4.octets()].concat(),
            IPV6 => interface,
            _ => [&interface[..], &v4.octets()].concat(),
        };
        assert_eq!(accepted(&resp), (kind, cause, address), "{what}");
        assert_eq!(binding.pdu_session_type, kind, "{what}");
        assert_eq!(
            (v4.is_unspecified(), v6.is_none()),
            (kind == IPV6, kind == IPV4),
            "{what}"
        );
        let expected = (u32::from(kind != IPV6), Vec::from_iter(v6));
        assert_eq!(in_use(), expected, "{what}");
        let open = tunnel.open_for_test();
        assert_eq!(open.0, Vec::from_iter(binding.router), "{what}");
        assert_eq!(open.1, usize::from(kind != IPV4), "{what}");

        // The UE takes the session over: the same answer.
        let request = create(&supi, 5, requested, "EXISTING_PDU_SESSION");
        let again = handle_sm_context_create(&request).await;
        let cause = requested.filter(|t| *t != kind).and(cause);
        assert_eq!(accepted(&again).1, cause, "{what}");
        assert_eq!(accepted(&again).2, accepted(&resp).2, "{what}");

        assert_eq!(
            handle_sm_context_release(&reference, None).await.status,
            204
        );
        assert_eq!(in_use(), (0, vec![]), "{what}");
        assert_eq!(tunnel.open_for_test().1, 0, "{what}");
        side_effects_settled().await;
    }
    srv.stop().await.ok();
}

fn leaked(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// A session that the UPF does not take leaves nothing behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_create_leaves_no_prefix_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let tunnel = tunnel_to(&stand_in.client, true).await;
    let supi = "imsi-001010000026691";
    let make = |psi| {
        let request = create(supi, psi, Some(IPV4V6), "INITIAL_REQUEST");
        async move { handle_sm_context_create(&request).await }
    };
    // The UPF gives no F-TEID for what comes from the SMF.
    stand_in.omit_router_end(true);
    assert_eq!(make(8).await.status, 504);
    side_effects_settled().await;
    let settled = || in_use() == (0, vec![]);
    super::session_release::until("the session is deleted", settled).await;
    assert_eq!(tunnel.open_for_test().1, 0);
    assert!(super::session_release::contexts_of(supi).is_empty());
}

/// When there is no prefix, or no IPv4 address, the UE gets the other one without a cause, and
/// can ask for the missing one in a session of its own: refused for a short time, then made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_gets_the_other_ip_version_later_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    // One prefix, and five IPv4 addresses.
    let _config = Configured::new(
        "[{subnet: 10.60.0.0/29}, {subnet: '2001:db8:7::/63'}]",
        BOTH,
    );
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let make = |ue: u32, psi, kind| {
        let request = create(
            &format!("imsi-0010100000267{ue:02}"),
            psi,
            Some(kind),
            "INITIAL_REQUEST",
        );
        async move { handle_sm_context_create(&request).await }
    };
    let release = |ue: u32| async move {
        let supi = format!("imsi-0010100000267{ue:02}");
        let (reference, _) = super::session_release::contexts_of(&supi).remove(0);
        assert_eq!(
            handle_sm_context_release(&reference, None).await.status,
            204
        );
    };
    let before = shortages();
    let since = || {
        let now = shortages();
        [0, 1, 2].map(|n| now[n] - before[n])
    };

    assert_eq!(accepted(&make(1, 5, IPV4V6).await).0, IPV4V6);
    let alone = accepted(&make(2, 5, IPV4V6).await);
    assert_eq!((alone.0, alone.1), (IPV4, None));
    assert_eq!(since(), [0, 1, 0]);
    let refused = make(2, 6, IPV6).await;
    let insufficient = "INSUFFICIENT_RESOURCES".to_string();
    assert_eq!(outcome(&refused), (500, insufficient.clone(), Some(26)));
    assert!(short_timer(&refused));
    assert_eq!(since(), [0, 2, 0]);
    assert_eq!(in_use(), (2, vec![prefix(1)]));

    // The operator adds a subnet.
    let one_prefix = |subnet: &str| {
        let subnets = serde_yaml::from_str::<Vec<_>>(&format!("[{{subnet: '{subnet}'}}]"));
        let subnets = address_pools::parse(&subnets.unwrap(), true).unwrap().1;
        smf_self().write().unwrap().ipv6_pool = ipv6_pools::Ipv6Pools::new(&subnets);
    };
    one_prefix("2001:db8:8::/63");
    let beside = accepted(&make(2, 6, IPV6).await);
    assert_eq!((beside.0, beside.1), (IPV6, None));
    let mut both = super::session_release::contexts_of("imsi-001010000026702");
    both.sort_by_key(|(_, b)| b.psi);
    let types = [&both[0].1, &both[1].1].map(|b| (b.pdu_session_type, b.ue_ipv6.is_some()));
    assert_eq!(types, [(IPV4, false), (IPV6, true)]);

    // The other way round: no IPv4 address, and then neither.
    one_prefix("2001:db8:9::/63");
    for ue in 3..=5 {
        assert_eq!(accepted(&make(ue, 5, IPV4).await).0, IPV4);
    }
    let alone = accepted(&make(6, 5, IPV4V6).await);
    assert_eq!((alone.0, alone.1), (IPV6, None));
    assert_eq!(since(), [1, 2, 0]);
    let refused = make(7, 5, IPV4V6).await;
    assert_eq!(outcome(&refused), (500, insufficient, Some(26)));
    assert!(short_timer(&refused));
    assert_eq!(since(), [2, 3, 0]);
    assert!(super::session_release::contexts_of("imsi-001010000026707").is_empty());
    release(3).await;
    assert_eq!(accepted(&make(6, 6, IPV4).await).0, IPV4);
    side_effects_settled().await;
}

/// Where sessions are spread over the pool, one with IPv6 goes to a UPF that has the tunnel.
/// Else it goes where every session goes, or has no IPv6.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_ipv6_gets_a_upf_that_has_the_tunnel_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let mut upfs = Vec::new();
    for port in [9, 10, 11] {
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        upfs.push(PfcpClient::associated_for_test(socket.clone(), at).await);
    }
    pfcp_path::set_global_pool(upfs.clone());
    let _config = Configured::new(POOLS, BOTH);
    let tunnel = tunnel_to(&upfs[0], false).await;
    let chosen = || async {
        let from = |pool| upf_with_tunnel(&tunnel, pool);
        [from(false).await, from(true).await].map(|upf| upf.map(|u| u.peer()))
    };
    let [first, _, last] = [0, 1, 2].map(|n| Some(upfs[n].peer()));
    assert_eq!(chosen().await, [None, None]);
    tunnel.works_for_test(&upfs[2], true).await;
    assert_eq!(chosen().await, [None, last]);
    // Two that can: the less loaded one.
    tunnel.works_for_test(&upfs[0], true).await;
    assert_eq!(chosen().await, [first, first]);
    upfs[0].set_assoc_state_for_test(true, Some(90), None).await;
    upfs[2].set_assoc_state_for_test(true, Some(10), None).await;
    assert_eq!(chosen().await[1], last);
    upfs[2].set_assoc_state_for_test(false, None, None).await;
    assert_eq!(chosen().await[1], first);
    pfcp_path::clear_global_upf_for_test();
}

/// A UPF that is lost confirms no deletion: the prefixes of its sessions, and of a deletion
/// that it has not confirmed, are kept until its next association, and rest from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prefix_of_a_lost_upf_rests_from_its_next_association_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let supi = "imsi-001010000026694";
    for psi in [5, 6] {
        let request = create(supi, psi, Some(IPV4V6), "INITIAL_REQUEST");
        assert_eq!(handle_sm_context_create(&request).await.status, 201);
    }
    side_effects_settled().await;
    // One is released while the UPF hears nothing.
    let contexts = super::session_release::contexts_of(supi);
    let (of_5, six) = contexts.iter().partition::<Vec<_>, _>(|(_, b)| b.psi == 5);
    let deleted = of_5[0].1.ue_ipv6.unwrap();
    let live = six[0].1.ue_ipv6.unwrap();
    let seid = smf_n4_seid_for(&of_5[0].0);
    drop(n4_release::Deletion::begin(seid, 7, of_5[0].1.ue_address()));
    complete_sm_context_release(&of_5[0].0);
    assert_eq!(in_use().1.len(), 2);

    n4_release::sessions_lost(&stand_in.client, "a test");
    stand_in.client.teardown_association("a test").await;
    complete_sm_context_release(&six[0].0);
    let resting = || {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut resting: Vec<_> = ctx.ipv6_pool.resting().into_iter().map(|r| r.0).collect();
        resting.sort();
        resting
    };
    let mut both = vec![deleted, live];
    both.sort();
    // The IPv4 addresses are free, as before.
    assert_eq!(in_use(), (0, both.clone()));
    assert!(resting().is_empty());
    let kept = n4_release::snapshot();
    assert_eq!(kept.iter().filter(|p| p.away).count(), 2);
    let mut out = String::new();
    n4_release::render(&mut out);
    assert!(out.contains("\nsmf_n4_deletions_unconfirmed 0\n"), "{out}");

    stand_in.client.associate().await.unwrap();
    assert_eq!((in_use(), resting()), ((0, vec![]), both));
    assert!(n4_release::snapshot().iter().all(|p| !p.away));
}

pub(super) fn u32_of(v: Option<&[u8]>) -> u32 {
    u32::from_be_bytes(v.unwrap().try_into().unwrap())
}

pub(super) fn id_of(rule: &[u8], kind: u16) -> u16 {
    let v = find_ie(rule, kind).unwrap();
    u16::from_be_bytes(v.try_into().unwrap())
}

/// Every top-level IE of this type.
pub(super) fn all_of(body: &[u8], kind: u16) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(head) = body.get(at..at + 4) {
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if head[..2] == kind.to_be_bytes() {
            found.push(&body[at + 4..at + 4 + len]);
        }
        at += 4 + len;
    }
    found
}

/// How many of the rules that a session is made with are for what this SMF sends to the UE.
pub(super) fn from_smf_rules(establishment: &[u8]) -> usize {
    let pdrs = create_pdrs(establishment).into_iter();
    pdrs.filter(|p| id_of(p, ie::PDR_ID) == FROM_ROUTER_PDR_ID)
        .count()
}

/// What the UPF, the PCF and the EASDF are told of a session with both, and of one with IPv6
/// alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_peer_gets_the_prefix_in_its_own_form_3052() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in: StandInUpf = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let tunnel = tunnel_to(&stand_in.client, true).await;
    let (nrf, easdf_srv, asked) = easdf::tests::spawn_nrf_and_easdf().await;
    let policy = json!({ "smPolicyId": "pol-2668" });
    let (pcf, policies) = spawn_recording_pcf_with(Ok(policy)).await;
    let supi = "imsi-001010000026692";
    let v4 = Ipv4Addr::new(10, 60, 0, 2);

    for (n, requested, v4) in [(1, IPV4V6, Some(v4)), (2, IPV6, None)] {
        stand_in.clear_seen();
        policies.lock().unwrap().clear();
        asked.lock().unwrap().clear();
        let psi = 4 + n as u8;
        let request = create(supi, psi, Some(requested), "INITIAL_REQUEST");
        let made = handle_sm_context_create(&request).await;
        assert_eq!(made.status, 201);
        let binding = lookup_policy_binding_by(supi, psi).unwrap();
        let six = prefix(n);
        assert_eq!(binding.ue_ipv6, Some(six));

        // TS 29.512 §5.6.2.3: SmPolicyContextData, TS 29.571: Ipv6Prefix.
        let policies = policies.lock().unwrap();
        let context = &policies[0].1;
        assert_eq!(context["ipv6AddressPrefix"], format!("{six}/64"));
        assert_eq!(context["ipv4Address"], json!(v4));
        assert_eq!(
            context["pduSessionType"],
            if n == 1 { "IPV4V6" } else { "IPV6" }
        );
        // TS 29.556 §6.1.6.2.2: DnsContextCreateData.
        let asked = asked.lock().unwrap();
        let created = asked
            .iter()
            .find(|(method, uri, _)| method == "POST" && uri.contains("/dns-contexts"));
        let created: serde_json::Value = serde_json::from_str(&created.unwrap().2).unwrap();
        assert_eq!(created["ueIpv6Prefix"], format!("{six}/64"));
        assert_eq!(created["ueIpv4Addr"], json!(v4));

        // The UE is told the EASDF's address that it can ask: in the accept (TS 24.008
        // §10.5.6.3, containers 000DH and 0003H), and over IPv6 by its router.
        let told = part(&made, "n1SmMsg").unwrap();
        let told = |a: &[u8]| told.windows(a.len()).any(|w| w == a);
        let easdf_v6: Ipv6Addr = easdf::tests::EASDF_ADDRESS_V6.parse().unwrap();
        assert!(told(&[&[0, 3, 16][..], &easdf_v6.octets()].concat()));
        assert_eq!(told(&[0, 0x0D, 4, 10, 60, 0, 53]), v4.is_some());
        assert_eq!(
            tunnel.router_for_test(binding.router.unwrap()).dns,
            [easdf_v6]
        );

        let body = stand_in.establishment_bodies().remove(0);
        let pdrs = create_pdrs(&body);
        let pdr = |id: u16| {
            let mut found = pdrs.iter().filter(|p| id_of(p, ie::PDR_ID) == id);
            *found.next().unwrap_or_else(|| panic!("PDR {id:#x}"))
        };
        let pdi = |id| find_ie(pdr(id), ie::PDI).unwrap();
        // TS 29.244 §8.2.62: V6, V4, S/D; a /64 without a length.
        for (id, destination) in [(1, 0), (2, 4)] {
            let flags = 1 | u8::from(v4.is_some()) << 1 | destination;
            let octets = v4.map(|a| a.octets().to_vec()).unwrap_or_default();
            let ue_ip = [&[flags][..], &octets, &six.octets()].concat();
            assert_eq!(
                find_ie(pdi(id), ie::UE_IP_ADDRESS),
                Some(&ue_ip[..]),
                "{id}"
            );
        }
        // To the router: the F-TEID of PDR 1, ahead of it, and no usage counted.
        assert_eq!(find_ie(pdi(0x10), ie::SOURCE_INTERFACE), Some(&[0][..]));
        assert_eq!(find_ie(pdi(0x10), ie::F_TEID), find_ie(pdi(1), ie::F_TEID));
        assert_eq!(u32_of(find_ie(pdr(0x10), ie::PRECEDENCE)), 0);
        assert_eq!(all_of(pdi(0x10), ie::SDF_FILTER).len(), 3);
        assert_eq!(find_ie(pdr(0x10), ie::URR_ID), None);
        let far = |id: u32| {
            let fars = all_of(&body, ie::CREATE_FAR);
            let mut found = fars
                .into_iter()
                .filter(|f| u32_of(find_ie(f, ie::FAR_ID)) == id);
            found.next().unwrap()
        };
        let to = find_ie(
            far(u32_of(find_ie(pdr(0x10), ie::FAR_ID))),
            ie::FORWARDING_PARAMETERS,
        );
        assert_eq!(
            find_ie(to.unwrap(), ie::DESTINATION_INTERFACE),
            Some(&[3][..])
        );
        let ends = binding.router.unwrap();
        let ohc = [&[1, 0][..], &ends.smf_teid.to_be_bytes(), &[127, 0, 0, 9]].concat();
        assert_eq!(
            find_ie(to.unwrap(), ie::OUTER_HEADER_CREATION),
            Some(&ohc[..])
        );
        // From the router: an F-TEID of its own, and the FAR of the downlink.
        assert_eq!(find_ie(pdi(0x11), ie::SOURCE_INTERFACE), Some(&[3][..]));
        assert_eq!(find_ie(pdi(0x11), ie::F_TEID), Some(&[5][..]));
        assert_eq!(find_ie(pdr(0x11), ie::FAR_ID), find_ie(pdr(2), ie::FAR_ID));
        assert_eq!(find_ie(pdr(0x11), ie::URR_ID), None);
        assert_eq!(ends.upf_teid, N4_STAND_IN_TEID);
    }
    nrf.stop().await.ok();
    easdf_srv.stop().await.ok();
    pcf.stop().await.ok();
}

/// The EPS side of the SMF has IPv4 alone: a session with IPv6 gets no EPS bearer ID, without
/// which the AMF does not hand it over to EPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_ipv6_stays_in_5gs_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let (amf, port, posts) = super::session_release::amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    for (psi, requested, asked) in [(5, IPV4, 1), (6, IPV4V6, 1), (7, IPV6, 1)] {
        let mut request = create(
            "imsi-001010000026696",
            psi,
            Some(requested),
            "INITIAL_REQUEST",
        );
        let body = request.http.content.as_deref().unwrap();
        let mut body: serde_json::Value = serde_json::from_str(body).unwrap();
        body["smContextStatusUri"] = format!("http://127.0.0.1:{port}/status").into();
        request.http.content = Some(body.to_string());
        assert_eq!(handle_sm_context_create(&request).await.status, 201);
        side_effects_settled().await;
        let ebis = super::session_release::sent(&posts, "/assign-ebi").len();
        assert_eq!(ebis, asked, "{requested}");
    }
    amf.stop().await.ok();
}

/// After a restart the solicitations of the sessions from the state file are answered.
#[tokio::test]
async fn a_restored_session_has_its_router_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    smf_context_init(64, 256, 512);
    let ends = cp_tunnel::Ends {
        smf_teid: 7,
        upf_teid: 8,
        upf: Ipv4Addr::new(192, 0, 2, 7),
    };
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        for (reference, router) in [("2668-a", Some(ends)), ("2668-b", None)] {
            let mut b = context::PolicyBinding::snapshot_default();
            b.ue_ipv6 = router.map(|_| prefix(9));
            b.router = router;
            bindings.insert(reference.to_string(), b);
        }
    }
    let any = "127.0.0.1:0".parse().unwrap();
    let tunnel = CpTunnel::bind(any, Ipv4Addr::LOCALHOST).await.unwrap();
    restore_routers(&tunnel);
    assert_eq!(tunnel.open_for_test(), (vec![ends], 1));
}

/// Neither the prefix nor the address is in the log at info and above.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_has_no_address_of_a_ue_2668() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    assert!(nextgcore_core::test_log::init());
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(
        "[{subnet: 10.77.88.0/24}, {subnet: '2001:db8:7788::/48'}]",
        BOTH,
    );
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let watches = ["10.77.88.2", "2001:db8:7788:1"].map(nextgcore_core::test_log::watch);
    let supi = "imsi-001010000026693";
    let request = create(supi, 5, Some(IPV4V6), "INITIAL_REQUEST");
    assert_eq!(handle_sm_context_create(&request).await.status, 201);
    let (reference, binding) = super::session_release::contexts_of(supi).remove(0);
    let ue = (Ipv4Addr::from(binding.ue_ip).to_string(), binding.ue_ipv6);
    let expected = "2001:db8:7788:1::".parse().ok();
    assert_eq!(ue, ("10.77.88.2".to_string(), expected));
    assert_eq!(
        handle_sm_context_release(&reference, None).await.status,
        204
    );
    side_effects_settled().await;
    for watch in watches {
        let mut lines = watch.records();
        lines.retain(|r| !r.starts_with("DEBUG ") && !r.starts_with("TRACE "));
        assert_eq!(lines, Vec::<String>::new());
    }
}

/// IPv6 needs its subnet and the address of the tunnel, and is off in what is shipped.
#[test]
fn the_configuration_of_ipv6_is_checked_2668() {
    let path = std::env::temp_dir().join(format!("smf-2668-{}.yaml", std::process::id()));
    let load = |parts: [&str; 3]| {
        std::fs::write(&path, format!("smf:\n{}", parts.concat())).unwrap();
        let config = load_config(path.to_str().unwrap());
        std::fs::remove_file(&path).unwrap();
        config
    };
    let subnet = "  session:\n    - subnet: 2001:db8:7::/48\n";
    let types = "  pdu_session_types:\n    - dnn: internet\n      allowed: [IPV4V6]\n";
    let gtpu = "  gtpu:\n    server:\n      - address: 10.0.0.7\n";
    let config = load([subnet, types, gtpu]).unwrap();
    assert_eq!(config.gtpu_addr, Some(Ipv4Addr::new(10, 0, 0, 7)));
    assert_eq!(config.pools.1.len(), 1);
    // Off: no socket, and no prefix.
    let config = load([subnet, "", gtpu]).unwrap();
    assert!(config.gtpu_addr.is_none() && config.pools.1.is_empty());
    let by_name = "  gtpu:\n    server:\n      - address: '2001:db8::7'\n";
    for wrong in [
        [subnet, types, ""],
        [subnet, types, by_name],
        ["", types, gtpu],
        [
            subnet,
            "  pdu_session_types:\n    - allowed: [UNSTRUCTURED]\n",
            gtpu,
        ],
    ] {
        let error = load(wrong).err().unwrap().to_string();
        assert!(error.contains("smf.pdu_session_types"), "{error}");
    }
}

/// An IPv6 UDP packet.
pub(super) fn udp(from: Ipv6Addr, to: Ipv6Addr) -> Vec<u8> {
    let head = [
        &[0x60, 0, 0, 0, 0, 8, 17, 64][..],
        &from.octets(),
        &to.octets(),
    ]
    .concat();
    [&head[..], &[0x13, 0x8C, 0x9C, 0x40, 0, 8, 0, 0]].concat()
}

/// A G-PDU from the gNB, on QoS flow `qfi`.
pub(super) fn from_gnb(teid: u32, qfi: u8, packet: &[u8]) -> Vec<u8> {
    use nextgcore_gtp::v1::types::{PduSessionContainer, UlPduSessionInformation};
    let c = PduSessionContainer::Ul(UlPduSessionInformation {
        qfi,
        ..Default::default()
    });
    nextgcore_upfd::data_plane::build_relay_gpdu(teid, Some(&c.encode_content()), packet).unwrap()
}

/// A UPF that has shown its tunnel to work, and this SMF's side of it.
pub(super) struct RealUpf {
    pub(super) upf: super::iupf_e2e_tests::Upf,
    pub(super) tunnel: Arc<CpTunnel>,
    stop: Arc<AtomicBool>,
    watching: tokio::task::JoinHandle<()>,
    others: [tokio::task::JoinHandle<()>; 2],
}

impl RealUpf {
    pub(super) async fn start() -> Self {
        let upf = upf(41).await;
        let n4 = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = Arc::new(PfcpClient::new(n4.clone(), upf.pfcp, [127, 0, 0, 1]));
        let listener = spawn_pfcp_listener(n4, vec![client.clone()]);
        pfcp_path::set_global_pool(vec![client.clone()]);
        client.associate().await.unwrap();

        let (free, own) = bind_2152(43).await;
        drop(free);
        let tunnel = CpTunnel::bind((own, 2152).into(), own).await.unwrap();
        cp_tunnel::set_global(Some(tunnel.clone()));
        let serving = tokio::spawn(tunnel.clone().serve());
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let stopped = move || stopped.load(Ordering::SeqCst);
        let watching = tokio::spawn(cp_tunnel::watch(tunnel.clone(), client.clone(), 0, stopped));
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while !tunnel.works(&client).await {
            assert!(std::time::Instant::now() < end, "the UPF's tunnel works");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Self {
            upf,
            tunnel,
            stop,
            watching,
            others: [serving, listener],
        }
    }

    pub(super) async fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        self.watching.await.unwrap();
        self.others.iter().for_each(|task| task.abort());
        pfcp_path::clear_global_upf_for_test();
    }
}

/// A gNB, with the TEID it gave the session.
pub(super) struct Gnb(
    pub(super) tokio::net::UdpSocket,
    pub(super) Ipv4Addr,
    pub(super) u32,
);

impl Gnb {
    /// The next packet on its TEID that is `expected`.
    pub(super) async fn gets(&self, what: &str, expected: impl Fn(&[u8]) -> bool) -> Vec<u8> {
        let wait = Duration::from_secs(10);
        let got = tokio::time::timeout(wait, async {
            loop {
                if let Some(packet) = self.next().await {
                    if expected(&packet) {
                        return packet;
                    }
                }
            }
        });
        got.await.unwrap_or_else(|_| panic!("{what}"))
    }

    /// The packet in the next datagram, if that is a G-PDU on its TEID.
    async fn next(&self) -> Option<Vec<u8>> {
        let mut buf = [0u8; 2048];
        let (len, _) = self.0.recv_from(&mut buf).await.unwrap();
        let teid = self.2.to_be_bytes();
        if buf[1] != 0xff || buf[4..8] != teid {
            return None;
        }
        // The IPv6 packet is what is at the end: its length says where it begins.
        (8..len.saturating_sub(39))
            .find(|at| {
                let payload = usize::from(u16::from_be_bytes([buf[at + 4], buf[at + 5]]));
                buf[*at] >> 4 == 6 && at + 40 + payload == len
            })
            .map(|at| buf[at..len].to_vec())
    }

    async fn gets_nothing(&self) {
        let quiet = tokio::time::timeout(Duration::from_millis(400), async {
            while self.next().await.is_none() {}
        });
        assert!(quiet.await.is_err(), "a packet for an idle UE");
    }
}

pub(super) fn is_advertisement(packet: &[u8], six: Ipv6Addr) -> bool {
    packet[6] == 58 && packet[40] == 134 && packet.windows(16).any(|w| w == six.octets())
}

/// The whole way with a real UPF: it shows that its tunnel works, the UE gets its prefix
/// unasked and when it asks, its packets go out and the answers come back, also after a
/// change of the gNB, and nothing is sent to it while it is idle.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packets_go_both_ways_through_a_real_upf_2668() {
    const TEST: &str = "packets_go_both_ways_through_a_real_upf_2668";
    if ![41, 42, 43].into_iter().all(|net| has_net(net, TEST)) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    iupf::set(None);
    let _config = Configured::new(POOLS, BOTH);
    let real = RealUpf::start().await;
    let (upf, tunnel) = (&real.upf, &real.tunnel);

    let mut last = None;
    for (n, requested) in [(1, IPV4V6), (2, IPV6)] {
        let supi = format!("imsi-00101000002669{}", 3 + n);
        let request = create(&supi, 5, Some(requested), "INITIAL_REQUEST");
        assert_eq!(handle_sm_context_create(&request).await.status, 201);
        let (reference, binding) = super::session_release::contexts_of(&supi).remove(0);
        let six = prefix(n);
        assert_eq!(binding.ue_ipv6, Some(six));
        let (n3, _) = lookup_upf_ul_endpoint(&reference).unwrap();
        let seid = lookup_upf_seid(&reference).unwrap();
        wait_until(|| upf.dp.sessions.find_by_seid(seid).is_some()).await;
        let update = |body: serde_json::Value, n2: Option<Vec<u8>>| {
            let request = ho_update(&reference, body, n2);
            let reference = reference.clone();
            async move { handle_sm_context_update(&reference, &request).await.status }
        };
        let transfer =
            |kind: &str| json!({ "n2SmInfoType": kind, "n2SmInfo": { "contentId": "n2SmInfo" } });

        let (socket, ip) = bind_2152(42).await;
        let gnb = Gnb(socket, ip, 0x700 + u32::from(n));
        let setup = |gnb: &Gnb| {
            n2_transfer::golden::setup_response_octets((gnb.2, gnb.1.octets()), &[binding.qfi], &[])
        };
        assert_eq!(
            update(transfer("PDU_RES_SETUP_RSP"), Some(setup(&gnb))).await,
            200
        );
        let advertised = |p: &[u8]| is_advertisement(p, six);
        gnb.gets("the prefix, unasked", advertised).await;

        let ue_link: Ipv6Addr = "fe80::2".parse().unwrap();
        let ask = ndp::packet(
            ue_link,
            "ff02::2".parse().unwrap(),
            vec![133, 0, 0, 0, 0, 0, 0, 0],
        );
        let mut solicit = vec![135, 0, 0, 0, 0, 0, 0, 0];
        solicit.extend(ndp::ROUTER.octets());
        let who = ndp::packet(ue_link, "ff02::1:ff00:1".parse().unwrap(), solicit);
        let send = |packet: &[u8]| {
            let d = from_gnb(n3, binding.qfi, packet);
            let to = (upf.ip, 2152);
            let gnb = &gnb;
            async move { gnb.0.send_to(&d, to).await.unwrap() }
        };
        send(&ask).await;
        let answer = gnb.gets("the prefix, asked for", advertised).await;
        assert_eq!(
            answer,
            ndp::answer(&ask, &router_of(six, Default::default())).unwrap()
        );
        send(&who).await;
        gnb.gets("a Neighbor Advertisement", |p| p[40] == 136).await;

        // The UE's own packets, with an interface identifier that it chose.
        let ue = Ipv6Addr::from_bits(six.to_bits() | 0x1234_5678_9abc_def0);
        let server: Ipv6Addr = "2001:db8:99::1".parse().unwrap();
        send(&udp(ue, server)).await;
        assert_eq!(n6_read(upf.n6.1).await, Some(udp(ue, server)));
        let downlink = udp(server, ue);
        let to_n6 = || unsafe { libc::write(upf.n6.1, downlink.as_ptr().cast(), downlink.len()) };
        assert_eq!(to_n6(), downlink.len() as isize);
        gnb.gets("the server's packet", |p| p == downlink).await;

        // The UE moves to another gNB, and the router's packets with it.
        let (socket, ip) = bind_2152(42).await;
        let target = Gnb(socket, ip, 0x780 + u32::from(n));
        let switch = n2_transfer::golden::path_switch_request_octets(
            (target.2, target.1.octets()),
            &[binding.qfi],
            false,
        );
        assert_eq!(update(transfer("PATH_SWITCH_REQ"), Some(switch)).await, 200);
        send(&ask).await;
        target.gets("the prefix at the target", advertised).await;

        // Idle: the advertisement is dropped. The next one comes with the tunnel.
        assert_eq!(
            update(json!({ "upCnxState": "DEACTIVATED" }), None).await,
            200
        );
        tunnel.advertise(binding.router.unwrap().smf_teid).await;
        target.gets_nothing().await;
        assert_eq!(
            update(json!({ "upCnxState": "ACTIVATING" }), None).await,
            200
        );
        target.gets_nothing().await;
        assert_eq!(
            update(transfer("PDU_RES_SETUP_RSP"), Some(setup(&target))).await,
            200
        );
        target.gets("the prefix, active again", advertised).await;

        assert_eq!(
            handle_sm_context_release(&reference, None).await.status,
            204
        );
        side_effects_settled().await;
        assert_eq!(tunnel.open_for_test().1, 0, "the tunnel is closed");
        last = Some(seid);
    }
    wait_until(|| upf.dp.sessions.find_by_seid(last.unwrap()).is_none()).await;
    assert_eq!(upf.sessions.load(Ordering::SeqCst), 0);

    real.stop().await;
}
