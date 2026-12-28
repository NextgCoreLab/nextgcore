//! Framed routes (#3563, TS 23.501 §5.6.14).

use super::ipv6_sessions::{all_of, id_of, in_use, Configured};
use super::session_release::{amf, contexts_of, sent, until, Posts};
use super::subscription::{configured, outcome, udm_answering, Answer, Calls};
use super::*;
use crate::cp_tunnel::CpTunnel;
use crate::framed_routes::{completed, FramedRoutes, Held, Route};
use crate::pfcp_path::{find_ie, pfcp_message_type as n4, stand_in, PfcpClient};
use n4_build::{pfcp_ie as ie, PdrParams, SessionModificationParams};
use nextgcore_pfcp::types::UpFunctionFeatures;
use policy::pdu_session_type::{ETHERNET, IPV4, IPV4V6, IPV6};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

const POOLS: &str = "[{subnet: 10.60.0.0/16, dnn: internet}, {subnet: 10.70.0.0/16, dnn: iot}, \
                     {subnet: '2001:db8:7::/48'}]";
const TYPES: &str = "[{dnn: internet, allowed: [IPV4V6]}]";

fn routes(texts: &[&str]) -> FramedRoutes {
    texts.iter().map(|t| Route::parse(t).unwrap()).collect()
}

/// As the UDM has them.
pub(super) fn lists(v4: &[&str], v6: &[&str]) -> Value {
    let of = |member: &str, texts: &[&str]| -> Vec<Value> {
        texts.iter().map(|t| json!({ member: t })).collect()
    };
    json!({
        "ipv4FrameRouteList": of("ipv4Mask", v4),
        "ipv6FrameRouteList": of("ipv6Prefix", v6),
    })
}

#[test]
fn the_routes_of_a_subscription_are_read_3563() {
    let of = |v: Value| FramedRoutes::of(&v).0;
    assert!(of(json!({})).is_empty());
    assert!(of(json!({ "ipv4FrameRouteList": null, "ipv6FrameRouteList": "no" })).is_empty());
    // The order and the host bits say nothing.
    let read = of(lists(
        &[
            "192.168.9.0/24",
            "192.168.1.7/24",
            "192.168.9.0/24",
            "0.0.0.0/0",
        ],
        &["2001:db8:a::5/48", "::/0", "2001:db8:b::1/128"],
    ));
    let same = [
        "::/0",
        "2001:db8:a::/48",
        "2001:db8:b::1/128",
        "0.0.0.0/0",
        "192.168.1.0/24",
        "192.168.9.0/24",
    ];
    assert_eq!(read, routes(&same));
    // One that is no prefix of its family leaves the others.
    let (read, unusable) = FramedRoutes::of(&lists(
        &[
            "192.168.1.0",
            "192.168.1.0/33",
            "x/8",
            "2001:db8::/32",
            "10.9.0.0/16",
        ],
        &["10.8.0.0/16", "2001:db8::/129", "2001:db8:a::/48"],
    ));
    assert_eq!(read, routes(&["10.9.0.0/16", "2001:db8:a::/48"]));
    let counts = [IPV4, IPV6, IPV4V6, ETHERNET].map(|t| unusable.for_type(t));
    assert_eq!(counts, [4, 2, 6, 0]);
    let data = json!([{
        "singleNssai": { "sst": 1 },
        "dnnConfigurations": { "internet": lists(&["10.9.0.0/16"], &[]) },
    }]);
    let read = udm::parse_sm_data(&data, "internet", 1, None).unwrap();
    assert_eq!(read.framed_routes, routes(&["10.9.0.0/16"]));

    let both = routes(&["10.9.0.0/16", "2001:db8:a::/48"]);
    let of_type = [IPV4, IPV6, IPV4V6, ETHERNET].map(|t| both.for_type(t));
    let (v4, v6) = (routes(&["10.9.0.0/16"]), routes(&["2001:db8:a::/48"]));
    assert_eq!(of_type, [v4, v6, both, FramedRoutes::default()]);
}

/// The text of RFC 2865 §5.22 and RFC 3162 §2.5, beside the UE's address.
#[test]
fn a_pdi_has_the_routes_3563() {
    let framed_routes = routes(&["192.168.1.0/24", "10.0.0.0/8", "2001:db8:a::/48"]);
    let of = |params: PdrParams| {
        let pdr = n4_build::build_create_pdr(&params);
        let pdi = find_ie(&pdr, ie::PDI).unwrap();
        let text = |kind| {
            let all = all_of(pdi, kind).into_iter();
            all.map(|v| String::from_utf8(v.to_vec()).unwrap())
                .collect::<Vec<_>>()
        };
        (text(ie::FRAMED_ROUTE), text(ie::FRAMED_IPV6_ROUTE))
    };
    let (v4, v6) = of(PdrParams {
        framed_routes,
        ..Default::default()
    });
    assert_eq!(v4, ["10.0.0.0/8 0.0.0.0 1", "192.168.1.0/24 0.0.0.0 1"]);
    assert_eq!(v6, ["2001:db8:a::/48 :: 1"]);
    assert_eq!(of(PdrParams::default()), (vec![], vec![]));
}

/// What the state file has of them, and a session of an older one, which is never ended for
/// routes that nobody knows of.
#[test]
fn the_state_file_keeps_the_routes_3563() {
    let mut b = context::PolicyBinding::snapshot_default();
    b.framed_routes = Held {
        subscribed: Some(routes(&["10.9.0.0/16", "2001:db8:a::/48"])),
        at_upf: routes(&["10.9.0.0/16"]),
    };
    let mut kept = json!(b);
    assert_eq!(kept["framed_routes"]["at_upf"], json!(["10.9.0.0/16"]));
    let back: context::PolicyBinding = serde_json::from_value(kept.clone()).unwrap();
    assert_eq!(back.framed_routes, b.framed_routes);
    kept.as_object_mut().unwrap().remove("framed_routes");
    let old: context::PolicyBinding = serde_json::from_value(kept).unwrap();
    assert_eq!(old.framed_routes, Held::default());

    let now = routes(&["10.9.0.0/16", "2001:db8:a::/48"]);
    let other = routes(&["10.9.0.0/16", "2001:db8:b::/48"]);
    assert!(!old.framed_routes.differ_from(&now, IPV4V6));
    assert!(!back.framed_routes.differ_from(&now, IPV4V6));
    assert!(back.framed_routes.differ_from(&other, IPV4V6));
    assert!(back
        .framed_routes
        .differ_from(&FramedRoutes::default(), IPV4V6));
    // An IPv4 session has no part in what became of the IPv6 route.
    let v4 = Held {
        subscribed: Some(now.for_type(IPV4)),
        at_upf: Default::default(),
    };
    assert!(!v4.differ_from(&other, IPV4));
}

/// The subscription data is in the log, without what says where the UE is.
#[test]
fn the_log_has_no_route_and_no_static_address_3563() {
    let mut config = lists(&["10.9.0.0/16"], &["2001:db8:a::/48"]);
    config["staticIpAddress"] = json!([{ "ipv4Addr": "192.0.2.7" }]);
    let data = json!([{
        "singleNssai": { "sst": 1 },
        "dnnConfigurations": { "internet": config },
    }]);
    let read = udm::parse_sm_data(&data, "internet", 1, None).unwrap();
    assert!(read.static_address.v4.is_some());
    let text = format!("{read:?}");
    assert!(text.contains("2 route(s)"), "{text}");
    for address in ["10.9.", "db8", "192.0.2"] {
        assert!(!text.contains(address), "{text}");
    }
}

struct Rig {
    upf: stand_in::StandInUpf,
    peers: nextgcore_sbi::server::SbiServer,
    seen: Seen1874,
    udm: nextgcore_sbi::server::SbiServer,
    answer: Answer,
    udm_calls: Calls,
    amf: nextgcore_sbi::server::SbiServer,
    amf_port: u16,
    posts: Posts,
    _config: Configured,
    _seeded: crate::context::SeededState,
}

/// A UPF with a tunnel for IPv6, which takes framed routes or not (`frrt`), a PCF, an AMF, and a
/// UDM whose answer the test sets.
async fn rig(_held: &crate::context::AmbientRestore<'_>, frrt: bool) -> Rig {
    let seeded = crate::context::SeededState::track();
    let upf = stand_in::associated_upf_with_features(UpFunctionFeatures {
        ftup: true,
        frrt,
        ..Default::default()
    })
    .await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let config = Configured::new(POOLS, TYPES);
    let any = "127.0.0.1:0".parse().unwrap();
    let tunnel = CpTunnel::bind(any, Ipv4Addr::new(127, 0, 0, 9)).await;
    let tunnel = tunnel.unwrap();
    tunnel.works_for_test(&upf.client, true).await;
    cp_tunnel::set_global(Some(tunnel));
    let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    let (udm, _, answer, udm_calls) = udm_answering().await;
    let (amf, amf_port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    Rig {
        upf,
        peers,
        seen,
        udm,
        answer,
        udm_calls,
        amf,
        amf_port,
        posts,
        _config: config,
        _seeded: seeded,
    }
}

impl Rig {
    fn subscribed(&self, v4: &[&str], v6: &[&str]) {
        let mut config = lists(v4, v6);
        config["pduSessionTypes"] = json!({
            "defaultSessionType": "IPV4",
            "allowedSessionTypes": ["IPV4", "IPV6", "IPV4V6"],
        });
        *self.answer.lock().unwrap() = configured("internet", config);
    }

    async fn make(&self, supi: &str, psi: u8, kind: u8) -> SbiResponse {
        let mut request = super::ipv6_sessions::create(supi, psi, Some(kind), "INITIAL_REQUEST");
        let body = request.http.content.as_deref().unwrap();
        let mut body: Value = serde_json::from_str(body).unwrap();
        body["smContextStatusUri"] = format!("http://127.0.0.1:{}/{psi}", self.amf_port).into();
        request.http.content = Some(body.to_string());
        let resp = handle_sm_context_create(&request).await;
        side_effects_settled().await;
        resp
    }

    /// The establishments since the last look, each as the framed routes of its PDRs by ID.
    fn established(&self) -> Vec<Vec<(u16, Vec<String>)>> {
        let bodies = self.upf.establishment_bodies();
        self.upf.clear_seen();
        bodies
            .iter()
            .map(|b| of_pdrs(&stand_in::create_pdrs(b)))
            .collect()
    }

    /// The last SM policy create.
    fn policy(&self) -> Value {
        let seen = self.seen.lock().unwrap();
        let mut creates = seen.iter().rev();
        let create = creates.find(|(_, u, _)| u.ends_with("/sm-policies"));
        serde_json::from_str(&create.unwrap().2).unwrap()
    }

    /// The PSI and the 5GSM cause of each PDU SESSION RELEASE COMMAND.
    fn release_commands(&self) -> Vec<(u8, u8)> {
        let transfers = sent(&self.posts, "/n1-n2-messages");
        let n1 = transfers.iter().filter_map(|t| t["n1"].as_array());
        n1.map(|n1| {
            let at = |i: usize| n1[i].as_u64().unwrap() as u8;
            assert_eq!(at(3), 0xD3);
            (at(1), at(4))
        })
        .collect()
    }

    async fn end(self) {
        side_effects_settled().await;
        for srv in [self.peers, self.udm, self.amf] {
            srv.stop().await.ok();
        }
    }
}

fn of_pdrs(pdrs: &[&[u8]]) -> Vec<(u16, Vec<String>)> {
    let texts = |pdr: &[u8]| {
        let pdi = find_ie(pdr, ie::PDI).unwrap();
        let v4 = all_of(pdi, ie::FRAMED_ROUTE).into_iter();
        let all = v4.chain(all_of(pdi, ie::FRAMED_IPV6_ROUTE));
        let prefix = |v: &[u8]| {
            let text = String::from_utf8(v.to_vec()).unwrap();
            text.split(' ').next().unwrap().to_string()
        };
        all.map(prefix).collect()
    };
    pdrs.iter()
        .map(|p| (id_of(p, ie::PDR_ID), texts(p)))
        .collect()
}

/// What an establishment has where only the PDRs with the UE's address have `routes`.
fn with(routes: &[&str], router: bool) -> Vec<(u16, Vec<String>)> {
    let texts: Vec<String> = routes.iter().map(|r| r.to_string()).collect();
    let mut all = vec![(UL_PDR_ID, texts.clone()), (DL_PDR_ID, texts)];
    if router {
        all.extend([TO_ROUTER_PDR_ID, FROM_ROUTER_PDR_ID].map(|id| (id, vec![])));
    }
    all
}

/// The UPF and the PCF get the routes for the type of the session, and so does each PDR that a
/// modification makes or replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_has_its_framed_routes_3563() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, true).await;
    let supi = "imsi-001010000035631";
    let (a, b, c) = ("192.168.1.0/24", "192.168.9.0/24", "2001:db8:a::/48");
    rig.subscribed(&[a, b], &[c]);
    for (kind, v4, v6) in [
        (IPV4, &[a, b][..], &[][..]),
        (IPV6, &[], &[c]),
        (IPV4V6, &[a, b], &[c]),
    ] {
        assert_eq!(rig.make(supi, 5, kind).await.status, 201, "{kind}");
        let all = [v4, v6].concat();
        let expected = with(&all, kind != IPV4);
        assert_eq!(rig.established(), [expected], "{kind}");
        let policy = rig.policy();
        for (list, routes) in [("ipv4FrameRouteList", v4), ("ipv6FrameRouteList", v6)] {
            let told = if routes.is_empty() {
                json!(null)
            } else {
                json!(routes)
            };
            assert_eq!(policy[list], told, "{kind}");
        }
        let (reference, binding) = contexts_of(supi).remove(0);
        assert_eq!(binding.framed_routes.at_upf, routes(&all));
        assert_eq!(binding.framed_routes.subscribed, Some(routes(&all)));

        // As a PCC rule's PDRs are made, or a dedicated flow's replaced.
        let pdr = |pdr_id, with_address: bool| PdrParams {
            pdr_id,
            ue_ip_address: binding.ue_address().pdi(false).filter(|_| with_address),
            ..Default::default()
        };
        let params = SessionModificationParams {
            create_pdrs: vec![pdr(7, true), pdr(8, false)],
            replace_pdrs: vec![pdr(9, true)],
            ..Default::default()
        };
        let seid = smf_n4_seid_for(&reference);
        pfcp_modify_with(seid, 7, &params).await.unwrap();
        let sent = rig.upf.modification_bodies().remove(0);
        let has = |kind| of_pdrs(&all_of(&sent, kind));
        let texts: Vec<String> = all.iter().map(|r| r.to_string()).collect();
        assert_eq!(has(ie::CREATE_PDR), [(7, texts.clone()), (8, vec![])]);
        assert_eq!(has(ie::UPDATE_PDR), [(9, texts)]);
        // Those of another session are none of its business.
        let other = completed(seid + 1, &params);
        assert!(other.create_pdrs.iter().all(|p| p.framed_routes.is_empty()));
        rig.upf.clear_seen();
        let released = handle_sm_context_release(&reference, None).await;
        assert_eq!(released.status, 204);
        side_effects_settled().await;
        rig.upf.clear_seen();
    }
    rig.end().await;
}

fn count(reason: &'static str) -> u64 {
    let mut out = String::new();
    crate::framed_routes::render(&mut out);
    let series = format!("smf_framed_routes_not_applied_total{{reason=\"{reason}\"}} ");
    let line = out.lines().find_map(|l| l.strip_prefix(&series));
    line.map_or(0, |n| n.parse().unwrap())
}

/// A route that takes addresses of a pool, or that another UE's session has, is left out. The
/// UE's own address may be in a route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_that_is_not_free_is_left_out_3563() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, true).await;
    let (a, b) = ("imsi-001010000035632", "imsi-001010000035633");
    let good = "192.168.1.0/24";
    // The first address of the pool is 10.60.0.2.
    let before = count("pool");
    let of_pools = [
        "10.70.3.0/24",
        "10.70.0.0/16",
        "10.0.0.0/8",
        "10.60.7.0/24",
        "10.60.0.0/16",
    ];
    rig.subscribed(
        &[&of_pools[..], &[good, "10.60.0.0/24"]].concat(),
        &["2001:db8:7:9::/64"],
    );
    assert_eq!(rig.make(a, 5, IPV4).await.status, 201);
    assert_eq!(rig.established(), [with(&["10.60.0.0/24", good], false)]);
    assert_eq!(count("pool") - before, of_pools.len() as u64);
    assert_eq!(
        rig.policy()["ipv4FrameRouteList"],
        json!(["10.60.0.0/24", good])
    );

    // Another UE: the same route is taken, one in it is not.
    let before = count("taken");
    rig.subscribed(
        &[good, "192.168.1.128/25"],
        &["2001:db8:7:9::/64", "2001:db8:a::/48"],
    );
    assert_eq!(rig.make(b, 5, IPV4V6).await.status, 201);
    let rest = ["192.168.1.128/25", "2001:db8:a::/48"];
    assert_eq!(rig.established(), [with(&rest, true)]);
    assert_eq!(count("taken") - before, 1);
    assert_eq!(contexts_of(a).len(), 1, "the other UE's session goes on");
    assert!(rig.release_commands().is_empty());
    rig.end().await;
}

/// An entry that is no prefix is counted for the session that is set up without it, and not
/// again when the subscription is read for a notification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unusable_entry_is_counted_once_3563() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, true).await;
    let supi = "imsi-001010000035639";
    let good = "192.168.1.0/24";
    rig.subscribed(&[good, "192.168.2.0"], &["x", "y"]);
    let before = count("unusable");
    assert_eq!(rig.make(supi, 5, IPV4).await.status, 201);
    assert_eq!(rig.established(), [with(&[good], false)]);
    assert_eq!(count("unusable") - before, 1);
    let (reference, binding) = contexts_of(supi).remove(0);
    rig.udm_calls.lock().unwrap().clear();
    assert_eq!(changed(&reference, &binding).await, 204);
    let calls = rig.udm_calls.lock().unwrap().clone();
    assert!(calls.iter().any(|(_, uri)| uri.contains("/sm-data")));
    assert_eq!(count("unusable") - before, 1);
    rig.end().await;
}

/// Without a UPF that announces FRRT the session has no routes, and no peer is told of any.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_route_goes_to_a_upf_without_frrt_3563() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, false).await;
    let supi = "imsi-001010000035634";
    rig.subscribed(&["192.168.1.0/24"], &["2001:db8:a::/48"]);
    let before = count("upf");
    for (psi, kind) in [(5, IPV4), (6, IPV4V6)] {
        assert_eq!(rig.make(supi, psi, kind).await.status, 201);
        assert_eq!(rig.established(), [with(&[], kind == IPV4V6)]);
        assert_eq!(rig.policy()["ipv4FrameRouteList"], json!(null));
        assert_eq!(rig.policy()["ipv6FrameRouteList"], json!(null));
    }
    assert_eq!(count("upf") - before, 3);
    assert_eq!(contexts_of(supi).len(), 2, "neither ends the other");
    rig.end().await;
}

/// A UPF that refuses a route gets the session again without them. A refusal for another reason
/// is what it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_route_does_not_cost_the_session_3563() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, true).await;
    let supi = "imsi-001010000035635";
    let (a, b) = ("192.168.1.0/24", "2001:db8:a::/48");
    rig.subscribed(&[a], &[b]);
    for (offending, count_before) in [
        (ie::FRAMED_ROUTE, count("refused")),
        (ie::FRAMED_IPV6_ROUTE, count("refused") + 2),
    ] {
        rig.upf.refuse_framed_routes(offending);
        assert_eq!(rig.make(supi, 5, IPV4V6).await.status, 201);
        assert_eq!(rig.established(), [with(&[a, b], true), with(&[], true)]);
        assert_eq!(count("refused") - count_before, 2);
        let (reference, binding) = contexts_of(supi).remove(0);
        assert!(binding.framed_routes.at_upf.is_empty());
        assert_eq!(binding.framed_routes.subscribed, Some(routes(&[a, b])));
        // The subscription is as it was: the session stays.
        assert_eq!(changed(&reference, &binding).await, 204);
        assert!(rig.release_commands().is_empty());
        handle_sm_context_release(&reference, None).await;
        side_effects_settled().await;
        rig.upf.clear_seen();
    }

    rig.upf.refuse_framed_routes(ie::QER_ID);
    let refused = rig.make(supi, 5, IPV4V6).await;
    assert_eq!(outcome(&refused).0, 504);
    assert_eq!(rig.established().len(), 1);
    rig.upf.refuse_framed_routes(0);
    rig.upf.refuse_establishments(75);
    assert_eq!(outcome(&rig.make(supi, 5, IPV4V6).await).0, 504);
    assert_eq!(rig.established().len(), 1);
    assert!(contexts_of(supi).is_empty());
    assert_eq!(in_use().0, 0);
    rig.end().await;
}

/// The UDM says that the subscription has changed.
async fn changed(reference: &str, binding: &context::PolicyBinding) -> u16 {
    let token = binding.sdm_notify_token.as_ref().unwrap();
    let path = format!(
        "/nsmf-callback/v1/{reference}/sdm-notify/{}",
        token.as_str()
    );
    let body = json!({
        "notifyItems": [{
            "resourceId": format!("/nudm-sdm/v2/{}/sm-data", binding.supi),
            "changes": [{ "op": "REPLACE", "path": "/ipv4FrameRouteList" }],
        }]
    });
    let request = SbiRequest::post(path).with_body(body.to_string(), "application/json");
    let status = smf_sbi_request_handler(request).await.status;
    side_effects_settled().await;
    status
}

/// The new session of a subscriber gets the routes: the older one that has them ends first, at
/// the UPF before the new one is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_session_gives_its_routes_up_3563() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, true).await;
    let supi = "imsi-001010000035636";
    let (a, b, c) = ("192.168.1.0/24", "192.168.2.0/24", "192.168.3.0/24");
    rig.subscribed(&[c], &[]);
    assert_eq!(rig.make(supi, 4, IPV4).await.status, 201);
    rig.subscribed(&[a, b], &[]);
    assert_eq!(rig.make(supi, 5, IPV4).await.status, 201);
    assert!(rig.release_commands().is_empty());
    rig.upf.clear_seen();

    rig.subscribed(&[b], &[]);
    assert_eq!(rig.make(supi, 6, IPV4).await.status, 201);
    let asked: Vec<u8> = rig.upf.seen();
    let sessions = [
        n4::SESSION_DELETION_REQUEST,
        n4::SESSION_ESTABLISHMENT_REQUEST,
    ];
    let asked: Vec<u8> = asked.into_iter().filter(|m| sessions.contains(m)).collect();
    assert_eq!(asked, sessions);
    assert_eq!(rig.established(), [with(&[b], false)]);
    // 36, regular deactivation: with 39 the UE would take them back at once.
    until("the UE is told", || rig.release_commands() == [(5, 36)]).await;
    let held = contexts_of(supi);
    let of = |psi| held.iter().find(|(_, held)| held.psi == psi).unwrap();
    assert!(of(5).1.release_command.is_some());
    assert!(of(4).1.release_command.is_none());
    assert_eq!(of(6).1.framed_routes.at_upf, routes(&[b]));
    rig.end().await;
}

/// TS 23.501 §5.6.14: other routes end the session, and the UE is asked to make it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_routes_end_the_session_3563() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = crate::context::AmbientRestore::new(&state);
    let rig = rig(&ambient, true).await;
    let supi = "imsi-001010000035637";
    let (a, b) = ("192.168.1.0/24", "192.168.2.0/24");
    // (before, after, whether the session ends)
    for (before, after, ends) in [
        (&[a, b][..], &[b, a][..], false),
        (&[a], &[b], true),
        (&[a], &[], true),
        (&[], &[a], true),
        (&[], &[], false),
    ] {
        let what = format!("{before:?} {after:?}");
        rig.subscribed(before, &[]);
        assert_eq!(rig.make(supi, 5, IPV4).await.status, 201);
        let (reference, binding) = contexts_of(supi).remove(0);
        rig.posts.lock().unwrap().clear();
        rig.upf.clear_seen();
        // An IPv6 route is nothing to an IPv4 session.
        rig.subscribed(after, &["2001:db8:a::/48"]);
        assert_eq!(changed(&reference, &binding).await, 204);
        if ends {
            until("the UE is told", || rig.release_commands() == [(5, 39)]).await;
        }
        let at_upf = rig.upf.seen().contains(&n4::SESSION_DELETION_REQUEST);
        assert_eq!(
            (at_upf, !rig.release_commands().is_empty()),
            (ends, ends),
            "{what}"
        );
        handle_sm_context_release(&reference, None).await;
        side_effects_settled().await;
    }
    rig.end().await;
}

/// Where sessions are spread over the pool, one with framed routes goes to a UPF that takes
/// them, and with IPv6 to one that has the tunnel too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_routes_gets_a_upf_that_takes_them_3563() {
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
    let _config = Configured::new(POOLS, TYPES);
    let any = "127.0.0.1:0".parse().unwrap();
    let tunnel = CpTunnel::bind(any, Ipv4Addr::new(127, 0, 0, 9)).await;
    let tunnel = tunnel.unwrap();
    let chosen = || async {
        let v4 = [
            pfcp_path::select_framed_upf(false).await,
            pfcp_path::select_framed_upf(true).await,
        ];
        let v6 = [
            upf_with_tunnel(&tunnel, false, true).await,
            upf_with_tunnel(&tunnel, true, true).await,
        ];
        [v4, v6].map(|both| both.map(|upf| upf.map(|u| u.peer().port())))
    };
    let frrt = || UpFunctionFeatures {
        frrt: true,
        ..Default::default()
    };
    tunnel.works_for_test(&upfs[0], true).await;
    tunnel.works_for_test(&upfs[2], true).await;
    assert_eq!(chosen().await, [[None, None], [None, None]]);
    upfs[1].set_features_for_test(frrt()).await;
    assert_eq!(chosen().await, [[None, Some(10)], [None, None]]);
    upfs[2].set_features_for_test(frrt()).await;
    assert_eq!(chosen().await, [[None, Some(10)], [None, Some(11)]]);
    upfs[0].set_features_for_test(frrt()).await;
    assert_eq!(chosen().await, [[Some(9), Some(9)], [Some(9), Some(9)]]);
    pfcp_path::clear_global_upf_for_test();
}

/// An IPv4 packet of protocol 17 without a payload.
fn ipv4(from: [u8; 4], to: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&from);
    packet[16..20].copy_from_slice(&to);
    packet
}

/// The whole way with a real UPF: a host behind the UE sends and receives. A session that the
/// UPF still has when the SMF has none costs the subscriber's next session its routes, not more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_behind_a_ue_is_reached_through_a_real_upf_3563() {
    use super::iupf_e2e_tests::{bind_2152, has_net, n6_read, upf};
    const TEST: &str = "a_host_behind_a_ue_is_reached_through_a_real_upf_3563";
    if ![46, 47].into_iter().all(|net| has_net(net, TEST)) {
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
    let _config = Configured::new(POOLS, TYPES);
    let upf = upf(46).await;
    let n4 = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = Arc::new(PfcpClient::new(n4.clone(), upf.pfcp, [127, 0, 0, 1]));
    let listener = spawn_pfcp_listener(n4, vec![client.clone()]);
    pfcp_path::set_global_pool(vec![client.clone()]);
    client.associate().await.unwrap();
    let (udm, _, answer, _) = udm_answering().await;
    *answer.lock().unwrap() = configured("internet", lists(&["203.0.113.0/24"], &[]));

    let supi = "imsi-001010000035638";
    let before = count("refused");
    let (host, server) = ([203, 0, 113, 9], [192, 0, 2, 1]);
    for (psi, with_route) in [(5, true), (6, false)] {
        let request = super::ipv6_sessions::create(supi, psi, Some(IPV4), "INITIAL_REQUEST");
        assert_eq!(handle_sm_context_create(&request).await.status, 201);
        let (reference, binding) = contexts_of(supi).remove(0);
        assert_eq!(!binding.framed_routes.at_upf.is_empty(), with_route);
        let (n3, _) = lookup_upf_ul_endpoint(&reference).unwrap();
        let (gnb, ip) = bind_2152(47).await;
        let teid = 0x900 + u32::from(psi);
        let setup =
            n2_transfer::golden::setup_response_octets((teid, ip.octets()), &[binding.qfi], &[]);
        let body = json!({
            "n2SmInfoType": "PDU_RES_SETUP_RSP",
            "n2SmInfo": { "contentId": "n2SmInfo" },
        });
        let update = ho_update(&reference, body, Some(setup));
        let updated = handle_sm_context_update(&reference, &update).await;
        assert_eq!(updated.status, 200);

        // The UE's own address works with and without the route.
        let own = binding.ue_ip;
        for (address, works) in [(host, with_route), (own, true)] {
            let up = ipv4(address, server);
            let gpdu = super::ipv6_sessions::from_gnb(n3, binding.qfi, &up);
            gnb.send_to(&gpdu, (upf.ip, 2152)).await.unwrap();
            if !works {
                // The next packet out is the one of the UE's own address.
                continue;
            }
            assert_eq!(n6_read(upf.n6.1).await, Some(up));
            let down = ipv4(server, address);
            let written = unsafe { libc::write(upf.n6.1, down.as_ptr().cast(), down.len()) };
            assert_eq!(written, down.len() as isize);
            let mut buf = [0u8; 2048];
            let got = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let (len, _) = gnb.recv_from(&mut buf).await.unwrap();
                    if buf[1] == 0xff && buf[..len].ends_with(&down) {
                        return u32::from_be_bytes(buf[4..8].try_into().unwrap());
                    }
                }
            });
            assert_eq!(got.await.expect("the server's packet"), teid);
        }
        side_effects_settled().await;
        // The SMF loses the first session, and the UPF does not hear of it.
        if with_route {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            ctx.policy_bindings.write().unwrap().remove(&reference);
        }
    }
    assert_eq!(count("refused") - before, 1);
    wait_until(|| upf.sessions.load(Ordering::SeqCst) == 2).await;
    listener.abort();
    udm.stop().await.ok();
    pfcp_path::clear_global_upf_for_test();
}
