//! Nsmf_EventExposure: what a consumer is told of a PDU session (#2734).

use super::ipv6_sessions::{create, Configured};
use super::session_release::{amf, contexts_of, sent};
use super::*;
use crate::cp_tunnel::CpTunnel;
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use serde_json::json;
use std::net::Ipv4Addr;

/// With the feature PduSessionStatus, the establishment and the release say the DNN, the type
/// and the addresses of the session (TS 29.508 §4.2.2.2). Without it they are as before.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_consumer_is_told_the_addresses_of_a_session_2734() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _g = event_exposure::lock_store();
    event_exposure::clear_for_test();
    let upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _config = Configured::new(
        "[{subnet: 10.60.0.0/16}, {subnet: '2001:db8:7::/48'}]",
        "[{dnn: internet, allowed: [IPV4V6]}]",
    );
    let any = "127.0.0.1:0".parse().unwrap();
    let tunnel = CpTunnel::bind(any, Ipv4Addr::new(127, 0, 0, 9)).await;
    let tunnel = tunnel.unwrap();
    tunnel.works_for_test(&upf.client, true).await;
    cp_tunnel::set_global(Some(tunnel));
    let (peers, _seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    let (srv, port, posts) = amf((200, "x")).await;

    // Of feature 3 (4), and of all others that the SMF has.
    let others = event_exposure::feature::SUPPORTED & !4;
    for (name, features) in [
        ("with", "4".to_string()),
        ("without", format!("{others:x}")),
    ] {
        let body = json!({
            "notifId": name,
            "notifUri": format!("http://127.0.0.1:{port}/{name}"),
            "eventSubs": [{ "event": "PDU_SES_EST" }, { "event": "PDU_SES_REL" }],
            "anyUeInd": true,
            "supportedFeatures": features,
        });
        let path = "/nsmf-event-exposure/v1/subscriptions";
        let made = smf_sbi_request_handler(events_request("POST", path, Some(body))).await;
        assert_eq!(made.status, 201);
        let made: serde_json::Value =
            serde_json::from_str(made.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(made["supportedFeatures"], features);
    }

    let supi = "imsi-001010000027341";
    for (kind, name) in [(IPV4, "IPV4"), (IPV6, "IPV6"), (IPV4V6, "IPV4V6")] {
        posts.lock().unwrap().clear();
        let made = create(supi, 5, Some(kind), "INITIAL_REQUEST");
        assert_eq!(handle_sm_context_create(&made).await.status, 201);
        let (reference, session) = contexts_of(supi).remove(0);
        handle_sm_context_release(&reference, None).await;
        side_effects_settled().await;

        let mut contents = json!({ "dnn": "internet", "pduSessType": name });
        if kind != IPV6 {
            contents["ipv4Addr"] = Ipv4Addr::from(session.ue_ip).to_string().into();
        }
        if kind != IPV4 {
            contents["ipv6Prefixes"] = json!([format!("{}/64", session.ue_ipv6.unwrap())]);
        }
        let heard = |name: &str| {
            let heard = sent(&posts, &format!("/{name}"));
            let of = |n: &serde_json::Value| n["eventNotifs"][0].as_object().unwrap().clone();
            Vec::from_iter(heard.iter().map(of))
        };
        let (with, without) = (heard("with"), heard("without"));
        assert_eq!((with.len(), without.len()), (2, 2), "{name}");
        for (event, (mut with, without)) in ["PDU_SES_EST", "PDU_SES_REL"]
            .iter()
            .zip(with.into_iter().zip(without))
        {
            assert_eq!(with["event"], *event, "{name}");
            for (member, value) in contents.as_object().unwrap() {
                assert_eq!(with.remove(member).as_ref(), Some(value), "{name} {event}");
            }
            let mut names = [&with, &without].map(|n| Vec::from_iter(n.keys().cloned()));
            names.iter_mut().for_each(|n| n.sort());
            assert_eq!(names[0], names[1], "{name} {event}: nothing else");
            assert_eq!(without["supi"], supi);
            assert_eq!(without["pduSeId"], 5);
        }
    }
    event_exposure::clear_for_test();
    peers.stop().await.ok();
    srv.stop().await.ok();
}
