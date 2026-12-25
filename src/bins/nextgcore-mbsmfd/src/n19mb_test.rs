use super::*;
use crate::n4mb::test_upf::TestUpf;
use crate::n4mb_change_test::{at_mb_upf, has_tunnels, tunnel};
use crate::n4mb_restore::pass;
use crate::n4mb_restore_test::with_mb_upf;
use crate::n4mb_session_test::{body, create, send, tmgi, SESSIONS};
use nextgcore_pfcp::types::ApplyAction;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::json;

const SMF_1: &str = "bbbbbbbb-3406-4000-8000-0000000000b1";
const SMF_2: &str = "bbbbbbbb-3406-4000-8000-0000000000b2";

fn encode(ie: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(ie)
}

/// The F-TEID of a UPF at 10.0.0.`host`, by hand.
fn f_teid(host: u8, teid: u8) -> String {
    encode(&[87, 0, 9, 0, 0x80, 0, 0, 0, teid, 10, 0, 0, host])
}

async fn update(smf: &str, id: &str, action: &str, tunnel: Option<&str>) -> SbiResponse {
    let mut body = json!({
        "nfcInstanceId": smf,
        "mbsSessionId": { "tmgi": tmgi(id) },
        "requestedAction": action,
    });
    if let Some(tunnel) = tunnel {
        body["dlTunnelInfo"] = json!(tunnel);
    }
    let request = SbiRequest::post(format!("{SESSIONS}/contexts/update"))
        .with_body(body.to_string(), "application/json");
    send(request, smf).await
}

fn stored() -> MbsSession {
    mbsmf_self().read().unwrap().all_sessions()[0].clone()
}

async fn multicast(id: &str) {
    let rsp = create(id, "MULTICAST", json!({})).await;
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
}

fn to(mbsu: bool) -> ApplyAction {
    ApplyAction {
        fssm: true,
        mbsu,
        ..Default::default()
    }
}

#[test]
fn the_f_teid_of_a_upf_is_decoded() {
    let v4 = Tunnel {
        addr: "10.0.0.7".parse().unwrap(),
        teid: 0x0102_0304,
    };
    let v6 = Tunnel {
        addr: "2001:db8::7".parse().unwrap(),
        ..v4
    };
    let (a4, a6) = ([10, 0, 0, 7], "2001:db8::7".parse::<Ipv6Addr>().unwrap());
    let ie = |length: u8, flags: u8, rest: &[&[u8]]| {
        encode(&[&[87, 0, length, 0, flags, 1, 2, 3, 4], &rest.concat()[..]].concat())
    };
    let a6 = &a6.octets()[..];
    assert_eq!(parse_dl_tunnel(&ie(9, 0x80, &[&a4])), Ok(v4));
    assert_eq!(parse_dl_tunnel(&ie(21, 0x40, &[a6])), Ok(v6));
    assert_eq!(parse_dl_tunnel(&ie(25, 0xC0, &[&a4, a6])), Ok(v4));
    // Octets k to n+4 are there only when specified: a later release may.
    assert_eq!(parse_dl_tunnel(&ie(10, 0x80, &[&a4, &[1]])), Ok(v4));

    for (bad, why) in [
        ("%%".to_string(), "no base64"),
        (String::new(), "empty"),
        (
            encode(&[86, 0, 9, 0, 0x80, 0, 0, 0, 1, 10, 0, 0, 7]),
            "another IE",
        ),
        (ie(10, 0x80, &[&a4]), "shorter than its length"),
        (ie(8, 0x80, &[&a4]), "longer than its length"),
        (ie(5, 0x00, &[]), "no address"),
        (ie(9, 0x40, &[&a4]), "half an IPv6 address"),
        (ie(9, 0xC0, &[&a4]), "one address of two"),
        (encode(&[87, 0, 1, 0, 0x80]), "no TEID"),
        (ie(9, 0x80, &[&[0; 4]]), "an unspecified address"),
        (ie(9, 0x80, &[&[239, 0, 0, 1]]), "a multicast address"),
    ] {
        assert!(parse_dl_tunnel(&bad).is_err(), "{why}");
    }
}

/// A START with a tunnel makes it one more destination, a TERMINATE takes it away, and
/// both are at the MB-UPF before the answer.
#[tokio::test]
async fn a_upf_gets_the_session_by_its_tunnel_until_the_terminate() {
    with_mb_upf(|upf, pfcp| async move {
        multicast("340601").await;
        let asked = |upf: &TestUpf| upf.modifications().len();

        let rsp = update(SMF_1, "340601", "START", Some(&f_teid(1, 11))).await;
        // Nothing to return: the addresses are for multicast transport.
        assert_eq!((rsp.status, body(&rsp)), (204, json!(null)));
        assert_eq!(at_mb_upf(&upf), (vec![tunnel(1, 11)], to(true)));

        // A second UPF of that SMF, and a repeated START.
        for _ in 0..2 {
            let rsp = update(SMF_1, "340601", "START", Some(&f_teid(2, 22))).await;
            assert_eq!(rsp.status, 204);
        }
        assert_eq!(asked(&upf), 2);
        has_tunnels(&upf, &[tunnel(1, 11), tunnel(2, 22)]).await;

        // An SMF without a tunnel gets the multicast addresses as before.
        let rsp = update(SMF_2, "340601", "START", None).await;
        assert_eq!(rsp.status, 200);
        assert!(body(&rsp)["cTeid"].is_u64() && body(&rsp)["llSsm"].is_object());

        let rsp = update(SMF_1, "340601", "TERMINATE", Some(&f_teid(1, 11))).await;
        assert_eq!(rsp.status, 204);
        assert_eq!(at_mb_upf(&upf).0, [tunnel(2, 22)]);
        assert!(stored().consumers.contains(SMF_1), "it has another UPF");

        // The last user of the second UPF is the other SMF (TS 23.247 §7.2.2.2 step 4).
        let rsp = update(SMF_2, "340601", "TERMINATE", Some(&f_teid(2, 22))).await;
        assert_eq!(rsp.status, 204);
        assert_eq!(at_mb_upf(&upf), (vec![], to(false)));

        // Without a tunnel, an SMF ends all that it named.
        update(SMF_1, "340601", "START", Some(&f_teid(3, 33))).await;
        update(SMF_2, "340601", "START", Some(&f_teid(4, 44))).await;
        let rsp = update(SMF_1, "340601", "TERMINATE", None).await;
        assert_eq!(rsp.status, 204);
        assert_eq!(at_mb_upf(&upf).0, [tunnel(4, 44)]);
        assert!(!stored().consumers.contains(SMF_1));

        // A restarted MB-UPF gets the tunnel with the session.
        pass(&pfcp).await;
        upf.restart();
        pass(&pfcp).await;
        let again = upf.establishments().pop().unwrap();
        let peers = &again.create_fars[0].mbs_unicast;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].outer_header_creation, tunnel(4, 44));
    })
    .await;
}

/// What the MB-UPF does not do is not answered as done, and nothing of it is kept.
#[tokio::test]
async fn a_start_fails_without_the_mb_upf() {
    with_mb_upf(|upf, _| async move {
        multicast("340611").await;
        *upf.refused_tunnel.lock().unwrap() = Some(tunnel(9, 99));
        let rsp = update(SMF_1, "340611", "START", Some(&f_teid(9, 99))).await;
        assert_eq!(rsp.status, 500, "{:?}", rsp.http.content);
        let session = stored();
        assert!(session.upf_tunnels.is_empty() && session.consumers.is_empty());

        // Refused before anything is asked of the MB-UPF.
        let count = upf.modifications().len();
        for action in ["START", "TERMINATE"] {
            let rsp = update(SMF_1, "340611", action, Some("AAAA")).await;
            assert_eq!(rsp.status, 400, "{action}");
            assert_eq!(body(&rsp)["cause"], "OPTIONAL_IE_INCORRECT");
        }
        let rsp = update(SMF_1, "340612", "START", Some(&f_teid(1, 11))).await;
        assert_eq!(rsp.status, 404);
        assert_eq!(upf.modifications().len(), count);
    })
    .await;
}

/// Without an MB-UPF nobody sends to the tunnel.
#[tokio::test]
async fn a_start_with_a_tunnel_fails_where_no_mb_upf_has_the_session() {
    crate::context::mbsmf_context_init(256);
    multicast("340621").await;
    let rsp = update(SMF_1, "340621", "START", Some(&f_teid(1, 11))).await;
    assert_eq!(rsp.status, 504, "{:?}", rsp.http.content);
    let ctx = mbsmf_self();
    let sessions = ctx.read().unwrap().all_sessions();
    assert!(sessions.iter().all(|s| s.upf_tunnels.is_empty()));
}
