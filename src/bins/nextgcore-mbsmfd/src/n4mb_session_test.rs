//! #3108, #3107: the N4mb session of an MBS session, from its create to its release,
//! through the SBI handler and against a stand-in MB-UPF.

use crate::n4mb::test_upf::{Answer, TestUpf, INGRESS, REMOTE_SEID, TRANSPORT};
use crate::{context, mb_upf_from, mbsmf_sbi_request_handler, mbsmf_self, TEST_N4MB_NODE};
use nextgcore_pfcp::types::ApplyAction;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::Duration;

pub(crate) const SESSIONS: &str = "/nmbsmf-mbssession/v1/mbs-sessions";
pub(crate) const NEF: &str = "aaaaaaaa-3108-4000-8000-0000000000a1";
const SMF: &str = "bbbbbbbb-3108-4000-8000-0000000000b2";

pub(crate) fn tmgi(service_id: &str) -> Value {
    json!({ "mbsServiceId": service_id, "plmnId": { "mcc": "001", "mnc": "01" } })
}

pub(crate) async fn send(mut request: SbiRequest, from: &str) -> SbiResponse {
    context::mbsmf_context_init(256);
    request.oauth2_subject = Some(from.to_string());
    mbsmf_sbi_request_handler(request).await
}

pub(crate) async fn create(service_id: &str, service_type: &str, more: Value) -> SbiResponse {
    let mut session = json!({
        "mbsSessionId": { "tmgi": tmgi(service_id) },
        "serviceType": service_type,
    });
    for (name, value) in more.as_object().unwrap() {
        session[name] = value.clone();
    }
    let body = json!({ "mbsSession": session }).to_string();
    send(
        SbiRequest::post(SESSIONS).with_body(body, "application/json"),
        NEF,
    )
    .await
}

pub(crate) async fn context_update(service_id: &str, action: &str) -> SbiResponse {
    let body = json!({
        "nfcInstanceId": SMF,
        "mbsSessionId": { "tmgi": tmgi(service_id) },
        "requestedAction": action,
    });
    send(
        SbiRequest::post(format!("{SESSIONS}/contexts/update"))
            .with_body(body.to_string(), "application/json"),
        SMF,
    )
    .await
}

pub(crate) fn body(rsp: &SbiResponse) -> Value {
    serde_json::from_str(rsp.http.content.as_deref().unwrap_or("null")).unwrap()
}

/// Whether the TMGI names a session, and whether it is taken from the pool.
fn held(service_id: &str) -> (bool, bool) {
    let mut id = [0; 3];
    hex::decode_to_slice(service_id, &mut id).unwrap();
    let tmgi = context::Tmgi {
        mbs_service_id: id,
        plmn_id: context::PlmnId {
            mcc: "001".to_string(),
            mnc: "01".to_string(),
        },
    };
    let ctx = mbsmf_self();
    let ctx = ctx.read().unwrap();
    (
        ctx.session_find_by_tmgi(&tmgi).is_some(),
        ctx.tmgi_allocation(&tmgi).is_some(),
    )
}

/// A create of either type sets up one N4mb session and answers the MB-UPF's tunnel;
/// STARTs and a TERMINATE send nothing more; the release deletes it.
#[tokio::test]
async fn a_create_sets_up_the_session_and_answers_the_mb_upf_s_tunnel() {
    for (service_id, service_type) in [("310801", "MULTICAST"), ("310802", "BROADCAST")] {
        let multicast = service_type == "MULTICAST";
        let upf = TestUpf::start(Answer::Full).await;
        TEST_N4MB_NODE
            .scope(upf.node().await, async {
                let rsp = create(service_id, service_type, json!({})).await;
                assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
                assert_eq!(
                    body(&rsp)["mbsSession"]["ingressTunAddr"],
                    json!([{ "ipv4Addr": "192.0.2.7", "portNumber": INGRESS.1 }])
                );
                let requests = upf.establishments();
                assert_eq!(requests.len(), 1, "{service_type}");
                let control = requests[0].n4mb_control.as_ref().unwrap();
                assert_eq!(
                    control.session_id.tmgi,
                    Some([
                        0x31,
                        0x08,
                        service_id.as_bytes()[5] - b'0',
                        0x00,
                        0xF1,
                        0x10
                    ])
                );
                assert_eq!(control.provide_ll_ssm, multicast);
                let action = if multicast {
                    ApplyAction::forward_to_ll_ssm()
                } else {
                    ApplyAction::drop()
                };
                assert_eq!(requests[0].create_fars[0].apply_action, action);

                for _ in 0..2 {
                    let started = context_update(service_id, "START").await;
                    assert_eq!(started.status, 200, "{:?}", started.http.content);
                    let expected = if multicast {
                        json!({
                            "llSsm": {
                                "sourceIpAddr": { "ipv4Addr": "192.0.2.7" },
                                "destIpAddr": { "ipv4Addr": "232.1.2.3" },
                            },
                            "cTeid": TRANSPORT.c_teid,
                        })
                    } else {
                        json!({})
                    };
                    assert_eq!(body(&started), expected);
                }
                assert_eq!(context_update(service_id, "TERMINATE").await.status, 204);
                assert_eq!(upf.establishments().len(), 1);
                assert_eq!(upf.deletions(), [], "the MBS session still exists");

                let location = rsp.http.get_header("location").unwrap().to_string();
                assert_eq!(send(SbiRequest::delete(location), NEF).await.status, 204);
                assert_eq!(upf.deletions(), [Some(REMOTE_SEID)]);
                assert!(!held(service_id).0);
            })
            .await;
    }
}

/// Without a session on the MB-UPF there is no MBS session: the create fails, and
/// neither side keeps anything. The next create for the TMGI is served.
#[tokio::test]
async fn a_create_the_mb_upf_does_not_serve_leaves_nothing() {
    for (service_id, answer, answers_deletion, status, cause) in [
        (
            "310811",
            Answer::Refused,
            true,
            500,
            "UNSPECIFIED_NF_FAILURE",
        ),
        (
            "310812",
            Answer::Silent,
            true,
            504,
            "TARGET_NF_NOT_REACHABLE",
        ),
        (
            "310813",
            Answer::Ordinary,
            true,
            500,
            "UNSPECIFIED_NF_FAILURE",
        ),
        (
            "310814",
            Answer::Ordinary,
            false,
            500,
            "UNSPECIFIED_NF_FAILURE",
        ),
    ] {
        let upf = TestUpf::start(answer).await;
        upf.answers_deletion
            .store(answers_deletion, Ordering::SeqCst);
        TEST_N4MB_NODE
            .scope(upf.node().await, async {
                let rsp = create(service_id, "MULTICAST", json!({})).await;
                assert_eq!(rsp.status, status, "{answer:?}: {:?}", rsp.http.content);
                assert_eq!(body(&rsp)["cause"], cause, "{answer:?}");
                assert_eq!(held(service_id), (false, false), "{answer:?}");
                let deleted: Vec<_> = match (answer, answers_deletion) {
                    (Answer::Ordinary, true) => vec![Some(REMOTE_SEID)],
                    // Sent again once (N1 of the test node).
                    (Answer::Ordinary, false) => vec![Some(REMOTE_SEID); 2],
                    _ => vec![],
                };
                assert_eq!(upf.deletions(), deleted, "{answer:?}");

                upf.set_answer(Answer::Full);
                let rsp = create(service_id, "MULTICAST", json!({})).await;
                assert_eq!(rsp.status, 201, "{answer:?}: {:?}", rsp.http.content);
            })
            .await;
    }
}

/// A TMGI the consumer allocated before stays its own when the create fails.
#[tokio::test]
async fn a_failed_create_keeps_a_tmgi_allocated_before() {
    let allocated = send(
        SbiRequest::post("/nmbsmf-tmgi/v1/tmgi")
            .with_body(r#"{"tmgiNumber":1}"#, "application/json"),
        NEF,
    )
    .await;
    let service_id = body(&allocated)["tmgiList"][0]["mbsServiceId"]
        .as_str()
        .unwrap()
        .to_string();
    let upf = TestUpf::start(Answer::Refused).await;
    let rsp = TEST_N4MB_NODE
        .scope(
            upf.node().await,
            create(&service_id, "BROADCAST", json!({})),
        )
        .await;
    assert_eq!(rsp.status, 500);
    assert_eq!(held(&service_id), (false, true));
}

/// A session named by an SSM has its media from there, unless a tunnel is asked for.
#[tokio::test]
async fn a_session_with_an_ssm_gets_a_tunnel_only_when_it_asks_for_one() {
    let upf = TestUpf::start(Answer::Full).await;
    let ssm = json!({
        "sourceIpAddr": { "ipv4Addr": "198.51.100.1" },
        "destIpAddr": { "ipv4Addr": "232.0.0.9" },
    });
    TEST_N4MB_NODE
        .scope(upf.node().await, async {
            let rsp = create("310821", "MULTICAST", json!({ "ssm": ssm })).await;
            assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
            assert_eq!(body(&rsp)["mbsSession"]["ingressTunAddr"], Value::Null);
            let asking = json!({ "ssm": ssm, "ingressTunAddrReq": true });
            let rsp = create("310822", "MULTICAST", asking).await;
            assert!(body(&rsp)["mbsSession"]["ingressTunAddr"].is_array());

            let requests = upf.establishments();
            let joins = |i: usize| requests[i].n4mb_control.as_ref().unwrap().join_session_ssm;
            assert_eq!((joins(0), joins(1)), (true, false));
            assert_eq!(
                requests[0].create_pdrs[0].ip_multicast.unwrap().group,
                std::net::IpAddr::from([232, 0, 0, 9])
            );
            assert_eq!(requests[1].create_pdrs[0].ip_multicast, None);

            // A group that is not multicast.
            let bad = json!({ "ssm": {
                "sourceIpAddr": { "ipv4Addr": "198.51.100.1" },
                "destIpAddr": { "ipv4Addr": "198.51.100.2" },
            }});
            let rsp = create("310823", "MULTICAST", bad).await;
            assert_eq!(rsp.status, 400);
            assert_eq!(body(&rsp)["cause"], "OPTIONAL_IE_INCORRECT");
            assert_eq!(held("310823"), (false, false));
        })
        .await;
}

/// The session is released while the MB-UPF is still answering: its PFCP session is
/// deleted, and the create does not answer 201 for a session that is gone.
#[tokio::test]
async fn a_delete_during_the_create_leaves_nothing_on_the_mb_upf() {
    let upf = TestUpf::start(Answer::Full).await;
    *upf.delay.lock().unwrap() = Duration::from_millis(200);
    TEST_N4MB_NODE
        .scope(upf.node().await, async {
            let release = async {
                while upf.establishments().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(
                    context_update("310831", "START").await.status,
                    404,
                    "not created yet"
                );
                let id = {
                    let ctx = mbsmf_self();
                    let ctx = ctx.read().unwrap();
                    let sessions = ctx.all_sessions();
                    let of_test =
                        |s: &&context::MbsSession| s.tmgi.mbs_service_id == [0x31, 0x08, 0x31];
                    sessions.iter().find(of_test).unwrap().id
                };
                let uri = format!("{SESSIONS}/mbs-sess-{id}");
                assert_eq!(send(SbiRequest::delete(uri), NEF).await.status, 204);
            };
            let (rsp, ()) = tokio::join!(create("310831", "MULTICAST", json!({})), release);
            assert_eq!(rsp.status, 500, "{:?}", rsp.http.content);
            assert_eq!(upf.deletions(), [Some(REMOTE_SEID)]);
            assert!(!held("310831").0);
        })
        .await;
}

/// #3107: without an MB-UPF the session is signalling only, and no address or TEID is
/// made up for it.
#[tokio::test]
async fn without_an_mb_upf_no_address_is_answered() {
    let rsp = create("310841", "MULTICAST", json!({ "ingressTunAddrReq": true })).await;
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
    assert_eq!(body(&rsp)["mbsSession"]["ingressTunAddr"], Value::Null);
    let started = context_update("310841", "START").await;
    assert_eq!((started.status, body(&started)), (200, json!({})));
    let location = rsp.http.get_header("location").unwrap().to_string();
    assert_eq!(send(SbiRequest::delete(location), NEF).await.status, 204);
}

#[test]
fn mb_upf_addr_has_no_default_and_is_not_guessed() {
    assert_eq!(mb_upf_from(None), Ok(None));
    assert_eq!(mb_upf_from(Some(" ")), Ok(None));
    assert_eq!(
        mb_upf_from(Some("192.0.2.7")),
        Ok(Some([192, 0, 2, 7].into()))
    );
    for bad in ["mb-upf", "192.0.2.7:8805", "::1"] {
        assert!(mb_upf_from(Some(bad)).is_err(), "{bad}");
    }
}
