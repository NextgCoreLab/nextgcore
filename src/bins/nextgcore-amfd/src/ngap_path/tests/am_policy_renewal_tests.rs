//! #4027: a PCF that restarted without its state does not have the AM policy association of a
//! registered UE. The UE gets a new one, once.

use super::am_policy_tests::{
    change_am_data, is_service_area_command, locks, notify, process, registered_ue, sent,
};
use super::*;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Semaphore;

const POLICIES: &str = "/npcf-am-policy-control/v1/policies";

/// A PCF without the association `am-1`. It makes `am-2` and so on, each with the policy
/// `decided`, as soon as `may_answer` has a permit.
pub(super) struct NewPcf {
    _server: SbiServer,
    pub(super) port: u16,
    may_answer: Arc<Semaphore>,
    asked: UnboundedReceiver<(String, Value)>,
}

impl NewPcf {
    /// With `keeps` it has the associations that it makes; else it answers 404 for those too.
    pub(super) async fn start(decided: Value, keeps: bool) -> Self {
        let (tx, asked) = tokio::sync::mpsc::unbounded_channel();
        let may_answer = Arc::new(Semaphore::new(0));
        let (made, permits) = (Arc::new(AtomicUsize::new(1)), may_answer.clone());
        let (_server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let path = request.header.uri.clone();
            let of_am = path.strip_prefix(POLICIES).map(String::from);
            let body = request.http.content.as_deref().unwrap_or("null");
            let body: Value = serde_json::from_str(body).unwrap_or_default();
            let is_of_ue = path.starts_with("/npcf-ue-policy-control/v1/policies/ue-1");
            if let Some(rest) = &of_am {
                let _ = tx.send((format!("{} {rest}", request.header.method), body));
            }
            let (made, permits, decided) = (made.clone(), permits.clone(), decided.clone());
            async move {
                match of_am.as_deref() {
                    None if is_of_ue => SbiResponse::with_status(404),
                    None => SbiResponse::with_status(500),
                    Some("") => {
                        permits.acquire().await.expect("open").forget();
                        let id = made.fetch_add(1, Ordering::SeqCst) + 1;
                        SbiResponse::with_status(201)
                            .with_header("Location", format!("http://pcf{POLICIES}/am-{id}"))
                            .with_body(decided.to_string(), "application/json")
                    }
                    Some(rest) if rest.starts_with("/am-1") || !keeps => {
                        let problem = json!({ "cause": "POLICY_ASSOCIATION_NOT_FOUND" });
                        SbiResponse::with_status(404)
                            .with_body(problem.to_string(), "application/problem+json")
                    }
                    Some(rest) if rest.ends_with("/update") => SbiResponse::with_status(200)
                        .with_body(json!({}).to_string(), "application/json"),
                    Some(_) => SbiResponse::no_content(),
                }
            }
        })
        .await;
        Self {
            _server,
            port: addr.port(),
            may_answer,
            asked,
        }
    }

    pub(super) fn may_make(&self, number: usize) {
        self.may_answer.add_permits(number);
    }

    /// What it is asked next: method, path below the policies, and body.
    pub(super) async fn next(&mut self) -> (String, Value) {
        tokio::time::timeout(Duration::from_secs(5), self.asked.recv())
            .await
            .expect("the PCF is asked")
            .expect("the PCF runs")
    }

    async fn is_asked_nothing(&mut self) {
        let more = tokio::time::timeout(Duration::from_millis(400), self.asked.recv()).await;
        assert!(more.is_err(), "{more:?}");
    }
}

fn move_to(server: &mut NgapServer, id: u64, tac: u32) {
    server
        .ue_auth_state
        .with_mut(id, |s| s.amf_ue.nr_tai.tac = tac);
    server.report_location_change(id);
}

/// The id of the UE's association once it is not `am-1`.
async fn renewed(server: &NgapServer, id: u64) -> String {
    for _ in 0..500 {
        let ue = server.ue_auth_state.get(id).expect("the UE");
        let held = ue.amf_ue.policy_association.id.clone();
        let held = held.expect("an association");
        if held != "am-1" {
            assert_eq!(ue.policy_association_id.as_deref(), Some(held.as_str()));
            return held;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no new association");
}

const LOCATION: [&str; 1] = ["LOC_CH"];

/// The PCF has decided on everything, and wants to know the location.
fn old_decision() -> Value {
    json!({
        "resourceUri": super::am_policy_tests::RESOURCE,
        "triggers": LOCATION,
        "rfsp": 7,
        "ueAmbr": { "downlink": "10 Mbps", "uplink": "5 Mbps" },
        "servAreaRes": { "restrictionType": "ALLOWED_AREAS", "areas": [{ "tacs": ["000009"] }] },
    })
}

/// The new association has the values of now, and the decisions of its answer are in use: also
/// the subscribed value where the PCF decides nothing now. What changed while it was made is
/// reported to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_gets_a_new_association_for_one_that_the_pcf_lost_4027() {
    let decided = json!({ "triggers": LOCATION, "rfsp": 4, "suppFeat": "4" });
    let mut pcf = NewPcf::start(decided, true).await;
    let _locks = locks(pcf.port).await;
    let mut server = capturing_ngap_server().await;
    let id = 4_100_001u64;
    let supi = registered_ue(&mut server, id, 41);
    assert_eq!(notify(&supi, "update", old_decision()).await, 204);
    process(&mut server).await;
    sent(&mut server);
    // The UE has taken the restricted area.
    server.ue_auth_state.with_mut(id, |s| s.retx = None);

    move_to(&mut server, id, 2);
    assert_eq!(pcf.next().await.0, "POST /am-1/update");
    let (what, request) = pcf.next().await;
    assert_eq!(what, "POST ");
    assert_eq!(request["supi"], json!(supi));
    let tac = |body: &Value| body["userLoc"]["nrLocation"]["tai"]["tac"].clone();
    assert_eq!(tac(&request), "000002");
    assert_eq!(
        (&request["rfsp"], &request["ueAmbr"]["downlink"]),
        (&json!(9), &json!("2 Mbps")),
        "the subscribed values"
    );
    // Both are reported at an association that is lost: that makes no second one.
    move_to(&mut server, id, 3);
    let index = json!({ "op": "REPLACE", "path": "/rfspIndex", "newValue": 3 });
    assert_eq!(change_am_data(&supi, index).await, 204);
    for _ in 0..2 {
        assert_eq!(pcf.next().await.0, "POST /am-1/update");
    }
    pcf.is_asked_nothing().await;

    pcf.may_make(5);
    assert_eq!(renewed(&server, id).await, "am-2");
    let mut reports = [pcf.next().await, pcf.next().await];
    reports.sort_by_key(|(_, body)| body["triggers"].to_string());
    let [(to, location), (_, subscription)] = &reports;
    assert_eq!(to, "POST /am-2/update");
    assert_eq!(location["triggers"], json!(LOCATION));
    assert_eq!(tac(location), "000003");
    assert_eq!(*subscription, json!({ "triggers": ["RFSP_CH"], "rfsp": 3 }));

    // The PCF decides on the index alone now.
    let ue = server.ue_auth_state.get(id).expect("the UE").amf_ue;
    assert_eq!(crate::am_policy::rfsp(&ue), Some(4));
    let subscribed = (2_000_000, 1_000_000);
    assert_eq!((ue.ue_ambr.downlink, ue.ue_ambr.uplink), subscribed);
    assert_eq!(crate::am_policy::service_area(&ue), None);
    process(&mut server).await;
    let (nas, gnb) = sent(&mut server);
    assert_eq!(gnb.last(), Some(&(Some(4), Some(subscribed))));
    let everywhere = [0x60, 0x00, 0xF1, 0x10];
    assert!(
        matches!(&nas[..], [m] if is_service_area_command(m, &everywhere)),
        "{nas:x?}"
    );

    // The URI of the new association is served, and that of the lost one is not.
    let uri = request["notificationUri"].as_str().expect("a URI");
    let token = uri.rsplit('/').next().expect("a token");
    assert_eq!(ue.policy_association.notify_token.as_deref(), Some(token));
    assert_eq!(notify(&supi, "update", json!({ "rfsp": 8 })).await, 404);
    pcf.is_asked_nothing().await;
    server.forget_ue(id);
}

/// A PCF that does not keep what it makes gets one association, and not one for each report.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pcf_that_loses_the_new_association_too_is_not_asked_in_a_loop_4027() {
    let mut pcf = NewPcf::start(json!({ "triggers": LOCATION }), false).await;
    let _locks = locks(pcf.port).await;
    let mut server = capturing_ngap_server().await;
    let id = 4_100_002u64;
    let supi = registered_ue(&mut server, id, 42);
    assert_eq!(notify(&supi, "update", old_decision()).await, 204);
    pcf.may_make(5);
    move_to(&mut server, id, 2);
    assert_eq!(pcf.next().await.0, "POST /am-1/update");
    assert_eq!(pcf.next().await.0, "POST ");
    assert_eq!(renewed(&server, id).await, "am-2");
    for tac in [3, 4] {
        move_to(&mut server, id, tac);
        assert_eq!(pcf.next().await.0, "POST /am-2/update");
        pcf.is_asked_nothing().await;
    }
    server.forget_ue(id);
}

/// A UE that leaves while its new association is made leaves none at the PCF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_left_meanwhile_keeps_no_association_4027() {
    for (id, is_gone) in [(4_100_003u64, true), (4_100_004, false)] {
        let mut pcf = NewPcf::start(json!({}), true).await;
        let _locks = locks(pcf.port).await;
        let mut server = capturing_ngap_server().await;
        let supi = registered_ue(&mut server, id, 43);
        assert_eq!(notify(&supi, "update", old_decision()).await, 204);
        move_to(&mut server, id, 2);
        assert_eq!(pcf.next().await.0, "POST /am-1/update");
        assert_eq!(pcf.next().await.0, "POST ");
        if is_gone {
            server.forget_ue(id);
        } else {
            let end = |s: &mut UeNasContext| s.forget_am_policy_association("am-1");
            assert_eq!(server.ue_auth_state.with_mut(id, end), Some(true));
        }
        pcf.may_make(1);
        assert_eq!(pcf.next().await.0, "DELETE /am-2");
        pcf.is_asked_nothing().await;
        if let Some(ue) = server.ue_auth_state.get(id) {
            assert_eq!(ue.amf_ue.policy_association.id, None);
            assert!(ue.amf_ue.am_policy.is_none());
        }
        server.forget_ue(id);
    }
}
