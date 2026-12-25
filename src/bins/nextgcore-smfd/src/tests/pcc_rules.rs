//! PCC rules with a closed gate (#2877) and with an uplink (#2665), and the report that the resources of a rule
//! are allocated (#3155).

use super::*;
use serde_json::{json, Value};
use std::sync::Mutex;

pub(super) const VIDEO: &str = "permit out ip from 192.0.2.1 to assigned";

/// A session of `seed_pcfd_session_2315`, a UPF that accepts each modification but one
/// that creates a rule at precedence 666, and a PCF that keeps the updates it gets.
pub(super) struct Rig {
    pub(super) reference: String,
    upf: Arc<Mutex<Vec<Vec<u8>>>>,
    updates: Arc<Mutex<Vec<Value>>>,
    /// What the PCF answers to the next requests of the UE and for revalidation, in order.
    answers: Arc<Mutex<Vec<(u16, Value)>>>,
    pub(super) pcf: nextgcore_sbi::server::SbiServer,
    tasks: [tokio::task::JoinHandle<()>; 2],
    _sdf: pcc_sdf::EnforcementForTest,
    _n4: crate::context::TestLockGuard,
    _seeded: crate::context::SeededState,
}

impl Drop for Rig {
    fn drop(&mut self) {
        std::env::remove_var("PCF_URI");
        self.tasks.iter().for_each(|t| t.abort());
        pfcp_path::clear_global_upf_for_test();
    }
}

impl Rig {
    /// `busy`: how many updates the PCF answers with 503 first. The test holds
    /// `PROCESS_STATE_TEST_LOCK`.
    pub(super) async fn new(psi: u8, busy: usize) -> Self {
        let _seeded = crate::context::SeededState::track();
        let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
        let _sdf = pcc_sdf::EnforcementForTest::on();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        let (addr, upf, upf_task) = refusing_upf_2315(|body| {
            n4_build::create_pdr_precedences(body)
                .iter()
                .any(|(_, p)| *p == 666)
        })
        .await;
        let (_client, listener) = client_behind_the_real_listener(addr).await;
        let reference = seed_pcfd_session_2315(
            &format!("imsi-0010100000315{psi:02}"),
            psi,
            0x3155_0000 + u64::from(psi),
        );
        let updates = Arc::new(Mutex::new(Vec::<Value>::new()));
        let sink = updates.clone();
        let answers = Arc::new(Mutex::new(Vec::<(u16, Value)>::new()));
        let next = answers.clone();
        let (socket, at) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let pcf = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(at),
            socket,
        );
        pcf.start(move |req: SbiRequest| {
            let body = req.http.content.as_deref().unwrap_or("null");
            let mut seen = sink.lock().unwrap();
            seen.push(serde_json::from_str(body).unwrap());
            let status = if seen.len() <= busy { 503 } else { 200 };
            let asks = seen.last().is_some_and(|u| {
                let revalidation = json!(["RE_TIMEOUT"]);
                u["ueInitResReq"].is_object() || u["repPolicyCtrlReqTriggers"] == revalidation
            });
            let mut next = next.lock().unwrap();
            let (status, body) = match asks && status == 200 && !next.is_empty() {
                true => next.remove(0),
                false => (status, json!({})),
            };
            async move {
                SbiResponse::with_status(status)
                    .with_json_body(&body)
                    .unwrap()
            }
        })
        .await
        .expect("pcf start");
        std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", at.port()));
        Rig {
            reference,
            upf,
            updates,
            answers,
            pcf,
            tasks: [upf_task, listener],
            _sdf,
            _n4,
            _seeded,
        }
    }

    /// The PCF answers a request of the UE, or for revalidation, with this.
    pub(super) fn answer(&self, status: u16, body: Value) {
        self.answers.lock().unwrap().push((status, body));
    }

    /// The answer to an UpdateNotify with `decision`, and the rules' modification.
    pub(super) async fn notify(&self, decision: Value) -> (u16, Value, Vec<u8>) {
        self.upf.lock().unwrap().clear();
        let resp = smf_sbi_request_handler(
            SbiRequest::post(sm_policy_notify_path(&self.reference, "update")).with_body(
                json!({ "smPolicyDecision": decision }).to_string(),
                "application/json",
            ),
        )
        .await;
        let body = resp.http.content.as_deref().unwrap_or("null");
        let body: Value = serde_json::from_str(body).unwrap();
        let reports = body.pointer("/0/ruleReports").cloned().unwrap_or_default();
        // The first is the Session-AMBR's.
        let n4 = self.upf.lock().unwrap().get(1).cloned().unwrap_or_default();
        (resp.status, reports, n4)
    }

    pub(super) fn binding(&self) -> context::PolicyBinding {
        lookup_policy_binding(&self.reference).expect("binding")
    }

    /// The updates the PCF got, once there are `n` and none follows.
    pub(super) async fn updates(&self, n: usize) -> Vec<Value> {
        wait_until(|| self.updates.lock().unwrap().len() >= n).await;
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        self.updates.lock().unwrap().clone()
    }
}

/// A decision with rule `id` on the default flow, `flow` in `direction`, its gate as
/// `status` says.
pub(super) fn rule(id: &str, precedence: u32, flow: &str, direction: &str, status: &str) -> Value {
    json!({
        "pccRules": { id: {
            "pccRuleId": id, "precedence": precedence,
            "flowInfos": [{ "flowDescription": flow, "flowDirection": direction }],
            "refQosData": [format!("q-{id}")], "refTcData": [format!("t-{id}")],
        }},
        "qosDecs": { format!("q-{id}"): {
            "qosId": format!("q-{id}"), "defQosFlowIndication": true, "maxbrDl": "10 Mbps",
        }},
        "traffContDecs": { format!("t-{id}"): { "tcId": format!("t-{id}"), "flowStatus": status } },
    })
}

/// The gate status octet of each QER IE of type `ie` in `body`, by QER ID.
fn gates(body: &[u8], ie: u16) -> Vec<(u32, u8)> {
    let member = |ies: &[(u16, Vec<u8>)], ie: u16| {
        let found = ies.iter().find(|(t, _)| *t == ie);
        found.expect("the IE").1.clone()
    };
    flat_ies(body)
        .into_iter()
        .filter(|(t, _)| *t == ie)
        .map(|(_, v)| {
            let ies = flat_ies(&v);
            let id = member(&ies, n4_build::pfcp_ie::QER_ID);
            let gate = member(&ies, n4_build::pfcp_ie::GATE_STATUS)[0];
            (u32::from_be_bytes(id[..4].try_into().unwrap()), gate)
        })
        .collect()
}

/// #2877, over the UpdateNotify path: a disabled rule is a QER with its downlink gate
/// closed (TS 29.244 §8.2.7: bits 1-2 DL, 3-4 UL), and closing or opening the gate of an
/// installed rule updates that QER. A gate that opens for a rule this SMF cannot give
/// its QoS flow takes the rule out, so its packets are no longer dropped.
#[tokio::test]
async fn the_gate_of_a_rule_follows_the_pcf_2877() {
    use n4_build::pfcp_ie::{CREATE_QER, REMOVE_QER, UPDATE_QER};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(41, 0).await;
    let status = |s: &str| json!({ "traffContDecs": { "t-A": { "flowStatus": s } } });

    let (code, _, n4) = rig
        .notify(rule("A", 101, VIDEO, "DOWNLINK", "DISABLED"))
        .await;
    assert_eq!((code, gates(&n4, CREATE_QER)), (204, vec![(0x200, 1)]));
    let (code, _, n4) = rig.notify(status("ENABLED")).await;
    assert_eq!((code, gates(&n4, UPDATE_QER)), (204, vec![(0x200, 0)]));
    let (code, _, n4) = rig.notify(status("ENABLED-UPLINK")).await;
    assert_eq!((code, gates(&n4, UPDATE_QER)), (204, vec![(0x200, 1)]));

    let needs_a_flow = json!({
        "qosDecs": { "q-A": { "defQosFlowIndication": false, "5qi": 1 } },
    });
    let (code, _, _) = rig.notify(needs_a_flow).await;
    assert_eq!(code, 204, "a closed gate needs no QoS flow");
    let (code, reports, n4) = rig.notify(status("ENABLED")).await;
    assert_eq!((code, &reports[0]["ruleStatus"]), (200, &json!("INACTIVE")));
    assert_eq!(reports[0]["failureCode"], "NO_QOS_FLOW_BOUND");
    assert_eq!(removed_ids_2315(&n4, REMOVE_QER), [0x200]);
    assert!(rig.binding().pcc_sdf.is_empty());
    rig.pcf.stop().await.ok();
}

/// #2877: a session with no recorded uplink F-TEID (from an older snapshot) cannot have
/// its uplink gate closed. The rule is reported once, its downlink is dropped, and it is
/// still held.
#[tokio::test]
async fn a_closed_uplink_gate_is_reported_without_the_uplink_f_teid_2877() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(42, 0).await;
    let (code, reports, n4) = rig
        .notify(rule("A", 101, VIDEO, "BIDIRECTIONAL", "DISABLED"))
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        reports,
        json!([{ "pccRuleIds": ["A"], "ruleStatus": "INACTIVE", "failureCode": "NF_MAL" }])
    );
    assert_eq!(gates(&n4, n4_build::pfcp_ie::CREATE_QER), [(0x200, 1)]);
    let (code, _, n4) = rig
        .notify(rule("B", 102, VIDEO, "DOWNLINK", "ENABLED"))
        .await;
    assert_eq!(code, 204, "not reported again");
    assert_eq!(gates(&n4, n4_build::pfcp_ie::CREATE_QER), [(0x201, 0)]);
    assert_eq!(rig.binding().pcc_sdf.len(), 2);
    rig.pcf.stop().await.ok();
}

/// The PDI and the (FAR IDs, QER IDs) of the Create PDR of `pdr_id` in `body`, if any.
pub(super) fn created_pdr(
    body: &[u8],
    pdr_id: u16,
) -> Option<(Vec<(u16, Vec<u8>)>, Vec<u32>, Vec<u32>)> {
    use n4_build::pfcp_ie::{CREATE_PDR, FAR_ID, PDI, PDR_ID, QER_ID};
    let ies = flat_ies(body)
        .into_iter()
        .filter(|(t, _)| *t == CREATE_PDR)
        .map(|(_, v)| flat_ies(&v))
        .find(|ies| ies.contains(&(PDR_ID, pdr_id.to_be_bytes().to_vec())))?;
    let ids = |ie: u16| -> Vec<u32> {
        ies.iter()
            .filter(|(t, _)| *t == ie)
            .map(|(_, v)| u32::from_be_bytes(v[..4].try_into().unwrap()))
            .collect()
    };
    let pdi = ies.iter().find(|(t, _)| *t == PDI).expect("PDI");
    Some((flat_ies(&pdi.1), ids(FAR_ID), ids(QER_ID)))
}

/// #2665, #2877, over the UpdateNotify path: a rule with an uplink part gets a UL PDR on the
/// session's own uplink F-TEID, and a closed uplink gate closes it at the rule's QER, with no
/// report. Behind an I-UPF the F-TEID is the PSA's, not the one the NG-RAN has. The uplink
/// PDR goes with the rule.
#[tokio::test]
async fn the_uplink_of_a_rule_is_enforced_2665() {
    use n4_build::pfcp_ie::{
        CREATE_QER, F_TEID, QFI, REMOVE_PDR, SDF_FILTER, SOURCE_INTERFACE, TGPP_INTERFACE_TYPE,
        UPDATE_QER,
    };
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(45, 0).await;
    let n3 = (0x2665_u32, [10, 0, 0, 1]);
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut endpoints = ctx.upf_ul_endpoints.write().unwrap();
        endpoints.insert(rig.reference.clone(), n3);
    }
    let f_teid =
        |(teid, addr): (u32, [u8; 4])| [&[0x01][..], &teid.to_be_bytes()[..], &addr[..]].concat();
    let member = |pdi: &[(u16, Vec<u8>)], ie: u16| {
        let found = pdi.iter().find(|(t, _)| *t == ie);
        found.map(|(_, v)| v.clone())
    };

    let (code, _, n4) = rig
        .notify(rule("A", 101, VIDEO, "BIDIRECTIONAL", "DISABLED"))
        .await;
    assert_eq!((code, gates(&n4, CREATE_QER)), (204, vec![(0x200, 5)]));
    assert!(created_pdr(&n4, 0x200).is_some(), "the DL PDR");
    let (pdi, fars, qers) = created_pdr(&n4, 0x400).expect("the UL PDR");
    assert_eq!((fars, qers), (vec![1], vec![0x200, 1]));
    assert_eq!(member(&pdi, SOURCE_INTERFACE), Some(vec![0]));
    assert_eq!(member(&pdi, F_TEID), Some(f_teid(n3)));
    assert_eq!(member(&pdi, QFI), Some(vec![rig.binding().qfi]));
    assert_eq!(member(&pdi, TGPP_INTERFACE_TYPE), None);
    let filter = member(&pdi, SDF_FILTER).expect("SDF Filter");
    assert_eq!(&filter[4..], VIDEO.as_bytes());

    let status = |s: &str| json!({ "traffContDecs": { "t-A": { "flowStatus": s } } });
    let (code, _, n4) = rig.notify(status("ENABLED-DOWNLINK")).await;
    assert_eq!((code, gates(&n4, UPDATE_QER)), (204, vec![(0x200, 4)]));
    assert!(created_pdr(&n4, 0x400).is_none(), "the PDR stays");

    let psa_ul = (0x7777_u32, [10, 9, 0, 1]);
    let smf_seid = smf_n4_seid_for(&rig.reference);
    let leg = iupf::IupfLeg {
        smf_seid: iupf::leg_seid(smf_seid),
        upf_seid: 9,
        n3,
        n9: (0x99, [10, 9, 0, 2]),
        psa_ul,
        dl_tunnel: None,
        idle_action: None,
    };
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        ctx.iupf_legs.write().unwrap().insert(smf_seid, leg);
    }
    let (code, _, n4) = rig
        .notify(rule("B", 102, VIDEO, "UPLINK", "DISABLED"))
        .await;
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        ctx.iupf_legs.write().unwrap().remove(&smf_seid);
    }
    assert_eq!((code, gates(&n4, CREATE_QER)), (204, vec![(0x201, 4)]));
    let (pdi, ..) = created_pdr(&n4, 0x401).expect("the UL PDR");
    assert_eq!(member(&pdi, F_TEID), Some(f_teid(psa_ul)));
    assert_eq!(member(&pdi, TGPP_INTERFACE_TYPE), Some(vec![15]));

    let (code, _, n4) = rig.notify(json!({ "pccRules": { "A": null } })).await;
    assert_eq!(code, 204);
    assert_eq!(removed_ids_2315(&n4, REMOVE_PDR), [0x200, 0x400]);
    rig.pcf.stop().await.ok();
}

/// #2665: the create answer's uplink PDRs share the F-TEID the UPF chooses with PDR 1, by a
/// CHOOSE ID (TS 29.244 §5.5.3, §8.2.3: V4, CH, CHID). Without one PDR 1 asks alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_establishment_shares_the_uplink_f_teid_2665() {
    use n4_build::pfcp_ie::F_TEID;
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _sdf = pcc_sdf::EnforcementForTest::on();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    for (direction, supi, psi, choose) in [
        ("BIDIRECTIONAL", "imsi-001010000026651", 6, vec![0x0d, 1]),
        ("DOWNLINK", "imsi-001010000026652", 7, vec![0x05]),
    ] {
        let mut answer = pcfd_session_2315(5).0;
        policy::merge_patch(
            &mut answer,
            &rule("A", 101, VIDEO, direction, "ENABLED-DOWNLINK"),
        );
        let (body, reference) = established_with_2315(answer, supi, psi).await;
        let f_teid = |id: u16| {
            let (pdi, ..) = created_pdr(&body, id)?;
            pdi.into_iter().find(|(t, _)| *t == F_TEID).map(|(_, v)| v)
        };
        assert_eq!(f_teid(1), Some(choose.clone()), "{direction}");
        assert_eq!(
            f_teid(0x400),
            (direction != "DOWNLINK").then_some(choose),
            "{direction}"
        );
        cancel_gsm_timer_for_test(&reference);
        forget_seeded_session(&reference);
    }
}

/// #2663, #2665: the NG-RAN refuses a new default 5QI. A rule that is on the default flow
/// only with that 5QI gets a QoS flow of its own again, in another modification. When the
/// NG-RAN refuses that one too, the UPF loses the rule and the PCF is told. A rule on the
/// default flow stays.
#[tokio::test]
async fn a_rule_leaves_with_the_flow_the_ng_ran_refuses_2663() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(44, 0).await;
    let (_amf, port, _) = session_release::amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    set_amf_1385(&rig.reference, port);
    mark_up_cnx_state(&rig.reference, context::UpCnxState::Activated);
    let before = rig.binding();

    let mut decision = rule("own", 102, VIDEO, "DOWNLINK", "ENABLED");
    decision["qosDecs"]["q-own"] = json!({
        "qosId": "q-own", "5qi": 7, "maxbrDl": "10 Mbps",
        "arp": serde_json::to_value(before.def_arp.as_ref().expect("ARP")).unwrap(),
    });
    let on_default = rule("default", 101, VIDEO, "DOWNLINK", "ENABLED");
    assert_eq!(rig.notify(on_default).await.0, 204);
    decision["sessRules"] = json!({ "s": { "sessRuleId": "s", "authDefQos": { "5qi": 7 } } });
    // The PCF's rule for all traffic moves with it.
    let all = "PccRule-default-pol-2315";
    let all_qos = before.pcc_decisions.pcc_rules[all]["refQosData"][0].clone();
    let all_qos = all_qos.as_str().unwrap();
    decision["qosDecs"][all_qos] = json!({ "5qi": 7 });
    assert_eq!(rig.notify(decision).await.0, 204);
    assert_eq!(rig.binding().pcc_sdf.len(), 2);
    assert!(rig.binding().qos_flows.is_empty());
    let own = || {
        let rules = rig.binding().pcc_sdf;
        rules.into_iter().find(|r| r.rule_id == "own")
    };
    assert_eq!(own().expect("own").flow, None);
    let qer = own().expect("own").qer_id;
    let armed = || gsm_timer_armed(&rig.reference, timer::SmfTimerId::T3591);
    wait_until(armed).await;

    let resp = crate::session_modification::refused_by_ran(&rig.reference).await;
    assert_eq!(resp.status, 200);
    assert_eq!(rig.binding().five_qi, before.five_qi);
    assert_eq!(
        rig.binding().pcc_decisions.qos_decs[all_qos],
        before.pcc_decisions.qos_decs[all_qos]
    );
    let flow = own().expect("still there").flow.expect("a flow of its own");
    let qfis: Vec<_> = rig.binding().qos_flows.iter().map(|f| f.qfi).collect();
    assert_eq!(qfis, [flow.qfi]);
    assert!(armed(), "the NG-RAN and the UE are told of the flow");

    rig.upf.lock().unwrap().clear();
    crate::session_modification::refused_by_ran(&rig.reference).await;
    let after = rig.binding();
    let left: Vec<_> = after.pcc_sdf.iter().map(|r| r.rule_id.as_str()).collect();
    assert_eq!(left, ["default"]);
    assert!(after.qos_flows.is_empty() && !armed());
    let n4 = rig.upf.lock().unwrap().clone();
    let removed: Vec<u32> = n4
        .iter()
        .flat_map(|b| removed_ids_2315(b, n4_build::pfcp_ie::REMOVE_QER))
        .collect();
    assert_eq!(removed, [qer]);
    let updates = rig.updates(2).await;
    let reports: Vec<_> = updates.iter().map(|u| &u["ruleReports"]).collect();
    let report = |id: &str, status: &str| json!([{ "pccRuleIds": [id], "ruleStatus": status, "failureCode": "RES_ALLO_FAIL" }]);
    assert_eq!(reports.len(), 2);
    assert!(reports.contains(&&report(all, "ACTIVE")), "{reports:?}");
    assert!(reports.contains(&&report("own", "INACTIVE")), "{reports:?}");
    rig.pcf.stop().await.ok();
}

/// #3155: a rule the PCF asked about is reported ACTIVE once the UPF has it, once; one
/// the UPF refused is reported as failed only; one not asked about is not reported. The
/// PCF is asked again after a 503.
#[tokio::test]
async fn an_allocated_rule_is_reported_once_the_upf_has_it_3155() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let rig = Rig::new(43, 1).await;
    let asked = |mut decision: Value, id: &str| {
        decision["policyCtrlReqTriggers"] = json!(["SUCC_RES_ALLO"]);
        decision["lastReqRuleData"] =
            json!([{ "refPccRuleIds": [id], "reqData": ["SUCC_RES_ALLO"] }]);
        decision
    };
    let not_asked = rule("A", 101, VIDEO, "DOWNLINK", "ENABLED");
    assert_eq!(rig.notify(not_asked).await.0, 204);
    let refused = asked(rule("B", 666, VIDEO, "DOWNLINK", "ENABLED"), "B");
    let (code, reports, _) = rig.notify(refused).await;
    assert_eq!((code, &reports[0]["ruleStatus"]), (200, &json!("INACTIVE")));
    assert!(
        rig.updates(0).await.is_empty(),
        "nothing allocated to report"
    );

    let fine = asked(rule("C", 103, VIDEO, "DOWNLINK", "ENABLED"), "C");
    assert_eq!(rig.notify(fine).await.0, 204);
    let report = json!({
        "repPolicyCtrlReqTriggers": ["SUCC_RES_ALLO"],
        "ruleReports": [{ "pccRuleIds": ["C"], "ruleStatus": "ACTIVE" }],
    });
    assert_eq!(rig.updates(2).await, [report.clone(), report.clone()]);

    // Another decision reports nothing; the trigger is still set.
    let other = json!({ "qosDecs": { "q-C": { "maxbrDl": "5 Mbps" } } });
    assert_eq!(rig.notify(other).await.0, 204);
    assert_eq!(rig.updates(2).await.len(), 2);
    let held = rig.binding().pcc_decisions;
    assert_eq!(held.policy_ctrl_req_triggers, ["SUCC_RES_ALLO"]);
    assert!(held.last_req_rule_data.is_empty());
    rig.pcf.stop().await.ok();
}

/// #3155: what `take_allocated` leaves: requests for other data, and for a rule not
/// held yet; everything while the trigger is not set.
#[test]
fn a_request_stays_until_it_is_answered_3155() {
    let mut d = policy::PccDecisions::default();
    d.apply(&json!({
        "pccRules": { "A": { "pccRuleId": "A" }, "F": { "pccRuleId": "F" } },
        "lastReqRuleData": [
            { "refPccRuleIds": ["A", "F", "later"], "reqData": ["SUCC_RES_ALLO", "CH_ID"] },
        ],
    }));
    let before = d.clone();
    assert!(d.take_allocated(&[]).is_empty());
    assert_eq!(d, before, "the trigger is not set");
    d.apply(&json!({ "policyCtrlReqTriggers": ["SUCC_RES_ALLO"] }));
    assert_eq!(d.take_allocated(&["F".into()]), ["A"]);
    assert_eq!(
        d.last_req_rule_data,
        [
            json!({ "refPccRuleIds": ["A", "F", "later"], "reqData": ["CH_ID"] }),
            json!({ "refPccRuleIds": ["later"], "reqData": ["SUCC_RES_ALLO"] }),
        ]
    );
}
