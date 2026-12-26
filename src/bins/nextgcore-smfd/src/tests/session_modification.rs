//! PDU session modifications: T3591 for the UE's request (#2660), procedures that collide
//! (#2661), the user plane state after a failure (#2662), a refusal by the NG-RAN (#2663).

use super::session_release::{amf, sent, until, Posts};
use super::*;
use context::UpCnxState;
use gsm_build::message_type as mt;
use pfcp_path::stand_in::{associated_upf, StandInUpf};
use timer::SmfTimerId::{T3591, T3592};

/// A PDUSessionResourceModifyUnsuccessfulTransfer; its cause is not read.
const REFUSAL: [u8; 2] = [0, 0];
const BEFORE: (u64, u64, u8) = (30_000_000, 70_000_000, 6);

/// A session with an active user plane and [`BEFORE`] as its QoS, a UPF and an AMF. The
/// test holds `PROCESS_STATE_TEST_LOCK`.
pub(super) struct Rig {
    pub(super) r: String,
    upf: StandInUpf,
    posts: Posts,
    _amf: nextgcore_sbi::server::SbiServer,
    _seeded: crate::context::SeededState,
}

impl Rig {
    pub(super) async fn new(psi: u8) -> Self {
        let _seeded = crate::context::SeededState::track();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        let upf = associated_upf().await;
        let (_amf, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
        let r = seed_notified_session_1387(&format!("imsi-0010100000266{psi:02}"), psi, 0x2660);
        set_amf_1385(&r, port);
        mark_up_cnx_state(&r, UpCnxState::Activated);
        Rig {
            r,
            upf,
            posts,
            _amf,
            _seeded,
        }
    }

    async fn update(&self, body: serde_json::Value) -> (u16, serde_json::Value) {
        let req = SbiRequest::post("/x/modify").with_body(body.to_string(), "application/json");
        let resp = handle_sm_context_update(&self.r, &req).await;
        let body = resp.http.content.as_deref().unwrap_or("null");
        (resp.status, serde_json::from_str(body).unwrap())
    }

    pub(super) async fn ran_sends(&self, kind: &str, transfer: &[u8]) -> (u16, serde_json::Value) {
        use base64::Engine as _;
        let n2 = base64::engine::general_purpose::STANDARD.encode(transfer);
        self.update(serde_json::json!({ "n2SmInfoType": kind, "n2SmInfo": n2 }))
            .await
    }

    /// The PCF gives the session 10/20 Mbps.
    async fn pcf_changes_the_ambr(&self, uplink: &str) {
        let resp = smf_sbi_request_handler(policy_notify_1387(
            &self.r,
            serde_json::json!({ "sessRules": { "SessRule-pol-1387": {
                "sessRuleId": "SessRule-pol-1387",
                "authSessAmbr": { "uplink": uplink, "downlink": "20 Mbps" },
            }}}),
        ))
        .await;
        assert_eq!(resp.status, 204);
    }

    fn state(&self) -> Option<UpCnxState> {
        up_cnx_state_of(&self.r)
    }

    /// The AMBR of the last QER the UPF got.
    fn qer(&self) -> Option<(u64, u64)> {
        let bodies = self.upf.modification_bodies();
        bodies.iter().rev().find_map(|b| updated_qer_mbr_1387(b))
    }

    fn timer(&self) -> Option<GsmProcedureTimer> {
        gsm_procedure_timers().lock().unwrap().get(&self.r).cloned()
    }

    /// Whether downlink data for the session pages the UE.
    async fn downlink_data_pages(&self) -> bool {
        self.posts.lock().unwrap().clear();
        trigger_network_initiated_service_request(smf_n4_seid_for(&self.r), None).await;
        !sent(&self.posts, "/n1-n2-messages").is_empty()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        cancel_gsm_timer(&self.r, T3591);
        cancel_gsm_timer(&self.r, T3592);
        pfcp_path::clear_global_upf_for_test();
    }
}

pub(super) fn part(resp: &SbiResponse, id: &str) -> Option<Vec<u8>> {
    let mut parts = resp.http.parts.iter();
    parts
        .find(|p| p.content_id.as_deref() == Some(id))
        .map(|p| p.data.to_vec())
}

/// #2660: the command that answers a UE's request runs under T3591, whether or not the
/// AMF names an `n2SmInfoType`, and is sent again with the N2 part and the UE's PTI.
#[tokio::test]
async fn a_ue_requested_modification_runs_under_t3591_2660() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(5).await;
    for named in [true, false] {
        let resp = if named {
            handle_sm_context_update(&rig.r, &ue_modification_1399(&rig.r, 5)).await
        } else {
            let request = n1(5, 5, mt::PDU_SESSION_MODIFICATION_REQUEST, &[]);
            handle_n1_sm_message(&rig.r, &request).await
        };
        assert_eq!(resp.status, 200);
        let command = part(&resp, "n1SmMsg").expect("the command");
        assert_eq!(
            command[..4],
            [0x2E, 5, 5, mt::PDU_SESSION_MODIFICATION_COMMAND]
        );
        let n2 = part(&resp, "n2SmInfo").expect("the N2 part");
        let timer = rig.timer().expect("a timer");
        assert_eq!((timer.timer_id, &timer.command), (T3591, &command));
        assert_eq!(timer.n2.map(|n| n.transfer), Some(n2));

        let complete = n1(5, 5, mt::PDU_SESSION_MODIFICATION_COMPLETE, &[]);
        assert_eq!(handle_n1_sm_message(&rig.r, &complete).await.status, 204);
        assert!(rig.timer().is_none(), "the UE's answer ends it");
    }

    // Without a user plane there is nothing for the NG-RAN.
    mark_up_cnx_state(&rig.r, UpCnxState::Deactivated);
    let resp = handle_sm_context_update(&rig.r, &ue_modification_1399(&rig.r, 5)).await;
    assert!(part(&resp, "n1SmMsg").is_some() && part(&resp, "n2SmInfo").is_none());
    assert!(rig.timer().expect("a timer").n2.is_none());
}

/// #2661: one procedure of a session at a time, and a release is not given up.
#[tokio::test]
async fn colliding_procedures_of_a_session_2661() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(6).await;
    let request = |kind, pti| n1(6, pti, kind, &[]);

    // The network modifies: a request of the UE is ignored, its release is not.
    rig.pcf_changes_the_ambr("10 Mbps").await;
    until("T3591", || rig.timer().is_some()).await;
    let before = rig.timer().unwrap().command;
    let resp =
        handle_n1_sm_message(&rig.r, &request(mt::PDU_SESSION_MODIFICATION_REQUEST, 9)).await;
    assert_eq!((resp.status, resp.http.parts.len()), (204, 0));
    assert_eq!(rig.timer().unwrap().command, before, "goes on unchanged");
    let resp = handle_n1_sm_message(&rig.r, &request(mt::PDU_SESSION_RELEASE_REQUEST, 9)).await;
    assert_eq!(resp.status, 200);
    let release = rig.timer().expect("T3592");
    assert_eq!(release.timer_id, T3592);

    // While it is released: the request repeated, a modification, an activation.
    for kind in [
        mt::PDU_SESSION_RELEASE_REQUEST,
        mt::PDU_SESSION_MODIFICATION_REQUEST,
    ] {
        let resp = handle_n1_sm_message(&rig.r, &request(kind, 9)).await;
        assert_eq!((resp.status, resp.http.parts.len()), (204, 0), "{kind:#x}");
    }
    let (status, body) = rig
        .update(serde_json::json!({ "upCnxState": "ACTIVATING" }))
        .await;
    assert_eq!(status, 500);
    assert_eq!(body["upCnxState"], "DEACTIVATED");
    assert!(body["n2SmInfo"].is_null());
    let modification = policy::build_modification_command(6, 0, 1_000, 1_000);
    arm_gsm_timer(&rig.r, T3591, &modification, "imsi", 6, None);
    let timer = rig.timer().expect("a timer");
    assert_eq!((timer.timer_id, timer.command), (T3592, release.command));
}

/// #2662: the state the SMF keeps is the one it answers, so that downlink data pages the
/// UE after a failed activation or deactivation.
#[tokio::test]
async fn a_failure_leaves_the_user_plane_state_that_is_answered_2662() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let good = GNB_SETUP_RESPONSE_TRANSFER;

    // The transfer is missing, unreadable, or the UPF refuses it.
    for (psi, case) in [(10, "missing"), (11, "unreadable"), (12, "refused")] {
        let rig = Rig::new(psi).await;
        mark_up_cnx_state(&rig.r, UpCnxState::Activating);
        let (status, _) = match case {
            "missing" => {
                rig.update(serde_json::json!({ "n2SmInfoType": "PDU_RES_SETUP_RSP" }))
                    .await
            }
            "unreadable" => rig.ran_sends("PDU_RES_SETUP_RSP", &[0xFF; 3]).await,
            _ => {
                rig.upf.answer_sessions_with(69);
                let answer = rig.ran_sends("PDU_RES_SETUP_RSP", &good).await;
                rig.upf.answer_sessions_with(1);
                assert_eq!(answer.1["upCnxState"], "DEACTIVATED");
                answer
            }
        };
        assert!(status >= 400, "{case}: {status}");
        assert_eq!(rig.state(), Some(UpCnxState::Deactivated), "{case}");
        assert!(rig.downlink_data_pages().await, "{case}");
    }

    let rig = Rig::new(7).await;
    let (status, body) = rig.ran_sends("PDU_RES_SETUP_RSP", &good).await;
    assert_eq!((status, &body["upCnxState"]), (200, &"ACTIVATED".into()));
    assert_eq!(rig.state(), Some(UpCnxState::Activated));

    // A path switch that fails: the UPF still sends to the source.
    let (status, body) = rig.ran_sends("PATH_SWITCH_REQ", &[0xFF; 3]).await;
    assert!(status >= 400 && body["upCnxState"].is_null(), "{body}");
    assert_eq!(rig.state(), Some(UpCnxState::Activated));

    // A deactivation without an answer of the UPF.
    rig.upf.answer_sessions_with(69);
    let (status, body) = rig
        .update(serde_json::json!({ "upCnxState": "DEACTIVATED" }))
        .await;
    rig.upf.answer_sessions_with(1);
    assert_eq!((status, &body["upCnxState"]), (504, &"DEACTIVATED".into()));
    assert_eq!(rig.state(), Some(UpCnxState::Deactivated));
    assert!(rig.downlink_data_pages().await);
}

/// #2663: the NG-RAN refuses the PCF's modification: its command is not sent again, and
/// the UPF and the binding hold the QoS of before. With two out, each answer is for the
/// older one: both refused, only the second, or none.
#[tokio::test]
async fn a_modification_the_ran_refuses_is_undone_2663() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(8).await;
    let refused = REFUSAL;

    rig.pcf_changes_the_ambr("10 Mbps").await;
    until("T3591", || rig.timer().is_some()).await;
    let first = rig.timer().unwrap().command;
    rig.pcf_changes_the_ambr("11 Mbps").await;
    until("the second", || {
        rig.timer().is_some_and(|t| t.command != first)
    })
    .await;
    let (status, _) = rig.ran_sends("PDU_RES_MOD_FAIL", &refused).await;
    assert_eq!(status, 200);
    assert_eq!(enforced_1387(&rig.r).0, 11_000_000, "the second is out");
    assert!(rig.timer().is_some());
    let (status, body) = rig.ran_sends("PDU_RES_MOD_FAIL", &refused).await;
    assert_eq!(status, 200);
    assert!(body["n1SmMsg"].is_null(), "the UE asked for nothing");
    assert!(rig.timer().is_none(), "nothing is sent again");
    assert_eq!(enforced_1387(&rig.r), BEFORE);
    assert_eq!(rig.qer(), Some((BEFORE.0, BEFORE.1)));

    // A refusal of nothing changes nothing.
    rig.upf.clear_seen();
    assert_eq!(rig.ran_sends("PDU_RES_MOD_FAIL", &refused).await.0, 200);
    assert!(rig.upf.seen().is_empty());

    // The NG-RAN takes the first and refuses the second.
    rig.pcf_changes_the_ambr("12 Mbps").await;
    until("T3591", || rig.timer().is_some()).await;
    let first = rig.timer().unwrap().command;
    rig.pcf_changes_the_ambr("13 Mbps").await;
    until("the second", || {
        rig.timer().is_some_and(|t| t.command != first)
    })
    .await;
    assert_eq!(rig.ran_sends("PDU_RES_MOD_RSP", &[0]).await.0, 200);
    assert_eq!(rig.ran_sends("PDU_RES_MOD_FAIL", &refused).await.0, 200);
    assert_eq!(enforced_1387(&rig.r).0, 12_000_000);
}

/// #2663, #2757: a refused change of the 5QI gives the downlink its old marking back.
#[tokio::test]
async fn a_refused_5qi_takes_its_marking_with_it_2663() {
    use n4_build::pfcp_ie as ie;
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(13).await;
    let marking = || {
        rig.upf.modification_bodies().iter().rev().find_map(|b| {
            let far = pfcp_path::find_ie(b, ie::UPDATE_FAR)?;
            let params = pfcp_path::find_ie(far, ie::UPDATE_FORWARDING_PARAMETERS)?;
            pfcp_path::find_ie(params, ie::TRANSPORT_LEVEL_MARKING).map(<[u8]>::to_vec)
        })
    };
    let resp = smf_sbi_request_handler(policy_notify_1387(
        &rig.r,
        serde_json::json!({ "sessRules": { "SessRule-pol-1387": {
            "sessRuleId": "SessRule-pol-1387",
            "authDefQos": { "5qi": 7, "arp": { "priorityLevel": 8 } },
        }}}),
    ))
    .await;
    assert_eq!(resp.status, 204);
    until("T3591", || rig.timer().is_some()).await;
    assert_eq!(marking(), Some(vec![10 << 2, 0xFC]), "5QI 7: AF11");
    assert_eq!(rig.ran_sends("PDU_RES_MOD_FAIL", &REFUSAL).await.0, 200);
    assert_eq!(enforced_1387(&rig.r), BEFORE);
    assert_eq!(marking(), Some(vec![18 << 2, 0xFC]), "5QI 6: AF21");
}

/// #2663: a UE whose modification the NG-RAN refuses is told so with its PTI.
#[tokio::test]
async fn the_ue_is_told_that_its_modification_failed_2663() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(9).await;
    let resp = handle_sm_context_update(&rig.r, &ue_modification_1399(&rig.r, 9)).await;
    assert_eq!(resp.status, 200);
    use base64::Engine as _;
    let n2 = base64::engine::general_purpose::STANDARD.encode(REFUSAL);
    let failed = serde_json::json!({ "n2SmInfoType": "PDU_RES_MOD_FAIL", "n2SmInfo": n2 });
    let resp = handle_sm_context_update(
        &rig.r,
        &SbiRequest::post("/x/modify").with_body(failed.to_string(), "application/json"),
    )
    .await;
    let reject = part(&resp, "n1SmMsg").expect("a reject");
    assert_eq!(
        reject[..5],
        [
            0x2E,
            9,
            5,
            mt::PDU_SESSION_MODIFICATION_REJECT,
            policy::gsm_cause::REQUEST_REJECTED_UNSPECIFIED
        ]
    );
    assert!(rig.timer().is_none());
    assert_eq!(enforced_1387(&rig.r), BEFORE);
}

/// #2741: a default flow that becomes a GBR one gets a QER at the UPF, and its rates go to the
/// NG-RAN and the UE, as a change of them does. What the NG-RAN refuses is undone, a GBR 5QI
/// without rates changes nothing, and with a non-GBR one the QER has the Session-AMBR.
#[tokio::test]
async fn a_default_flow_becomes_a_gbr_one_and_back_2741() {
    use n4_build::pfcp_ie::{CREATE_QER, QER_ID, UPDATE_PDR, UPDATE_QER};
    use serde_json::json;
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let rig = Rig::new(14).await;
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        let b = bindings.get_mut(&rig.r).unwrap();
        b.pcc_sdf_flow = Some(default_flow::refs(b.qfi, None));
    }
    let qfi = lookup_policy_binding(&rig.r).unwrap().qfi;
    let authorised = |mut qos: serde_json::Value| {
        qos["arp"] = json!({ "priorityLevel": 8 });
        let rule = json!({ "sessRuleId": "SessRule-pol-1387", "authDefQos": qos });
        let decision = json!({ "sessRules": { "SessRule-pol-1387": rule } });
        rig.upf.clear_seen();
        let request = policy_notify_1387(&rig.r, decision);
        async { assert_eq!(smf_sbi_request_handler(request).await.status, 204) }
    };
    let ambr = (1, Some((30_000, 70_000)));
    let body = || rig.upf.modification_bodies().last().cloned().expect("one");
    // The 5QI and rates (MFBR DL and UL, GFBR DL and UL) for the NG-RAN, and the UE's command.
    let told = || async {
        until("T3591", || rig.timer().is_some()).await;
        let timer = rig.timer().unwrap();
        let n2 = timer.n2.expect("the N2 part").transfer;
        let mut flows = n2_transfer::test_view::modify_request(&n2).flows;
        assert_eq!(flows.len(), 1);
        let (told, qos) = flows.remove(0);
        assert_eq!(told, qfi);
        let qos = qos.expect("the profile");
        ((qos.five_qi, qos.gbr), timer.command)
    };
    let done = || async {
        assert_eq!(rig.ran_sends("PDU_RES_MOD_RSP", &[0]).await.0, 200);
        cancel_gsm_timer(&rig.r, T3591);
    };
    let rates = |gfbr_ul: u64| {
        let m = 1_000_000;
        (Some(2), Some((4 * m, 3 * m, 2 * m, gfbr_ul * m)))
    };
    let guaranteed = |mbps: u8| {
        [
            2, 3, 6, 0, mbps, 3, 3, 6, 0, 2, 4, 3, 6, 0, 3, 5, 3, 6, 0, 4,
        ]
    };

    authorised(json!({
        "5qi": 2, "gbrUl": "1 Mbps", "gbrDl": "2 Mbps", "maxbrUl": "3 Mbps", "maxbrDl": "4 Mbps",
    }))
    .await;
    assert_eq!(qers_2315(&body(), UPDATE_QER), [ambr]);
    assert_eq!(qers_2315(&body(), CREATE_QER), [(2, Some((3_000, 4_000)))]);
    let pdrs = flat_ies(&body())
        .into_iter()
        .filter(|(t, _)| *t == UPDATE_PDR);
    let named: Vec<_> = pdrs
        .map(|(_, v)| flat_ies(&v).into_iter().filter(|(t, _)| *t == QER_ID))
        .map(|ids| ids.map(|(_, v)| v[3]).collect::<Vec<_>>())
        .collect();
    assert_eq!(named, [[2], [2]], "both PDRs of the flow");
    let (ran, ue) = told().await;
    assert_eq!(ran, rates(1));
    assert!(ue.windows(20).any(|w| w == guaranteed(1)), "{ue:02x?}");
    done().await;

    // Only a rate.
    authorised(json!({ "gbrUl": "2 Mbps" })).await;
    let own = (2, Some((3_000, 4_000)));
    assert_eq!(qers_2315(&body(), UPDATE_QER), [ambr, own]);
    let (ran, ue) = told().await;
    assert_eq!(ran, rates(2));
    assert!(ue.windows(20).any(|w| w == guaranteed(2)), "{ue:02x?}");
    rig.upf.clear_seen();
    assert_eq!(rig.ran_sends("PDU_RES_MOD_FAIL", &REFUSAL).await.0, 200);
    let held = || lookup_policy_binding(&rig.r).unwrap();
    let flow = held().default_flow_rates().expect("a GBR flow");
    assert_eq!(flow.gfbr_ul, 1_000_000, "undone");
    assert_eq!(qers_2315(&body(), UPDATE_QER), [ambr, own]);

    // Without a rate the session rule stays.
    let none = json!({
        "5qi": 1, "gbrUl": null, "gbrDl": null, "maxbrUl": null, "maxbrDl": null,
    });
    authorised(none).await;
    assert_eq!(held().five_qi, 2);
    assert_eq!(held().default_flow_rates(), Some(flow));
    cancel_gsm_timer(&rig.r, T3591);

    authorised(json!({ "5qi": 7 })).await;
    let own = (2, Some((30_000, 70_000)));
    assert_eq!(qers_2315(&body(), UPDATE_QER), [ambr, own]);
    assert_eq!(told().await.0, (Some(7), None));
    assert_eq!(held().pcc_sdf_flow.unwrap().qer_id, 2, "it keeps its QER");
}
