//! A UE in a non-allowed area, and a change of what restricts it (#3474): the requests of the
//! other NFs, the notifications of the UDM and the PCF, and what the UE and its NG-RAN node get.

use super::am_policy_tests::{
    asked, is_service_area_command, locks, notify, pcf, process, registered_ue, sent, Locks,
    RESOURCE,
};
use super::handler_tests::{hold_session, n1n2_transfer, ASSOC, MOD_CMD, MOD_TRANSFER};
use super::mobility_restriction_tests::{area, told, List, DOWNLINK_NAS, PLMN_001_01};
use super::*;
use crate::gmm_build::registration_type::{EMERGENCY, INITIAL, PERIODIC_UPDATING};
use crate::namf_server::test_namf_request_handler as namf;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use tokio::sync::mpsc::{Receiver, UnboundedReceiver};

const RELEASE_COMMAND: [u8; 5] = [0x2E, 1, 0, 0xD3, 36];
const DEREGISTRATION: u8 = message_type::DEREGISTRATION_REQUEST_TO_UE;

pub(super) struct Setup {
    pub(super) server: NgapServer,
    pcf_asked: UnboundedReceiver<(String, Value)>,
    _pcf: SbiServer,
    _locks: Locks,
}

pub(super) async fn setup() -> Setup {
    let (_pcf, port, pcf_asked) = pcf(json!({}), json!({})).await;
    let _locks = locks(port).await;
    Setup {
        server: capturing_ngap_server().await,
        pcf_asked,
        _pcf,
        _locks,
    }
}

/// The area that is the UE's, tracking area 1, or another one.
fn only_there() -> Value {
    area("NOT_ALLOWED_AREAS", &[1])
}

fn elsewhere() -> Value {
    area("NOT_ALLOWED_AREAS", &[2])
}

/// Replace `member` of the subscription of the UE `id`, unnoticed.
pub(super) fn set_restriction(server: &mut NgapServer, id: u64, member: &str, value: Value) {
    server.ue_auth_state.with_mut(id, |s| {
        let data = s.amf_ue.am_data.as_mut().expect("the am-data");
        data[member] = value;
    });
}

/// The answer to the UDM's notification that `member` is `value` now, or that it is gone.
pub(super) async fn udm_notifies(supi: &str, member: &str, value: Option<Value>) -> SbiResponse {
    let path = format!("/{member}");
    let change = match value {
        Some(value) => json!({ "op": "REPLACE", "path": path, "newValue": value }),
        None => json!({ "op": "REMOVE", "path": path }),
    };
    let body = json!({ "notifyItems": [{
        "resourceId": format!("http://udm/nudm-sdm/v2/{supi}/am-data"),
        "changes": [change],
    }] });
    let path = format!("/namf-callback/v1/{supi}/sdmsubscription-notify/sdm-{supi}");
    namf(SbiRequest::post(path).with_json_body(&body).expect("json")).await
}

pub(super) fn cause_of(response: &SbiResponse, pointer: &str) -> String {
    let body = response.http.content.as_deref().unwrap_or("null");
    let body: Value = serde_json::from_str(body).expect("json");
    let cause = body.pointer(pointer).and_then(Value::as_str);
    cause.unwrap_or_default().to_string()
}

/// What the SMF is answered, for a connected and an idle UE in tracking area 1 (TS 23.502
/// §4.2.3.3 step 3b, TS 29.518 §5.2.2.3.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_is_refused_in_a_non_allowed_area_3474() {
    let mut x = setup().await;
    let _downlinks = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let _pages = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let id = 3_474_001u64;
    let supi = registered_ue(&mut x.server, id, 71);
    for psi in [1, 2] {
        hold_session(&mut x.server, id, psi, &format!("sm-3474-{psi}"), 1);
    }
    {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let mut session = ctx.sess_find_by_psi(id, 2).expect("held");
        session.dnn = Some(x.server.emergency.emergency_dnn().to_string());
        assert!(ctx.sess_update(&session));
    }
    let modify = Some(("PDU_RES_MOD_REQ", Some(&MOD_TRANSFER[..])));
    let user_plane = Some(("PDU_RES_SETUP_REQ", Some(&MOD_TRANSFER[..])));
    let release = Some(("PDU_RES_REL_CMD", Some(&MOD_TRANSFER[..])));
    let (command, end) = (Some(&MOD_CMD[..]), Some(&RELEASE_COMMAND[..]));
    // Whether each one is refused, when the area is not allowed.
    let requests = [
        (1, modify, command, true),
        (1, None, command, true),
        (1, user_plane, None, true),
        // An octet too short to be a 5GSM message.
        (1, None, Some(&[0x2E][..]), true),
        // To end the session is not to obtain a service.
        (1, release, end, false),
        (1, release, None, false),
        (1, None, end, false),
        // A regulatory prioritized service.
        (2, modify, command, false),
    ];
    for idle in [false, true] {
        x.server.ue_auth_state.with_mut(id, |s| s.cm_idle = idle);
        for (restriction, priority, is_restricted) in [
            (only_there(), false, true),
            (area("ALLOWED_AREAS", &[2]), false, true),
            (elsewhere(), false, false),
            (only_there(), true, false),
        ] {
            set_restriction(
                &mut x.server,
                id,
                "serviceAreaRestriction",
                restriction.clone(),
            );
            x.server
                .ue_auth_state
                .with_mut(id, |s| s.amf_ue.priority_subscription = priority);
            for (psi, n2, n1, refusable) in &requests {
                let what = format!(
                    "{restriction}, priority {priority}, idle {idle}: PSI {psi}, {n2:?}, {n1:?}"
                );
                let got = n1n2_transfer(&supi, *psi, *n2, *n1).await;
                if *refusable && is_restricted {
                    assert_eq!(got.status, 403, "{what}");
                    let cause = cause_of(&got, "/error/cause");
                    assert_eq!(cause, "UE_IN_NON_ALLOWED_AREA", "{what}");
                } else {
                    assert_ne!(got.status, 403, "{what}");
                }
                let ctx = crate::context::amf_self();
                let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
                let queued = ctx.connected_downlink_drain().len();
                if *refusable && is_restricted {
                    assert_eq!(queued, 0, "{what}: nothing goes to the UE");
                }
            }
        }
    }
    x.server.forget_ue(id);
}

/// TS 29.518 §5.4.2.2: the UE is made reachable for regulatory prioritized service alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_in_a_non_allowed_area_is_made_reachable_for_one_thing_3474() {
    let mut x = setup().await;
    let id = 3_474_011u64;
    let supi = registered_ue(&mut x.server, id, 72);
    let ask = |reachability: &str| {
        let path = format!("/namf-mt/v1/ue-contexts/{supi}/ue-reachind");
        let body = json!({ "reachability": reachability });
        namf(SbiRequest::post(path).with_json_body(&body).expect("json"))
    };
    for (restriction, asked_for, status, answer) in [
        (only_there(), "REACHABLE", 403, "UE_IN_NON_ALLOWED_AREA"),
        (only_there(), "REGULATORY_ONLY", 200, "REGULATORY_ONLY"),
        (elsewhere(), "REACHABLE", 200, "REACHABLE"),
        (elsewhere(), "REGULATORY_ONLY", 200, "REACHABLE"),
    ] {
        set_restriction(
            &mut x.server,
            id,
            "serviceAreaRestriction",
            restriction.clone(),
        );
        let got = ask(asked_for).await;
        let pointer = if status == 200 {
            "/reachability"
        } else {
            "/cause"
        };
        let got = (got.status, cause_of(&got, pointer));
        assert_eq!(
            got,
            (status, answer.to_string()),
            "{asked_for}, {restriction}"
        );
    }
    x.server.forget_ue(id);
}

/// A changed restriction of the subscription is told to the connected UE and its NG-RAN node
/// at once (TS 23.501 §5.3.4.1.2), and a changed service area to the PCF (TS 29.507
/// §4.2.3.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_subscription_reaches_the_ue_the_node_and_the_pcf_3474() {
    let mut x = setup().await;
    let id = 3_474_021u64;
    let supi = registered_ue(&mut x.server, id, 73);
    let none = List {
        serving: PLMN_001_01.to_vec(),
        ..List::default()
    };
    let not_2 = [0x80, 0x00, 0xF1, 0x10, 0, 0, 2];
    let everywhere = [0x60, 0x00, 0xF1, 0x10];
    let steps = [
        (
            "serviceAreaRestriction",
            Some(elsewhere()),
            &not_2[..],
            List {
                not_allowed: Some(vec![2]),
                ..none.clone()
            },
        ),
        (
            "forbiddenAreas",
            Some(json!([{ "tacs": ["000009"] }])),
            &not_2,
            List {
                not_allowed: Some(vec![2]),
                forbidden: vec![9],
                ..none.clone()
            },
        ),
        (
            "serviceAreaRestriction",
            None,
            &everywhere,
            List {
                forbidden: vec![9],
                ..none.clone()
            },
        ),
        ("forbiddenAreas", None, &everywhere, none.clone()),
        (
            "ratRestrictions",
            Some(json!(["EUTRA"])),
            &everywhere,
            List {
                rats: Some(0b1000_0000),
                ..none.clone()
            },
        ),
        (
            "primaryRatRestrictions",
            Some(json!(["EUTRA"])),
            &everywhere,
            List {
                rats: Some(0b1000_0000),
                rats_by_role: Some((0b1000_0000, 0)),
                ..none.clone()
            },
        ),
        (
            "secondaryRatRestrictions",
            Some(json!(["NR"])),
            &everywhere,
            List {
                rats: Some(0b1000_0000),
                rats_by_role: Some((0b1000_0000, 0b0100_0000)),
                ..none.clone()
            },
        ),
        (
            "coreNetworkTypeRestrictions",
            Some(json!(["EPC"])),
            &everywhere,
            List {
                rats: Some(0b1000_0000),
                rats_by_role: Some((0b1000_0000, 0b0100_0000)),
                no_epc: true,
                ..none.clone()
            },
        ),
    ];
    for (member, value, list, for_node) in steps {
        let what = format!("{member}: {value:?}");
        let got = udm_notifies(&supi, member, value.clone()).await;
        assert_eq!(got.status, 204, "{what}");
        process(&mut x.server).await;
        let pdus = take_sent_ngap(&mut x.server);
        let [(_, pdu)] = &pdus[..] else {
            panic!("{what}: one message, not {}", pdus.len());
        };
        assert_eq!(told(pdu), Some((DOWNLINK_NAS, Some(for_node))), "{what}");
        let super::handler_tests::Sent::DownlinkNas { nas_pdu, .. } =
            super::handler_tests::decode_sent(pdu)
        else {
            panic!("{what}: a DOWNLINK NAS TRANSPORT");
        };
        assert!(
            is_service_area_command(&nas_pdu[7..], list),
            "{what}: {nas_pdu:02x?}"
        );
        x.server.ue_auth_state.with_mut(id, |s| s.retx = None);
        if member == "serviceAreaRestriction" {
            let (path, body) = asked(&mut x.pcf_asked).await;
            assert!(path.ends_with("/am-1/update"), "{what}: {path}");
            let area = value.clone().unwrap_or(json!({}));
            let report = json!({ "triggers": ["SERV_AREA_CH"], "servAreaRes": area });
            assert_eq!(body, report, "{what}");
        }
        // Again: nothing changes, and nothing is sent.
        assert_eq!(udm_notifies(&supi, member, value).await.status, 204);
        process(&mut x.server).await;
        assert!(take_sent_ngap(&mut x.server).is_empty(), "{what}, again");
    }
    assert!(x.pcf_asked.try_recv().is_err(), "of the service area alone");

    // A value that the AMF cannot enforce is refused, and changes nothing.
    let held = |server: &NgapServer| {
        let ue = server.ue_auth_state.get(id).expect("held");
        ue.amf_ue.am_data.clone()
    };
    let before = held(&x.server);
    for (member, value) in [
        ("forbiddenAreas", json!([{ "areaCode": "a" }])),
        ("ratRestrictions", json!(["XX"])),
        (
            "serviceAreaRestriction",
            json!({ "restrictionType": "ALLOWED_AREAS", "areas": [{}] }),
        ),
        ("serviceAreaRestriction", json!({ "maxNumOfTAs": "two" })),
    ] {
        // The primary RATs hide the other member (TS 29.503 Table 6.1.6.2.4-1 NOTE 2).
        if member == "ratRestrictions" {
            set_restriction(&mut x.server, id, "primaryRatRestrictions", Value::Null);
        }
        let got = udm_notifies(&supi, member, Some(value.clone())).await;
        let got = (got.status, cause_of(&got, "/cause"));
        assert_eq!(
            got,
            (400, "UNSPECIFIED_MSG_FAILURE".to_string()),
            "{member}: {value}"
        );
        if member == "ratRestrictions" {
            set_restriction(
                &mut x.server,
                id,
                "primaryRatRestrictions",
                json!(["EUTRA"]),
            );
        }
    }
    process(&mut x.server).await;
    assert!(take_sent_ngap(&mut x.server).is_empty());
    assert_eq!(held(&x.server), before);

    // One that the AMF got at the registration does not hinder another change.
    set_restriction(
        &mut x.server,
        id,
        "forbiddenAreas",
        json!([{ "areaCode": "a" }]),
    );
    let got = udm_notifies(&supi, "serviceAreaRestriction", Some(elsewhere())).await;
    assert_eq!(got.status, 204);
    process(&mut x.server).await;
    let _ = take_sent_ngap(&mut x.server);
    x.server.forget_ue(id);
}

/// A UE that its changed subscription does not allow where it is, is deregistered (TS 23.502
/// §4.5.1), with the cause that a registration gets there, unless it has emergency services.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_may_not_stay_is_deregistered_3474() {
    let mut x = setup().await;
    let here = || json!([{ "tacs": ["000001"] }]);
    let cases = [
        ("forbiddenAreas", here(), INITIAL, Some(15u8)),
        ("ratRestrictions", json!(["NR"]), INITIAL, Some(15)),
        ("ratRestrictions", json!(["NR", "EUTRA"]), INITIAL, Some(27)),
        (
            "forbiddenAreas",
            json!([{ "tacs": ["000002"] }]),
            INITIAL,
            None,
        ),
        ("forbiddenAreas", here(), EMERGENCY, None),
    ];
    for (id, (member, value, kind, cause)) in (3_474_031u64..).zip(cases) {
        let what = format!("{member}: {value}, type {kind}");
        let supi = registered_ue(&mut x.server, id, 74);
        x.server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.registration_type = kind;
        });
        if kind == EMERGENCY {
            let handler = &mut x.server.emergency;
            handler.handle_emergency_registration(id, true);
        }
        let got = udm_notifies(&supi, member, Some(value.clone())).await;
        assert_eq!(got.status, 204, "{what}");
        process(&mut x.server).await;
        x.server.process_network_deregs().await;
        let (nas, _) = sent(&mut x.server);
        let record = x.server.ue_auth_state.get(id).expect("held");
        assert_eq!(
            record.network_deregistration_pending,
            cause.is_some(),
            "{what}"
        );
        match cause {
            Some(cause) => {
                assert_eq!(nas.len(), 1, "{what}: no other command");
                assert_eq!(nas[0][2], DEREGISTRATION, "{what}");
                assert!(nas[0].ends_with(&[0x58, cause]), "{what}: {nas:02x?}");
            }
            None => assert!(nas.iter().all(|m| m[2] != DEREGISTRATION), "{what}"),
        }
        x.server.forget_ue(id);
    }

    // A change of something else does not end a registration that goes on there.
    let id = 3_474_039u64;
    let supi = registered_ue(&mut x.server, id, 74);
    set_restriction(&mut x.server, id, "forbiddenAreas", here());
    let got = udm_notifies(&supi, "serviceAreaRestriction", Some(elsewhere())).await;
    assert_eq!(got.status, 204);
    process(&mut x.server).await;
    x.server.process_network_deregs().await;
    let (nas, _) = sent(&mut x.server);
    assert!(nas.iter().all(|m| m[2] != DEREGISTRATION), "{nas:02x?}");
    x.server.forget_ue(id);
}

/// The subscribers of the UE's reachability learn that it is reachable for regulatory
/// prioritized service alone, once, and that this ended (TS 23.502 §4.15.4.2). For downlink
/// traffic it is reachable at the end only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reachability_follows_the_area_3474() {
    let mut x = setup().await;
    let id = 3_474_041u64;
    let supi = registered_ue(&mut x.server, id, 75);
    let (status, status_port, mut status_rx) = notify_sink().await;
    let (dl, dl_port, mut dl_rx) = notify_sink().await;
    let nothing_more = |rx: &mut Receiver<String>| rx.try_recv().is_err();

    // Where nothing is restricted a move is no report.
    let for_dl = Some("UE_REACHABLE_DL_TRAFFIC");
    let (early, early_port, mut early_rx) = notify_sink().await;
    let reachable = |server: &NgapServer, reachable: bool| {
        server.ue_auth_state.with_mut(id, |s| {
            s.cm_idle = !reachable;
            s.mobile_reachable_expired = !reachable;
        });
    };
    reachable(&x.server, false);
    let _early = subscribe_reachability(&supi, early_port, for_dl, false).await;
    reachable(&x.server, true);
    x.server.report_location_change(id);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(nothing_more(&mut early_rx));
    early.stop().await.expect("stop");

    set_restriction(&mut x.server, id, "serviceAreaRestriction", only_there());
    let _status = subscribe_reachability(&supi, status_port, None, false).await;
    assert_eq!(next_reachability(&mut status_rx).await, "REGULATORY_ONLY");
    let _dl = subscribe_reachability(&supi, dl_port, for_dl, false).await;

    // The UDM, the PCF and the location of the UE change it.
    let restrict = |kind: &str, tacs: &[u32]| json!({ "resourceUri": RESOURCE, "servAreaRes": area(kind, tacs) });
    for restricted in [false, true, false, true, false, true, false] {
        let area = if restricted {
            only_there()
        } else {
            elsewhere()
        };
        let got = udm_notifies(&supi, "serviceAreaRestriction", Some(area)).await;
        assert_eq!(got.status, 204);
        let state = if restricted {
            "REGULATORY_ONLY"
        } else {
            "REACHABLE"
        };
        assert_eq!(next_reachability(&mut status_rx).await, state);
        if !restricted {
            assert_eq!(next_reachability(&mut dl_rx).await, "REACHABLE");
        }
    }
    let policies = [
        ("update", restrict("ALLOWED_AREAS", &[2]), "REGULATORY_ONLY"),
        (
            "terminate",
            json!({ "resourceUri": RESOURCE, "cause": "UNSPECIFIED" }),
            "REACHABLE",
        ),
    ];
    for (op, body, state) in policies {
        assert_eq!(notify(&supi, op, body).await, 204);
        assert_eq!(next_reachability(&mut status_rx).await, state, "{op}");
    }
    assert_eq!(next_reachability(&mut dl_rx).await, "REACHABLE");
    for (tac, state) in [(2, "REGULATORY_ONLY"), (3, "REACHABLE")] {
        x.server
            .ue_auth_state
            .with_mut(id, |s| s.amf_ue.nr_tai.tac = tac);
        x.server.report_location_change(id);
        // The same location again.
        x.server.report_location_change(id);
        assert_eq!(next_reachability(&mut status_rx).await, state, "in {tac}");
    }
    assert_eq!(next_reachability(&mut dl_rx).await, "REACHABLE");

    // It is connected again, in the non-allowed area, and later the timer ends there.
    x.server
        .ue_auth_state
        .with_mut(id, |s| s.amf_ue.nr_tai.tac = 2);
    let ue = x.server.ue_auth_state.get(id).expect("held").amf_ue;
    crate::namf_server::fire_reachable_on_connection(&ue);
    assert_eq!(next_reachability(&mut status_rx).await, "REGULATORY_ONLY");
    x.server.ue_auth_state.with_mut(id, |s| {
        s.cm_idle = true;
        s.mobile_reachable_expired = true;
    });
    crate::namf_server::fire_reachability_change(&ue, "UNREACHABLE");
    assert_eq!(next_reachability(&mut status_rx).await, "UNREACHABLE");
    crate::namf_server::fire_area_reachability(&ue);

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(nothing_more(&mut status_rx) && nothing_more(&mut dl_rx));
    x.server.forget_ue(id);
    status.stop().await.expect("stop");
    dl.stop().await.expect("stop");
}

/// The Service area list of a REGISTRATION ACCEPT for a UE that visits more tracking areas
/// than its limit: the areas assigned stay until its next initial registration (TS 23.501
/// §5.3.4.1.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limited_area_of_a_ue_is_assigned_by_its_visits_3474() {
    use super::handler_tests::registration_accept_of;
    use super::slice_selection_tests::{stand_in, NssfEnv, Serves};
    let _locks = locks(1).await;
    let nssai = json!({
        "defaultSingleNssais": [{ "sst": 1 }],
        "amData": { "serviceAreaRestriction": { "maxNumOfTAs": 2 } },
    });
    let (_nf, port, _) = stand_in(nssai, None).await;
    let _pcf = super::integrity_failure_tests::PcfEnv::set(port);
    let _nssf = NssfEnv::set(port);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[SNssai { sst: 1, sd: None }]);
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    let id = 3_474_051u64;
    let list = |tacs: &[u8]| {
        let mut value = vec![tacs.len() as u8 - 1, 0x00, 0xF1, 0x10];
        value.extend(tacs.iter().flat_map(|tac| [0, 0, *tac]));
        Some(value)
    };
    let steps = [
        (INITIAL, 1, list(&[1]), false),
        (PERIODIC_UPDATING, 2, list(&[2, 1]), false),
        (PERIODIC_UPDATING, 3, list(&[1, 2]), true),
        (PERIODIC_UPDATING, 1, list(&[1, 2]), false),
        (INITIAL, 3, list(&[3]), false),
    ];
    for (kind, tac, expected, is_restricted) in steps {
        let what = format!("type {kind} in {tac}");
        if kind == INITIAL {
            let assigned = server
                .ue_auth_state
                .get(id)
                .map(|s| s.amf_ue.assigned_tacs.clone());
            secured_again(&mut server, id, assigned.unwrap_or_default());
        }
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.registration_type = kind;
            s.amf_ue.nr_tai.tac = tac;
        });
        if kind == INITIAL {
            let _ = server.complete_registration(ASSOC, id, 76).await;
            server.settle_steps().await;
            let accept = take_sent_ngap(&mut server)
                .iter()
                .find_map(|(_, pdu)| super::handler_tests::decode_ics(pdu)?.nas_pdu)
                .expect("a REGISTRATION ACCEPT");
            let accept = registration_accept_of(&accept);
            let got = accept.service_area_list;
            assert_eq!(got, expected, "{what}");
        } else {
            let before = server.ue_auth_state.get(id).expect("held");
            let before = before.amf_ue.assigned_tacs.clone();
            let _ = server.complete_registration(ASSOC, id, 76).await;
            server.settle_steps().await;
            let _ = take_sent_ngap(&mut server);
            server.ue_auth_state.with_mut(id, |s| {
                let kept = &s.amf_ue.assigned_tacs;
                assert!(kept.starts_with(&before), "{what}: {kept:?}");
                s.amf_ue.assigned_tacs = before;
                s.retx = None;
            });
            let ue = server.ue_auth_state.get(id).expect("held").amf_ue;
            let got = crate::mobility_restrictions::service_area_list(&ue);
            assert_eq!(got, expected, "{what}");
            server.report_location_change(id);
        }
        let ue = server.ue_auth_state.get(id).expect("held").amf_ue;
        let restricted = crate::mobility_restrictions::service_is_restricted(&ue);
        assert_eq!(restricted, is_restricted, "{what}");
    }
    server.forget_ue(id);
}

fn secured_again(server: &mut NgapServer, id: u64, assigned: Vec<u32>) {
    super::handler_tests::secured_registered_ue(server, id, 76);
    server.ue_auth_state.with_mut(id, |s| {
        let ue = &mut s.amf_ue;
        ue.supi = Some(format!("imsi-00101000{id}"));
        ue.requested_nssai = vec![SNssai { sst: 1, sd: None }];
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.assigned_tacs = assigned;
    });
}
