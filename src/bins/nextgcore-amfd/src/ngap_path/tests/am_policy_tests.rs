//! The AM policy of the PCF, through the handlers (#2832): the UE, the gNB and the PCF are
//! what sends and gets the messages.

use super::handler_tests::{
    decode_ics, decode_sent, registration_accept_of, secured_registered_ue, Sent, ASSOC,
};
use super::integrity_failure_tests::PcfEnv;
use super::slice_selection_tests::{stand_in, NssfEnv, Serves};
use super::*;
use crate::gmm_build::registration_type::{EMERGENCY, INITIAL, MOBILITY_UPDATING};
use crate::namf_server::test_namf_request_handler as namf;
use nextgcore_ngap_gen::generated as g;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use tokio::sync::mpsc::UnboundedReceiver;

const POLICIES: &str = "/npcf-am-policy-control/v1/policies";
pub(super) const RESOURCE: &str = "http://pcf/npcf-am-policy-control/v1/policies/am-1";

/// A PCF that answers a create with `created` and an update with `updated`. What it is asked
/// about AM policies comes out as path and body.
pub(super) async fn pcf(
    created: Value,
    updated: Value,
) -> (SbiServer, u16, UnboundedReceiver<(String, Value)>) {
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    server
        .start(move |req: SbiRequest| {
            let uri = req.header.uri.clone();
            let body = req.http.content.as_deref().unwrap_or("null");
            let body: Value = serde_json::from_str(body).unwrap_or_default();
            let answer = if uri.ends_with("/update") {
                SbiResponse::with_status(200).with_body(updated.to_string(), "application/json")
            } else if req.header.method == "POST" {
                SbiResponse::with_status(201)
                    .with_header("Location", format!("{uri}/am-1"))
                    .with_body(created.to_string(), "application/json")
            } else {
                SbiResponse::no_content()
            };
            if uri.starts_with(POLICIES) {
                let _ = tx.send((uri, body));
            }
            async { answer }
        })
        .await
        .expect("start");
    (server, addr.port(), rx)
}

/// What the PCF is asked next.
pub(super) async fn asked(rx: &mut UnboundedReceiver<(String, Value)>) -> (String, Value) {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("the PCF is asked")
        .expect("the PCF runs")
}

pub(super) struct Locks {
    _ambr: tokio::sync::MutexGuard<'static, ()>,
    _dereg: tokio::sync::MutexGuard<'static, ()>,
    _pcf: PcfEnv,
    _smf: super::SmfEnvGuard,
    _context: tokio::sync::MutexGuard<'static, ()>,
}

pub(super) async fn locks(pcf_port: u16) -> Locks {
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let _smf = super::SmfEnvGuard::acquire(pcf_port).await;
    let _pcf = PcfEnv::set(pcf_port);
    let _dereg = crate::namf_server::dereg_queue_test_lock().lock().await;
    let _ambr = crate::test_support::UE_AMBR_MODIFICATION_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    Locks {
        _ambr,
        _dereg,
        _pcf,
        _smf,
        _context,
    }
}

/// RFSP index and UE-AMBR (downlink, uplink) that a gNB gets.
pub(super) type ForGnb = (Option<u16>, Option<(u64, u64)>);

/// Those of an INITIAL CONTEXT SETUP REQUEST or UE CONTEXT MODIFICATION REQUEST.
fn for_gnb(pdu: &[u8]) -> Option<ForGnb> {
    let Ok(g::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(pdu) else {
        return None;
    };
    let rates = |v: g::UEAggregateMaximumBitRate| {
        (
            v.ue_aggregate_maximum_bit_rate_dl.0,
            v.ue_aggregate_maximum_bit_rate_ul.0,
        )
    };
    let (mut rfsp, mut ambr) = (None, None);
    match m.value {
        g::InitiatingMessageValue::Id_InitialContextSetup(req) => {
            use g::InitialContextSetupRequestProtocolIEs_EntryValue as Ie;
            for ie in req.protocol_i_es.0 {
                match ie.value {
                    Ie::Id_IndexToRFSP(v) => rfsp = Some(v.0),
                    Ie::Id_UEAggregateMaximumBitRate(v) => ambr = Some(rates(v)),
                    _ => {}
                }
            }
        }
        g::InitiatingMessageValue::Id_UEContextModification(req) => {
            use g::UEContextModificationRequestProtocolIEs_EntryValue as Ie;
            for ie in req.protocol_i_es.0 {
                match ie.value {
                    Ie::Id_IndexToRFSP(v) => rfsp = Some(v.0),
                    Ie::Id_UEAggregateMaximumBitRate(v) => ambr = Some(rates(v)),
                    _ => {}
                }
            }
        }
        _ => return None,
    }
    Some((rfsp, ambr))
}

/// The NAS messages sent to the UE, plain, and what the gNB got for it.
pub(super) fn sent(server: &mut NgapServer) -> (Vec<Vec<u8>>, Vec<ForGnb>) {
    let (mut nas, mut gnb) = (Vec::new(), Vec::new());
    for (_, pdu) in take_sent_ngap(server) {
        gnb.extend(for_gnb(&pdu));
        let message = match decode_ics(&pdu) {
            Some(ics) => ics.nas_pdu,
            None => match decode_sent(&pdu) {
                Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
                _ => None,
            },
        };
        nas.extend(message.map(|m| m[7..].to_vec()));
    }
    (nas, gnb)
}

pub(super) fn is_service_area_command(nas: &[u8], list: &[u8]) -> bool {
    let ie = [&[0x27, list.len() as u8], list].concat();
    nas[2] == message_type::CONFIGURATION_UPDATE_COMMAND && nas.windows(ie.len()).any(|w| w == ie)
}

/// A UE registered in TAC 1, cell 1, with a policy association `am-1` that decided nothing
/// yet. Its subscription has RFSP index 9 and 2 Mbps / 1 Mbps, which its gNB has.
pub(super) fn registered_ue(server: &mut NgapServer, id: u64, ran: u32) -> String {
    let supi = format!("imsi-00101{id:010}");
    secured_registered_ue(server, id, ran);
    server.ue_auth_state.with_mut(id, |s| {
        s.initial_context_setup_request_sent = true;
        s.initial_context_setup_response_received = true;
        s.gnb_has_ue_ambr = true;
        s.policy_association_id = Some("am-1".to_string());
        let ue = &mut s.amf_ue;
        ue.id = id;
        ue.supi = Some(supi.clone());
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.nr_tai.tac = 1;
        ue.nr_cgi.plmn_id = PlmnId::new("001", "01");
        ue.nr_cgi.cell_id = 1;
        ue.sdm_notify_token = Some(format!("sdm-{supi}"));
        ue.policy_association.id = Some("am-1".to_string());
        ue.policy_association.notify_token = Some("t".to_string());
        let subscribed = json!({
            "subscribedUeAmbr": { "downlink": "2 Mbps", "uplink": "1 Mbps" },
            "rfspIndex": 9,
        });
        crate::sdm_notify::adopt_am_data(&supi, ue, subscribed);
        let created = json!({ "suppFeat": "4" });
        let policy = crate::am_policy::AmPolicy::of_answer(&created, &ue.nr_tai);
        ue.am_policy = Some(Box::new(policy));
    });
    supi
}

/// The PCF's notification `op` for the UE `supi`: the status.
pub(super) async fn notify(supi: &str, op: &str, body: Value) -> u16 {
    let path = format!("/namf-callback/v1/{supi}/am-policy-notify/t/{op}");
    let request = SbiRequest::post(path).with_json_body(&body).expect("json");
    namf(request).await.status
}

/// What the NGAP task does with what the SBI handlers queued.
pub(super) async fn process(server: &mut NgapServer) {
    server.process_ue_ambr_modifications().await;
    server.process_service_area_updates().await;
}

const DECIDED: (u64, u64) = (10_000_000, 5_000_000);
const SUBSCRIBED: (u64, u64) = (2_000_000, 1_000_000);

fn decision() -> Value {
    json!({
        "resourceUri": RESOURCE,
        "servAreaRes": {
            "restrictionType": "ALLOWED_AREAS",
            "areas": [{ "tacs": ["000002"] }],
        },
        "rfsp": 7,
        "ueAmbr": { "downlink": "10 Mbps", "uplink": "5 Mbps" },
        "suppFeat": "4",
    })
}

/// The allowed area of [`decision`], as the UE gets it.
const TAC_2: [u8; 7] = [0x00, 0x00, 0xF1, 0x10, 0, 0, 2];
/// No restriction any more.
const EVERYWHERE: [u8; 4] = [0x60, 0x00, 0xF1, 0x10];

/// A `Tac` (TS 29.571) has 4 or 6 hexadecimal digits.
fn tac_value(tac: &Value) -> Option<u32> {
    u32::from_str_radix(tac.as_str()?, 16).ok()
}

/// A registration: the PCF gets the subscribed values, and its answer is in use. Without a
/// decision the subscribed values are. An emergency registration has no association.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_uses_what_the_pcf_decides_2832() {
    let undecided = json!({ "suppFeat": "4" });
    let mut odd = decision();
    odd["rfsp"] = json!(0);
    odd["servAreaRes"]["maxNumOfTAsForNotAllowedAreas"] = json!(3);
    // The UE is in tracking area 1, which is added to the area of tracking area 2.
    let mut limited = decision();
    limited["servAreaRes"]["maxNumOfTAs"] = json!(2);
    let tacs_1_and_2 = vec![0x01, 0x00, 0xF1, 0x10, 0, 0, 1, 0, 0, 2];
    let cases = [
        (INITIAL, decision(), Some(7), DECIDED, Some(TAC_2.to_vec())),
        (INITIAL, undecided, Some(9), SUBSCRIBED, None),
        // What cannot be applied is left out, the rest is in use.
        (INITIAL, odd, Some(9), DECIDED, None),
        (INITIAL, limited, Some(7), DECIDED, Some(tacs_1_and_2)),
        (EMERGENCY, decision(), Some(9), SUBSCRIBED, None),
    ];
    for (id, (kind, answer, rfsp, ambr, area)) in (2_832_001u64..).zip(cases) {
        let what = format!("type {kind}, {answer}");
        let (_pcf, port, mut rx) = pcf(answer, json!({})).await;
        let _locks = locks(port).await;
        let nssai = json!({
            "defaultSingleNssais": [{ "sst": 1 }],
            "amData": {
                "gpsis": ["msisdn-1234567"],
                "internalGroupIds": ["00000001-001-01-0A"],
                "rfspIndex": 9,
                "subscribedUeAmbr": { "downlink": "2 Mbps", "uplink": "1 Mbps" },
                "serviceAreaRestriction": {
                    "restrictionType": "NOT_ALLOWED_AREAS",
                    "areas": [],
                },
            },
        });
        let (_nf, udm, _) = stand_in(nssai.clone(), None).await;
        let _nssf = NssfEnv::set(udm);
        let _guamis = super::serve_only_local_guami();
        let _serves = Serves::set(&[SNssai { sst: 1, sd: None }]);
        let mut server = capturing_ngap_server().await;
        server.udm_override = Some(("127.0.0.1".to_string(), udm));
        secured_registered_ue(&mut server, id, 61);
        server.ue_auth_state.with_mut(id, |s| {
            let ue = &mut s.amf_ue;
            ue.supi = Some(format!("imsi-00101000{id}"));
            ue.pei = Some("imeisv-1234567890123456".to_string());
            ue.registration_type = kind;
            ue.requested_nssai = vec![SNssai { sst: 1, sd: None }];
            ue.nr_tai.plmn_id = PlmnId::new("001", "01");
            ue.nr_tai.tac = 1;
            ue.nr_cgi.plmn_id = PlmnId::new("001", "01");
            ue.nr_cgi.cell_id = 0x12;
        });
        let _ = server.complete_registration(ASSOC, id, 61).await;
        server.settle_steps().await;

        if kind == EMERGENCY {
            assert!(rx.try_recv().is_err(), "{what}: the PCF is not asked");
        } else {
            let (path, body) = asked(&mut rx).await;
            assert_eq!(path, POLICIES, "{what}");
            let am_data = &nssai["amData"];
            for (member, value) in [
                ("supi", json!(format!("imsi-00101000{id}"))),
                ("gpsi", json!("msisdn-1234567")),
                ("pei", json!("imeisv-1234567890123456")),
                ("accessType", json!("3GPP_ACCESS")),
                ("ratType", json!("NR")),
                ("servingPlmn", json!({ "mcc": "001", "mnc": "01" })),
                ("groupIds", am_data["internalGroupIds"].clone()),
                ("rfsp", json!(9)),
                ("ueAmbr", am_data["subscribedUeAmbr"].clone()),
                ("servAreaRes", am_data["serviceAreaRestriction"].clone()),
                ("suppFeat", json!("4")),
            ] {
                assert_eq!(body[member], value, "{what}: {member}");
            }
            let tac = &body["userLoc"]["nrLocation"]["tai"]["tac"];
            assert_eq!(tac, "000001", "{what}");
            assert!(body["guami"]["amfId"].is_string(), "{what}");
            assert!(body["notificationUri"].is_string(), "{what}");
        }
        let (nas, gnb) = sent(&mut server);
        // The UE-AMBR goes with the first session.
        assert_eq!(gnb, [(rfsp, None)], "{what}");
        let owed = server.ue_ambr_owed(id);
        assert_eq!(owed, Some(ambr), "{what}");
        let accept = nas
            .iter()
            .find(|m| m[2] == message_type::REGISTRATION_ACCEPT)
            .expect("an Accept");
        let accept = registration_accept_of(&[&[0; 7], &accept[..]].concat());
        // The subscribed list has no area that is not allowed.
        if let Some(area) = area {
            assert_eq!(accept.service_area_list, Some(area), "{what}");
        } else {
            assert_ne!(accept.service_area_list, Some(TAC_2.to_vec()), "{what}");
        }
        server.forget_ue(id);
    }
}

/// A UE has the association for as long as it is registered normally: a registration for
/// emergency services ends it at the PCF, an update leaves it so, and the next normal
/// registration creates one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_association_is_for_a_normally_registered_ue_only_2832() {
    let (_pcf, port, mut rx) = pcf(decision(), json!({})).await;
    let _locks = locks(port).await;
    let am_data = json!({
        "rfspIndex": 9,
        "subscribedUeAmbr": { "downlink": "2 Mbps", "uplink": "1 Mbps" },
    });
    let data = json!({ "defaultSingleNssais": [{ "sst": 1 }], "amData": am_data });
    let (_nf, udm, _) = stand_in(data, None).await;
    let _nssf = NssfEnv::set(udm);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[SNssai { sst: 1, sd: None }]);
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), udm));
    let id = 2_832_601u64;
    let supi = registered_ue(&mut server, id, 86);
    server.ue_auth_state.with_mut(id, |s| {
        s.ue_policy_association_id = Some("ue-1".to_string());
        s.amf_ue.ue_policy_association.id = Some("ue-1".to_string());
        for held in [
            &mut s.amf_ue.policy_association,
            &mut s.amf_ue.ue_policy_association,
        ] {
            held.pcf = Some(("127.0.0.1".to_string(), port));
        }
        s.amf_ue.requested_nssai = vec![SNssai { sst: 1, sd: None }];
    });
    assert_eq!(notify(&supi, "update", decision()).await, 204);
    process(&mut server).await;
    assert_eq!(sent(&mut server).1, [(Some(7), Some(DECIDED))]);

    let held_policy = format!("{POLICIES}/am-1");
    let steps = [
        (EMERGENCY, vec![&held_policy[..]], false),
        (MOBILITY_UPDATING, vec![], false),
        (INITIAL, vec![POLICIES], true),
        (EMERGENCY, vec![&held_policy[..]], false),
    ];
    for (n, (kind, wanted, holds)) in steps.into_iter().enumerate() {
        let what = format!("step {n}, type {kind}");
        if kind == EMERGENCY {
            server.emergency.handle_emergency_registration(id, true);
        }
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.registration_type = kind;
            s.retx = None;
        });
        let _ = server.complete_registration(ASSOC, id, 86).await;
        server.settle_steps().await;
        process(&mut server).await;

        let mut seen = Vec::new();
        while let Ok((path, _)) = rx.try_recv() {
            seen.push(path);
        }
        assert_eq!(seen, wanted, "{what}");
        let ue = server.ue_auth_state.get(id).expect("the UE");
        assert_eq!(ue.policy_association_id.is_some(), holds, "{what}");
        assert_eq!(ue.amf_ue.policy_association.id.is_some(), holds, "{what}");
        assert_eq!(ue.amf_ue.am_policy.is_some(), holds, "{what}");
        assert_eq!(ue.ue_policy_association_id.is_some(), holds, "{what}");
        let emergency = server.emergency.emergency_context(id).is_some();
        assert_eq!(emergency, !holds, "{what}");
        let (nas, gnb) = sent(&mut server);
        assert!(
            nas.iter()
                .any(|m| m[2] == message_type::REGISTRATION_ACCEPT),
            "{what}: {nas:x?}"
        );
        let in_use = if holds {
            (Some(7), DECIDED)
        } else {
            (Some(9), SUBSCRIBED)
        };
        // The gNB has them from the step before.
        if n != 1 {
            let (rfsp, _) = gnb.last().expect("told");
            assert_eq!(*rfsp, in_use.0, "{what}");
        }
        let held = &ue.amf_ue;
        let ambr = (held.ue_ambr.downlink, held.ue_ambr.uplink);
        assert_eq!((crate::am_policy::rfsp(held), ambr), in_use, "{what}");
    }
    server.forget_ue(id);
}

/// An UpdateNotify reaches the gNB and the UE at once when it is connected; when the policy
/// is terminated the subscribed values do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connected_ue_gets_a_changed_policy_and_its_end_2832() {
    let (_pcf, port, _rx) = pcf(json!({}), json!({})).await;
    let _locks = locks(port).await;
    let mut server = capturing_ngap_server().await;
    let (id, ran) = (2_832_101u64, 81);
    let supi = registered_ue(&mut server, id, ran);

    assert_eq!(notify(&supi, "update", decision()).await, 204);
    process(&mut server).await;
    let (nas, gnb) = sent(&mut server);
    assert_eq!(gnb, [(Some(7), Some(DECIDED))]);
    assert!(
        matches!(&nas[..], [m] if is_service_area_command(m, &TAC_2)),
        "{nas:x?}"
    );
    let ue = server.ue_auth_state.get(id).expect("the UE");
    assert!(crate::mobility_restrictions::service_is_restricted(
        &ue.amf_ue
    ));
    assert!(!ue.service_area_owed && ue.retx.is_some());
    server.ue_auth_state.with_mut(id, |s| s.retx = None);

    // The same again changes nothing.
    assert_eq!(notify(&supi, "update", decision()).await, 204);
    process(&mut server).await;
    assert_eq!(sent(&mut server), (vec![], vec![]));

    let end = json!({ "resourceUri": RESOURCE, "cause": "UNSPECIFIED" });
    assert_eq!(notify(&supi, "terminate", end).await, 204);
    process(&mut server).await;
    let (nas, gnb) = sent(&mut server);
    assert_eq!(gnb, [(Some(9), Some(SUBSCRIBED))]);
    assert!(
        matches!(&nas[..], [m] if is_service_area_command(m, &EVERYWHERE)),
        "{nas:x?}"
    );
    server.forget_ue(id);
}

/// An idle UE is told at its next connection, and one that waits for another procedure
/// after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_cannot_be_told_now_is_told_later_2832() {
    let (_pcf, port, _rx) = pcf(json!({}), json!({})).await;
    let _locks = locks(port).await;
    let mut server = capturing_ngap_server().await;
    for (id, idle) in [(2_832_201u64, true), (2_832_202, false)] {
        let supi = registered_ue(&mut server, id, 82);
        server.ue_auth_state.with_mut(id, |s| {
            s.cm_idle = idle;
            s.retx = (!idle).then(|| NasRetx {
                timer: NasProcTimer::T3555,
                deadline: Instant::now() + Duration::from_secs(60),
                retries: 0,
                ngap_pdu: vec![1],
                nas: RetxNas::Plain,
            });
        });
        assert_eq!(notify(&supi, "update", decision()).await, 204);
        process(&mut server).await;
        assert_eq!(sent(&mut server).0, Vec::<Vec<u8>>::new(), "idle={idle}");
        let owed = |s: &NgapServer| s.ue_auth_state.get(id).expect("the UE").service_area_owed;
        assert!(owed(&server), "idle={idle}");

        server.ue_auth_state.with_mut(id, |s| {
            s.cm_idle = false;
            s.retx = None;
        });
        server
            .reallocate_guti_via_configuration_update(ASSOC, id, 82)
            .await
            .expect("sent");
        let (nas, _) = sent(&mut server);
        assert!(
            matches!(&nas[..], [m] if is_service_area_command(m, &TAC_2)),
            "idle={idle}: {nas:x?}"
        );
        assert!(!owed(&server), "idle={idle}");
        server.forget_ue(id);
    }
}

/// A notification that cannot be applied as a whole is refused, and nothing changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_update_that_cannot_be_applied_is_refused_2832() {
    let (_pcf, port, _rx) = pcf(json!({}), json!({})).await;
    let _locks = locks(port).await;
    let mut server = capturing_ngap_server().await;
    let id = 2_832_301u64;
    let supi = registered_ue(&mut server, id, 83);
    let with = |member: &str, value: Value| {
        let mut body = decision();
        body[member] = value;
        body
    };
    let limited = json!({ "restrictionType": "ALLOWED_AREAS", "maxNumOfTAs": 2 });
    let named = json!({ "restrictionType": "ALLOWED_AREAS", "areas": [{ "areaCode": "a" }] });
    let other = "http://pcf/npcf-am-policy-control/v1/policies/am-2";
    let held = |s: &NgapServer| {
        let ue = s.ue_auth_state.get(id).expect("the UE");
        ue.amf_ue.am_policy.clone()
    };
    let before = held(&server);
    for (body, status) in [
        (with("resourceUri", Value::Null), 400),
        (with("resourceUri", json!(other)), 404),
        (with("rfsp", json!(0)), 400),
        (with("rfsp", json!(257)), 400),
        (with("rfsp", Value::Null), 400),
        (with("ueAmbr", json!({ "uplink": "1 Mbps" })), 400),
        (with("servAreaRes", limited), 400),
        (with("servAreaRes", named), 400),
        (with("servAreaRes", json!("x")), 400),
        (with("triggers", json!("LOC_CH")), 400),
        (with("pras", json!([1])), 400),
    ] {
        assert_eq!(
            notify(&supi, "update", body.clone()).await,
            status,
            "{body}"
        );
        assert_eq!(held(&server), before, "{body}");
    }
    process(&mut server).await;
    assert_eq!(sent(&mut server), (vec![], vec![]));
    server.forget_ue(id);
}

/// The UDM's notification of the `change` of the am-data of the UE `supi`: the status.
pub(super) async fn change_am_data(supi: &str, change: Value) -> u16 {
    let item = json!({
        "resourceId": format!("/nudm-sdm/v2/{supi}/am-data"),
        "changes": [change],
    });
    let path = format!("/namf-callback/v1/{supi}/sdmsubscription-notify/sdm-{supi}");
    let request = SbiRequest::post(path)
        .with_json_body(&json!({ "notifyItems": [item] }))
        .expect("json");
    namf(request).await.status
}

/// #3885: a changed subscribed RFSP index goes to the PCF, and to the gNB of a connected UE at
/// once while the PCF decided on none. One that the PCF decided on stays until its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_subscribed_rfsp_index_reaches_the_gnb_and_the_pcf_3885() {
    let updated = json!({ "resourceUri": RESOURCE, "rfsp": 5 });
    let (_pcf, port, mut rx) = pcf(json!({}), updated).await;
    let _locks = locks(port).await;
    let mut server = capturing_ngap_server().await;
    let id = 3_885_101u64;
    let supi = registered_ue(&mut server, id, 85);
    let index = |v: u16| json!({ "op": "REPLACE", "path": "/rfspIndex", "newValue": v });
    let in_use = |s: &NgapServer| {
        let ue = s.ue_auth_state.get(id).expect("the UE");
        crate::am_policy::rfsp(&ue.amf_ue)
    };
    let ambr = Some(SUBSCRIBED);

    // Without an association there is no PCF to tell.
    let policy = server
        .ue_auth_state
        .with_mut(id, |s| s.amf_ue.am_policy.take())
        .expect("the UE");
    assert_eq!(change_am_data(&supi, index(3)).await, 204);
    process(&mut server).await;
    assert_eq!(sent(&mut server), (vec![], vec![(Some(3), ambr)]));
    // The same again is no change.
    assert_eq!(change_am_data(&supi, index(3)).await, 204);
    process(&mut server).await;
    assert_eq!(sent(&mut server), (vec![], vec![]));
    server
        .ue_auth_state
        .with_mut(id, |s| s.amf_ue.am_policy = policy);

    // The first request that the PCF gets is the one for index 4, and it decides on 5.
    assert_eq!(change_am_data(&supi, index(4)).await, 204);
    let (path, body) = asked(&mut rx).await;
    assert_eq!(path, format!("{POLICIES}/am-1/update"));
    assert_eq!(body, json!({ "triggers": ["RFSP_CH"], "rfsp": 4 }));
    for _ in 0..200 {
        if in_use(&server) == Some(5) {
            break;
        }
        assert_eq!(in_use(&server), Some(4), "the subscribed one until then");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    process(&mut server).await;
    let (_, gnb) = sent(&mut server);
    assert_eq!(gnb.last(), Some(&(Some(5), ambr)));

    // The PCF decided: a removal changes nothing for the gNB, and has no index to report.
    let removal = json!({ "op": "REMOVE", "path": "/rfspIndex" });
    assert_eq!(change_am_data(&supi, removal).await, 204);
    process(&mut server).await;
    assert_eq!(sent(&mut server), (vec![], vec![]));
    assert_eq!(in_use(&server), Some(5));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(rx.try_recv().is_err(), "nothing for the PCF");
    server.forget_ue(id);
}

/// The PCF gets a changed subscribed UE-AMBR, and decides on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pcf_decides_on_a_changed_subscribed_ue_ambr_2832() {
    let updated = json!({
        "resourceUri": RESOURCE,
        "ueAmbr": { "downlink": "20 Mbps", "uplink": "7 Mbps" },
    });
    let (_pcf, port, mut rx) = pcf(json!({}), updated).await;
    let _locks = locks(port).await;
    let mut server = capturing_ngap_server().await;
    let id = 2_832_401u64;
    let supi = registered_ue(&mut server, id, 84);
    assert_eq!(notify(&supi, "update", decision()).await, 204);
    process(&mut server).await;
    sent(&mut server);

    let now = json!({ "downlink": "4 Mbps", "uplink": "3 Mbps" });
    let change = json!({ "op": "REPLACE", "path": "/subscribedUeAmbr", "newValue": now });
    assert_eq!(change_am_data(&supi, change).await, 204);
    let (path, body) = asked(&mut rx).await;
    assert_eq!(path, format!("{POLICIES}/am-1/update"));
    assert_eq!(body, json!({ "triggers": ["UE_AMBR_CH"], "ueAmbr": now }));
    let answered = (20_000_000, 7_000_000);
    for _ in 0..200 {
        let ue = server.ue_auth_state.get(id).expect("the UE");
        let ambr = &ue.amf_ue.ue_ambr;
        if (ambr.downlink, ambr.uplink) == answered {
            break;
        }
        // Until the answer the PCF's last decision is in use, not the subscribed value.
        assert_eq!((ambr.downlink, ambr.uplink), DECIDED);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    process(&mut server).await;
    let (_, gnb) = sent(&mut server);
    assert_eq!(gnb.last(), Some(&(Some(7), Some(answered))));
    server.forget_ue(id);
}

/// A PCF that repeats the presence reporting areas in each answer gets one report for each
/// change of the state (TS 29.507 §4.2.3.1), and not one for each answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_reporting_areas_are_not_reported_again_2832() {
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    let subscribe = json!({
        "resourceUri": RESOURCE,
        "triggers": ["PRA_CH"],
        "pras": {
            "p1": { "praId": "p1", "trackingAreaList": [{ "plmnId": plmn, "tac": "000002" }] },
        },
    });
    let (_pcf, port, mut rx) = pcf(json!({}), subscribe.clone()).await;
    let _locks = locks(port).await;
    let mut server = capturing_ngap_server().await;
    let id = 2_832_551u64;
    let supi = registered_ue(&mut server, id, 87);
    assert_eq!(notify(&supi, "update", subscribe).await, 204);
    for (tac, state) in [(1, "OUT_OF_AREA"), (2, "IN_AREA"), (1, "OUT_OF_AREA")] {
        server
            .ue_auth_state
            .with_mut(id, |s| s.amf_ue.nr_tai.tac = tac);
        server.report_location_change(id);
        let (_, body) = asked(&mut rx).await;
        let status = json!({ "p1": { "praId": "p1", "presenceState": state } });
        assert_eq!(body["praStatuses"], status, "TAC {tac}");
        // Time for the answer, and for the report that it must not lead to.
        let again = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
        assert!(again.is_err(), "TAC {tac}: {again:?}");
    }
    server.forget_ue(id);
}

/// The PCF gets the location and the presence that it subscribed to, each once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pcf_gets_the_location_changes_it_asked_for_2832() {
    let (_pcf, port, mut rx) = pcf(json!({}), json!({ "resourceUri": RESOURCE })).await;
    let _locks = locks(port).await;
    let mut server = capturing_ngap_server().await;
    let id = 2_832_501u64;
    let supi = registered_ue(&mut server, id, 85);
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    let subscribe = json!({
        "resourceUri": RESOURCE,
        "triggers": ["LOC_CH", "PRA_CH"],
        "pras": {
            "p1": { "praId": "p1", "trackingAreaList": [{ "plmnId": plmn, "tac": "000002" }] },
            "p2": { "praId": "p2" },
        },
    });
    assert_eq!(notify(&supi, "update", subscribe).await, 204);
    // The state of the new areas; the PCF knows the location.
    let (path, body) = asked(&mut rx).await;
    assert_eq!(path, format!("{POLICIES}/am-1/update"));
    let state = |id: &str, state: &str| json!({ "praId": id, "presenceState": state });
    let statuses = json!({ "p1": state("p1", "OUT_OF_AREA"), "p2": state("p2", "UNKNOWN") });
    assert_eq!(
        body,
        json!({ "triggers": ["PRA_CH"], "praStatuses": statuses })
    );

    let move_to = |server: &mut NgapServer, tac| {
        server
            .ue_auth_state
            .with_mut(id, |s| s.amf_ue.nr_tai.tac = tac);
        server.report_location_change(id);
    };
    move_to(&mut server, 2);
    let (_, body) = asked(&mut rx).await;
    assert_eq!(body["triggers"], json!(["LOC_CH", "PRA_CH"]));
    assert_eq!(body["praStatuses"], json!({ "p1": state("p1", "IN_AREA") }));
    let tac = &body["userLoc"]["nrLocation"]["tai"]["tac"];
    assert_eq!(tac, "000002");

    // The area is another one now, and the UE is not in it.
    let moved = json!({ "p1": { "trackingAreaList": [{ "plmnId": plmn, "tac": "000004" }] } });
    let moved = json!({ "resourceUri": RESOURCE, "pras": moved });
    assert_eq!(notify(&supi, "update", moved).await, 204);
    let (_, body) = asked(&mut rx).await;
    let statuses = json!({ "p1": state("p1", "OUT_OF_AREA") });
    assert_eq!(
        body,
        json!({ "triggers": ["PRA_CH"], "praStatuses": statuses })
    );

    // Where it is already, and after the PCF has taken its triggers back.
    move_to(&mut server, 2);
    let none = json!({ "resourceUri": RESOURCE, "triggers": null, "pras": null });
    assert_eq!(notify(&supi, "update", none).await, 204);
    move_to(&mut server, 1);
    let again = json!({ "resourceUri": RESOURCE, "triggers": ["LOC_CH"] });
    assert_eq!(notify(&supi, "update", again).await, 204);
    move_to(&mut server, 3);
    let (_, body) = asked(&mut rx).await;
    assert_eq!(body["triggers"], json!(["LOC_CH"]));
    let tac = &body["userLoc"]["nrLocation"]["tai"]["tac"];
    assert_eq!(tac_value(tac), Some(3), "nothing between");
    assert!(body.get("praStatuses").is_none());
    server.forget_ue(id);
}
