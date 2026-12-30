//! #2690: a UE in an E-UTRA cell of an ng-eNB. Its location comes in the messages of the
//! ng-eNB (TS 38.413 §9.3.1.16) and goes to the other NFs as an `EutraLocation`.

use super::location_reporting_tests::{
    connected, consumer, locks, next, receive, subscribe, unsubscribe,
};
use super::*;
use crate::context::NgranCgi;
use crate::namf_server::test_namf_request_handler as namf;
use crate::ngap_types::{EutraCgi, UserLocationInformation};
use nextgcore_ngap_gen::generated as g;
use nextgcore_sbi::SbiRequest;
use serde_json::{json, Value};

const HOME: [u8; 3] = [0x00, 0xF1, 0x10];
const CELL: u32 = 0xABC_DEF1;

fn in_eutra(tac: u8, cell: u32) -> UserLocationInformation {
    UserLocationInformation::Eutra {
        cgi: EutraCgi {
            plmn_identity: HOME,
            eutra_cell_identity: cell,
        },
        tai_plmn: HOME,
        tai_tac: [0, 0, tac],
    }
}

fn eutra(cell: u32) -> NgranCgi {
    NgranCgi {
        plmn_id: PlmnId::new("001", "01"),
        cell_id: cell.into(),
        eutra: true,
    }
}

fn ecgi(cell: &str) -> Value {
    json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "eutraCellId": cell })
}

/// The tracking area and the cell of a UE.
fn place(server: &NgapServer, ue: u64) -> (u32, NgranCgi) {
    let ue = server.ue_auth_state.get(ue).expect("the UE").amf_ue;
    (ue.nr_tai.tac, ue.nr_cgi.clone())
}

/// UserLocationInformationEUTRA, from the ASN.1: the choice index 00, no timeStamp and no
/// extensions 000, the two bits of the CGI, the PLMN, the 28 bits of the cell, the two bits of
/// the TAI, the PLMN and the TAC.
#[test]
fn the_derivation_is_the_worked_octets_2690() {
    let octets = crate::gnb_pdus::user_location(&in_eutra(7, CELL));
    let worked = [
        0x00, 0x00, 0xF1, 0x10, 0xAB, 0xCD, 0xEF, 0x10, 0x00, 0xF1, 0x10, 0x00, 0x00, 0x07,
    ];
    assert_eq!(octets, worked);
}

/// The first message of a UE at an ng-eNB is processed, and its cell is stored.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_initial_ue_message_from_an_e_utra_cell_is_processed_2690() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    serve_tai_999_70_tac_1();
    let (_ausf, ausf_port) = super::plain_5gmm_gate_tests::authenticating_ausf().await;
    let _env = super::initial_registration_tests::AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    let id = 25_401;
    let tas = [("999", "70", 1)];
    insert_pws_test_gnb(&server, id, 1, crate::context::RatType::Eutra, &tas).await;
    let message = |location| {
        crate::gnb_pdus::initial_ue_message(&crate::ngap_types::InitialUeMessage {
            ran_ue_ngap_id: 5,
            nas_pdu: super::plain_5gmm_gate_tests::registration_request(90),
            user_location_info: location,
            rrc_establishment_cause: crate::ngap_types::RrcEstablishmentCause::MoSignalling,
            ue_context_request: None,
            allowed_nssai: Vec::new(),
        })
    };
    let served = [0x99, 0xF9, 0x07];
    let first = message(UserLocationInformation::Eutra {
        cgi: EutraCgi {
            plmn_identity: served,
            eutra_cell_identity: CELL,
        },
        tai_plmn: served,
        tai_tac: [0, 0, 1],
    });
    receive(&mut server, id, &first).await;
    let on_it = server
        .ue_auth_state
        .ids_matching(|s| s.association_id == id);
    let [ue] = on_it[..] else {
        panic!("one UE: {on_it:?}");
    };
    let cell = NgranCgi {
        plmn_id: PlmnId::new("999", "70"),
        ..eutra(CELL)
    };
    assert_eq!(place(&server, ue), (1, cell));
    settle_offloaded_sbi(&mut server).await;
    let answered = take_sent_ngap(&mut server);
    assert!(
        answered
            .iter()
            .all(|(_, pdu)| pdu[1] != g::ID_ERROR_INDICATION),
        "{answered:?}"
    );
    server.forget_ue(ue);

    // What the log says of it. Scripts wait for the text of an NR cell.
    for (location, cell) in [
        (in_eutra(0x74, CELL), "eci=0xabcdef1"),
        (test_user_location(0x74, 0x10), "nci=0x10"),
    ] {
        let decoded = ngap_asn1::decode_initial_ue_message_asn1(&message(location));
        let ngap_asn1::NasTransportDecode::Proceed { message, .. } = decoded else {
            panic!("decodes");
        };
        let line = initial_ue_message_log_line(&message);
        assert!(line.ends_with(&format!("tac=116, {cell}")), "{line}");
    }
}

/// Each later message with a location moves the UE: from NR to E-UTRA and back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ue_moves_between_nr_and_e_utra_cells_2690() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (26_900_001, 51);
    connected(&mut server, ue, ran, "imsi-001010026900001");
    let uplink = |location| {
        crate::gnb_pdus::uplink_nas_transport(&crate::ngap_types::UplinkNasTransport {
            amf_ue_ngap_id: ue,
            ran_ue_ngap_id: ran,
            nas_pdu: vec![0x7E, 0, message_type::CONFIGURATION_UPDATE_COMPLETE],
            user_location_info: location,
        })
    };
    let nr = NgranCgi {
        cell_id: 9,
        eutra: false,
        ..eutra(0)
    };
    receive(&mut server, 1, &uplink(in_eutra(2, CELL))).await;
    assert_eq!(place(&server, ue), (2, eutra(CELL)));
    receive(&mut server, 1, &uplink(test_user_location(3, 9))).await;
    assert_eq!(place(&server, ue), (3, nr));

    // The Path Switch Request of an ng-eNB.
    let (_smf, smf_port, _calls) = handler_tests::path_switch_smf().await;
    let sm = (ue, 1);
    let smf = ("127.0.0.1".to_string(), smf_port).into();
    server.sm_context_refs.insert(sm, "ps2690-1".to_string());
    server.sm_context_smfs.insert(sm, smf);
    let switch = crate::gnb_pdus::path_switch_request(&crate::ngap_types::PathSwitchRequest {
        ran_ue_ngap_id: 88,
        source_amf_ue_ngap_id: ue,
        user_location_info: in_eutra(4, 5),
        ue_security_capabilities: crate::ngap_types::UeSecurityCapabilities {
            nr_encryption_algorithms: 0x8000,
            nr_integrity_algorithms: 0x8000,
            eutra_encryption_algorithms: 0,
            eutra_integrity_algorithms: 0,
        },
        pdu_session_list: vec![crate::ngap_types::PduSessionResourceSwitchItem {
            pdu_session_id: 1,
            transfer: vec![0x00],
        }],
        failed_list: None,
    });
    take_sent_ngap(&mut server);
    receive(&mut server, 2, &switch).await;
    drive_sbi(&mut server).await;
    let sent = take_sent_ngap(&mut server);
    assert_eq!(
        sent[0].1[..2],
        [0x20, 25],
        "PATH SWITCH REQUEST ACKNOWLEDGE"
    );
    assert_eq!(place(&server, ue), (4, eutra(5)));
    server.forget_ue(ue);
}

/// A LOCATION REPORT for `ue` (its AMF and RAN UE NGAP IDs) from an E-UTRA cell.
fn eutra_report(ue: (u64, u32), cell: u32, time_stamp: Option<u32>) -> Vec<u8> {
    let of_nr = super::location_reporting_tests::report(ue, 0, (1, 1), None, &[]);
    let mut pdu = nextgcore_ngap_gen::decode(&of_nr).expect("decodes");
    let g::NGAP_PDU::InitiatingMessage(m) = &mut pdu else {
        panic!("a report");
    };
    let g::InitiatingMessageValue::Id_LocationReport(m) = &mut m.value else {
        panic!("a report");
    };
    for ie in &mut m.protocol_i_es.0 {
        use g::LocationReportProtocolIEs_EntryValue as Ie;
        let Ie::Id_UserLocationInformation(location) = &mut ie.value else {
            continue;
        };
        let g::UserLocationInformation::UserLocationInformationNR(nr) = location else {
            panic!("of NR");
        };
        let id = (0..28).rev().map(|bit| cell >> bit & 1 == 1).collect();
        let eutra = g::UserLocationInformationEUTRA {
            eutra_cgi: g::EUTRA_CGI {
                plmn_identity: nr.nr_cgi.plmn_identity.clone(),
                eutra_cell_identity: g::EUTRACellIdentity(id),
                ie_extensions: None,
            },
            tai: nr.tai.clone(),
            time_stamp: time_stamp.map(|t| g::TimeStamp(t.to_be_bytes().to_vec())),
            ie_extensions: None,
        };
        *location = g::UserLocationInformation::UserLocationInformationEUTRA(eutra);
    }
    nextgcore_ngap_gen::encode(&pdu).expect("encodes")
}

/// A LOCATION REPORT of an ng-eNB. One that is older than what the AMF knows changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ng_enb_reports_the_location_2690() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (26_900_004, 54);
    connected(&mut server, ue, ran, "imsi-001010026900004");
    let report = |cell, time_stamp| eutra_report((ue, ran), cell, time_stamp);
    receive(&mut server, 1, &report(CELL, None)).await;
    assert_eq!(place(&server, ue), (1, eutra(CELL)));
    // One second after the start of 1970.
    receive(&mut server, 1, &report(7, Some(2_208_988_801))).await;
    assert_eq!(place(&server, ue), (1, eutra(CELL)));
    server.forget_ue(ue);
}

/// What the AMF tells the other NFs about a UE in an E-UTRA cell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_other_nfs_get_an_e_utra_location_2690() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let (ue, supi) = (26_900_002, "imsi-001010026900002");
    connected(&mut server, ue, 52, supi);
    server.ue_auth_state.with_mut(ue, |s| {
        apply_user_location(&mut s.amf_ue, &in_eutra(2, CELL));
    });
    let state = server.ue_auth_state.get(ue).expect("the UE");
    let cell = ecgi("ABCDEF1");

    let location = crate::namf_server::user_location_json(&state.amf_ue);
    assert!(location.get("nrLocation").is_none(), "{location}");
    let of_eutra = &location["eutraLocation"];
    assert_eq!(of_eutra["ecgi"], cell);
    assert_eq!(of_eutra["tai"]["tac"], "000002");
    assert!(of_eutra["ueLocationTimestamp"].is_string());

    let sm = build_sm_context_identity(Some(&state), None);
    let sm = sm.ue_location.expect("known")["eutraLocation"].take();
    assert_eq!((&sm["ecgi"], &sm["tai"]["tac"]), (&cell, &json!("000002")));
    let sm = build_sm_context_identity(Some(&state), None);
    let create = crate::sbi_path::build_create_sm_context_request_for_test(&sm);
    let create: Value = serde_json::from_str(create.http.content.as_deref().unwrap()).unwrap();
    assert_eq!(create["ratType"], "EUTRA");

    let lmf = crate::sbi_path::determine_location_input(&state.amf_ue, supi, &json!({}));
    assert_eq!(lmf["ecgi"], cell);
    assert!(lmf.get("ncgi").is_none(), "one of the two: {lmf}");

    let path = format!("/namf-loc/v1/{supi}/provide-loc-info");
    let asked = SbiRequest::post(path).with_json_body(&json!({}));
    let answer = super::positioning_reach_tests::json_of(&namf(asked.expect("json")).await);
    assert_eq!(answer["ratType"], "EUTRA");
    assert_eq!(answer["location"]["eutraLocation"]["ecgi"], cell);

    let path = format!("/namf-mt/v1/ue-contexts/{supi}");
    let asked = SbiRequest::get(path).with_param("info-class", "TADS");
    let answer = super::positioning_reach_tests::json_of(&namf(asked).await);
    assert_eq!(answer["ratType"], "EUTRA");
    server.forget_ue(ue);
}

fn cells_of(areas: &[Value]) -> Value {
    json!([{ "type": "PRESENCE_IN_AOI_REPORT", "areaList": areas }])
}

/// The cells of the areas in the LOCATION REPORTING CONTROLs for `ue` that go out now, each
/// with whether it is an E-UTRA one.
async fn asked_cells(server: &mut NgapServer) -> Vec<(bool, u64)> {
    let now = server.now();
    server.clock_override = Some(now + Duration::from_secs(1));
    server.process_ue_associated_handoffs().await;
    let mut cells = Vec::new();
    for (_, pdu) in take_sent_ngap(server) {
        let g::NGAP_PDU::InitiatingMessage(m) = nextgcore_ngap_gen::decode(&pdu).expect("decodes")
        else {
            continue;
        };
        let g::InitiatingMessageValue::Id_LocationReportingControl(m) = m.value else {
            continue;
        };
        for ie in m.protocol_i_es.0 {
            use g::LocationReportingControlProtocolIEs_EntryValue as Ie;
            let Ie::Id_LocationReportingRequestType(request) = ie.value else {
                continue;
            };
            let areas = request.area_of_interest_list.map_or(Vec::new(), |l| l.0);
            for area in areas {
                let list = area.area_of_interest.area_of_interest_cell_list;
                for cell in list.expect("cells").0 {
                    let (eutra, bits) = match cell.ngran_cgi {
                        g::NGRAN_CGI::NR_CGI(cgi) => (false, cgi.nr_cell_identity.0),
                        g::NGRAN_CGI::EUTRA_CGI(cgi) => (true, cgi.eutra_cell_identity.0),
                        _ => panic!("a cell"),
                    };
                    assert_eq!(bits.len(), if eutra { 28 } else { 36 });
                    let id = bits.iter().fold(0, |id, b| id << 1 | u64::from(*b));
                    cells.push((eutra, id));
                }
            }
        }
    }
    cells
}

/// An area of E-UTRA cells: the ng-eNB is asked with their identities, and the presence is by
/// the cell of the same RAT.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_area_of_e_utra_cells_is_evaluated_2690() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let (ue, supi) = (26_900_003, "imsi-001010026900003");
    connected(&mut server, ue, 53, supi);
    server.ue_auth_state.with_mut(ue, |s| {
        apply_user_location(&mut s.amf_ue, &in_eutra(2, 0x12));
    });
    let nr = |cell| json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "nrCellId": cell });
    let area = |id: &str, member: &str, cells: Value| {
        let mut area = json!({ "praId": id });
        area[member] = cells;
        json!({ "presenceInfo": area })
    };
    let areas = [
        area("1", "ecgiList", json!([ecgi("0000012"), ecgi("0000013")])),
        // The same number is another cell in NR.
        area("2", "ncgiList", json!([nr("000000012")])),
        area("3", "ecgiList", json!([ecgi("0000013")])),
        // No such cell, and digits that are missing.
        area("4", "ecgiList", json!([ecgi("0000000"), ecgi("12")])),
    ];
    let (_sink, port, mut reports) = consumer().await;
    let id = subscribe(port, Some(supi), cells_of(&areas)).await;
    let ue_now = server.ue_auth_state.get(ue).expect("the UE").amf_ue;
    crate::namf_server::fire_presence_in_aoi_report(&ue_now);
    let mut told = std::collections::BTreeMap::new();
    while told.len() < areas.len() {
        let report = next(&mut reports).await;
        for area in report["areaList"].as_array().expect("areas") {
            let info = &area["presenceInfo"];
            let key = info["praId"].as_str().expect("an ID").to_string();
            told.insert(key, info.clone());
        }
    }
    let state = |id: &str| told[id]["presenceState"].as_str().expect("a state");
    assert_eq!(
        ["1", "2", "3", "4"].map(state),
        ["IN_AREA", "OUT_OF_AREA", "OUT_OF_AREA", "UNKNOWN"]
    );
    assert_eq!(told["1"]["ecgiList"][1], ecgi("0000013"), "echoed");
    assert!(told["1"].get("ncgiList").is_none());

    let mut asked = asked_cells(&mut server).await;
    asked.sort_unstable();
    let expected = [(false, 0x12), (true, 0x12), (true, 0x13), (true, 0x13)];
    assert_eq!(asked, expected);
    unsubscribe(&id).await;
    server.forget_ue(ue);
}

/// A stored context keeps the RAT of the cell. One of an AMF without it is in an NR cell.
#[test]
fn a_stored_cell_keeps_its_rat_2690() {
    let stored = serde_json::to_value(eutra(CELL)).expect("JSON");
    let read: NgranCgi = serde_json::from_value(stored.clone()).expect("reads");
    assert_eq!(read, eutra(CELL));
    let mut older = stored;
    older.as_object_mut().expect("an object").remove("eutra");
    let read: NgranCgi = serde_json::from_value(older).expect("reads");
    assert!(!read.eutra);
}

/// #3860: when the UE changes between NR and E-UTRA, the SMF of each of its sessions is told
/// so once, with the new cell. Another cell of the same RAT is no reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_smfs_are_told_of_another_rat_type_3860() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let (_smf, port, seen) = super::handler_tests::activating_smf().await;
    let (ue, ran) = (38_600_001, 55);
    connected(&mut server, ue, ran, "imsi-001010038600001");
    for (psi, sm_ref) in [(1, "a-3860"), (5, "b-3860")] {
        server.sm_context_refs.insert((ue, psi), sm_ref.to_string());
        let at = ("127.0.0.1".to_string(), port);
        server.sm_context_smfs.insert((ue, psi), at.into());
    }
    // Where it registered.
    server.report_location_change(ue);
    for cell in [CELL, 7] {
        receive(&mut server, 1, &eutra_report((ue, ran), cell, None)).await;
    }
    let of_nr = super::location_reporting_tests::report((ue, ran), 0, (1, 1), None, &[]);
    receive(&mut server, 1, &of_nr).await;

    settle_offloaded_sbi(&mut server).await;
    let calls = seen.lock().unwrap().clone();
    for sm_ref in ["a-3860", "b-3860"] {
        let path = format!("/sm-contexts/{sm_ref}/modify");
        let to_this = calls.iter().filter(|(uri, _)| uri.ends_with(&path));
        let told: Vec<_> = to_this.map(|(_, body)| body).collect();
        assert_eq!(told.len(), 2, "{calls:?}");
        assert_eq!(told[0]["ratType"], "EUTRA");
        assert_eq!(
            told[0]["ueLocation"]["eutraLocation"]["ecgi"],
            ecgi("ABCDEF1")
        );
        assert_eq!(told[1]["ratType"], "NR");
        assert!(told[1]["ueLocation"]["nrLocation"].is_object());
    }
    server.forget_ue(ue);
}

/// #3860: a UE that gave an NR RedCap indication uses NR RedCap (TS 23.501 §5.41).
#[test]
fn the_rat_type_is_by_the_cell_and_the_redcap_indication_3860() {
    let mut ue = AmfUe::new(1, 1);
    assert_eq!(ue.rat_type(), "NR");
    ue.redcap_indication = true;
    assert_eq!(ue.rat_type(), "NR_REDCAP");
    ue.nr_cgi = eutra(CELL);
    assert_eq!(ue.rat_type(), "EUTRA");
}
