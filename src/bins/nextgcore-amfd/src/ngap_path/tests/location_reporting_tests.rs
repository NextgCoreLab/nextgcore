//! #2684, TS 23.502 §4.10, TS 38.413 §8.12: the AMF asks the gNB of a connected UE for the
//! location reports its event subscriptions need, and takes them. The gNB is the capture seam;
//! its messages go through the NGAP dispatch, the subscriptions through the Namf router.

use super::handler_tests::*;
use super::positioning_reach_tests::{json_of, live_ue};
use super::*;
use crate::namf_server::test_namf_request_handler as namf;
use nextgcore_ngap_gen::generated as g;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use tokio::sync::mpsc::UnboundedReceiver;

const HOME: [u8; 3] = [0x00, 0xF1, 0x10];

/// The process-wide state that the pump works on.
pub(super) struct Locks {
    _context: tokio::sync::MutexGuard<'static, ()>,
    _pump: [tokio::sync::MutexGuard<'static, ()>; 6],
}

pub(super) async fn locks() -> Locks {
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let _pump = [
        crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await,
        crate::context::DEREG_QUEUE_TEST_LOCK.lock().await,
        crate::test_support::POSITIONING_DL_LOCK.lock().await,
        crate::test_support::UE_AMBR_MODIFICATION_LOCK.lock().await,
        crate::context::PAGING_MAP_TEST_LOCK.lock().await,
        crate::test_support::PAGING_STRATEGY_LOCK.lock().await,
    ];
    crate::context::amf_context_init(64, 1024, 4096);
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    Locks { _context, _pump }
}

fn location(tac: u8, cell: u64) -> crate::ngap_types::UserLocationInformation {
    crate::ngap_types::UserLocationInformation::Nr {
        nr_cgi_plmn: HOME,
        nr_cell_identity: cell,
        tai_plmn: HOME,
        tai_tac: [0, 0, tac],
        nid: None,
    }
}

/// A registered UE in cell 1 of TAC 1 whose gNB has its context.
pub(super) fn connected(server: &mut NgapServer, ue: u64, ran: u32, supi: &str) {
    live_ue(server, ue, ran, supi);
    server.ue_auth_state.with_mut(ue, |s| {
        s.amf_ue.id = ue;
        s.initial_context_setup_request_sent = true;
        s.initial_context_setup_response_received = true;
        apply_user_location(&mut s.amf_ue, &location(1, 1));
    });
}

/// A consumer that records the reports it gets.
pub(super) async fn consumer() -> (SbiServer, u16, UnboundedReceiver<Value>) {
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    server
        .start(move |req: SbiRequest| {
            let body = req.http.content.as_deref().unwrap_or("null");
            let body: Value = serde_json::from_str(body).expect("JSON");
            for report in body["reportList"].as_array().into_iter().flatten() {
                let _ = tx.send(report.clone());
            }
            async { SbiResponse::no_content() }
        })
        .await
        .expect("start");
    (server, addr.port(), rx)
}

pub(super) async fn next(rx: &mut UnboundedReceiver<Value>) -> Value {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a report")
        .expect("open")
}

/// A subscription for `target` (`supi`, or any UE) to `events`; its ID.
pub(super) async fn subscribe(port: u16, target: Option<&str>, events: Value) -> String {
    let mut subscription = json!({
        "eventList": events,
        "eventNotifyUri": format!("http://127.0.0.1:{port}/events"),
        "notifyCorrelationId": "2684",
        "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    });
    match target {
        Some(supi) => subscription["supi"] = json!(supi),
        None => subscription["anyUE"] = json!(true),
    }
    let request = SbiRequest::post("/namf-evts/v1/subscriptions")
        .with_json_body(&json!({ "subscription": subscription }))
        .expect("json");
    let resp = namf(request).await;
    assert_eq!(resp.status, 201, "{:?}", resp.http.content);
    let id = json_of(&resp)["subscriptionId"]
        .as_str()
        .expect("an ID")
        .to_string();
    id.rsplit('/').next().expect("an ID").to_string()
}

pub(super) async fn unsubscribe(id: &str) {
    let resp = namf(SbiRequest::delete(format!(
        "/namf-evts/v1/subscriptions/{id}"
    )))
    .await;
    assert_eq!(resp.status, 204);
}

fn area(tacs: &[&str]) -> Value {
    let tais: Vec<Value> = tacs
        .iter()
        .map(|tac| json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac }))
        .collect();
    json!({ "presenceInfo": { "trackingAreaList": tais } })
}

fn cells(cells: &[u64]) -> Value {
    let list: Vec<Value> = cells
        .iter()
        .map(|c| json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "nrCellId": format!("{c:09x}") }))
        .collect();
    json!({ "presenceInfo": { "ncgiList": list } })
}

fn presence_of(areas: Vec<Value>) -> Value {
    json!([{ "type": "PRESENCE_IN_AOI_REPORT", "areaList": areas }])
}

/// What a gNB reads in a LOCATION REPORTING CONTROL.
#[derive(Debug, PartialEq)]
struct Control {
    association: u64,
    ran: u32,
    event: u8,
    /// Reference ID, TACs, cells.
    areas: Vec<(u8, Vec<u8>, Vec<u64>)>,
    cancelled: Option<u8>,
}

fn control_of(association: u64, pdu: &[u8], ue: u64) -> Option<Control> {
    let g::NGAP_PDU::InitiatingMessage(m) = nextgcore_ngap_gen::decode(pdu).ok()? else {
        return None;
    };
    let g::InitiatingMessageValue::Id_LocationReportingControl(m) = m.value else {
        return None;
    };
    use g::LocationReportingControlProtocolIEs_EntryValue as Ie;
    let (mut amf, mut ran, mut request) = (None, None, None);
    for ie in m.protocol_i_es.0 {
        match ie.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_LocationReportingRequestType(v) => request = Some(v),
        }
    }
    let request = request.expect("mandatory");
    let areas = request.area_of_interest_list.map_or(Vec::new(), |l| l.0);
    let areas = areas.into_iter().map(|item| {
        let a = item.area_of_interest;
        let tacs = a.area_of_interest_tai_list.map_or(Vec::new(), |l| l.0);
        let tacs = tacs.iter().map(|t| {
            assert_eq!(t.tai.plmn_identity.0, HOME);
            t.tai.tac.0[2]
        });
        let cells = a.area_of_interest_cell_list.map_or(Vec::new(), |l| l.0);
        let cells = cells.iter().map(|c| {
            let g::NGRAN_CGI::NR_CGI(cgi) = &c.ngran_cgi else {
                panic!("an NR cell")
            };
            let bits = &cgi.nr_cell_identity.0;
            assert_eq!(bits.len(), 36);
            bits.iter().fold(0, |acc, b| acc << 1 | u64::from(*b))
        });
        (
            item.location_reporting_reference_id.0,
            tacs.collect(),
            cells.collect(),
        )
    });
    (amf == Some(ue)).then(|| Control {
        association,
        ran: ran.expect("mandatory"),
        event: request.event_type.0,
        areas: areas.collect(),
        cancelled: request
            .location_reporting_reference_id_to_be_cancelled
            .map(|id| id.0),
    })
}

/// The controls for `ue` that the AMF sends now.
async fn controls(server: &mut NgapServer, ue: u64) -> Vec<Control> {
    // Past the interval in which one change of the subscriptions is applied.
    let now = server.now();
    server.clock_override = Some(now + Duration::from_secs(1));
    server.process_ue_associated_handoffs().await;
    let sent = take_sent_ngap(server);
    sent.iter()
        .filter_map(|(association, pdu)| control_of(*association, pdu, ue))
        .collect()
}

fn asks(ran: u32, event: u8) -> Control {
    Control {
        association: ASSOC,
        ran,
        event,
        areas: Vec::new(),
        cancelled: None,
    }
}

const DIRECT: u8 = g::EventType::DIRECT;
const CELL: u8 = g::EventType::CHANGE_OF_SERVE_CELL;
const PRESENCE: u8 = g::EventType::UE_PRESENCE_IN_AREA_OF_INTEREST;
const STOP_CELL: u8 = g::EventType::STOP_CHANGE_OF_SERVE_CELL;
const STOP_PRESENCE: u8 = g::EventType::STOP_UE_PRESENCE_IN_AREA_OF_INTEREST;
const CANCEL: u8 = g::EventType::CANCEL_LOCATION_REPORTING_FOR_THE_UE;

/// IE `id` with `value` in an open type. The values here are short.
fn ie(id: u8, criticality: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![0, id, criticality, value.len() as u8];
    out.extend_from_slice(value);
    out
}

fn initiating(procedure: u8, ies: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = ies.concat();
    let mut out = vec![
        0,
        procedure,
        0x40,
        body.len() as u8 + 3,
        0,
        0,
        ies.len() as u8,
    ];
    out.extend_from_slice(&body);
    out
}

fn ue_ids(ue: u64, ran: u32) -> Vec<Vec<u8>> {
    vec![
        ie(10, 0, &crate::aper_golden::amf_ue_ngap_id(ue)),
        ie(85, 0, &crate::aper_golden::ran_ue_ngap_id(ran)),
    ]
}

/// The gNB's LOCATION REPORT for `event`.
pub(super) fn report(
    (ue, ran): (u64, u32),
    event: u8,
    (tac, cell): (u8, u64),
    time_stamp: Option<u32>,
    presence: &[(u8, u8)],
) -> Vec<u8> {
    let mut ies = ue_ids(ue, ran);
    let uli = g::UserLocationInformation::UserLocationInformationNR(g::UserLocationInformationNR {
        nr_cgi: g::NR_CGI {
            plmn_identity: g::PLMNIdentity(HOME.to_vec()),
            nr_cell_identity: g::NRCellIdentity(
                (0..36).rev().map(|b| cell >> b & 1 == 1).collect(),
            ),
            ie_extensions: None,
        },
        tai: g::TAI {
            plmn_identity: g::PLMNIdentity(HOME.to_vec()),
            tac: g::TAC(vec![0, 0, tac]),
            ie_extensions: None,
        },
        time_stamp: time_stamp.map(|t| g::TimeStamp(t.to_be_bytes().to_vec())),
        ie_extensions: None,
    });
    use g::LocationReportProtocolIEs_EntryValue as Ie;
    let mut entries = vec![(121, Ie::Id_UserLocationInformation(uli))];
    if !presence.is_empty() {
        let items = presence
            .iter()
            .map(|(id, p)| g::UEPresenceInAreaOfInterestItem {
                location_reporting_reference_id: g::LocationReportingReferenceID(*id),
                ue_presence: g::UEPresence(*p),
                ie_extensions: None,
            });
        entries.push((
            116,
            Ie::Id_UEPresenceInAreaOfInterestList(g::UEPresenceInAreaOfInterestList(
                items.collect(),
            )),
        ));
    }
    entries.push((
        33,
        Ie::Id_LocationReportingRequestType(g::LocationReportingRequestType {
            event_type: g::EventType(event),
            report_area: g::ReportArea(g::ReportArea::CELL),
            area_of_interest_list: None,
            location_reporting_reference_id_to_be_cancelled: None,
            ie_extensions: None,
        }),
    ));
    let mut all: Vec<_> = vec![
        (10, Ie::Id_AMF_UE_NGAP_ID(g::AMF_UE_NGAP_ID(ue))),
        (85, Ie::Id_RAN_UE_NGAP_ID(g::RAN_UE_NGAP_ID(ran))),
    ];
    all.append(&mut entries);
    ies.clear();
    let entry = |(id, value)| g::LocationReportProtocolIEs_Entry {
        id: g::ProtocolIE_ID(id),
        criticality: g::Criticality(g::Criticality::IGNORE),
        value,
    };
    nextgcore_ngap_gen::encode(&g::NGAP_PDU::InitiatingMessage(g::InitiatingMessage {
        procedure_code: g::ProcedureCode(g::ID_LOCATION_REPORT),
        criticality: g::Criticality(g::Criticality::IGNORE),
        value: g::InitiatingMessageValue::Id_LocationReport(g::LocationReport {
            protocol_i_es: g::LocationReportProtocolIEs(all.into_iter().map(entry).collect()),
        }),
    }))
    .expect("encode")
}

/// LOCATION REPORTING FAILURE INDICATION, cause radioNetwork unspecified (0).
fn failure(ue: u64, ran: u32) -> Vec<u8> {
    let mut ies = ue_ids(ue, ran);
    ies.push(ie(15, 0x40, &[0, 0]));
    initiating(17, &ies)
}

pub(super) async fn receive(server: &mut NgapServer, association: u64, pdu: &[u8]) {
    server
        .process_ngap_message(association, pdu)
        .await
        .expect("handled");
}

fn stored(server: &NgapServer, ue: u64) -> (u32, u64) {
    let ue = server.ue_auth_state.get(ue).expect("UE").amf_ue;
    (ue.nr_tai.tac, ue.nr_cgi.cell_id)
}

/// The octets of the message, derived by hand: a request for one report.
/// LocationReportingRequestType: extension 0, three absent options, EventType extension 0 and
/// three bits, ReportArea extension 0 and no bits.
#[test]
fn the_control_is_the_derived_octets() {
    use crate::ngap_asn1::location_reporting::{
        build_location_reporting_control_asn1 as build, LocationRequest as Request,
    };
    let expected = |request: &[u8]| {
        let mut ies = ue_ids(1, 2);
        ies.push(ie(33, 0x40, request));
        initiating(16, &ies)
    };
    assert_eq!(build(1, 2, &Request::Direct), Some(expected(&[0, 0])));
    // EventType 1 and 5.
    assert_eq!(
        build(1, 2, &Request::ServingCell),
        Some(expected(&[0x01, 0]))
    );
    assert_eq!(build(1, 2, &Request::Cancel), Some(expected(&[0x05, 0])));
}

/// A subscription makes the AMF ask, once; a report moves the UE and is passed on; the end of
/// the subscription ends the reports.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_of_cell_inside_the_gnb_is_reported() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_840_001u64, 41u32, "imsi-001010000268401");
    connected(&mut ngap, ue, ran, supi);
    assert_eq!(controls(&mut ngap, ue).await, []);

    let (_sink, port, mut reports) = consumer().await;
    let events = json!([{ "type": "LOCATION_REPORT", "locationFilterList": ["CELL_ID"] }]);
    let id = subscribe(port, Some(supi), events).await;
    let first = next(&mut reports).await;
    assert_eq!(first["location"]["nrLocation"]["tai"]["tac"], "000001");
    assert_eq!(controls(&mut ngap, ue).await, [asks(ran, CELL)]);
    assert_eq!(controls(&mut ngap, ue).await, [], "asked once");
    let second = subscribe(port, Some(supi), json!([{ "type": "LOCATION_REPORT" }])).await;
    next(&mut reports).await;
    assert_eq!(controls(&mut ngap, ue).await, [], "the same need");

    // The gNB reports at once, and then each change.
    receive(
        &mut ngap,
        ASSOC,
        &report((ue, ran), CELL, (1, 1), None, &[]),
    )
    .await;
    receive(
        &mut ngap,
        ASSOC,
        &report((ue, ran), CELL, (1, 9), None, &[]),
    )
    .await;
    assert_eq!(stored(&ngap, ue), (1, 9));
    let moved = next(&mut reports).await;
    assert_eq!(
        moved["location"]["nrLocation"]["ncgi"]["nrCellId"],
        "000000009"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(reports.try_recv().is_err(), "one change, for one filter");
    assert_eq!(take_sent_ngap(&mut ngap).len(), 0, "no answer to a report");

    unsubscribe(&id).await;
    assert_eq!(controls(&mut ngap, ue).await, [], "the other one is left");
    unsubscribe(&second).await;
    assert_eq!(controls(&mut ngap, ue).await, [asks(ran, CANCEL)]);
    assert_eq!(controls(&mut ngap, ue).await, []);
    ngap.forget_ue(ue);
}

/// #2833: a subscription for a group needs the reports of the gNBs of its members only, of a
/// UE from when the UDM puts it into the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gnb_of_a_member_of_a_group_is_asked_2833() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (28_330_001u64, 43u32, "imsi-001010028330001");
    connected(&mut ngap, ue, ran, supi);
    ngap.ue_auth_state.with_mut(ue, |s| {
        s.amf_ue.sdm_notify_token = Some(format!("sdm-{supi}"));
        crate::sdm_notify::adopt_am_data(supi, &mut s.amf_ue, json!({}));
    });
    let (_sink, port, _reports) = consumer().await;
    let events = json!([{ "type": "LOCATION_REPORT", "locationFilterList": ["CELL_ID"] }]);
    let request = SbiRequest::post("/namf-evts/v1/subscriptions")
        .with_json_body(&json!({ "subscription": {
            "eventList": events,
            "eventNotifyUri": format!("http://127.0.0.1:{port}/events"),
            "notifyCorrelationId": "2833",
            "nfId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
            "groupId": "0000000A-001-01-0a",
        }}))
        .expect("json");
    let resp = namf(request).await;
    assert_eq!(resp.status, 201);
    let _subscription = crate::namf_server::EventSubscriptionGuard::of(&resp);
    assert_eq!(controls(&mut ngap, ue).await, []);
    for (groups, asked) in [
        (json!(["0000000a-001-01-0A"]), CELL),
        (json!(["0000000a-001-01-0B"]), CANCEL),
    ] {
        let answer =
            super::restricted_service_tests::udm_notifies(supi, "internalGroupIds", Some(groups));
        assert_eq!(answer.await.status, 204);
        assert_eq!(controls(&mut ngap, ue).await, [asks(ran, asked)]);
    }
    ngap.forget_ue(ue);
}

/// Each area has a reference ID of its own, a new area is added, and one without a
/// subscription is stopped. What the gNB says about an area is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_presence_in_areas_is_what_the_gnb_reports() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_840_002u64, 42u32, "imsi-001010000268402");
    connected(&mut ngap, ue, ran, supi);
    let (_sink, port, mut reports) = consumer().await;
    // Two orders of the same tracking areas are one area.
    let areas = vec![area(&["000002", "000003"]), area(&["000003", "000002"])];
    let first = subscribe(port, Some(supi), presence_of(areas)).await;
    let asked = controls(&mut ngap, ue).await;
    let tais = (1, vec![2, 3], vec![]);
    let with = |areas| Control {
        areas,
        ..asks(ran, PRESENCE)
    };
    assert_eq!(asked, [with(vec![tais])]);
    let second = subscribe(port, None, presence_of(vec![cells(&[0xF_0000_0001, 9])])).await;
    let asked = controls(&mut ngap, ue).await;
    assert_eq!(asked, [with(vec![(2, vec![], vec![9, 0xF_0000_0001])])]);

    let mut verdict = async |ngap: &mut NgapServer, presence: &[(u8, u8)]| {
        while reports.try_recv().is_ok() {}
        let pdu = report((ue, ran), PRESENCE, (1, 1), None, presence);
        receive(ngap, ASSOC, &pdu).await;
        let report = next(&mut reports).await;
        assert_eq!(report["type"], "PRESENCE_IN_AOI_REPORT");
        assert_eq!(report["supi"], supi);
        let state = &report["areaList"][0]["presenceInfo"]["presenceState"];
        state.as_str().expect("a state").to_string()
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The first subscription hears of area 1, whatever the stored TAI says.
    let (inside, unknown) = (g::UEPresence::IN, g::UEPresence::UNKNOWN);
    unsubscribe(&second).await;
    let stop = Control {
        cancelled: Some(2),
        ..asks(ran, STOP_PRESENCE)
    };
    assert_eq!(controls(&mut ngap, ue).await, [stop]);
    assert_eq!(
        verdict(&mut ngap, &[(1, inside), (2, unknown)]).await,
        "IN_AREA"
    );
    assert_eq!(verdict(&mut ngap, &[(1, unknown)]).await, "UNKNOWN");
    // The stored location decides when the gNB does not name the area.
    assert_eq!(verdict(&mut ngap, &[(7, inside)]).await, "OUT_OF_AREA");
    unsubscribe(&first).await;
    assert_eq!(controls(&mut ngap, ue).await, [asks(ran, CANCEL)]);
    ngap.forget_ue(ue);
}

/// Both kinds at once, and one of them ends. An area with too many tracking areas for the
/// request, and the 65th area, are evaluated by the AMF from the serving cell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn areas_that_do_not_fit_are_followed_by_the_serving_cell() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_840_003u64, 43u32, "imsi-001010000268403");
    connected(&mut ngap, ue, ran, supi);
    let (_sink, port, _reports) = consumer().await;
    let events = |n: &[Control]| n.iter().map(|c| c.event).collect::<Vec<_>>();

    let cell = subscribe(port, Some(supi), json!([{ "type": "LOCATION_REPORT" }])).await;
    let one = subscribe(port, Some(supi), presence_of(vec![area(&["000002"])])).await;
    assert_eq!(events(&controls(&mut ngap, ue).await), [CELL, PRESENCE]);
    unsubscribe(&cell).await;
    assert_eq!(controls(&mut ngap, ue).await, [asks(ran, STOP_CELL)]);
    unsubscribe(&one).await;
    assert_eq!(events(&controls(&mut ngap, ue).await), [CANCEL]);

    let tacs: Vec<String> = (1..=17).map(|t| format!("{t:06x}")).collect();
    let tacs: Vec<&str> = tacs.iter().map(String::as_str).collect();
    let fits = subscribe(port, Some(supi), presence_of(vec![area(&tacs[..16])])).await;
    assert_eq!(events(&controls(&mut ngap, ue).await), [PRESENCE]);
    let long = subscribe(port, Some(supi), presence_of(vec![area(&tacs)])).await;
    assert_eq!(events(&controls(&mut ngap, ue).await), [CELL]);
    unsubscribe(&long).await;
    unsubscribe(&fits).await;
    assert_eq!(events(&controls(&mut ngap, ue).await), [CANCEL]);

    let areas = |n: u64| presence_of((1..=n).map(|c| cells(&[c])).collect());
    let many = subscribe(port, Some(supi), areas(64)).await;
    let asked = controls(&mut ngap, ue).await;
    assert_eq!(events(&asked), [PRESENCE]);
    let ids: Vec<u8> = asked[0].areas.iter().map(|a| a.0).collect();
    assert_eq!(ids, (1..=64).collect::<Vec<u8>>());
    let more = subscribe(port, Some(supi), areas(65)).await;
    assert_eq!(events(&controls(&mut ngap, ue).await), [CELL]);
    assert_eq!(controls(&mut ngap, ue).await, [], "nothing new to ask");
    unsubscribe(&more).await;
    unsubscribe(&many).await;
    assert_eq!(events(&controls(&mut ngap, ue).await), [CANCEL]);
    ngap.forget_ue(ue);
}

/// What needs no report of the gNB: cell changes for a subscription to any UE, an area the AMF
/// does not know, a change of the RAN node, and a subscription that has expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_what_is_needed_is_asked_for() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_840_004u64, 44u32, "imsi-001010000268404");
    connected(&mut ngap, ue, ran, supi);
    let (_sink, port, _reports) = consumer().await;
    let node = json!([{ "type": "LOCATION_REPORT", "locationFilterList": ["RAN_NODE"] }]);
    let unknown = json!({ "presenceInfo": { "praId": "9000000" } });
    let mut ids = vec![
        subscribe(port, None, json!([{ "type": "LOCATION_REPORT" }])).await,
        subscribe(port, Some(supi), node).await,
        subscribe(port, Some(supi), presence_of(vec![unknown])).await,
    ];
    let other = "imsi-001010000268499";
    ids.push(subscribe(port, Some(other), json!([{ "type": "LOCATION_REPORT" }])).await);
    assert_eq!(controls(&mut ngap, ue).await, []);

    let own = subscribe(port, Some(supi), json!([{ "type": "LOCATION_REPORT" }])).await;
    assert_eq!(controls(&mut ngap, ue).await, [asks(ran, CELL)]);
    {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().expect("ctx");
        let mut sub = ctx.event_subscription_remove(&own).expect("stored");
        sub.expiry = Some(std::time::SystemTime::now() + Duration::from_millis(400));
        assert!(ctx.event_subscription_add(sub));
    }
    assert_eq!(controls(&mut ngap, ue).await, []);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        controls(&mut ngap, ue).await,
        [asks(ran, CANCEL)],
        "expired"
    );
    for id in ids {
        unsubscribe(&id).await;
    }
    ngap.forget_ue(ue);
}

/// The request waits for the UE context at the gNB, is made again on a new connection and at
/// the target of a handover, and not while the handover runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_requests_follow_the_connection() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_840_005u64, 45u32, "imsi-001010000268405");
    connected(&mut ngap, ue, ran, supi);
    let set_up = |ngap: &NgapServer, done| {
        ngap.ue_auth_state
            .with_mut(ue, |s| s.initial_context_setup_response_received = done)
    };
    set_up(&ngap, false);
    let (_sink, port, _reports) = consumer().await;
    let events = json!([
        { "type": "LOCATION_REPORT" },
        { "type": "PRESENCE_IN_AOI_REPORT", "areaList": [area(&["000002"])] },
    ]);
    let id = subscribe(port, Some(supi), events).await;
    assert_eq!(controls(&mut ngap, ue).await, []);
    let response = crate::ngap_types::InitialContextSetupResponse {
        amf_ue_ngap_id: ue,
        ran_ue_ngap_id: ran,
    };
    let response = crate::gnb_pdus::initial_context_setup_response(&response);
    receive(&mut ngap, ASSOC, &response).await;
    let all = |association, ran| {
        [
            Control {
                association,
                ..asks(ran, CELL)
            },
            Control {
                association,
                areas: vec![(1, vec![2], vec![])],
                ..asks(ran, PRESENCE)
            },
        ]
    };
    assert_eq!(controls(&mut ngap, ue).await, all(ASSOC, ran));

    // The connection ends, and the next one has the same RAN UE NGAP ID.
    ngap.ue_auth_state
        .with_mut(ue, |s| end_ng_connection(ue, s, Vec::new()));
    assert_eq!(controls(&mut ngap, ue).await, []);
    ngap.ue_auth_state.with_mut(ue, |s| s.cm_idle = false);
    receive(&mut ngap, ASSOC, &response).await;
    assert_eq!(controls(&mut ngap, ue).await, all(ASSOC, ran));

    // Handed over by N2.
    let target = 26_842u64;
    seed_gnb_session(&ngap, target).await;
    ngap.handover_target_assoc.insert(ue, (target, 46));
    unsubscribe(&id).await;
    let id = subscribe(port, Some(supi), json!([{ "type": "LOCATION_REPORT" }])).await;
    assert_eq!(controls(&mut ngap, ue).await, [], "while it runs");
    ngap.handle_handover_notify(target, &handover_notify_pdu(ue, 46))
        .await
        .expect("handled");
    let asked = controls(&mut ngap, ue).await;
    let stop = Control {
        association: target,
        cancelled: Some(1),
        ..asks(46, STOP_PRESENCE)
    };
    let cell = Control {
        association: target,
        ..asks(46, CELL)
    };
    assert_eq!(asked, [stop, cell]);

    // Handed over by Xn.
    let (_smf, smf_port, _calls) = path_switch_smf().await;
    ngap.sm_context_refs.insert((ue, 1), "ps2684-1".to_string());
    ngap.sm_context_smfs
        .insert((ue, 1), ("127.0.0.1".to_string(), smf_port).into());
    let by_xn = 26_845u64;
    ngap.handle_path_switch_request(by_xn, &path_switch_request_pdu(ue, 47, &[1]))
        .await
        .expect("handled");
    drive_sbi(&mut ngap).await;
    let again = Control {
        association: by_xn,
        ..asks(47, CELL)
    };
    assert_eq!(controls(&mut ngap, ue).await, [again]);

    // Back by N2, with nothing new to ask for.
    ngap.handover_target_assoc.insert(ue, (target, 48));
    ngap.handle_handover_notify(target, &handover_notify_pdu(ue, 48))
        .await
        .expect("handled");
    let again = Control {
        association: target,
        ..asks(48, CELL)
    };
    assert_eq!(controls(&mut ngap, ue).await, [again]);
    unsubscribe(&id).await;
    controls(&mut ngap, ue).await;
    ngap.forget_ue(ue);
}

/// Only the gNB that serves the UE reports its location, and a report without the IDs is
/// refused; one for an area only leaves the location as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_is_taken_from_the_serving_gnb_only() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_840_006u64, 47u32, "imsi-001010000268406");
    connected(&mut ngap, ue, ran, supi);
    let other = 26_843u64;
    let error = |ngap: &mut NgapServer| {
        let sent = take_sent_ngap(ngap);
        assert_eq!(sent.len(), 1, "{sent:02x?}");
        assert_eq!(sent[0].1[..2], [0, 9], "an ERROR INDICATION");
        sent[0].0
    };
    for (association, ran_id) in [(other, ran), (ASSOC, 99)] {
        for pdu in [
            report((ue, ran_id), CELL, (5, 5), None, &[]),
            failure(ue, ran_id),
        ] {
            receive(&mut ngap, association, &pdu).await;
            assert_eq!(error(&mut ngap), association);
        }
    }
    // No RAN UE NGAP ID; nothing at all; not decodable.
    let only_amf = ue_ids(ue, ran)[..1].to_vec();
    for pdu in [
        initiating(18, &only_amf),
        initiating(18, &[]),
        initiating(17, &only_amf),
        vec![0, 18, 0x40, 9, 0, 0, 3, 0],
        vec![0, 17, 0x40, 9, 0, 0, 3, 0],
    ] {
        receive(&mut ngap, ASSOC, &pdu).await;
        assert_eq!(error(&mut ngap), ASSOC);
    }
    assert_eq!(stored(&ngap, ue), (1, 1));
    // The IEs with criticality ignore may be missing (TS 38.413 §10.3.5).
    receive(&mut ngap, ASSOC, &initiating(18, &ue_ids(ue, ran))).await;
    receive(&mut ngap, ASSOC, &failure(ue, ran)).await;
    assert_eq!(take_sent_ngap(&mut ngap), []);
    assert_eq!(stored(&ngap, ue), (1, 1));
    // A UE that is not registered.
    ngap.ue_auth_state.with_mut(ue, |s| s.registered = false);
    receive(
        &mut ngap,
        ASSOC,
        &report((ue, ran), CELL, (5, 5), None, &[]),
    )
    .await;
    assert_eq!(stored(&ngap, ue), (1, 1));
    ngap.forget_ue(ue);
}

/// A time stamp says the location is the last known one: it does not replace a later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_location_does_not_replace_a_later_one() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_840_007u64, 48u32, "imsi-001010000268407");
    connected(&mut ngap, ue, ran, supi);
    let now = ngap.ue_auth_state.get(ue).expect("UE").amf_ue;
    let now = now.ue_location_timestamp;
    let at = |unix: u64| Some((unix + 2_208_988_800) as u32);
    ngap.ue_auth_state
        .with_mut(ue, |s| s.amf_ue.ue_location_timestamp = now - 100);
    let stamp = |ngap: &NgapServer| {
        let ue = ngap.ue_auth_state.get(ue).expect("UE").amf_ue;
        ue.ue_location_timestamp
    };
    receive(
        &mut ngap,
        ASSOC,
        &report((ue, ran), CELL, (2, 2), at(now - 101), &[]),
    )
    .await;
    assert_eq!((stored(&ngap, ue), stamp(&ngap)), ((1, 1), now - 100));
    receive(
        &mut ngap,
        ASSOC,
        &report((ue, ran), CELL, (2, 2), at(now - 50), &[]),
    )
    .await;
    assert_eq!((stored(&ngap, ue), stamp(&ngap)), ((2, 2), now - 50));
    // A clock that is ahead, and a time stamp before 1970, which is none.
    receive(
        &mut ngap,
        ASSOC,
        &report((ue, ran), CELL, (3, 3), at(now + 5000), &[]),
    )
    .await;
    assert_eq!(stored(&ngap, ue), (3, 3));
    assert!(stamp(&ngap) <= now + 60);
    receive(
        &mut ngap,
        ASSOC,
        &report((ue, ran), CELL, (4, 4), Some(1), &[]),
    )
    .await;
    assert_eq!(stored(&ngap, ue), (4, 4));
    ngap.forget_ue(ue);
}

async fn locate(supi: &str) -> Value {
    let request = SbiRequest::post(format!("/namf-loc/v1/{supi}/provide-loc-info"))
        .with_json_body(&json!({ "reqCurrentLoc": true }))
        .expect("json");
    let resp = namf(request).await;
    assert_eq!(resp.status, 200);
    json_of(&resp)
}

/// ProvideLocationInfo for a connected UE asks the gNB once for all that wait, and says
/// whether the location is the current one (TS 29.518 §5.5.2.4.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_current_location_is_asked_from_the_gnb() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_840_008u64, 49u32, "imsi-001010000268408");
    connected(&mut ngap, ue, ran, supi);
    let wait = Duration::from_millis(300);
    let two = [(); 2].map(|()| tokio::spawn(locate(supi)));
    tokio::time::sleep(wait).await;
    assert_eq!(controls(&mut ngap, ue).await, [asks(ran, DIRECT)]);
    assert_eq!(controls(&mut ngap, ue).await, [], "asked once");
    receive(
        &mut ngap,
        ASSOC,
        &report((ue, ran), DIRECT, (1, 0xAB), None, &[]),
    )
    .await;
    for answer in two {
        let answer = answer.await.expect("no panic");
        assert_eq!(answer["currentLoc"], true, "{answer}");
        let cell = &answer["location"]["nrLocation"]["ncgi"]["nrCellId"];
        assert_eq!(cell, "0000000AB");
    }

    // The last known location (the UE did not answer the gNB's paging), a refusal and no
    // answer: the location the AMF has.
    let old = report((ue, ran), DIRECT, (1, 7), Some(2_208_988_800 + 5), &[]);
    for pdu in [Some(old), Some(failure(ue, ran)), None] {
        let waiting = tokio::spawn(locate(supi));
        tokio::time::sleep(wait).await;
        assert_eq!(controls(&mut ngap, ue).await, [asks(ran, DIRECT)]);
        let asked = std::time::Instant::now();
        if let Some(pdu) = &pdu {
            receive(&mut ngap, ASSOC, pdu).await;
        }
        let answer = waiting.await.expect("no panic");
        assert_eq!(answer["currentLoc"], false, "{answer}");
        let cell = &answer["location"]["nrLocation"]["ncgi"]["nrCellId"];
        assert_eq!(cell, "0000000AB");
        assert_eq!(asked.elapsed() > Duration::from_secs(3), pdu.is_none());
    }

    // Handed over before the answer: the target is asked.
    let waiting = tokio::spawn(locate(supi));
    tokio::time::sleep(wait).await;
    assert_eq!(controls(&mut ngap, ue).await, [asks(ran, DIRECT)]);
    let target = 26_844u64;
    seed_gnb_session(&ngap, target).await;
    ngap.handover_target_assoc.insert(ue, (target, 50));
    ngap.handle_handover_notify(target, &handover_notify_pdu(ue, 50))
        .await
        .expect("handled");
    let again = Control {
        association: target,
        ..asks(50, DIRECT)
    };
    assert_eq!(controls(&mut ngap, ue).await, [again]);
    receive(
        &mut ngap,
        target,
        &report((ue, 50), DIRECT, (1, 0xCD), None, &[]),
    )
    .await;
    let answer = waiting.await.expect("no panic");
    assert_eq!(answer["currentLoc"], true, "{answer}");
    ngap.forget_ue(ue);
}
