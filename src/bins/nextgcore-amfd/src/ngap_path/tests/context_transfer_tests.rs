//! The PDU sessions of a UE that moves between AMFs, through the handlers: what the SMFs,
//! the PCF, the old AMF, the gNB and the UE are told on either side.

use super::handler_tests::{
    decode_ics, forget_amf_sessions, hold_session, holds_session, n1n2_transfer,
    registration_accept_of, secured_registered_ue, transfer_for, SentIcs, ASSOC, MOD_CMD,
    MOD_TRANSFER,
};
use super::integrity_failure_tests::PcfEnv;
use super::*;
use base64::Engine as _;
use serde_json::{json, Value};

pub(super) type Calls = Arc<std::sync::Mutex<Vec<(String, String, Value)>>>;

/// A stand-in for every peer of the AMF. It records each request as method, path and body.
/// The SMF refuses any update of an SM context `refuse-*`, and does not answer one of
/// `silent-*`. It takes its time for one of `slow-*`, and records `DONE` with its name then,
/// refuses the first one of `flaky-*` with a 503, and has no context `lost-*`. With `no_udm`,
/// the UDM refuses the registration.
pub(super) async fn peers(no_udm: bool) -> (nextgcore_sbi::server::SbiServer, u16, Calls) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let calls = Calls::default();
    let sink = Arc::clone(&calls);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    server
        .start(move |req: SReq| {
            let sink = Arc::clone(&sink);
            async move {
                let (method, uri) = (req.header.method.to_string(), req.header.uri.clone());
                let body: Value = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|c| serde_json::from_str(c).ok())
                    .unwrap_or_default();
                if uri.contains(SLOW_PURGE) && body["purgeFlag"] == true {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                let call = (method.clone(), uri.clone(), body.clone());
                sink.lock().expect("sink").push(call);
                let ok = |body: Value| SResp::ok().with_body(body.to_string(), "application/json");
                if let Some(sm_ref) = uri
                    .strip_suffix("/modify")
                    .and_then(|u| u.rsplit('/').next())
                {
                    if sm_ref.starts_with("refuse-") {
                        return SResp::with_status(404);
                    }
                    if sm_ref.starts_with("silent-") {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                    if sm_ref.starts_with("slow-") {
                        tokio::time::sleep(Duration::from_millis(700)).await;
                        let done = ("DONE".to_string(), sm_ref.to_string(), Value::Null);
                        sink.lock().expect("sink").push(done);
                    }
                    if sm_ref.starts_with("lost-") {
                        let cause = Some("CONTEXT_NOT_FOUND");
                        return nextgcore_sbi::server::send_error(404, "Not Found", "", cause);
                    }
                    let asked = |(_, u, _): &&(String, String, Value)| *u == uri;
                    if sm_ref.starts_with("flaky-")
                        && sink.lock().expect("sink").iter().filter(asked).count() == 1
                    {
                        return SResp::with_status(503);
                    }
                    if body["upCnxState"] == "ACTIVATING" {
                        return ok(json!({
                            "upCnxState": "ACTIVATING",
                            "n2SmInfoType": "PDU_RES_SETUP_REQ",
                            "n2SmInfo": base64::engine::general_purpose::STANDARD
                                .encode(transfer_for(sm_ref)),
                        }));
                    }
                    if sm_ref.starts_with("resynched-") {
                        return ok(json!({ "supportedFeatures": body["supportedFeatures"] }));
                    }
                    return SResp::no_content();
                }
                if uri.ends_with("/am-data") {
                    if uri.contains(SLOW_AT_UDM) {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    let asked = |(_, u, _): &&(String, String, Value)| *u == uri;
                    if uri.contains(FLAKY_AT_UDM)
                        && sink.lock().expect("sink").iter().filter(asked).count() == 1
                    {
                        return SResp::with_status(503);
                    }
                    if uri.contains(CHANGED_AT_UDM) {
                        let mut nssai = json!({ "defaultSingleNssais": [{ "sst": 1 }] });
                        if !uri.contains(GONE_AT_UDM) {
                            nssai["singleNssais"] = json!([{ "sst": 2 }]);
                            nssai["provisioningTime"] = json!("2026-12-30T08:00:01Z");
                        }
                        return ok(json!({ "nssai": nssai }));
                    }
                    return ok(json!({ "nssai": {
                        "defaultSingleNssais": [{ "sst": 1 }],
                        "singleNssais": [{ "sst": 2 }],
                    }}));
                }
                if uri.ends_with("/smf-select-data") {
                    if uri.contains(FLAKY_AT_UDM) {
                        return ok(json!({ "subscribedSnssaiInfos": {} }));
                    }
                    return SResp::with_status(503);
                }
                if uri.ends_with("/transfer-update") {
                    return ok(json!({ "regStatusTransferComplete": true }));
                }
                match method.as_str() {
                    "PUT" if no_udm => SResp::with_status(403),
                    "PUT" => SResp::with_status(201),
                    "POST" if uri.ends_with("/release") => SResp::no_content(),
                    "POST" => SResp::with_status(201).with_header("Location", format!("{uri}/new")),
                    _ => SResp::no_content(),
                }
            }
        })
        .await
        .expect("peers start");
    (server, addr.port(), calls)
}

/// The UDM refuses the first read of the data of this UE with a 503.
pub(super) const FLAKY_AT_UDM: &str = "28390012";

/// The UDM marks a change of the slices of the UEs whose SUPI has this.
pub(super) const CHANGED_AT_UDM: &str = "2839060";

/// It has no mark for this one of them, which has lost SST 2.
const GONE_AT_UDM: &str = "28390601";

/// The UDM takes its time for the data of this UE.
const SLOW_AT_UDM: &str = "33010004";

/// The purge of these UEs takes its time on the way to the UDM.
const SLOW_PURGE: &str = "3301000";

/// The bodies of the calls whose path ends with `end`.
pub(super) fn bodies(calls: &Calls, end: &str) -> Vec<Value> {
    let calls = calls.lock().expect("calls");
    calls
        .iter()
        .filter(|(_, uri, _)| uri.ends_with(end))
        .map(|(_, _, body)| body.clone())
        .collect()
}

/// A `PduSessionContext` of SM context `sm_ref` at the SMF on `port`.
pub(super) fn session(port: u16, psi: u8, sm_ref: &str, sst: u8) -> Value {
    json!({
        "pduSessionId": psi,
        "smContextRef":
            format!("http://127.0.0.1:{port}/nsmf-pdusession/v1/sm-contexts/{sm_ref}"),
        "sNssai": { "sst": sst },
        "dnn": "internet",
        "accessType": "3GPP_ACCESS",
    })
}

/// A UE that comes with a context from another AMF.
struct Move {
    registration_type: u8,
    /// Its session IEs (TS 24.501 §8.2.6), when it sent one.
    ies: Option<ServiceRequestSessionIes>,
    no_udm: bool,
    /// The connection ends when this is so.
    ends: Option<fn(&NgapServer, &Calls) -> bool>,
}

const MOBILITY: Move = Move {
    registration_type: crate::gmm_build::registration_type::MOBILITY_UPDATING,
    ies: None,
    no_udm: false,
    ends: None,
};

struct Moved {
    calls: Calls,
    ics: Option<SentIcs>,
    /// The sessions on its record.
    sessions: Vec<u8>,
    ebis: Vec<(u8, u8)>,
    /// Those whose SMF is told of a restored UE (#3628).
    resynched: Vec<u8>,
    took: Duration,
}

impl Moved {
    fn accept(&self) -> nextgcore_nas::fiveg::message::RegistrationAccept {
        let ics = self.ics.as_ref().expect("an Initial Context Setup");
        registration_accept_of(ics.nas_pdu.as_deref().expect("with the Accept"))
    }

    /// The one RegistrationStatusUpdate the old AMF gets.
    fn status(&self) -> Value {
        let updates = bodies(&self.calls, "/transfer-update");
        assert_eq!(updates.len(), 1, "one update: {updates:?}");
        updates[0].clone()
    }
}

/// UE `id`, which asks for SST 1, completes its registration at an AMF that serves SST 1 and
/// 2. The old AMF gave `sessions` of the SMF port.
async fn move_in(id: u64, how: Move, sessions: impl FnOnce(u16) -> Value) -> Moved {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_peers, port, calls) = peers(how.no_udm).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _pcf = PcfEnv::set(port);
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    secured_registered_ue(&mut server, id, 61);
    // The one that ends is of no other test.
    let association = if how.ends.is_some() { 33_010 } else { ASSOC };
    let supi = format!("imsi-00101{id:010}");
    let old = PendingContextTransfer {
        peer_host: "127.0.0.1".to_string(),
        peer_port: port,
        presented: foreign_guti_1731(id as u32),
        supi: supi.clone(),
        ue_context: json!({ "supi": supi, "sessionContextList": sessions(port) }),
        to_release: Vec::new(),
        own_updates: Arc::default(),
    };
    server.ue_auth_state.with_mut(id, |state| {
        state.association_id = association;
        state.registered = false;
        state.registration_session_ies = how.ies;
        state.pending_context_transfer = Some(Box::new(old));
        state.amf_ue.supi = Some(supi);
        state.amf_ue.registration_type = how.registration_type;
        state.amf_ue.requested_nssai = vec![SNssai { sst: 1, sd: None }];
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        state.amf_ue.nr_tai.tac = 1;
        state.amf_ue.ue_radio_capability_for_paging =
            super::ue_connection_tests::FOR_PAGING.to_vec();
    });

    let started = Instant::now();
    server.steps_run_free = how.ends.is_some();
    let _ = server.complete_registration(association, id, 61).await;
    if let Some(now) = how.ends {
        while !now(&server, &calls) {
            assert!(started.elapsed() < Duration::from_secs(5), "never so");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        server.reset_ue_associations_of(association, "loss").await;
        assert!(!server.ue_auth_state.contains(id), "its record is gone");
        server.steps_run_free = false;
    }
    server.settle_steps().await;
    let took = started.elapsed();
    super::drive_sbi(&mut server).await;
    // The purge at the UDM runs on its own too.
    for purge in server.udm_purges.values() {
        let ended = udm_purge_ended(purge.done.clone());
        let ended = tokio::time::timeout(Duration::from_secs(5), ended);
        ended.await.expect("the purge ends");
    }
    // The status update runs on its own.
    for _ in 0..250 {
        if !bodies(&calls, "/transfer-update").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let ics = take_sent_ngap(&mut server)
        .iter()
        .find_map(|(_, pdu)| decode_ics(pdu));
    if let Some(ics) = &ics {
        // #2687
        let sent = Some(&super::ue_connection_tests::FOR_PAGING[..]);
        assert_eq!(ics.for_paging.as_deref(), sent);
    }
    let sessions = (1..=15)
        .filter(|psi| holds_session(&server, id, *psi))
        .collect();
    let smfs = server.sm_context_smfs.iter();
    let resynched = smfs.filter(|((ue, _), smf)| *ue == id && smf.amf_resynched);
    let resynched = resynched.map(|((_, psi), _)| *psi).collect();
    let ebis = server.ue_auth_state.get(id).map(|state| {
        let ebis = state.amf_ue.assigned_ebis.iter();
        ebis.map(|e| (e.pdu_session_id, e.ebi)).collect()
    });
    server.forget_ue(id);
    forget_amf_sessions(id);
    Moved {
        calls,
        ics,
        sessions,
        ebis: ebis.unwrap_or_default(),
        resynched,
        took,
    }
}

/// #4011: a registration takes what the old AMF says of the slices of a roamer, when that AMF
/// is of the same PLMN and the context is that of the UE.
#[test]
fn a_registration_takes_the_slice_mapping_over_4011() {
    let serving = PlmnId::new("001", "01");
    let supi = "imsi-999700000004011";
    for (of_amf, of_ue, access, is_taken) in [
        (serving.clone(), supi, "3GPP_ACCESS", true),
        (PlmnId::new("001", "02"), supi, "3GPP_ACCESS", false),
        (
            serving.clone(),
            "imsi-999700000004012",
            "3GPP_ACCESS",
            false,
        ),
        (serving.clone(), supi, "NON_3GPP_ACCESS", false),
    ] {
        let mut state = UeNasContext::new(4_011_001, 1, ASSOC, false);
        state.amf_ue.supi = Some(supi.to_string());
        state.amf_ue.nr_tai.plmn_id = serving.clone();
        let mut presented = foreign_guti_1731(1);
        presented.plmn_id = of_amf;
        let mapping = json!([{ "mappedSnssai": { "sst": 5 }, "hSnssai": { "sst": 1 } }]);
        state.pending_context_transfer = Some(Box::new(PendingContextTransfer {
            peer_host: "127.0.0.1".to_string(),
            peer_port: 1,
            presented,
            supi: of_ue.to_string(),
            ue_context: json!({
                "mmContextList": [{ "accessType": access, "nssaiMappingList": mapping }],
            }),
            to_release: Vec::new(),
            own_updates: Arc::default(),
        }));
        context_transfer::take_over_slice_mapping(&mut state);
        let five = SNssai { sst: 5, sd: None };
        let home = crate::slice_mapping::home_slice(&state.amf_ue, &five);
        assert_eq!(home.map(|h| h.sst), is_taken.then_some(1));
    }
}

/// #2821: a session goes on at the SMF that has it, which is told of this AMF. The ones that
/// cannot are named to the old AMF and to the UE: on a slice that is not allowed, refused by
/// the SMF, or without what an AMF needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mobility_registration_takes_the_sessions_over() {
    let moved = move_in(28_210_001, MOBILITY, |port| {
        let mut kept = session(port, 1, "keep-1", 1);
        kept["allocatedEbiList"] = json!([{
            "epsBearerId": 5,
            "arp": {
                "priorityLevel": 3,
                "preemptCap": "NOT_PREEMPT",
                "preemptVuln": "PREEMPTABLE",
            },
        }]);
        let mut non_3gpp = session(port, 5, "wifi-5", 1);
        non_3gpp["accessType"] = json!("NON_3GPP_ACCESS");
        let mut no_context = session(port, 6, "x", 1);
        no_context["smContextRef"] = json!("");
        json!([
            kept,
            session(port, 2, "slice-2", 2),
            session(port, 3, "refuse-3", 1),
            session(port, 4, "resynched-4", 1),
            non_3gpp,
            no_context,
            // The same session again, and IDs that are none.
            session(port, 1, "other-1", 1),
            session(port, 0, "none", 1),
            session(port, 16, "none", 1),
            "7",
        ])
    })
    .await;

    assert_eq!(moved.sessions, [1, 4]);
    assert_eq!(moved.ebis, [(1, 5)]);
    // #3628: the SMF of the other one did not name the feature.
    assert_eq!(moved.resynched, [4]);
    let told = bodies(&moved.calls, "/keep-1/modify");
    assert_eq!(told.len(), 1, "{told:?}");
    let amf_id = crate::sbi_path::amf_id_hex(&super::local_guami().amf_id);
    assert_eq!(told[0]["servingNfId"], json!(amf_instance_id()));
    assert_eq!(told[0]["guami"]["amfId"], json!(amf_id));
    assert_eq!(told[0]["supportedFeatures"], "4000000000");
    assert_eq!(
        told[0]["servingNetwork"],
        json!({ "mcc": "001", "mnc": "01" })
    );
    let status_uri = told[0]["smContextStatusUri"].as_str().expect("a URI");
    assert!(status_uri.starts_with("http"), "{status_uri}");
    for other in ["slice-2", "wifi-5", "other-1", "none"] {
        assert!(
            bodies(&moved.calls, &format!("/{other}/modify")).is_empty(),
            "{other}"
        );
    }
    assert!(
        bodies(&moved.calls, "/release").is_empty(),
        "the old AMF releases them"
    );
    assert_eq!(
        moved.status(),
        json!({
            "transferStatus": "TRANSFERRED",
            "toReleaseSessionList": [2, 3, 5, 6],
            "pcfReselectedInd": true,
        })
    );
    // The UE sent no PDU session status, and learns that sessions are gone.
    let status = moved.accept().pdu_session_status.map(|s| s.psi);
    assert_eq!(status, Some(1 << 1 | 1 << 4));
    assert!(moved.ics.expect("sent").items.is_empty(), "no user plane");
}

/// #2821: all sessions came, and nothing is said about them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_without_loss_names_no_session() {
    let moved = move_in(28_210_002, MOBILITY, |port| {
        json!([session(port, 1, "keep-1", 1)])
    })
    .await;
    assert_eq!(moved.sessions, [1]);
    assert_eq!(moved.status().get("toReleaseSessionList"), None);
    assert!(moved.accept().pdu_session_status.is_none());
}

/// #2821, TS 24.501 §5.5.1.3.4: the session IEs of the request apply to the sessions that
/// came: the user plane of one is set up with the Accept, one the UE does not have is
/// released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_session_ies_of_the_ue_apply_to_the_sessions_that_came() {
    let how = Move {
        ies: Some(ServiceRequestSessionIes {
            uplink_data_status: Some(1 << 1 | 1 << 3),
            pdu_session_status: Some(1 << 1 | 1 << 2 | 1 << 3),
        }),
        ..MOBILITY
    };
    let moved = move_in(28_210_003, how, |port| {
        json!([
            session(port, 1, "keep-1", 1),
            session(port, 2, "keep-2", 1),
            session(port, 3, "refuse-3", 1),
            session(port, 4, "gone-4", 1),
        ])
    })
    .await;
    assert_eq!(moved.sessions, [1, 2]);
    assert_eq!(bodies(&moved.calls, "/gone-4/release").len(), 1);
    assert_eq!(moved.status()["toReleaseSessionList"], json!([3]));
    let accept = moved.accept();
    assert_eq!(
        accept.pdu_session_status.map(|s| s.psi),
        Some(1 << 1 | 1 << 2)
    );
    assert_eq!(accept.pdu_session_reactivation_result, Some(1 << 3));
    let items = moved.ics.expect("sent").items;
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!((items[0].psi, items[0].sst), (1, 1));
    assert_eq!(items[0].transfer, transfer_for("keep-1"));
}

/// #2821: an SMF that says nothing costs its own session, and no more than the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_smf_does_not_stop_the_move() {
    let moved = move_in(28_210_004, MOBILITY, |port| {
        json!([
            session(port, 1, "silent-1", 1),
            session(port, 2, "keep-2", 1)
        ])
    })
    .await;
    assert_eq!(moved.sessions, [2]);
    assert_eq!(moved.status()["toReleaseSessionList"], json!([1]));
    assert!(moved.took < Duration::from_secs(5), "{:?}", moved.took);
}

/// #2821: an initial registration ends the sessions (TS 23.502 §4.2.2.2.2 step 14d), and a
/// transfer without any names none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_session_is_taken_over_without_a_mobility_registration_or_a_list() {
    let initial = Move {
        registration_type: crate::gmm_build::registration_type::INITIAL,
        ..MOBILITY
    };
    let moved = move_in(28_210_005, initial, |port| {
        json!([session(port, 1, "keep-1", 1)])
    })
    .await;
    assert!(moved.sessions.is_empty());
    assert!(bodies(&moved.calls, "/modify").is_empty());
    // #2771: which the old AMF learns from the UDM.
    let registered = bodies(&moved.calls, "/registrations/amf-3gpp-access");
    assert_eq!(registered.len(), 1, "{registered:?}");
    assert_eq!(registered[0]["initialRegistrationInd"], true);
    assert_eq!(moved.status()["transferStatus"], "TRANSFERRED");

    let moved = move_in(28_210_006, MOBILITY, |_| Value::Null).await;
    assert!(moved.sessions.is_empty());
    let registered = bodies(&moved.calls, "/registrations/amf-3gpp-access");
    assert_eq!(registered.len(), 1, "{registered:?}");
    assert_eq!(registered[0].get("initialRegistrationInd"), None);
    assert_eq!(moved.status().get("toReleaseSessionList"), None);
}

/// #2821: a registration that fails leaves the sessions with the old AMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_move_leaves_the_sessions_alone() {
    let refused = Move {
        no_udm: true,
        ..MOBILITY
    };
    let moved = move_in(28_210_007, refused, |port| {
        json!([session(port, 1, "keep-1", 1)])
    })
    .await;
    assert!(moved.sessions.is_empty());
    assert!(bodies(&moved.calls, "/modify").is_empty());
    assert_eq!(
        moved.status(),
        json!({ "transferStatus": "NOT_TRANSFERRED" })
    );
}

/// #3301: the connection ends while the SMFs are told of this AMF, or after they have
/// answered. The old AMF hears NOT_TRANSFERRED when that is over: it tells the SMFs that it
/// serves the UE, and its word must be the last. An SMF that does not answer holds that up for
/// a limited time.
///
/// #4098: this AMF keeps nothing of the UE at the UDM and at the SMFs that have accepted it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_old_amf_hears_of_a_failed_move_after_the_smfs() {
    fn asked(_: &NgapServer, calls: &Calls) -> bool {
        bodies(calls, "/modify").len() == 2
    }
    fn answered(server: &NgapServer, calls: &Calls) -> bool {
        let done = calls.lock().expect("calls").iter().any(|c| c.0 == "DONE");
        // The completion has its result, which nothing has applied yet.
        done && server.registration_offload.in_flight() == 0
    }
    type When = fn(&NgapServer, &Calls) -> bool;
    let cases: [(u64, &str, When); 3] = [
        (33_010_001, "slow-1", asked),
        (33_010_002, "slow-1", answered),
        (33_010_003, "silent-1", asked),
    ];
    for (id, first, ends) in cases {
        let ended = Move {
            ends: Some(ends),
            ..MOBILITY
        };
        let moved = move_in(id, ended, |port| {
            json!([session(port, 1, first, 1), session(port, 2, "fast-2", 1)])
        })
        .await;
        let failed = json!({ "transferStatus": "NOT_TRANSFERRED" });
        assert_eq!(moved.status(), failed, "{id}");
        assert!(moved.sessions.is_empty(), "{id}");
        let calls = moved.calls.lock().expect("calls");
        let at = |end: &str| calls.iter().position(|(_, uri, _)| uri.ends_with(end));
        if first == "slow-1" {
            assert!(at("slow-1") < at("/transfer-update"), "{id}: {calls:?}");
            let done = calls.iter().position(|c| c.0 == "DONE").expect("answered");
            assert!(Some(done) < at("/transfer-update"), "{id}: {calls:?}");
        }
        let ended = |sm_ref: &str| at(&format!("/{sm_ref}/release")).is_some();
        assert!(ended("fast-2"), "{id}: {calls:?}");
        assert_eq!(ended(first), first == "slow-1", "{id}: {calls:?}");
        let is_purge = |(_, _, body): &(String, String, Value)| body["purgeFlag"] == true;
        assert_eq!(calls.iter().filter(|c| is_purge(c)).count(), 1, "{calls:?}");
        assert!(moved.took < Duration::from_secs(5), "{id}");
    }
}

/// #4098: a UE that is here again with the same context goes on with its PDU sessions. Another
/// registration than one for mobility does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_comes_again_keeps_the_sessions_of_a_cut_move_4098() {
    use crate::gmm_build::registration_type::{INITIAL, MOBILITY_UPDATING};
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_peers, port, calls) = peers(false).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let id = 40_980_001;
    let supi = format!("imsi-00101{id:010}");
    let ue_context = json!({ "sessionContextList": [session(port, 1, "keep-1", 1)] });
    for (comes_with, kind, released) in [
        (true, MOBILITY_UPDATING, 0),
        (true, INITIAL, 1),
        (false, MOBILITY_UPDATING, 2),
    ] {
        let mut server = capturing_ngap_server().await;
        secured_registered_ue(&mut server, id, 61);
        server.ue_auth_state.with_mut(id, |state| {
            state.amf_ue.supi = Some(supi.clone());
            state.amf_ue.registration_type = kind;
            state.pending_context_transfer = comes_with.then(|| {
                Box::new(PendingContextTransfer {
                    peer_host: "127.0.0.1".to_string(),
                    peer_port: port,
                    presented: foreign_guti_1731(id as u32),
                    supi: supi.clone(),
                    ue_context: ue_context.clone(),
                    to_release: Vec::new(),
                    own_updates: Arc::default(),
                })
            });
        });
        let takeover = context_transfer::SessionTakeover::of_all(&ue_context);
        server.release_taken_sessions(&supi, takeover);
        server.settle_steps().await;
        let asked = bodies(&calls, "/keep-1/release").len();
        assert_eq!(asked, released, "{comes_with} {kind}");
        server.ue_auth_state.remove(id);
        forget_amf_sessions(id);
    }
}

/// #3301: the connection ends before the SMFs are asked. They are not told of this AMF any
/// more, and the old AMF hears at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_that_has_failed_reaches_no_smf() {
    let ended = Move {
        ends: Some(|_, calls| !calls.lock().expect("calls").is_empty()),
        ..MOBILITY
    };
    let moved = move_in(33_010_004, ended, |port| {
        json!([session(port, 1, "keep-1", 1)])
    })
    .await;
    assert_eq!(moved.status()["transferStatus"], "NOT_TRANSFERRED");
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(bodies(&moved.calls, "/modify").is_empty());
}

/// Move UE `id` with PDU sessions 1 to 3 to another AMF, which said `moved`. Returns
/// what the peers were asked, and whether anything of the UE is left.
async fn move_away(id: u64, moved: crate::context::MovedAway) -> (Vec<(String, Value)>, bool) {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_peers, port, calls) = peers(false).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    // After the SMF environment, as everywhere.
    let _serial = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
    let _pcf = PcfEnv::set(port);
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    secured_registered_ue(&mut server, id, 62);
    let pcf = Some(("127.0.0.1".to_string(), port));
    server.ue_auth_state.with_mut(id, |state| {
        state.amf_ue.supi = Some(format!("imsi-00101{id:010}"));
        state.policy_association_id = Some("am-1".to_string());
        state.amf_ue.policy_association.id = Some("am-1".to_string());
        state.amf_ue.policy_association.pcf = pcf;
    });
    for psi in 1..=3 {
        hold_session(&mut server, id, psi, &format!("held-{psi}"), port);
    }
    let item = |moved| crate::context::PendingNetworkDereg {
        amf_ue_ngap_id: id,
        reregistration_required: false,
        local: true,
        to_eps: false,
        gmm_cause: None,
        sessions_only: false,
        moved,
    };
    {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.network_dereg_add(item(Some(moved)));
        // The notice of the UDM comes after it, and has nothing left to end.
        ctx.network_dereg_add(item(None));
    }
    server.process_network_deregs().await;
    super::drive_sbi(&mut server).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let nas = take_sent_ngap(&mut server)
        .iter()
        .filter(|(_, pdu)| {
            matches!(
                super::handler_tests::decode_sent(pdu),
                super::handler_tests::Sent::DownlinkNas { .. }
            )
        })
        .count();
    assert_eq!(nas, 0, "nothing is sent to the UE");
    let left =
        server.ue_auth_state.contains(id) || (1..=3).any(|psi| holds_session(&server, id, psi));
    forget_amf_sessions(id);
    let mut asked: Vec<_> = calls
        .lock()
        .expect("calls")
        .iter()
        .map(|(method, uri, body)| {
            let last = uri.rsplit("/v1/").next().unwrap_or(uri);
            (format!("{method} {last}"), body.clone())
        })
        .collect();
    asked.sort_by(|a, b| a.0.cmp(&b.0));
    (asked, left)
}

/// #2820: the old AMF releases the sessions that did not go with the UE, and only its own
/// SMF's part of one with another I-SMF. The UE, the UDM and the other SMFs hear nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_moved_leaves_only_what_it_took() {
    let moved = crate::context::MovedAway {
        taken_over: vec![1, 2],
        smf_changed: vec![2],
        end_policies: true,
        by_handover: false,
    };
    let (asked, left) = move_away(28_200_001, moved).await;
    assert!(!left, "the UE is gone");
    let names: Vec<&str> = asked.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "DELETE policies/am-1",
            "POST sm-contexts/held-2/release",
            "POST sm-contexts/held-3/release",
        ]
    );
    assert_eq!(asked[1].1["ismfReleaseOnly"], json!(true));
    assert_eq!(asked[2].1.get("ismfReleaseOnly"), None, "{asked:?}");
}

/// #2820: the new AMF goes on with the policy association, so it is not deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_association_the_new_amf_uses_stays() {
    let moved = crate::context::MovedAway {
        taken_over: vec![1, 2, 3],
        ..Default::default()
    };
    let (asked, left) = move_away(28_200_002, moved).await;
    assert!(!left, "the UE is gone");
    assert!(asked.is_empty(), "{asked:?}");
}

/// #2820: the UE comes back before the other AMF says anything. A registration it completes
/// here ends the transfer, so a late TRANSFERRED does not take the UE away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_came_back_is_not_dropped_by_a_late_status_update() {
    use nextgcore_sbi::message::SbiRequest;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_peers, port, calls) = peers(false).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    // After the SMF environment, as everywhere.
    let _serial = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
    let _pcf = PcfEnv::set(port);
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    let id = 28_200_003;
    let supi = format!("imsi-00101{id:010}");
    secured_registered_ue(&mut server, id, 63);
    server.ue_auth_state.with_mut(id, |state| {
        state.amf_ue.supi = Some(supi.clone());
        state.amf_ue.registration_type = MOBILITY.registration_type;
        state.amf_ue.requested_nssai = vec![SNssai { sst: 1, sd: None }];
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        state.amf_ue.nr_tai.tac = 1;
        state.amf_ue.handed_over_event_subscriptions = vec!["kept".to_string()];
        state.amf_ue.moving_away = Some(crate::context::MovingAway {
            sessions: vec![1],
            transfers: 1,
            ..Default::default()
        });
        state.amf_ue.smfs_to_correct = crate::context::AmfUe::psi_bit(1);
    });
    hold_session(&mut server, id, 1, "held-1", port);

    let _ = server.complete_registration(ASSOC, id, 63).await;
    server.settle_steps().await;
    server.process_smf_corrections();
    super::drive_sbi(&mut server).await;
    let ue = server.ue_auth_state.get(id).expect("registered here");
    assert_eq!(ue.amf_ue.moving_away, None);
    // #3301: the other AMF may have told the SMF that it serves the UE.
    let at_smf = bodies(&calls, "/modify");
    let last = at_smf.iter().rfind(|b| b.get("servingNfId").is_some());
    let last = last.expect("the SMF hears that the UE is here");
    assert_eq!(last["servingNfId"], json!(amf_instance_id()));
    assert_ne!(ue.amf_ue.smfs_to_correct, 0, "again when that AMF says so");
    assert!(ue.amf_ue.handed_over_event_subscriptions.is_empty());
    drop(ue);

    let path = format!("/namf-comm/v1/ue-contexts/{supi}/transfer-update");
    let update = SbiRequest::post(path)
        .with_json_body(&json!({ "transferStatus": "TRANSFERRED", "toReleaseSessionList": [1] }))
        .expect("json");
    let answer = crate::namf_server::namf_request_handler(update).await;
    let answer: Value =
        serde_json::from_str(answer.http.content.as_deref().unwrap_or_default()).expect("JSON");
    assert_eq!(answer, json!({ "regStatusTransferComplete": false }));
    server.process_network_deregs().await;
    super::drive_sbi(&mut server).await;
    assert!(server.ue_auth_state.contains(id), "the UE stays");
    assert!(holds_session(&server, id, 1), "with its session");
    assert!(bodies(&calls, "/release").is_empty());
    server.forget_ue(id);
    forget_amf_sessions(id);
}

/// This AMF, which gave the context of UE `id` to another one. Its three sessions are at one
/// SMF, as the SM contexts `refs`.
struct OldAmf {
    server: NgapServer,
    calls: Calls,
    id: u64,
    supi: String,
}

impl OldAmf {
    async fn new(id: u64, refs: [&str; 3], port: u16, calls: Calls) -> Self {
        crate::context::amf_context_init(64, 1024, 4096);
        let mut server = capturing_ngap_server().await;
        server.udm_override = Some(("127.0.0.1".to_string(), port));
        let supi = format!("imsi-00101{id:010}");
        secured_registered_ue(&mut server, id, 64);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.supi = Some(supi.clone());
            s.amf_ue.uecm_dereg_token = Some(format!("tok-{supi}"));
            s.amf_ue.current_guti = guti_from(&local_guami(), id as u32);
            s.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
            s.amf_ue.nr_tai.tac = 1;
        });
        for (psi, sm_ref) in (1..).zip(refs) {
            hold_session(&mut server, id, psi, sm_ref, port);
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            let mut held = ctx.sess_find_by_psi(id, psi).expect("held");
            held.dnn = Some("internet".to_string());
            ctx.sess_update(&held);
        }
        Self {
            server,
            calls,
            id,
            supi,
        }
    }

    async fn asked(&self, what: &str, body: Value) -> u16 {
        use nextgcore_sbi::message::SbiRequest;
        let request = SbiRequest::post(what).with_json_body(&body).expect("json");
        let answer = crate::namf_server::namf_request_handler(request).await;
        answer.status
    }

    async fn transfer(&self) {
        let path = format!("/namf-comm/v1/ue-contexts/{}/transfer", self.supi);
        let body = json!({ "reason": "MOBI_REG_UE_VALIDATED", "accessType": "3GPP_ACCESS" });
        assert_eq!(self.asked(&path, body).await, 200);
    }

    async fn status(&self, status: &str) {
        let path = format!("/namf-comm/v1/ue-contexts/{}/transfer-update", self.supi);
        let body = json!({ "transferStatus": status });
        assert_eq!(self.asked(&path, body).await, 200);
    }

    async fn udm_names_another_amf(&self) {
        let path = format!("/namf-callback/v1/{0}/dereg-notify/tok-{0}", self.supi);
        let reason = "UE_REGISTRATION_AREA_CHANGE";
        let body = json!({ "deregReason": reason, "accessType": "3GPP_ACCESS" });
        assert_eq!(self.asked(&path, body).await, 204);
    }

    /// Three SMFs have refused the first update. The next one waits for the NGAP task, which
    /// does nothing meanwhile.
    async fn refused_once(&self) {
        for _ in 0..500 {
            if self.told().len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(self.told().len(), 3);
    }

    /// Do what is queued, as `poll` does.
    async fn settle(&mut self) {
        self.server.process_smf_corrections();
        super::drive_sbi(&mut self.server).await;
    }

    /// The SM contexts whose SMF was told that this AMF serves the UE, sorted. Each time it is
    /// told all of it.
    fn told(&self) -> Vec<String> {
        let calls = self.calls.lock().expect("calls");
        let mut told = Vec::new();
        for (_, uri, body) in calls.iter() {
            let Some(path) = uri.strip_suffix("/modify") else {
                continue;
            };
            let amf_id = crate::sbi_path::amf_id_hex(&local_guami().amf_id);
            assert_eq!(body["servingNfId"], json!(amf_instance_id()), "{body}");
            assert_eq!(body["guami"]["amfId"], json!(amf_id), "{body}");
            let uri = body["smContextStatusUri"].as_str().expect("a status URI");
            assert!(uri.contains(&self.supi), "{uri}");
            told.push(path.rsplit('/').next().unwrap_or(path).to_string());
        }
        told.sort();
        told
    }

    fn forget(mut self) {
        self.server.forget_ue(self.id);
        forget_amf_sessions(self.id);
    }
}

/// #3301: the move of a UE failed, and the SMFs may have the other AMF as the serving one.
/// The AMF that keeps the UE tells the SMF of each session it gave away that it serves the
/// UE, again after a 503. A session that the SMF does not have ends here. Downlink data pages
/// the UE, which is CM-IDLE, afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smfs_hear_that_a_ue_did_not_move() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_peers, port, calls) = peers(false).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _paging = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let _guamis = super::serve_only_local_guami();
    let refs = ["held-1", "flaky-2", "lost-3"];
    let mut amf = OldAmf::new(33_010_011, refs, port, calls).await;
    let id = amf.id;
    amf.server.ue_auth_state.with_mut(id, |s| s.cm_idle = true);

    amf.settle().await;
    amf.transfer().await;
    amf.settle().await;
    assert!(amf.told().is_empty(), "the other AMF has it");
    amf.status("NOT_TRANSFERRED").await;
    amf.settle().await;
    assert_eq!(amf.told(), ["flaky-2", "flaky-2", "held-1", "lost-3"]);
    assert!(holds_session(&amf.server, id, 1) && holds_session(&amf.server, id, 2));
    assert!(!holds_session(&amf.server, id, 3), "ended");

    let modify = Some(("PDU_RES_MOD_REQ", Some(&MOD_TRANSFER[..])));
    let answer = n1n2_transfer(&amf.supi, 1, modify, Some(&MOD_CMD)).await;
    assert_eq!(answer.status, 202, "the UE is paged");
    let ctx = crate::context::amf_self();
    let paged = ctx.read().expect("ctx").paging_remove(id);
    assert!(paged.is_some());

    // The same said again, for no transfer.
    amf.status("NOT_TRANSFERRED").await;
    amf.settle().await;
    assert_eq!(amf.told().len(), 4, "nothing is due");
    amf.forget();
}

/// #3301: what happens before an update goes out wins: another move, and what the UDM says.
/// The sessions of a move that stopped the updates are due when it fails too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_moves_again_is_left_to_the_other_amf() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_peers, port, calls) = peers(false).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _serial = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
    let _guamis = super::serve_only_local_guami();
    let refs = ["flaky-1", "flaky-2", "flaky-3"];
    let mut amf = OldAmf::new(33_010_012, refs, port, calls).await;

    amf.transfer().await;
    amf.status("NOT_TRANSFERRED").await;
    amf.server.process_smf_corrections();
    amf.refused_once().await;
    {
        // The next AMF is not given this one: a session without a DNN is not transferred.
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().expect("ctx");
        let mut held = ctx.sess_find_by_psi(amf.id, 3).expect("held");
        held.dnn = None;
        ctx.sess_update(&held);
    }
    amf.transfer().await;
    super::drive_sbi(&mut amf.server).await;
    assert_eq!(amf.told().len(), 3, "it moves again");
    amf.status("NOT_TRANSFERRED").await;
    amf.settle().await;
    assert_eq!(amf.told().len(), 6);

    // The UDM names another AMF before the updates go out.
    amf.transfer().await;
    amf.status("NOT_TRANSFERRED").await;
    amf.udm_names_another_amf().await;
    amf.settle().await;
    assert_eq!(amf.told().len(), 6, "it is served elsewhere");
    let ctx = crate::context::amf_self();
    ctx.read().expect("ctx").network_dereg_drain();
    amf.forget();
}

/// #3301: the UE comes back from CM-IDLE on another NG connection, with another AMF UE NGAP
/// ID, while the SMFs are told. The updates go on for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_updates_follow_a_ue_to_its_next_connection() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_peers, port, calls) = peers(false).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _guamis = super::serve_only_local_guami();
    let refs = ["flaky-1", "flaky-2", "flaky-3"];
    let mut amf = OldAmf::new(33_010_015, refs, port, calls).await;
    amf.transfer().await;
    amf.status("NOT_TRANSFERRED").await;
    amf.server.process_smf_corrections();
    amf.refused_once().await;

    let (old, new) = (amf.id, 33_010_016);
    let state = amf.server.ue_auth_state.remove(old).expect("the UE");
    amf.server.ue_auth_state.insert(new, state);
    amf.server.rekey_ue_sessions(old, new);
    amf.id = new;
    amf.settle().await;
    assert_eq!(amf.told().len(), 6);
    amf.forget();
}

/// #3301: two AMFs were given the context. When one fails, the other goes on, and is not
/// disturbed. The UE stays here when nothing is heard of that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_of_two_moves_fails() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_peers, port, calls) = peers(false).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _serial = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
    let _guamis = super::serve_only_local_guami();
    let refs = ["held-1", "held-2", "held-3"];
    for (id, second) in [(33_010_013, true), (33_010_014, false)] {
        let mut amf = OldAmf::new(id, refs, port, Arc::clone(&calls)).await;
        calls.lock().expect("calls").clear();
        amf.transfer().await;
        amf.transfer().await;
        amf.status("NOT_TRANSFERRED").await;
        amf.settle().await;
        assert!(amf.told().is_empty(), "one is open");
        if second {
            amf.status("TRANSFERRED").await;
        }
        // The guard time is 400 ms in tests.
        tokio::time::sleep(Duration::from_millis(700)).await;
        amf.settle().await;
        assert_eq!(amf.told().len(), if second { 0 } else { 3 });
        let queued = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().expect("ctx");
            ctx.network_dereg_drain()
        };
        let moved = queued.iter().any(|q| q.moved.is_some());
        assert_eq!(moved, second, "{queued:?}");
        amf.forget();
    }
}
