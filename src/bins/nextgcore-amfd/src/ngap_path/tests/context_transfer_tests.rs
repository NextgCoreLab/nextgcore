//! The PDU sessions of a UE that moves between AMFs, through the handlers: what the SMFs,
//! the PCF, the old AMF, the gNB and the UE are told on either side.

use super::handler_tests::{
    decode_ics, forget_amf_sessions, hold_session, holds_session, registration_accept_of,
    secured_registered_ue, transfer_for, SentIcs, ASSOC,
};
use super::integrity_failure_tests::PcfEnv;
use super::*;
use base64::Engine as _;
use serde_json::{json, Value};

type Calls = Arc<std::sync::Mutex<Vec<(String, String, Value)>>>;

/// A stand-in for every peer of the AMF. It records each request as method, path and body.
/// The SMF refuses any update of an SM context `refuse-*`, and does not answer one of
/// `silent-*`. With `no_udm`, the UDM refuses the registration.
async fn peers(no_udm: bool) -> (nextgcore_sbi::server::SbiServer, u16, Calls) {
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
                    if body["upCnxState"] == "ACTIVATING" {
                        return ok(json!({
                            "upCnxState": "ACTIVATING",
                            "n2SmInfoType": "PDU_RES_SETUP_REQ",
                            "n2SmInfo": base64::engine::general_purpose::STANDARD
                                .encode(transfer_for(sm_ref)),
                        }));
                    }
                    return SResp::no_content();
                }
                if uri.ends_with("/am-data") {
                    return ok(json!({ "nssai": {
                        "defaultSingleNssais": [{ "sst": 1 }],
                        "singleNssais": [{ "sst": 2 }],
                    }}));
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

/// The bodies of the calls whose path ends with `end`.
fn bodies(calls: &Calls, end: &str) -> Vec<Value> {
    let calls = calls.lock().expect("calls");
    calls
        .iter()
        .filter(|(_, uri, _)| uri.ends_with(end))
        .map(|(_, _, body)| body.clone())
        .collect()
}

/// A `PduSessionContext` of SM context `sm_ref` at the SMF on `port`.
fn session(port: u16, psi: u8, sm_ref: &str, sst: u8) -> Value {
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
}

const MOBILITY: Move = Move {
    registration_type: crate::gmm_build::registration_type::MOBILITY_UPDATING,
    ies: None,
    no_udm: false,
};

struct Moved {
    calls: Calls,
    ics: Option<SentIcs>,
    /// The sessions on its record.
    sessions: Vec<u8>,
    ebis: Vec<(u8, u8)>,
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
    let supi = format!("imsi-00101{id:010}");
    let old = PendingContextTransfer {
        peer_host: "127.0.0.1".to_string(),
        peer_port: port,
        presented: foreign_guti_1731(id as u32),
        supi: supi.clone(),
        ue_context: json!({ "supi": supi, "sessionContextList": sessions(port) }),
        to_release: Vec::new(),
    };
    server.ue_auth_state.with_mut(id, |state| {
        state.registered = false;
        state.registration_session_ies = how.ies;
        state.pending_context_transfer = Some(old);
        state.amf_ue.supi = Some(supi);
        state.amf_ue.registration_type = how.registration_type;
        state.amf_ue.requested_nssai = vec![SNssai { sst: 1, sd: None }];
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        state.amf_ue.nr_tai.tac = 1;
        state.amf_ue.ue_radio_capability_for_paging =
            super::ue_connection_tests::FOR_PAGING.to_vec();
    });

    let started = Instant::now();
    let _ = server.complete_registration(ASSOC, id, 61).await;
    server.settle_steps().await;
    let took = started.elapsed();
    super::drive_sbi(&mut server).await;
    // The status update runs on its own.
    for _ in 0..100 {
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
        took,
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
            session(port, 4, "keep-4", 1),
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
    let told = bodies(&moved.calls, "/keep-1/modify");
    assert_eq!(told.len(), 1, "{told:?}");
    let amf_id = crate::sbi_path::amf_id_hex(&super::local_guami().amf_id);
    assert_eq!(told[0]["servingNfId"], json!(amf_instance_id()));
    assert_eq!(told[0]["guami"]["amfId"], json!(amf_id));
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

/// UE `id` with PDU sessions 1 to 3 has moved to another AMF, which said `moved`. Returns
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
            other_amf_registered: None,
        });
    });
    hold_session(&mut server, id, 1, "held-1", port);

    let _ = server.complete_registration(ASSOC, id, 63).await;
    server.settle_steps().await;
    super::drive_sbi(&mut server).await;
    let ue = server.ue_auth_state.get(id).expect("registered here");
    assert_eq!(ue.amf_ue.moving_away, None);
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
