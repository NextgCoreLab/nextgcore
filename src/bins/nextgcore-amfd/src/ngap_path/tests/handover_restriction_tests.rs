//! A handover to where the subscription does not allow the UE (#3521), from the HANDOVER
//! REQUIRED to what the source, the target, the SMF and the MME get.

use super::handler_tests::{hold_session, secured_registered_ue, ASSOC};
use super::*;
use crate::ngap_types::{
    Cause, CauseRadioNetwork, EpsTai, GlobalRanNodeId, HandoverRequired, HandoverType, NgEnbId,
    PduSessionResourceItemHoRqd, TaiListItem, TargetId,
};
use nextgcore_ngap_gen::generated as g;
use serde_json::{json, Value};

const PLMN: [u8; 3] = [0x00, 0xF1, 0x10];
const GNB: u64 = 0x3521_0001;
const GNB_ID: u32 = 0x3_5211;
const NG_ENB: u64 = 0x3521_0002;
const NG_ENB_ID: NgEnbId = NgEnbId::Macro(0x3521);
const RAN_UE: u32 = 35;

fn required(ue: u64, kind: HandoverType, target_id: TargetId) -> Vec<u8> {
    crate::gnb_pdus::handover_required(&HandoverRequired {
        amf_ue_ngap_id: ue,
        ran_ue_ngap_id: RAN_UE,
        handover_type: kind,
        cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverDesirableForRadioReason),
        target_id,
        pdu_session_list: vec![PduSessionResourceItemHoRqd {
            pdu_session_id: 1,
            transfer: vec![0],
        }],
        source_to_target_container: vec![0xAB; 4],
        direct_forwarding_path_availability: None,
    })
}

/// A handover in the 5GS to the gNB or the ng-eNB, in tracking area `tac`.
fn to(ue: u64, assoc: u64, tac: u32) -> Vec<u8> {
    let global_ran_node_id = if assoc == GNB {
        GlobalRanNodeId::GlobalGnbId {
            plmn_identity: PLMN,
            gnb_id: GNB_ID,
            gnb_id_len: 22,
        }
    } else {
        GlobalRanNodeId::GlobalNgEnbId {
            plmn_identity: PLMN,
            ng_enb_id: NG_ENB_ID,
        }
    };
    let [_, a, b, c] = tac.to_be_bytes();
    let selected_tai = TaiListItem {
        tai_plmn: PLMN,
        tai_tac: [a, b, c],
    };
    let target = TargetId::TargetRanNodeId {
        global_ran_node_id,
        selected_tai,
    };
    required(ue, HandoverType::Intra5gs, target)
}

fn to_eps(ue: u64) -> Vec<u8> {
    let target = TargetId::TargetGlobalNgEnbId {
        plmn_identity: PLMN,
        ng_enb_id: NG_ENB_ID,
        selected_eps_tai: EpsTai {
            plmn_identity: PLMN,
            tac: [0, 8],
        },
    };
    required(ue, HandoverType::FivegsToEps, target)
}

/// The cause of a HANDOVER PREPARATION FAILURE for `ue`.
fn failure(pdu: &[u8], ue: u64) -> Option<g::Cause> {
    let Ok(g::NGAP_PDU::UnsuccessfulOutcome(o)) = nextgcore_ngap_gen::decode(pdu) else {
        return None;
    };
    let g::UnsuccessfulOutcomeValue::Id_HandoverPreparation(failure) = o.value else {
        return None;
    };
    use g::HandoverPreparationFailureProtocolIEs_EntryValue as Ie;
    let mut cause = None;
    for ie in failure.protocol_i_es.0 {
        match ie.value {
            Ie::Id_AMF_UE_NGAP_ID(id) => assert_eq!(id.0, ue),
            Ie::Id_RAN_UE_NGAP_ID(id) => assert_eq!(id.0, RAN_UE),
            Ie::Id_Cause(c) => cause = Some(c),
            _ => {}
        }
    }
    cause
}

fn not_allowed() -> Option<g::Cause> {
    let cause = g::CauseRadioNetwork(g::CauseRadioNetwork::HO_TARGET_NOT_ALLOWED);
    Some(g::Cause::RadioNetwork(cause))
}

const HANDOVER_REQUEST: [u8; 2] = [0x00, 13];
const RELEASE_COMMAND: [u8; 2] = [0x00, 41];

fn set_am_data(server: &NgapServer, ue: u64, data: Value) {
    server
        .ue_auth_state
        .with_mut(ue, |s| s.amf_ue.am_data = Some(data));
}

/// What the AMF holds of the UE: that it is registered, where, and its sessions.
fn held(server: &NgapServer, ue: u64) -> String {
    let state = server.ue_auth_state.get(ue).expect("the UE");
    let ctx = crate::context::amf_self();
    let sessions = ctx.read().unwrap().sess_list_for_ue(ue);
    format!(
        "{} {} {} {:?} {:?} {sessions:?} {:?}",
        state.registered,
        state.association_id,
        state.ran_ue_ngap_id,
        state.amf_ue.nr_tai,
        state.amf_ue.dl_count,
        server.sm_context_refs.get(&(ue, 1)),
    )
}

/// A registered UE with PDU session 1.
fn a_ue(server: &mut NgapServer, ue: u64, smf_port: u16) {
    secured_registered_ue(server, ue, RAN_UE);
    server.ue_auth_state.with_mut(ue, |s| {
        s.amf_ue.id = ue;
        s.amf_ue.supi = Some(format!("imsi-00101{ue:010}"));
        s.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        s.amf_ue.nr_tai.tac = 1;
        s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
    });
    hold_session(server, ue, 1, &format!("ho-3521-{ue}"), smf_port);
}

async fn source_and_targets() -> NgapServer {
    let server = capturing_ngap_server().await;
    seed_gnb_session_with_id(&server, ASSOC, 0x3_5210).await;
    seed_gnb_session_with_id(&server, GNB, GNB_ID).await;
    seed_gnb_session_with_id(&server, NG_ENB, 0).await;
    let mut sessions = server.sessions.write().await;
    let gnb = &mut sessions.get_mut(&NG_ENB).expect("seeded").gnb;
    gnb.ng_enb_id = Some(NG_ENB_ID);
    gnb.rat_type = crate::context::RatType::Eutra;
    drop(sessions);
    server
}

async fn ask(server: &mut NgapServer, pdu: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let handled = server.handle_handover_required(ASSOC, pdu).await;
    handled.expect("handled");
    drive_sbi(server).await;
    take_sent_ngap(server)
}

fn forbidden(tac: &str) -> Value {
    json!({ "forbiddenAreas": [{ "tacs": [tac] }] })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_to_a_restricted_target_is_refused_3521() {
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, smf_port, seen) = handover_smf().await;
    let mut server = source_and_targets().await;
    let service = |kind: &str, tac: &str| {
        let areas = json!([{ "tacs": [tac] }]);
        json!({ "serviceAreaRestriction": { "restrictionType": kind, "areas": areas } })
    };
    let rats = |rats: &[&str]| json!({ "ratRestrictions": rats });
    let cases = [
        (forbidden("000008"), GNB, 8, false, true),
        (forbidden("0008"), NG_ENB, 8, false, true),
        (forbidden("000008"), GNB, 9, false, false),
        // The octets of the TAC are read in their order, all three.
        (forbidden("010008"), GNB, 0x01_0008, false, true),
        (forbidden("000008"), GNB, 0x01_0008, false, false),
        // The source's own tracking area is not the one that counts.
        (forbidden("000001"), GNB, 9, false, false),
        (rats(&["NR"]), GNB, 9, false, true),
        (rats(&["NR"]), NG_ENB, 9, false, false),
        (rats(&["EUTRA"]), NG_ENB, 9, false, true),
        (rats(&["EUTRA"]), GNB, 9, false, false),
        // The one for the primary RAT takes the place of the other.
        (
            json!({ "ratRestrictions": ["NR"], "primaryRatRestrictions": [] }),
            GNB,
            9,
            false,
            false,
        ),
        (rats(&["NR_REDCAP"]), GNB, 9, true, true),
        (rats(&["NR_REDCAP"]), GNB, 9, false, false),
        // Kinds of RAT that the Target ID does not tell.
        (rats(&["NR_LEO", "NR_U", "NBIOT"]), GNB, 9, false, false),
        (rats(&["NBIOT", "LTE-M"]), NG_ENB, 9, false, false),
        // These restrict services, and the EPS.
        (service("NOT_ALLOWED_AREAS", "000008"), GNB, 8, false, false),
        (service("ALLOWED_AREAS", "000001"), GNB, 8, false, false),
        (
            json!({ "coreNetworkTypeRestrictions": ["EPC", "5GC"] }),
            GNB,
            8,
            false,
            false,
        ),
        (json!({}), GNB, 8, false, false),
    ];
    for (ue, (data, target, tac, redcap, is_refused)) in (7_352_100u64..).zip(cases) {
        let what = format!("{data}, {target:x}, TAC {tac:x}, RedCap {redcap}");
        a_ue(&mut server, ue, smf_port);
        set_am_data(&server, ue, data.clone());
        server
            .ue_auth_state
            .with_mut(ue, |s| s.amf_ue.redcap_indication = redcap);
        let before = held(&server, ue);
        seen.lock().unwrap().clear();

        let answer = ask(&mut server, &to(ue, target, tac)).await;
        assert_eq!(answer.len(), 1, "{what}");
        let (assoc, pdu) = &answer[0];
        if !is_refused {
            assert_eq!(
                (*assoc, &pdu[..2]),
                (target, &HANDOVER_REQUEST[..]),
                "{what}"
            );
            continue;
        }
        assert_eq!((*assoc, failure(pdu, ue)), (ASSOC, not_allowed()), "{what}");
        assert_eq!(*seen.lock().unwrap(), [], "{what}: the SMF is not asked");
        assert_eq!(held(&server, ue), before, "{what}");

        // One to where it is allowed is prepared.
        set_am_data(&server, ue, forbidden("000008"));
        let answer = ask(&mut server, &to(ue, GNB, 9)).await;
        assert_eq!(answer.len(), 1, "{what}");
        assert_eq!(answer[0].0, GNB, "{what}");
        assert_eq!(answer[0].1[..2], HANDOVER_REQUEST, "{what}");
        assert_eq!(seen.lock().unwrap().len(), 1, "{what}");

        // The source gives that one up for one that is refused: nothing of it is left.
        let ack = handover_ack_pdu(ue, 53, &[(1, vec![0xA1])]);
        let handled = server.handle_handover_request_acknowledge(GNB, &ack).await;
        handled.expect("handled");
        drive_sbi(&mut server).await;
        take_sent_ngap(&mut server);
        let answer = ask(&mut server, &to(ue, GNB, 8)).await;
        let released = |(assoc, pdu): &(u64, Vec<u8>)| *assoc == GNB && pdu[..2] == RELEASE_COMMAND;
        assert!(answer.iter().any(released), "{what}");
        let refused = |(assoc, pdu): &(u64, Vec<u8>)| *assoc == ASSOC && failure(pdu, ue).is_some();
        assert!(answer.iter().any(refused), "{what}");
        let steps = ho_steps_in(&seen.lock().unwrap(), "CANCELLED");
        assert_eq!(steps.len(), 1, "{what}");
        assert_eq!(held(&server, ue), before, "{what}");
    }
}

/// How a UE gets emergency services.
#[derive(Debug, Clone, Copy)]
enum Emergency {
    /// Registered for them.
    Registered,
    /// The same, after a registration update.
    Updated,
    Unauthenticated,
    /// With a PDU session to the emergency DNN, registered normally.
    Session,
}

const EMERGENCIES: [Emergency; 4] = [
    Emergency::Registered,
    Emergency::Updated,
    Emergency::Unauthenticated,
    Emergency::Session,
];

fn set_emergency(server: &mut NgapServer, ue: u64, kind: Emergency) {
    use crate::gmm_build::registration_type::EMERGENCY;
    match kind {
        Emergency::Registered => {
            server
                .ue_auth_state
                .with_mut(ue, |s| s.amf_ue.registration_type = EMERGENCY);
        }
        Emergency::Updated => {
            server.emergency.handle_emergency_registration(ue, true);
        }
        Emergency::Unauthenticated => {
            server
                .ue_auth_state
                .with_mut(ue, |s| s.amf_ue.unauthenticated_emergency = true);
        }
        Emergency::Session => {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap();
            let mut session = ctx.sess_find_by_psi(ue, 1).expect("the session");
            session.dnn = Some(server.emergency.emergency_dnn().to_string());
            ctx.sess_update(&session);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_with_emergency_services_is_handed_over_3521() {
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, smf_port, _seen) = handover_smf().await;
    let mut server = source_and_targets().await;
    let all = json!({
        "forbiddenAreas": [{ "tacs": ["000008"] }],
        "ratRestrictions": ["NR", "EUTRA"],
    });
    for (ue, kind) in (7_352_150u64..).zip(EMERGENCIES) {
        a_ue(&mut server, ue, smf_port);
        set_am_data(&server, ue, all.clone());
        set_emergency(&mut server, ue, kind);
        let answer = ask(&mut server, &to(ue, GNB, 8)).await;
        assert_eq!(answer.len(), 1, "{kind:?}");
        assert_eq!(answer[0].0, GNB, "{kind:?}");
        assert_eq!(answer[0].1[..2], HANDOVER_REQUEST, "{kind:?}");
    }
}

/// An SMF with a PDN connection for each session.
pub(super) async fn retrieving_smf() -> (nextgcore_sbi::server::SbiServer, u16) {
    use base64::Engine as _;
    use nextgcore_sbi::message::{SbiRequest, SbiResponse};
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    #[rustfmt::skip]
    let pdn = [
        109, 0, 74, 0, // PDN Connection
        71, 0, 9, 0, 8, b'i', b'n', b't', b'e', b'r', b'n', b'e', b't', // APN
        74, 0, 4, 0, 10, 45, 0, 2, // IPv4 Address
        73, 0, 1, 0, 6, // Linked EPS Bearer ID
        87, 0, 9, 0, 0x87, 0, 0, 0x35, 0x21, 192, 0, 2, 7, // PGW-C F-TEID
        93, 0, 31, 0, // Bearer Context
        73, 0, 1, 0, 6, // EPS Bearer ID
        80, 0, 22, 0, 0x61, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(pdn.len(), 4 + 74);
    let pdn = base64::engine::general_purpose::STANDARD.encode(pdn);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let smf = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    smf.start(move |_: SbiRequest| {
        let body = json!({ "ueEpsPdnConnection": pdn });
        async move { SbiResponse::with_status(200).with_body(body.to_string(), "application/json") }
    })
    .await
    .expect("the SMF starts");
    (smf, addr.port())
}

/// Switches N26 off at the end of a test, also of a failed one.
struct N26On;

impl Drop for N26On {
    fn drop(&mut self) {
        crate::n26_path::set_for_test(false);
        crate::n26_path::clear_forward_relocation_state_for_test();
    }
}

/// With N26 up, so that nothing but the subscription refuses the handover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_to_the_eps_is_refused_where_it_is_restricted_3521() {
    const FORWARD_RELOCATION_REQUEST: u8 = 133;
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, smf_port) = retrieving_smf().await;
    let _env = SmfEnvGuard::acquire(smf_port).await;
    let mme = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peers = mme.local_addr().unwrap().to_string().parse().unwrap();
    let any = "127.0.0.1:0".parse().unwrap();
    let n26 = crate::n26_path::N26Server::open(any, 1, peers).await;
    crate::n26_path::install_for_test(n26.expect("N26"));
    crate::n26_path::set_for_test(true);
    let _on = N26On;
    let mut server = source_and_targets().await;

    let no_epc = json!({ "coreNetworkTypeRestrictions": ["EPC"] });
    let no_eutra = json!({ "ratRestrictions": ["EUTRA"] });
    let mut cases = vec![
        (no_epc.clone(), None, true),
        (no_eutra, None, true),
        (
            json!({ "coreNetworkTypeRestrictions": ["5GC"] }),
            None,
            false,
        ),
        (json!({ "ratRestrictions": ["NR"] }), None, false),
        // Of the 5GS, not of the EPS.
        (forbidden("0008"), None, false),
        (json!({}), None, false),
    ];
    cases.extend(EMERGENCIES.map(|kind| (no_epc.clone(), Some(kind), false)));

    for (ue, (data, emergency, is_refused)) in (7_352_180u64..).zip(cases) {
        let what = format!("{data}, {emergency:?}");
        a_ue(&mut server, ue, smf_port);
        server.ue_auth_state.with_mut(ue, |s| {
            s.amf_ue.assigned_ebis.push(crate::context::AssignedEbi {
                revocation: None,
                ebi: 6,
                pdu_session_id: 1,
                arp: crate::context::EbiArp {
                    priority_level: 8,
                    preempt_cap: "NOT_PREEMPT".into(),
                    preempt_vuln: "PREEMPTABLE".into(),
                },
            });
        });
        set_am_data(&server, ue, data);
        if let Some(kind) = emergency {
            set_emergency(&mut server, ue, kind);
        }
        if is_refused {
            let before = held(&server, ue);
            let answer = ask(&mut server, &to_eps(ue)).await;
            assert_eq!(answer.len(), 1, "{what}");
            let (assoc, pdu) = &answer[0];
            assert_eq!((*assoc, failure(pdu, ue)), (ASSOC, not_allowed()), "{what}");
            // The NAS COUNT of a handover to the EPS is not used up either.
            assert_eq!(held(&server, ue), before, "{what}");
            let mut octet = [0];
            let heard = mme.try_recv_from(&mut octet);
            assert!(heard.is_err(), "{what}: the MME is not asked");
            set_am_data(&server, ue, json!({}));
        }
        assert_eq!(ask(&mut server, &to_eps(ue)).await, [], "{what}");
        let mut request = [0; 2048];
        let heard = tokio::time::timeout(Duration::from_secs(5), mme.recv_from(&mut request));
        heard.await.expect("the MME is asked").expect("received");
        assert_eq!(request[1], FORWARD_RELOCATION_REQUEST, "{what}");
        let session = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap();
            ctx.sess_find_by_psi(ue, 1).expect("the session")
        };
        assert_eq!(session.eps_move, EpsMove::Offered, "{what}");
    }
}
