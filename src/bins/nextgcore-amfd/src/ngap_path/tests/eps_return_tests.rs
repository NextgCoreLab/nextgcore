//! A UE that is back from the EPS has one record (#3753).

use super::authenticated_supi_tests::{protected, registered, At};
use super::connection_end_tests::{ended, peers, rig, uplink, ASSOC as ASSOC_OF_RIG};
use super::handler_tests::*;
use super::integrity_failure_tests::seed_secured_ue;
use super::new_guti_tests::update;
use super::*;
use crate::gmm_build::registration_type::{INITIAL, MOBILITY_UPDATING, PERIODIC_UPDATING};
use crate::n26_moved::EpsStay;
use nextgcore_sbi::message::SbiRequest;

type Calls = Arc<std::sync::Mutex<Vec<SmfCall>>>;

const GNB_ID: u32 = 0x3753;
const KAMF: [u8; 32] = [0x37; 32];

/// The references of the SM contexts that the SMF was asked to release.
fn released(calls: &Calls) -> Vec<String> {
    let calls = calls.lock().unwrap();
    let refs = calls.iter().filter_map(|(uri, _)| {
        let uri = uri.strip_suffix("/release")?;
        Some(uri.rsplit('/').next()?.to_string())
    });
    refs.collect()
}

fn sessions_of(id: u64) -> Vec<(u8, String)> {
    let ctx = crate::context::amf_self();
    let sessions = ctx.read().unwrap().sess_list_for_ue(id);
    let named = sessions
        .iter()
        .filter_map(|s| Some((s.psi, s.sm_context_ref.clone()?)));
    let mut named: Vec<_> = named.collect();
    named.sort();
    named
}

fn named(sessions: &[(u8, &str)]) -> Vec<(u8, String)> {
    let named = sessions.iter().map(|(psi, r)| (*psi, r.to_string()));
    named.collect()
}

/// The record that other NFs get for the subscriber.
fn found(supi: &str) -> Option<(u64, bool)> {
    let ctx = crate::context::amf_self();
    let found = ctx.read().unwrap().ue_store().find_by_supi(supi);
    found.map(|(id, s)| (id, s.is_cm_idle()))
}

/// The UE that moved to the EPS: the MME has its sessions 1 and 2, was offered 4 and did not say
/// that it has it, and was not given 3.
fn in_the_eps(server: &mut NgapServer, id: u64, supi: &str, smf: u16) {
    let mut ue = idle_ue_for_update(id, 0x3753_0001);
    ue.amf_ue.supi = Some(supi.to_string());
    ue.amf_ue.uecm_dereg_token = Some("udm-token".to_string());
    ue.amf_ue.sm_context_status_key = Some("key-before".to_string());
    ue.amf_ue.am_data = Some(serde_json::json!({ "gpsis": ["msisdn-3753"] }));
    ue.sdm_subscription_id = Some("sdm".to_string());
    ue.sdm_subscription_udm = Some(("127.0.0.1".to_string(), smf));
    ue.policy_association_id = Some("am".to_string());
    ue.ue_policy_association_id = Some("ue".to_string());
    server.ue_auth_state.insert(id, ue);
    for (psi, sm_ref) in [(1, "back"), (2, "stays"), (3, "left"), (4, "late")] {
        hold_session(server, id, psi, sm_ref, smf);
    }
    crate::n26_moved::offer(id, &[1, 2]);
    crate::n26_moved::has_moved(id, None);
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap();
    ctx.sess_for_ue_with_mut(id, |s| {
        if s.psi == 4 {
            s.eps_move = EpsMove::Offered;
        }
    });
}

async fn add_gnb(server: &mut NgapServer) {
    let mut gnb = GnbSession::new(ASSOC, ASSOC, "127.0.0.1:38412".parse().unwrap());
    gnb.gnb.gnb_id = GNB_ID;
    gnb.gnb.gnb_id_len = 22;
    gnb.gnb.gnb_id_presence = true;
    gnb.gnb.state.ng_setup_success = true;
    gnb.gnb.plmn_id = PlmnId::new("999", "70");
    server.sessions.write().await.insert(ASSOC, gnb);
}

/// The EPS NAS algorithms that the UE uses in the EPS.
const OF_THE_MME: crate::context::EpsNasAlgorithms = crate::context::EpsNasAlgorithms {
    ciphering: 1,
    integrity: 1,
};

/// The handover back, prepared at the SMF with the sessions 1 and 4.
fn preparation(
    n26: &Arc<crate::n26_path::N26Server>,
    mme: std::net::SocketAddr,
    supi: &str,
    smf: u16,
) -> crate::n26_path::EpsToFivegsPreparation {
    let session = |psi: u8, sm_ref: &str| crate::n26_path::EpsHoSession {
        smf: crate::sbi_path::DialledSmf::at(("127.0.0.1".to_string(), smf)),
        linked_ebi: 4 + psi,
        dnn: "internet".to_string(),
        apn_ambr_kbps: Some((1000, 1000)),
        created: crate::sbi_path::EpsHandoverCreated {
            sm_context_ref: sm_ref.to_string(),
            pdu_session_id: psi,
            s_nssai: Some((1, None)),
            n2_sm_info: vec![0xDE, 0xAD],
            allocated_ebis: vec![4 + psi],
            smf_authority: Some(format!("127.0.0.1:{smf}")),
            ..Default::default()
        },
        status_nonce: format!("nonce-{psi}"),
    };
    crate::n26_path::EpsToFivegsPreparation {
        server: Arc::clone(n26),
        seq: 3753,
        mme_peer: mme,
        mme_teid: 0x3753,
        supi: supi.to_string(),
        pei: Some("imeisv-3753".to_string()),
        security: crate::n26_eps_to_5gs::EpsSecurityContext {
            ksi_asme: 3,
            used_nas_integrity_algorithm: 2,
            used_nas_cipher: 0,
            nas_downlink_count: 0,
            nas_uplink_count: 0,
            kasme: [1; 32],
            nh: Some([2; 32]),
            ncc: 1,
            subscribed_ue_ambr_kbps: Some((1000, 1000)),
            used_ue_ambr_kbps: None,
            ue_network_capability: vec![0xF0, 0x70],
            mei: Vec::new(),
        },
        mapped: crate::n26_eps_to_5gs::MappedSecurity {
            kamf: KAMF,
            knas_int: [3; 16],
            knas_enc: [4; 16],
            ngksi: 3,
            nia: 2,
            nea: 0,
            ue_5g_caps: (0xF0, 0x70),
            ue_eps_caps: (0xF0, 0x70),
            eps_algorithms: OF_THE_MME,
            nas_container: Default::default(),
            temporary_kgnb: [5; 32],
            stored_nh: [6; 32],
            dl_count: 1,
        },
        target: crate::n26_eps_to_5gs::TargetGnb {
            plmn_bcd: PlmnId::new("999", "70").to_nas_octets(),
            gnb_id_len: 22,
            gnb_id: GNB_ID,
            tac: 1,
        },
        source_to_target_container: vec![1, 2, 3],
        sessions: vec![session(1, "back"), session(4, "late")],
        status_key: "key-after".to_string(),
    }
}

async fn notify_of_udm(supi: &str, reason: &str) -> u16 {
    let body = serde_json::json!({ "deregReason": reason, "accessType": "3GPP_ACCESS" });
    let request = SbiRequest::post(format!("/namf-callback/v1/{supi}/dereg-notify/udm-token"));
    let request = request.with_json_body(&body).expect("json");
    crate::namf_server::namf_request_handler(request)
        .await
        .status
}

/// Until the UE is at the target gNB the record of before is the UE's. Then the UE has that one on
/// its new connection, with all that other NFs know of it, and a release goes out for the session
/// that is neither here nor in the EPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_back_leaves_one_record_3753() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = crate::test_support::SMF_ENV_LOCK.lock().await;
    let _queue = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    crate::test_support::init_context();
    let _guami = ServeFixtureGuami::install();
    let (_smf, smf, calls) = activating_smf().await;
    let mut server = capturing_ngap_server().await;
    add_gnb(&mut server).await;
    let n26 = crate::n26_path::N26Server::open(
        "127.0.0.1:0".parse().unwrap(),
        1,
        "127.0.0.1".parse().unwrap(),
    )
    .await;
    let n26 = n26.expect("N26");
    let mme = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mme = mme.local_addr().unwrap();
    let all = named(&[(1, "back"), (2, "stays"), (3, "left"), (4, "late")]);

    // The record of before with a lower and with a higher ID, and none.
    for (old, supi) in [
        (Some(1), "imsi-999700000375301"),
        (Some(3_753_000_001), "imsi-999700000375302"),
        (None, "imsi-999700000375303"),
    ] {
        if let Some(old) = old {
            in_the_eps(&mut server, old, supi, smf);
        }
        let before = old.map(|old| (old, true));
        let is_untouched = || {
            assert_eq!(found(supi), before);
            assert_eq!(released(&calls), Vec::<String>::new());
            if let Some(old) = old {
                assert_eq!(sessions_of(old), all);
            }
        };

        // A handover that is cancelled leaves the record as it is.
        let prep = preparation(&n26, mme, supi, smf);
        let prepared = server.prepare_eps_to_5gs_handover_request(prep).await;
        let (id, ..) = prepared.expect("prepared");
        is_untouched();
        let cancel = crate::n26_path::EpsToFivegsCancel {
            server: Arc::clone(&n26),
            seq: 1,
            mme_peer: mme,
            supi: Some(supi.to_string()),
            amf_teid: 0,
        };
        server.cancel_eps_to_5gs_handover(cancel).await;
        server.sbi_offload.settle().await;
        assert!(!server.ue_auth_state.contains(id));
        is_untouched();

        let prep = preparation(&n26, mme, supi, smf);
        let prepared = server.prepare_eps_to_5gs_handover_request(prep).await;
        let (id, ..) = prepared.expect("prepared");
        server.ue_auth_state.with_mut(id, |s| s.ran_ue_ngap_id = 77);
        is_untouched();
        let plmn = PlmnId::new("999", "70").to_ran_octets();
        let notify = crate::gnb_pdus::handover_notify(&crate::ngap_types::HandoverNotify {
            amf_ue_ngap_id: id,
            ran_ue_ngap_id: 77,
            user_location_info: crate::ngap_types::UserLocationInformation::Nr {
                nr_cgi_plmn: plmn,
                nr_cell_identity: 0x375301,
                tai_plmn: plmn,
                tai_tac: [0, 0, 1],
                nid: None,
            },
        });
        let completion = server.handle_handover_notify(ASSOC, &notify).await;
        assert_eq!(completion.unwrap().sessions_relayed, 2);
        server.sbi_offload.settle().await;

        assert_eq!(found(supi), Some((id, false)));
        assert_eq!(server.ue_auth_state.find_all_by_supi(supi).len(), 1);
        assert_eq!(sessions_of(id), named(&[(1, "back"), (4, "late")]));
        {
            let ctx = crate::context::amf_self();
            let sessions = ctx.read().unwrap().sess_list_for_ue(id);
            let on_its_dnn = |s: &crate::context::AmfSess| s.dnn.as_deref() == Some("internet");
            assert!(sessions.iter().all(on_its_dnn), "#3973: {sessions:?}");
        }
        let ue = server.ue_auth_state.get(id).expect("the UE");
        assert!(ue.registered && !ue.is_provisional());
        assert_eq!((ue.association_id, ue.ran_ue_ngap_id), (ASSOC, 77));
        // What came with the handover.
        assert_eq!((ue.amf_ue.id, ue.amf_ue.kamf), (id, KAMF));
        let key = ue.amf_ue.sm_context_status_key.as_deref();
        assert_eq!(key, Some("key-after"));
        let ebis = ue.amf_ue.assigned_ebis.iter();
        let ebis: Vec<_> = ebis.map(|e| (e.ebi, e.pdu_session_id)).collect();
        assert_eq!(ebis, [(5, 1), (8, 4)]);
        assert_eq!(ue.amf_ue.pei.as_deref(), Some("imeisv-3753"));
        assert_eq!(ue.amf_ue.eps_nas_algorithms, Some(OF_THE_MME));
        // What was there.
        let kept = [
            ue.amf_ue.uecm_dereg_token.as_deref(),
            ue.sdm_subscription_id.as_deref(),
            ue.policy_association_id.as_deref(),
            ue.ue_policy_association_id.as_deref(),
        ];
        assert!(server.udm_purges.is_empty(), "it is registered here");
        let Some(old) = old else {
            assert_eq!(kept, [None; 4]);
            assert_eq!(released(&calls), Vec::<String>::new());
            server.forget_ue(id);
            continue;
        };
        assert_eq!(
            kept,
            [Some("udm-token"), Some("sdm"), Some("am"), Some("ue")]
        );
        assert!(ue.amf_ue.am_data.is_some());
        assert_eq!(ue.amf_ue.current_guti.tmsi, 0x3753_0001);
        assert!(sessions_of(old).is_empty());
        assert_eq!(released(&calls), ["left"]);

        // The UDM says late that the UE went to the EPS.
        assert_eq!(notify_of_udm(supi, "5GS_TO_EPS_MOBILITY").await, 204);
        server.process_network_deregs().await;
        let ue = server.ue_auth_state.get(id).expect("still served");
        assert_eq!(ue.amf_ue.uecm_dereg_token, None);
        assert_eq!(ue.sdm_subscription_id, None);
        assert!(!ue.amf_ue.served_elsewhere, "no other AMF has it");
        super::off_task_smf_tests::until_called(&calls, "/sdm-subscriptions/sdm").await;
        assert_eq!(sessions_of(id).len(), 2);
        calls.lock().unwrap().clear();
        server.forget_ue(id);
    }
}

/// A UE that comes back in idle mode names itself with its SUCI. Its earlier record is the one that
/// is found while it authenticates, and the UE's when it has shown who it is: an update goes on
/// with the registration of before, and an initial registration does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_after_the_eps_goes_on_with_the_record_3753() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    crate::test_support::init_context();
    let (_smf, smf, calls) = activating_smf().await;
    let mut server = capturing_ngap_server().await;
    let supi = "imsi-999700000375311";
    for (old, new, kind) in [
        (3_753_101, 3_753_102, MOBILITY_UPDATING),
        (3_753_104, 3_753_103, MOBILITY_UPDATING),
        (3_753_105, 3_753_106, INITIAL),
    ] {
        in_the_eps(&mut server, old, supi, smf);
        let mut ue = UeNasContext::new(new, 9, ASSOC, false);
        ue.amf_ue.supi = Some(supi.to_string());
        ue.amf_ue.registration_type = kind;
        ue.amf_ue.kamf = KAMF;
        server.ue_auth_state.insert(new, ue);
        assert_eq!(found(supi), Some((old, true)), "{kind}: it authenticates");
        let secured = server.commit_provisional_context(ASSOC, new, 9, false);
        assert!(secured.await.expect("goes on"));
        server.sbi_offload.settle().await;
        assert_eq!(released(&calls), Vec::<String>::new());
        let ue = server.ue_auth_state.get(new).expect("the UE");
        let is_update = kind == MOBILITY_UPDATING;
        assert_eq!(ue.registered, is_update);
        assert_eq!(server.ue_auth_state.contains(old), !is_update);
        assert_eq!(ue.amf_ue.kamf, KAMF);
        assert_eq!(ue.sdm_subscription_id.is_some(), is_update);
        let stay = [EpsStay::No, EpsStay::Back][usize::from(is_update)];
        assert_eq!(ue.amf_ue.eps_stay, stay, "{kind}");
        let its = if is_update { new } else { old };
        assert_eq!(sessions_of(its).len(), 4);
        assert_eq!(found(supi).expect("found").0, its);
        for id in [old, new] {
            server.forget_ue(id);
        }
    }
}

/// The UE is in the EPS, or came back at another AMF: the record ends here, without a message to
/// the UE or the UDM, and without a release of the sessions that moved. When the UDM names the EPS
/// that is each one that the MME was given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udm_ends_the_record_3753() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = crate::test_support::SMF_ENV_LOCK.lock().await;
    let _queue = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    crate::test_support::init_context();
    let (_smf, smf, calls) = activating_smf().await;
    let mut server = capturing_ngap_server().await;
    let supi = "imsi-999700000375321";
    let not_there: &[&str] = &["left"];
    let not_known: &[&str] = &["late", "left"];
    for (id, (reason, releases)) in (3_753_201..).zip([
        ("5GS_TO_EPS_MOBILITY", not_there),
        ("5GS_TO_EPS_MOBILITY_UE_INITIAL_REGISTRATION", not_there),
        ("UE_REGISTRATION_AREA_CHANGE", not_known),
        ("UE_INITIAL_REGISTRATION", not_known),
    ]) {
        in_the_eps(&mut server, id, supi, smf);
        assert_eq!(notify_of_udm(supi, reason).await, 204);
        server.process_network_deregs().await;
        server.sbi_offload.settle().await;
        assert_eq!(found(supi), None, "{reason}");
        assert!(sessions_of(id).is_empty(), "{reason}");
        let mut ended = released(&calls);
        ended.sort();
        assert_eq!(ended, releases, "{reason}");
        assert!(take_sent_ngap(&mut server).is_empty(), "{reason}");
        assert!(server.udm_purges.is_empty(), "{reason}");
        calls.lock().unwrap().clear();
    }
}

/// A change of the location is one from where the UE was before it went to the EPS, not from the
/// target cell, which it was prepared for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_location_of_before_is_the_baseline_3753() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    crate::test_support::init_context();
    let mut server = capturing_ngap_server().await;
    let (old, new, supi) = (3_753_301, 3_753_302, "imsi-999700000375331");
    in_the_eps(&mut server, old, supi, 1);
    server
        .ue_auth_state
        .with_mut(old, |s| s.amf_ue.nr_tai.tac = 7);
    let mut ue = UeNasContext::new(new, 9, ASSOC, false);
    ue.amf_ue.supi = Some(supi.to_string());
    ue.amf_ue.nr_tai.tac = 8;
    ue.expected_from_eps = true;
    server.ue_auth_state.insert(new, ue);
    server.arrive_from_eps(new).await;
    let ue = server.ue_auth_state.get(new).expect("the UE");
    let baseline = ue.location_evaluated.as_ref().map(|(tai, ..)| tai.tac);
    assert_eq!((baseline, ue.amf_ue.nr_tai.tac), (Some(7), 8));
    server.forget_ue(new);
}

/// The UDM has the MME as the serving node of a UE that was in the EPS. So an update is not
/// accepted at once, as it is for any other UE, and all of the registration is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_after_the_eps_is_a_whole_registration_3753() {
    let mut rig = rig().await;
    let kinds = [MOBILITY_UPDATING, PERIODIC_UPDATING];
    let stays = [EpsStay::No, EpsStay::There, EpsStay::Back];
    let cases = kinds.into_iter().flat_map(|k| stays.map(|s| (k, s)));
    for (n, (kind, stay)) in (3753u32..).zip(cases) {
        let x = registered(&mut rig, n, At::Connected, &[], 1);
        let of = |s: &mut UeNasContext| s.amf_ue.eps_stay = stay;
        rig.server.ue_auth_state.with_mut(x.id, of);
        let request = protected(&x, &update(kind, x.tmsi), 5);
        uplink(&mut rig.server, x.id, x.ran, &request).await;
        let ue = rig.server.ue_auth_state.get(x.id).expect("the UE");
        let is_at_once = stay == EpsStay::No;
        assert_eq!(ue.registration_accept_sent, is_at_once, "{kind} {stay:?}");
        assert!(ue.registered, "{kind} {stay:?}");
        rig.server.forget_ue(x.id);
        rig.sent();
    }
}

/// The registration of a UE that is back gives it a new registration and a new subscription at the
/// UDM. When the UDM takes no subscription, the one of before is not the UE's any more: the UDM may
/// have ended it. For a UE that was not in the EPS it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_old_subscription_ends_with_the_eps_3753() {
    let mut rig = rig().await;
    for (id, stay) in (37_530_001..).zip([EpsStay::No, EpsStay::There, EpsStay::Back]) {
        let (_nf, port, seen) = peers(&mut rig, "sdm").await;
        seed_secured_ue(&mut rig.server, id, 7, id as u32, 53, false, true);
        rig.server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.eps_stay = stay;
            s.amf_ue.uecm_dereg_token = Some("before".to_string());
            s.sdm_subscription_id = Some("before".to_string());
            s.sdm_subscription_udm = Some(("127.0.0.1".to_string(), port));
        });
        let completed = rig.server.complete_registration(ASSOC_OF_RIG, id, 7).await;
        completed.expect("handled");
        rig.server.settle_steps().await;
        let was_there = stay != EpsStay::No;
        let gone = ended(&seen, usize::from(was_there)).await;
        let gone = gone.iter().filter(|r| r.ends_with("/before")).count();
        assert_eq!(gone, usize::from(was_there), "{stay:?}");
        let ue = rig.server.ue_auth_state.get(id).expect("the UE");
        assert!(ue.registration_accept_sent, "{stay:?}");
        assert_eq!(ue.amf_ue.eps_stay, EpsStay::No);
        assert_ne!(ue.amf_ue.uecm_dereg_token.as_deref(), Some("before"));
        assert!(ue.amf_ue.uecm_dereg_token.is_some(), "{stay:?}");
        assert_eq!(ue.sdm_subscription_id.is_some(), !was_there, "{stay:?}");
        rig.server.forget_ue(id);
        rig.sent();
    }
}
