//! #3973: the DNN of a PDU session that a UE establishes, from its message to those that read
//! it: the other AMFs, the stored context, and what is different for emergency services.

use super::super::context_transfer::transferred_sessions;
use super::super::ue_context_store::{MemoryBackend, UeContextBackend};
use super::handler_tests::{
    create_body_recording_smf_2041, forget_amf_sessions, n1n2_transfer, sent_to,
    settle_establishments, ue_ready_for_sessions, ul_nas_transport_2041, uplink_nas_transport,
    Sent, ASSOC, MOD_CMD, MOD_TRANSFER,
};
use super::*;
use crate::namf_server::test_namf_request_handler as namf;
use nextgcore_sbi::SbiRequest;
use serde_json::{json, Value};

const INITIAL: u8 = 1;
const EMERGENCY: u8 = 3;

/// Send the UE's request for PDU session `psi`, its message number `count`, and apply what the
/// SMF answers.
async fn asks(
    server: &mut NgapServer,
    (ue, ran): (u64, u32),
    count: u8,
    psi: u8,
    (request_type, dnn): (u8, Option<&str>),
) {
    let request = [0x2E, psi, 0x01, 0xC1, 0xFF, 0xFF];
    let nas = ul_nas_transport_2041(&request, request_type, Some(1), dnn, count);
    server
        .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(ue, ran, &nas))
        .await
        .expect("handled");
    settle_establishments(server).await;
}

/// The recorded session `psi` of `ue`.
fn held(ue: u64, psi: u8) -> Option<crate::context::AmfSess> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.sess_find_by_psi(ue, psi)
}

fn dnn_of(ue: u64, psi: u8) -> Option<String> {
    held(ue, psi).expect("recorded").dnn
}

/// A registered UE whose subscription has the DNNs `dnns` for SST 1, the last one by default.
fn subscriber(server: &mut NgapServer, ue: u64, ran: u32, dnns: &[&str]) -> String {
    let supi = format!("imsi-00101{ue:010}");
    ue_ready_for_sessions(server, ue, ran);
    let infos: Vec<Value> = (dnns.iter().enumerate())
        .map(|(n, dnn)| json!({ "dnn": dnn, "defaultDnnIndicator": n + 1 == dnns.len() }))
        .collect();
    server.ue_auth_state.with_mut(ue, |s| {
        s.amf_ue.supi = Some(supi.clone());
        s.amf_ue.current_guti = guti_from(&local_guami(), ue as u32);
        s.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        s.amf_ue.nr_tai.tac = 1;
        s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
        let data = json!({ "subscribedSnssaiInfos": { "01": { "dnnInfos": infos } } });
        s.amf_ue.smf_select_data = Some(Box::new(data));
    });
    supi
}

/// TS 23.502 §4.3.2.2.1 step 3, TS 29.518 §5.2.2.2.1: the session has the DNN that the SMF was
/// asked for, whoever chose it, and the next one of its ID has its own. The AMF that the UE
/// moves to is told of it, and it is there after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_established_session_has_its_dnn_3973() {
    let (_smf, port, seen) = create_body_recording_smf_2041().await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let emergency_dnn = server.emergency.emergency_dnn().to_string();
    let (ue, ran) = (3_973_001u64, 39_731u32);
    let supi = subscriber(&mut server, ue, ran, &["ims", "web"]);
    for (count, (psi, asked, wanted)) in (0u8..).zip([
        (5, (INITIAL, Some("ims")), "ims"),
        (6, (INITIAL, None), "web"),
        (7, (EMERGENCY, Some("ims")), emergency_dnn.as_str()),
        // Another session of the same ID.
        (5, (INITIAL, Some("web")), "web"),
    ]) {
        asks(&mut server, (ue, ran), count, psi, asked).await;
        let create = seen.lock().expect("seen").pop().expect("a create");
        assert_eq!(create["dnn"], wanted, "PSI {psi}, {asked:?}");
        assert_eq!(dnn_of(ue, psi).as_deref(), Some(wanted), "PSI {psi}");
    }
    // #3980: the only DNN of the slice, without a flag.
    server.ue_auth_state.with_mut(ue, |s| {
        let infos = json!([{ "dnn": "ims" }]);
        let data = json!({ "subscribedSnssaiInfos": { "01": { "dnnInfos": infos } } });
        s.amf_ue.smf_select_data = Some(Box::new(data));
    });
    asks(&mut server, (ue, ran), 4, 9, (INITIAL, None)).await;
    let create = seen.lock().expect("seen").pop().expect("a create");
    assert_eq!(create["dnn"], "ims");
    // Neither the UE nor the AMF has one: the SMF decides, and the AMF does not know it.
    server
        .ue_auth_state
        .with_mut(ue, |s| s.amf_ue.smf_select_data = None);
    asks(&mut server, (ue, ran), 5, 8, (INITIAL, None)).await;
    let create = seen.lock().expect("seen").pop().expect("a create");
    assert_eq!((create.get("dnn"), dnn_of(ue, 8)), (None, None));

    {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let found = ctx.sess_find_by_dnn(ue, &emergency_dnn);
        assert_eq!(found.map(|s| s.psi), Some(7));
    }
    let of_session = |dnn: &str| Some(dnn.to_string());
    let wanted = [
        (5, of_session("web")),
        (6, of_session("web")),
        (7, of_session(&emergency_dnn)),
        (9, of_session("ims")),
    ];

    let path = format!("/namf-comm/v1/ue-contexts/{supi}/transfer");
    let body = json!({ "reason": "MOBI_REG_UE_VALIDATED", "accessType": "3GPP_ACCESS" });
    let answer = namf(SbiRequest::post(path).with_json_body(&body).expect("json")).await;
    assert_eq!(answer.status, 200);
    let answer: Value =
        serde_json::from_str(answer.http.content.as_deref().unwrap_or_default()).expect("JSON");
    // As the new AMF reads it.
    let (sessions, unusable) = transferred_sessions(&answer["ueContext"]);
    let mut told: Vec<_> = sessions.into_iter().map(|s| (s.psi, s.dnn)).collect();
    told.sort();
    assert_eq!((&told[..], unusable), (&wanted[..], vec![]), "{answer}");

    let backend = Arc::new(MemoryBackend::default());
    server.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    server.flush_ue_contexts(Duration::from_secs(2)).await;
    server.forget_ue(ue);
    forget_amf_sessions(ue);
    let record = backend.get(&supi).expect("stored");
    let mut after = capturing_ngap_server().await;
    let id = after.install_restored(&record).expect("restored");
    for (psi, dnn) in wanted {
        assert_eq!(dnn_of(id, psi), dnn, "PSI {psi} after the restart");
    }
    assert_eq!(dnn_of(id, 8), None);
    after.forget_ue(id);
    forget_amf_sessions(id);
}

/// The emergency session of an ordinary UE is known as one to all that treat it differently:
/// the restrictions of its area (TS 23.501 §5.16.4.3), the priority of its requests, the
/// revocation of EBIs, and the requests of its SMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_established_emergency_session_is_known_as_one_3973() {
    let _downlinks = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let (_smf, port, _seen) = create_body_recording_smf_2041().await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (3_973_011u64, 39_732u32);
    let supi = subscriber(&mut server, ue, ran, &["ims"]);
    asks(&mut server, (ue, ran), 0, 5, (INITIAL, None)).await;
    asks(&mut server, (ue, ran), 1, 6, (EMERGENCY, None)).await;

    let nowhere = json!({ "restrictionType": "ALLOWED_AREAS", "areas": [] });
    server.ue_auth_state.with_mut(ue, |s| {
        s.amf_ue.am_data = Some(json!({ "serviceAreaRestriction": nowhere }));
    });
    // As established, and as another AMF may write it.
    for written in [None, Some("SOS"), Some("sos.mnc001.mcc001.gprs")] {
        if let Some(dnn) = written {
            let mut session = held(ue, 6).expect("held");
            session.dnn = Some(dnn.to_string());
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            assert!(ctx.sess_update(&session));
        }
        let bitmaps = server.held_and_emergency_sessions(ue);
        assert_eq!(bitmaps, (1 << 5 | 1 << 6, 1 << 6), "{written:?}");
        let priority = |psi| server.sbi_offload.priority_for((ue, psi));
        let of_emergency = Some(crate::sbi_path::emergency_message_priority());
        let priorities = (priority(5), priority(6));
        assert_eq!(priorities, (None, of_emergency), "{written:?}");
        let may_lose = |psi| crate::ebi_revocation::may_lose_ebis(&held(ue, psi).expect("held"));
        assert_eq!((may_lose(5), may_lose(6)), (true, false), "{written:?}");
        for (psi, is_refused) in [(5, true), (6, false)] {
            let n2 = Some(("PDU_RES_MOD_REQ", Some(&MOD_TRANSFER[..])));
            let answer = n1n2_transfer(&supi, psi, n2, Some(&MOD_CMD)).await;
            assert_eq!(answer.status == 403, is_refused, "PSI {psi}, {written:?}");
        }
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.connected_downlink_drain();
    }
    server.forget_ue(ue);
    forget_amf_sessions(ue);
}

/// The emergency DNN is for emergency requests alone. Another request for it goes back to the
/// UE with 5GMM #91, however the UE writes the DNN and whatever is subscribed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_ordinary_session_is_not_on_the_emergency_dnn_3973() {
    let (_smf, port, seen) = create_body_recording_smf_2041().await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (3_973_021u64, 39_733u32);
    for (subscribed, dnn) in [
        (Some("*"), Some("sos")),
        (Some("*"), Some("SOS")),
        (Some("*"), Some("sos.mnc001.mcc001.gprs")),
        (Some("sos"), Some("sos")),
        (Some("sos"), None),
        (None, Some("sos")),
    ] {
        let what = format!("{subscribed:?}, {dnn:?}");
        subscriber(&mut server, ue, ran, subscribed.as_slice());
        if subscribed.is_none() {
            server
                .ue_auth_state
                .with_mut(ue, |s| s.amf_ue.smf_select_data = None);
        }
        asks(&mut server, (ue, ran), 0, 5, (INITIAL, dnn)).await;
        assert!(seen.lock().expect("seen").is_empty(), "{what}: no create");
        assert!(held(ue, 5).is_none(), "{what}");
        let sent = sent_to(&mut server, ue);
        let [Sent::DownlinkNas { nas_pdu, .. }] = &sent[..] else {
            panic!("{what}: {sent:02x?}");
        };
        // The 5GMM cause IE.
        assert!(nas_pdu.ends_with(&[0x58, 91]), "{what}: {nas_pdu:02x?}");
        server.forget_ue(ue);
    }
}
