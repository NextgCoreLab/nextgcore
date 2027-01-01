//! Sessions restored from the state file (#3261).

use super::*;

/// SM Context Retrieve answers for a session from the state file, with the QCI of its 5QI,
/// and an N2 handover of it is prepared.
#[tokio::test]
async fn a_restored_session_is_retrieved_3261() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    smf_context_init(64, 256, 512);
    const REF: &str = "93261-ab";
    let mut b = context::PolicyBinding::snapshot_default();
    b.supi = "imsi-001010000093261".into();
    b.psi = 6;
    b.pdu_session_type = 1;
    b.ue_ip = [10, 45, 32, 61];
    b.dnn = "internet".into();
    b.sst = 1;
    b.five_qi = 7;
    b.mapped_eps_bearer_id = Some(5);
    let doc = serde_json::json!({
        "version": 2,
        "pfcpSessions": { REF: 0x3261u64 },
        "policyBindings": { REF: b },
        "upfUlEndpoints": { REF: { "teid": 0x3261, "addr": "10.0.0.8" } },
        "farPeers": { REF: { "2": { "ip": "10.0.0.7", "access": true, "forwarding": true } } },
    });
    let path = std::env::temp_dir().join(format!("smf-3261-{}.json", std::process::id()));
    std::fs::write(&path, doc.to_string()).unwrap();
    {
        let handle = smf_self();
        let mut ctx = handle.write().unwrap();
        ctx.set_state_file(path.clone()).unwrap();
        ctx.clear_state_file_for_test();
    }
    let _ = std::fs::remove_file(&path);

    let resp = retrieve_sm_context(REF, &Default::default(), super::eps_transfer::PGW_C);
    let handover = handover_preparing_response(REF, None, None);
    let restored = || {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        ctx.sess_find_by_sm_context_ref(REF)
            .map(|s| s.up_cnx_restored)
    };
    let before = restored();
    mark_up_cnx_state(REF, context::UpCnxState::Activated);
    let after = restored();
    take_sm_context(REF);
    let gone = retrieve_sm_context(REF, &Default::default(), super::eps_transfer::PGW_C);

    assert_eq!((resp.status, handover.status), (200, 200));
    let body: serde_json::Value =
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    assert_eq!(body["pduSessionId"], 6);
    assert_eq!(body["dnn"], "internet");
    assert_eq!(body["upCnxState"], "ACTIVATED");
    let pdn = eps_iwk::parse_eps_pdn_connection(&super::eps_transfer::container(&resp)).unwrap();
    assert_eq!(pdn.ue_ipv4, Some([10, 45, 32, 61]));
    assert_eq!((pdn.qci, pdn.linked_ebi), (7, Some(5)));
    assert_eq!((before, after), (Some(true), Some(false)));
    assert_eq!(gone.status, 404);
}
