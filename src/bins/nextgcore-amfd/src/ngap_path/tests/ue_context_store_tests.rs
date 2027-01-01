//! #686: UE contexts survive an AMF restart.
//!
//! Each test drives one AMF ("before"): it registers a UE and stores it through the
//! production sweep, into a backend the test holds. The "crash" drops every trace of
//! the UE from the process. A fresh `NgapServer` ("after") then restores from the same
//! backend, as `amf_ngap_open` does, and gets real NAS and NGAP bytes.
//!
//! The UE store and the AMF session list are process-global, so every test uses its own
//! SUPI, 5G-TMSI and AMF UE NGAP IDs.

use super::super::ue_context_store::{
    guti_served, open_with, MemoryBackend, ServedGuami, StoredUeContext, UeContextBackend, Written,
    DL_COUNT_RESTORE_MARGIN, RECORD_VERSION,
};
use super::*;
use std::sync::Arc;

mod hang;
mod mongo;
mod verified_claim;

const SLICE_SD: u32 = 0x00_0686;

/// A registered UE under `id` with a real NAS security context (NIA2/NEA2, keys,
/// COUNTs), the 5G-GUTI of `tmsi`, and PDU session 5 at the SMF on `smf_port`.
fn seed_registered_ue(
    server: &mut NgapServer,
    id: u64,
    tmsi: u32,
    supi: &str,
    sm_ref: &str,
    smf_port: u16,
    connected: bool,
) {
    let mut ue = idle_ue_with_security(id, tmsi);
    ue.amf_ue.supi = Some(supi.to_string());
    ue.amf_ue.pei = Some("imeisv-1234567890123456".to_string());
    ue.amf_ue.kamf = [0x33; 32];
    ue.amf_ue.dl_count = 0x0102;
    ue.amf_ue.nas_ksi = 1;
    ue.amf_ue.ue_ambr = crate::context::Bitrate {
        downlink: 2_000_000,
        uplink: 1_000_000,
    };
    ue.amf_ue.ue_security_capability = crate::context::UeSecurityCapability {
        ea: 0xE0,
        ia: 0x60,
        eea: 0,
        eia: 0,
    };
    ue.amf_ue.allowed_nssai = vec![crate::context::SNssai {
        sst: 1,
        sd: Some(SLICE_SD),
    }];
    ue.amf_ue.uecm_dereg_token = Some(format!("tok-{id}"));
    ue.amf_ue.uecm_guami = Some(crate::context::UecmGuami {
        mcc: "001".to_string(),
        mnc: "01".to_string(),
        amf_id: "020041".to_string(),
    });
    ue.amf_ue.udm_synchronization.at = Some(1_800_000_000);
    // #1518: the callback tokens are part of the stored context.
    ue.amf_ue.sm_context_status_key = Some(format!("smst-{supi}"));
    ue.amf_ue.policy_association.notify_token = Some(format!("amp-{supi}"));
    ue.amf_ue.ue_policy_association.notify_token = Some(format!("uep-{supi}"));
    ue.sdm_subscription_id = Some(format!("sdm-{id}"));
    ue.authentication_result = Some(Box::new(AuthenticationResult {
        ausf: ("127.0.0.1".to_string(), 9),
        auth_ctx_id: format!("auth-{id}"),
        eap: true,
        secured: true,
    }));
    ue.amf_ue.sdm_notify_token = Some(format!("sdmtok-{id}"));
    ue.amf_ue.am_data = Some(serde_json::json!({
        "subscribedUeAmbr": { "uplink": "1 Mbps", "downlink": "2 Mbps" },
    }));
    let infos = serde_json::json!({ "nsagIds": [7], "snssaiList": [{ "sst": 1 }] });
    ue.amf_ue.gmm_capability.nsag = true;
    let instances = crate::slice_information::SliceInstance::of_allowed(&serde_json::json!({
        "allowedSnssai": { "sst": 1 },
        "nsiInformationList": [{ "nrfId": "http://192.0.2.1", "nsiId": "a" }],
    }));
    let information = crate::slice_information::SliceInformation::of(
        &ue.amf_ue,
        &[infos],
        &[SNssai { sst: 1, sd: None }],
    );
    ue.amf_ue.slice_information = Some(information.with_instances(&instances));
    let mapped = crate::slice_mapping::MappedSlice {
        s_nssai: crate::context::SNssai { sst: 5, sd: None },
        home: crate::context::SNssai { sst: 1, sd: None },
    };
    crate::slice_mapping::put(&mut ue.amf_ue, vec![mapped.clone()]);
    crate::slice_mapping::request_names(&mut ue.amf_ue, vec![mapped]);
    ue.amf_ue.sms.smsf = Some(Box::new(crate::sms::Smsf::of_test("smsf-1", 7777)));
    ue.amf_ue.sms.is_wanted = true;
    ue.amf_ue.sms.named = Some("smsf-1".to_string());
    ue.amf_ue.smf_select_data = Some(Box::new(serde_json::json!({
        "subscribedSnssaiInfos": { "01": { "dnnInfos": [{ "dnn": "xr" }] } },
    })));
    if connected {
        ue.cm_idle = false;
        ue.reachability = None;
        ue.association_id = 1;
    }
    server.ue_auth_state.insert(id, ue);
    server.sm_context_refs.insert((id, 5), sm_ref.to_string());
    server
        .sm_context_smfs
        .insert((id, 5), ("127.0.0.1".to_string(), smf_port).into());
    let ctx = crate::context::amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    let mut sess = guard.sess_add(id, 5).expect("PSI 5");
    sess.sm_context_ref = Some(sm_ref.to_string());
    sess.s_nssai = crate::context::SNssai {
        sst: 1,
        sd: Some(SLICE_SD),
    };
    sess.dnn = Some("internet".to_string());
    // #1518: the nonce of the session's smContextStatusUri token.
    sess.sm_context_status_nonce = Some(format!("n-{supi}"));
    guard.sess_update(&sess);
}

/// The AMF "crashes": nothing of UE `id` is left in the process.
fn crash(server: &mut NgapServer, id: u64) {
    server.forget_ue(id);
    let ctx = crate::context::amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    while let Some(sess) = guard.sess_find_by_psi(id, 5) {
        guard.sess_remove(sess.id);
    }
}

/// The AMF Region / Set / Pointer of `idle_ue_with_security`'s 5G-GUTI (PLMN 001/01).
fn fixture_guami() -> ServedGuami {
    (crate::context::PlmnId::new("001", "01"), 0x02, 0x155, 0x2A)
}

/// An AMF serving the fixture's GUAMI.
async fn restoring_server() -> NgapServer {
    let mut server = test_ngap_server().await;
    server.served_guami_override = Some(vec![fixture_guami()]);
    server
}

/// An AMF storing into `backend`, as `amf_ngap_open` arms it.
async fn storing_server(backend: &Arc<MemoryBackend>) -> NgapServer {
    let mut server = restoring_server().await;
    server.attach_ue_context_store(Arc::clone(backend) as Arc<dyn UeContextBackend>);
    server
}

/// A backend holding only `supi`'s record from `backend`. The "before" AMF's sweep also
/// stored the UEs other tests hold in the process-global UE store; restoring those
/// would put ghosts into it.
fn only(backend: &MemoryBackend, supi: &str) -> Arc<MemoryBackend> {
    let alone = Arc::new(MemoryBackend::default());
    alone.put(&backend.get(supi).expect("stored")).expect("put");
    alone
}

/// Store everything `server` holds, and wait until it reached the backend.
async fn store_now(server: &mut NgapServer) {
    server.flush_ue_contexts(Duration::from_secs(2)).await;
}

/// A SERVICE REQUEST from 5GMM-IDLE (TS 24.501 §8.2.16, §4.4.6) for the UE `ue`
/// describes: integrity protected under its keys at uplink NAS COUNT `count`, with its
/// NAS message container (Uplink data status and PDU session status: PSI 5) ciphered.
fn protected_idle_service_request(ue: &AmfUe, tmsi: u32, count: u32) -> Vec<u8> {
    let mut cleartext = vec![0x7E, 0x00, 0x4C, 0x11, 0x00, 0x07, 0xF4, 0x55, 0x6A];
    cleartext.extend_from_slice(&tmsi.to_be_bytes());
    let mut inner = cleartext.clone();
    inner.extend_from_slice(&[0x40, 0x02, 0x20, 0x00, 0x50, 0x02, 0x20, 0x00]);
    let mut container = inner;
    nas_security::nas_encrypt(
        ue.selected_enc_algorithm,
        &ue.knas_enc,
        count,
        ue.access_type,
        nas_security::direction::UPLINK,
        &mut container,
    );
    let mut outer = cleartext;
    outer.push(0x71);
    outer.extend_from_slice(&(container.len() as u16).to_be_bytes());
    outer.extend_from_slice(&container);
    let sqn = (count & 0xFF) as u8;
    let mut mac_input = vec![sqn];
    mac_input.extend_from_slice(&outer);
    let mac = nas_security::nas_mac_calculate(
        ue.selected_int_algorithm,
        &ue.knas_int,
        count,
        ue.access_type,
        nas_security::direction::UPLINK,
        &mac_input,
    );
    let mut nas = vec![0x7E, 0x01];
    nas.extend_from_slice(&mac);
    nas.push(sqn);
    nas.extend_from_slice(&outer);
    nas
}

/// **#686.** A registered CM-IDLE UE is stored and, after the AMF restarts, restored
/// with its identity, 5G-GUTI, NAS security context and PDU session. Its next
/// SERVICE REQUEST, protected under the keys it already had, is verified, and the
/// stored session's user plane is re-activated at the stored SMF and SM context
/// (`upCnxState: ACTIVATING`, TS 29.502 §5.2.2.3.2.2). No re-registration and no new
/// PDU session.
///
/// The downlink NAS COUNT moves on by 127 (TS 24.501 §4.4.3.1). The uplink one is the
/// stored one, so the UE's next COUNT verifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_ue_s_service_request_reactivates_its_stored_session() {
    // The SMF holding the SM context, and another one SMF selection would find: the
    // stored owner (#669) is what the re-activation must use.
    let (_smf, port, seen) = fake_activating_smf().await;
    let (_selected, selected_port, selected_seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(selected_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let (old_id, sr_id, tmsi) = (6_860_101u64, 6_860_103u64, 0x0686_0101u32);
    let supi = "imsi-001010000686101";

    let mut before = storing_server(&backend).await;
    seed_registered_ue(&mut before, old_id, tmsi, supi, "ref-686-a", port, false);
    let original = before.ue_auth_state.get(old_id).expect("seeded");
    crate::n26_moved::offer(old_id, &[5]);
    crate::n26_moved::has_moved(old_id, None);
    store_now(&mut before).await;
    let stored = backend.get(supi).expect("the registered UE is stored");
    assert_eq!(stored.version, RECORD_VERSION);
    assert!(stored.sessions[0].moved_to_eps, "#3746");
    assert_eq!(stored.sessions.len(), 1);
    assert_eq!(stored.sessions[0].sm_context_ref, "ref-686-a");
    assert_eq!(
        stored.sessions[0].smf,
        Some(("127.0.0.1".to_string(), port))
    );
    assert_eq!(stored.security.dl_count, 0x0102);
    crash(&mut before, old_id);
    drop(before);

    let backend = only(&backend, supi);
    let mut after = storing_server(&backend).await;
    open_with(
        &mut after,
        Arc::clone(&backend) as Arc<dyn UeContextBackend>,
    )
    .await;
    assert_eq!(
        backend.get(supi).expect("stored").security.dl_count,
        0x0102 + DL_COUNT_RESTORE_MARGIN,
        "#1176 review m2: the moved-on downlink COUNT is stored before any association"
    );
    let (new_id, restored) = after
        .ue_auth_state
        .find_by_supi(supi)
        .expect("the UE is restored");
    let session = || {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap();
        ctx.sess_find_by_psi(new_id, 5).expect("the session")
    };
    assert_eq!(
        session().eps_move,
        crate::n26_moved::EpsMove::Moved,
        "#3746"
    );
    assert!(restored.registered && restored.cm_idle && restored.restored);
    assert!(
        restored.reachability.is_some(),
        "mobile reachable timer runs"
    );
    assert!(restored.has_registration_area(), "it can be paged");
    let (a, b) = (&restored.amf_ue, &original.amf_ue);
    assert_eq!(a.current_guti, b.current_guti, "the same 5G-GUTI");
    assert_eq!(
        (a.kamf, a.knas_int, a.knas_enc),
        (b.kamf, b.knas_int, b.knas_enc)
    );
    assert_eq!((a.selected_int_algorithm, a.selected_enc_algorithm), (2, 2));
    assert_eq!(a.ul_count, b.ul_count, "the uplink COUNT as stored");
    assert_eq!(
        a.dl_count,
        b.dl_count + DL_COUNT_RESTORE_MARGIN,
        "the downlink COUNT moves on by 127"
    );
    assert_eq!(a.allowed_nssai, b.allowed_nssai);
    assert_eq!(a.ue_ambr, b.ue_ambr);
    assert_eq!(a.uecm_dereg_token, b.uecm_dereg_token);
    assert_eq!(a.uecm_guami, b.uecm_guami);
    assert_eq!(a.udm_synchronization.at, Some(1_800_000_000));
    assert_eq!(a.udm_synchronization.at, b.udm_synchronization.at);
    assert_eq!(a.sm_context_status_key, b.sm_context_status_key);
    // #1748: the SDM subscription's token and the kept am-data are stored too.
    assert!(
        b.sdm_notify_token.is_some() && b.am_data.is_some(),
        "seeded"
    );
    assert_eq!(a.sdm_notify_token, b.sdm_notify_token);
    assert_eq!(a.am_data, b.am_data);
    assert!(b.smf_select_data.is_some());
    assert!(b.sms.smsf.is_some());
    assert_eq!(a.sms, b.sms);
    assert_eq!(a.smf_select_data, b.smf_select_data);
    assert!(crate::slice_information::has_groups(b));
    assert_eq!(a.slice_information, b.slice_information);
    assert_ne!(b.slice_mapping, Default::default());
    assert_eq!(a.slice_mapping, b.slice_mapping);
    let slice = SNssai { sst: 1, sd: None };
    assert_eq!(crate::slice_information::instance_ids(b, &slice), ["a"]);
    assert_eq!(
        after.sm_context_refs.get(&(new_id, 5)).map(String::as_str),
        Some("ref-686-a")
    );
    {
        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let sess = guard.sess_find_by_psi(new_id, 5).expect("PSI 5 restored");
        assert_eq!(sess.s_nssai.sd, Some(SLICE_SD));
        assert_eq!(sess.dnn.as_deref(), Some("internet"));
    }

    // The UE comes back with the next uplink COUNT.
    after.forced_amf_ue_ngap_id = Some(sr_id);
    let nas = protected_idle_service_request(&restored.amf_ue, tmsi, b.ul_count + 1);
    let _ = after
        .handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await;
    settle_offloaded_sbi(&mut after).await;
    let calls = seen.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|(uri, body)| uri.contains("/sm-contexts/ref-686-a/modify")
                && body.contains("ACTIVATING")),
        "the stored session is re-activated at the stored SMF: {calls:?}"
    );
    assert!(
        !calls.iter().any(|(uri, _)| uri.contains("/release")),
        "nothing is released: {calls:?}"
    );
    assert!(
        selected_seen.lock().unwrap().is_empty(),
        "nothing goes to another SMF"
    );
    let resumed = after.ue_auth_state.get(sr_id).expect("resumed");
    assert_eq!(resumed.amf_ue.supi.as_deref(), Some(supi));
    assert!(!resumed.cm_idle, "CM-CONNECTED again");
    assert_eq!(resumed.amf_ue.ul_count, b.ul_count + 1, "verified");
    crash(&mut after, sr_id);
}

/// A stored record of a subscriber whose context has 5G-IA0 is restored, and no message
/// under 5G-IA0 moves it: neither a SERVICE REQUEST nor a REGISTRATION REQUEST
/// (TS 24.501 §4.4.4.1). The AMF serves the GUAMI of its 5G-GUTI, so the update names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_restored_subscriber_on_ia0_is_not_moved() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = SmfEnvGuard::acquire(9).await;
    let _ausf = crate::test_support::AUSF_ENV_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = super::handler_tests::ServeFixtureGuami::install();
    let backend = Arc::new(MemoryBackend::default());
    let (old_id, tmsi) = (30_000_801u64, 0x3000_0801u32);
    let supi = "imsi-001010000300801";
    let mut before = storing_server(&backend).await;
    seed_registered_ue(&mut before, old_id, tmsi, supi, "ref-ia0", 9, false);
    before.ue_auth_state.with_mut(old_id, |s| {
        s.amf_ue.selected_int_algorithm = 0;
        s.amf_ue.selected_enc_algorithm = 0;
    });
    store_now(&mut before).await;
    crash(&mut before, old_id);
    drop(before);

    let backend = only(&backend, supi);
    let mut after = storing_server(&backend).await;
    open_with(
        &mut after,
        Arc::clone(&backend) as Arc<dyn UeContextBackend>,
    )
    .await;
    let (kept, _) = after.ue_auth_state.find_by_supi(supi).expect("restored");
    let ia0 = |plain: &[u8]| {
        super::ia0_emergency_tests::under_ia0(security_header::INTEGRITY_PROTECTED, 5, plain)
    };
    let service_request = &protected_service_request([0; 4], tmsi)[7..];
    let update =
        guti_registration_request(crate::gmm_build::registration_type::MOBILITY_UPDATING, tmsi);
    for (id, nas) in [
        (30_000_803, ia0(service_request)),
        (30_000_804, ia0(&update)),
    ] {
        after.forced_amf_ue_ngap_id = Some(id);
        // Not the helper that fills in a MAC: the zeros are the MAC of 5G-IA0.
        let pdu = super::integrity_failure_tests::initial_ue_message(512, nas);
        let _ = after.handle_initial_ue_message(1, &pdu).await;
        let s = after.ue_auth_state.get(kept).expect("it stays");
        assert!(s.registered && s.is_cm_idle());
        assert_eq!(s.amf_ue.supi.as_deref(), Some(supi));
        assert!(after.sm_context_refs.contains_key(&(kept, 5)));
        let other = after.ue_auth_state.get(id);
        assert!(other.is_none_or(|s| s.amf_ue.supi.is_none() && !s.registered));
        after.forget_ue(id);
    }
    crash(&mut after, kept);
}

/// **#2309.** A session's SMF instance ID is stored beside its endpoint and restored
/// with it, so after an AMF restart the session still follows its SMF to a new pod
/// IP; so is the mark of an endpoint several SMFs shared at Create (R1 M1 on #2311).
/// A record written before #2309 has neither and restores with neither.
///
/// #2385: so are the context's Location and Binding Indication (TS 29.500 §6.12),
/// and the restored session's record names its resource URI for a UE context
/// transfer. A record written before #2385 restores with neither.
///
/// REVERT-VERIFIED: without `smf_instance` in the record, and without `smf_shared`,
/// this fails at "stored".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_session_keeps_its_smf_instance_2309() {
    let _env = SmfEnvGuard::acquire(9).await;
    crate::context::amf_context_init(64, 1024, 4096);
    // R1 M1 on #2311: a session created at an endpoint several SMFs shared keeps
    // that too, so its 404s stay untrusted after a restart.
    let cases = [
        (
            (23_090_101u64, 0x2309_0101u32, "imsi-001010002309101"),
            SessionSmf {
                endpoint: ("10.244.0.30".to_string(), 7777),
                instance: Some("6b1d7e3c-0000-4000-8000-0000000005f0".to_string()),
                shared: false,
                ..Default::default()
            },
        ),
        (
            (23_090_102, 0x2309_0102, "imsi-001010002309102"),
            SessionSmf {
                endpoint: ("10.244.0.31".to_string(), 7777),
                instance: None,
                shared: true,
                ..Default::default()
            },
        ),
        (
            (23_090_103, 0x2309_0103, "imsi-001010002309103"),
            SessionSmf {
                endpoint: ("10.244.0.32".to_string(), 7777),
                instance: Some("6b1d7e3c-0000-4000-8000-000000002385".to_string()),
                shared: false,
                api_root: Some(crate::sbi_path::SmContextApiRoot {
                    scheme: "http".to_string(),
                    host: "smf-lb.example".to_string(),
                    port: 80,
                    prefix: "/pfx".to_string(),
                }),
                binding: Some("bl=nf-set; nfset=set-2385".to_string()),
                amf_resynched: true,
            },
        ),
    ];
    for ((old_id, tmsi, supi), smf) in cases {
        let backend = Arc::new(MemoryBackend::default());
        let mut before = storing_server(&backend).await;
        seed_registered_ue(&mut before, old_id, tmsi, supi, "ref-2309-a", 9, false);
        before.sm_context_smfs.insert((old_id, 5), smf.clone());
        store_now(&mut before).await;
        let stored = backend.get(supi).expect("the registered UE is stored");
        assert_eq!(
            (
                &stored.sessions[0].smf_instance,
                stored.sessions[0].smf_shared,
                &stored.sessions[0].smf_api_root,
                &stored.sessions[0].smf_binding
            ),
            (&smf.instance, smf.shared, &smf.api_root, &smf.binding),
            "stored"
        );
        crash(&mut before, old_id);
        drop(before);

        let backend = only(&backend, supi);
        let mut after = storing_server(&backend).await;
        open_with(
            &mut after,
            Arc::clone(&backend) as Arc<dyn UeContextBackend>,
        )
        .await;
        let (new_id, _) = after
            .ue_auth_state
            .find_by_supi(supi)
            .expect("the UE is restored");
        assert_eq!(
            after.sm_context_smfs.get(&(new_id, 5)),
            Some(&smf),
            "restored"
        );
        let named = crate::context::amf_self()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .sess_find_by_psi(new_id, 5)
            .and_then(|s| s.sm_context_resource_uri);
        assert_eq!(
            named,
            Some(smf.resource_uri("ref-2309-a")),
            "the record names the resource URI"
        );
        crash(&mut after, new_id);
    }

    // A session stored before #2309.
    let old: super::super::ue_context_store::StoredSession =
        serde_json::from_value(serde_json::json!({
            "psi": 5,
            "sm_context_ref": "ref-2309-old",
            "smf": ["10.244.0.30", 7777],
            "s_nssai": serde_json::to_value(crate::context::SNssai::default())
                .expect("an S-NSSAI"),
            "dnn": null,
        }))
        .expect("a pre-#2309 session reads");
    assert!(!old.moved_to_eps);
    assert_eq!((old.smf_instance, old.smf_shared), (None, false));
    assert_eq!((old.smf_api_root, old.smf_binding), (None, None));
}

/// #2312: the record of UE `supi`, with PDU session 5 at the SMF on `smf_port`, as an
/// AMF before #2309 wrote it: no `smf_instance`, no `smf_shared`.
async fn pre_2309_record(
    old_id: u64,
    tmsi: u32,
    supi: &str,
    sm_ref: &str,
    smf_port: u16,
) -> StoredUeContext {
    let backend = Arc::new(MemoryBackend::default());
    let mut before = storing_server(&backend).await;
    seed_registered_ue(&mut before, old_id, tmsi, supi, sm_ref, smf_port, false);
    before.ue_auth_state.with_mut(old_id, |s| {
        s.amf_ue.ue_radio_capability_for_paging = super::ue_connection_tests::FOR_PAGING.to_vec()
    });
    store_now(&mut before).await;
    let rec = backend.get(supi).expect("the registered UE is stored");
    crash(&mut before, old_id);
    let mut doc = nextgcore_dbi::mongodb::bson::to_document(&rec).expect("encodes");
    for session in doc.get_array_mut("sessions").expect("sessions") {
        let nextgcore_dbi::mongodb::bson::Bson::Document(session) = session else {
            panic!("a session document: {session:?}");
        };
        assert!(session.remove("smf_instance").is_some());
        assert!(session.remove("smf_shared").is_some());
    }
    nextgcore_dbi::mongodb::bson::from_document(doc).expect("a pre-#2309 record decodes")
}

/// #2312: the AMF restores `rec` from its store, as `amf_ngap_open` does, and the UE
/// comes back with a Service Request for PSI 5 (`protected_idle_service_request`),
/// handled under AMF UE NGAP ID `sr_id`. Returns the AMF and the SERVICE ACCEPT its
/// INITIAL CONTEXT SETUP REQUEST carries.
async fn service_request_after_restore(
    rec: &StoredUeContext,
    tmsi: u32,
    sr_id: u64,
) -> (NgapServer, nextgcore_nas::fiveg::message::ServiceAccept) {
    use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
    let backend = Arc::new(MemoryBackend::default());
    backend.put(rec).expect("put");
    let mut after = storing_server(&backend).await;
    after.sent_ngap = Some(Vec::new());
    open_with(
        &mut after,
        Arc::clone(&backend) as Arc<dyn UeContextBackend>,
    )
    .await;
    let (new_id, restored) = after
        .ue_auth_state
        .find_by_supi(&rec.supi)
        .expect("the UE is restored");
    assert_eq!(
        after
            .sm_context_smfs
            .get(&(new_id, 5))
            .map(|s| (s.instance.clone(), s.shared)),
        Some((None, false)),
        "restored with no SMF instance, not shared"
    );
    let _ = take_sent_ngap(&mut after);

    after.forced_amf_ue_ngap_id = Some(sr_id);
    let ue = restored.amf_ue;
    let nas = protected_idle_service_request(&ue, tmsi, ue.ul_count + 1);
    let _ = after
        .handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await;
    settle_offloaded_sbi(&mut after).await;
    after.forced_amf_ue_ngap_id = None;

    let sent = take_sent_ngap(&mut after);
    let ics = sent
        .iter()
        .find_map(|(_, pdu)| super::handler_tests::decode_ics(pdu))
        .unwrap_or_else(|| panic!("an INITIAL CONTEXT SETUP REQUEST: {sent:02x?}"));
    assert_eq!(ics.amf_ue_ngap_id, sr_id);
    // #2687: it is kept over the restart.
    let kept = Some(&super::ue_connection_tests::FOR_PAGING[..]);
    assert_eq!(ics.for_paging.as_deref(), kept);
    let nas = ics.nas_pdu.expect("the Accept rides the ICS");
    assert_eq!(
        nas.get(1),
        Some(&security_header::INTEGRITY_PROTECTED_AND_CIPHERED),
        "{nas:02x?}"
    );
    // The downlink COUNT moved on at the restore past an SQN wrap (0x0102 + 127):
    // the overflow is the restored one, the SQN the PDU's.
    let count = (ue.dl_count & !0xFF) | u32::from(nas[6]);
    let mut plain = nas[7..].to_vec();
    nas_security::nas_encrypt(
        ue.selected_enc_algorithm,
        &ue.knas_enc,
        count,
        ue.access_type,
        nas_security::direction::DOWNLINK,
        &mut plain,
    );
    let accept = match parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&plain)) {
        Ok(FiveGmmMessage::ServiceAccept(a)) => a,
        other => panic!("a SERVICE ACCEPT, got {other:?}"),
    };
    (after, accept)
}

/// **#2312, R1's n1 on #2311**, the one-SMF topology. A session restored from a record
/// written before #2309 has no SMF instance, and its `smf_shared` defaults to false.
/// Its endpoint is the configured `SMF_SBI_ADDR` target, and the SMF there answers its
/// ACTIVATING with 404 CONTEXT_NOT_FOUND: the session is released locally, and the
/// Service Accept reports PSI 5 neither active nor re-established.
///
/// REVERT-VERIFIED: treating every instance-less session as unverified (a missing
/// `smf_shared` read as unknown), this fails at "PSI 5 released".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pre_2309_session_at_smf_sbi_addr_is_released_when_its_smf_lost_it_2312() {
    // The Initial Context Setup names this AMF's served GUAMI, which is process-global.
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, port, calls) =
        super::handler_tests::activating_smf_as(Some("smf-2312-restored-a")).await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = super::handler_tests::ServeFixtureGuami::install();
    let (old_id, sr_id, tmsi) = (23_120_101u64, 23_120_111u64, 0x2312_0101u32);
    let rec = pre_2309_record(
        old_id,
        tmsi,
        "imsi-001010002312101",
        "gone-2312-restored-a",
        port,
    )
    .await;

    let (mut after, accept) = service_request_after_restore(&rec, tmsi, sr_id).await;

    assert!(
        calls.lock().expect("calls").iter().any(|(uri, body)| uri
            .ends_with("/sm-contexts/gone-2312-restored-a/modify")
            && body["upCnxState"] == "ACTIVATING"),
        "the ACTIVATING reaches the configured SMF"
    );
    assert_eq!(
        (
            accept.pdu_session_status.map(|p| p.psi),
            accept.pdu_session_reactivation_result
        ),
        (Some(0), Some(1 << 5)),
        "PSI 5 released: neither active nor re-established"
    );
    assert!(
        !super::handler_tests::holds_session(&after, sr_id, 5),
        "the AMF released PSI 5"
    );
    crash(&mut after, sr_id);
}

/// **#2312, R1's n1 on #2311**, the upgrade window with several SMFs. A session
/// restored from a record written before #2309 has its old SMF pod's IP, no SMF
/// instance, and `smf_shared` defaulted to false. The configured `SMF_SBI_ADDR`
/// target is elsewhere; whatever SMF now has that IP answers 404 CONTEXT_NOT_FOUND,
/// naming itself. Nothing ties it to the session's SMF: PSI 5 is kept, and the
/// Service Accept reports it active and not re-established.
///
/// REVERT-VERIFIED: trusting a non-shared instance-less session anywhere, as #2311
/// did, this fails at "PSI 5 kept".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pre_2309_session_away_from_smf_sbi_addr_is_kept_on_a_404_2312() {
    // The Initial Context Setup names this AMF's served GUAMI, which is process-global.
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, port, calls) =
        super::handler_tests::activating_smf_as(Some("smf-2312-restored-b")).await;
    let _env = SmfEnvGuard::acquire(9).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = super::handler_tests::ServeFixtureGuami::install();
    let (old_id, sr_id, tmsi) = (23_120_102u64, 23_120_112u64, 0x2312_0102u32);
    let rec = pre_2309_record(
        old_id,
        tmsi,
        "imsi-001010002312102",
        "gone-2312-restored-b",
        port,
    )
    .await;

    let (mut after, accept) = service_request_after_restore(&rec, tmsi, sr_id).await;

    assert!(
        calls.lock().expect("calls").iter().any(|(uri, body)| uri
            .ends_with("/sm-contexts/gone-2312-restored-b/modify")
            && body["upCnxState"] == "ACTIVATING"),
        "the ACTIVATING reaches the recorded endpoint"
    );
    assert_eq!(
        (
            accept.pdu_session_status.map(|p| p.psi),
            accept.pdu_session_reactivation_result
        ),
        (Some(1 << 5), Some(1 << 5)),
        "PSI 5 kept: active, not re-established"
    );
    assert!(
        super::handler_tests::holds_session(&after, sr_id, 5),
        "the AMF keeps PSI 5"
    );
    crash(&mut after, sr_id);
}

/// **#1329.** After its own restart this AMF instance has a new address (its pod IP), but
/// the UDM, the SMF and the PCF of a restored UE still hold the callback addresses of the
/// process that stored it. At the UE's first verified message the AMF gives them its
/// own, as a takeover does (TS 23.501 §5.21.2.3: "the new AMF updates the peer NFs ...
/// with the new AMF information"), the SMF before the re-activation, so the SMF's
/// release notification after its own restart reaches this AMF (devtest1 run 4: it went
/// to the dead pod and the UE kept a PDU session that existed nowhere). The GUAMI is
/// unchanged, so no new 5G-GUTI is owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_amf_points_a_restored_ue_s_peers_at_itself_at_its_first_message() {
    let (_smf, port, seen) = fake_activating_smf().await;
    let (_selected, selected_port, _selected_seen) = fake_activating_smf().await;
    let (_udm, udm_port, udm_seen) = fake_activating_smf().await;
    let (_pcf, pcf_port, pcf_seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(selected_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let (old_id, sr_id, tmsi) = (13_290_101u64, 13_290_103u64, 0x1329_0101u32);
    let supi = "imsi-001010001329101";

    let mut before = storing_server(&backend).await;
    seed_registered_ue(&mut before, old_id, tmsi, supi, "ref-1329-a", port, false);
    before.ue_auth_state.with_mut(old_id, |s| {
        s.amf_ue.policy_association.id = Some("am-pol-1329".to_string());
        s.policy_association_id = Some("am-pol-1329".to_string());
        s.amf_ue.ue_policy_association.id = Some("ue-pol-1329".to_string());
        s.ue_policy_association_id = Some("ue-pol-1329".to_string());
    });
    let original = before.ue_auth_state.get(old_id).expect("seeded");
    store_now(&mut before).await;
    crash(&mut before, old_id);
    drop(before);

    // The same instance comes back (no takeover: the record is its own).
    let backend = only(&backend, supi);
    let mut after = storing_server(&backend).await;
    after.udm_override = Some(("127.0.0.1".to_string(), udm_port));
    after.pcf_override = Some(("127.0.0.1".to_string(), pcf_port));
    open_with(
        &mut after,
        Arc::clone(&backend) as Arc<dyn UeContextBackend>,
    )
    .await;
    let (_, restored) = after.ue_auth_state.find_by_supi(supi).expect("restored");
    assert!(
        restored.peers_stale,
        "the peers are owed this process's addresses"
    );
    assert!(!restored.taken_over, "not a takeover");
    settle_offloaded_sbi(&mut after).await;
    // Review M1: the SMF learns this AMF at restore; the UDM and PCF wait for the UE.
    assert!(
        seen.lock().unwrap().iter().any(|(uri, body)| {
            uri.contains("/sm-contexts/ref-1329-a/modify") && body.contains("servingNfId")
        }),
        "the SMF is told at restore: {:?}",
        seen.lock().unwrap()
    );
    assert!(
        udm_seen.lock().unwrap().is_empty() && pcf_seen.lock().unwrap().is_empty(),
        "the UDM and the PCF wait for the UE's verified message"
    );

    after.forced_amf_ue_ngap_id = Some(sr_id);
    let nas = protected_idle_service_request(&restored.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    after
        .handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut after).await;
    }
    let instance = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf);

    let calls = seen.lock().unwrap().clone();
    let serving = calls
        .iter()
        .position(|(uri, body)| {
            uri.contains("/sm-contexts/ref-1329-a/modify") && body.contains("servingNfId")
        })
        .unwrap_or_else(|| panic!("the SMF is given this AMF's addresses: {calls:?}"));
    let body: serde_json::Value = serde_json::from_str(&calls[serving].1).expect("json");
    assert_eq!(body["servingNfId"], instance);
    // #1931 (R31 m3 on #1899): the SMF admits an AMF change only from the AMF whose
    // verified identity (its access token's `sub`, the `nfInstanceId` this AMF's
    // token client asks the NRF as) IS the `servingNfId`. If the two ever diverged,
    // every AMF change would be refused 403.
    assert_eq!(
        body["servingNfId"].as_str(),
        Some(crate::amf_oauth2_client("http://127.0.0.1:1").nf_instance_id()),
        "servingNfId must be the identity this AMF's access tokens carry"
    );
    assert_eq!(
        body["smContextStatusUri"],
        crate::sbi_path::sm_context_status_uri(
            supi,
            5,
            Some(&crate::sbi_path::sm_context_status_token(
                &format!("smst-{supi}"),
                5,
                &format!("n-{supi}")
            )),
        )
    );
    let activating = calls
        .iter()
        .position(|(uri, body)| {
            uri.contains("/sm-contexts/ref-1329-a/modify") && body.contains("ACTIVATING")
        })
        .unwrap_or_else(|| panic!("the session is re-activated: {calls:?}"));
    assert!(serving < activating, "the SMF learns first: {calls:?}");

    let udm = udm_seen.lock().unwrap().clone();
    assert!(
        udm.iter().any(|(uri, _)| uri.ends_with(&format!(
            "/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access"
        ))),
        "the UDM gets a deregCallbackUri of this process: {udm:?}"
    );
    let pcf = pcf_seen.lock().unwrap().clone();
    for suffix in [
        "/npcf-am-policy-control/v1/policies/am-pol-1329/update",
        "/npcf-ue-policy-control/v1/policies/ue-pol-1329/update",
    ] {
        assert!(
            pcf.iter().any(|(uri, _)| uri.ends_with(suffix)),
            "{suffix} at the PCF: {pcf:?}"
        );
    }

    let ue = after.ue_auth_state.get(sr_id).expect("resumed");
    assert!(!ue.peers_stale, "owed once");
    assert!(
        !ue.guti_reallocation_owed,
        "the GUAMI is unchanged: no new 5G-GUTI"
    );
    assert_eq!(ue.amf_ue.current_guti, original.amf_ue.current_guti);
    crash(&mut after, sr_id);
}

/// What a stand-in SMF records: each request as (path, JSON body), and when each
/// serving-AMF update ("serving") and each ACTIVATING ("activating") arrived.
type Seen = Arc<std::sync::Mutex<Vec<(String, String)>>>;
type Arrivals = Arc<std::sync::Mutex<Vec<(&'static str, std::time::Instant)>>>;

/// A stand-in SMF that answers its `n`th serving-AMF update (from 1) with
/// `serving(n)`, an ACTIVATING with an N2 SM transfer, and anything else with `204`.
async fn scripted_smf(
    serving: impl Fn(usize) -> nextgcore_sbi::message::SbiResponse + Send + Sync + 'static,
) -> (nextgcore_sbi::server::SbiServer, u16, Seen, Arrivals) {
    use base64::Engine as _;
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    use nextgcore_sbi::server::{SbiServer as NSbiServer, SbiServerConfig as NSbiCfg};
    let seen: Seen = Arc::default();
    let arrivals: Arrivals = Arc::default();
    let (sink, times) = (Arc::clone(&seen), Arc::clone(&arrivals));
    let serving = Arc::new(serving);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = NSbiServer::on_listener(NSbiCfg::new(addr), listener);
    server
        .start(move |req: SReq| {
            let (sink, times, serving) =
                (Arc::clone(&sink), Arc::clone(&times), Arc::clone(&serving));
            async move {
                let body = req.http.content.clone().unwrap_or_default();
                sink.lock()
                    .unwrap()
                    .push((req.header.uri.clone(), body.clone()));
                if body.contains("servingNfId") {
                    let n = {
                        let mut times = times.lock().unwrap();
                        times.push(("serving", std::time::Instant::now()));
                        times.iter().filter(|(what, _)| *what == "serving").count()
                    };
                    serving(n)
                } else if body.contains("ACTIVATING") {
                    times
                        .lock()
                        .unwrap()
                        .push(("activating", std::time::Instant::now()));
                    let n2 = base64::engine::general_purpose::STANDARD.encode([0xA5, 0x18, 0x05]);
                    SResp::with_status(200).with_body(
                        serde_json::json!({
                            "upCnxState": "ACTIVATING",
                            "n2SmInfoType": "PDU_RES_SETUP_REQ",
                            "n2SmInfo": n2,
                        })
                        .to_string(),
                        "application/json",
                    )
                } else {
                    SResp::no_content()
                }
            }
        })
        .await
        .expect("stand-in starts");
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (server, addr.port(), seen, arrivals)
}

/// A stand-in SMF that answers `500` to the first `fail` serving-AMF updates, then
/// `204`; it records every request.
async fn flaky_smf(fail: usize) -> (nextgcore_sbi::server::SbiServer, u16, Seen) {
    let (server, port, seen, _) = scripted_smf(move |n| {
        if n <= fail {
            nextgcore_sbi::message::SbiResponse::with_status(500)
        } else {
            nextgcore_sbi::message::SbiResponse::no_content()
        }
    })
    .await;
    (server, port, seen)
}

/// How many serving-AMF updates `seen` holds.
fn serving_updates(seen: &Seen) -> usize {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(_, b)| b.contains("servingNfId"))
        .count()
}

/// Settle and apply the offloaded work until `done` holds (up to about 3 s).
async fn settle_until(server: &mut NgapServer, mut done: impl FnMut() -> bool) {
    for _ in 0..60 {
        settle_offloaded_sbi(server).await;
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Store UE `supi` on one AMF, "crash" it, and restore it on a fresh one of the same
/// instance, with the UDM and PCF stand-ins pinned. Returns the restarted AMF and the
/// UE as it was stored.
async fn restarted_with(
    id: u64,
    tmsi: u32,
    supi: &str,
    sm_ref: &str,
    smf_port: u16,
    udm_port: u16,
    pcf_port: u16,
) -> (NgapServer, UeNasContext) {
    let backend = Arc::new(MemoryBackend::default());
    let mut before = storing_server(&backend).await;
    seed_registered_ue(&mut before, id, tmsi, supi, sm_ref, smf_port, false);
    before.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.policy_association.id = Some(format!("am-{sm_ref}"));
        s.policy_association_id = Some(format!("am-{sm_ref}"));
    });
    let original = before.ue_auth_state.get(id).expect("seeded");
    store_now(&mut before).await;
    crash(&mut before, id);
    drop(before);
    let backend = only(&backend, supi);
    let mut after = storing_server(&backend).await;
    after.udm_override = Some(("127.0.0.1".to_string(), udm_port));
    after.pcf_override = Some(("127.0.0.1".to_string(), pcf_port));
    open_with(
        &mut after,
        Arc::clone(&backend) as Arc<dyn UeContextBackend>,
    )
    .await;
    (after, original)
}

/// **#1329 review M1.** A restored UE that stays CM-IDLE must still be pageable: the SMF
/// pages it through the `smContextStatusUri` it holds (smfd's paging
/// N1N2MessageTransfer goes to that URI's authority), and after the restart that was
/// the dead pod's. So at restore, with no message from the UE, each SMF gets this AMF's
/// `servingNfId` and an `smContextStatusUri` of THIS process. Nothing goes to the UDM
/// or the PCF yet, and the UE stays idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_idle_ue_s_smf_is_given_this_amf_at_restore_so_downlink_pages_it_here() {
    let (_smf, port, seen) = fake_activating_smf().await;
    let (_udm, udm_port, udm_seen) = fake_activating_smf().await;
    let (_pcf, pcf_port, pcf_seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let supi = "imsi-001010001329201";
    let (mut after, _) = restarted_with(
        13_290_201,
        0x1329_0201,
        supi,
        "ref-1329-p",
        port,
        udm_port,
        pcf_port,
    )
    .await;
    settle_offloaded_sbi(&mut after).await;

    let calls = seen.lock().unwrap().clone();
    let (_, body) = calls
        .iter()
        .find(|(uri, body)| {
            uri.contains("/sm-contexts/ref-1329-p/modify") && body.contains("servingNfId")
        })
        .unwrap_or_else(|| panic!("the SMF is told at restore: {calls:?}"));
    let body: serde_json::Value = serde_json::from_str(body).expect("json");
    let instance = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf);
    assert_eq!(body["servingNfId"], instance);
    let status_uri = crate::sbi_path::sm_context_status_uri(
        supi,
        5,
        Some(&crate::sbi_path::sm_context_status_token(
            &format!("smst-{supi}"),
            5,
            &format!("n-{supi}"),
        )),
    );
    assert_eq!(body["smContextStatusUri"], status_uri);
    assert!(
        status_uri.starts_with("http"),
        "absolute, this process's authority: {status_uri}"
    );
    assert_eq!(body["guami"]["amfId"], "02556a", "the unchanged GUAMI");
    assert!(
        udm_seen.lock().unwrap().is_empty() && pcf_seen.lock().unwrap().is_empty(),
        "the UDM and the PCF wait for the UE"
    );
    let (id, ue) = after.ue_auth_state.find_by_supi(supi).expect("restored");
    assert!(ue.cm_idle && ue.peers_stale, "still idle, UDM/PCF owed");
    crash(&mut after, id);
}

/// **#1329 review.** A serving-AMF update the SMF refuses is retried with backoff, not
/// dropped: two 500s, then it lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_serving_amf_update_is_retried_until_the_smf_takes_it() {
    let (_smf, port, seen) = flaky_smf(2).await;
    let (_udm, udm_port, _) = fake_activating_smf().await;
    let (_pcf, pcf_port, _) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let supi = "imsi-001010001329301";
    let (mut after, _) = restarted_with(
        13_290_301,
        0x1329_0301,
        supi,
        "ref-1329-r",
        port,
        udm_port,
        pcf_port,
    )
    .await;
    // Three tries: two backoffs of 20 and 40 ms in tests.
    for _ in 0..20 {
        settle_offloaded_sbi(&mut after).await;
        let n = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, b)| b.contains("servingNfId"))
            .count();
        if n >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let tries = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, b)| b.contains("servingNfId"))
        .count();
    assert_eq!(
        tries,
        3,
        "two refusals, then accepted: {:?}",
        seen.lock().unwrap()
    );
    let (id, _) = after.ue_auth_state.find_by_supi(supi).expect("restored");
    crash(&mut after, id);
}

/// **#1329 follow-up, review MINOR 1.** A definitive 4xx is not asked again: an SMF
/// that lost the SM context answers 404, and four more tries cannot change that. One
/// attempt, then the update is given up (and logged). A 5xx is still retried (above).
///
/// REVERT-VERIFIED: with every error retryable, the SMF sees 5 updates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_definitive_4xx_to_a_serving_amf_update_is_not_retried() {
    let (_smf, port, seen, _) =
        scripted_smf(|_| nextgcore_sbi::message::SbiResponse::with_status(404)).await;
    let (_udm, udm_port, _) = fake_activating_smf().await;
    let (_pcf, pcf_port, _) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let supi = "imsi-001010001329501";
    let (mut after, _) = restarted_with(
        13_290_501,
        0x1329_0501,
        supi,
        "ref-1329-n",
        port,
        udm_port,
        pcf_port,
    )
    .await;
    // `settle` waits out any retry too; the sleep is longer than the whole test
    // backoff (20 + 40 + 80 + 160 ms), so a retry would show either way.
    settle_offloaded_sbi(&mut after).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    settle_offloaded_sbi(&mut after).await;
    assert_eq!(
        serving_updates(&seen),
        1,
        "a 404 is not retried: {:?}",
        seen.lock().unwrap()
    );
    let (id, _) = after.ue_auth_state.find_by_supi(supi).expect("restored");
    crash(&mut after, id);
}

/// **#1329 follow-up, review MINOR 2.** A failing serving-AMF update does not hold its
/// session's key through its backoff: the restored UE's Service Request re-activates
/// the session at once, between the update's tries, instead of after all of them. The
/// SMF answers each update `503` with `Retry-After: 1`, which is honoured but capped
/// (300 ms in tests), so the update keeps failing for about 1.2 s.
///
/// REVERT-VERIFIED: with the backoff slept inside the keyed job, the ACTIVATING
/// reaches the SMF only after the fifth update; with only the first backoff slept
/// inside it (then re-queued), the ACTIVATING is a backoff late.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_request_s_activating_is_not_held_behind_a_failing_serving_update() {
    let (_smf, port, seen, arrivals) = scripted_smf(|_| {
        nextgcore_sbi::message::SbiResponse::with_status(503).with_header("Retry-After", "1")
    })
    .await;
    let (_udm, udm_port, _) = fake_activating_smf().await;
    let (_pcf, pcf_port, _) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    // The SBI client would keep every request to this SMF back for the whole Retry-After
    // (#2922). The AMF's own backoff, shorter in tests, is what is looked at here.
    nextgcore_sbi::set_shed_policy_override(nextgcore_sbi::overload::ShedPolicy::Never);
    crate::context::amf_context_init(64, 1024, 4096);
    let (sr_id, tmsi, supi) = (13_290_603u64, 0x1329_0601u32, "imsi-001010001329601");
    let (mut after, original) = restarted_with(
        13_290_601,
        tmsi,
        supi,
        "ref-1329-s",
        port,
        udm_port,
        pcf_port,
    )
    .await;
    let (_, restored) = after.ue_auth_state.find_by_supi(supi).expect("restored");
    after.forced_amf_ue_ngap_id = Some(sr_id);
    let nas = protected_idle_service_request(&restored.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    after
        .handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    settle_until(&mut after, || serving_updates(&seen) >= 5).await;

    let calls = seen.lock().unwrap().clone();
    let updates: Vec<usize> = calls
        .iter()
        .enumerate()
        .filter(|(_, (_, b))| b.contains("servingNfId"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(updates.len(), 5, "a 503 is retried, 5 tries: {calls:?}");
    let activating = calls
        .iter()
        .position(|(uri, body)| {
            uri.contains("/sm-contexts/ref-1329-s/modify") && body.contains("ACTIVATING")
        })
        .unwrap_or_else(|| panic!("the session is re-activated: {calls:?}"));
    assert!(
        activating < updates[1],
        "the ACTIVATING goes out during the first backoff, not after the update gives up: \
         {calls:?}"
    );
    let arrived = arrivals.lock().unwrap().clone();
    let at = |what: &str| -> Vec<std::time::Instant> {
        arrived
            .iter()
            .filter(|(w, _)| *w == what)
            .map(|(_, t)| *t)
            .collect()
    };
    let (times, activated) = (at("serving"), at("activating"));
    let gap = times[1] - times[0];
    assert!(
        gap >= Duration::from_millis(250) && gap < Duration::from_millis(900),
        "Retry-After honoured, capped at 300 ms: {gap:?}"
    );
    // Review of #1344, MINOR 1: not even one backoff late. Held through the first
    // backoff (300 ms) the ACTIVATING would still precede the second update.
    let late = activated[0].saturating_duration_since(times[0]);
    assert!(
        late < Duration::from_millis(150),
        "the ACTIVATING does not wait out the first backoff: {late:?} after the first update"
    );
    nextgcore_sbi::reset_shed_policy_override();
    let ue = after.ue_auth_state.get(sr_id).expect("resumed");
    assert!(!ue.cm_idle, "CM-CONNECTED again");
    crash(&mut after, sr_id);
}

/// **#1329 follow-up, review MINOR 3.** A restore of many UEs while their SMF is
/// blackholed (it accepts and never answers) holds at most the restore's share of the
/// offload's permits, so a regular offloaded exchange still runs at once.
///
/// REVERT-VERIFIED: without the restore limits all 16 permits hang on the SMF and the
/// regular exchange waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_with_its_smf_blackholed_leaves_the_offload_to_regular_signalling() {
    const UES: u64 = 20;
    let (_blackhole, port) = super::handler_tests::hanging_smf();
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let supi = |i: u64| format!("imsi-0010100013297{i:02}");
    let backend = Arc::new(MemoryBackend::default());
    let mut before = storing_server(&backend).await;
    for i in 0..UES {
        seed_registered_ue(
            &mut before,
            13_290_700 + i,
            0x1329_0700 + i as u32,
            &supi(i),
            &format!("ref-1329-b{i}"),
            port,
            false,
        );
    }
    store_now(&mut before).await;
    for i in 0..UES {
        crash(&mut before, 13_290_700 + i);
    }
    drop(before);
    let alone = Arc::new(MemoryBackend::default());
    for i in 0..UES {
        alone
            .put(&backend.get(&supi(i)).expect("stored"))
            .expect("put");
    }
    let mut after = storing_server(&alone).await;
    open_with(&mut after, Arc::clone(&alone) as Arc<dyn UeContextBackend>).await;
    let restored: Vec<u64> = (0..UES)
        .filter_map(|i| after.ue_auth_state.find_by_supi(&supi(i)).map(|(id, _)| id))
        .collect();
    assert_eq!(restored.len() as u64, UES, "all restored");
    // Let the restore's updates reach the blackholed SMF.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let held = after.sbi_offload.in_flight();
    assert!(
        held > 0 && held <= super::super::RESTORE_PEER_UPDATES_MAX,
        "the restore holds at most its share of the permits: {held}"
    );

    let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&ran);
    after.sbi_offload.spawn(async move {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        None
    });
    let started = std::time::Instant::now();
    while !ran.load(std::sync::atomic::Ordering::SeqCst)
        && started.elapsed() < Duration::from_secs(2)
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        ran.load(std::sync::atomic::Ordering::SeqCst)
            && started.elapsed() < Duration::from_millis(500),
        "a regular exchange runs at once: {:?}",
        started.elapsed()
    );
    for id in restored {
        crash(&mut after, id);
    }
}

/// **#1329 review.** The restart case through a REGISTRATION REQUEST as the UE's first
/// message (a periodic registration update): the UDM and the PCF get this process's
/// addresses, once, and the 5G-GUTI keeps this AMF's unchanged GUAMI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_ue_s_registration_gives_the_udm_and_the_pcf_this_amf() {
    let (_smf, port, _seen) = fake_activating_smf().await;
    let (_udm, udm_port, udm_seen) = fake_activating_smf().await;
    let (_pcf, pcf_port, pcf_seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let (tmsi, supi) = (0x1329_0401u32, "imsi-001010001329401");
    let (mut after, original) = restarted_with(
        13_290_401,
        tmsi,
        supi,
        "ref-1329-g",
        port,
        udm_port,
        pcf_port,
    )
    .await;
    after.sent_ngap = Some(Vec::new());
    let rr =
        guti_registration_request(crate::gmm_build::registration_type::PERIODIC_UPDATING, tmsi);
    let nas =
        protected_initial_registration(&original.amf_ue, &rr, &rr, original.amf_ue.ul_count + 1);
    after
        .handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut after).await;
    }
    let udm = udm_seen.lock().unwrap().clone();
    let uecm = udm
        .iter()
        .filter(|(uri, _)| {
            uri.ends_with(&format!(
                "/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access"
            ))
        })
        .count();
    assert_eq!(
        uecm, 1,
        "one UECM registration with this process's deregCallbackUri: {udm:?}"
    );
    let pcf = pcf_seen.lock().unwrap().clone();
    assert!(
        pcf.iter()
            .any(|(uri, _)| uri
                .ends_with("/npcf-am-policy-control/v1/policies/am-ref-1329-g/update")),
        "the AM policy association notifies this AMF: {pcf:?}"
    );
    let (id, ue) = after.ue_auth_state.find_by_supi(supi).expect("registered");
    assert!(!ue.peers_stale && !ue.taken_over, "owed once");
    assert_eq!(
        (
            ue.amf_ue.next_guti.amf_set_id,
            ue.amf_ue.next_guti.amf_pointer
        ),
        (
            original.amf_ue.current_guti.amf_set_id,
            original.amf_ue.current_guti.amf_pointer
        ),
        "the GUAMI is unchanged: no takeover reallocation"
    );
    crash(&mut after, id);
}

/// **#686.** A UE CM-CONNECTED when stored has no NG connection after the restart: it is
/// released as an NG Reset would release it (TS 23.502 §4.2.6). Its session's user plane
/// is DEACTIVATED at the stored SMF, so downlink data is buffered and pages the UE, and
/// the UE is CM-IDLE, supervised and pageable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_connected_when_stored_is_restored_idle_with_its_user_plane_deactivated() {
    let (_smf, port, seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let (old_id, tmsi) = (6_860_201u64, 0x0686_0201u32);
    let supi = "imsi-001010000686201";

    let mut before = storing_server(&backend).await;
    seed_registered_ue(&mut before, old_id, tmsi, supi, "ref-686-b", port, true);
    store_now(&mut before).await;
    assert!(backend.get(supi).expect("stored").cm_connected);
    crash(&mut before, old_id);
    drop(before);

    let backend = only(&backend, supi);
    let mut after = storing_server(&backend).await;
    open_with(
        &mut after,
        Arc::clone(&backend) as Arc<dyn UeContextBackend>,
    )
    .await;
    settle_offloaded_sbi(&mut after).await;
    let (new_id, restored) = after.ue_auth_state.find_by_supi(supi).expect("restored");
    assert!(restored.cm_idle, "CM-IDLE: no NG connection survived");
    assert!(
        restored.reachability.is_some(),
        "mobile reachable timer runs"
    );
    assert!(
        crate::namf_server::ue_pageable(&restored.amf_ue),
        "an N1N2MessageTransfer for it pages it"
    );
    let calls = seen.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|(uri, body)| uri.contains("/sm-contexts/ref-686-b/modify")
                && body.contains("DEACTIVATED")),
        "the user plane is deactivated at the stored SMF: {calls:?}"
    );
    crash(&mut after, new_id);
}

/// A backend recording each write and delete, by SUPI, over a [`MemoryBackend`].
///
/// The UE store is process-global, so a sweep also sees UEs other tests hold; the
/// assertions below only look at this test's SUPI.
#[derive(Default)]
struct RecordingBackend {
    inner: MemoryBackend,
    ops: std::sync::Mutex<Vec<(&'static str, String)>>,
}

impl RecordingBackend {
    fn ops_for(&self, supi: &str) -> Vec<&'static str> {
        self.ops
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, s)| s == supi)
            .map(|(op, _)| *op)
            .collect()
    }
}

impl UeContextBackend for RecordingBackend {
    fn claim(&self, rec: &StoredUeContext) -> Result<(), String> {
        self.ops.lock().unwrap().push(("claim", rec.supi.clone()));
        self.inner.claim(rec)
    }
    fn put(&self, rec: &StoredUeContext) -> Result<Written, String> {
        self.ops.lock().unwrap().push(("put", rec.supi.clone()));
        self.inner.put(rec)
    }
    fn delete(&self, supi: &str, amf_instance_id: &str) -> Result<(), String> {
        self.ops.lock().unwrap().push(("delete", supi.to_string()));
        self.inner.delete(supi, amf_instance_id)
    }
    fn owner(&self, supi: &str) -> Result<Option<String>, String> {
        self.inner.owner(supi)
    }
    fn load(&self, amf_instance_id: &str) -> Result<Vec<StoredUeContext>, String> {
        self.inner.load(amf_instance_id)
    }
    fn take_over(
        &self,
        s_tmsi: super::super::ue_context_store::STmsi,
        to_instance: &str,
        verifies: &dyn Fn(&StoredUeContext) -> bool,
    ) -> Result<Option<StoredUeContext>, String> {
        self.inner.take_over(s_tmsi, to_instance, verifies)
    }
}

/// **#686.** What the sweep writes for a UE:
/// - once when stable;
/// - nothing more while it is unchanged, and nothing before the sweep interval;
/// - again when it changes;
/// - nothing while a NAS procedure is in flight (its last stable record stays);
/// - a delete once the UE is no longer held.
#[tokio::test]
async fn the_sweep_writes_changes_only_and_deletes_ues_no_longer_held() {
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(RecordingBackend::default());
    let (id, tmsi) = (6_860_301u64, 0x0686_0301u32);
    let supi = "imsi-001010000686301";
    let mut server = test_ngap_server().await;
    server.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    seed_registered_ue(&mut server, id, tmsi, supi, "ref-686-c", 7777, false);

    server.persist_ue_contexts(true);
    server.persist_ue_contexts(true);
    server.persist_ue_contexts(false);
    store_now(&mut server).await;
    assert_eq!(
        backend.ops_for(supi),
        vec!["put"],
        "one write: then unchanged, then not due"
    );
    server
        .ue_auth_state
        .with_mut(id, |s| s.amf_ue.dl_count += 1);
    store_now(&mut server).await;
    assert_eq!(backend.ops_for(supi), vec!["put", "put"], "changed");

    server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.dl_count += 1;
        s.retx = Some(NasRetx {
            timer: NasProcTimer::T3550,
            deadline: Instant::now() + Duration::from_secs(6),
            retries: 0,
            ngap_pdu: Vec::new(),
            nas: RetxNas::Plain,
        });
    });
    store_now(&mut server).await;
    assert_eq!(
        backend.ops_for(supi),
        vec!["put", "put"],
        "mid-procedure: kept as last stored"
    );
    assert_eq!(
        backend.inner.get(supi).expect("stored").security.dl_count,
        0x0103
    );

    crash(&mut server, id);
    store_now(&mut server).await;
    assert_eq!(backend.ops_for(supi), vec!["put", "put", "delete"]);
    assert!(backend.inner.get(supi).is_none(), "deleted");
}

/// #1518 (#1625 review M-1, m-1): a record written before #1518 (no
/// `callback_tokens`, no key, untokened associations) restores marked, with no key,
/// so its peers' token-less URIs are served for it alone; a rewrite of the record
/// keeps the marker; and the encoding without the new members still decodes. A
/// record written since restores unmarked, with its key. Database-free: the
/// in-memory backend.
///
/// REVERT-VERIFIED: forcing `pre_1518_callbacks = false` on restore, or writing
/// `callback_tokens: true` unconditionally, fails this.
#[tokio::test]
async fn a_pre_1518_record_restores_marked_and_keeps_its_marker_1518() {
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let (id, tmsi, supi) = (6_861_518u64, 0x0686_1518u32, "imsi-001010000615181");
    let mut before = storing_server(&backend).await;
    seed_registered_ue(&mut before, id, tmsi, supi, "ref-1518", 7777, false);
    store_now(&mut before).await;
    let written = backend.get(supi).expect("stored");
    assert!(
        written.callback_tokens,
        "a record written since #1518 is marked so"
    );
    assert!(written.sm_context_status_key.is_some());
    crash(&mut before, id);
    drop(before);

    // The record as an AMF before #1518 wrote it, through the old encoding.
    let mut doc = serde_json::to_value(&written).expect("encodes");
    let obj = doc.as_object_mut().expect("object");
    obj.remove("callback_tokens");
    obj.remove("sm_context_status_key");
    // #1748: nor the SDM subscription's token and the kept am-data.
    obj.remove("sdm_notify_token");
    obj.remove("am_data");
    for assoc in ["policy_association", "ue_policy_association"] {
        obj[assoc]
            .as_object_mut()
            .expect("assoc")
            .remove("notify_token");
    }
    for sess in obj["sessions"].as_array_mut().expect("sessions") {
        sess.as_object_mut()
            .expect("session")
            .remove("status_nonce");
    }
    let old: StoredUeContext = serde_json::from_value(doc).expect("the old encoding decodes");
    assert!(!old.callback_tokens && old.sm_context_status_key.is_none());

    let alone = Arc::new(MemoryBackend::default());
    alone.put(&old).expect("put");
    let mut after = storing_server(&alone).await;
    open_with(&mut after, Arc::clone(&alone) as Arc<dyn UeContextBackend>).await;
    let (new_id, restored) = after.ue_auth_state.find_by_supi(supi).expect("restored");
    assert!(restored.amf_ue.pre_1518_callbacks, "restored marked");
    // #1642: the restore's SMF update may mint the UE's key, but its session gets a
    // nonce only from the SMF's 2xx (none here: no SMF answers).
    assert!(
        crate::context::amf_self()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .sess_find_by_psi(new_id, 5)
            .is_some_and(|s| s.sm_context_status_nonce.is_none()),
        "no nonce without the SMF's 2xx"
    );
    assert!(restored.amf_ue.policy_association.notify_token.is_none());

    // m-1: a rewrite before the UE is moved over keeps the marker.
    store_now(&mut after).await;
    let rewritten = alone.get(supi).expect("rewritten");
    assert!(
        !rewritten.callback_tokens,
        "the rewrite keeps the pre-#1518 marker"
    );
    assert!(rewritten.sessions.iter().all(|s| s.status_nonce.is_none()));

    // #1625 review round 4: a NEW session of this legacy UE is tokened. Its key is
    // minted at that first new session and stored, the CreateSMContext carries the
    // tokened URI, and that session's token-less URI is refused; the legacy
    // session's token-less URI is still served.
    let key = after
        .sm_context_status_key_for_new_session(new_id)
        .expect("minted at the first new session");
    let (_, now) = after.ue_auth_state.find_by_supi(supi).expect("held");
    assert_eq!(
        now.amf_ue.sm_context_status_key.as_deref(),
        Some(key.as_str())
    );
    assert!(
        now.amf_ue.pre_1518_callbacks,
        "its legacy callbacks stay served"
    );
    assert_eq!(
        after
            .sm_context_status_key_for_new_session(new_id)
            .as_deref(),
        Some(key.as_str()),
        "minted once"
    );
    let identity = crate::sbi_path::SmContextIdentity {
        sm_context_status_nonce: Some("n-6".to_string()),
        ..super::super::build_sm_context_identity(Some(&now), None)
    };
    let create = crate::sbi_path::build_create_sm_context_request_for_test(&identity);
    let create: serde_json::Value = serde_json::from_str(
        create
            .http
            .content
            .as_deref()
            .or_else(|| {
                create
                    .http
                    .parts
                    .first()
                    .and_then(|p| std::str::from_utf8(&p.data).ok())
            })
            .unwrap_or("{}"),
    )
    .unwrap_or_default();
    let token6 = crate::sbi_path::sm_context_status_token(&key, 5, "n-6");
    assert_eq!(
        create["smContextStatusUri"],
        crate::sbi_path::sm_context_status_uri(supi, 5, Some(&token6)),
        "the new session's URI is tokened"
    );
    {
        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let mut sess = guard.sess_add(new_id, 6).expect("PSI 6");
        sess.sm_context_status_nonce = Some("n-6".to_string());
        guard.sess_update(&sess);
    }
    let post = |path: String| async move {
        crate::namf_server::test_namf_request_handler(
            nextgcore_sbi::message::SbiRequest::post(path)
                .with_json_body(&serde_json::json!({"statusInfo": {"resourceStatus": "ACTIVE"}}))
                .expect("json"),
        )
        .await
        .status
    };
    assert_eq!(
        post(format!("/namf-callback/v1/{supi}/sm-context-status/6")).await,
        404,
        "the new session is not reached without its token"
    );
    assert_eq!(
        post(format!("/namf-callback/v1/{supi}/sm-context-status/5")).await,
        204,
        "the legacy session's token-less URI is still served"
    );
    assert_eq!(
        post(format!(
            "/namf-callback/v1/{supi}/6/sm-context-status/{}",
            crate::sbi_path::sm_context_status_token(&key, 6, "n-6")
        ))
        .await,
        204
    );

    // A record written since #1518 restores unmarked, with its key.
    let new = super::super::ue_context_store::restored_ue_for_tests(9, &written).expect("restores");
    assert!(!new.amf_ue.pre_1518_callbacks);
    assert_eq!(
        new.amf_ue.sm_context_status_key,
        written.sm_context_status_key
    );
}

/// **#686.** Only this AMF instance's records of the current format, whose 5G-GUTI this
/// AMF serves and whose SUPI it does not already hold, are restored. A record
/// written by another AMF instance waits for the AMF Set takeover (TS 23.501 §5.21.2.3),
/// which updates the UDM first. Skipped records stay in the store.
#[tokio::test]
async fn records_of_another_amf_instance_or_version_are_not_restored() {
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let mut before = storing_server(&backend).await;
    seed_registered_ue(
        &mut before,
        6_860_401,
        0x0686_0401,
        "imsi-001010000686401",
        "ref-686-d",
        7777,
        false,
    );
    store_now(&mut before).await;
    crash(&mut before, 6_860_401);
    let mut rec: StoredUeContext = backend.get("imsi-001010000686401").expect("stored");
    let mut other = rec.clone();
    other.supi = "imsi-001010000686402".to_string();
    other.amf_instance_id = "00000000-0000-4000-8000-000000000686".to_string();
    let mut old = rec.clone();
    old.supi = "imsi-001010000686403".to_string();
    old.version = RECORD_VERSION + 1;
    let mut unserved = rec.clone();
    unserved.supi = "imsi-001010000686405".to_string();
    unserved.guti.amf_pointer = 0x2B;
    let mut held = rec.clone();
    held.supi = "imsi-001010000686406".to_string();
    rec.supi = "imsi-001010000686404".to_string();
    rec.guti.tmsi = 0x0686_0404;

    let mut after = restoring_server().await;
    // A UE this AMF already holds (it registered again before the record was read).
    let mut live = idle_ue_with_security(6_860_406, 0x0686_0406);
    live.amf_ue.supi = Some(held.supi.clone());
    after.ue_auth_state.insert(6_860_406, live);
    let summary = after
        .restore_ue_contexts(vec![other, old, unserved, held, rec.clone()])
        .await;
    assert_eq!(summary.restored.len(), 1, "{summary:?}");
    assert_eq!(summary.skipped, 4);
    assert!(
        after
            .ue_auth_state
            .find_by_supi("imsi-001010000686405")
            .is_none(),
        "a GUTI of an AMF this one is not"
    );
    assert_eq!(
        after
            .ue_auth_state
            .snapshot()
            .iter()
            .filter(|(_, s)| s.amf_ue.supi.as_deref() == Some("imsi-001010000686406"))
            .count(),
        1,
        "a SUPI already held is not restored a second time"
    );
    after.ue_auth_state.remove(6_860_406);
    assert!(after
        .ue_auth_state
        .find_by_supi("imsi-001010000686402")
        .is_none());
    assert!(after
        .ue_auth_state
        .find_by_supi("imsi-001010000686403")
        .is_none());
    let (id, _) = after
        .ue_auth_state
        .find_by_supi("imsi-001010000686404")
        .expect("this instance's record");
    crash(&mut after, id);
}

/// The record survives the BSON encoding the MongoDB backend stores, and its `Debug`
/// carries no key material (#861).
#[tokio::test]
async fn a_record_round_trips_through_bson_and_debug_shows_no_keys() {
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let mut server = storing_server(&backend).await;
    seed_registered_ue(
        &mut server,
        6_860_501,
        0x0686_0501,
        "imsi-001010000686501",
        "ref-686-e",
        7777,
        false,
    );
    store_now(&mut server).await;
    crash(&mut server, 6_860_501);
    let rec = backend.get("imsi-001010000686501").expect("stored");
    let bson = nextgcore_dbi::mongodb::bson::to_bson(&rec).expect("encodes");
    let back: StoredUeContext = nextgcore_dbi::mongodb::bson::from_bson(bson).expect("decodes");
    assert!(back == rec, "BSON round trip");
    let shown = format!("{rec:?}");
    assert!(
        !shown.contains("17, 17") && !shown.contains("51, 51") && !shown.contains("kamf"),
        "{shown}"
    );
}

/// **#686 across a real MongoDB.** Put, load (by instance) and delete through
/// [`super::super::ue_context_store::MongoBackend`], in the MongoDB at
/// `NEXTG_TEST_MONGO_URI`, else in a `mongo:6.0` container. Without docker it is skipped,
/// except where `NEXTGCORE_DOCKER_REQUIRED` is set (CI).
#[test]
fn the_mongodb_backend_stores_loads_and_deletes() {
    use super::super::ue_context_store::MongoBackend;
    let container = match std::env::var("NEXTG_TEST_MONGO_URI") {
        Ok(uri) => mongo::Mongo::at(uri),
        Err(_) => match mongo::Mongo::start() {
            Some(container) => container,
            None => return,
        },
    };
    let uri = container.uri.clone();
    let backend = (0..60)
        .find_map(|_| MongoBackend::connect(&uri).ok())
        .expect("connects");
    let rec = StoredUeContext {
        version: RECORD_VERSION,
        amf_instance_id: "00000000-0000-4000-8000-0000006860aa".to_string(),
        supi: "imsi-001010000686601".to_string(),
        suci: String::new(),
        gpsi: None,
        pei: None,
        imeisv: None,
        msisdn: Vec::new(),
        home_plmn_id: Default::default(),
        guti: crate::context::Guti5gs {
            tmsi: 0x0686_0601,
            ..Default::default()
        },
        tai: Default::default(),
        cgi: Default::default(),
        location_timestamp: 0,
        access_type: 1,
        registration_type: 1,
        requested_nssai: Vec::new(),
        slice_mapping: Default::default(),
        allowed_nssai: vec![crate::context::SNssai {
            sst: 1,
            sd: Some(SLICE_SD),
        }],
        rejected_nssai: Vec::new(),
        slices_changed: false,
        ue_ambr: Default::default(),
        am_policy: None,
        assigned_tacs: Vec::new(),
        gmm_capability: Default::default(),
        ue_security_capability: Default::default(),
        ue_network_capability: Default::default(),
        redcap_indication: false,
        priority_subscription: false,
        admissions: Vec::new(),
        slice_admission_granted: false,
        racs_supported: false,
        ue_radio_capability_id: None,
        ue_radio_capability_id_known_to_ue: false,
        ue_radio_capability_for_paging: Vec::new(),
        assigned_ebis: Vec::new(),
        uecm_dereg_token: Some("tok".to_string()),
        uecm_guami: None,
        udm_synchronized: None,
        sm_context_status_key: None,
        callback_tokens: false,
        sdm_subscription_id: None,
        sdm_subscription_udm: None,
        authentication_result: None,
        sdm_notify_token: None,
        am_data: None,
        smf_select_data: None,
        smsf: None,
        smsf_named: None,
        wants_sms: false,
        mico: None,
        extended_drx: None,
        slice_information: None,
        policy_association: Default::default(),
        ue_policy_association: Default::default(),
        security: super::super::ue_context_store::StoredSecurity {
            nas_ksi: 1,
            nas_tsc: 0,
            nas_ue_ksi: 1,
            nas_ue_tsc: 0,
            kamf: vec![0x33; 32],
            knas_int: vec![0x11; 16],
            knas_enc: vec![0x22; 16],
            kgnb: vec![0; 32],
            nh: vec![0; 32],
            nhcc: 0,
            selected_int_algorithm: 2,
            selected_enc_algorithm: 2,
            eps_nas_algorithms: None,
            ul_count: 4,
            ul_count_established: true,
            dl_count: 0x0102,
        },
        sessions: Vec::new(),
        cm_connected: false,
    };
    backend.put(&rec).expect("put");
    let mut changed = rec.clone();
    changed.security.dl_count = 0x0103;
    backend.put(&changed).expect("replace");
    let loaded = backend.load(&rec.amf_instance_id).expect("load");
    assert_eq!(loaded.len(), 1);
    assert!(loaded[0] == changed, "the replaced record");
    // #3164: a write or delete that is done late changes nothing.
    backend.next_write_is_late();
    assert_eq!(
        backend.put(&rec),
        Ok(Written::Stored),
        "a newer one is there"
    );
    backend.next_write_is_late();
    backend.delete(&rec.supi, &rec.amf_instance_id).unwrap();
    let loaded = backend.load(&rec.amf_instance_id).expect("load");
    assert!(loaded[0] == changed, "the newer record stays");
    // The next process of this AMF replaces it, whatever its own count.
    let restarted = MongoBackend::connect(&uri).expect("connects");
    assert_eq!(restarted.put(&changed), Ok(Written::Stored));
    assert_eq!(restarted.load(&rec.amf_instance_id).unwrap().len(), 1);
    assert!(backend
        .load("00000000-0000-4000-8000-0000006860bb")
        .expect("load other")
        .is_empty());
    // #686 PR 2: another AMF of the set claims it by 5G-S-TMSI, once.
    const PEER: &str = "00000000-0000-4000-8000-0000006860cc";
    let s_tmsi = (
        changed.guti.amf_set_id,
        changed.guti.amf_pointer,
        changed.guti.tmsi,
    );
    assert!(backend
        .take_over((s_tmsi.0, s_tmsi.1, s_tmsi.2 + 1), PEER, &|_| true)
        .expect("lookup")
        .is_none());
    let claimed = backend
        .take_over(s_tmsi, PEER, &|_| true)
        .expect("lookup")
        .expect("claimed");
    assert_eq!(claimed.amf_instance_id, PEER);
    assert!(claimed.security == changed.security, "the stored context");
    assert!(
        backend
            .take_over(s_tmsi, PEER, &|_| true)
            .expect("lookup")
            .is_none(),
        "once"
    );
    assert_eq!(
        backend.load(PEER).expect("load").len(),
        1,
        "it names the claimer"
    );
    assert!(backend.load(&rec.amf_instance_id).expect("load").is_empty());
    backend
        .delete(&rec.supi, &rec.amf_instance_id)
        .expect("delete");
    assert_eq!(
        backend.load(PEER).expect("load").len(),
        1,
        "#1185 review M1: the old owner's delete leaves the new owner's record"
    );
    assert_eq!(
        backend.put(&changed).expect("put"),
        Written::Lost,
        "and its write is refused as lost"
    );
    assert_eq!(
        backend.owner(&rec.supi).expect("owner").as_deref(),
        Some(PEER)
    );
    backend.delete(&rec.supi, PEER).expect("delete");
    assert!(backend.load(PEER).expect("load").is_empty());
    // What is done late does not bring the UE back, not from the process before either.
    assert_eq!(restarted.put(&changed), Ok(Written::Stored), "deleted here");
    restarted
        .delete(&rec.supi, &rec.amf_instance_id)
        .expect("delete");
    for late in [&restarted, &backend] {
        late.next_write_is_late();
        late.put(&rec).expect("a tombstone is there");
        assert_eq!(late.owner(&rec.supi), Ok(None));
    }
    assert!(backend
        .take_over(s_tmsi, PEER, &|_| true)
        .expect("lookup")
        .is_none());
    let (mut theirs, mut long) = (
        changed.clone(),
        MongoBackend::connect(&uri).expect("connects"),
    );
    theirs.amf_instance_id = PEER.to_string();
    long.runs_for_long();
    assert_eq!(long.put(&theirs), Ok(Written::Stored), "another AMF");
    assert_eq!(restarted.put(&changed), Ok(Written::Lost));
    // The UE registers there: the record is that AMF's, and the other one's write is lost.
    assert_eq!(restarted.claim(&changed), Ok(()));
    let owner = restarted.owner(&rec.supi).expect("owner");
    assert_eq!(owner, Some(rec.amf_instance_id.clone()));
    assert_eq!(long.put(&theirs), Ok(Written::Lost));
    assert_eq!(long.claim(&theirs), Ok(()));
    assert_eq!(restarted.put(&changed), Ok(Written::Lost));
    long.delete(&rec.supi, PEER).expect("delete");
    assert_eq!(long.owner(&rec.supi), Ok(None));
    assert_eq!(restarted.put(&changed), Ok(Written::Stored), "back again");

    // The counter of the runs is lost. The next process still replaces the record.
    let runs = nextgcore_dbi::Store::connect(&uri).expect("connects");
    let runs = runs.collection("amf_ue_context_runs");
    let lost = runs.delete_one(nextgcore_dbi::mongodb::bson::doc! { "_id": "runs" });
    assert_eq!(lost.expect("deleted").deleted_count, 1);
    let next = MongoBackend::connect(&uri).expect("connects");
    let mut newer = changed.clone();
    newer.security.dl_count += 1;
    assert_eq!(next.put(&newer), Ok(Written::Stored));
    let held = next.load(&rec.amf_instance_id).expect("load");
    assert_eq!(held[0].security.dl_count, newer.security.dl_count);
}

/// Only a 5G-GUTI of a served GUAMI can bring its UE back to this AMF: a record whose
/// GUTI names another AMF (the GUAMI configuration changed) is not restored.
#[test]
fn a_guti_is_served_only_under_a_served_guami() {
    let served = vec![fixture_guami()];
    let mut guti = crate::context::Guti5gs {
        plmn_id: crate::context::PlmnId::new("001", "01"),
        amf_region_id: 0x02,
        amf_set_id: 0x155,
        amf_pointer: 0x2A,
        tmsi: 1,
    };
    assert!(guti_served(&served, &guti));
    assert!(guti_served(&[], &guti), "no GUAMI configured: any");
    guti.amf_pointer = 0x2B;
    assert!(!guti_served(&served, &guti), "another AMF Pointer");
    guti.amf_pointer = 0x2A;
    guti.amf_set_id = 0x156;
    assert!(!guti_served(&served, &guti), "another AMF Set");
    guti.amf_set_id = 0x155;
    guti.plmn_id = crate::context::PlmnId::new("001", "02");
    assert!(!guti_served(&served, &guti), "another PLMN");
}

/// A backend refusing the first `fail` writes and deletes, then storing.
struct FlakyBackend {
    inner: MemoryBackend,
    fail: std::sync::atomic::AtomicUsize,
}

impl FlakyBackend {
    fn refusing(fail: usize) -> Self {
        Self {
            inner: MemoryBackend::default(),
            fail: std::sync::atomic::AtomicUsize::new(fail),
        }
    }

    fn refuse(&self) -> Result<(), String> {
        let left = self.fail.load(std::sync::atomic::Ordering::SeqCst);
        if left > 0 {
            self.fail
                .store(left - 1, std::sync::atomic::Ordering::SeqCst);
            return Err("store unavailable".to_string());
        }
        Ok(())
    }
}

impl UeContextBackend for FlakyBackend {
    fn claim(&self, rec: &StoredUeContext) -> Result<(), String> {
        if rec.supi == FLAKY_SUPI {
            self.refuse()?;
        }
        self.inner.claim(rec)
    }
    fn put(&self, rec: &StoredUeContext) -> Result<Written, String> {
        if rec.supi == FLAKY_SUPI {
            self.refuse()?;
        }
        self.inner.put(rec)
    }
    fn delete(&self, supi: &str, amf_instance_id: &str) -> Result<(), String> {
        if supi == FLAKY_SUPI {
            self.refuse()?;
        }
        self.inner.delete(supi, amf_instance_id)
    }
    fn owner(&self, supi: &str) -> Result<Option<String>, String> {
        self.inner.owner(supi)
    }
    fn load(&self, amf_instance_id: &str) -> Result<Vec<StoredUeContext>, String> {
        self.inner.load(amf_instance_id)
    }
    fn take_over(
        &self,
        s_tmsi: super::super::ue_context_store::STmsi,
        to_instance: &str,
        verifies: &dyn Fn(&StoredUeContext) -> bool,
    ) -> Result<Option<StoredUeContext>, String> {
        self.inner.take_over(s_tmsi, to_instance, verifies)
    }
}

const FLAKY_SUPI: &str = "imsi-001010000686701";

/// **#1176 review m1.** A write or delete the store refused is retried by the next sweep.
/// Without that, an unchanged UE would stay unstored after a store blip, and a refused
/// delete would leave a record that a restart restores as a registered UE.
#[tokio::test]
async fn a_refused_write_or_delete_is_retried_by_the_next_sweep() {
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(FlakyBackend::refusing(1));
    let id = 6_860_701u64;
    let mut server = restoring_server().await;
    server.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    seed_registered_ue(
        &mut server,
        id,
        0x0686_0701,
        FLAKY_SUPI,
        "ref-686-g",
        7777,
        false,
    );

    store_now(&mut server).await;
    assert!(
        backend.inner.get(FLAKY_SUPI).is_none(),
        "the first write was refused"
    );
    store_now(&mut server).await;
    assert!(
        backend.inner.get(FLAKY_SUPI).is_some(),
        "the unchanged UE is written by the next sweep"
    );

    backend.fail.store(1, std::sync::atomic::Ordering::SeqCst);
    crash(&mut server, id);
    store_now(&mut server).await;
    assert!(
        backend.inner.get(FLAKY_SUPI).is_some(),
        "the delete was refused"
    );
    store_now(&mut server).await;
    assert!(
        backend.inner.get(FLAKY_SUPI).is_none(),
        "the delete is sent again by the next sweep"
    );
}

/// **#1176 review m3.** A registered UE is stored only in a state worth restoring. These
/// are not:
/// - an unauthenticated emergency registration, which has no key hierarchy (TS 33.501
///   §10.2.2);
/// - a registration update being answered;
/// - a UE without a NAS security context.
///
/// A restore marks the security context available, so storing either of those would
/// restore one that does not exist.
#[tokio::test]
async fn ues_in_a_state_not_worth_restoring_are_not_written() {
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(RecordingBackend::default());
    let mut server = restoring_server().await;
    server.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    let cases: [(u64, &str, fn(&mut UeNasContext)); 3] = [
        (6_860_801, "imsi-001010000686801", |s| {
            s.amf_ue.unauthenticated_emergency = true
        }),
        (6_860_802, "imsi-001010000686802", |s| {
            s.registration_session_ies = Some(ServiceRequestSessionIes::default())
        }),
        (6_860_803, "imsi-001010000686803", |s| {
            s.amf_ue.security_context_available = false
        }),
    ];
    for (id, supi, unworthy) in cases {
        seed_registered_ue(&mut server, id, id as u32, supi, "ref-686-h", 7777, false);
        server.ue_auth_state.with_mut(id, unworthy);
    }
    store_now(&mut server).await;
    for (id, supi, _) in cases {
        assert!(backend.ops_for(supi).is_empty(), "{supi} is not stored");
        crash(&mut server, id);
    }
}

/// A server of the fixture's AMF Set under another AMF Pointer (0x2B): another AMF of
/// the set, the one a UE of the failed 0x2A AMF is sent to (TS 23.501 §5.21.2.3).
async fn set_peer_server(backend: &Arc<MemoryBackend>) -> NgapServer {
    let mut server = test_ngap_server().await;
    server.served_guami_override = Some(vec![(
        crate::context::PlmnId::new("001", "01"),
        0x02,
        0x155,
        0x2B,
    )]);
    server.attach_ue_context_store(Arc::clone(backend) as Arc<dyn UeContextBackend>);
    server
}

/// What `amf_ue` stored, as the failed AMF instance `dead` wrote it.
fn stored_by(backend: &MemoryBackend, supi: &str, dead: &str) -> StoredUeContext {
    let mut rec = backend.get(supi).expect("stored");
    rec.amf_instance_id = dead.to_string();
    backend.force(rec.clone());
    rec
}

const DEAD_AMF: &str = "00000000-0000-4000-8000-00000000dead";

/// **#686 PR 2, TS 23.501 §5.21.2.3.** The UE of an AMF that failed comes back with a
/// SERVICE REQUEST to another AMF of its AMF Set. That AMF:
/// - claims the UE's stored context (the record now names it);
/// - verifies the request under the stored keys;
/// - registers with the UDM as the serving AMF, under its own nfInstanceId
///   (TS 29.503 §5.3.2.2.2), and keeps the new `deregCallbackUri` token;
/// - tells the SMF holding the session that it serves it (`servingNfId`,
///   `smContextStatusUri`, TS 29.502 Table 6.1.6.2.2-1), BEFORE the session's
///   ACTIVATING;
/// - owes, and starts, a 5G-GUTI reallocation to its own GUAMI ("shall not use old GUAMI
///   to allocate 5G-GUTI").
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_of_a_failed_amf_is_taken_over_by_its_service_request() {
    let (_smf, port, seen) = fake_activating_smf().await;
    let (_selected, selected_port, selected_seen) = fake_activating_smf().await;
    let (_udm, udm_port, udm_seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(selected_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let (old_id, tmsi) = (6_860_901u64, 0x0686_0901u32);
    let supi = "imsi-001010000686901";

    // The failed AMF (pointer 0x2A) stored the UE, then went away.
    let mut failed = storing_server(&backend).await;
    seed_registered_ue(&mut failed, old_id, tmsi, supi, "ref-686-t", port, false);
    let original = failed.ue_auth_state.get(old_id).expect("seeded");
    store_now(&mut failed).await;
    crash(&mut failed, old_id);
    drop(failed);
    let backend = only(&backend, supi);
    stored_by(&backend, supi, DEAD_AMF);

    let mut peer = set_peer_server(&backend).await;
    peer.udm_override = Some(("127.0.0.1".to_string(), udm_port));
    peer.sent_ngap = Some(Vec::new());
    let nas = protected_idle_service_request(&original.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    peer.handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut peer).await;
    }

    let instance = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf);
    assert_eq!(
        backend.get(supi).expect("record").amf_instance_id,
        instance,
        "the stored context is claimed"
    );
    let (id, ue) = peer.ue_auth_state.find_by_supi(supi).expect("taken over");
    assert!(
        !ue.cm_idle,
        "the Service Request was verified and the UE is connected"
    );
    assert!(!ue.taken_over, "the peer updates went out once");

    let udm = udm_seen.lock().unwrap().clone();
    let put = udm
        .iter()
        .find(|(uri, _)| {
            uri.contains(&format!(
                "/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access"
            ))
        })
        .unwrap_or_else(|| panic!("UECM registration at the UDM: {udm:?}"));
    let body: serde_json::Value = serde_json::from_str(&put.1).expect("json");
    assert_eq!(body["amfInstanceId"], instance, "as the serving AMF");
    assert_eq!(body["pei"], "imeisv-1234567890123456", "of the device");
    assert!(
        ue.amf_ue.uecm_dereg_token.as_deref() != original.amf_ue.uecm_dereg_token.as_deref()
            && ue.amf_ue.uecm_dereg_token.is_some(),
        "the accepted registration's token is the UE's"
    );
    let guami = ue.amf_ue.uecm_guami.as_ref().expect("kept with the token");
    assert_eq!(body["guami"]["amfId"], guami.amf_id.as_str());
    assert_eq!(body["guami"]["plmnId"]["mcc"], guami.mcc.as_str());
    assert_eq!(body["guami"]["plmnId"]["mnc"], guami.mnc.as_str());

    let calls = seen.lock().unwrap().clone();
    let serving = calls
        .iter()
        .position(|(uri, body)| {
            uri.contains("/sm-contexts/ref-686-t/modify") && body.contains("servingNfId")
        })
        .unwrap_or_else(|| panic!("the SMF is told of the new AMF: {calls:?}"));
    let serving_body: serde_json::Value = serde_json::from_str(&calls[serving].1).expect("json");
    assert_eq!(serving_body["servingNfId"], instance);
    assert_eq!(
        serving_body["smContextStatusUri"],
        crate::sbi_path::sm_context_status_uri(
            supi,
            5,
            Some(&crate::sbi_path::sm_context_status_token(
                &format!("smst-{supi}"),
                5,
                &format!("n-{supi}")
            )),
        )
    );
    assert_eq!(
        serving_body["guami"]["amfId"], "02556b",
        "this AMF's GUAMI (pointer 0x2B)"
    );
    let activating = calls
        .iter()
        .position(|(uri, body)| {
            uri.contains("/sm-contexts/ref-686-t/modify") && body.contains("ACTIVATING")
        })
        .unwrap_or_else(|| panic!("the session is re-activated: {calls:?}"));
    assert!(
        serving < activating,
        "the SMF learns of the new AMF first: {calls:?}"
    );
    assert!(selected_seen.lock().unwrap().is_empty(), "no other SMF");
    assert!(ue.guti_reallocation_owed, "a new 5G-GUTI is owed");
    // The gNB set the UE context up: the new 5G-GUTI goes out.
    peer.handle_initial_context_setup_response(1, &ics_response_pdu(id, 512, &[], &[]))
        .await
        .expect("ICS Response");
    let ue = peer.ue_auth_state.get(id).expect("UE");
    assert!(
        !ue.guti_reallocation_owed
            && ue.amf_ue.next_guti.amf_pointer == 0x2B
            && ue.amf_ue.next_guti.tmsi != tmsi,
        "a UE Configuration Update gives it a 5G-GUTI of this AMF's GUAMI"
    );
    assert!(
        matches!(ue.retx.as_ref().map(|r| r.timer), Some(NasProcTimer::T3555)),
        "supervised by T3555"
    );
    crash(&mut peer, id);
}

/// **#686 PR 2.** A takeover claims a record written by ANOTHER AMF instance, and only
/// one whose 5G-S-TMSI matches. Once claimed, the record names the claimer, so the same
/// AMF does not take it over again. A UE with no stored context is processed as before:
/// its SERVICE REQUEST gets SERVICE REJECT #9.
#[tokio::test]
async fn a_takeover_claims_another_instance_s_record_and_without_one_nothing_changes() {
    use super::super::ue_context_store::UeContextBackend as _;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let mut failed = storing_server(&backend).await;
    let (old_id, tmsi, supi) = (6_861_001u64, 0x0686_1001u32, "imsi-001010000686100");
    seed_registered_ue(&mut failed, old_id, tmsi, supi, "ref-686-u", 7777, false);
    store_now(&mut failed).await;
    crash(&mut failed, old_id);
    let backend = only(&backend, supi);
    stored_by(&backend, supi, DEAD_AMF);
    const ME: &str = "00000000-0000-4000-8000-0000000000a1";
    assert!(
        backend
            .take_over((0x155, 0x2A, tmsi + 1), ME, &|_| true)
            .expect("lookup")
            .is_none(),
        "another 5G-S-TMSI"
    );
    assert!(
        backend
            .take_over((0x155, 0x2B, tmsi), ME, &|_| true)
            .expect("lookup")
            .is_none(),
        "another AMF Pointer"
    );
    let claimed = backend
        .take_over((0x155, 0x2A, tmsi), ME, &|_| true)
        .expect("lookup")
        .expect("the failed AMF's record");
    assert_eq!(claimed.amf_instance_id, ME);
    assert_eq!(backend.get(supi).expect("stored").amf_instance_id, ME);
    assert!(
        backend
            .take_over((0x155, 0x2A, tmsi), ME, &|_| true)
            .expect("lookup")
            .is_none(),
        "its own record is not taken over again"
    );

    let mut peer = set_peer_server(&Arc::new(MemoryBackend::default())).await;
    peer.sent_ngap = Some(Vec::new());
    let nas = protected_service_request([0; 4], 0x0686_1099);
    peer.handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    assert!(
        peer.sent_ngap.as_ref().unwrap().is_empty(),
        "held for the lookup"
    );
    for _ in 0..3 {
        settle_offloaded_sbi(&mut peer).await;
    }
    assert!(
        !peer.sent_ngap.as_ref().unwrap().is_empty(),
        "processed as before once nothing was found (SERVICE REJECT #9)"
    );
}

/// **#686 PR 2, TS 23.502 §4.2.2.2.2 step 4.** The UE of a failed AMF comes back with an
/// integrity-protected periodic REGISTRATION REQUEST (TS 24.501 §4.4.6) to another AMF of
/// its set. Its context is taken over, the request is verified, the UDM and the SMF learn
/// of the new AMF, and the Registration Accept's 5G-GUTI is one of this AMF's GUAMI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_of_a_failed_amf_is_taken_over_by_its_registration_request() {
    let (_smf, port, seen) = fake_activating_smf().await;
    let (_udm, udm_port, udm_seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let (old_id, tmsi) = (6_861_101u64, 0x0686_1101u32);
    let supi = "imsi-001010000686111";
    let mut failed = storing_server(&backend).await;
    seed_registered_ue(&mut failed, old_id, tmsi, supi, "ref-686-r", port, false);
    let original = failed.ue_auth_state.get(old_id).expect("seeded");
    store_now(&mut failed).await;
    crash(&mut failed, old_id);
    drop(failed);
    let backend = only(&backend, supi);
    stored_by(&backend, supi, DEAD_AMF);

    let mut peer = set_peer_server(&backend).await;
    peer.udm_override = Some(("127.0.0.1".to_string(), udm_port));
    peer.sent_ngap = Some(Vec::new());
    let rr =
        guti_registration_request(crate::gmm_build::registration_type::PERIODIC_UPDATING, tmsi);
    let nas =
        protected_initial_registration(&original.amf_ue, &rr, &rr, original.amf_ue.ul_count + 1);
    peer.handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut peer).await;
    }
    let (id, ue) = peer.ue_auth_state.find_by_supi(supi).expect("taken over");
    assert!(!ue.cm_idle && !ue.taken_over, "verified, peer updates sent");
    assert_eq!(ue.amf_ue.next_guti.amf_pointer, 0x2B, "this AMF's GUAMI");
    assert_ne!(ue.amf_ue.next_guti.tmsi, tmsi, "a new 5G-TMSI");
    assert!(
        udm_seen
            .lock()
            .unwrap()
            .iter()
            .any(|(uri, _)| uri.contains("registrations/amf-3gpp-access")),
        "UECM registration"
    );
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|(uri, body)| uri.contains("/sm-contexts/ref-686-r/modify")
                && body.contains("servingNfId")),
        "the SMF learns of the new AMF"
    );
    crash(&mut peer, id);
}

/// **#686 PR 2.** No store lookup for a UE this AMF holds, or for an identity of another
/// AMF Set: those take the existing paths at once.
#[tokio::test]
async fn no_takeover_for_a_ue_held_here_or_of_another_amf_set() {
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let mut peer = set_peer_server(&backend).await;
    let tmsi = 0x0686_1201u32;
    let held = protected_service_request([0; 4], tmsi);
    assert_eq!(
        peer.takeover_candidate(&held),
        Some((0x155, 0x2A, tmsi)),
        "a 5G-S-TMSI of this set held by no UE here is looked up"
    );
    let mut ue = idle_registered_ue(6_861_201);
    ue.amf_ue.current_guti.plmn_id = crate::context::PlmnId::new("001", "01");
    ue.amf_ue.current_guti.amf_region_id = 0x02;
    ue.amf_ue.current_guti.tmsi = tmsi;
    peer.ue_auth_state.insert(6_861_201, ue);
    assert_eq!(peer.takeover_candidate(&held), None, "held here");
    peer.ue_auth_state.remove(6_861_201);
    peer.served_guami_override = Some(vec![(
        crate::context::PlmnId::new("001", "01"),
        0x02,
        0x156,
        0x2B,
    )]);
    assert_eq!(peer.takeover_candidate(&held), None, "another AMF Set");
    let off = test_ngap_server().await;
    assert_eq!(off.takeover_candidate(&held), None, "storage off");
}

/// A stand-in NF refusing every request with 500, recording them as (path, body).
async fn refusing_nf() -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Vec<(String, String)>>>,
) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    use nextgcore_sbi::server::{SbiServer as NSbiServer, SbiServerConfig as NSbiCfg};
    let seen: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = NSbiServer::on_listener(NSbiCfg::new(addr), listener);
    server
        .start(move |req: SReq| {
            let sink = Arc::clone(&sink);
            async move {
                sink.lock().unwrap().push((
                    req.header.uri.clone(),
                    req.http.content.clone().unwrap_or_default(),
                ));
                SResp::with_status(500)
            }
        })
        .await
        .expect("stand-in starts");
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (server, addr.port(), seen)
}

/// A stand-in UDM that answers 500 to an SDM subscribe and 204 to everything else,
/// recording what it was sent (#1748).
async fn sdm_refusing_udm() -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Vec<(String, String)>>>,
) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    use nextgcore_sbi::server::{SbiServer as NSbiServer, SbiServerConfig as NSbiCfg};
    let seen: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = NSbiServer::on_listener(NSbiCfg::new(addr), listener);
    server
        .start(move |req: SReq| {
            let sink = Arc::clone(&sink);
            async move {
                let uri = req.header.uri.clone();
                sink.lock()
                    .unwrap()
                    .push((uri.clone(), req.http.content.clone().unwrap_or_default()));
                if uri.ends_with("/sdm-subscriptions") {
                    SResp::with_status(500)
                } else {
                    SResp::no_content()
                }
            }
        })
        .await
        .expect("stand-in starts");
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (server, addr.port(), seen)
}

/// **#1748.** The UDM accepts the takeover's UECM registration and refuses its SDM
/// subscription: the UE keeps the SDM subscription and token it had, because the
/// UDM's subscription is still that one (the new token, which the refused request
/// carried, is never the UE's).
///
/// REVERT-VERIFIED: with `takeover_sdm_resubscribe` answering its new token on the
/// UDM's refusal too, the old token is gone and the assertion names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_takeover_sdm_subscription_keeps_the_old_token_1748() {
    let (_smf, port, _seen) = fake_activating_smf().await;
    let (_udm, udm_port, udm_seen) = sdm_refusing_udm().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let (tmsi, supi) = (0x0174_8101u32, "imsi-001010000174811");
    let (_backend, original, mut peer) =
        ue_of_a_failed_amf(1_748_101, tmsi, supi, "ref-1748-a", port, false).await;
    peer.udm_override = Some(("127.0.0.1".to_string(), udm_port));
    peer.sent_ngap = Some(Vec::new());
    let nas = protected_idle_service_request(&original.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    peer.handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut peer).await;
    }
    let udm = udm_seen.lock().unwrap().clone();
    let (_, sub) = udm
        .iter()
        .find(|(uri, _)| uri.ends_with(&format!("/nudm-sdm/v2/{supi}/sdm-subscriptions")))
        .unwrap_or_else(|| panic!("the SDM subscription was tried: {udm:?}"));
    let sub: serde_json::Value = serde_json::from_str(sub).expect("json");
    let old = original.amf_ue.sdm_notify_token.clone().expect("seeded");
    let tried = sub["callbackReference"]
        .as_str()
        .expect("callbackReference");
    assert!(
        tried.contains("/sdmsubscription-notify/") && !tried.ends_with(&old),
        "a fresh token: {tried}"
    );
    let (id, ue) = peer.ue_auth_state.find_by_supi(supi).expect("taken over");
    assert_eq!(
        ue.amf_ue.sdm_notify_token.as_deref(),
        Some(old.as_str()),
        "the refused subscription's token is not the UE's"
    );
    assert_eq!(ue.sdm_subscription_id, original.sdm_subscription_id);
    assert!(ue.authentication_result.is_some());
    assert_eq!(ue.authentication_result, original.authentication_result);
    crash(&mut peer, id);
}

/// The UE of the "failed" AMF, stored under `dead`, and a peer of the set about to take
/// it over. Returns (backend, the UE as stored, peer).
async fn ue_of_a_failed_amf(
    id: u64,
    tmsi: u32,
    supi: &str,
    sm_ref: &str,
    smf_port: u16,
    connected: bool,
) -> (Arc<MemoryBackend>, UeNasContext, NgapServer) {
    let backend = Arc::new(MemoryBackend::default());
    let mut failed = storing_server(&backend).await;
    seed_registered_ue(&mut failed, id, tmsi, supi, sm_ref, smf_port, connected);
    let original = failed.ue_auth_state.get(id).expect("seeded");
    store_now(&mut failed).await;
    crash(&mut failed, id);
    drop(failed);
    let backend = only(&backend, supi);
    stored_by(&backend, supi, DEAD_AMF);
    let peer = set_peer_server(&backend).await;
    (backend, original, peer)
}

/// **#1185 review m1.** The UDM refuses the takeover's UECM registration: the UE keeps
/// the token it had (the UDM's registration is still the old one, #753).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_takeover_registration_keeps_the_old_token() {
    let (_smf, port, _seen) = fake_activating_smf().await;
    let (_udm, udm_port, udm_seen) = refusing_nf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let (tmsi, supi) = (0x0686_1401u32, "imsi-001010000686141");
    let (_backend, original, mut peer) =
        ue_of_a_failed_amf(6_861_401, tmsi, supi, "ref-686-w", port, false).await;
    peer.udm_override = Some(("127.0.0.1".to_string(), udm_port));
    peer.sent_ngap = Some(Vec::new());
    let nas = protected_idle_service_request(&original.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    peer.handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut peer).await;
    }
    assert!(
        !udm_seen.lock().unwrap().is_empty(),
        "the registration was tried"
    );
    let (id, ue) = peer.ue_auth_state.find_by_supi(supi).expect("taken over");
    assert_eq!(
        ue.amf_ue.uecm_dereg_token, original.amf_ue.uecm_dereg_token,
        "the refused registration's token is not the UE's"
    );
    crash(&mut peer, id);
}

/// **#1185 review m1, m2.**
/// - A UE that registered here while its context was being fetched keeps that
///   registration: the fetched one is not installed beside it.
/// - A second Initial UE Message for the identity, arriving during the lookup, waits
///   for the same lookup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_waits_for_duplicates_and_yields_to_a_ue_registered_meanwhile() {
    let (_smf, port, _seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let (tmsi, supi) = (0x0686_1501u32, "imsi-001010000686151");
    let (_backend, original, mut peer) =
        ue_of_a_failed_amf(6_861_501, tmsi, supi, "ref-686-x", port, false).await;
    peer.sent_ngap = Some(Vec::new());
    let nas = protected_idle_service_request(&original.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    for _ in 0..2 {
        peer.handle_initial_ue_message(1, &service_request_initial_ue(nas.clone()))
            .await
            .expect("handled");
    }
    assert_eq!(
        peer.pending_takeovers.values().map(Vec::len).sum::<usize>(),
        2,
        "both wait for one lookup"
    );
    // Meanwhile the UE registers here afresh.
    let mut fresh = idle_registered_ue(6_861_502);
    fresh.amf_ue.supi = Some(supi.to_string());
    fresh.amf_ue.current_guti.tmsi = 0x0686_1502;
    peer.ue_auth_state.insert(6_861_502, fresh);
    for _ in 0..3 {
        settle_offloaded_sbi(&mut peer).await;
    }
    assert!(peer.pending_takeovers.is_empty(), "both were processed");
    // Both were processed: no UE here holds their 5G-S-TMSI (the fetched context was not
    // installed beside the fresh registration), so each is answered SERVICE REJECT #9.
    let sent: Vec<super::handler_tests::Sent> = peer
        .sent_ngap
        .take()
        .unwrap_or_default()
        .iter()
        .map(|(_, _, pdu)| super::handler_tests::decode_sent(pdu))
        .collect();
    let rejects = sent
        .iter()
        .filter(|s| {
            matches!(s, super::handler_tests::Sent::DownlinkNas { nas_pdu, .. }
                if nas_pdu[..] == [0x7E, 0x00, 0x4D, 0x09])
        })
        .count();
    assert_eq!(rejects, 2, "each held message is answered: {sent:?}");
    let held: Vec<u64> = peer
        .ue_auth_state
        .snapshot()
        .into_iter()
        .filter(|(_, s)| s.amf_ue.supi.as_deref() == Some(supi))
        .map(|(id, _)| id)
        .collect();
    assert_eq!(held, vec![6_861_502], "only the registration made here");
    peer.ue_auth_state.remove(6_861_502);
}

/// **#1185 review m1.** A REGISTRATION REQUEST's 5G-GUTI must name this AMF Set's region
/// and PLMN as well: a GUTI of another region is not looked up.
#[tokio::test]
async fn a_registration_guti_of_another_region_is_not_looked_up() {
    crate::context::amf_context_init(64, 1024, 4096);
    let peer = set_peer_server(&Arc::new(MemoryBackend::default())).await;
    let ue = idle_ue_with_security(6_861_601, 0x0686_1601);
    let rr = guti_registration_request(
        crate::gmm_build::registration_type::PERIODIC_UPDATING,
        0x0686_1601,
    );
    let nas = protected_initial_registration(&ue.amf_ue, &rr, &rr, 5);
    assert_eq!(
        peer.takeover_candidate(&nas),
        Some((0x155, 0x2A, 0x0686_1601)),
        "region 2 of this set"
    );
    let mut other = rr.clone();
    other[10] = 0x03; // AMF Region ID 3
    let nas = protected_initial_registration(&ue.amf_ue, &other, &other, 5);
    assert_eq!(peer.takeover_candidate(&nas), None, "another region");
}

/// **#1185 review M1.** The old AMF is alive after all: its UEs were taken over by a
/// peer of the set (its gNB could not reach it, a partition). It must not tear down what
/// the peer took over:
/// - told by the UDM to deregister a UE locally, it finds the record names the peer and
///   only forgets the UE, with no SM context release;
/// - writing a UE again (it changed) is refused as lost, and the UE is forgotten;
/// - the peer's records survive either way.
///
/// The peer is its claim in the store: two AMFs in one process would share the
/// process-global UE store, which two real AMFs do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_old_amf_forgets_a_taken_over_ue_without_releasing_it() {
    use super::super::ue_context_store::UeContextBackend as _;
    let (_smf, port, seen) = fake_activating_smf().await;
    // #1711: `SmfEnvGuard` (which takes `nf_cache_test_lock` first) before the
    // dereg-queue lock, the one order every test takes them in.
    let _env = SmfEnvGuard::acquire(port).await;
    let _serial = crate::namf_server::dereg_queue_test_lock().lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    const OLD: &str = "00000000-0000-4000-8000-0000000001d0";
    const PEER: &str = "00000000-0000-4000-8000-0000000001d1";
    let backend = Arc::new(MemoryBackend::default());
    let (tmsi, supi) = (0x0686_1701u32, "imsi-001010000686171");
    let (tmsi2, supi2) = (0x0686_1702u32, "imsi-001010000686172");

    let mut old = restoring_server().await;
    old.instance_override = Some(OLD.to_string());
    old.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    seed_registered_ue(&mut old, 6_861_701, tmsi, supi, "ref-686-y1", port, false);
    seed_registered_ue(&mut old, 6_861_702, tmsi2, supi2, "ref-686-y2", port, false);
    store_now(&mut old).await;
    assert_eq!(backend.get(supi).expect("stored").amf_instance_id, OLD);
    // A peer of the set claims both.
    for t in [tmsi, tmsi2] {
        backend
            .take_over((0x155, 0x2A, t), PEER, &|_| true)
            .expect("lookup")
            .expect("claimed");
    }

    // 1. The UDM's notification makes the old AMF deregister the first UE locally.
    {
        let ctx = crate::context::amf_self();
        let guard = ctx.read().expect("ctx");
        guard.network_dereg_add(crate::context::PendingNetworkDereg {
            sessions_only: false,
            moved: None,
            amf_ue_ngap_id: 6_861_701,
            reregistration_required: false,
            gmm_cause: None,
            local: true,
            to_eps: false,
        });
    }
    old.process_network_deregs().await;
    for _ in 0..3 {
        settle_offloaded_sbi(&mut old).await;
    }
    assert!(!old.ue_auth_state.contains(6_861_701), "forgotten");

    // 2. The old AMF writes the second UE again: refused as lost, and forgotten.
    old.ue_auth_state
        .with_mut(6_861_702, |s| s.amf_ue.dl_count += 1);
    store_now(&mut old).await;
    for supi in old.persist_ue_contexts(true).lost {
        old.forget_moved_ue(&supi).await;
    }
    assert!(!old.ue_auth_state.contains(6_861_702), "forgotten");

    // Its sweep would delete the records of the UEs it no longer holds: only its own.
    store_now(&mut old).await;
    let calls = seen.lock().unwrap().clone();
    assert!(
        !calls.iter().any(|(uri, _)| uri.contains("/release")),
        "no SM context was released: {calls:?}"
    );
    assert_eq!(backend.get(supi).expect("record").amf_instance_id, PEER);
    assert_eq!(backend.get(supi2).expect("record").amf_instance_id, PEER);
    for id in [6_861_701, 6_861_702] {
        crash(&mut old, id);
    }
}

/// **#1185 review m1.** The implicit deregistration timer is the third path that releases
/// a UE's sessions and policies. At a live old AMF that missed the UDM's notification, a
/// taken-over UE's timer expires all the same: the store says the UE moved, so it is only
/// forgotten. A UE whose record is still this AMF's is implicitly deregistered as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_implicit_deregistration_of_a_taken_over_ue_releases_nothing() {
    // #1974: the NAS-timer sweep walks the whole process-global UE store.
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    use super::super::ue_context_store::UeContextBackend as _;
    let (_smf, port, seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    const OLD: &str = "00000000-0000-4000-8000-0000000001e0";
    const PEER: &str = "00000000-0000-4000-8000-0000000001e1";
    let backend = Arc::new(MemoryBackend::default());
    let mut old = restoring_server().await;
    old.instance_override = Some(OLD.to_string());
    old.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    let (moved, kept) = (
        (6_861_801u64, 0x0686_1801u32),
        (6_861_802u64, 0x0686_1802u32),
    );
    seed_registered_ue(
        &mut old,
        moved.0,
        moved.1,
        "imsi-001010000686181",
        "ref-686-z1",
        port,
        false,
    );
    seed_registered_ue(
        &mut old,
        kept.0,
        kept.1,
        "imsi-001010000686182",
        "ref-686-z2",
        port,
        false,
    );
    store_now(&mut old).await;
    backend
        .take_over((0x155, 0x2A, moved.1), PEER, &|_| true)
        .expect("lookup")
        .expect("claimed");
    for id in [moved.0, kept.0] {
        old.ue_auth_state.with_mut(id, |s| {
            s.reachability = Some(Reachability {
                phase: ReachabilityPhase::ImplicitDeregistration,
                deadline: Instant::now() - Duration::from_millis(1),
            })
        });
    }
    old.process_reachability_timers().await.expect("timers");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut old).await;
    }
    assert!(
        !old.ue_auth_state.contains(moved.0),
        "the moved UE is forgotten"
    );
    assert!(
        !old.ue_auth_state.contains(kept.0),
        "the other is deregistered"
    );
    let calls = seen.lock().unwrap().clone();
    assert!(
        !calls
            .iter()
            .any(|(uri, _)| uri.contains("ref-686-z1/release")),
        "the moved UE's session is not released: {calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|(uri, _)| uri.contains("ref-686-z2/release")),
        "the UE still this AMF's is released as before: {calls:?}"
    );
    for id in [moved.0, kept.0] {
        crash(&mut old, id);
    }
}

/// **#1185 review m1 (round 3).** The owner check before an implicit deregistration is a
/// store round trip. A UE that comes back in it (a new N1 connection, so CM-CONNECTED,
/// or idle again with its supervision restarted) is not deregistered when the answer
/// arrives. A returning UE normally moves to a new AMF UE NGAP ID, which leaves nothing
/// under the old one; here its context comes back under the same id, the case that
/// would otherwise release its sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_back_during_the_owner_check_is_not_implicitly_deregistered() {
    // #1974: the NAS-timer sweep walks the whole process-global UE store.
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let (_smf, port, seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let mut amf = storing_server(&backend).await;
    let (back, again) = (
        (6_861_901u64, 0x0686_1901u32),
        (6_861_902u64, 0x0686_1902u32),
    );
    seed_registered_ue(
        &mut amf,
        back.0,
        back.1,
        "imsi-001010000686191",
        "ref-686-q1",
        port,
        false,
    );
    seed_registered_ue(
        &mut amf,
        again.0,
        again.1,
        "imsi-001010000686192",
        "ref-686-q2",
        port,
        false,
    );
    store_now(&mut amf).await;
    for id in [back.0, again.0] {
        amf.ue_auth_state.with_mut(id, |s| {
            s.reachability = Some(Reachability {
                phase: ReachabilityPhase::ImplicitDeregistration,
                deadline: Instant::now() - Duration::from_millis(1),
            })
        });
    }
    amf.process_reachability_timers().await.expect("timers");
    // In the round trip: one is connected again, the other supervised again.
    amf.ue_auth_state.with_mut(back.0, |s| s.cm_idle = false);
    amf.ue_auth_state.with_mut(again.0, |s| {
        s.reachability = Some(Reachability {
            phase: ReachabilityPhase::MobileReachable,
            deadline: Instant::now() + Duration::from_secs(3600),
        })
    });
    for _ in 0..3 {
        settle_offloaded_sbi(&mut amf).await;
    }
    assert!(amf.ue_auth_state.contains(back.0) && amf.ue_auth_state.contains(again.0));
    let calls = seen.lock().unwrap().clone();
    assert!(
        !calls.iter().any(|(uri, _)| uri.contains("/release")),
        "nothing released: {calls:?}"
    );
    for id in [back.0, again.0] {
        crash(&mut amf, id);
    }
}

/// The downlink COUNT a UE estimates from a received SN (TS 24.501 §4.4.3.1), given
/// `last`, the largest COUNT it verified, as a conformant UE does it: the smallest COUNT
/// above `last` with that SN.
fn estimate_conformant(last: u32, sn: u32) -> u32 {
    let candidate = (last & !0xFF) | sn;
    if candidate > last {
        candidate
    } else {
        candidate + 0x100
    }
}

/// The same, as a UE with a replay window: an SN step forward of at most half the SN
/// space (128) is the next COUNT, wrapping the overflow if the SN is lower; anything
/// else is a replay (`None`). nextgsim's UE does this.
fn estimate_windowed(last: u32, sn: u32) -> Option<u32> {
    let step = sn.wrapping_sub(last & 0xFF) & 0xFF;
    if step == 0 || step > 128 {
        return None;
    }
    Some(last + step)
}

/// **#686.** The restored downlink COUNT, the stored next COUNT plus the margin:
/// - is above every COUNT used before the restart, for up to 127 unrecorded downlink
///   messages;
/// - is estimated exactly by a conformant UE and by one with a half-space replay window,
///   whatever the stored COUNT and however many of those messages it received.
///
/// A margin of 254 is a replay to the windowed UE, which is what the real-binary restart
/// proof found.
#[test]
fn the_restored_downlink_count_is_estimated_right_by_any_ue() {
    for stored_next in [1u32, 0x0102, 0x01FF, 0x0200, 0x1234, 0xFFFF00] {
        let restored = (stored_next + DL_COUNT_RESTORE_MARGIN) & 0x00FF_FFFF;
        for unrecorded in 0..=DL_COUNT_RESTORE_MARGIN {
            let last = stored_next - 1 + unrecorded; // the largest COUNT the UE verified
            assert!(
                restored > last,
                "never reused ({stored_next:#x}, +{unrecorded})"
            );
            let sn = restored & 0xFF;
            assert_eq!(estimate_conformant(last, sn), restored);
            assert_eq!(
                estimate_windowed(last, sn),
                Some(restored),
                "{stored_next:#x} +{unrecorded}"
            );
        }
    }
    let stored_next = 0x0102u32;
    assert_eq!(
        estimate_windowed(stored_next - 1, (stored_next + 254) & 0xFF),
        None,
        "254 is a replay to a windowed UE"
    );
}

/// **#1210, TS 23.501 §5.21.2.3.** "When there is a transaction with the UE, the new AMF
/// updates the peer NFs ... with the new AMF information". Besides the UECM registration
/// and the SMFs, the AMF that took the UE over:
/// - subscribes to the UE's SDM data under its own, absolute `callbackReference`
///   (TS 23.502 §4.2.2.2.2 step 14c), AFTER the UECM registration, then removes the old
///   AMF's subscription (TS 29.503 §5.2.2.4.2), and keeps the new subscription's id;
/// - updates the PCF's AM policy association with its `notificationUri` and GUAMI
///   (TS 29.507 §4.2.3.1);
/// - updates the UE policy association with its `notificationUri`, GUAMI and
///   `servingNfId` (TS 29.525 §4.2.3.1).
///
/// REVERT-VERIFIED: without the SDM re-subscription, or without either policy update,
/// the request it asserts never reaches the stand-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_points_the_sdm_subscription_and_the_policy_associations_at_the_new_amf() {
    let (_smf, port, _seen) = fake_activating_smf().await;
    let (_selected, selected_port, _selected_seen) = fake_activating_smf().await;
    let (_udm, udm_port, udm_seen) = fake_activating_smf().await;
    let (_pcf, pcf_port, pcf_seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(selected_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let (old_id, tmsi) = (12_100_901u64, 0x1210_0901u32);
    let supi = "imsi-001010001210901";

    let mut failed = storing_server(&backend).await;
    seed_registered_ue(&mut failed, old_id, tmsi, supi, "ref-1210-t", port, false);
    failed.ue_auth_state.with_mut(old_id, |s| {
        s.amf_ue.policy_association.id = Some("am-pol-1210".to_string());
        s.policy_association_id = Some("am-pol-1210".to_string());
        s.amf_ue.ue_policy_association.id = Some("ue-pol-1210".to_string());
        s.ue_policy_association_id = Some("ue-pol-1210".to_string());
    });
    let original = failed.ue_auth_state.get(old_id).expect("seeded");
    let old_sdm = original
        .sdm_subscription_id
        .clone()
        .expect("seeded with one");
    store_now(&mut failed).await;
    crash(&mut failed, old_id);
    drop(failed);
    let backend = only(&backend, supi);
    stored_by(&backend, supi, DEAD_AMF);

    let mut peer = set_peer_server(&backend).await;
    peer.udm_override = Some(("127.0.0.1".to_string(), udm_port));
    peer.pcf_override = Some(("127.0.0.1".to_string(), pcf_port));
    peer.sent_ngap = Some(Vec::new());
    let nas = protected_idle_service_request(&original.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    peer.handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut peer).await;
    }
    // Nothing of the takeover waits for the end of the old subscription (#3699).
    super::repeated_request_tests::all_ended(&peer.udm_purge_permits).await;
    let instance = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf);
    // Nothing in the takeover waits for this one.
    let removed = format!("/sdm-subscriptions/{old_sdm}");
    super::off_task_smf_tests::until_called(&udm_seen, &removed).await;

    let udm = udm_seen.lock().unwrap().clone();
    let at = |suffix: &str| udm.iter().position(|(uri, _)| uri.ends_with(suffix));
    let uecm = at(&format!(
        "/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access"
    ))
    .unwrap_or_else(|| panic!("UECM registration: {udm:?}"));
    let subscribe = at(&format!("/nudm-sdm/v2/{supi}/sdm-subscriptions"))
        .unwrap_or_else(|| panic!("an SDM subscription of this AMF: {udm:?}"));
    let unsubscribe = at(&format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{old_sdm}"))
        .unwrap_or_else(|| panic!("the old AMF's SDM subscription is removed: {udm:?}"));
    assert!(
        uecm < subscribe && subscribe < unsubscribe,
        "registered, then subscribed, then the old subscription removed: {udm:?}"
    );
    let sub: serde_json::Value = serde_json::from_str(&udm[subscribe].1).expect("json");
    assert_eq!(sub["nfInstanceId"], instance);
    assert!(
        sub["callbackReference"]
            .as_str()
            .is_some_and(|c| c.starts_with("http")),
        "absolute: {sub}"
    );
    let (_, ue) = peer.ue_auth_state.find_by_supi(supi).expect("taken over");
    assert_eq!(
        ue.sdm_subscription_id.as_deref(),
        Some("1"),
        "the stand-in's subscription id replaces the old AMF's"
    );
    // #1748: the new subscription's callbackReference ends in a fresh token, which
    // is the UE's once the UDM accepted it.
    let token = ue.amf_ue.sdm_notify_token.clone().expect("adopted");
    assert_ne!(token, format!("sdmtok-{old_id}"), "a fresh token");
    assert_eq!(
        sub["callbackReference"],
        crate::sbi_path::sdm_callback_reference(supi, Some(&token))
    );

    let pcf = pcf_seen.lock().unwrap().clone();
    let body_of = |suffix: &str| -> serde_json::Value {
        let (_, body) = pcf
            .iter()
            .find(|(uri, _)| uri.ends_with(suffix))
            .unwrap_or_else(|| panic!("{suffix} at the PCF: {pcf:?}"));
        serde_json::from_str(body).expect("json")
    };
    let am = body_of("/npcf-am-policy-control/v1/policies/am-pol-1210/update");
    assert_eq!(
        am["notificationUri"],
        crate::sbi_path::am_policy_notification_uri(supi, Some(&format!("amp-{supi}")))
    );
    assert_eq!(
        am["guami"]["amfId"], "02556b",
        "this AMF's GUAMI (pointer 0x2B)"
    );
    let uep = body_of("/npcf-ue-policy-control/v1/policies/ue-pol-1210/update");
    assert_eq!(
        uep["notificationUri"],
        crate::sbi_path::ue_policy_notification_uri(supi, Some(&format!("uep-{supi}")))
    );
    assert_eq!(uep["guami"]["amfId"], "02556b");
    assert_eq!(uep["servingNfId"], instance);
    let (id, _) = peer.ue_auth_state.find_by_supi(supi).expect("taken over");
    crash(&mut peer, id);
}

/// The AMF that took a UE over has the policy of its record, and what the PCF answers to the
/// update of the association changes it (TS 29.507 §4.2.3.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_taken_over_ue_has_its_policy_and_the_answer_of_the_pcf_2832() {
    use serde_json::json;
    let (_smf, port, _seen) = fake_activating_smf().await;
    let (_pcf, pcf_port, _asked) =
        super::am_policy_tests::pcf(json!({}), json!({ "rfsp": 5 })).await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let (old_id, tmsi) = (2_832_701u64, 0x0283_2701u32);
    let supi = "imsi-001010002832701";
    // Not where the UE is.
    let area = json!({
        "restrictionType": "NOT_ALLOWED_AREAS",
        "areas": [{ "tacs": ["00fff0"] }],
    });

    let mut failed = storing_server(&backend).await;
    seed_registered_ue(&mut failed, old_id, tmsi, supi, "ref-2832-t", port, false);
    failed.ue_auth_state.with_mut(old_id, |s| {
        s.amf_ue.policy_association.id = Some("am-pol-2832".to_string());
        s.policy_association_id = Some("am-pol-2832".to_string());
        let decided = json!({ "rfsp": 7, "servAreaRes": area });
        let policy = crate::am_policy::AmPolicy::of_answer(&decided, &s.amf_ue.nr_tai);
        s.amf_ue.am_policy = Some(Box::new(policy));
        s.amf_ue.assigned_tacs = vec![5, 6];
    });
    let original = failed.ue_auth_state.get(old_id).expect("seeded");
    assert_eq!(crate::am_policy::rfsp(&original.amf_ue), Some(7));
    store_now(&mut failed).await;
    crash(&mut failed, old_id);
    drop(failed);
    let backend = only(&backend, supi);
    stored_by(&backend, supi, DEAD_AMF);

    let mut peer = set_peer_server(&backend).await;
    peer.udm_override = Some(("127.0.0.1".to_string(), port));
    peer.pcf_override = Some(("127.0.0.1".to_string(), pcf_port));
    peer.sent_ngap = Some(Vec::new());
    let nas = protected_idle_service_request(&original.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    peer.handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut peer).await;
    }
    let (id, ue) = peer.ue_auth_state.find_by_supi(supi).expect("taken over");
    assert_eq!(
        crate::am_policy::service_area(&ue.amf_ue),
        Some(&area),
        "of the record"
    );
    assert_eq!(crate::am_policy::rfsp(&ue.amf_ue), Some(5), "of the answer");
    assert_eq!(ue.amf_ue.assigned_tacs, [5, 6], "#3474: of the record");
    crash(&mut peer, id);
}

/// #4027: the PCF does not have the policy associations of a UE that this AMF took over. The UE
/// gets a new AM policy association, with this AMF's GUAMI. The UE policy association is
/// forgotten, and made at the next Registration Accept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_taken_over_ue_gets_a_new_association_for_a_lost_one_4027() {
    let (_smf, port, _seen) = fake_activating_smf().await;
    let decided = serde_json::json!({ "rfsp": 5 });
    let mut pcf = super::am_policy_renewal_tests::NewPcf::start(decided, true).await;
    pcf.may_make(1);
    let _env = SmfEnvGuard::acquire(pcf.port).await;
    let _pcf = super::integrity_failure_tests::PcfEnv::set(pcf.port);
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let (old_id, tmsi) = (4_100_701u64, 0x0410_0701u32);
    let supi = "imsi-001010004100701";

    let mut failed = storing_server(&backend).await;
    seed_registered_ue(&mut failed, old_id, tmsi, supi, "ref-lost", port, false);
    failed.ue_auth_state.with_mut(old_id, |s| {
        s.amf_ue.policy_association.id = Some("am-1".to_string());
        s.policy_association_id = Some("am-1".to_string());
        s.amf_ue.ue_policy_association.id = Some("ue-1".to_string());
        s.ue_policy_association_id = Some("ue-1".to_string());
        s.amf_ue.am_policy = Some(Box::default());
    });
    let original = failed.ue_auth_state.get(old_id).expect("seeded");
    store_now(&mut failed).await;
    crash(&mut failed, old_id);
    drop(failed);
    let backend = only(&backend, supi);
    stored_by(&backend, supi, DEAD_AMF);

    let mut peer = set_peer_server(&backend).await;
    peer.udm_override = Some(("127.0.0.1".to_string(), port));
    peer.pcf_override = Some(("127.0.0.1".to_string(), pcf.port));
    peer.sent_ngap = Some(Vec::new());
    let nas = protected_idle_service_request(&original.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    peer.handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    for _ in 0..3 {
        settle_offloaded_sbi(&mut peer).await;
    }
    let (what, update) = pcf.next().await;
    assert_eq!(what, "POST /am-1/update");
    let (what, create) = pcf.next().await;
    assert_eq!(what, "POST ");
    assert_eq!(create["guami"], update["guami"]);
    let (id, ue) = peer.ue_auth_state.find_by_supi(supi).expect("taken over");
    assert_eq!(ue.policy_association_id.as_deref(), Some("am-2"));
    assert_eq!(crate::am_policy::rfsp(&ue.amf_ue), Some(5));
    assert_eq!(ue.ue_policy_association_id, None);
    assert_eq!(ue.amf_ue.ue_policy_association.id, None);
    crash(&mut peer, id);
}

/// #3912: a change of the subscribed slices that the UE was not told yet outlives a restart of
/// the AMF, which selects its slices again. Without one nothing is done.
#[tokio::test]
async fn a_change_of_the_slices_outlives_a_restart_3912() {
    crate::context::amf_context_init(64, 1024, 4096);
    for (id, is_changed) in [(6_860_611u64, true), (6_860_612, false)] {
        let backend = Arc::new(MemoryBackend::default());
        let mut server = storing_server(&backend).await;
        let supi = format!("imsi-00101000{id}");
        seed_registered_ue(&mut server, id, id as u32, &supi, "ref-3912", 7777, false);
        if is_changed {
            let change = |s: &mut UeNasContext| s.subscribed_slices_changed();
            server.ue_auth_state.with_mut(id, change);
        }
        store_now(&mut server).await;
        crash(&mut server, id);
        let rec = backend.get(&supi).expect("stored");
        assert_eq!(rec.slices_changed, is_changed);

        let mut after = restoring_server().await;
        let new_id = after.install_restored(&rec).expect("restored");
        assert_eq!(after.slice_changes.open.contains(&new_id), is_changed);
        let is_due = |s: &UeNasContext| s.slice_change.due;
        assert_eq!(after.ue_auth_state.with(new_id, is_due), Some(is_changed));
        after.forget_ue(new_id);
    }
}

/// nextgsim#488: the time the stored location was acquired survives a restart, so a
/// restored UE's `ueLocationTimestamp`, `lastActTime` and location age stay those of
/// the location, not of the restore. A record an AMF without the field wrote still
/// reads, with the age unknown (0).
///
/// REVERT-VERIFIED: dropping `ue.ue_location_timestamp = rec.location_timestamp` from
/// `restored_ue` fails the restore assertion (0).
#[tokio::test]
async fn a_restored_ue_keeps_the_time_its_location_was_acquired() {
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let mut server = storing_server(&backend).await;
    let (id, supi) = (6_860_601u64, "imsi-001010004880601");
    seed_registered_ue(&mut server, id, 0x0488_0601, supi, "ref-488-a", 7777, false);
    let acquired = 1_794_000_488u64;
    server
        .ue_auth_state
        .with_mut(id, |s| s.amf_ue.ue_location_timestamp = acquired);
    store_now(&mut server).await;
    crash(&mut server, id);
    let rec = backend.get(supi).expect("stored");
    assert_eq!(rec.location_timestamp, acquired, "persisted");

    let mut after = restoring_server().await;
    let new_id = after.install_restored(&rec).expect("restored");
    assert_eq!(
        after
            .ue_auth_state
            .get(new_id)
            .expect("installed")
            .amf_ue
            .ue_location_timestamp,
        acquired,
        "restored as acquired, not as of the restore"
    );
    crash(&mut after, new_id);

    // A corrupt stamp (the BSON maximum) restores as unknown, not as a time.
    let corrupt = StoredUeContext {
        location_timestamp: i64::MAX as u64,
        ..rec.clone()
    };
    let corrupt_id = after.install_restored(&corrupt).expect("restored");
    assert_eq!(
        after
            .ue_auth_state
            .get(corrupt_id)
            .expect("installed")
            .amf_ue
            .ue_location_timestamp,
        0,
        "an implausible stamp is no timestamp"
    );
    crash(&mut after, corrupt_id);

    let mut legacy = nextgcore_dbi::mongodb::bson::to_document(&rec).expect("encodes");
    assert!(legacy.remove("location_timestamp").is_some());
    let old: StoredUeContext = nextgcore_dbi::mongodb::bson::from_document(legacy)
        .expect("a record without the field decodes");
    assert_eq!(old.location_timestamp, 0, "age unknown");
}

/// #1692: a restored UE's 5G-TMSI is held in the registry as soon as the UE is
/// installed, so no allocation after a restart hands it to another UE before the
/// first registry sweep (TS 23.003 §2.10.1).
///
/// REVERT-VERIFIED: without the `tmsi_registry_hold` in `install_restored`, the
/// restored value is not held and the forced draw returns it.
#[tokio::test]
async fn a_restored_ues_5g_tmsi_is_held_before_any_allocation_1692() {
    let _registry = crate::context::TMSI_REGISTRY_TEST_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let mut server = storing_server(&backend).await;
    let (id, supi, tmsi) = (6_169_201u64, "imsi-001010016920001", 0x1692_0201u32);
    seed_registered_ue(&mut server, id, tmsi, supi, "ref-1692", 7777, false);
    store_now(&mut server).await;
    crash(&mut server, id);
    let rec = backend.get(supi).expect("stored");

    let mut after = restoring_server().await;
    let new_id = after.install_restored(&rec).expect("restored");
    assert_eq!(
        after
            .ue_auth_state
            .get(new_id)
            .expect("installed")
            .amf_ue
            .current_guti
            .tmsi,
        tmsi
    );
    assert!(crate::context::tmsi_registry_holds(tmsi), "held at install");
    let mut draws = [tmsi, 0x1692_0202].into_iter();
    assert_eq!(
        crate::context::allocate_unique_tmsi_from(
            || draws.next().expect("a draw"),
            std::time::Instant::now()
        ),
        0x1692_0202,
        "the restored UE's 5G-TMSI is not handed out again"
    );
    crash(&mut after, new_id);
}

/// `written` as an AMF before #1518 stored it: no `callback_tokens` marker, no key,
/// untokened associations and sessions.
fn as_pre_1518(written: &StoredUeContext) -> StoredUeContext {
    let mut doc = serde_json::to_value(written).expect("encodes");
    let obj = doc.as_object_mut().expect("object");
    obj.remove("callback_tokens");
    obj.remove("sm_context_status_key");
    // #1748: nor the SDM subscription's token and the kept am-data.
    obj.remove("sdm_notify_token");
    obj.remove("am_data");
    for assoc in ["policy_association", "ue_policy_association"] {
        obj[assoc]
            .as_object_mut()
            .expect("assoc")
            .remove("notify_token");
    }
    for sess in obj["sessions"].as_array_mut().expect("sessions") {
        sess.as_object_mut()
            .expect("session")
            .remove("status_nonce");
    }
    serde_json::from_value(doc).expect("the old encoding decodes")
}

/// A stand-in NF answering every request with `status`, recording (path, body).
async fn answering_nf(status: u16) -> (nextgcore_sbi::server::SbiServer, u16, Seen) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    use nextgcore_sbi::server::{SbiServer as NSbiServer, SbiServerConfig as NSbiCfg};
    let seen: Seen = Arc::default();
    let sink = Arc::clone(&seen);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = NSbiServer::on_listener(NSbiCfg::new(addr), listener);
    server
        .start(move |req: SReq| {
            let sink = Arc::clone(&sink);
            async move {
                sink.lock().unwrap().push((
                    req.header.uri.clone(),
                    req.http.content.clone().unwrap_or_default(),
                ));
                SResp::with_status(status)
            }
        })
        .await
        .expect("stand-in starts");
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (server, addr.port(), seen)
}

/// A pre-#1518 UE (marked, no key, untokened associations and session) restored on
/// a fresh AMF whose SMF, UDM and PCF stand-ins are on the given ports, with both
/// policy associations. Returns the AMF, the restored UE's id and the UE as stored.
async fn restored_pre_1518(
    id: u64,
    tmsi: u32,
    supi: &str,
    smf_port: u16,
    udm_port: u16,
    pcf_port: u16,
) -> (NgapServer, Arc<MemoryBackend>, u64, UeNasContext) {
    crate::context::amf_context_init(64, 1024, 4096);
    let backend = Arc::new(MemoryBackend::default());
    let mut before = storing_server(&backend).await;
    seed_registered_ue(&mut before, id, tmsi, supi, "ref-1642", smf_port, false);
    before.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.policy_association.id = Some("am-pol-1642".to_string());
        s.policy_association_id = Some("am-pol-1642".to_string());
        s.amf_ue.ue_policy_association.id = Some("ue-pol-1642".to_string());
        s.ue_policy_association_id = Some("ue-pol-1642".to_string());
    });
    let original = before.ue_auth_state.get(id).expect("seeded");
    store_now(&mut before).await;
    let written = backend.get(supi).expect("stored");
    crash(&mut before, id);
    drop(before);

    let alone = Arc::new(MemoryBackend::default());
    alone.put(&as_pre_1518(&written)).expect("put");
    let mut after = storing_server(&alone).await;
    after.udm_override = Some(("127.0.0.1".to_string(), udm_port));
    after.pcf_override = Some(("127.0.0.1".to_string(), pcf_port));
    open_with(&mut after, Arc::clone(&alone) as Arc<dyn UeContextBackend>).await;
    let (new_id, restored) = after.ue_auth_state.find_by_supi(supi).expect("restored");
    assert!(restored.amf_ue.pre_1518_callbacks, "restored marked");
    (after, alone, new_id, original)
}

/// The PSI-5 nonce `id` holds, if any.
fn psi5_nonce(id: u64) -> Option<String> {
    let ctx = crate::context::amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    guard
        .sess_find_by_psi(id, 5)
        .and_then(|s| s.sm_context_status_nonce)
}

/// The status of a POST of `body` to `path` on this AMF's SBI router.
async fn namf_post(path: String, body: serde_json::Value) -> u16 {
    crate::namf_server::test_namf_request_handler(
        nextgcore_sbi::message::SbiRequest::post(path)
            .with_json_body(&body)
            .expect("json"),
    )
    .await
    .status
}

/// The `smContextStatusUri` / `notificationUri` values `seen` carried, in order.
fn uris_sent(seen: &Seen, member: &str) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .filter_map(|(_, body)| {
            serde_json::from_str::<serde_json::Value>(body)
                .ok()?
                .get(member)?
                .as_str()
                .map(str::to_string)
        })
        .collect()
}

/// **#1642.** A UE context restored from before #1518 moves to tokened callbacks at
/// the updates that re-issue them, each once its peer accepted it: at restore the SMF
/// is given a tokened `smContextStatusUri` and, on its 2xx, the UE's key and the
/// session's nonce are recorded, after which the session's token-less URI is 404; at
/// the UE's first message the PCF is given tokened `notificationUri`s and, on its
/// 2xx, they are the associations'. With nothing token-less left, the context is no
/// longer pre-#1518, and its record is written as tokened.
///
/// REVERT-VERIFIED: without `apply_status_token` or `apply_policy_token` (nothing
/// adopted), or without `clear_pre_1518_once_migrated`, this fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pre_1518_ue_moves_to_tokened_callbacks_once_its_peers_accept_1642() {
    let (_smf, smf_port, smf_seen, _) =
        scripted_smf(|_| nextgcore_sbi::message::SbiResponse::no_content()).await;
    let (_udm, udm_port, _) = answering_nf(204).await;
    let (_pcf, pcf_port, pcf_seen) = answering_nf(204).await;
    // Plaintext stand-ins: the dev profile, held with the SMF env lock.
    let _env = SmfEnvGuard::acquire(smf_port).await;
    let (id, sr_id, tmsi) = (16_420_101u64, 16_420_103u64, 0x1642_0101u32);
    let supi = "imsi-001010001642101";
    let (mut after, alone, restored_id, original) =
        restored_pre_1518(id, tmsi, supi, smf_port, udm_port, pcf_port).await;

    // At restore: the SMF accepts the tokened smContextStatusUri.
    settle_until(&mut after, || psi5_nonce(restored_id).is_some()).await;
    let ue = after.ue_auth_state.get(restored_id).expect("held");
    let key = ue
        .amf_ue
        .sm_context_status_key
        .clone()
        .expect("the UE's key");
    let nonce = psi5_nonce(restored_id).expect("the nonce, adopted");
    let token = crate::sbi_path::sm_context_status_token(&key, 5, &nonce);
    assert_eq!(
        uris_sent(&smf_seen, "smContextStatusUri"),
        vec![crate::sbi_path::sm_context_status_uri(
            supi,
            5,
            Some(&token)
        )],
        "the SMF was given the URI whose token was adopted"
    );
    let status = || serde_json::json!({"statusInfo": {"resourceStatus": "ACTIVE"}});
    assert_eq!(
        namf_post(
            format!("/namf-callback/v1/{supi}/sm-context-status/5"),
            status()
        )
        .await,
        404,
        "the session's token-less URI is no longer served"
    );
    assert_eq!(
        namf_post(
            format!("/namf-callback/v1/{supi}/5/sm-context-status/{token}"),
            status()
        )
        .await,
        204
    );
    assert!(
        ue.amf_ue.pre_1518_callbacks,
        "its policy associations are still token-less"
    );

    // The UE's first message: the PCF accepts the tokened notificationUris.
    after.forced_amf_ue_ngap_id = Some(sr_id);
    let restored = after.ue_auth_state.get(restored_id).expect("held");
    let nas = protected_idle_service_request(&restored.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    after
        .handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    let migrated = || {
        crate::context::amf_self()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .amf_ue_find_by_supi(supi)
            .is_some_and(|ue| !ue.pre_1518_callbacks)
    };
    settle_until(&mut after, migrated).await;
    let (now_id, ue) = after.ue_auth_state.find_by_supi(supi).expect("held");
    assert!(!ue.amf_ue.pre_1518_callbacks, "nothing token-less is left");
    let am = ue
        .amf_ue
        .policy_association
        .notify_token
        .clone()
        .expect("AM token");
    let uep = ue
        .amf_ue
        .ue_policy_association
        .notify_token
        .clone()
        .expect("UE policy token");
    let sent = uris_sent(&pcf_seen, "notificationUri");
    assert!(
        sent.contains(&crate::sbi_path::am_policy_notification_uri(
            supi,
            Some(&am)
        )) && sent.contains(&crate::sbi_path::ue_policy_notification_uri(
            supi,
            Some(&uep)
        )),
        "the PCF was given the URIs whose tokens were adopted: {sent:?}"
    );
    for path in [
        format!("/namf-callback/v1/{supi}/am-policy-notify/update"),
        format!("/namf-callback/v1/{supi}/ue-policy-notify/update"),
        // #1748: the SDM subscription was re-made with a token at restore.
        format!("/namf-callback/v1/{supi}/sdmsubscription-notify"),
    ] {
        assert_eq!(
            namf_post(path.clone(), serde_json::json!({})).await,
            404,
            "{path}: no longer served"
        );
    }
    assert!(ue.amf_ue.sdm_notify_token.is_some(), "#1748: the SDM token");

    store_now(&mut after).await;
    assert!(
        alone.get(supi).expect("rewritten").callback_tokens,
        "the record is written as tokened"
    );
    crash(&mut after, now_id);
}

/// **#1748 with #1642.** A pre-#1518 UE whose SMF and PCF accept the re-issued URIs
/// but whose UDM refuses the SDM re-subscription stays a pre-#1518 context: its SDM
/// subscription's token-less callbackReference is still the one the UDM holds, so it
/// is still served (a notification on it is applied), and the record is still
/// written as pre-#1518.
///
/// REVERT-VERIFIED: with the SDM condition dropped from
/// `clear_pre_1518_once_migrated`, the marker is cleared and the token-less SDM
/// notification is 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_sdm_resubscription_keeps_a_pre_1518_ue_marked_1748() {
    let (_smf, smf_port, _smf_seen, _) =
        scripted_smf(|_| nextgcore_sbi::message::SbiResponse::no_content()).await;
    let (_udm, udm_port, udm_seen) = sdm_refusing_udm().await;
    let (_pcf, pcf_port, pcf_seen) = answering_nf(204).await;
    let _env = SmfEnvGuard::acquire(smf_port).await;
    let (id, sr_id, tmsi) = (17_480_301u64, 17_480_303u64, 0x1748_0301u32);
    let supi = "imsi-001010001748301";
    let (mut after, alone, restored_id, original) =
        restored_pre_1518(id, tmsi, supi, smf_port, udm_port, pcf_port).await;
    settle_until(&mut after, || psi5_nonce(restored_id).is_some()).await;
    after.forced_amf_ue_ngap_id = Some(sr_id);
    let restored = after.ue_auth_state.get(restored_id).expect("held");
    let nas = protected_idle_service_request(&restored.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    after
        .handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    let tokened = || {
        crate::context::amf_self()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .amf_ue_find_by_supi(supi)
            .is_some_and(|ue| {
                ue.policy_association.notify_token.is_some()
                    && ue.ue_policy_association.notify_token.is_some()
            })
    };
    settle_until(&mut after, tokened).await;
    for _ in 0..3 {
        settle_offloaded_sbi(&mut after).await;
    }
    assert!(
        udm_seen
            .lock()
            .unwrap()
            .iter()
            .any(|(uri, _)| uri.ends_with("/sdm-subscriptions")),
        "the SDM re-subscription was tried"
    );
    assert!(!uris_sent(&pcf_seen, "notificationUri").is_empty());
    let (now_id, ue) = after.ue_auth_state.find_by_supi(supi).expect("held");
    assert!(ue.amf_ue.sdm_notify_token.is_none(), "no SDM token adopted");
    assert!(
        ue.amf_ue.pre_1518_callbacks,
        "its SDM callback is still token-less, so still a pre-#1518 context"
    );
    let change = serde_json::json!({"notifyItems": [{
        "resourceId": format!("/nudm-sdm/v2/{supi}/am-data"),
        "changes": [{"op": "REPLACE", "path": "/gpsis", "newValue": ["msisdn-4917483"]}],
    }]});
    assert_eq!(
        namf_post(
            format!("/namf-callback/v1/{supi}/sdmsubscription-notify"),
            change
        )
        .await,
        204,
        "the token-less SDM URI the UDM holds is still served"
    );
    store_now(&mut after).await;
    assert!(
        !alone.get(supi).expect("rewritten").callback_tokens,
        "still written as pre-#1518"
    );
    crash(&mut after, now_id);
}

/// **#1642** (and #1625 round 5's untested takeover rule): until its peer accepted
/// the re-issued URI, a pre-#1518 UE's session and associations keep their
/// token-less URIs, served as before. An SMF and a PCF that refuse the update
/// (definitively) leave the UE as it was restored: no key, no nonce, no association
/// token, still marked, and its record still written as pre-#1518.
///
/// REVERT-VERIFIED: adopting the nonce and key when the update is sent (not on its
/// 2xx), or the association token likewise, fails this.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_update_leaves_a_pre_1518_ue_on_its_token_less_callbacks_1642() {
    let (_smf, smf_port, smf_seen, _) =
        scripted_smf(|_| nextgcore_sbi::message::SbiResponse::with_status(403)).await;
    let (_udm, udm_port, _) = answering_nf(403).await;
    let (_pcf, pcf_port, pcf_seen) = answering_nf(403).await;
    let _env = SmfEnvGuard::acquire(smf_port).await;
    let (id, sr_id, tmsi) = (16_420_201u64, 16_420_203u64, 0x1642_0201u32);
    let supi = "imsi-001010001642201";
    let (mut after, alone, restored_id, original) =
        restored_pre_1518(id, tmsi, supi, smf_port, udm_port, pcf_port).await;

    settle_until(&mut after, || serving_updates(&smf_seen) >= 1).await;
    for _ in 0..3 {
        settle_offloaded_sbi(&mut after).await;
    }
    let sent = uris_sent(&smf_seen, "smContextStatusUri");
    assert!(!sent.is_empty(), "the SMF was asked");
    assert!(
        sent.iter()
            .all(|u| *u != crate::sbi_path::sm_context_status_uri(supi, 5, None)),
        "the SMF was offered a tokened URI: {sent:?}"
    );
    let ue = after.ue_auth_state.get(restored_id).expect("held");
    assert!(psi5_nonce(restored_id).is_none(), "no nonce adopted");
    let status = || serde_json::json!({"statusInfo": {"resourceStatus": "ACTIVE"}});
    assert_eq!(
        namf_post(
            format!("/namf-callback/v1/{supi}/sm-context-status/5"),
            status()
        )
        .await,
        204,
        "the legacy session's token-less URI is still served"
    );

    after.forced_amf_ue_ngap_id = Some(sr_id);
    let nas = protected_idle_service_request(&ue.amf_ue, tmsi, original.amf_ue.ul_count + 1);
    after
        .handle_initial_ue_message(1, &service_request_initial_ue(nas))
        .await
        .expect("handled");
    settle_until(&mut after, || {
        uris_sent(&pcf_seen, "notificationUri").len() >= 2
    })
    .await;
    for _ in 0..3 {
        settle_offloaded_sbi(&mut after).await;
    }
    assert!(
        uris_sent(&pcf_seen, "notificationUri")
            .iter()
            .all(|u| u.contains("-policy-notify/") && !u.ends_with("-policy-notify")),
        "the PCF was offered tokened URIs"
    );
    let (now_id, ue) = after.ue_auth_state.find_by_supi(supi).expect("held");
    assert!(ue.amf_ue.policy_association.notify_token.is_none());
    assert!(ue.amf_ue.ue_policy_association.notify_token.is_none());
    assert!(ue.amf_ue.sdm_notify_token.is_none(), "#1748: no SDM token");
    assert!(ue.amf_ue.pre_1518_callbacks, "still a pre-#1518 context");
    assert_ne!(
        namf_post(
            format!("/namf-callback/v1/{supi}/am-policy-notify/update"),
            serde_json::json!({})
        )
        .await,
        404,
        "the token-less AM policy URI is still served"
    );
    store_now(&mut after).await;
    assert!(
        !alone.get(supi).expect("rewritten").callback_tokens,
        "the record stays pre-#1518"
    );
    crash(&mut after, now_id);
}

/// **#1642** (retries are idempotent): a refused serving-AMF update is retried with
/// the same tokened URI, and the one accepted is the one adopted. An answer applied
/// again, or another answer for a session or association that already took a token
/// (a later takeover's), changes nothing: the first accepted token stays.
///
/// REVERT-VERIFIED: with `apply_status_token` or `apply_policy_token` overwriting a
/// recorded token, this fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retried_or_repeated_migration_answer_has_one_effect_1642() {
    let (_smf, smf_port, smf_seen) = flaky_smf(1).await;
    let (_udm, udm_port, _) = answering_nf(204).await;
    let (_pcf, pcf_port, _) = answering_nf(204).await;
    let _env = SmfEnvGuard::acquire(smf_port).await;
    let (id, tmsi) = (16_420_301u64, 0x1642_0301u32);
    let supi = "imsi-001010001642301";
    let (mut after, _alone, rid, _) =
        restored_pre_1518(id, tmsi, supi, smf_port, udm_port, pcf_port).await;

    settle_until(&mut after, || psi5_nonce(rid).is_some()).await;
    let sent = uris_sent(&smf_seen, "smContextStatusUri");
    assert_eq!(sent.len(), 2, "refused once, then retried: {sent:?}");
    assert_eq!(sent[0], sent[1], "the retry carries the same URI");
    let key = after
        .ue_auth_state
        .get(rid)
        .and_then(|s| s.amf_ue.sm_context_status_key.clone())
        .expect("key");
    let nonce = psi5_nonce(rid).expect("adopted");
    assert_eq!(
        sent[1],
        crate::sbi_path::sm_context_status_uri(
            supi,
            5,
            Some(&crate::sbi_path::sm_context_status_token(&key, 5, &nonce))
        )
    );

    // The same session's answer again, with another nonce: the first stays.
    let again = super::super::ue_context_takeover::StatusTokenAnswer {
        supi: supi.to_string(),
        psi: 5,
        sm_ref: "ref-1642".to_string(),
        key: key.clone(),
        nonce: "another-nonce".to_string(),
    };
    after.apply_status_token(again.clone());
    after.apply_status_token(again);
    assert_eq!(psi5_nonce(rid).as_deref(), Some(nonce.as_str()));

    // An association's token, applied twice and then superseded: one effect.
    let policy = |token: &str| super::super::ue_context_takeover::PolicyTokenAnswer {
        supi: supi.to_string(),
        kind: super::super::ue_context_takeover::PolicyKind::Am,
        pol_asso_id: "am-pol-1642".to_string(),
        token: token.to_string(),
    };
    after.apply_policy_token(policy("first"));
    after.apply_policy_token(policy("first"));
    after.apply_policy_token(policy("second"));
    let ue = after.ue_auth_state.get(rid).expect("held");
    assert_eq!(
        ue.amf_ue.policy_association.notify_token.as_deref(),
        Some("first")
    );
    crash(&mut after, rid);
}

/// **#1642** (cancellation and late answers): a token is adopted only from the
/// answer to its own update, applied on the NGAP task; an update dropped before its
/// answer adopts nothing (there is no state to undo). A late answer whose session or
/// association is gone, is another SM context or another association now, or was
/// derived under a key the UE does not hold, changes nothing, and the token-less
/// URIs stay served.
///
/// REVERT-VERIFIED: without the SM-context and association-id checks, or the key
/// check, in the apply functions, this fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_for_another_session_or_association_changes_nothing_1642() {
    let (_smf, smf_port, _) = answering_nf(403).await;
    let (_udm, udm_port, _) = answering_nf(403).await;
    let (_pcf, pcf_port, _) = answering_nf(403).await;
    let _env = SmfEnvGuard::acquire(smf_port).await;
    let (id, tmsi) = (16_420_401u64, 0x1642_0401u32);
    let supi = "imsi-001010001642401";
    let (mut after, _alone, rid, _) =
        restored_pre_1518(id, tmsi, supi, smf_port, udm_port, pcf_port).await;
    for _ in 0..5 {
        settle_offloaded_sbi(&mut after).await;
    }
    assert!(psi5_nonce(rid).is_none(), "the SMF refused");
    let key = after
        .ue_auth_state
        .get(rid)
        .and_then(|s| s.amf_ue.sm_context_status_key.clone())
        .expect("key");
    let status = |sm_ref: &str, key: &str| super::super::ue_context_takeover::StatusTokenAnswer {
        supi: supi.to_string(),
        psi: 5,
        sm_ref: sm_ref.to_string(),
        key: key.to_string(),
        nonce: "late".to_string(),
    };
    after.apply_status_token(status("ref-of-another-context", &key));
    after.apply_status_token(status("ref-1642", "a-key-the-ue-does-not-hold"));
    assert!(psi5_nonce(rid).is_none(), "neither is this session's");
    let policy = |pol: &str| super::super::ue_context_takeover::PolicyTokenAnswer {
        supi: supi.to_string(),
        kind: super::super::ue_context_takeover::PolicyKind::Ue,
        pol_asso_id: pol.to_string(),
        token: "late".to_string(),
    };
    after.apply_policy_token(policy("ue-pol-of-before"));
    let ue = after.ue_auth_state.get(rid).expect("held");
    assert!(ue.amf_ue.ue_policy_association.notify_token.is_none());
    assert!(ue.amf_ue.pre_1518_callbacks);

    // The session is released meanwhile: its late answer finds nothing.
    after.sm_context_refs.remove(&(rid, 5));
    after.apply_status_token(status("ref-1642", &key));
    assert!(psi5_nonce(rid).is_none());
    assert_ne!(
        namf_post(
            format!("/namf-callback/v1/{supi}/ue-policy-notify/update"),
            serde_json::json!({})
        )
        .await,
        404,
        "the token-less UE policy URI is still served"
    );
    crash(&mut after, rid);
}
