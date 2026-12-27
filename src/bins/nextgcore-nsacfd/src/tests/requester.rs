//! Who a request is from, and what follows for the callbacks, the sessions and the quotas:
//! #3002, #3005, #3006, #3441.

use super::*;
use crate::registrations::{MAX_REPLACED, WALKS};

const G: AccessType = AccessType::ThreeGpp;
const N: AccessType = AccessType::NonThreeGpp;
const DONE: AdmissionResult = AdmissionResult::Admitted;
const FULL: AdmissionResult = AdmissionResult::RejectedQuotaExceeded;

fn one(access: AccessType) -> AccessSet {
    AccessSet::single(access)
}

/// A context with the slices SST 1 and SST 2, each for `max` UEs and sessions.
fn context(max: u64) -> (NsacfContext, SNssai, SNssai) {
    let mut ctx = NsacfContext::new();
    ctx.init(64);
    let slices = [SNssai::new(1, None), SNssai::new(2, None)];
    for slice in &slices {
        ctx.quota_add(slice.clone(), max, max).unwrap();
    }
    let [a, b] = slices;
    (ctx, a, b)
}

fn sessions(ctx: &NsacfContext, slice: &SNssai) -> u64 {
    let quota = ctx.quota_find_by_snssai(slice).unwrap();
    quota.current_pdu_sessions()
}

/// The session of `imsi-1` at `smf`.
fn increase(ctx: &NsacfContext, slice: &SNssai, smf: &str) -> AdmissionResult {
    ctx.admit_pdu_session(slice, smf, "imsi-1:5", one(G))
}

/// It ends successfully; how many sessions are left.
fn decrease(ctx: &NsacfContext, slice: &SNssai, smf: &str) -> u64 {
    let outcome = ctx.release_pdu_session(slice, smf, "imsi-1:5", one(G));
    assert_ne!(outcome, ReleaseOutcome::SliceNotFound);
    sessions(ctx, slice)
}

/// #3441: the new SMF comes before the old one goes, or after it.
#[test]
fn the_old_smf_does_not_take_out_the_session_of_the_new_one_3441() {
    let (ctx, slice, _) = context(1);
    assert_eq!(increase(&ctx, &slice, "old"), DONE);
    assert_eq!(increase(&ctx, &slice, "new"), DONE, "it is counted already");
    assert_eq!(sessions(&ctx, &slice), 1);
    assert_eq!(decrease(&ctx, &slice, "old"), 1);
    let other = ctx.admit_pdu_session(&slice, "old", "imsi-2:5", one(G));
    assert_eq!(other, FULL, "the slice is still full");
    assert_eq!(decrease(&ctx, &slice, "new"), 0);

    assert_eq!(increase(&ctx, &slice, "old"), DONE);
    assert_eq!(decrease(&ctx, &slice, "old"), 0);
    assert_eq!(increase(&ctx, &slice, "new"), DONE);
    assert_eq!(decrease(&ctx, &slice, "new"), 0);
}

/// #3441: an old SMF that never sends its DECREASE keeps no place in the slice.
#[test]
fn an_old_smf_that_never_releases_leaves_nothing_3441() {
    let (ctx, slice, _) = context(1);
    increase(&ctx, &slice, "old");
    increase(&ctx, &slice, "new");
    assert_eq!(decrease(&ctx, &slice, "new"), 0);
    let other = ctx.admit_pdu_session(&slice, "new", "imsi-2:5", one(G));
    assert_eq!(other, DONE);
}

/// #3441: any other sender releases the session, as §5.2.2.4.2 says: one of the same SMF
/// set, and one without `nfId`.
#[test]
fn a_decrease_of_an_smf_that_was_not_replaced_counts_3441() {
    let (ctx, slice, _) = context(9);
    for sender in ["another-of-the-set", ""] {
        increase(&ctx, &slice, "old");
        increase(&ctx, &slice, "new");
        assert_eq!(decrease(&ctx, &slice, sender), 0, "{sender:?}");
    }
    // Without an `nfId` in the INCREASE nobody is replaced.
    increase(&ctx, &slice, "");
    increase(&ctx, &slice, "new");
    increase(&ctx, &slice, "");
    assert_eq!(decrease(&ctx, &slice, "old"), 0);
}

/// #3441: a former owner that sends INCREASE is the owner again, the list has a limit, and
/// the two slices of a session do not touch each other.
#[test]
fn the_last_increase_makes_the_owner_3441() {
    let (ctx, slice, second) = context(9);
    increase(&ctx, &slice, "a");
    increase(&ctx, &slice, "b");
    increase(&ctx, &slice, "a");
    assert_eq!(decrease(&ctx, &slice, "b"), 1);
    assert_eq!(decrease(&ctx, &slice, "a"), 0);

    increase(&ctx, &slice, "old");
    increase(&ctx, &second, "new");
    assert_eq!(decrease(&ctx, &slice, "old"), 0);
    assert_eq!(sessions(&ctx, &second), 1);

    for n in 0..MAX_REPLACED + 5 {
        increase(&ctx, &slice, &format!("smf-{n}"));
    }
    let quota = ctx.quota_find_by_snssai(&slice).unwrap();
    let session = quota.pdu_sessions.get("imsi-1:5").unwrap();
    assert_eq!(session.replaced().len(), MAX_REPLACED);
    assert_eq!(session.owner(), format!("smf-{}", MAX_REPLACED + 4));
}

/// #3441 with two legs: the old SMF releases them one after the other, and a leg that only
/// it had is not counted for the new session.
#[test]
fn the_legs_of_an_old_session_are_not_those_of_the_new_one_3441() {
    let (ctx, slice, _) = context(9);
    ctx.admit_pdu_session(&slice, "old", "imsi-1:5", AccessSet::all());
    increase(&ctx, &slice, "new");
    let on = |access| {
        let quota = ctx.quota_find_by_snssai(&slice).unwrap();
        quota.current_pdu_access(access)
    };
    assert_eq!((on(G), on(N)), (1, 0));
    ctx.update_pdu_access(&slice, "old", "imsi-1:5", one(N));
    assert_eq!((on(G), on(N)), (1, 0), "an UPDATE of the old SMF");
    assert_eq!(decrease(&ctx, &slice, "old"), 1);
    ctx.release_pdu_session(&slice, "old", "imsi-1:5", one(N));
    assert_eq!((on(G), on(N)), (1, 0));
    let late = ctx.update_pdu_access(&slice, "new", "imsi-1:5", one(N));
    assert_eq!(late, UpdateOutcome::Updated(None));
    assert_eq!((on(G), on(N)), (0, 1));
}

/// #3441: the state file has the SMFs, and one from before them still loads.
#[test]
fn the_smf_of_a_session_survives_a_restart_3441() {
    let file = std::env::temp_dir().join(format!("nsacf-3441-{}.json", uuid::Uuid::new_v4()));
    let start = || {
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        ctx.set_state_file(Some(file.clone()));
        ctx.load_state();
        ctx
    };
    let slice = SNssai::new(1, None);
    let ctx = start();
    ctx.quota_add(slice.clone(), 9, 9).unwrap();
    increase(&ctx, &slice, "old");
    increase(&ctx, &slice, "new");
    assert_eq!(decrease(&start(), &slice, "old"), 1);
    assert_eq!(
        decrease(&start(), &slice, "old"),
        0,
        "it was released before"
    );

    increase(&ctx, &slice, "old");
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let quota = state["quotas"][0].as_object_mut().unwrap();
    assert!(quota.remove("pduSessionsBySmf").is_some());
    std::fs::write(&file, state.to_string()).unwrap();
    let ctx = start();
    assert_eq!(sessions(&ctx, &slice), 1);
    assert_eq!(decrease(&ctx, &slice, "whoever"), 0);
    std::fs::remove_file(&file).unwrap();
}

/// #3006: no operation of an admission goes through the members of the slice, with limits
/// and a subscription per access type and with a state file.
#[test]
fn an_admission_does_not_depend_on_the_number_of_members_3006() {
    nextgcore_sbi::test_support::use_dev_profile();
    let file = std::env::temp_dir().join(format!("nsacf-3006-{}.json", uuid::Uuid::new_v4()));
    let (ctx, slice, _) = context(1_000_000);
    let limits = AccessLimits {
        max_ues_3gpp: Some(900_000),
        max_ues_n3gpp: Some(900_000),
        max_pdu_3gpp: Some(900_000),
        max_pdu_n3gpp: Some(900_000),
        access_types: None,
    };
    ctx.quota_configure(slice.clone(), 1_000_000, 1_000_000, limits);
    let doc = json!({
        "eventNotifyUri": "http://127.0.0.1:9/ee", "nfId": "nwdaf",
        "event": { "eventType": "NUM_OF_REGD_UES", "eventTrigger": "THRESHOLD",
            "notifThreshold": { "numericValNumUes": 500_000 },
            "eventFilter": [{ "sst": 1 }] },
    });
    let (event, slices) = validate_subscription_doc(&doc).ok().unwrap();
    assert!(ctx.subscription_add(build_subscription("s", &doc, &event, slices)));
    ctx.set_state_file(Some(file.clone()));
    let changed = ctx.state_writer().expect("there is a state file");

    let walks = WALKS.with(std::cell::Cell::get);
    for n in 0..2_000 {
        let (supi, session) = (format!("imsi-{n}"), format!("imsi-{n}:1"));
        ctx.admit_ue(&slice, "amf", &supi, one(G));
        ctx.update_ue_access(&slice, "amf", &supi, one(N));
        ctx.admit_pdu_session(&slice, "smf", &session, one(G));
        ctx.update_pdu_access(&slice, "smf", &session, one(N));
        ctx.reports_after_change(&slice, 0);
        ctx.ue_accesses(&slice, &supi);
        if n % 2 == 0 {
            ctx.release_ue(&slice, "amf", &supi, one(N));
            ctx.release_pdu_session(&slice, "smf", &session, one(N));
        }
    }
    assert_eq!(WALKS.with(std::cell::Cell::get), walks);
    assert!(!file.exists(), "the request does not write");
    let quota = ctx.quota_find_by_snssai(&slice).unwrap();
    let counts = (quota.current_ues(), quota.current_ues_access(G));
    assert_eq!((counts, quota.current_ues_access(N)), ((1_000, 0), 1_000));
    assert_eq!(quota.current_pdu_access(N), 1_000);

    // The writer was told, once for all.
    let told = futures_now(changed.notified());
    assert!(told && !futures_now(changed.notified()));
    ctx.save_state();
    assert!(file.exists());
    std::fs::remove_file(&file).unwrap();
}

/// Whether `future` is ready at once.
fn futures_now(future: impl std::future::Future) -> bool {
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    std::pin::pin!(future).poll(&mut context).is_ready()
}

/// #3006: the first change is written at once, and those of the next second together.
#[tokio::test]
async fn the_state_file_is_written_at_a_bounded_rate_3006() {
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (changed, count) = (Arc::<tokio::sync::Notify>::default(), Arc::clone(&writes));
    let save = move || {
        count.fetch_add(1, Ordering::SeqCst);
    };
    let writer = tokio::spawn(run_state_writer(Arc::clone(&changed), save));
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_millis(500) {
        changed.notify_one();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    assert_eq!(
        writes.load(Ordering::SeqCst),
        2,
        "the last change is not lost"
    );
    writer.abort();
}

/// #3441: the `nfId` of the request says which SMF sends it.
#[tokio::test]
async fn the_nf_id_of_the_request_is_the_smf_3441() {
    let _guard = GLOBAL_CTX_TEST_LOCK.lock().await;
    nsacf_context_init(64);
    let slice = SNssai::new(34, None);
    with_nsacf_context(|c| c.quota_add(slice.clone(), 10, 10));
    for (smf, flag, counted) in [
        (Some("old"), "INCREASE", 1),
        (Some("new"), "INCREASE", 1),
        (Some("old"), "DECREASE", 1),
        (Some("new"), "DECREASE", 0),
        (Some("old"), "INCREASE", 1),
        (Some("new"), "INCREASE", 1),
        (None, "DECREASE", 0),
    ] {
        let mut body = json!({ "pduACRequestInfo": [{
            "supi": "imsi-3441",
            "pduSessionId": 5,
            "anType": "3GPP_ACCESS",
            "acuOperationList": [{ "updateFlag": flag, "snssai": { "sst": 34 } }],
        }]});
        if let Some(smf) = smf {
            body["nfId"] = json!(smf);
        }
        let request = SbiRequest::post("/nnsacf-nsac/v1/slices/pdus")
            .with_body(body.to_string(), "application/json");
        assert_eq!(nsacf_sbi_request_handler(request).await.status, 204);
        let now = with_nsacf_context(|c| sessions(c, &slice)).unwrap();
        assert_eq!(now, counted, "{smf:?} {flag}");
    }
}

const AMF: &str = "aaaaaaaa-3005-4000-8000-0000000000a1";
const INTRUDER: &str = "bbbbbbbb-3005-4000-8000-0000000000b2";

/// A NumOfUEsUpdate that names the NF `nf_id` and has the EAC callback `uri`, from the holder
/// of the access token of `caller`.
async fn eac_request(caller: Option<&str>, nf_id: &str, uri: serde_json::Value) -> u16 {
    let mut body = ue_ac_body("imsi-3005", "INCREASE", 35);
    body["nfId"] = json!(nf_id);
    body["eacNotificationUri"] = uri;
    let mut request = SbiRequest::post("/nnsacf-nsac/v1/slices/ues")
        .with_body(body.to_string(), "application/json");
    request.oauth2_subject = caller.map(str::to_string);
    nsacf_sbi_request_handler(request).await.status
}

/// #3005: only the AMF itself sets, changes and removes its EAC callback.
#[tokio::test]
async fn an_eac_callback_belongs_to_its_amf_3005() {
    let _guard = GLOBAL_CTX_TEST_LOCK.lock().await;
    use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
    set_sbi_profile_override(SbiProfile::Dev);
    nsacf_context_init(64);
    let slice = SNssai::new(35, None);
    with_nsacf_context(|c| c.quota_add(slice.clone(), 10, 10));
    let uri = |port: u16| json!(format!("http://127.0.0.1:{port}/eac"));
    let held = || {
        let all = with_nsacf_context(|c| c.eac_callbacks()).unwrap();
        all.into_iter()
            .find(|(nf, _)| nf == AMF)
            .map(|(_, uri)| uri)
    };
    let registered = || {
        let ues = with_nsacf_context(|c| c.ue_accesses(&slice, "imsi-3005"));
        !ues.unwrap().is_empty()
    };

    assert_eq!(eac_request(Some(INTRUDER), AMF, uri(1)).await, 403);
    assert!(held().is_none() && !registered(), "nothing was done");
    assert_eq!(eac_request(Some(AMF), AMF, uri(2)).await, 204);
    assert!(registered());
    for caller in [Some(INTRUDER), None] {
        assert_eq!(eac_request(caller, AMF, uri(3)).await, 403);
        assert_eq!(eac_request(caller, AMF, json!(null)).await, 403);
        assert_eq!(held().unwrap(), uri(2));
    }
    assert_eq!(eac_request(Some(AMF), AMF, uri(4)).await, 204);
    assert_eq!(held().unwrap(), uri(4));
    assert_eq!(eac_request(Some(AMF), AMF, json!(null)).await, 204);
    assert!(held().is_none());

    // Without an identity: as before under `dev`.
    assert_eq!(eac_request(None, AMF, uri(5)).await, 204);
    assert_eq!(eac_request(None, AMF, json!(null)).await, 204);
}

/// The profile belongs to the whole process, and other tests set `dev` at any time.
#[test]
fn an_eac_callback_needs_an_identity_in_production_3005() {
    nextgcore_sbi::test_support::run_in_production("tests::requester::in_production_3005");
}

#[tokio::test]
#[ignore = "an_eac_callback_needs_an_identity_in_production_3005 runs it"]
async fn in_production_3005() {
    nsacf_context_init(8);
    with_nsacf_context(|c| c.quota_add(SNssai::new(35, None), 10, 10));
    let uri = json!("https://amf.example:1/eac");
    assert_eq!(eac_request(None, AMF, uri.clone()).await, 403);
    let held = || with_nsacf_context(|c| c.eac_callbacks()).unwrap().len();
    assert_eq!(held(), 0);
    assert_eq!(eac_request(Some(AMF), AMF, uri).await, 204);
    assert_eq!(held(), 1);
}

/// #3005: a callback that fails for a long time goes, and the list has a limit.
#[test]
fn eac_callbacks_do_not_stay_for_ever_3005() {
    let (ctx, ..) = context(1);
    let failed = |nf: &str, now| ctx.eac_notified(nf, "http://a/", false, now);
    assert!(ctx.eac_subscription_set("amf", "http://a/", None));
    (0..9).for_each(|n| failed("amf", 1_000 + n));
    assert!(ctx.eac_subscription_exists("amf"), "not for long yet");
    ctx.eac_notified("amf", "http://a/", true, 1_010);
    failed("amf", 2_000);
    failed("amf", 9_000);
    assert!(ctx.eac_subscription_exists("amf"), "two failures");
    ctx.eac_notified("amf", "http://before/", false, 9_001);
    assert!(ctx.eac_subscription_exists("amf"), "of an earlier callback");
    failed("amf", 9_002);
    assert!(!ctx.eac_subscription_exists("amf"));

    for n in 0..MAX_EAC_SUBSCRIPTIONS {
        assert!(ctx.eac_subscription_set(&format!("amf-{n}"), "http://a/", None));
    }
    assert!(!ctx.eac_subscription_set("one-more", "http://a/", None));
    assert!(ctx.eac_subscription_set("amf-7", "http://b/", None));
    failed("amf-9", 10_000);
    failed("amf-8", 9_000);
    assert!(ctx.eac_subscription_set("one-more", "http://a/", None));
    assert!(!ctx.eac_subscription_exists("amf-8"), "failing the longest");
    assert_eq!(ctx.eac_callbacks().len(), MAX_EAC_SUBSCRIPTIONS);
}

/// #3002: each visited PLMN gets the quota that is configured for it, of the type it asks
/// for, and never the limit of the slice.
#[tokio::test]
async fn a_roaming_quota_is_that_of_the_plmn_3002() {
    let (server, port, _guard) = start_nsacf_server().await;
    let client = SbiClient::with_host_port("127.0.0.1", port);
    let yaml = r#"
sst: 32
max_ues: 1000
roaming_quotas:
  - { mcc: "262", mnc: "01", max_ues: 100, max_pdu_sessions: 200 }
  - { mcc: 262, mnc: 001, max_ues: 5 }
"#;
    let quota: SliceQuotaYaml = serde_yaml::from_str(yaml).unwrap();
    let slice = SNssai::new(32, None);
    with_nsacf_context(|c| {
        c.quota_add(slice.clone(), 1000, u64::MAX).unwrap();
        c.configure_roaming(&slice, quota.roaming().unwrap());
    });
    let ask = |mnc: &'static str, quota_type: &'static str| {
        let mut body = quota_update_request(32);
        body["plmnId"]["mnc"] = json!(mnc);
        body["quotaType"] = json!(quota_type);
        let client = &client;
        async move {
            let path = "/nnsacf-nsac/v1/slices/roaming-quotas/query";
            let resp = client.post_json(path, &body).await.unwrap();
            let content = resp.http.content.as_deref().unwrap();
            let mut answer: serde_json::Value = serde_json::from_str(content).unwrap();
            if resp.status == 200 {
                let of = answer.as_object_mut().unwrap().remove("snssai");
                assert_eq!(of, Some(json!({ "sst": 32 })));
                return (200, answer);
            }
            (resp.status, answer["cause"].clone())
        }
    };
    let (ues, pdus) = (
        json!({ "maxUesNumber": 100 }),
        json!({ "maxPdusNumber": 200 }),
    );
    let both = json!({ "maxUesNumber": 100, "maxPdusNumber": 200 });
    assert_eq!(ask("01", "MAX_UE_NUM").await, (200, ues));
    assert_eq!(ask("01", "MAX_PDU_NUM").await, (200, pdus));
    assert_eq!(ask("01", "BOTH").await, (200, both));
    let few = json!({ "maxUesNumber": 5 });
    assert_eq!(ask("001", "BOTH").await, (200, few));
    let none = (404, json!("QUOTA_NOT_FOUND"));
    assert_eq!(ask("001", "MAX_PDU_NUM").await, none);
    assert_eq!(ask("02", "BOTH").await, none, "no quota for this one");
    let unknown = ask("01", "NUM_OF_UES").await;
    assert_eq!(unknown, (400, json!("MANDATORY_IE_INCORRECT")));
    server.stop().await.unwrap();
}

/// A quota that is made at runtime for one SD, and is there again after a restart, has no
/// roaming quotas of its own: those configured for the SST still apply. Those configured for
/// the SD, also none, come first.
#[tokio::test]
async fn a_quota_made_at_runtime_keeps_the_roaming_quotas_3002() {
    let (server, port, _guard) = start_nsacf_server().await;
    let client = SbiClient::with_host_port("127.0.0.1", port);
    let of = |max| RoamingQuota {
        plmn: PlmnId {
            mcc: "262".into(),
            mnc: "01".into(),
        },
        max_ues: Some(max),
        max_pdu_sessions: None,
    };
    let configure = |c: &NsacfContext| {
        let sds = [None, Some(1), Some(2)];
        for (sd, quotas) in sds.into_iter().zip([vec![of(100)], vec![of(7)], vec![]]) {
            let slice = SNssai::new(33, sd);
            c.configure_roaming(&slice, quotas);
            c.quota_add(slice, 1000, 1000).unwrap();
        }
    };
    let asked = |c: &NsacfContext, sd| {
        let (slice, quota) = c.roaming_quota(&SNssai::new(33, sd), &of(0).plmn).unwrap();
        (slice.sd, quota.and_then(|q| q.max_ues))
    };
    let expected = [
        (None, (None, Some(100))),
        (Some(1), (Some(1), Some(7))),
        (Some(2), (Some(2), None)),
        (Some(3), (None, Some(100))),
    ];
    let path = std::env::temp_dir().join(format!("nsacf-3002-{}.json", uuid::Uuid::new_v4()));
    with_nsacf_context(|c| {
        c.set_state_file(Some(path.clone()));
        configure(c);
    });
    let update = json!({ "snssai": { "sst": 33, "sd": "000003" }, "maxUesNumber": 50 });
    let to = "/nnsacf-nsac/v1/slices/local-configs/update";
    assert_eq!(client.post_json(to, &update).await.unwrap().status, 204);
    with_nsacf_context(|c| {
        let own = c.quota_find_by_snssai(&SNssai::new(33, Some(3))).unwrap();
        assert_eq!((own.s_nssai.sd, own.max_ues), (Some(3), 50));
        for (sd, wanted) in expected {
            assert_eq!(asked(c, sd), wanted, "{sd:?}");
        }
        c.save_state();
        c.set_state_file(None);
    });

    let mut restarted = NsacfContext::new();
    restarted.init(64);
    restarted.set_state_file(Some(path.clone()));
    assert!(restarted.load_state());
    configure(&restarted);
    let own = restarted.quota_find_by_snssai(&SNssai::new(33, Some(3)));
    assert_eq!(own.unwrap().max_ues, 50);
    for (sd, wanted) in expected {
        assert_eq!(asked(&restarted, sd), wanted, "{sd:?} after a restart");
    }
    let none = restarted.roaming_quota(&SNssai::new(34, None), &of(0).plmn);
    assert!(none.is_none(), "no quota for the slice");
    let _ = std::fs::remove_file(&path);
    server.stop().await.unwrap();
}

/// A state file that cannot be written is tried again every second, and logged when that
/// begins and when it ends.
#[test]
fn a_state_file_that_fails_is_logged_once_3006() {
    let (ctx, _, _) = context(1);
    let mut levels = Vec::new();
    for ok in [true, false, false, false, true, true, false] {
        let written = if ok { Ok(()) } else { Err("full".to_string()) };
        levels.push(ctx.state_write_message(written).map(|(level, _)| level));
    }
    let (begin, end) = (Some(log::Level::Error), Some(log::Level::Info));
    assert_eq!(levels, [None, begin, None, None, end, None, begin]);

    // And as `save_state` does it.
    let dir = std::env::temp_dir().join(format!("nsacf-3006-{}", uuid::Uuid::new_v4()));
    let (ctx, _, _) = context(1);
    ctx.set_state_file(Some(dir.join("gone").join("state.json")));
    std::fs::write(&dir, "not a directory").unwrap();
    ctx.save_state();
    ctx.save_state();
    let again = ctx.state_write_message(Err(String::new()));
    assert!(again.is_none(), "it is logged already");
    std::fs::remove_file(&dir).unwrap();
    std::fs::create_dir_all(dir.join("gone")).unwrap();
    ctx.save_state();
    let after = ctx.state_write_message(Ok(()));
    assert!(after.is_none(), "the end is logged already");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_wrong_roaming_quota_is_an_error_3002() {
    for (quotas, why) in [
        (r#"[{ mcc: 262, mnc: 1, max_ues: 1 }]"#, "mnc"),
        (r#"[{ mcc: 26, mnc: "01", max_ues: 1 }]"#, "mcc"),
        (r#"[{ mcc: "262", mnc: "1a", max_ues: 1 }]"#, "mnc"),
        (r#"[{ mcc: 262, mnc: [], max_ues: 1 }]"#, "mnc"),
        (r#"[{ mcc: "262", mnc: "01" }]"#, "no limit"),
        (
            r#"[{ mcc: "262", mnc: "01", max_ues: 1 }, { mcc: "262", mnc: "01", max_ues: 2 }]"#,
            "two",
        ),
    ] {
        let yaml = format!("sst: 1\nroaming_quotas: {quotas}\n");
        let quota: SliceQuotaYaml = serde_yaml::from_str(&yaml).unwrap();
        let error = quota.roaming().unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    }
    let none: SliceQuotaYaml = serde_yaml::from_str("sst: 1").unwrap();
    assert!(none.roaming().unwrap().is_empty());
}
