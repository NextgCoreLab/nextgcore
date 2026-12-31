//! The PDU sessions are registered again at the UDM after a data loss at the UDR (#3567).

use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::divided::{supis, Nrf, Peer};

use super::*;
use crate::context::{smf_context_init, AmbientRestore, SeededState, PROCESS_STATE_TEST_LOCK};
use crate::udm::EpsInterworkingInd;

/// 2023-11-14T22:13:20Z.
const SYNCHRONIZED: i64 = 1_700_000_000;
const SINCE: &str = "2023-11-14T22:13:20Z";
const PSI: u8 = 5;

type Seen = Arc<Mutex<Vec<(String, Value)>>>;

fn supi(n: u64) -> String {
    format!("imsi-00101000356710{n}")
}

fn token(name: &str) -> CallbackToken {
    serde_json::from_value(name.into()).expect("a token")
}

/// Session `n`: registered at the UDM, with its user plane deactivated. Its reference.
fn add(n: u64) -> String {
    let smf = smf_self();
    let smf = smf.read().unwrap();
    let ue = smf.ue_find_by_supi(&supi(n));
    let ue = ue.or_else(|| smf.ue_add_by_supi(&supi(n))).expect("ue");
    let sess = smf.sess_add_by_psi(ue.id, PSI).expect("session");
    let of = sess.sm_context_ref.expect("reference");
    let mut b = PolicyBinding::snapshot_default();
    b.supi = supi(n);
    b.gpsi = Some(format!("msisdn-49170000000{n}"));
    b.psi = PSI;
    b.dnn = "internet".to_string();
    (b.sst, b.sd) = (1, Some("010203".to_string()));
    b.udm_registration = Some(UdmRegistration {
        plmn: ("001".to_string(), "01".to_string()),
        eps_interworking: EpsInterworkingInd::None,
        at: SYNCHRONIZED,
        outdated: false,
    });
    b.dereg_notify_token = Some(token(&format!("reg-{n}")));
    b.sdm_notify_token = Some(token(&format!("sdm-{n}")));
    b.sdm_subscription_id = Some(format!("old-{n}"));
    b.sdm_subscription_udm = Some(("192.0.2.1".to_string(), 1));
    smf.policy_bindings.write().unwrap().insert(of.clone(), b);
    of
}

/// The session at `of` ends.
fn end(of: &str) {
    let smf = smf_self();
    let smf = smf.read().unwrap();
    smf.policy_bindings.write().unwrap().remove(of);
    if let Some(sess) = smf.sess_find_by_sm_context_ref(of) {
        smf.sess_remove(sess.id);
    }
}

fn change(of: &str, change: impl FnOnce(&mut PolicyBinding)) {
    assert!(change_session(of, |_| true, change));
}

fn set_user_plane(of: &str, state: UpCnxState) {
    let smf = smf_self();
    let smf = smf.read().unwrap();
    smf.sess_modify_by_sm_context_ref(of, |sess| sess.up_cnx_state = state);
}

struct Rig {
    restoration: Arc<UdmRestoration>,
    udm: SbiServer,
    seen: Seen,
    _seeded: SeededState,
}

/// A UDM that answers `answer`, or, where that is `None`, as one that takes everything.
async fn rig(
    _held: &AmbientRestore<'_>,
    answer: impl Fn(&str) -> Option<SbiResponse> + Send + Sync + 'static,
) -> Rig {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    crate::udm::set_for_test(true);
    crate::reconcile::clear_for_test();
    let seen = Seen::default();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let udm = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let sink = Arc::clone(&seen);
    udm.start(move |request: SbiRequest| {
        let what = format!("{} {}", request.header.method, request.header.uri);
        let body = request.http.content.as_deref();
        let body = body.and_then(|c| serde_json::from_str(c).ok());
        lock(&sink).push((what.clone(), body.unwrap_or_default()));
        let given = answer(&what).unwrap_or_else(|| takes(&request));
        async move { given }
    })
    .await
    .expect("the UDM of the test");
    std::env::remove_var("NRF_URI");
    std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
    std::env::set_var("UDM_SBI_PORT", addr.port().to_string());
    Rig {
        restoration: UdmRestoration::new(at_once()),
        udm,
        seen,
        _seeded: SeededState::track(),
    }
}

fn at_once() -> Pace {
    Pace {
        starts_within: Duration::ZERO,
        ..Pace::default()
    }
}

fn takes(request: &SbiRequest) -> SbiResponse {
    match request.header.method.as_str() {
        "POST" => SbiResponse::with_status(201).with_header("Location", "/subs/new"),
        _ => SbiResponse::with_status(204),
    }
}

fn refused() -> SbiResponse {
    crate::problem_response(403, "MODIFICATION_NOT_ALLOWED", "another SMF has it")
}

fn loss(body: Value) -> DataLoss {
    DataLoss::of(body).unwrap_or_else(|e| panic!("{e}"))
}

/// Until no session waits, and no request came for a while.
async fn settle(restoration: &UdmRestoration, seen: &Seen) {
    let (mut quiet, mut before) = (0, 0);
    for _ in 0..1000 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let now = lock(seen).len();
        let waits = restoration.counts().waiting > 0;
        quiet = if waits || now != before { 0 } else { quiet + 1 };
        before = now;
        if quiet == 25 {
            return;
        }
    }
    panic!("the restoration did not end");
}

impl Rig {
    async fn notify(&self, body: Value) {
        self.restoration.begin(loss(body));
        settle(&self.restoration, &self.seen).await;
    }

    /// The requests since the last call: what, the token of the callback, and the time.
    fn sent(&self) -> Vec<String> {
        let seen = std::mem::take(&mut *lock(&self.seen));
        let mut sent: Vec<String> = seen
            .iter()
            .map(|(what, body)| {
                let callback = ["deregCallbackUri", "callbackReference"];
                let uri = callback.iter().find_map(|name| body[*name].as_str());
                let token = uri.and_then(|uri| uri.rsplit('/').next()).unwrap_or("-");
                let since = body["lastSynchronizationTime"].as_str().unwrap_or("-");
                assert_eq!(body["udrRestartInd"], true, "{what}");
                format!("{what} {token} {since}")
            })
            .collect();
        sent.sort();
        sent
    }
}

fn put(n: u64, since: &str) -> String {
    let supi = supi(n);
    format!("PUT /nudm-uecm/v1/{supi}/registrations/smf-registrations/{PSI} reg-{n} {since}")
}

fn post(n: u64) -> String {
    format!("POST /nudm-sdm/v2/{}/sdm-subscriptions sdm-{n} ", supi(n))
}

/// The affected sessions, and no others, get their registration and then their subscription
/// again, with the callback tokens that they have.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_affected_sessions_are_restored_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |_| None).await;
    std::env::set_var("SMF_PGW_FQDN", "pgw.example");
    let of: Vec<String> = (1..=4).map(add).collect();
    change(&of[0], |b| {
        let registration = b.udm_registration.as_mut().unwrap();
        registration.eps_interworking = EpsInterworkingInd::WithN26;
        // The UDM knows a roamer's slice by that of the home PLMN (#4011).
        let sd = std::mem::take(&mut b.sd);
        b.home_slice = Some(crate::home_slice::HomeSlice { sst: 1, sd });
        b.sst = 5;
    });
    // The UDM took no registration, and has no subscription.
    change(&of[1], |b| {
        (b.udm_registration, b.sdm_subscription_id) = (None, None);
    });
    // On another slice.
    change(&of[3], |b| {
        b.home_slice = Some(crate::home_slice::HomeSlice { sst: 2, sd: None });
    });
    let slices = json!([{ "sst": 1, "sd": "010203" }]);
    let before = now();
    rig.notify(json!({ "sNssaiList": slices, "dnnList": ["internet"] }))
        .await;
    let seen = lock(&rig.seen).clone();
    let position = |method: &str| {
        let is_it =
            |(what, _): &(String, Value)| what.starts_with(method) && what.contains(&supi(1));
        seen.iter().position(is_it).expect(method)
    };
    assert!(position("PUT") < position("POST"));
    let registration = &seen[position("PUT")].1;
    let own = crate::udm::smf_instance_id();
    assert_eq!(registration["smfInstanceId"], own);
    assert_eq!(registration["pduSessionId"], PSI);
    assert_eq!(registration["singleNssai"], slices[0]);
    assert_eq!(registration["plmnId"], json!({ "mcc": "001", "mnc": "01" }));
    assert_eq!(registration["dnn"], "internet");
    assert_eq!(registration["pgwFqdn"], "pgw.example");
    let subscription = &seen[position("POST")].1;
    assert_eq!(subscription["nfInstanceId"], own);
    assert_eq!(subscription["implicitUnsubscribe"], true);
    let monitored = json!([format!("/nudm-sdm/v2/{}/sm-data", supi(1))]);
    assert_eq!(subscription["monitoredResourceUris"], monitored);
    assert_eq!(subscription["singleNssai"], slices[0]);
    assert_eq!(subscription["dnn"], "internet");

    let sent = rig.sent();
    assert_eq!(sent.len(), 4, "{sent:?}");
    assert!(sent[0].starts_with(&post(1)) && sent[1].starts_with(&post(3)));
    assert_eq!(sent[2..], [put(1, SINCE), put(3, SINCE)]);
    for (n, restored) in [(0, true), (2, true), (3, false)] {
        let b = session(&of[n]).expect("it is kept");
        let at = b.udm_registration.expect("registered").at;
        assert_eq!(at >= before, restored, "{n}: {at}");
        let id = if restored { "new" } else { "old-4" };
        assert_eq!(b.sdm_subscription_id.as_deref(), Some(id));
        // #3532: the new one is at the UDM that made it.
        let (host, port) = match restored {
            true => ("127.0.0.1", rig.udm.config().addr.port()),
            false => ("192.0.2.1", 1),
        };
        assert_eq!(b.sdm_subscription_udm, Some((host.to_string(), port)));
    }
    let counts = rig.restoration.counts();
    assert_eq!((counts.waiting, counts.restored), (0, 2));
    rig.udm.stop().await.expect("stop");
}

/// Another notification while a session waits for its turn: what is owed for it adds up, and
/// what was done for the first one is owed again. Another session with the same reference
/// starts with nothing.
#[tokio::test]
async fn what_is_owed_adds_up_3567() {
    // None has its turn before the test ends.
    let restoration = UdmRestoration::new(Pace {
        starts_within: Duration::from_secs(1_000_000),
        ..Pace::default()
    });
    let mut b = PolicyBinding::snapshot_default();
    b.dereg_notify_token = Some(token("one"));
    let nothing = || Owed::of(&b);
    let owed = |now: Owed| {
        restoration.add(vec![("of".to_string(), now)], None);
        lock(&restoration.owed)["of"].clone()
    };
    let what = |owed: &Owed| {
        let subscription = owed.subscription.clone().unwrap_or_default();
        (owed.registration, subscription, owed.active, owed.sent)
    };
    let first = owed(Owed {
        registration: true,
        active: true,
        ..nothing()
    });
    restoration.note("of", &first, |owed| owed.sent = true);
    let subscription = |id: &str| Owed {
        subscription: Some(id.to_string()),
        ..nothing()
    };
    let second = owed(subscription("old"));
    assert_eq!(what(&second), (true, "old".to_string(), true, true));
    // The answer to a request that was sent before the second notification.
    restoration.note("of", &first, |owed| owed.registration = false);
    assert!(lock(&restoration.owed)["of"].registration);
    let third = owed(Owed {
        registration: true,
        ..nothing()
    });
    assert_eq!(what(&third), (true, "old".to_string(), true, true));
    let renewed = owed(subscription("new"));
    assert_eq!(what(&renewed), (true, "new".to_string(), true, true));
    restoration.note("of", &renewed, |owed| owed.registration = false);
    let left = lock(&restoration.owed)["of"].clone();
    assert_eq!(what(&left), (false, "new".to_string(), true, true));

    let other = owed(Owed {
        session: Some(token("other")),
        ..subscription("its-own")
    });
    assert_eq!(what(&other), (false, "its-own".to_string(), false, false));
}

/// A session that was registered outside the impacted period has lost nothing.
#[test]
fn a_session_of_another_time_is_not_affected_3567() {
    let mut b = PolicyBinding::snapshot_default();
    b.udm_registration = Some(UdmRegistration {
        plmn: ("001".to_string(), "01".to_string()),
        eps_interworking: EpsInterworkingInd::None,
        at: SYNCHRONIZED,
        outdated: false,
    });
    let since = |time: &str| is_affected(&loss(json!({ "lastReplicationTime": time })), &b);
    assert!(since(SINCE));
    assert!(!since("2023-11-14T22:13:21Z"));
}

/// Only what the UDM asks for is given again, and with `rediscoveryInd` the UDM of the
/// subscription is forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_udm_asks_for_is_given_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |_| None).await;
    let of = [add(1)];
    rig.notify(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }))
        .await;
    assert_eq!(rig.sent(), [put(1, SINCE)]);
    rig.notify(json!({ "dataToResync": ["UDM_SDM_SUBSCRIBE"] }))
        .await;
    let sent = rig.sent();
    assert!(sent.len() == 1 && sent[0].starts_with(&post(1)), "{sent:?}");
    let udm = Some(("192.0.2.1".to_string(), 1));
    change(&of[0], |b| b.sdm_subscription_udm = udm.clone());
    rig.notify(json!({ "dataToResync": ["UDM_EE_SUBSCRIBE"] }))
        .await;
    assert_eq!(session(&of[0]).unwrap().sdm_subscription_udm, udm);
    rig.notify(json!({ "noResynchronizationRequired": true, "rediscoveryInd": true }))
        .await;
    assert_eq!(session(&of[0]).unwrap().sdm_subscription_udm, None);
    assert!(rig.sent().is_empty());
    rig.udm.stop().await.expect("stop");
}

/// A session whose user plane is active is registered without a time: it is served here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_active_session_is_registered_without_a_time_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |_| None).await;
    let of = [add(1), add(2)];
    set_user_plane(&of[0], UpCnxState::Activated);
    // What a file of the state said, and nobody since.
    set_user_plane(&of[1], UpCnxState::Activated);
    {
        let smf = smf_self();
        let smf = smf.read().unwrap();
        smf.sess_modify_by_sm_context_ref(&of[1], |sess| sess.up_cnx_restored = true);
    }
    rig.notify(json!({})).await;
    let sent = rig.sent();
    assert_eq!(sent[0], format!("{}-", post(1)));
    assert_ne!(sent[1], format!("{}-", post(2)));
    assert_eq!(sent[2..], [put(1, "-"), put(2, SINCE)]);
    rig.udm.stop().await.expect("stop");
}

/// The UDM has a later registration of another SMF: the session stays, and is registered as
/// soon as it is active here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_session_stays_and_is_registered_when_active_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let refuses = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let does = Arc::clone(&refuses);
    let rig = rig(&ambient, move |what| {
        let refuse = what.starts_with("PUT ") && does.load(Ordering::Relaxed);
        refuse.then(refused)
    })
    .await;
    let of = [add(1), add(2)];
    rig.notify(json!({})).await;
    assert_eq!(rig.sent(), [put(1, SINCE), put(2, SINCE)]);
    let counts = rig.restoration.counts();
    assert_eq!((counts.outdated, counts.given_up), (2, 0));
    let is_outdated = |of: &str| session(of).unwrap().udm_registration.unwrap().outdated;
    assert!(is_outdated(&of[0]) && is_outdated(&of[1]));
    assert!(crate::reconcile::parked_for_test().is_empty());

    refuses.store(false, Ordering::Relaxed);
    crate::mark_up_cnx_state(&of[0], UpCnxState::Activating);
    settle(&RESTORATION, &rig.seen).await;
    assert!(rig.sent().is_empty());
    crate::mark_up_cnx_state(&of[0], UpCnxState::Activated);
    settle(&RESTORATION, &rig.seen).await;
    assert_eq!(rig.sent(), [format!("{}-", post(1)), put(1, "-")]);
    assert!(!is_outdated(&of[0]) && is_outdated(&of[1]));
    // It is registered: there is nothing more to do.
    crate::mark_up_cnx_state(&of[0], UpCnxState::Activated);
    RESTORATION.is_active(&of[0]);
    // A PDU SESSION MODIFICATION REQUEST of the UE.
    let _ = crate::handle_n1_sm_message(&of[1], &[0x2e, PSI, 1, 0xc9]).await;
    settle(&RESTORATION, &rig.seen).await;
    let sent = rig.sent();
    assert_eq!(sent, [format!("{}-", post(2)), put(2, "-")]);
    assert!(!is_outdated(&of[1]));
    rig.udm.stop().await.expect("stop");
}

/// A handover that is complete makes the session active too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_registers_an_outdated_session_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let upf = crate::pfcp_path::stand_in::associated_upf().await;
    let rig = rig(&ambient, |_| None).await;
    let of = add(1);
    change(&of, |b| {
        b.udm_registration.as_mut().unwrap().outdated = true
    });
    let smf = smf_self();
    let sessions = |upf_seid: Option<u64>| {
        let smf = smf.read().unwrap();
        let mut all = smf.pfcp_sessions.write().unwrap();
        match upf_seid {
            Some(seid) => all.insert(of.clone(), seid),
            None => all.remove(&of),
        }
    };
    sessions(Some(upf.upf_seid));
    let target = Some((0x75, [10, 0, 0, 5]));
    let completed = crate::eps_to_5gs::handle_completed(&of, target).await;
    assert_eq!(completed.status, 200);
    settle(&RESTORATION, &rig.seen).await;
    sessions(None);
    assert_eq!(rig.sent(), [format!("{}-", post(1)), put(1, "-")]);
    rig.udm.stop().await.expect("stop");
}

/// The session becomes active while the UDM refuses its registration: it is registered, and
/// not only at the next activity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_is_active_after_the_refusal_is_registered_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let of = Arc::new(Mutex::new(String::new()));
    let puts = AtomicU64::new(0);
    let which = Arc::clone(&of);
    let rig = rig(&ambient, move |what| {
        let is_first = what.starts_with("PUT ") && puts.fetch_add(1, Ordering::Relaxed) == 0;
        is_first.then(|| {
            set_user_plane(&lock(&which), UpCnxState::Activated);
            refused()
        })
    })
    .await;
    *lock(&of) = add(1);
    rig.notify(json!({})).await;
    assert_eq!(
        rig.sent(),
        [format!("{}-", post(1)), put(1, "-"), put(1, SINCE)]
    );
    let of = [lock(&of).clone()];
    assert!(!session(&of[0]).unwrap().udm_registration.unwrap().outdated);
    rig.udm.stop().await.expect("stop");
}

/// The session ends while its registration is given again: the UDM does not keep it. That
/// waits while another one is created for the same PDU session ID, which is registered again
/// when it is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_ends_leaves_no_registration_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let gone = Arc::new(Mutex::new(Vec::<String>::new()));
    let ends = Arc::clone(&gone);
    let rig = rig(&ambient, move |what| {
        if what.starts_with("PUT ") {
            lock(&ends).drain(..).for_each(|of| end(&of));
        }
        None
    })
    .await;
    let deregister = Cleanup::UecmDeregister {
        supi: supi(1),
        psi: PSI,
    };
    // Nobody has it afterwards.
    lock(&gone).push(add(1));
    rig.notify(json!({})).await;
    assert_eq!(rig.sent(), [put(1, SINCE)]);
    assert_eq!(crate::reconcile::parked_for_test(), [deregister]);
    crate::reconcile::clear_for_test();

    // Another one is being created, and has its record a moment later.
    lock(&gone).push(add(1));
    let creating = {
        let smf = smf_self();
        let smf = smf.read().unwrap();
        let ue = smf.ue_find_by_supi(&supi(1)).unwrap();
        smf.sess_add_by_psi(ue.id, PSI).unwrap()
    };
    let next = creating.sm_context_ref.unwrap();
    rig.restoration.begin(loss(json!({})));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(rig.sent(), [put(1, SINCE)]);
    assert_eq!(rig.restoration.counts().waiting, 1);
    end(&next);
    let next = add(1);
    change(&next, |b| b.dereg_notify_token = Some(token("reg-next")));
    settle(&rig.restoration, &rig.seen).await;
    assert_eq!(rig.sent(), [put(1, SINCE).replace("reg-1", "reg-next")]);
    assert!(crate::reconcile::parked_for_test().is_empty());
    rig.udm.stop().await.expect("stop");
}

/// The request had no answer, and the session ends before the next try: the UDM may have it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_ends_before_the_next_try_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |what| {
        what.starts_with("PUT ")
            .then(|| SbiResponse::with_status(504))
    })
    .await;
    let of = add(1);
    rig.restoration.begin(loss(json!({})));
    for _ in 0..4000 {
        if !lock(&rig.seen).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    end(&of);
    settle(&rig.restoration, &rig.seen).await;
    assert_eq!(rig.sent(), [put(1, SINCE)]);
    assert_eq!(crate::reconcile::parked_for_test().len(), 1);
    rig.udm.stop().await.expect("stop");
}

/// A session that ended before anything was sent, and one with the same reference that
/// registered by itself, need no restoration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_of_later_is_not_restored_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |_| None).await;
    let of = [add(1), add(2)];
    let affected = rig.restoration.affected(&loss(json!({})), None);
    assert_eq!(affected.len(), 2);
    end(&of[0]);
    change(&of[1], |b| {
        b.dereg_notify_token = Some(token("later"));
        b.sdm_subscription_id = Some("later".to_string());
    });
    rig.restoration.add(affected, None);
    settle(&rig.restoration, &rig.seen).await;
    assert!(rig.sent().is_empty());
    assert!(crate::reconcile::parked_for_test().is_empty());
    rig.udm.stop().await.expect("stop");
}

/// The session ends while its subscription is made: that is ended too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_that_no_session_has_is_ended_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let of = Arc::new(Mutex::new(String::new()));
    let ends = Arc::clone(&of);
    let rig = rig(&ambient, move |what| {
        if what.starts_with("POST ") {
            end(&lock(&ends));
        }
        None
    })
    .await;
    *lock(&of) = add(1);
    rig.notify(json!({})).await;
    let parked = crate::reconcile::parked_for_test();
    let expected = Cleanup::SdmUnsubscribe {
        supi: supi(1),
        subscription_id: "new".to_string(),
        // #3532: the UDM that made it.
        udm: Some(("127.0.0.1".to_string(), rig.udm.config().addr.port())),
    };
    assert_eq!(parked, [expected]);
    rig.udm.stop().await.expect("stop");
}

/// With several UDMs the old subscription can be at another one than the one that lost its
/// state: it is ended there, and the session has one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_at_another_udm_is_replaced_4048() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |_| None).await;
    for (n, status) in [(1, 204), (2, 404), (3, 500)] {
        let ended = Seen::default();
        let sink = Arc::clone(&ended);
        let (other, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |r: SbiRequest| {
                let what = format!("{} {}", r.header.method, r.header.uri);
                lock(&sink).push((what, Value::Null));
                async move { SbiResponse::with_status(status) }
            })
            .await;
        let of = add(n);
        change(&of, |b| {
            b.sdm_subscription_udm = Some(("127.0.0.1".to_string(), addr.port()));
        });
        rig.notify(json!({ "dataToResync": ["UDM_SDM_SUBSCRIBE"] }))
            .await;
        // It ends on a task of its own.
        let is_ended = || async { (!lock(&ended).is_empty()).then_some(()) };
        let (longest, each) = (Duration::from_secs(10), Duration::from_millis(5));
        nextgcore_sbi::test_support::poll_until(longest, each, is_ended).await;
        let old = format!("DELETE /nudm-sdm/v2/{}/sdm-subscriptions/old-{n}", supi(n));
        assert_eq!(*lock(&ended), [(old, Value::Null)], "{status}");
        assert_eq!(rig.sent().len(), 1, "{status}: only the new one here");
        let now = session(&of).unwrap().sdm_subscription().unwrap();
        assert_eq!(now.id, "new");
        assert_eq!(now.udm.unwrap().1, rig.udm.config().addr.port());
        assert!(crate::reconcile::parked_for_test().is_empty(), "{status}");
        end(&of);
        other.stop().await.expect("stop");
    }
    rig.udm.stop().await.expect("stop");
}

/// The session gets another subscription while its old one is given again: it keeps that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_of_its_own_is_kept_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let of = Arc::new(Mutex::new(String::new()));
    let gets = Arc::clone(&of);
    let rig = rig(&ambient, move |what| {
        if what.starts_with("POST ") {
            change(&lock(&gets), |b| {
                b.sdm_subscription_id = Some("own".to_string());
            });
        }
        None
    })
    .await;
    *lock(&of) = add(1);
    rig.notify(json!({})).await;
    let id = session(&lock(&of)).unwrap().sdm_subscription_id;
    assert_eq!(id.as_deref(), Some("own"));
    let parked = crate::reconcile::parked_for_test();
    let is_new = |c: &Cleanup| matches!(c, Cleanup::SdmUnsubscribe { subscription_id, .. } if subscription_id == "new");
    assert!(parked.len() == 1 && is_new(&parked[0]), "{parked:?}");
    rig.udm.stop().await.expect("stop");
}

/// Only the refusal of an older registration says that another SMF has the session.
#[test]
fn another_refusal_says_nothing_about_another_smf_3567() {
    assert!(is_refused_as_older(&Ok(refused())));
    let other = crate::problem_response(403, "UNKNOWN_5GS_SUBSCRIPTION", "no such UE");
    assert!(!is_refused_as_older(&Ok(other)));
    let failed = crate::problem_response(500, "MODIFICATION_NOT_ALLOWED", "it failed");
    assert!(!is_refused_as_older(&Ok(failed)));
    assert!(!is_refused_as_older(&Ok(SbiResponse::with_status(403))));
}

/// The registration is taken and the subscription needs another try: the registration is not
/// given twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_is_given_once_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let posts = AtomicU64::new(0);
    let rig = rig(&ambient, move |what| {
        let is_first = what.starts_with("POST ") && posts.fetch_add(1, Ordering::Relaxed) == 0;
        is_first.then(|| SbiResponse::with_status(503))
    })
    .await;
    let of = [add(1)];
    rig.notify(json!({})).await;
    let sent = rig.sent();
    assert_eq!(sent.len(), 3, "{sent:?}");
    assert_eq!(sent[2], put(1, SINCE));
    let id = session(&of[0]).unwrap().sdm_subscription_id;
    assert_eq!(id.as_deref(), Some("new"));
    rig.udm.stop().await.expect("stop");
}

/// A session that was being created when the notification came is looked at when it is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_is_being_created_is_restored_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |_| None).await;
    let creates = crate::serving_smf_change::BeingCreated::new("the-next", token("t"));
    // Its record is under this reference then.
    rig.restoration.begin(loss(json!({})));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let of = add(1);
    add(2);
    {
        let smf = smf_self();
        let smf = smf.read().unwrap();
        let mut all = smf.policy_bindings.write().unwrap();
        let b = all.remove(&of).unwrap();
        all.insert("the-next".to_string(), b);
    }
    drop(creates);
    tokio::time::sleep(Duration::from_millis(300)).await;
    settle(&rig.restoration, &rig.seen).await;
    let sent = rig.sent();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[1], put(1, SINCE));
    rig.udm.stop().await.expect("stop");
}

/// The UDM notifies at the URI in the NRF profile of the SMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_notification_of_the_udm_is_taken_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |_| None).await;
    add(1);
    let profile = || {
        let scheme = nextgcore_sbi::types::UriScheme::Http;
        crate::build_smf_nf_profile("smf-1", "192.0.2.7", 80, scheme)
    };
    let default = profile()["defaultNotificationSubscriptions"][0].clone();
    assert_eq!(default["notificationType"], "DATA_RESTORATION_NOTIFICATION");
    let uri = default["callbackUri"].as_str().unwrap().to_string();
    let path = uri.split_once("/nsmf-callback").expect("its path").1;
    let path = format!("/nsmf-callback{path}");
    let send = |method: &str, path: &str, body: &str| {
        let mut request = match method {
            "GET" => SbiRequest::get(path),
            _ => SbiRequest::post(path),
        };
        request.http.content = Some(body.to_string());
        crate::smf_sbi_request_handler(request)
    };
    let of_later = r#"{"supiRanges":[{"start":"999","end":"999"}]}"#;
    assert_eq!(send("POST", &path, of_later).await.status, 204);
    let wrong = format!("{CALLBACK_PATH}/wrong");
    assert_eq!(send("POST", &wrong, "{}").await.status, 404);
    assert_eq!(send("GET", &path, "").await.status, 404);
    for (body, cause) in [
        ("", "INVALID_MSG_FORMAT"),
        ("[]", "OPTIONAL_IE_INCORRECT"),
        (r#"{"resetIds":1}"#, "OPTIONAL_IE_INCORRECT"),
    ] {
        let answer = send("POST", &path, body).await;
        let problem = answer.http.content.unwrap();
        let problem: Value = serde_json::from_str(&problem).unwrap();
        assert_eq!((answer.status, &problem["cause"]), (400, &cause.into()));
    }
    settle(&RESTORATION, &rig.seen).await;
    assert!(rig.sent().is_empty());
    assert_eq!(send("POST", &path, "{}").await.status, 204);
    settle(&RESTORATION, &rig.seen).await;
    assert_eq!(rig.sent().len(), 2);
    crate::udm::set_for_test(false);
    assert_eq!(profile().get("defaultNotificationSubscriptions"), None);
    rig.udm.stop().await.expect("stop");
}

/// The state file has the registration. In one of before there is none, and nothing says what
/// the UDM has.
#[tokio::test]
async fn the_registration_is_in_the_state_file_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |_| None).await;
    let b = session(&add(1)).unwrap();
    let mut file = serde_json::to_value(&b).unwrap();
    let read = |file: &Value| serde_json::from_value::<PolicyBinding>(file.clone()).unwrap();
    assert_eq!(read(&file).udm_registration, b.udm_registration);
    let member = file.as_object_mut().unwrap().remove("udm_registration");
    assert!(member.is_some());
    assert_eq!(read(&file).udm_registration, None);
    rig.udm.stop().await.expect("stop");
}

/// `smf.udm_restoration` is read, and a value that no run can work with is refused.
#[test]
fn the_pace_is_configured_3567() {
    let file = std::env::temp_dir().join(format!("smf-3567-{}.yaml", std::process::id()));
    let load = |set: &str| {
        std::fs::write(&file, format!("smf:\n  udm_restoration:\n    {set}\n")).unwrap();
        crate::load_config(file.to_str().unwrap()).map(|config| config.udm_restoration)
    };
    let pace = load("per_second: 20").expect("read");
    assert_eq!((pace.per_second, pace.at_once), (20.0, 8));
    let refused = load("at_once: 0").expect_err("refused").to_string();
    assert!(refused.contains("smf.udm_restoration"), "{refused}");
    std::fs::remove_file(&file).unwrap();
}

/// The counts, by result.
#[test]
fn the_counts_are_metrics_3567() {
    let mut out = String::new();
    let counts = Counts {
        waiting: 4,
        restored: 3,
        outdated: 2,
        given_up: 1,
    };
    render_counts(&mut out, &counts);
    for line in [
        "smf_udm_restoration_waiting_sessions 4",
        "smf_udm_restoration_sessions_total{result=\"restored\"} 3",
        "smf_udm_restoration_sessions_total{result=\"registered_elsewhere\"} 2",
        "smf_udm_restoration_sessions_total{result=\"given_up\"} 1",
    ] {
        assert!(out.lines().any(|l| l == line), "{line}\n{out}");
    }
    assert!(crate::render_metrics().contains("smf_udm_restoration_waiting_sessions"));
}

/// #3628: the sessions of a UE that its AMF registered again go before the others, whichever
/// session of the UE the AMF names, and also before the run starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sessions_of_a_ue_that_the_amf_restored_go_first_3628() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let rig = rig(&ambient, |_| None).await;
    let restoration = UdmRestoration::new(Pace {
        starts_within: Duration::from_secs(1_000_000),
        ..Pace::default()
    });
    let of: Vec<String> = (1..=5).map(add).collect();
    // The third one is another session of the UE of the second one, and the fifth one lost
    // nothing.
    change(&of[2], |b| {
        (b.supi, b.psi) = (supi(2), PSI + 1);
    });
    change(&of[4], |b| b.sst = 2);
    let lost = json!({ "sNssaiList": [{ "sst": 1, "sd": "010203" }] });
    restoration.take_in(&loss(lost)).await;
    assert_eq!(restoration.counts().waiting, 4);
    for ignored in [&of[4], "no-session"] {
        assert!(!restoration.amf_resynched(ignored), "{ignored}");
    }
    assert!(restoration.amf_resynched(&of[1]));
    for _ in 0..500 {
        if restoration.counts().waiting == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // None of the others follows.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let counts = restoration.counts();
    assert_eq!((counts.waiting, counts.restored), (2, 2));
    let sent = rig.sent();
    assert_eq!(sent.len(), 4, "{sent:?}");
    assert!(sent.iter().all(|what| what.contains(&supi(2))), "{sent:?}");
    // It has nothing to restore any more.
    assert!(!restoration.amf_resynched(&of[1]));
    rig.udm.stop().await.expect("stop");
}

/// #3628, TS 29.502 §5.2.2.3.29: the update of the AMF restores a session that waits, and is
/// ignored when none does. Without the indication nothing has another turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_says_that_the_amf_restored_the_ue_3628() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let refuses = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let refuse = Arc::clone(&refuses);
    let rig = rig(&ambient, move |_| {
        let refused = || crate::problem_response(404, "USER_NOT_FOUND", "not known now");
        refuse.load(Ordering::Relaxed).then(refused)
    })
    .await;
    let of = [add(1), add(2)];
    let update = |of: &str, body: Value| {
        let mut request = SbiRequest::post(format!("/nsmf-pdusession/v1/sm-contexts/{of}/modify"));
        request.http.content = Some(body.to_string());
        let of = of.to_string();
        async move { crate::handle_sm_context_update(&of, &request).await }
    };
    let resynched = json!({ "amfResynchedInd": true });
    // Nothing waits.
    let answer = update(&of[0], resynched.clone()).await;
    assert_eq!((answer.status, answer.http.content), (204, None));
    assert_eq!(lock(&rig.seen).len(), 0);

    RESTORATION.begin(loss(json!({ "supiRanges": supis_of(1) })));
    let tries = |n: usize| {
        let seen = Arc::clone(&rig.seen);
        async move {
            let start = std::time::Instant::now();
            while lock(&seen).len() < n {
                assert!(start.elapsed() < Duration::from_secs(20), "{n}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            start.elapsed()
        }
    };
    // The third try is two seconds after the second one.
    tries(2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(update(&of[0], json!({})).await.status, 200);
    for other in [
        json!({ "amfResynchedInd": false }),
        json!({ "amfResynchedInd": "true" }),
    ] {
        assert_eq!(update(&of[0], other).await.status, 204);
    }
    assert_eq!(update(&of[1], resynched.clone()).await.status, 204);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(lock(&rig.seen).len(), 2);
    refuses.store(false, Ordering::Relaxed);
    assert_eq!(update(&of[0], resynched).await.status, 204);
    let took = tries(4).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
    settle(&RESTORATION, &rig.seen).await;
    let sent = rig.sent();
    assert_eq!(sent.len(), 4, "{sent:?}");
    assert_eq!(sent[1..], [put(1, SINCE), put(1, SINCE), put(1, SINCE)]);
    rig.udm.stop().await.expect("stop");
}

fn supis_of(n: u64) -> Value {
    let digits = supi(n)["imsi-".len()..].to_string();
    json!([{ "start": digits, "end": digits }])
}

/// #3628: AMF-RESYNCHED is feature 39 of Nsmf_PDUSession (TS 29.502 Table 6.1.8-1). It is
/// answered to an AMF that has it, also to one that takes the UE over.
#[tokio::test]
async fn the_feature_is_negotiated_3628() {
    let common = |asked: Value| common_features(&json!({ "supportedFeatures": asked }));
    for asked in ["4000000000", "7fffffffff", "C000000001"] {
        assert_eq!(common(asked.into()).as_deref(), Some("4000000000"));
    }
    for asked in [
        json!("3FFFFFFFFF"),
        json!("8000000000"),
        json!(""),
        json!(39),
    ] {
        assert_eq!(common(asked.clone()), None, "{asked}");
    }
    assert_eq!(common_features(&json!({})), None);

    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    smf_context_init(64, 256, 512);
    let _seeded = SeededState::track();
    let of = add(1);
    for (features, status, answered) in [
        (Some("4000000000"), 200, json!("4000000000")),
        (Some("1"), 204, Value::Null),
        (None, 204, Value::Null),
    ] {
        let mut body = json!({
            "servingNfId": "amf-3628",
            "smContextStatusUri": "http://127.0.0.1:9/namf-callback/v1/sm-context-status/1",
        });
        if let Some(features) = features {
            body["supportedFeatures"] = features.into();
        }
        let mut request = SbiRequest::post(format!("/nsmf-pdusession/v1/sm-contexts/{of}/modify"));
        request.http.content = Some(body.to_string());
        let answer = crate::handle_sm_context_update(&of, &request).await;
        assert_eq!(answer.status, status);
        let body = answer.http.content.unwrap_or_default();
        let body: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(body["supportedFeatures"], answered);
    }
}

/// The UDMs that the NRF of a process lists: that needs a process of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_group_waits_for_its_own_udms_3567() {
    let run = tokio::task::spawn_blocking(|| {
        let test = "udm_restoration::tests::in_a_process_of_its_own_3567";
        std::process::Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .output()
            .expect("it runs")
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "each_group_waits_for_its_own_udms_3567 runs it"]
async fn in_a_process_of_its_own_3567() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    std::env::remove_var("UDM_SBI_ADDR");
    smf_context_init(64, 256, 512);
    let _seeded = SeededState::track();
    crate::udm::set_for_test(true);
    let nrf = Nrf::start().await;
    let of = |udm: &Peer, id: &str, first: u64, last: u64| {
        let range = supis(&supi(first)["imsi-".len()..], &supi(last)["imsi-".len()..]);
        let info = json!({ "udmInfo": { "supiRanges": range } });
        let mut profile = udm.profile(id, "UDM", "nudm-sdm", info);
        let mut uecm = profile["nfServices"][0].clone();
        uecm["serviceName"] = "nudm-uecm".into();
        uecm["serviceInstanceId"] = "2".into();
        profile["nfServices"].as_array_mut().unwrap().push(uecm);
        profile
    };
    // The UEs 1 to 3 have a UDM that never comes back, and another one later. 4 and 5 have
    // one. The first one is the one to prefer.
    let gone = Peer::start(|_| SbiResponse::with_status(503)).await;
    let (a, b) = (Peer::start(takes).await, Peer::start(takes).await);
    let mut first = of(&gone, "udm-gone", 1, 3);
    first["priority"] = 1.into();
    let mut second = of(&a, "udm-a", 1, 3);
    second["priority"] = 10.into();
    let third = of(&b, "udm-b", 4, 5);
    nrf.lists(vec![first.clone(), third.clone()]);
    let sessions: Vec<String> = (1..=5).map(add).collect();
    let restoration = UdmRestoration::new(at_once());
    restoration.begin(loss(json!({})));
    let restored = |count: u64| {
        let restoration = Arc::clone(&restoration);
        async move {
            let start = std::time::Instant::now();
            while restoration.counts().restored < count {
                assert!(start.elapsed() < Duration::from_secs(40), "{count}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            start.elapsed()
        }
    };
    let took = restored(2).await;
    assert!(took < Duration::from_secs(5), "{took:?}");
    let count = |of: &Peer, method: &str| {
        let got = of.got();
        got.iter().filter(|line| line.starts_with(method)).count()
    };
    assert_eq!(count(&b, "PUT "), 2);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(restoration.counts().waiting, 3);
    assert!(count(&gone, "PUT ") >= 3);
    // Not one for each session, and not one for each try.
    assert_eq!(nrf.searches(), 1);
    nrf.lists(vec![first, second, third]);
    restored(5).await;
    assert_eq!(count(&a, "PUT "), 3);
    assert_eq!(restoration.counts().given_up, 0);

    // They are asked for again at once when the UEs have another UDM group.
    restoration.udms.all().await;
    nrf.searches();
    let moved = json!({ "rediscoveryInd": true, "noResynchronizationRequired": true });
    restoration.take_in(&loss(moved)).await;
    restoration.udms.all().await;
    restoration.udms.all().await;
    assert_eq!(nrf.searches(), 1);

    // Without an answer of the NRF the UDMs of before are kept.
    nrf.fails();
    restoration.udms.forget().await;
    assert_eq!(restoration.udms.all().await.len(), 3);
    // Only a UDM of the NRF notifies without an access token.
    let peer = |id: &str, nf_type: &str| VerifiedPeer {
        nf_instance_id: id.to_string(),
        nf_types: vec![nf_type.to_string()],
    };
    assert!(restoration.knows(&peer("UDM-A", "UDM")).await);
    assert!(!restoration.knows(&peer("udm-a", "AMF")).await);
    assert!(!restoration.knows(&peer("udm-x", "UDM")).await);
    assert!(!may_notify("wrong", &peer("udm-a", "UDM")).await);
    nrf.lists(vec![of(&a, "udm-a", 1, 3)]);
    assert!(may_notify(TOKEN.as_str(), &peer("udm-a", "UDM")).await);
    assert!(!may_notify(TOKEN.as_str(), &peer("udm-x", "UDM")).await);
    // The server asks the same.
    let exemptions = crate::oauth2_callback_exemptions();
    let path = format!("{CALLBACK_PATH}/{}", TOKEN.as_str());
    for (id, may) in [("udm-a", true), ("udm-x", false)] {
        let peer = peer(id, "UDM");
        let admits = nextgcore_sbi::callback_auth::admits_without_bearer_from;
        let admitted = admits(&exemptions, "POST", &path, Some(&peer)).await;
        assert_eq!(admitted, may, "{id}");
    }
    for of in &sessions {
        let id = session(of).unwrap().sdm_subscription_id;
        assert_eq!(id.as_deref(), Some("new"));
    }
}
