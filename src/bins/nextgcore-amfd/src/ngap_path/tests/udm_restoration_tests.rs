//! The UEs are registered again at the UDM after a data loss at the UDR (#3567).

use nextgcore_sbi::data_loss::DataLoss;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::restoration_run::Pace;
use serde_json::{json, Value};

use super::udm_restoration::UdmRestoration;
use super::*;
use crate::context::UdmSynchronization;

type Store = Arc<crate::ue_store::UeStore<UeNasContext>>;
type Seen = Arc<std::sync::Mutex<Vec<(String, Value)>>>;

/// 2023-11-14T22:13:20Z.
const SYNCHRONIZED: i64 = 1_700_000_000;

fn supi(n: u64) -> String {
    format!("imsi-00101000356700{n}")
}

/// UE `n`, registered at the UDM and CM-IDLE.
fn ue(n: u64) -> UeNasContext {
    let mut ue = UeNasContext::new(n, n as u32, 1, false);
    ue.registered = true;
    ue.cm_idle = true;
    ue.amf_ue.supi = Some(supi(n));
    ue.amf_ue.gpsi = Some(format!("msisdn-49170000000{n}"));
    ue.amf_ue.pei = Some("imeisv-1234567890123456".to_string());
    ue.amf_ue.uecm_dereg_token = Some(format!("reg-{n}"));
    ue.amf_ue.uecm_guami = Some(crate::context::UecmGuami {
        mcc: "001".to_string(),
        mnc: "01".to_string(),
        amf_id: "020041".to_string(),
    });
    ue.amf_ue.udm_synchronization.at = Some(SYNCHRONIZED);
    ue.sdm_subscription_id = Some(format!("old-{n}"));
    ue.sdm_subscription_udm = Some(("192.0.2.1".to_string(), 1));
    ue.amf_ue.sdm_notify_token = Some(format!("sdm-{n}"));
    ue
}

struct Rig {
    store: Store,
    restoration: Arc<UdmRestoration>,
    udm: nextgcore_sbi::server::SbiServer,
    at: Option<(String, u16)>,
    seen: Seen,
}

/// A UDM that answers `answer`, or, where that is `None`, as one that takes everything.
async fn rig(answer: impl Fn(&Store, &str) -> Option<SbiResponse> + Send + Sync + 'static) -> Rig {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let store = Store::new(crate::ue_store::UeStore::new());
    let seen = Seen::default();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let config = nextgcore_sbi::server::SbiServerConfig::new(addr);
    let udm = nextgcore_sbi::server::SbiServer::on_listener(config, listener);
    let answer = Arc::new(answer);
    let (sink, ues) = (Arc::clone(&seen), Arc::clone(&store));
    udm.start(move |request: SbiRequest| {
        let what = format!("{} {}", request.header.method, request.header.uri);
        let body = request.http.content.as_deref();
        let body = body.and_then(|c| serde_json::from_str(c).ok());
        sink.lock()
            .unwrap()
            .push((what.clone(), body.unwrap_or_default()));
        let given = answer(&ues, &what);
        async move {
            given.unwrap_or_else(|| match what.starts_with("POST ") {
                true => SbiResponse::with_status(201).with_header("Location", "/subs/new"),
                false => SbiResponse::with_status(204),
            })
        }
    })
    .await
    .expect("the UDM of the test");
    let pace = Pace {
        starts_within: Duration::ZERO,
        ..Pace::default()
    };
    Rig {
        store,
        restoration: UdmRestoration::new(pace),
        udm,
        at: Some((addr.ip().to_string(), addr.port())),
        seen,
    }
}

impl Rig {
    fn add(&self, ue: UeNasContext) {
        self.store.insert(ue.amf_ue.id, ue);
    }

    fn ue(&self, n: u64) -> UeNasContext {
        self.store.get(n).expect("the UE is kept")
    }

    async fn notify(&self, loss: Value) {
        let loss = DataLoss::of(loss).unwrap_or_else(|e| panic!("{e}"));
        let store = Arc::clone(&self.store);
        self.restoration.begin(loss, store, self.at.clone());
        self.settle().await;
    }

    /// Until the UDM got a request of `method` for this UE. It may not be answered yet.
    async fn saw(&self, method: &str, n: u64) {
        let is_it = |what: &str| what.starts_with(method) && what.contains(&supi(n));
        for _ in 0..1000 {
            if self
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|(what, _)| is_it(what))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no {method}of UE {n}");
    }

    /// The loss is taken in when this returns.
    async fn take_in(&self, loss: Value) {
        let loss = DataLoss::of(loss).ok().unwrap();
        let store = Arc::clone(&self.store);
        self.restoration
            .take_in(&loss, store, self.at.clone())
            .await;
    }

    /// Until no UE waits, and no request came for a while: longer than the UEs are looked for.
    async fn settle(&self) {
        let mut quiet = 0;
        let mut before = 0;
        for _ in 0..1000 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let now = self.seen.lock().unwrap().len();
            let waits = self.restoration.counts().waiting > 0;
            quiet = if waits || now != before { 0 } else { quiet + 1 };
            before = now;
            if quiet == 75 {
                return;
            }
        }
        panic!("the restoration did not end");
    }

    /// The requests since the last call, sorted, with the last part of their callback URI.
    fn sent(&self) -> Vec<String> {
        let seen = std::mem::take(&mut *self.seen.lock().unwrap());
        let mut sent: Vec<String> = seen
            .iter()
            .map(|(what, body)| {
                let callback = ["deregCallbackUri", "callbackReference"];
                let uri = callback.iter().find_map(|name| body[*name].as_str());
                let token = uri.and_then(|uri| uri.rsplit('/').next()).unwrap_or("-");
                let since = body["lastSynchronizationTime"].as_str().unwrap_or("-");
                let restart = if body["udrRestartInd"] == true {
                    "restart"
                } else {
                    "-"
                };
                format!("{what} {token} {restart} {since}")
            })
            .collect();
        sent.sort();
        sent
    }
}

fn put(n: u64, token: &str, since: &str) -> String {
    let supi = supi(n);
    format!("PUT /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access {token} restart {since}")
}

fn post(n: u64, since: &str) -> String {
    let supi = supi(n);
    format!("POST /nudm-sdm/v2/{supi}/sdm-subscriptions sdm-{n} restart {since}")
}

const SINCE: &str = "2023-11-14T22:13:20Z";

/// The affected UEs, and no others, get their registration and then their subscription
/// again, with the callback tokens that they have.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_affected_ues_are_restored_3567() {
    let rig = rig(|_, _| None).await;
    for n in 1..=5 {
        rig.add(ue(n));
    }
    // Not registered at the UDM, and a copy that is not committed.
    rig.store
        .with_mut(2, |ue| ue.amf_ue.uecm_dereg_token = None);
    rig.store.with_mut(3, |ue| ue.pending_idle_move = Some(1));
    // Registered before the time was kept.
    rig.store
        .with_mut(4, |ue| ue.amf_ue.udm_synchronization.at = None);
    let ranges = json!([{ "start": "001010003567001", "end": "001010003567004" }]);
    let before = i64::try_from(nextgcore_sbi::datetime::now_epoch_secs()).unwrap();
    rig.notify(json!({ "supiRanges": ranges })).await;
    let order: Vec<_> = rig
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|(what, _)| what.clone())
        .collect();
    let body = rig.seen.lock().unwrap()[0].1.clone();
    for n in [1, 4] {
        let of = |method: &str| {
            let is_it = |what: &String| what.starts_with(method) && what.contains(&supi(n));
            order.iter().position(is_it)
        };
        assert!(of("PUT") < of("POST"), "{order:?}");
    }
    assert_eq!(body["pei"], "imeisv-1234567890123456");
    assert_eq!(body["guami"]["amfId"], "020041");
    assert_eq!(body.get("initialRegistrationInd"), None);
    let sent = rig.sent();
    let restored = [
        post(1, SINCE),
        post(4, "1970-01-01T00:00:00Z"),
        put(1, "reg-1", SINCE),
        put(4, "reg-4", "1970-01-01T00:00:00Z"),
    ];
    // The time of the subscription is that of the registration that was just restored.
    let without_time = |of: &[String]| -> Vec<String> {
        of.iter()
            .map(|s| s.rsplit_once(' ').unwrap().0.to_string())
            .collect()
    };
    assert_eq!(without_time(&sent), without_time(&restored));
    assert_eq!(sent[2..], restored[2..]);
    for (n, restored) in [(1, true), (4, true), (5, false)] {
        let ue = rig.ue(n);
        let at = ue.amf_ue.udm_synchronization.at;
        assert_eq!(at >= Some(before), restored, "UE {n}: {at:?}");
        let old = format!("old-{n}");
        let id = if restored { "new" } else { &old };
        assert_eq!(ue.sdm_subscription_id.as_deref(), Some(id));
        let udm = ue.sdm_subscription_udm.unwrap().1;
        assert_eq!(
            udm,
            if restored {
                rig.at.clone().unwrap().1
            } else {
                1
            }
        );
        assert_eq!(ue.amf_ue.sdm_notify_token, Some(format!("sdm-{n}")));
    }
    let counts = rig.restoration.counts();
    assert_eq!((counts.waiting, counts.restored), (0, 2));

    // They were stored after the recovery now.
    rig.notify(json!({ "recoveryTime": "2023-11-14T23:00:00Z" }))
        .await;
    let again = rig.sent();
    assert!(
        again.iter().all(|s| s.contains(&supi(5))) && again.len() == 2,
        "{again:?}"
    );
    rig.udm.stop().await.expect("stop");
}

/// With several UDMs the old subscription can be at another one than the one that lost its
/// state: it is ended there, and the UE has one. Nothing waits for that end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_at_another_udm_is_replaced_4048() {
    let rig = rig(|_, _| None).await;
    for (n, status) in [(1, 204), (2, 404)] {
        let ended = Seen::default();
        let sink = Arc::clone(&ended);
        let (other, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |r: SbiRequest| {
                let what = format!("{} {}", r.header.method, r.header.uri);
                sink.lock().unwrap().push((what, Value::Null));
                async move { SbiResponse::with_status(status) }
            })
            .await;
        let mut ue = ue(n);
        ue.sdm_subscription_udm = Some(("127.0.0.1".to_string(), addr.port()));
        rig.add(ue);
        rig.notify(json!({ "dataToResync": ["UDM_SDM_SUBSCRIBE"] }))
            .await;
        // It ends on a task of its own.
        let is_ended = || async { (!ended.lock().unwrap().is_empty()).then_some(()) };
        let (longest, each) = (Duration::from_secs(10), Duration::from_millis(5));
        nextgcore_sbi::test_support::poll_until(longest, each, is_ended).await;
        let old = format!("DELETE /nudm-sdm/v2/{}/sdm-subscriptions/old-{n}", supi(n));
        assert_eq!(
            *ended.lock().unwrap(),
            [(old, Value::Null)],
            "{status}: once"
        );
        assert_eq!(rig.sent().len(), 1, "{status}: only the new one here");
        let now = rig.ue(n);
        assert_eq!(now.sdm_subscription_id.as_deref(), Some("new"));
        assert_eq!(now.sdm_subscription_udm, rig.at);
        rig.store.remove(n);
        other.stop().await.expect("stop");
    }
    rig.udm.stop().await.expect("stop");
}

/// What the AMF knows of the UE is compared.
#[test]
fn what_is_known_of_the_ue_is_compared_3567() {
    let mut ue = ue(1).amf_ue;
    ue.am_data = Some(json!({ "nssai": {
        "defaultSingleNssais": [{ "sst": 1 }],
        "singleNssais": [{ "sst": 2, "sd": "000001" }],
    }}));
    ue.smf_select_data = Some(Box::new(json!({ "subscribedSnssaiInfos": {
        "1": { "dnnInfos": [{ "dnn": "internet" }] },
        "2-000001": { "dnnInfos": [{ "dnn": "ims" }] },
    }})));
    for (loss, affected) in [
        (json!({ "sNssaiList": [{ "sst": 1 }] }), true),
        (
            json!({ "sNssaiList": [{ "sst": 2, "sd": "000001" }] }),
            true,
        ),
        (json!({ "sNssaiList": [{ "sst": 3 }] }), false),
        (json!({ "dnnList": ["ims"] }), true),
        (json!({ "dnnList": ["mms"] }), false),
        (
            json!({ "gpsiRanges": [{ "pattern": "^msisdn-49.*$" }] }),
            true,
        ),
        (
            json!({ "gpsiRanges": [{ "pattern": "^msisdn-1.*$" }] }),
            false,
        ),
        (json!({ "recoveryTime": "2023-11-14T22:00:00Z" }), false),
    ] {
        let loss = DataLoss::of(loss.clone()).unwrap_or_else(|e| panic!("{loss}: {e}"));
        assert_eq!(udm_restoration::is_affected(&loss, &ue), affected);
    }
    assert!(!udm_restoration::is_affected(
        &DataLoss::of(json!({})).ok().unwrap(),
        &AmfUe::new(1, 0)
    ));
}

/// A UE that is CM-CONNECTED is served here for certain: no time is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_active_ue_is_registered_without_a_time_3567() {
    let rig = rig(|_, _| None).await;
    let mut active = ue(1);
    active.cm_idle = false;
    rig.add(active);
    // This one was connected before a restart of the AMF.
    let mut restored = ue(2);
    (restored.cm_idle, restored.restored) = (false, true);
    rig.add(restored);
    rig.notify(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }))
        .await;
    assert_eq!(rig.sent(), [put(1, "reg-1", "-"), put(2, "reg-2", SINCE)]);
    rig.notify(json!({ "dataToResync": ["UDM_SDM_SUBSCRIBE"] }))
        .await;
    let sent = rig.sent();
    assert_eq!(sent[0], post(1, "-"));
    assert!(sent.len() == 2 && sent[1].contains(&supi(2)), "{sent:?}");
    rig.udm.stop().await.expect("stop");
}

/// The UDM has a later registration at another AMF: the UE stays, and it is registered here
/// as soon as it is active here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_ue_stays_and_is_registered_when_active_3567() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let rig = rig(move |_, _| {
        let refused = first.swap(false, std::sync::atomic::Ordering::Relaxed);
        let body = json!({ "status": 403, "cause": "INVALID_GUAMI" });
        refused.then(|| SbiResponse::with_status(403).with_json_body(&body).unwrap())
    })
    .await;
    rig.add(ue(1));
    rig.notify(json!({})).await;
    assert_eq!(rig.sent(), [put(1, "reg-1", SINCE)]);
    let kept = rig.ue(1);
    assert!(kept.registered && kept.amf_ue.udm_synchronization.outdated);
    assert_eq!(kept.amf_ue.uecm_dereg_token.as_deref(), Some("reg-1"));
    assert_eq!(kept.sdm_subscription_id.as_deref(), Some("old-1"));
    let counts = rig.restoration.counts();
    assert_eq!(
        (counts.waiting, counts.outdated, counts.given_up),
        (0, 1, 0)
    );

    let look = || {
        rig.restoration
            .register_the_active(&rig.store, rig.at.clone())
    };
    look();
    rig.settle().await;
    assert_eq!(rig.sent(), Vec::<String>::new(), "it is idle");
    rig.store.with_mut(1, |ue| ue.cm_idle = false);
    look();
    // It is idle again before its turn.
    rig.store.with_mut(1, |ue| ue.cm_idle = true);
    rig.settle().await;
    assert_eq!(rig.sent(), [post(1, "-"), put(1, "reg-1", "-")]);
    assert!(!rig.ue(1).amf_ue.udm_synchronization.outdated);
    rig.store.with_mut(1, |ue| ue.cm_idle = false);
    look();
    rig.settle().await;
    assert_eq!(rig.sent(), Vec::<String>::new(), "it is registered");
    rig.udm.stop().await.expect("stop");
}

/// A UE that registered by itself, or left, before it is active here is forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_ue_that_registered_or_left_is_forgotten_3567() {
    let rig = rig(|_, _| None).await;
    for n in [1, 2] {
        rig.restoration.is_outdated(&supi(n));
    }
    let mut registered = ue(1);
    registered.cm_idle = false;
    registered.amf_ue.udm_synchronization = UdmSynchronization::now();
    rig.add(registered);
    rig.restoration
        .register_the_active(&rig.store, rig.at.clone());
    rig.store
        .with_mut(1, |ue| ue.amf_ue.udm_synchronization.outdated = true);
    let mut later = ue(2);
    later.cm_idle = false;
    later.amf_ue.udm_synchronization.outdated = true;
    rig.add(later);
    rig.restoration
        .register_the_active(&rig.store, rig.at.clone());
    rig.settle().await;
    assert_eq!(rig.sent(), Vec::<String>::new());
    rig.udm.stop().await.expect("stop");
}

/// The NGAP task looks for active UEs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ngap_task_registers_the_active_ues_3567() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let rig = rig(|_, _| None).await;
    let mut server = test_ngap_server().await;
    server.udm_override = rig.at.clone();
    server.udm_restoration = Arc::clone(&rig.restoration);
    let mut active = ue(1);
    active.cm_idle = false;
    active.amf_ue.udm_synchronization.outdated = true;
    server.ue_auth_state = Arc::clone(&rig.store);
    rig.add(active);
    rig.restoration.is_outdated(&supi(1));
    server.udm_restoration_looked = std::time::Instant::now();
    server.register_active_ues_at_the_udm();
    rig.settle().await;
    assert_eq!(rig.sent().len(), 0, "once a second");
    tokio::time::sleep(Duration::from_secs(1)).await;
    server.process_local_timers().await.expect("timers");
    rig.settle().await;
    assert_eq!(rig.sent().len(), 2);
    rig.udm.stop().await.expect("stop");
}

/// #3628, TS 23.527 §6.7.4: the SMFs of a UE that was restored are told of it, once and only
/// if they have the feature. Those of a UE that the UDM refuses are not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smfs_of_a_restored_ue_are_told_3628() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    // The UDM of the rig is the SMF too.
    let rig = rig(|_, what| {
        what.contains(&supi(3)).then(|| {
            let problem = json!({ "cause": "INVALID_GUAMI" });
            SbiResponse::with_status(403)
                .with_json_body(&problem)
                .unwrap()
        })
    })
    .await;
    let mut server = test_ngap_server().await;
    server.udm_override = rig.at.clone();
    server.udm_restoration = Arc::clone(&rig.restoration);
    server.ue_auth_state = Arc::clone(&rig.store);
    for (n, psi, amf_resynched) in [
        (1, 5, true),
        (1, 6, true),
        (1, 7, false),
        (2, 5, true),
        (3, 5, true),
    ] {
        let smf = SessionSmf {
            endpoint: rig.at.clone().unwrap(),
            amf_resynched,
            ..Default::default()
        };
        server
            .sm_context_refs
            .insert((n, psi), format!("s{n}{psi}"));
        server.sm_context_smfs.insert((n, psi), smf);
    }
    let told = |rig: &Rig| {
        let seen = std::mem::take(&mut *rig.seen.lock().unwrap());
        let mut told: Vec<String> = seen
            .iter()
            .filter(|(what, _)| what.contains("/sm-contexts/"))
            .map(|(what, body)| {
                assert_eq!(*body, json!({ "amfResynchedInd": true }));
                what.clone()
            })
            .collect();
        told.sort();
        told
    };
    let look = |server: &mut NgapServer| {
        server.udm_restoration_looked = std::time::Instant::now() - Duration::from_secs(2);
        server.register_active_ues_at_the_udm();
    };
    // Nobody is restored.
    rig.add(ue(1));
    look(&mut server);
    rig.settle().await;
    assert_eq!(told(&rig), [""; 0]);

    // UE 2 has no data to restore, as it is not registered at the UDM.
    let mut not_registered = ue(2);
    not_registered.amf_ue.uecm_dereg_token = None;
    rig.add(not_registered);
    rig.add(ue(3));
    rig.notify(json!({})).await;
    assert_eq!(told(&rig), [""; 0], "the NGAP task did not look yet");
    look(&mut server);
    rig.settle().await;
    let to = |of: &str| format!("POST /nsmf-pdusession/v1/sm-contexts/{of}/modify");
    assert_eq!(told(&rig), [to("s15"), to("s16")]);
    look(&mut server);
    rig.settle().await;
    assert_eq!(told(&rig), [""; 0], "once");
    rig.udm.stop().await.expect("stop");
}

/// The UE leaves, or registers again, while its registration is given to the UDM. The UDM
/// may have got the two in either order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_during_the_request_is_told_again_3567() {
    let once = |change: fn(&Store)| {
        let first = std::sync::atomic::AtomicBool::new(true);
        move |store: &Store, _: &str| {
            if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                change(store);
            }
            None
        }
    };
    // It leaves: the registration is purged.
    let left = rig(once(|store| {
        store.remove(1);
    }))
    .await;
    left.add(ue(1));
    left.notify(json!({})).await;
    let purge = format!(
        "PATCH /nudm-uecm/v1/{}/registrations/amf-3gpp-access - - -",
        supi(1)
    );
    assert_eq!(left.sent(), [purge, put(1, "reg-1", SINCE)]);
    left.udm.stop().await.expect("stop");

    // It has another registration: that one is given.
    let registered = rig(once(|store| {
        store.with_mut(1, |ue| ue.amf_ue.uecm_registration_running = true);
        let store = Arc::clone(store);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            store.with_mut(1, |ue| {
                ue.cm_idle = false;
                ue.amf_ue.uecm_registration_running = false;
                ue.amf_ue.uecm_dereg_token = Some("reg-new".to_string());
                ue.amf_ue.udm_synchronization = UdmSynchronization::now();
                ue.sdm_subscription_id = Some("own".to_string());
            });
        });
    }))
    .await;
    registered.add(ue(1));
    registered.notify(json!({})).await;
    let twice = [put(1, "reg-1", SINCE), put(1, "reg-new", "-")];
    assert_eq!(registered.sent(), twice);
    let ue = registered.ue(1);
    assert_eq!(ue.sdm_subscription_id.as_deref(), Some("own"));
    registered.udm.stop().await.expect("stop");
}

/// A UE that registered after the notification, before its turn, is not registered again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_registered_meanwhile_is_not_restored_3567() {
    let mut rig = rig(|store, what| {
        // While the first UE is registered, the other one registers by itself.
        let other = if what.contains(&supi(1)) { 2 } else { 1 };
        store.with_mut(other, |ue| {
            ue.amf_ue.uecm_dereg_token = Some("own".to_string());
            ue.sdm_subscription_id = Some("own".to_string());
        });
        None
    })
    .await;
    rig.restoration = UdmRestoration::new(Pace {
        at_once: 1,
        starts_within: Duration::ZERO,
        ..Pace::default()
    });
    rig.add(ue(1));
    rig.add(ue(2));
    rig.notify(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }))
        .await;
    assert_eq!(rig.sent().len(), 1);
    assert_eq!(rig.restoration.counts().restored, 2);
    rig.udm.stop().await.expect("stop");
}

/// A registration that is on its way to the UDM when the notification comes may be from
/// before the loss: it is given again when it has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_that_runs_is_waited_for_3567() {
    let rig = rig(|_, _| None).await;
    let mut registering = ue(1);
    registering.amf_ue.uecm_registration_running = true;
    rig.add(registering);
    let loss = DataLoss::of(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }));
    let store = Arc::clone(&rig.store);
    rig.restoration
        .begin(loss.ok().unwrap(), store, rig.at.clone());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(rig.sent(), Vec::<String>::new(), "its registration runs");
    assert_eq!(rig.restoration.counts().waiting, 1);
    rig.store.with_mut(1, |ue| {
        ue.amf_ue.uecm_registration_running = false;
        ue.amf_ue.uecm_dereg_token = Some("reg-new".to_string());
    });
    rig.settle().await;
    assert_eq!(rig.sent(), [put(1, "reg-new", SINCE)]);
    rig.udm.stop().await.expect("stop");
}

/// The UE gets another subscription while its old one is given to the UDM.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_that_no_ue_has_is_ended_3567() {
    let rig = rig(|store, what| {
        if what.starts_with("POST ") {
            store.with_mut(1, |ue| ue.sdm_subscription_id = Some("own".to_string()));
        }
        None
    })
    .await;
    rig.add(ue(1));
    rig.notify(json!({ "dataToResync": ["UDM_SDM_SUBSCRIBE"] }))
        .await;
    let ended = format!(
        "DELETE /nudm-sdm/v2/{}/sdm-subscriptions/new - - -",
        supi(1)
    );
    assert_eq!(rig.sent(), [ended, post(1, SINCE)]);
    assert_eq!(rig.ue(1).sdm_subscription_id.as_deref(), Some("own"));
    rig.udm.stop().await.expect("stop");
}

/// A UDM without its UDR: the UE waits, and nothing of it is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_waits_for_a_udm_that_cannot_answer_3567() {
    let left = std::sync::atomic::AtomicUsize::new(2);
    let rig = rig(move |_, what| {
        let down = left.load(std::sync::atomic::Ordering::Relaxed) > 0;
        // The registration once, and then the subscription once.
        let is_next = what.starts_with(if left.load(std::sync::atomic::Ordering::Relaxed) == 2 {
            "PUT "
        } else {
            "POST "
        });
        (down && is_next).then(|| {
            left.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            SbiResponse::with_status(504)
        })
    })
    .await;
    rig.add(ue(1));
    rig.notify(json!({})).await;
    let sent = rig.sent();
    let count = |method: &str| sent.iter().filter(|s| s.starts_with(method)).count();
    assert_eq!((count("PUT "), count("POST ")), (2, 2), "{sent:?}");
    assert_eq!(rig.ue(1).sdm_subscription_id.as_deref(), Some("new"));
    rig.udm.stop().await.expect("stop");
}

#[test]
fn a_failure_is_told_apart_3567() {
    use nextgcore_sbi::restoration_run::Outcome;
    let status = |status: u16, cause: Option<&str>| crate::sbi_path::SbiError::PeerStatus {
        what: String::new(),
        status,
        cause: cause.map(str::to_string),
        retry_after: Some(Duration::from_secs(7)),
    };
    let refused_token = crate::sbi_path::SbiError::TokenRefused {
        what: String::new(),
        status: 401,
    };
    for (failure, outcome) in [
        (
            status(503, None),
            Outcome::Busy(Some(Duration::from_secs(7))),
        ),
        (status(404, Some("USER_NOT_FOUND")), Outcome::Refused),
        (status(500, None), Outcome::Failed),
        (refused_token, Outcome::Failed),
        (crate::sbi_path::SbiError::Timeout, Outcome::Busy(None)),
        (
            crate::sbi_path::SbiError::NfInstanceNotFound,
            Outcome::NoUdm,
        ),
        (
            crate::sbi_path::SbiError::ResponseParseError(String::new()),
            Outcome::Failed,
        ),
    ] {
        assert_eq!(udm_restoration::outcome_of(&failure), outcome, "{failure}");
    }
}

/// Another UDM or AUSF group serves the UEs: they are discovered again, and the UDM that a UE
/// had is forgotten. Nothing is given again when the sender says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_producers_are_discovered_again_3567() {
    let _cache = crate::sbi_path::nf_cache_test_lock().lock().await;
    let asked: Arc<std::sync::Mutex<Vec<&'static str>>> = Default::default();
    let sink = Arc::clone(&asked);
    nextgcore_sbi::context::global_context().set_rediscovery_hook(Arc::new(move |nf, _| {
        sink.lock().unwrap().push(nf.to_str());
        Box::pin(async { true })
    }));
    let rig = rig(|_, _| None).await;
    rig.add(ue(1));
    rig.notify(json!({ "ausfRediscoveryInd": true, "dataToResync": [] }))
        .await;
    assert_eq!(std::mem::take(&mut *asked.lock().unwrap()), ["AUSF"]);
    assert_eq!(rig.sent().len(), 2);
    rig.notify(json!({ "rediscoveryInd": true, "noResynchronizationRequired": true }))
        .await;
    assert!(asked.lock().unwrap().contains(&"UDM"));
    assert_eq!(rig.sent(), Vec::<String>::new());
    assert_eq!(rig.ue(1).sdm_subscription_udm, None);
    assert_eq!(rig.ue(1).sdm_subscription_id.as_deref(), Some("new"));
    rig.udm.stop().await.expect("stop");
}

/// The UDM finds the AMF by its NRF profile, and its notification starts the restoration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_notification_of_the_udm_is_taken_3567() {
    let profile = crate::sbi_path::amf_nf_profile_json("amf", "192.0.2.7", 7777);
    let subscription = &profile["defaultNotificationSubscriptions"][0];
    assert_eq!(
        subscription["notificationType"],
        "DATA_RESTORATION_NOTIFICATION"
    );
    let uri = subscription["callbackUri"].as_str().expect("a URI");
    let path = uri[uri.find("/namf-callback/").expect("its path")..].to_string();
    let post = |path: &str, body: Option<Value>| {
        let mut request = SbiRequest::post(path);
        if let Some(body) = body {
            request = request.with_json_body(&body).unwrap();
        }
        crate::namf_server::test_namf_request_handler(request)
    };
    // It names nobody.
    let nobody = json!({ "supiRanges": [{ "start": "1", "end": "1" }] });
    assert_eq!(post(&path, Some(nobody.clone())).await.status, 204);
    assert_eq!(post(&path, None).await.status, 400);
    let wrong = post(&path, Some(json!({ "recoveryTime": 7 }))).await;
    assert_eq!(wrong.status, 400);
    assert!(wrong
        .http
        .content
        .unwrap()
        .contains("OPTIONAL_IE_INCORRECT"));
    let (without_token, _) = path.rsplit_once('/').unwrap();
    let forged = format!("{without_token}/forged");
    assert_eq!(post(&forged, Some(nobody)).await.status, 404);

    // It names a UE of this AMF.
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let of_the_test = UdmRestoration::new(Pace {
        starts_within: Duration::ZERO,
        ..Pace::default()
    });
    let (store, before) = {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap();
        let before = std::mem::replace(&mut ctx.udm_restoration, Arc::clone(&of_the_test));
        (ctx.ue_store(), before)
    };
    let id = 35_670_002;
    let mut registering = ue(9);
    registering.amf_ue.id = id;
    registering.amf_ue.uecm_registration_running = true;
    store.insert(id, registering);
    let nine = json!([{ "start": "001010003567009", "end": "001010003567009" }]);
    let answer = post(&path, Some(json!({ "supiRanges": nine }))).await;
    assert_eq!(answer.status, 204);
    let mut waiting = 0;
    for _ in 0..100 {
        waiting = crate::metrics::census().udm_restoration.waiting;
        if waiting > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    store.remove(id);
    crate::context::amf_self().write().unwrap().udm_restoration = before;
    assert_eq!(waiting, 1);
}

/// Without an access token it is taken from a UDM that this AMF knows, and nobody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_udm_may_notify_without_a_token_3567() {
    use nextgcore_sbi::callback_auth::{admits_without_bearer_from, VerifiedPeer};
    let _cache = crate::sbi_path::nf_cache_test_lock().lock().await;
    let sbi = nextgcore_sbi::context::global_context();
    let (udm, amf) = (
        "4e3c3567-0000-4000-8000-000000000001",
        "4e3c3567-0000-4000-8000-000000000002",
    );
    for (id, nf) in [
        (udm, nextgcore_sbi::types::NfType::Udm),
        (amf, nextgcore_sbi::types::NfType::Amf),
    ] {
        sbi.add_nf_instance(nextgcore_sbi::context::NfInstance::new(id, nf))
            .await;
    }
    let uri = crate::sbi_path::data_loss_uri();
    let path = uri[uri.find("/namf-callback/").unwrap()..].to_string();
    let forged = format!("{}/forged", crate::namf_server::DATA_LOSS_PATH);
    let mut admitted = Vec::new();
    for (path, id, nf) in [
        (&path, udm, "UDM"),
        (&path, udm, "AMF"),
        (&path, amf, "UDM"),
        (&forged, udm, "UDM"),
    ] {
        let peer = VerifiedPeer {
            nf_instance_id: id.to_string(),
            nf_types: vec![nf.to_string()],
        };
        let exemptions = crate::namf_server::oauth2_callback_exemptions();
        admitted.push(admits_without_bearer_from(&exemptions, "POST", path, Some(&peer)).await);
    }
    for id in [udm, amf] {
        sbi.remove_nf_instance(id).await;
    }
    assert_eq!(admitted, [true, false, false, false]);
}

/// Another notification while a UE is restored: what it was given before is given again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_loss_meanwhile_restores_again_3567() {
    let registration = || json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] });
    let subscription = || json!({ "dataToResync": ["UDM_SDM_SUBSCRIBE"] });
    // The request during which the other notification comes and how it is answered, the two
    // notifications, and how many of each request there are.
    for (slow, status, first, second, puts, posts) in [
        ("POST ", None, json!({}), registration(), 2, 1),
        ("PUT ", None, registration(), registration(), 2, 0),
        // What the first one asked for is still to be done.
        ("POST ", Some(504), subscription(), registration(), 1, 2),
        ("PUT ", Some(504), registration(), subscription(), 2, 1),
    ] {
        let case = format!("{slow}{status:?} {first} {second}");
        let is_first = std::sync::atomic::AtomicBool::new(true);
        let (answers, may_answer) = std::sync::mpsc::channel::<()>();
        let may_answer = std::sync::Mutex::new(may_answer);
        let rig = rig(move |_, what| {
            let relaxed = std::sync::atomic::Ordering::Relaxed;
            if !what.starts_with(slow) || !is_first.swap(false, relaxed) {
                return None;
            }
            // Not before the other notification is taken in.
            let told = tokio::task::block_in_place(|| {
                let may_answer = may_answer.lock().unwrap();
                may_answer.recv_timeout(Duration::from_secs(8))
            });
            told.expect("the other notification");
            status.map(SbiResponse::with_status)
        })
        .await;
        rig.add(ue(1));
        rig.take_in(first).await;
        rig.saw(slow, 1).await;
        rig.take_in(second).await;
        answers.send(()).unwrap();
        rig.settle().await;
        let sent = rig.sent();
        let count = |method: &str| sent.iter().filter(|s| s.starts_with(method)).count();
        assert_eq!(
            (count("PUT "), count("POST ")),
            (puts, posts),
            "{case}: {sent:?}"
        );
        rig.udm.stop().await.expect("stop");
    }
}

#[test]
fn the_turn_of_a_ue_3567() {
    use super::peer_handover::FromAmf;
    use super::udm_restoration::{turn_of, Turn};
    use crate::namf_server::handover_to_amf::HandoverAway;
    fn away(commanded: bool, arrived: bool) -> Option<Box<HandoverAway>> {
        Some(Box::new(HandoverAway::of_a_test(commanded, arrived)))
    }
    type Change = fn(&mut UeNasContext);
    let cases: [(&str, Change, Turn); 12] = [
        ("registered here", |_| {}, Turn::Now),
        (
            "a handover inside this AMF, or new keys",
            |ue| ue.amf_ue.as_kamf = Some([7; 32]),
            Turn::Now,
        ),
        (
            "not registered at the UDM",
            |ue| ue.amf_ue.uecm_dereg_token = None,
            Turn::Never,
        ),
        (
            "a copy that is not committed",
            |ue| ue.pending_idle_move = Some(1),
            Turn::Never,
        ),
        (
            "a registration runs",
            |ue| ue.amf_ue.uecm_registration_running = true,
            Turn::Wait,
        ),
        (
            "on its way from another AMF",
            |ue| ue.from_amf = FromAmf::Prepared,
            Turn::Never,
        ),
        (
            "arrived, and the UDM has not answered",
            |ue| {
                ue.from_amf = FromAmf::Arrived;
                ue.amf_ue.uecm_dereg_token = None;
            },
            Turn::Never,
        ),
        (
            "arrived, and registered here",
            |ue| ue.from_amf = FromAmf::Arrived,
            Turn::Now,
        ),
        (
            "a handover to another AMF is prepared",
            |ue| ue.amf_ue.handover_away = away(false, false),
            Turn::Now,
        ),
        (
            "the gNB has the HANDOVER COMMAND",
            |ue| ue.amf_ue.handover_away = away(true, false),
            Turn::Wait,
        ),
        (
            "arrived at the other AMF",
            |ue| ue.amf_ue.handover_away = away(true, true),
            Turn::Never,
        ),
        (
            "the UDM has the other AMF",
            |ue| {
                ue.amf_ue.moving_away = Some(crate::context::MovingAway {
                    other_amf_registered: Some(std::time::Instant::now()),
                    ..Default::default()
                });
            },
            Turn::Never,
        ),
    ];
    for (what, change, turn) in cases {
        let mut ue = ue(1);
        change(&mut ue);
        assert_eq!(turn_of(&ue), turn, "{what}");
    }
}

/// The UE has to wait when its subscription is due: it is asked about before each request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_turn_is_asked_before_the_subscription_too_3567() {
    let rig = rig(|store, what| {
        if what.starts_with("PUT ") {
            // With the token that it has: the registration that runs fails.
            store.with_mut(1, |ue| ue.amf_ue.uecm_registration_running = true);
        }
        None
    })
    .await;
    rig.add(ue(1));
    rig.take_in(json!({})).await;
    rig.saw("PUT ", 1).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(rig.sent(), [put(1, "reg-1", SINCE)]);
    rig.store
        .with_mut(1, |ue| ue.amf_ue.uecm_registration_running = false);
    rig.settle().await;
    let sent = rig.sent();
    assert!(sent.len() == 1 && sent[0].starts_with("POST "), "{sent:?}");
    rig.udm.stop().await.expect("stop");
}

/// The record of a UE is out of the store while the UE moves to another connection. It has
/// not left: its registration is not purged, and its subscription is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_is_out_for_a_moment_is_no_ue_that_left_3567() {
    fn take_out(store: &Store) {
        let ue = store.remove(1).expect("it is there");
        let store = Arc::clone(store);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            store.insert(1, ue);
        });
    }
    let rig = rig(|store, _| {
        take_out(store);
        None
    })
    .await;
    rig.add(ue(1));
    // Also when the affected UEs are looked for.
    take_out(&rig.store);
    rig.notify(json!({})).await;
    let sent = rig.sent();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(
        sent[0].starts_with("POST ") && sent[1] == put(1, "reg-1", SINCE),
        "{sent:?}"
    );
    let ue = rig.ue(1);
    assert_eq!(ue.sdm_subscription_id.as_deref(), Some("new"));
    assert!(ue.amf_ue.udm_synchronization.at > Some(SYNCHRONIZED));
    rig.udm.stop().await.expect("stop");
}

/// A UE that was active here is served here, also when a data loss is notified before the UDM
/// has its registration, and the UE is idle by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loss_does_not_forget_that_the_ue_was_active_3567() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let rig = rig(move |store, _| {
        first
            .swap(false, std::sync::atomic::Ordering::Relaxed)
            .then(|| {
                store.with_mut(1, |ue| ue.cm_idle = true);
                // Longer than the affected UEs are looked for.
                std::thread::sleep(Duration::from_millis(1500));
                SbiResponse::with_status(504)
            })
    })
    .await;
    let mut active = ue(1);
    active.cm_idle = false;
    active.amf_ue.udm_synchronization.outdated = true;
    active.sdm_subscription_id = None;
    rig.add(active);
    rig.restoration.is_outdated(&supi(1));
    rig.restoration
        .register_the_active(&rig.store, rig.at.clone());
    rig.notify(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }))
        .await;
    assert_eq!(rig.sent(), [put(1, "reg-1", "-"), put(1, "reg-1", "-")]);
    rig.udm.stop().await.expect("stop");
}

/// The UE left while it was restored, and registers while that registration is purged: the
/// purge may have taken the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_is_back_during_the_purge_is_registered_3567() {
    let rig = rig(|store, what| {
        if what.starts_with("PATCH ") {
            let mut back = ue(1);
            back.amf_ue.uecm_dereg_token = Some("reg-2".to_string());
            back.sdm_subscription_id = Some("own".to_string());
            store.insert(1, back);
        } else if store.get(1).unwrap().amf_ue.uecm_dereg_token.as_deref() == Some("reg-1") {
            store.remove(1);
        }
        None
    })
    .await;
    rig.add(ue(1));
    rig.notify(json!({})).await;
    let sent = rig.sent();
    assert_eq!(sent.len(), 3, "{sent:?}");
    assert!(sent[0].starts_with("PATCH "), "{sent:?}");
    assert_eq!(sent[1..], [put(1, "reg-1", SINCE), put(1, "reg-2", SINCE)]);
    rig.udm.stop().await.expect("stop");
}

/// The UE left while it was restored, and the UDM does not take the purge at first: it gets
/// it again. A UE that is back by then is registered and not purged (#3415).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_purge_of_a_ue_that_left_goes_again_3415() {
    for comes_back in [false, true] {
        let first = std::sync::atomic::AtomicBool::new(true);
        let rig = rig(move |store, what| {
            if what.starts_with("PATCH ") {
                let first = first.swap(false, std::sync::atomic::Ordering::Relaxed);
                if first && comes_back {
                    let mut back = ue(1);
                    back.amf_ue.uecm_dereg_token = Some("reg-2".to_string());
                    back.sdm_subscription_id = Some("own".to_string());
                    store.insert(1, back);
                }
                return first.then(|| SbiResponse::with_status(503));
            }
            let there = store.get(1);
            if there.is_some_and(|s| s.amf_ue.uecm_dereg_token.as_deref() == Some("reg-1")) {
                store.remove(1);
            }
            None
        })
        .await;
        rig.add(ue(1));
        rig.notify(json!({})).await;
        let sent = rig.sent();
        let purges = sent.iter().filter(|s| s.starts_with("PATCH ")).count();
        let (wanted, others) = match comes_back {
            false => (2, vec![put(1, "reg-1", SINCE)]),
            true => (1, vec![put(1, "reg-1", SINCE), put(1, "reg-2", SINCE)]),
        };
        assert_eq!(purges, wanted, "{sent:?}");
        assert_eq!(sent[purges..], others, "back: {comes_back}");
        rig.udm.stop().await.expect("stop");
    }
}

/// The same for a UE whose turn comes while its record is out of the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_whose_record_is_out_at_its_turn_is_restored_3567() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let mut rig = rig(move |store, what| {
        if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
            let other = if what.contains(&supi(1)) { 2 } else { 1 };
            let ue = store.remove(other).expect("it is there");
            let store = Arc::clone(store);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(500)).await;
                store.insert(other, ue);
            });
        }
        None
    })
    .await;
    rig.restoration = UdmRestoration::new(Pace {
        at_once: 1,
        starts_within: Duration::ZERO,
        ..Pace::default()
    });
    rig.add(ue(1));
    rig.add(ue(2));
    rig.notify(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }))
        .await;
    assert_eq!(rig.sent(), [put(1, "reg-1", SINCE), put(2, "reg-2", SINCE)]);
    rig.udm.stop().await.expect("stop");
}

/// The UDM of one UE does not answer: the others are restored, and it still waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_without_a_udm_holds_up_no_other_3567() {
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let is_down = Arc::clone(&down);
    let relaxed = std::sync::atomic::Ordering::Relaxed;
    let rig = rig(move |_, what| {
        let fails = what.contains(&supi(1)) && is_down.load(relaxed);
        fails.then(|| SbiResponse::with_status(504))
    })
    .await;
    for n in 1..=3 {
        rig.add(ue(n));
    }
    let loss = DataLoss::of(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }));
    let store = Arc::clone(&rig.store);
    rig.restoration
        .begin(loss.ok().unwrap(), store, rig.at.clone());
    for _ in 0..200 {
        if rig.restoration.counts().restored == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let counts = rig.restoration.counts();
    assert_eq!((counts.restored, counts.waiting), (2, 1));
    down.store(false, relaxed);
    rig.settle().await;
    assert_eq!(rig.restoration.counts().restored, 3);
    rig.udm.stop().await.expect("stop");
}

/// The record of a UE has another ID by its turn, or while its request is under way, and its
/// old one is that of another UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_moved_is_found_3567() {
    fn moves(store: &Store, from: u64, to: u64) {
        assert!(store.move_to(from, to, |ue| Some(ue.clone())));
        let mut other = ue(from + 5);
        other.amf_ue.id = from;
        store.insert(from, other);
    }
    let first = std::sync::atomic::AtomicBool::new(true);
    let mut rig = rig(move |store, what| {
        if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
            let (this, other) = if what.contains(&supi(1)) {
                (1, 2)
            } else {
                (2, 1)
            };
            moves(store, this, 70 + this);
            moves(store, other, 70 + other);
        }
        None
    })
    .await;
    rig.restoration = UdmRestoration::new(Pace {
        at_once: 1,
        starts_within: Duration::ZERO,
        ..Pace::default()
    });
    rig.add(ue(1));
    rig.add(ue(2));
    rig.notify(json!({})).await;
    let sent = rig.sent();
    assert_eq!(sent.len(), 4, "{sent:?}");
    assert_eq!(sent[2..], [put(1, "reg-1", SINCE), put(2, "reg-2", SINCE)]);
    for (n, is_restored) in [(71, true), (72, true), (1, false), (2, false)] {
        let ue = rig.ue(n);
        let id = ue.sdm_subscription_id.unwrap();
        assert_eq!(id == "new", is_restored, "{n}: {id}");
        let at = ue.amf_ue.udm_synchronization.at;
        assert_eq!(at > Some(SYNCHRONIZED), is_restored, "{n}: {at:?}");
    }
    rig.udm.stop().await.expect("stop");
}

/// The producers are known to the whole process, so the test below runs alone in one.
#[tokio::test]
async fn each_group_waits_for_its_own_udms_3567() {
    let run = tokio::task::spawn_blocking(|| {
        let test = "ngap_path::tests::udm_restoration_tests::in_a_process_of_its_own_3567";
        std::process::Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .env_remove("UDM_SBI_ADDR")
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
    use nextgcore_sbi::test_support::divided::{supis, Nrf, Peer};
    fn answer(request: &SbiRequest) -> SbiResponse {
        match request.header.method.as_str() {
            "POST" => SbiResponse::with_status(201).with_header("Location", "/subs/new"),
            _ => SbiResponse::with_status(204),
        }
    }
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
    let (a, b, c) = (
        Peer::start(answer).await,
        Peer::start(answer).await,
        Peer::start(answer).await,
    );
    let mut first = of(&gone, "udm-gone", 1, 3);
    first["priority"] = 1.into();
    let mut second = of(&a, "udm-a", 1, 3);
    second["priority"] = 10.into();
    let third = of(&b, "udm-b", 4, 5);
    nrf.lists(vec![first.clone(), third.clone()]);
    let store = Store::new(crate::ue_store::UeStore::new());
    for n in 1..=5 {
        store.insert(n, ue(n));
    }
    let restoration = UdmRestoration::new(Pace {
        starts_within: Duration::ZERO,
        ..Pace::default()
    });
    let loss = || DataLoss::of(json!({})).ok().unwrap();
    restoration.begin(loss(), Arc::clone(&store), None);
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
    // The first one, and one because a UDM fails. More are not made in 10 s.
    assert_eq!(nrf.searches(), 2);
    nrf.lists(vec![first, second, third]);
    restored(5).await;
    assert_eq!(count(&a, "PUT "), 3);

    // No UDM is known at all: one search for all the UEs.
    nrf.lists(Vec::new());
    crate::sbi_path::renew_udms().await;
    for n in 1..=5 {
        store.remove(n);
    }
    for n in 6..=8 {
        store.insert(n, ue(n));
    }
    nrf.searches();
    restoration.begin(loss(), Arc::clone(&store), None);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(restoration.counts().waiting, 3);
    assert_eq!(nrf.searches(), 1);
    nrf.lists(vec![of(&c, "udm-c", 6, 8)]);
    // As for the registration of another UE.
    crate::sbi_path::renew_udms().await;
    restored(8).await;
    assert_eq!(count(&c, "PUT "), 3);
    assert_eq!(restoration.counts().given_up, 0);
    for n in 6..=8 {
        let ue = store.get(n).expect("it is there");
        assert_eq!(ue.sdm_subscription_id.as_deref(), Some("new"), "{n}");
    }
}

/// The UE has its next registration already when the answer to the restored one comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_during_the_request_is_given_too_3567() {
    let rig = rig(|store, what| {
        if what.starts_with("PUT ") {
            store.with_mut(1, |ue| {
                ue.amf_ue.uecm_dereg_token = Some("reg-new".to_string());
            });
        }
        None
    })
    .await;
    rig.add(ue(1));
    rig.notify(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }))
        .await;
    let sent = [put(1, "reg-1", SINCE), put(1, "reg-new", SINCE)];
    assert_eq!(rig.sent(), sent);
    rig.udm.stop().await.expect("stop");
}

/// The record of a UE comes back under another ID after it was out for a moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_is_back_under_another_id_is_found_3567() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let mut rig = rig(move |store, what| {
        if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
            let other = if what.contains(&supi(1)) { 2 } else { 1 };
            let ue = store.remove(other).expect("it is there");
            let store = Arc::clone(store);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(500)).await;
                store.insert(70 + other, ue);
            });
        }
        None
    })
    .await;
    rig.restoration = UdmRestoration::new(Pace {
        at_once: 1,
        starts_within: Duration::ZERO,
        ..Pace::default()
    });
    rig.add(ue(1));
    rig.add(ue(2));
    rig.notify(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }))
        .await;
    assert_eq!(rig.sent(), [put(1, "reg-1", SINCE), put(2, "reg-2", SINCE)]);
    rig.udm.stop().await.expect("stop");
}

/// The UE has its next registration when the answer to the restored one comes, and the UDM
/// does not answer to that one at first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_that_has_no_answer_at_first_is_given_3567() {
    let puts = std::sync::atomic::AtomicUsize::new(0);
    let rig = rig(move |store, what| {
        if !what.starts_with("PUT ") {
            return None;
        }
        store.with_mut(1, |ue| {
            ue.amf_ue.uecm_dereg_token = Some("reg-new".to_string());
        });
        let before = puts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (before == 1).then(|| SbiResponse::with_status(503))
    })
    .await;
    rig.add(ue(1));
    rig.notify(json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] }))
        .await;
    let sent = [
        put(1, "reg-1", SINCE),
        put(1, "reg-new", SINCE),
        put(1, "reg-new", SINCE),
    ];
    assert_eq!(rig.sent(), sent);
    rig.udm.stop().await.expect("stop");
}

/// The registration of a UE is restored. When only the subscriptions are lost afterwards,
/// while the run waits for another UE, it is not given once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_restored_is_owed_no_more_3567() {
    let relaxed = std::sync::atomic::Ordering::Relaxed;
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let is_down = Arc::clone(&down);
    let rig = rig(move |_, what| {
        let is_next = what.starts_with("POST ") || what.contains(&supi(2));
        (is_next && is_down.load(relaxed)).then(|| SbiResponse::with_status(504))
    })
    .await;
    rig.add(ue(1));
    rig.add(ue(2));
    rig.take_in(json!({})).await;
    // This comes only after the answer to its registration is noted.
    rig.saw("POST ", 1).await;
    let is_put = |what: &str| what.starts_with("PUT ") && what.contains(&supi(1));
    let puts = || {
        let seen = rig.seen.lock().unwrap();
        seen.iter().filter(|(what, _)| is_put(what)).count()
    };
    assert_eq!(puts(), 1);
    // Its own registration, which the UDM has.
    rig.store.with_mut(1, |ue| {
        ue.amf_ue.uecm_dereg_token = Some("own".to_string());
    });
    rig.take_in(json!({ "dataToResync": ["UDM_SDM_SUBSCRIBE"] }))
        .await;
    down.store(false, relaxed);
    rig.settle().await;
    assert_eq!(puts(), 1);
    assert_eq!(rig.restoration.counts().restored, 2);
    rig.udm.stop().await.expect("stop");
}
