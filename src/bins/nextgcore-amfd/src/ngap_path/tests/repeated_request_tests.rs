//! Requests that end something at a peer are sent again after a failure (#3415, #3699): the
//! peer would keep what they end.

use super::connection_end_tests::{rig, ASSOC};
use super::*;
use crate::sbi_path::{PEER_UPDATE_ATTEMPTS, PEER_UPDATE_RETRY_AFTER_CAP};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use std::sync::Mutex;

/// A UDM, PCF or AUSF that keeps what it is asked, and when.
struct Peer {
    _server: SbiServer,
    port: u16,
    seen: Arc<Mutex<Vec<(String, Instant)>>>,
}

impl Peer {
    /// `answer` gets the request, and how often the same one came before.
    async fn that_answers(
        answer: impl Fn(&str, usize) -> SbiResponse + Send + Sync + 'static,
    ) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        // The SBI client would hold requests back for the whole Retry-After (#2922), and the
        // waits of the AMF are shorter in tests.
        nextgcore_sbi::set_shed_policy_override(nextgcore_sbi::overload::ShedPolicy::Never);
        let seen: Arc<Mutex<Vec<(String, Instant)>>> = Arc::default();
        let sink = Arc::clone(&seen);
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let what = format!("{} {}", req.header.method, req.header.uri);
                let mut seen = sink.lock().expect("seen");
                let before = seen.iter().filter(|(w, _)| *w == what).count();
                let response = answer(&what, before);
                seen.push((what, Instant::now()));
                async move { response }
            })
            .await;
        Self {
            _server: server,
            port: addr.port(),
            seen,
        }
    }

    fn at(&self) -> Option<(String, u16)> {
        Some(("127.0.0.1".to_string(), self.port))
    }

    fn seen(&self) -> Vec<(String, Instant)> {
        self.seen.lock().expect("seen").clone()
    }

    async fn sees(&self, n: usize) {
        for _ in 0..500 {
            if self.seen().len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{n} requests wanted: {:?}", self.seen());
    }
}

fn status(status: u16) -> SbiResponse {
    SbiResponse::with_status(status)
}

fn busy() -> SbiResponse {
    status(503).with_header("Retry-After", "1")
}

fn supi(n: u32) -> String {
    format!("imsi-9997000034150{n:02}")
}

fn purge_of(n: u32) -> String {
    let supi = supi(n);
    format!("PATCH /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access")
}

fn guami() -> crate::context::UecmGuami {
    crate::context::UecmGuami {
        mcc: "999".to_string(),
        mnc: "70".to_string(),
        amf_id: "020040".to_string(),
    }
}

/// The purge of the subscriber has ended. Nothing waits for it.
async fn purge_ends(ngap: &NgapServer, n: u32) {
    let done = ngap.udm_purges.get(&supi(n)).expect("a purge").done.clone();
    tokio::time::timeout(Duration::from_secs(20), udm_purge_ended(done))
        .await
        .expect("the purge ends");
}

/// A UDM that asks for a pause gets the purge again after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_purge_goes_again_after_the_retry_after_3415() {
    let udm = Peer::that_answers(|_, before| match before {
        0 => busy(),
        1 => status(500),
        _ => status(204),
    })
    .await;
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.spawn_udm_purge(supi(1), guami(), None);
    purge_ends(&ngap, 1).await;
    let seen = udm.seen();
    assert!(seen.iter().all(|(what, _)| *what == purge_of(1)));
    assert_eq!(seen.len(), 3, "{seen:?}");
    let pause = seen[1].1 - seen[0].1;
    assert!(pause >= PEER_UPDATE_RETRY_AFTER_CAP, "{pause:?}");
}

/// The tries are limited, and a refusal is not asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tries_of_a_purge_are_limited_3415() {
    let another_amf = || {
        status(403)
            .with_json_body(&serde_json::json!({ "cause": "INVALID_GUAMI" }))
            .expect("json")
    };
    type Answer = Box<dyn Fn(&str, usize) -> SbiResponse + Send + Sync>;
    let cases: [(&str, Answer, usize); 5] = [
        (
            "out of order",
            Box::new(|_, _| status(500)),
            PEER_UPDATE_ATTEMPTS as usize,
        ),
        ("not allowed", Box::new(|_, _| status(403)), 1),
        ("not there", Box::new(|_, _| status(404)), 1),
        ("another AMF", Box::new(move |_, _| another_amf()), 1),
        // The first try ended it, and its answer was lost.
        (
            "answer lost",
            Box::new(|_, before| status(if before == 0 { 504 } else { 404 })),
            2,
        ),
    ];
    let mut ngap = test_ngap_server().await;
    for (what, answer, tries) in cases {
        let udm = Peer::that_answers(answer).await;
        ngap.udm_override = udm.at();
        ngap.spawn_udm_purge(supi(2), guami(), None);
        purge_ends(&ngap, 2).await;
        assert_eq!(udm.seen().len(), tries, "{what}");
    }
}

/// The subscriber registers again while its purge waits for another try: the registration
/// goes on, and no purge follows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_does_not_wait_for_the_tries_of_a_purge_3415() {
    let udm = Peer::that_answers(|_, _| busy()).await;
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.spawn_udm_purge(supi(3), guami(), None);
    udm.sees(1).await;
    let ended = ngap.await_udm_purge(&supi(3)).expect("it still runs");
    tokio::time::timeout(Duration::from_secs(5), udm_purge_ended(ended))
        .await
        .expect("the purge ends");
    tokio::time::sleep(PEER_UPDATE_RETRY_AFTER_CAP * 2).await;
    assert_eq!(udm.seen().len(), 1, "one try");
}

/// The same for a purge that still waits for its place: it passes the queue, for one try.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_purge_that_is_waited_for_has_one_try_3415() {
    let udm = Peer::that_answers(|_, _| busy()).await;
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.udm_purge_permits = Arc::new(tokio::sync::Semaphore::new(0));
    ngap.spawn_udm_purge(supi(7), guami(), None);
    let ended = ngap.await_udm_purge(&supi(7)).expect("it is queued");
    tokio::time::timeout(Duration::from_secs(5), udm_purge_ended(ended))
        .await
        .expect("the purge ends");
    tokio::time::sleep(PEER_UPDATE_RETRY_AFTER_CAP * 2).await;
    assert_eq!(udm.seen().len(), 1, "one try");
}

/// A later purge of the subscriber replaces the one that waits for another try.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_purge_replaces_the_earlier_one_3415() {
    let udm = Peer::that_answers(|_, before| if before == 0 { busy() } else { status(204) }).await;
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.spawn_udm_purge(supi(4), guami(), None);
    udm.sees(1).await;
    ngap.spawn_udm_purge(supi(4), guami(), None);
    purge_ends(&ngap, 4).await;
    tokio::time::sleep(PEER_UPDATE_RETRY_AFTER_CAP * 2).await;
    assert_eq!(udm.seen().len(), 2, "one try each");
}

/// A purge that waits for another try holds no place, so that the others go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_purge_holds_no_place_3415() {
    let udm = Peer::that_answers(|_, _| busy()).await;
    let places = Arc::new(tokio::sync::Semaphore::new(1));
    let mut ngap = test_ngap_server().await;
    ngap.udm_override = udm.at();
    ngap.udm_purge_permits = Arc::clone(&places);
    ngap.spawn_udm_purge(supi(5), guami(), None);
    let done = ngap.udm_purges.get(&supi(5)).expect("a purge").done.clone();
    // It waits 300 ms after each try, and a try takes a few.
    let (mut free, mut looks) = (0, 0);
    while done.has_changed().is_ok() && looks < 2_000 {
        looks += 1;
        free += places.available_permits();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(udm.seen().len(), PEER_UPDATE_ATTEMPTS as usize);
    assert!(free * 2 > looks, "free at {free} of {looks} looks");
}

/// The delete of a policy association goes again after the `Retry-After` too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_delete_goes_again_after_the_retry_after_3415() {
    let pcf = Peer::that_answers(|_, before| if before == 0 { busy() } else { status(204) }).await;
    for kind in [PolicyKind::Am, PolicyKind::Ue] {
        pcf.seen.lock().expect("seen").clear();
        let end = spawn_policy_end(kind, "p-3415".to_string(), pcf.at(), None);
        end.expect("a runtime").await.expect("it ends");
        let seen = pcf.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen[0].0.ends_with("/policies/p-3415"), "{seen:?}");
        assert!(seen[1].1 - seen[0].1 >= PEER_UPDATE_RETRY_AFTER_CAP);
    }
}

/// The delete of a policy association whose PCF is down goes to no other PCF, whose 404
/// would end the tries: it fails, so that it is sent again (#3896).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_delete_goes_to_no_other_pcf_3896() {
    use nextgcore_sbi::context::{global_context, NfInstance, NfService};
    use nextgcore_sbi::types::NfType;
    let other = Peer::that_answers(|_, _| status(404)).await;
    let _env = SmfEnvGuard::acquire(other.port).await;
    let down = nextgcore_sbi::test_support::down_port();
    for (id, port) in [("pcf-3896-holder", down.port()), ("pcf-3896", other.port)] {
        let mut pcf = NfInstance::new(id, NfType::Pcf);
        pcf.ipv4_addresses = vec!["127.0.0.1".to_string()];
        for name in ["npcf-am-policy-control", "npcf-ue-policy-control"] {
            let service = nextgcore_sbi::types::SbiServiceType::from_name(name);
            let mut service = NfService::new(name, service.expect(name));
            service.port = port;
            pcf.add_service(service);
        }
        global_context().add_nf_instance(pcf).await;
    }
    for kind in [PolicyKind::Am, PolicyKind::Ue] {
        let holder = Some(("127.0.0.1".to_string(), down.port()));
        let deleted = crate::policy_end::delete(kind, "p-3896", holder).await;
        assert!(deleted.is_err(), "{kind:?}: {deleted:?}");
    }
    for id in ["pcf-3896-holder", "pcf-3896"] {
        global_context().remove_nf_instance(id).await;
    }
    global_context().clear_endpoint_failure("127.0.0.1", down.port());
    assert!(other.seen().is_empty(), "{:?}", other.seen());
}

/// The end of an SDM subscription of subscriber `n`.
fn unsubscription_of(n: u32, id: &str) -> String {
    format!("DELETE /nudm-sdm/v2/{}/sdm-subscriptions/{id}", supi(n))
}

/// Wait until none of what was started with `places` runs any more.
pub(super) async fn all_ended(places: &Arc<tokio::sync::Semaphore>) {
    let ended = async {
        while Arc::strong_count(places) > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(20), ended).await;
    ended.expect("they end");
}

/// A UE that deregisters: its SDM subscription, registration and authentication result are
/// ended, each by a request that is repeated after a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_deregistered_ue_had_is_ended_after_a_failure_3699() {
    let peer = Peer::that_answers(|_, before| match before {
        0 => busy(),
        1 => status(500),
        _ => status(204),
    })
    .await;
    let mut rig = rig().await;
    rig.server.udm_override = peer.at();
    let mut ue = UeNasContext::new(36_990_001, 3_699_001, ASSOC, false);
    ue.registered = true;
    ue.amf_ue.supi = Some(supi(11));
    ue.amf_ue.uecm_dereg_token = Some("token".to_string());
    ue.sdm_subscription_id = Some("sub-1".to_string());
    ue.authentication_result = Some(Box::new(AuthenticationResult {
        ausf: peer.at().expect("an address"),
        auth_ctx_id: "ctx-3699".to_string(),
        eap: false,
        secured: true,
    }));
    rig.server.ue_auth_state.insert(36_990_001, ue);
    rig.server.end_registration(36_990_001);
    all_ended(&rig.server.udm_purge_permits).await;
    purge_ends(&rig.server, 11).await;

    let seen = peer.seen();
    let removal = "DELETE /nausf-auth/v1/ue-authentications/ctx-3699/5g-aka-confirmation";
    for what in [
        unsubscription_of(11, "sub-1"),
        purge_of(11),
        removal.to_string(),
    ] {
        let at: Vec<_> = seen.iter().filter(|(w, _)| *w == what).collect();
        assert_eq!(at.len(), 3, "{what}: {seen:?}");
        assert!(at[1].1 - at[0].1 >= PEER_UPDATE_RETRY_AFTER_CAP, "{what}");
    }
    assert_eq!(seen.len(), 9, "{seen:?}");
}

/// The tries are limited, and a refusal is not asked again. 404: the UDM has ended it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tries_of_an_unsubscription_are_limited_3699() {
    let mut ngap = test_ngap_server().await;
    for (answer, tries) in [(500, PEER_UPDATE_ATTEMPTS as usize), (403, 1), (404, 1)] {
        let udm = Peer::that_answers(move |_, _| status(answer)).await;
        ngap.end_sdm_subscription(&supi(12), "sub-1".to_string(), udm.at(), None);
        all_ended(&ngap.udm_purge_permits).await;
        let expected = vec![unsubscription_of(12, "sub-1"); tries];
        let seen: Vec<_> = udm.seen().into_iter().map(|(what, _)| what).collect();
        assert_eq!(seen, expected, "{answer}");
    }
}

/// One that waits for another try holds no place, so that the others go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_unsubscription_holds_no_place_3699() {
    let udm = Peer::that_answers(|_, before| if before == 0 { busy() } else { status(204) }).await;
    let ok = Peer::that_answers(|_, _| status(204)).await;
    let mut ngap = test_ngap_server().await;
    ngap.udm_purge_permits = Arc::new(tokio::sync::Semaphore::new(1));
    ngap.end_sdm_subscription(&supi(13), "sub-1".to_string(), udm.at(), None);
    udm.sees(1).await;
    ngap.end_sdm_subscription(&supi(14), "sub-2".to_string(), ok.at(), None);
    ok.sees(1).await;
    assert_eq!(udm.seen().len(), 1, "the first one still waits");
    all_ended(&ngap.udm_purge_permits).await;
    assert_eq!(udm.seen().len(), 2);
}

/// A takeover from another AMF does not wait for the end of that one's subscription.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_does_not_wait_for_the_old_subscription_3699() {
    let udm = Peer::that_answers(|what, before| match what.split_once(' ') {
        Some(("POST", path)) => status(201).with_header("Location", format!("{path}/sub-new")),
        _ if before == 0 => busy(),
        _ => status(204),
    })
    .await;
    let places = Arc::new(tokio::sync::Semaphore::new(1));
    let at = crate::test_support::loopback(udm.port);
    let old = Some(("sub-old".to_string(), udm.at()));
    let supi = supi(15);
    let made =
        ue_context_takeover::takeover_sdm_resubscribe(&at, &supi, "amf", old, Arc::clone(&places));
    assert_eq!(made.await.expect("subscribed").id, "sub-new");
    assert!(Arc::strong_count(&places) > 1, "the end still waits");
    all_ended(&places).await;
    let ends = unsubscription_of(15, "sub-old");
    let seen = udm.seen();
    assert_eq!(seen.iter().filter(|(w, _)| *w == ends).count(), 2);
}

/// The UDM asks for a pause when the UE is purged, and the UE registers again meanwhile. Once
/// the UDM has the new registration, no purge comes any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_purge_follows_a_new_registration_3415() {
    let udm = Peer::that_answers(|what, _| match what.split_once(' ').expect("a method") {
        ("PATCH", _) => busy(),
        ("PUT", _) => status(201),
        ("POST", path) => status(201).with_header("Location", format!("{path}/new")),
        ("GET", path) if path.ends_with("/am-data") => status(200)
            .with_json_body(&serde_json::json!({
                "nssai": { "defaultSingleNssais": [{ "sst": 1 }] }
            }))
            .expect("json"),
        _ => status(204),
    })
    .await;
    let mut rig = rig().await;
    rig.server.steps_run_free = true;
    // The rig holds the lock over this and removes it.
    std::env::set_var("PCF_SBI_PORT", udm.port.to_string());
    rig.server.udm_override = udm.at();
    let (old, id, ran) = (34_150_016, 34_150_017, 3_415_017);
    let of = |id: u64| {
        let mut ue = UeNasContext::new(id, id as u32, ASSOC, false);
        ue.amf_ue.supi = Some(supi(16));
        ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
        ue
    };
    let mut registered = of(old);
    registered.registered = true;
    registered.amf_ue.uecm_dereg_token = Some("token".to_string());
    rig.server.ue_auth_state.insert(old, registered);
    rig.server.end_registration(old);
    rig.server.ue_auth_state.remove(old);
    udm.sees(1).await;

    let mut ue = of(id);
    ue.ran_ue_ngap_id = ran;
    rig.server.ue_auth_state.insert(id, ue);
    let done = rig.server.complete_registration(ASSOC, id, ran);
    done.await.expect("handled");
    let registers = async {
        while !rig
            .server
            .ue_auth_state
            .get(id)
            .is_some_and(|s| s.registration_accept_sent)
        {
            rig.server.process_sbi_outcomes().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let registers = tokio::time::timeout(Duration::from_secs(10), registers).await;
    registers.expect("the UE gets a REGISTRATION ACCEPT");
    // Longer than a purge would wait for its next try.
    tokio::time::sleep(PEER_UPDATE_RETRY_AFTER_CAP * 3).await;
    let of_the_registration: Vec<_> = udm
        .seen()
        .into_iter()
        .map(|(what, _)| what)
        .filter(|what| what.contains("/nudm-uecm/"))
        .collect();
    let expected = [purge_of(16), purge_of(16).replace("PATCH", "PUT")];
    assert_eq!(of_the_registration, expected);
}
