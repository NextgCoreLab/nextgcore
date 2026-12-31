//! #4007: a producer that comes back at another address. What this AMF has there ends at the new
//! one. The producers are known to the whole process, so each part runs alone in one.

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::divided::{Nrf, Peer};
use nextgcore_sbi::test_support::{down_port, reset_after_receipt};
use nextgcore_sbi::types::NfType;

use super::repeated_request_tests::all_ended;
use super::scp_discovery_tests::from_scp;
use super::*;
use crate::nrf_subscription::{apply_notification, NotifyAction, NotifyOutcome};
use crate::sbi_path::amf_nrf_discover;

const SUPI: &str = "imsi-001010000004007";

/// Run the ignored test `name` in a process of its own, with an SCP if one is given.
async fn alone(name: &'static str, scp: Option<String>) {
    let run = tokio::task::spawn_blocking(move || {
        let test = format!("ngap_path::tests::returned_producer_tests::{name}");
        let mut command = std::process::Command::new(std::env::current_exe().expect("a program"));
        command
            .args(["--exact", &test, "--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "dev");
        if let Some(scp) = scp {
            command.env("NEXTGCORE_SBI_SCP", scp);
        }
        command.output().expect("it runs")
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
}

/// The profile of `id` at `port`.
fn profile(id: &str, (nf_type, service): (&str, &str), port: u16) -> serde_json::Value {
    let ip = "127.0.0.1";
    serde_json::json!({
        "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED", "ipv4Addresses": [ip],
        "nfServices": [{ "serviceInstanceId": "1", "serviceName": service, "scheme": "http",
            "nfServiceStatus": "REGISTERED",
            "ipEndPoints": [{ "ipv4Address": ip, "port": port }] }],
    })
}

/// The NRF says that `id` is gone, and what it lists now is known when this ends.
async fn it_deregisters(nf_type: &str, id: &str, port: u16) {
    let nf = NfType::from_nf_type_str(nf_type).expect("a type");
    let told = apply_notification(nf_type, &NotifyAction::Evict(id.to_string())).await;
    assert_eq!(told, NotifyOutcome::Rediscovering);
    for _ in 0..500 {
        let known = nextgcore_sbi::context::global_context();
        let known = known.find_nf_instances_by_type(nf).await;
        if known.iter().any(|i| i.services[0].port == port) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{id} is not found at its new address");
}

/// End the SDM subscription `id`, made at `port`, as a registration does. All tries are over
/// when this ends.
async fn unsubscribe(id: &str, port: u16) {
    let places = Arc::new(tokio::sync::Semaphore::new(1));
    let udm = Some(Producer::At("127.0.0.1".to_string(), port));
    let (supi, id) = (SUPI.to_string(), id.to_string());
    drop(spawn_sdm_unsubscribe(
        Arc::clone(&places),
        None,
        udm,
        supi,
        id,
    ));
    all_ended(&places).await;
}

#[tokio::test]
async fn a_resource_ends_at_a_producer_that_came_back_elsewhere_4007() {
    alone("directly_4007", None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a_resource_ends_at_a_producer_that_came_back_elsewhere_4007 runs it"]
async fn directly_4007() {
    crate::sbi_path::register_rediscovery_hook();
    let nrf = Nrf::start().await;
    for (kind, of) in [
        ("sdm", ("UDM", "nudm-sdm")),
        ("am", ("PCF", "npcf-am-policy-control")),
        ("ue", ("PCF", "npcf-ue-policy-control")),
    ] {
        // Without a state file it does not know the resource, and that is the end, too.
        for status in [204, 404] {
            let what = format!("{kind}-{status}");
            let old = down_port();
            let new = Peer::start(move |_| SbiResponse::with_status(status)).await;
            nrf.lists(vec![profile(&what, of, old.port())]);
            amf_nrf_discover(of.0, of.1).await.expect("found");
            nrf.lists(vec![profile(&what, of, new.addr.port())]);
            it_deregisters(of.0, &what, new.addr.port()).await;

            let holder = Some(("127.0.0.1".to_string(), old.port()));
            let policy = |kind| crate::policy_end::delete(kind, "r-4007", holder);
            match kind {
                "sdm" => unsubscribe("r-4007", old.port()).await,
                "am" => policy(PolicyKind::Am).await.expect("ended"),
                _ => policy(PolicyKind::Ue).await.expect("ended"),
            }
            let got = new.got();
            assert_eq!(got.len(), 1, "{what}: {got:?}");
            assert!(got[0].starts_with("DELETE ") && got[0].ends_with("/r-4007"));
        }
    }

    // One that got the request is not gone: no other one is asked.
    let of = ("UDM", "nudm-sdm");
    let (old, asked) = reset_after_receipt().await;
    let new = Peer::start(|_| SbiResponse::with_status(404)).await;
    nrf.lists(vec![profile("arrived", of, old.port())]);
    amf_nrf_discover(of.0, of.1).await.expect("found");
    nrf.lists(vec![profile("arrived", of, new.addr.port())]);
    it_deregisters(of.0, "arrived", new.addr.port()).await;
    unsubscribe("r-4007", old.port()).await;
    let asked = asked.load(std::sync::atomic::Ordering::SeqCst);
    assert!(asked >= 1);
    let got = new.got();
    assert!(got.is_empty(), "{got:?}");
}

/// The SCP relays to the UDM that a request names, and says when it does not reach it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_ends_through_the_scp_at_a_udm_that_came_back_4007() {
    let deletes: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let sink = Arc::clone(&deletes);
    let scp = Peer::start(move |request: &SbiRequest| {
        let to = request.http.get_header("3gpp-Sbi-Target-apiRoot");
        let to = to.cloned().unwrap_or_default();
        let is_old = to.ends_with(&format!(":{OLD}"));
        sink.lock().unwrap().push(to);
        match is_old {
            true => from_scp(
                504,
                serde_json::json!({ "status": 504, "cause": "TARGET_NF_NOT_REACHABLE" }),
            ),
            false => SbiResponse::with_status(204),
        }
    })
    .await;
    alone("through_an_scp_4007", Some(format!("http://{}", scp.addr))).await;
    let deletes = deletes.lock().unwrap();
    let expected = [OLD, NEW].map(|port| format!("http://127.0.0.1:{port}"));
    assert_eq!(*deletes, expected);
}

/// Where the UDM behind the SCP was and is. Only the SCP is dialled.
const OLD: u16 = 81;
const NEW: u16 = 82;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a_subscription_ends_through_the_scp_at_a_udm_that_came_back_4007 runs it"]
async fn through_an_scp_4007() {
    crate::sbi_path::register_rediscovery_hook();
    // The AMF asks it itself.
    let nrf = Nrf::start().await;
    let of = ("UDM", "nudm-sdm");
    nrf.lists(vec![profile("behind-an-scp", of, OLD)]);
    amf_nrf_discover(of.0, of.1).await.expect("found");
    nrf.lists(vec![profile("behind-an-scp", of, NEW)]);
    it_deregisters("UDM", "behind-an-scp", NEW).await;
    unsubscribe("r-4007", OLD).await;
}
