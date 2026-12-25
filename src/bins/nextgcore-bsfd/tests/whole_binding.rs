//! A binding is found whole or not at all: a discovery at the time of the registration
//! never gets one without its `pcfId` or its Diameter host.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use nextgcore_bsfd::bsf_sbi_request_handler;
use nextgcore_sbi::message::SbiRequest;
use serde_json::{json, Value};

const PATH: &str = "/nbsf-management/v1/pcfBindings";
const ROUNDS: u32 = 4000;

fn address(n: u32) -> String {
    format!("10.34.{}.{}", n / 250, n % 250 + 1)
}

/// The binding of the UE address `n`, if the BSF has one.
async fn discover(n: u32) -> Option<Value> {
    let query = SbiRequest::get(PATH).with_param("ipv4Addr", address(n));
    let resp = bsf_sbi_request_handler(query).await;
    (resp.status == 200).then(|| serde_json::from_str(&resp.http.content.unwrap()).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_discovery_never_finds_half_a_binding() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    nextgcore_bsfd::test_support::init_context(ROUNDS as usize);
    // The one that is registered next.
    let next = Arc::new(AtomicU32::new(0));
    let askers: Vec<_> = (0..3)
        .map(|_| {
            let next = next.clone();
            tokio::spawn(async move {
                loop {
                    let n = next.load(Ordering::SeqCst);
                    if n == ROUNDS {
                        return;
                    }
                    if let Some(found) = discover(n).await {
                        assert_eq!(found["pcfId"], "pcf-1", "{found}");
                        assert_eq!(found["pcfDiamHost"], "pcf.example.org", "{found}");
                    }
                    tokio::task::yield_now().await;
                }
            })
        })
        .collect();
    for n in 0..ROUNDS {
        next.store(n, Ordering::SeqCst);
        let binding = json!({
            "dnn": "internet", "snssai": {"sst": 1}, "ipv4Addr": address(n),
            "pcfFqdn": "pcf.example.org", "pcfId": "pcf-1",
            "pcfDiamHost": "pcf.example.org", "pcfDiamRealm": "example.org",
        });
        let request = SbiRequest::post(PATH).with_json_body(&binding).unwrap();
        assert_eq!(bsf_sbi_request_handler(request).await.status, 201);
    }
    next.store(ROUNDS, Ordering::SeqCst);
    for asker in askers {
        asker.await.expect("whole bindings only");
    }
    assert!(discover(ROUNDS - 1).await.is_some());
}
