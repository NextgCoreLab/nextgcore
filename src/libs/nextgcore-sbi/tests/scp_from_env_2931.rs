//! `NEXTGCORE_SBI_SCP` moves the requests to the peers of an NF to its SCP, and not those
//! to the NRF. The setting is read once in a process, so this is the only test here.

use std::sync::{Arc, Mutex};

use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::bound_listener;

type Got = Arc<Mutex<Vec<SbiRequest>>>;

async fn peer() -> (SbiServer, u16, Got) {
    let (listener, addr) = bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let got = Got::default();
    let kept = got.clone();
    server
        .start(move |request: SbiRequest| {
            kept.lock().unwrap().push(request);
            async { SbiResponse::ok() }
        })
        .await
        .expect("start");
    (server, addr.port(), got)
}

#[tokio::test]
async fn the_peers_are_reached_through_the_scp_and_the_nrf_directly_2931() {
    let (_scp, scp_port, at_scp) = peer().await;
    let (_nrf, nrf_port, at_nrf) = peer().await;
    let (_udm, udm_port, at_udm) = peer().await;
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var("NEXTGCORE_SBI_SCP", format!("http://127.0.0.1:{scp_port}"));

    let context = global_context();
    context
        .set_nrf_uri(format!("http://127.0.0.1:{nrf_port}"))
        .await;
    for port in [nrf_port, udm_port] {
        let client = context.get_client("127.0.0.1", port).await;
        let answer = client.send_request(SbiRequest::get("/x/v1/y")).await;
        assert_eq!(answer.expect("an answer").status, 200);
    }
    // A notification to an address that a consumer gave goes the same way.
    let client = context.get_callback_client("127.0.0.1", udm_port).await;
    let notification = client.send_request(SbiRequest::post("/notify/1")).await;
    assert_eq!(notification.expect("an answer").status, 200);

    assert_eq!(at_nrf.lock().unwrap().len(), 1);
    assert!(at_udm.lock().unwrap().is_empty(), "only through the SCP");
    let at_scp = at_scp.lock().unwrap();
    assert_eq!(at_scp.len(), 2);
    for request in at_scp.iter() {
        assert_eq!(
            request.http.target_apiroot().map(String::as_str),
            Some(format!("http://127.0.0.1:{udm_port}").as_str())
        );
    }
}
