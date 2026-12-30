//! #3922: the bindings of bsfd are in memory only. The daemon says so once, and does not log a
//! failure of a database that it does not have.

use std::time::Duration;

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::test_support::NfSpawn;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_binding_without_a_database_is_no_error_3922() {
    let nf = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-bsfd"), "bsfd-3922")
        .ready_when_accepting("127.0.0.1".parse().unwrap())
        .within(Duration::from_secs(40))
        .spawn_async(|cmd, port, dir| {
            let config = dir.join("bsf.yaml");
            std::fs::write(&config, "bsf: {}\n").unwrap();
            cmd.arg("-c")
                .arg(config)
                .args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()])
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("BSF_METRICS_PORT", "0")
                .env_remove("NEXTGCORE_SBI_ADVERTISE")
                .env_remove("RUST_LOG");
        })
        .await;
    let client = SbiClient::with_host_port("127.0.0.1", nf.port());
    let body = serde_json::json!({
        "dnn": "internet", "snssai": {"sst": 1}, "ipv4Addr": "10.39.22.1",
        "pcfFqdn": "pcf.example.com"
    });
    let request = SbiRequest::post("/nbsf-management/v1/pcfBindings").with_json_body(&body);
    let made = client.send_request(request.unwrap()).await.expect("answer");
    assert_eq!(made.status, 201, "{:?}", made.http.content);
    let location = made.http.get_header("location").expect("Location");
    let id = location.rsplit('/').next().unwrap();
    let path = format!("/nbsf-management/v1/pcfBindings/{id}");
    let removed = client.send_request(SbiRequest::delete(path)).await;
    assert_eq!(removed.expect("answer").status, 204);

    // Both were answered after their lines, if there are any.
    let log = nf.log();
    let of = |text: &str| log.lines().filter(|l| l.contains(text)).count();
    assert_eq!(of("in memory only: a restart loses them"), 1, "{log}");
    assert_eq!(of("ERROR"), 0, "{log}");
    assert_eq!(of("Database not initialized"), 0, "{log}");
}
