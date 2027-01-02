//! #4149: the `Location` of the 201 to a PUT at udmd is the whole URI of the resource.

use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::test_support::assert_put_location_is_a_uri;
use nextgcore_sbi::test_support::divided::Peer;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_of_an_amf_is_named_by_its_uri_4149() {
    let udr = Peer::start(|request| match request.header.method.as_str() {
        "GET" => SbiResponse::with_status(404),
        _ => SbiResponse::with_status(204),
    })
    .await;
    let udr = [
        ("UDR_SBI_ADDR", "127.0.0.1".to_string()),
        ("UDR_SBI_PORT", udr.addr.port().to_string()),
    ];
    let args = |port: u16, advertised: Option<&str>| {
        let args = format!("-c /nonexistent/udm.yaml --sbi-addr 127.0.0.1 --sbi-port {port}");
        let args = args.split(' ').map(String::from);
        let host = advertised.map(|host| ["--sbi-advertise".to_string(), host.to_string()]);
        args.chain(host.into_iter().flatten()).collect()
    };
    let path = "/nudm-uecm/v1/imsi-001010000004149/registrations/amf-3gpp-access";
    let body = json!({ "amfInstanceId": "41490000-0000-4000-8000-000000000002",
        "deregCallbackUri": "http://127.0.0.1:9/dereg", "ratType": "NR",
        "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "020040" } });
    let program = env!("CARGO_BIN_EXE_nextgcore-udmd");
    assert_put_location_is_a_uri(program, args, &udr, (path, &body)).await;
}
