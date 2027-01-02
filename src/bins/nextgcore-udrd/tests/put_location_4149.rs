//! #4149: the `Location` of the 201 to a PUT at udrd is the whole URI of the resource.

use nextgcore_sbi::test_support::assert_put_location_is_a_uri;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stored_data_is_named_by_its_uri_4149() {
    let args = |port: u16, advertised: Option<&str>| {
        let args = format!("-c /nonexistent/udr.yaml --sbi-addr 127.0.0.1 --sbi-port {port}");
        let args = args.split(' ').map(String::from);
        let host = advertised.map(|host| ["--sbi-advertise".to_string(), host.to_string()]);
        args.chain(host.into_iter().flatten()).collect()
    };
    let path = "/nudr-dr/v2/policy-data/ues/imsi-001010000004149/am-data";
    let body = json!({ "subscCats": ["gold"] });
    let program = env!("CARGO_BIN_EXE_nextgcore-udrd");
    assert_put_location_is_a_uri(program, args, &[], (path, &body)).await;
}
