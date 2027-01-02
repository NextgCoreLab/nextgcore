//! #4149: the `Location` of the 201 to a PUT at easdfd is the whole URI of the resource.

use nextgcore_sbi::test_support::assert_put_location_is_a_uri;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_baseline_pattern_is_named_by_its_uri_4149() {
    // Port 53 needs a privilege.
    let dns = match cfg!(feature = "dns-udp") {
        true => " --dns-udp-addr 127.0.0.1 --dns-udp-port 0",
        false => "",
    };
    let args = |port: u16, advertised: Option<&str>| {
        let args = format!(
            "--enabled -c /nonexistent/easdf.yaml{dns} --sbi-addr 127.0.0.1 --sbi-port {port}"
        );
        let args = args.split(' ').map(String::from);
        let host = advertised.map(|host| ["--sbi-advertise".to_string(), host.to_string()]);
        args.chain(host.into_iter().flatten()).collect()
    };
    let path = "/neasdf-baselinednspattern/v1/base-dns-patterns/smfInstanceId=41490000-0000-4000-8000-000000000003/p";
    let body = json!({});
    let program = env!("CARGO_BIN_EXE_nextgcore-easdfd");
    assert_put_location_is_a_uri(program, args, &[], (path, &body)).await;
}
