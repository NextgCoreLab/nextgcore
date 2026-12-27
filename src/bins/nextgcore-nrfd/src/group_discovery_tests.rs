//! #3528: a discovery for a subscriber finds the producers of its NF group, which a UDR of
//! the registry tells.

use super::*;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn store(id: &str, nf_type: &str, extra: Value) {
    let mut profile = json!({"nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED"});
    json_merge_patch(&mut profile, &extra);
    let profile = NfProfile::from_json(&profile).expect("a profile");
    nf_manager().register(profile).expect("registered");
}

/// The UDMs of this test that a discovery with `params` finds.
async fn udms(params: &[(&str, &str)]) -> Vec<String> {
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    let types = [("target-nf-type", "UDM"), ("requester-nf-type", "AMF")];
    for (name, value) in types.iter().chain(params) {
        request.http.set_param(*name, *value);
    }
    let answer = handle_nf_discover(&request).await;
    let body: Value = answer.json_body().expect("SearchResult");
    let found = body["nfInstances"].as_array().expect("a list").iter();
    let ids = found.filter_map(|nf| nf["nfInstanceId"].as_str());
    let mut ids: Vec<String> = ids
        .filter_map(|id| Some(id.strip_prefix("group-3528-")?.to_string()))
        .collect();
    ids.sort_unstable();
    ids
}

/// One test: the kept groups are the process's.
#[tokio::test]
async fn a_discovery_gives_the_producers_of_the_group_3528() {
    set_sbi_profile_override(SbiProfile::Dev);
    static SILENT: AtomicBool = AtomicBool::new(false);
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let udr = |request: SbiRequest| async move {
        ASKED.fetch_add(1, Ordering::SeqCst);
        if SILENT.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        assert_eq!(request.http.params["nf-type"], "UDM");
        let group = match request.http.params["subscriberId"].as_str() {
            "imsi-999350000000001" | "nai-u@a.example" => "a",
            "imsi-999350000000002" | "msisdn-99935" | "extid-u@b.example" => "b",
            "imsi-999350000000003" => "of-nobody",
            _ => return SbiResponse::with_status(404),
        };
        SbiResponse::with_status(200)
            .with_body(json!({ "UDM": group }).to_string(), "application/json")
    };
    let (_server, addr) = sbi_server_on_free_port(udr).await;
    let info = |info: Value| json!({ "udmInfo": info });
    let range = json!([{"start": "999350000000001", "end": "999350000000009"}]);
    let nfs = [
        ("a", info(json!({"groupId": "a"}))),
        ("b", info(json!({"groupId": "b"}))),
        // Its ranges say whom it serves, and of the GPSIs its group.
        ("c", info(json!({"groupId": "c", "supiRanges": range}))),
        ("any", json!({})),
    ];
    let id = |name: &str| format!("group-3528-{name}");
    for (name, extra) in &nfs {
        store(&id(name), "UDM", extra.clone());
    }

    let one = [("supi", "imsi-999350000000001")];
    assert_eq!(udms(&one).await, ["a", "any", "b", "c"], "no UDR to ask");
    let service = json!({"serviceInstanceId": "1", "serviceName": "nudr-group-id-map",
        "scheme": "http", "nfServiceStatus": "REGISTERED",
        "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
        "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": addr.port()}]});
    store(&id("udr"), "UDR", json!({ "nfServices": [service] }));

    let two = [("supi", "imsi-999350000000002")];
    for (params, expected) in [
        (&one[..], &["a", "any", "c"][..]),
        (&two, &["any", "b", "c"]),
        (&[("supi", "imsi-999350000000003")], &["any", "c"]),
        (&[("supi", "imsi-999350000000004")], &["a", "any", "b", "c"]),
        (&[("supi", "nai-u@a.example")], &["a", "any"]),
        (&[("gpsi", "msisdn-99935")], &["any", "b"]),
        (&[("gpsi", "extid-u@b.example")], &["any", "b"]),
        (&[one[0], ("gpsi", "msisdn-99935")], &["any"]),
        (&[one[0], ("group-id-list", "b,c")], &["any", "c"]),
    ] {
        assert_eq!(udms(params).await, expected, "{params:?}");
    }
    let asked = ASKED.load(Ordering::SeqCst);
    assert_eq!(asked, 7, "once for each subscriber");
    // No subscriber, or no profile that leaves it to the group.
    assert_eq!(udms(&[]).await, ["a", "any", "b", "c"]);
    let of_c = [("supi", "imsi-999350000000005"), ("group-id-list", "c")];
    assert_eq!(udms(&of_c).await, ["any", "c"]);
    assert_eq!(ASKED.load(Ordering::SeqCst), asked);

    // The UDR gives no answer: as without it, soon enough for the NF, and what is known stays.
    SILENT.store(true, Ordering::SeqCst);
    let begin = Instant::now();
    for n in 6..=9 {
        let supi = format!("imsi-99935000000000{n}");
        let found = udms(&[("supi", &supi)]).await;
        assert_eq!(found, ["a", "any", "b", "c"]);
    }
    assert!(
        begin.elapsed() < Duration::from_secs(4),
        "{:?}",
        begin.elapsed()
    );
    assert_eq!(ASKED.load(Ordering::SeqCst), asked + 1);
    assert_eq!(udms(&one).await, ["a", "any", "c"]);

    for name in ["a", "b", "c", "any", "udr"] {
        let _ = nf_manager().deregister(&id(name));
    }
}
