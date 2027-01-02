//! #4145: an SCP sends the create of a policy association to another PCF than the one that the
//! AMF named. It names that PCF, or relays its absolute `Location`, to which it adds nothing
//! (TS 29.500 §6.10.4). The association is there. The SCPs of a process are read once, so this
//! is alone in its file.

use nextgcore_amfd::sbi_path::{call_pcf_am_policy_create, call_pcf_ue_policy_create};
use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::json;

const NAMED: (&str, u16) = ("pcf-a.invalid", 81);

/// The association of a UE with this digit at the end of its SUPI.
fn answer(request: &SbiRequest) -> SbiResponse {
    let to = request.http.get_header("3gpp-Sbi-Target-apiRoot");
    assert_eq!(to.map(String::as_str), Some("http://pcf-a.invalid:81"));
    let body = request.http.content.as_deref().unwrap_or_default();
    let path = format!("{}/7", request.header.uri);
    let created = |location: String| {
        SbiResponse::with_status(201)
            .with_body("{}", "application/json")
            .with_header("Location", location)
    };
    if body.contains("imsi-001010000041451") {
        // A relay that leaves the path of the PCF as it is.
        created(path).with_header("3gpp-Sbi-Target-apiRoot", "http://pcf-b.invalid:82")
    } else if body.contains("imsi-001010000041452") {
        created(format!("http://pcf-b.invalid:82{path}"))
    } else if body.contains("imsi-001010000041453") {
        // The PCF that the AMF named, by the name that it advertises.
        created(format!("http://192.0.2.1:81{path}"))
    } else {
        created(path)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_association_is_at_the_pcf_that_the_scp_chose_4145() {
    let (scp, at) = sbi_server_on_free_port(|r: SbiRequest| std::future::ready(answer(&r))).await;
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var(
        "NEXTGCORE_SBI_SCP",
        format!("http://127.0.0.1:{}", at.port()),
    );
    let pcf = Producer::At(NAMED.0.to_string(), NAMED.1);
    for (n, holder) in [
        (1, ("pcf-b.invalid", 82)),
        (2, ("pcf-b.invalid", 82)),
        (3, ("192.0.2.1", 81)),
        (4, NAMED),
    ] {
        let holder = (holder.0.to_string(), holder.1);
        let supi = format!("imsi-00101000004145{n}");
        let (id, _, am) = call_pcf_am_policy_create(&pcf, &json!({ "supi": supi }))
            .await
            .expect("an AM policy association");
        assert_eq!((id.as_str(), &am), ("7", &holder), "AM, case {n}");
        let ue = call_pcf_ue_policy_create(
            &pcf, &supi, "001", "01", "001", "01", "020040", None, "token",
        )
        .await
        .expect("a UE policy association");
        assert_eq!(ue, ("7".to_string(), holder), "UE, case {n}");
    }
    scp.stop().await.expect("stop");
}
