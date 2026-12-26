//! #2931: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the NWDAF of a query. The AMF
//! chooses the UCMF, which has the dictionary, and the MB-SMF, which has the session, and its
//! requests go through the SCP to that one. The setting is read once in a process, so this is the
//! only test here.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_amfd::context::{amf_mcast, PlmnId};
use nextgcore_amfd::mbs_broadcast::RanNode;
use nextgcore_amfd::mbs_distribution::{DistributionRequest, Procedure};
use nextgcore_amfd::ngap_mcast::Tmgi;
use nextgcore_amfd::{nwdaf_mobility, racs};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

fn profile(id: &str, nf_type: &str, service: &str) -> Value {
    json!({
        "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
        "fqdn": format!("{id}.invalid"),
        "nfServices": [{
            "serviceInstanceId": "1", "serviceName": service, "scheme": "http",
            "nfServiceStatus": "REGISTERED", "fqdn": format!("{id}.invalid"),
            "ipEndPoints": [{ "port": 80 }],
        }],
    })
}

/// The NRF and the SCP with the producers behind it.
fn answer(request: &SbiRequest) -> SbiResponse {
    let ok = |body: Value| SbiResponse::ok().with_json_body(&body).unwrap();
    let to = request.http.get_header("3gpp-Sbi-Target-apiRoot");
    match request.header.uri.split('?').next().unwrap() {
        "/nnrf-disc/v1/nf-instances" => {
            let wanted = request.http.get_param("target-nf-type").unwrap().as_str();
            let of = |ids: [&str; 2], service: &str| ids.map(|id| profile(id, wanted, service));
            let found = match wanted {
                "UCMF" => of(["ucmf-a", "ucmf-b"], "nucmf-uecapabilitymanagement"),
                "MB_SMF" => of(["mbsmf-a", "mbsmf-b"], "nmbsmf-mbssession"),
                other => panic!("the AMF looks for a {other}"),
            };
            ok(json!({ "validityPeriod": 3600, "nfInstances": found }))
        }
        "/nnwdaf-analyticsinfo/v1/analytics" => SbiResponse::with_status(204),
        // One of them has the session. Its answer needs no container for a release.
        "/nmbsmf-mbssession/v1/mbs-sessions/contexts/update"
            if to.is_some_and(|to| to.contains("mbsmf-b")) =>
        {
            ok(json!({}))
        }
        _ => SbiResponse::with_status(404).with_header("Server", "UCMF-or-MB-SMF"),
    }
}

async fn requests() {
    let seen: Arc<Mutex<Vec<SbiRequest>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let (_peer, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            let answer = answer(&request);
            sink.lock().unwrap().push(request);
            async move { answer }
        })
        .await;
    let uri = format!("http://{addr}");
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var("NEXTGCORE_SBI_SCP", &uri);
    std::env::set_var("NEXTGCORE_SBI_SCP_DISCOVERY", "scp");
    let ctx = nextgcore_sbi::context::global_context();
    ctx.set_nrf_uri(uri).await;
    // The method, the path, and whom the SCP is asked for or told.
    let got = || {
        let mut got = Vec::new();
        for r in std::mem::take(&mut *seen.lock().unwrap()) {
            let path = r.header.uri.split('?').next().unwrap();
            if path.starts_with("/nnrf-disc/") {
                continue;
            }
            let header = |name: &str| r.http.get_header(name).cloned();
            let to = header("3gpp-Sbi-Target-apiRoot");
            let wanted = header("3gpp-Sbi-Discovery-target-nf-type");
            assert!(to.is_none() || wanted.is_none(), "{path}");
            let to = to.or(wanted).unwrap_or_default();
            got.push(format!("{} {path} {to}", r.header.method));
        }
        got
    };

    let predicted = nwdaf_mobility::query_prediction("imsi-001010000002931").await;
    assert_eq!(predicted, Ok(None));
    assert_eq!(got(), ["GET /nnwdaf-analyticsinfo/v1/analytics NWDAF"]);

    let manufacturer_assigned = [0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32];
    let resolve = "GET /nucmf-uecm/v1/dic-entries http://ucmf-a.invalid:80";
    for _ in 0..8 {
        let known = racs::ucmf_resolve(&manufacturer_assigned).await;
        assert_eq!(known, Ok(None));
        assert_eq!(got(), [resolve], "always the same UCMF");
    }

    let mcast = amf_mcast();
    let plmn = PlmnId::new("001", "01");
    let request = DistributionRequest {
        procedure: Procedure::Release,
        tmgi: Tmgi::new(1, [0x00, 0xF1, 0x10]),
        area_session_id: None,
        transfer: vec![0],
    };
    let node = RanNode {
        plmn,
        gnb_id: 1,
        gnb_id_len: 24,
    };
    let update = "POST /nmbsmf-mbssession/v1/mbs-sessions/contexts/update";
    let has_it = format!("{update} http://mbsmf-b.invalid:80");
    let has_not = format!("{update} http://mbsmf-a.invalid:80");
    mcast.distribution_request(1, node, request);
    while mcast.distribution.take_answers().is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let asked = got();
    assert_eq!(asked.last(), Some(&has_it), "{asked:?}");
    assert!(asked[..asked.len() - 1].iter().all(|r| *r == has_not));
}

#[tokio::test]
async fn the_scp_finds_the_nwdaf_and_is_told_the_ucmf_and_the_mb_smf_2931() {
    let test = tokio::time::timeout(Duration::from_secs(60), Box::pin(requests()));
    test.await.expect("no hang");
}
