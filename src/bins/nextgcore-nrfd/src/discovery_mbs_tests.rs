//! `mbs-session-id-list` in a discovery request (#3629).

use super::*;
use serde_json::{json, Value};

async fn discover(query: &[(&str, &str)]) -> SbiResponse {
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    request.http.set_param("target-nf-type", "MB_SMF");
    request.http.set_param("requester-nf-type", "SMF");
    request.http.set_param("limit", "100");
    for (name, value) in query {
        request.http.set_param(*name, *value);
    }
    handle_nf_discover(&request).await
}

#[tokio::test]
async fn a_session_leads_to_its_mb_smf_3629() {
    let ids = [(); 2].map(|()| uuid::Uuid::new_v4().to_string());
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    for (id, first) in ids.iter().zip(["362900", "362980"]) {
        let last = format!("{}f", &first[..5]);
        let range = json!({ "mbsServiceIdStart": first, "mbsServiceIdEnd": last, "plmnId": plmn });
        let profile = json!({
            "nfInstanceId": id, "nfType": "MB_SMF", "nfStatus": "REGISTERED",
            "ipv4Addresses": ["192.0.2.1"], "mbSmfInfo": { "tmgiRangeList": { "1": range } },
        });
        let profile = NfProfile::from_json(&profile).expect("a profile");
        nf_manager().register(profile).expect("registered");
    }
    let mut answers = Vec::new();
    for service in ["362901", "362981", "362970"] {
        let session = json!([{ "tmgi": { "mbsServiceId": service, "plmnId": plmn } }]);
        answers.push(discover(&[("mbs-session-id-list", &session.to_string())]).await);
    }
    let mut refused = Vec::new();
    for query in [
        ("mbs-session-id-list", ""),
        ("mbs-session-id-list", "["),
        ("area-session-id", "1"),
    ] {
        refused.push(discover(&[query]).await);
    }
    for id in &ids {
        nf_manager().deregister(id).expect("deregistered");
    }

    let expected = [vec![&ids[0]], vec![&ids[1]], vec![]];
    for (answer, expected) in answers.iter().zip(expected) {
        assert_eq!(answer.status, 200);
        let body: Value = answer.json_body().expect("a SearchResult");
        // Query-MBS is the feature 16.
        assert_eq!(body["nrfSupportedFeatures"], "40000008020");
        let found = body["nfInstances"].as_array().expect("a list");
        let found: Vec<_> = found.iter().map(|nf| &nf["nfInstanceId"]).collect();
        assert_eq!(found, expected);
    }
    for answer in refused {
        assert_eq!(answer.status, 400);
        let problem: Value = answer.json_body().expect("ProblemDetails");
        assert_eq!(problem["cause"], "INVALID_QUERY_PARAM");
    }
}
