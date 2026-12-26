//! `tai` (#3514) and `access-type` (#2931) in a discovery request.

use super::*;
use serde_json::{json, Value};

/// The answer to a discovery of SMFs with `query`.
async fn discover(query: &[(&str, &str)]) -> SbiResponse {
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    request.http.set_param("target-nf-type", "SMF");
    request.http.set_param("requester-nf-type", "AMF");
    for (name, value) in query {
        request.http.set_param(*name, *value);
    }
    handle_nf_discover(&request).await
}

/// Which of `ids` the answer has.
fn found(answer: &SbiResponse, ids: &[String; 3]) -> [bool; 3] {
    assert_eq!(answer.status, 200);
    let body: Value = answer.json_body().expect("a SearchResult");
    let instances = body["nfInstances"].as_array().expect("a list");
    ids.each_ref()
        .map(|id| instances.iter().any(|nf| nf["nfInstanceId"] == **id))
}

#[tokio::test]
async fn a_discovery_with_a_tai_finds_the_smf_of_that_area_3514() {
    let ids = [(); 3].map(|()| uuid::Uuid::new_v4().to_string());
    let areas = [
        json!({"taiList": [{"plmnId": {"mcc": "001", "mnc": "01"}, "tac": "000001"}]}),
        json!({"taiRangeList": [{"plmnId": {"mcc": "001", "mnc": "01"},
                                 "tacRangeList": [{"pattern": "^00000[2-9]$"}]}]}),
        json!({}),
    ];
    for (id, mut info) in ids.iter().zip(areas) {
        info["sNssaiSmfInfoList"] = json!([
            {"sNssai": {"sst": 1}, "dnnSmfInfoList": [{"dnn": "area-3514"}]}
        ]);
        let profile = json!({
            "nfInstanceId": id, "nfType": "SMF", "nfStatus": "REGISTERED",
            "ipv4Addresses": ["192.0.2.1"], "smfInfo": info,
        });
        let profile = NfProfile::from_json(&profile).expect("a profile");
        nf_manager().register(profile).expect("registered");
    }
    let mut answers = Vec::new();
    for tac in ["000001", "000005", "00000a"] {
        let tai = format!(r#"{{"plmnId":{{"mcc":"001","mnc":"01"}},"tac":"{tac}"}}"#);
        answers.push(discover(&[("tai", &tai), ("dnn", "area-3514"), ("limit", "100")]).await);
    }
    let mut refused = Vec::new();
    for tai in ["000001", "{}", r#"{"tac":"000001"}"#, "[", "null"] {
        refused.push((tai, discover(&[("tai", tai)]).await));
    }
    for id in &ids {
        nf_manager().deregister(id).expect("deregistered");
    }

    assert_eq!(found(&answers[0], &ids), [true, false, true]);
    assert_eq!(found(&answers[1], &ids), [false, true, true]);
    assert_eq!(found(&answers[2], &ids), [false, false, true]);
    for (tai, answer) in refused {
        assert_eq!(answer.status, 400, "{tai}");
        let problem: Value = answer.json_body().expect("ProblemDetails");
        assert_eq!(problem["cause"], "INVALID_QUERY_PARAM");
    }
}

#[tokio::test]
async fn a_discovery_with_an_access_type_finds_the_smf_that_supports_it_2931() {
    let ids = [(); 3].map(|()| uuid::Uuid::new_v4().to_string());
    let supported = [
        json!({"accessType": ["3GPP_ACCESS"]}),
        json!({"accessType": ["NON_3GPP_ACCESS"]}),
        json!({}),
    ];
    for (id, mut info) in ids.iter().zip(supported) {
        info["sNssaiSmfInfoList"] = json!([
            {"sNssai": {"sst": 1}, "dnnSmfInfoList": [{"dnn": "access-2931"}]}
        ]);
        let profile = json!({
            "nfInstanceId": id, "nfType": "SMF", "nfStatus": "REGISTERED",
            "ipv4Addresses": ["192.0.2.1"], "smfInfo": info,
        });
        let profile = NfProfile::from_json(&profile).expect("a profile");
        nf_manager().register(profile).expect("registered");
    }
    let mut answers = Vec::new();
    let all: &[(&str, &str)] = &[("dnn", "access-2931"), ("limit", "100")];
    for access in [Some("3GPP_ACCESS"), Some("NON_3GPP_ACCESS"), None] {
        let mut query = all.to_vec();
        query.extend(access.map(|access| ("access-type", access)));
        answers.push(discover(&query).await);
    }
    let mut refused = Vec::new();
    for access in ["3gpp_access", "NR", r#"["3GPP_ACCESS"]"#] {
        refused.push((access, discover(&[("access-type", access)]).await));
    }
    for id in &ids {
        nf_manager().deregister(id).expect("deregistered");
    }

    let found: Vec<_> = answers.iter().map(|a| found(a, &ids)).collect();
    assert_eq!(
        found,
        [[true, false, true], [false, true, true], [true, true, true]]
    );
    for (access, answer) in refused {
        assert_eq!(answer.status, 400, "{access}");
        let problem: Value = answer.json_body().expect("ProblemDetails");
        assert_eq!(problem["cause"], "INVALID_QUERY_PARAM");
    }
}
