//! Bodies as in `TS29556_Neasdf_BaselineDNSPattern.yaml`.

use serde_json::json;

use super::super::Handling;
use super::*;
use crate::context::{
    easdf_context_final, easdf_context_init, easdf_self, lock_globals, ResolveOutcome,
};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};

const SMF: &str = "smfInstanceId=4947a69a-f61b-4bc1-b9da-47c9c5d14b64";

fn uri(of: &str) -> String {
    format!("{PATH}{SMF}/{of}")
}

fn ends_with(text: &str) -> Value {
    json!([{ "stringMatchingRule": { "stringMatchingConditions": [
        { "matchingOperator": "ENDS_WITH", "matchingString": text } ] } }])
}

fn pattern(suffix: &str, server: &str) -> Value {
    json!({
        "label": "internet",
        "baseDnsMdtList": {
            "q": { "mdtId": "q", "dnsQueryMdtList": {
                "1": { "mdtId": "1", "fqdnPatternList": ends_with(suffix) } } },
            "r": { "mdtId": "r", "dnsRspMdtList": { "1": { "mdtId": "1",
                "easIpv4AddrRanges": [{ "start": "10.60.0.0", "end": "10.60.0.255" }] } } },
        },
        "baseDnsAitList": { "a": { "aitId": "a",
            "ecsOption": { "sourcePrefixLength": 24, "ipAddr": { "ipv4Addr": "10.60.7.9" } },
            "dnsServerAddressList": [{ "ipv4Addr": server }] } },
    })
}

/// A context whose one rule has only references to the pattern at `uri`.
fn context(uri: &str) -> Value {
    let ait = json!({ "baseDnsPatternUri": uri, "aitId": "a" });
    json!({
        "ueIpv4Addr": "10.45.0.2", "dnn": "internet", "sNssai": { "sst": 1 },
        "dnsRules": { "x": { "dnsRuleId": "1", "precedence": 1,
            "baseDnsQueryMdtList": [{ "baseDnsMdtList": [{ "baseDnsPatternUri": uri, "mdtId": "q" }] }],
            "actionList": { "a": { "applyAction": "FORWARD", "fwdParas": {
                "ecsOptionInfo": { "baseDnsAitId": ait },
                "dnsServerAddressInfo": { "baseDnsAitId": ait } } } } } },
    })
}

async fn call(request: SbiRequest, body: &Value) -> SbiResponse {
    let request = request.with_json_body(body).expect("body");
    crate::easdf_sbi_request_handler(request).await
}

fn cause(response: &SbiResponse) -> String {
    let body = response.http.content.as_deref().unwrap_or("null");
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    body["cause"].as_str().unwrap_or_default().to_string()
}

fn fresh_easdf() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    easdf_context_final();
    easdf_context_init(16);
}

/// Where a query of the context goes, and its ECS option.
fn asked(id: &str, name: &str) -> (Option<ResolveOutcome>, Option<Value>) {
    let easdf = easdf_self();
    let c = easdf.read().expect("context");
    let handling: Handling = c.dns_handling(id, name).expect("rules");
    let subnet = handling.client_subnet().map(|s| s.instruction());
    (handling.outcome(), subnet)
}

fn to(server: &str) -> Option<ResolveOutcome> {
    Some(ResolveOutcome::ForwardToAny(vec![server.into()]))
}

/// The SMF chooses the URI. What it changes in the pattern applies at once to the DNS contexts
/// that refer to it (§5.2.3.5.1).
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_change_of_a_pattern_is_for_all_rules_that_refer_to_it_3331() {
    let _g = lock_globals();
    fresh_easdf();
    let mut body = pattern(".a", "192.0.2.1");
    body["supportedFeatures"] = json!("1");
    let created = call(SbiRequest::put(uri("dnai/1")), &body).await;
    assert_eq!(created.status, 201);
    assert_eq!(
        created.http.content.as_deref(),
        Some(r#"{"supportedFeatures":"0"}"#)
    );
    let location = created
        .http
        .get_header("Location")
        .cloned()
        .expect("Location");
    assert_eq!(location, uri("dnai/1"));

    // The reference is a URI: with the API root, and maybe with the `=` encoded.
    let absolute = format!("https://easdf.example.com:7777{location}");
    let mut ids = Vec::new();
    for uri in [absolute.clone(), absolute.replace('=', "%3D"), location] {
        let created = call(
            SbiRequest::post("/neasdf-dnscontext/v1/dns-contexts"),
            &context(&uri),
        )
        .await;
        assert_eq!(created.status, 201, "{uri}");
        let location = created.http.get_header("Location").expect("Location");
        ids.push(location.rsplit('/').next().unwrap().to_string());
        let subnet = json!({ "sourcePrefixLength": 24, "ipAddr": { "ipv4Addr": "10.60.7.0" } });
        let id = &ids[ids.len() - 1];
        assert_eq!(asked(id, "x.a"), (to("192.0.2.1"), Some(subnet)));
        assert_eq!(asked(id, "x.b"), (None, None));
    }
    // The three have the same UE address, so only the last one is left.
    let id = ids.pop().unwrap();

    let replaced = call(SbiRequest::put(uri("dnai/1")), &pattern(".b", "192.0.2.2")).await;
    assert_eq!(replaced.status, 204);
    assert_eq!(asked(&id, "x.b").0, to("192.0.2.2"));
    assert_eq!(asked(&id, "x.a"), (None, None));

    let patch = json!([
        { "op": "replace", "path": "/baseDnsAitList/a/dnsServerAddressList/0/ipv4Addr", "value": "192.0.2.3" },
        { "op": "remove", "path": "/baseDnsAitList/a/ecsOption" },
    ]);
    let patched = call(SbiRequest::patch(uri("dnai/1")), &patch).await;
    assert_eq!(patched.status, 204);
    assert_eq!(asked(&id, "x.b"), (to("192.0.2.3"), None));
    // One that cannot be applied, or ends in a body that cannot be read, changes nothing.
    for patch in [
        json!([{ "op": "remove", "path": "/none" }]),
        json!([{ "op": "remove", "path": "/baseDnsAitList/a/aitId" }]),
    ] {
        let refused = call(SbiRequest::patch(uri("dnai/1")), &patch).await;
        assert_eq!(refused.status, 400);
    }
    assert_eq!(asked(&id, "x.b"), (to("192.0.2.3"), None));

    let removed = call(SbiRequest::delete(uri("dnai/1")), &Value::Null).await;
    assert_eq!(removed.status, 204);
    assert_eq!(asked(&id, "x.b"), (None, None));
    let unknown = [
        call(SbiRequest::delete(uri("dnai/1")), &Value::Null).await,
        call(SbiRequest::patch(uri("dnai/1")), &patch).await,
    ];
    for response in unknown {
        assert_eq!(response.status, 404);
        assert_eq!(cause(&response), "BASELINE_DNS_PATTERN_NOT_FOUND");
    }
    easdf_context_final();
}

/// Table 6.1.7.3-1 has a cause for each thing that a rule can refer to and that is not there.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_reference_to_nothing_is_refused_3331() {
    let _g = lock_globals();
    fresh_easdf();
    let created = call(SbiRequest::put(uri("1")), &pattern(".a", "192.0.2.1")).await;
    assert_eq!(created.status, 201);
    let mut no_mdt = context(&uri("1"));
    let rule = &mut no_mdt["dnsRules"]["x"];
    rule["baseDnsQueryMdtList"][0]["baseDnsMdtList"][0]["mdtId"] = json!("none");
    let mut no_ait = context(&uri("1"));
    let paras = &mut no_ait["dnsRules"]["x"]["actionList"]["a"]["fwdParas"];
    paras["ecsOptionInfo"]["baseDnsAitId"]["aitId"] = json!("none");
    // A template for responses in a rule for queries, and one for another UE.
    let mut wrong_kind = context(&uri("1"));
    let rule = &mut wrong_kind["dnsRules"]["x"];
    rule["baseDnsQueryMdtList"][0]["baseDnsMdtList"][0]["mdtId"] = json!("r");
    for (body, expected) in [
        (context(&uri("2")), "BASELINE_DNS_PATTERN_UNKNOWN"),
        (
            context("http://easdf/other/1"),
            "BASELINE_DNS_PATTERN_UNKNOWN",
        ),
        (no_mdt, "BASELINE_DNS_MDT_UNKNOWN"),
        (no_ait, "BASELINE_DNS_AIT_UNKNOWN"),
        (wrong_kind, "OPTIONAL_IE_INCORRECT"),
    ] {
        let request = SbiRequest::post("/neasdf-dnscontext/v1/dns-contexts");
        let refused = call(request, &body).await;
        assert_eq!((refused.status, cause(&refused).as_str()), (400, expected));
    }
    easdf_context_final();
}

/// A baseline template for responses, by the addresses in the response.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_response_template_of_a_pattern_is_used_3331() {
    let _g = lock_globals();
    fresh_easdf();
    let created = call(SbiRequest::put(uri("1")), &pattern(".a", "192.0.2.1")).await;
    assert_eq!(created.status, 201);
    let body = json!({
        "ueIpv4Addr": "10.45.0.2", "dnn": "internet", "sNssai": { "sst": 1 },
        "dnsRules": { "x": { "dnsRuleId": "1", "precedence": 1,
            "baseDnsRspMdtList": [{ "baseDnsMdtList": [{ "baseDnsPatternUri": uri("1"), "mdtId": "r" }] }],
            "actionList": { "a": { "applyAction": "DISCARD" } } } },
    });
    let context = super::super::read_context(&body).expect("read");
    let mut handling = Handling::of(&context, "x.a").expect("rules");
    assert!(!handling.on_response(&["10.60.0.9".into()], None).await);
    assert!(handling.on_response(&["10.61.0.9".into()], None).await);
    easdf_context_final();
}

#[test]
fn a_body_that_is_not_served_as_sent_is_refused_3331() {
    let mdt = |mdt: Value| json!({ "baseDnsMdtList": { "m": mdt } });
    let query = json!({ "1": { "mdtId": "1", "fqdnPatternList": ends_with(".a") } });
    let mut same_id = pattern(".a", "192.0.2.1");
    same_id["baseDnsMdtList"]["r"]["mdtId"] = json!("q");
    for body in [
        mdt(json!({ "mdtId": "m" })),
        mdt(json!({ "mdtId": "m", "dnsQueryMdtList": {} })),
        mdt(json!({ "mdtId": "m", "dnsQueryMdtList": query, "dnsRspMdtList": query })),
        mdt(json!({ "dnsQueryMdtList": query })),
        // A pattern is for many UEs.
        mdt(json!({ "mdtId": "m", "dnsQueryMdtList": {
            "1": { "mdtId": "1", "sourceIpv4Addr": "10.45.0.2" } } })),
        json!({ "baseDnsAitList": { "a": { "aitId": "a", "dnsServerAddressList": [] } } }),
        same_id,
        json!([]),
    ] {
        let refused = Content::read(body.clone()).expect_err("refused");
        assert_eq!(refused.status, 400, "{body}");
    }
    assert!(Content::read(json!({})).is_ok(), "all members are optional");
}

/// An SMF gets no pattern under the instance ID of another one, and not the one of another.
#[test]
fn a_pattern_belongs_to_the_smf_that_created_it_3331() {
    let own = Some("4947a69a-f61b-4bc1-b9da-47c9c5d14b64");
    let other = Some("00000000-0000-4000-8000-000000000001");
    let path = format!("{SMF}/1");
    assert_eq!(check_smf_id(&path, own), Ok(()));
    assert_eq!(check_smf_id(&path.replace('=', "%3d"), own), Ok(()));
    assert_eq!(check_smf_id(&path, other).map_err(|r| r.status), Err(403));
    for set in ["setId=set1/1", "smfSetId=set1.smfset.5gc.mnc012.mcc345/1"] {
        assert_eq!(check_smf_id(set, own), Ok(()));
    }
    for bad in ["1/2", "smfInstanceId=/1", "nfId=1/2"] {
        assert_eq!(
            check_smf_id(bad, own).map_err(|r| r.status),
            Err(400),
            "{bad}"
        );
    }

    let patterns = BasePatterns::default();
    let put = |path: &str, owner: Option<&str>| {
        patterns.put(path, owner.map(Into::into), Content::default(), 1)
    };
    assert_eq!(put("setId=1/1", own), Put::Created);
    assert_eq!(put("setId%3D1/1/", own), Put::Replaced);
    assert_eq!(put("setId=1/1", other), Put::Taken);
    assert_eq!(put("setId=1/2", own), Put::Full);
}
