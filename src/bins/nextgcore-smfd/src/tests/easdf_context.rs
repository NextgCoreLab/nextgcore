//! #3326, #3059: the DNS context of a session, and the reports of its EASDF.

use super::*;
use std::net::Ipv4Addr;

const TYPE: &str = "application/json";

/// The DNS server IPv4 addresses (container 000DH) of an accept.
fn dns_servers(answer: &SbiResponse) -> Vec<String> {
    let accept = answer.http.parts[0].data.to_vec();
    let is_epco = |w: &[u8]| w[0] == 0x7B && w[3] == 0x80 && w[4..7] == [0x00, 0x0D, 4];
    let Some(at) = accept.windows(7).position(is_epco) else {
        return Vec::new();
    };
    let length = usize::from(u16::from_be_bytes([accept[at + 1], accept[at + 2]]));
    accept[at + 4..at + 3 + length]
        .chunks(7)
        .map(|c| format!("{}.{}.{}.{}", c[3], c[4], c[5], c[6]))
        .collect()
}

fn create(supi: &str, psi: u8, kind: &str) -> SbiRequest {
    let establish = gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST;
    let mut request = create_request(supi, psi, &n1(psi, 1, establish, &[0x91, 0x00]));
    let mut body: serde_json::Value =
        serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
    body["requestType"] = serde_json::json!(kind);
    request.http.content = Some(body.to_string());
    request
}

/// The UE is told to ask the EASDF that has the DNS context of its session, also when it
/// takes the session over later. Without a context the accept names no other server than
/// those of `smf.dns`, of which there are none here.
#[tokio::test]
async fn the_accept_names_the_easdf_of_the_session_3059() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    let (nrf, easdf_srv, _seen) = easdf::tests::spawn_nrf_and_easdf().await;
    smf_context_init(64, 256, 512);
    let supi = "imsi-001010000030590";

    let made = handle_sm_context_create(&create(supi, 5, "INITIAL_REQUEST")).await;
    assert_eq!(made.status, 201);
    assert_eq!(dns_servers(&made), [easdf::tests::EASDF_ADDRESS]);
    let again = handle_sm_context_create(&create(supi, 5, "EXISTING_PDU_SESSION")).await;
    assert_eq!(again.status, 201);
    assert_eq!(dns_servers(&again), [easdf::tests::EASDF_ADDRESS]);

    easdf::set_for_test(None);
    let without = handle_sm_context_create(&create(supi, 6, "INITIAL_REQUEST")).await;
    assert_eq!(without.status, 201);
    assert!(dns_servers(&without).is_empty());
    easdf_srv.stop().await.expect("stop");
    nrf.stop().await.expect("stop");
}

/// The EASDF comes first and once, before the servers of `smf.dns`.
#[test]
fn the_easdf_comes_before_the_configured_servers_3059() {
    let [easdf, a, b] = [[10, 60, 0, 53], [192, 0, 2, 1], [192, 0, 2, 2]].map(Ipv4Addr::from);
    assert_eq!(dns_servers_for_ue(Some(easdf), &[a, b]), [easdf, a, b]);
    assert_eq!(dns_servers_for_ue(Some(easdf), &[a, easdf]), [easdf, a]);
    assert_eq!(dns_servers_for_ue(Some(easdf), &[]), [easdf]);
    assert_eq!(dns_servers_for_ue(None, &[a, b]), [a, b]);
    assert!(dns_servers_for_ue(None, &[]).is_empty());
}

/// A `DnsContextNotification` names no DNS context: its URI alone says whose it is.
#[tokio::test]
async fn a_standard_report_is_recorded_for_the_session_of_its_uri_3326() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let (a, b, without) = ("332601", "332602", "332603");
    for (reference, psi) in [(a, 5), (b, 6), (without, 7)] {
        seed_binding(reference, psi);
    }
    if let Ok(ctx) = smf_self().read() {
        let mut bindings = ctx.policy_bindings.write().unwrap();
        for r in [a, b] {
            bindings.get_mut(r).unwrap().easdf_dns_context_id = Some(format!("ctx-{r}"));
        }
    }
    let at = "2026-01-01T00:00:00Z";
    let event = |report: serde_json::Value| serde_json::json!({ "eventreportList": [report] });
    let response = |address: &str| {
        event(
            serde_json::json!({ "timestamp": at, "dnsRuleId": 1, "dnsRspReport": {
            "fqdn": "vr.edge.example.com", "easIpv4Addresses": [address] } }),
        )
    };
    let post = |path: String, body: serde_json::Value| async move {
        let request = SbiRequest::post(path).with_body(body.to_string(), TYPE);
        let answer = smf_sbi_request_handler(request).await;
        let problem = answer.http.content.as_deref().unwrap_or("{}");
        let problem: serde_json::Value = serde_json::from_str(problem).unwrap();
        let cause = problem["cause"].as_str().unwrap_or_default().to_string();
        (answer.status, cause)
    };
    let recorded = |r: &str| lookup_policy_binding(r).unwrap().easdf_reported_eas;
    let taken = (204, String::new());
    let unknown = (404, "DNS_CONTEXT_NOT_FOUND".to_string());

    assert_eq!(
        post(easdf_report_path(a), response("10.80.0.8")).await,
        taken
    );
    assert_eq!(recorded(a), ["10.80.0.8"]);
    assert!(recorded(b).is_empty());
    let query = serde_json::json!({ "timestamp": at, "dnsQueryReport": { "fqdn": "x.a" } });
    let nothing = serde_json::json!({ "timestamp": at, "dnsRspReport": { "fqdn": "x.a" } });
    for no_address in [query, nothing] {
        assert_eq!(post(easdf_report_path(a), event(no_address)).await, taken);
        assert_eq!(recorded(a), ["10.80.0.8"], "still the last one known");
    }
    assert_eq!(
        post(easdf_report_path(a), response("10.80.0.9")).await,
        taken
    );
    assert_eq!(recorded(a), ["10.80.0.9"]);

    // The EASDF removes a DNS context whose session is not there.
    let forged = format!("/nsmf-callback/v1/{a}/easdf-dns-report/eas-{b}");
    let gone = easdf_report_path("332609");
    for path in [forged, gone, easdf_report_path(without)] {
        assert_eq!(post(path, response("10.80.0.1")).await, unknown);
    }
    // The URI of before #1518 is for contexts that a report names.
    let tokenless = "/nsmf-pdusession/v1/easdf-dns-reports".to_string();
    assert_eq!(post(tokenless, response("10.80.0.1")).await, taken);
    let (missing, _) = post(easdf_report_path(a), serde_json::json!({})).await;
    let (wrong, _) = post(easdf_report_path(a), response("10.80.0")).await;
    assert_eq!((missing, wrong), (400, 400));
    assert_eq!(recorded(a), ["10.80.0.9"]);
    assert!(recorded(b).is_empty() && recorded(without).is_empty());
}
