//! #3326, #3059: the DNS context of a session, and the reports of its EASDF.

use super::*;
use std::net::IpAddr;
use std::sync::Mutex;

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

/// The EASDF comes first and once, before the servers of `smf.dns`; a UE is told those it
/// can reach.
#[test]
fn the_easdf_comes_before_the_configured_servers_3059() {
    let [e, a, b] = [[10, 60, 0, 53], [192, 0, 2, 1], [192, 0, 2, 2]].map(IpAddr::from);
    let [e6, six]: [IpAddr; 2] = ["2001:db8:60::53", "2001:db8::53"].map(|a| a.parse().unwrap());
    let v4 = SessionAddress::from([10, 45, 0, 2]);
    let v6 = SessionAddress::of([0; 4], Some("2001:db8:7:1::".parse().unwrap()));
    let both = SessionAddress { v6: v6.v6, ..v4 };
    let none = SessionAddress::default();
    let easdf = SessionAddress::of([10, 60, 0, 53], Some("2001:db8:60::53".parse().unwrap()));
    for (ue, easdf, configured, told) in [
        (v4, easdf, vec![a, b], vec![e, a, b]),
        (v4, easdf, vec![a, e], vec![e, a]),
        (v4, easdf, vec![], vec![e]),
        (v4, none, vec![a, b, six], vec![a, b]),
        (v4, none, vec![], vec![]),
        (v6, easdf, vec![a, six, e6], vec![e6, six]),
        (both, easdf, vec![six, a], vec![e, e6, six, a]),
    ] {
        assert_eq!(dns_servers_for_ue(ue, easdf, &configured), told, "{ue:?}");
    }
    let prefix = v6.v6.unwrap();
    assert_eq!(
        router_of(prefix, easdf)
            .dns
            .first()
            .copied()
            .map(IpAddr::V6),
        Some(e6)
    );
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

/// EASDFs, and an NRF that knows them.
struct Easdfs {
    /// As the NRF lists them: the instance ID, the port and the priority.
    listed: Arc<Mutex<Vec<(&'static str, u16, u16)>>>,
    /// What the EASDFs answer to a delete.
    answer: Arc<Mutex<u16>>,
    /// Each request at an EASDF: its port and method.
    seen: Arc<Mutex<Vec<(u16, String)>>>,
    /// The instance ID that each discovery named.
    asked: Arc<Mutex<Vec<Option<String>>>>,
    servers: Vec<nextgcore_sbi::server::SbiServer>,
}

impl Easdfs {
    async fn new() -> Self {
        use nextgcore_sbi::test_support::sbi_server_on_free_port;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let mut easdfs = Easdfs {
            listed: Default::default(),
            answer: Arc::new(Mutex::new(204)),
            seen: Default::default(),
            asked: Default::default(),
            servers: Vec::new(),
        };
        let (listed, asked) = (easdfs.listed.clone(), easdfs.asked.clone());
        // It leaves the choice of the instance to the consumer.
        let (nrf, at) = sbi_server_on_free_port(move |req: SbiRequest| {
            let id = req.http.params.get("target-nf-instance-id").cloned();
            asked.lock().unwrap().push(id);
            let profile = |(id, port, priority): &(&str, u16, u16)| {
                serde_json::json!({
                    "nfInstanceId": id, "nfType": "EASDF", "nfStatus": "REGISTERED",
                    "priority": priority,
                    "nfServices": [{ "serviceName": "neasdf-dnscontext",
                        "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }] }],
                })
            };
            let found: Vec<_> = listed.lock().unwrap().iter().map(profile).collect();
            async move {
                SbiResponse::with_status(200)
                    .with_json_body(&serde_json::json!({ "nfInstances": found }))
                    .unwrap()
            }
        })
        .await;
        easdfs.servers.push(nrf);
        easdf::set_for_test(Some(easdf::EasdfConfig {
            nrf_uri: format!("http://127.0.0.1:{}", at.port()),
            edge_fqdn_patterns: vec!["*.edge.example.com".into()],
        }));
        easdfs
    }

    /// Start one more EASDF; its port.
    async fn start(&mut self) -> u16 {
        let port = Arc::new(Mutex::new(0));
        let (own, seen, answer) = (port.clone(), self.seen.clone(), self.answer.clone());
        let handler = move |req: SbiRequest| {
            let port = *own.lock().unwrap();
            let made = req.header.method == "POST";
            seen.lock().unwrap().push((port, req.header.method));
            let status = if made { 201 } else { *answer.lock().unwrap() };
            async move {
                SbiResponse::with_status(status).with_header(
                    "Location",
                    format!("/neasdf-dnscontext/v1/dns-contexts/of-{port}"),
                )
            }
        };
        let (server, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(handler).await;
        *port.lock().unwrap() = at.port();
        self.servers.push(server);
        at.port()
    }

    fn list(&self, listed: &[(&'static str, u16, u16)]) {
        *self.listed.lock().unwrap() = listed.to_vec();
    }

    /// The EASDFs that were asked for a delete, since the last time.
    fn deletes(&self) -> Vec<u16> {
        let seen = std::mem::take(&mut *self.seen.lock().unwrap());
        let deletes = seen.into_iter().filter(|(_, method)| method == "DELETE");
        deletes.map(|(port, _)| port).collect()
    }

    async fn stop(self) {
        for server in self.servers {
            server.stop().await.ok();
        }
    }
}

/// The reference of the session that a create made.
async fn made(supi: &str, psi: u8) -> String {
    let answer = handle_sm_context_create(&create(supi, psi, "INITIAL_REQUEST")).await;
    assert_eq!(answer.status, 201);
    created_sm_context_ref(&answer).expect("a reference")
}

/// #3050: the delete goes to the EASDF that has the DNS context, whatever the NRF lists first by
/// then; also after a restart of the SMF, and with the leg off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_delete_goes_to_the_easdf_of_the_context_3050() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let mut easdfs = Easdfs::new().await;
    let (a, b) = (easdfs.start().await, easdfs.start().await);
    let supi = "imsi-001010000030500";
    for (psi, restarted, on) in [(5, false, true), (6, true, true), (7, true, false)] {
        easdfs.list(&[("easdf-b", b, 2), ("easdf-a", a, 1)]);
        let reference = made(supi, psi).await;
        easdfs.list(&[("easdf-b", b, 1), ("easdf-a", a, 2)]);
        if restarted {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let mut bindings = ctx.policy_bindings.write().unwrap();
            let held = bindings.get_mut(&reference).unwrap();
            let saved = serde_json::to_string(held).unwrap();
            *held = serde_json::from_str(&saved).unwrap();
        }
        let config = easdf::config_for_test();
        if !on {
            easdf::set_for_test(None);
        }
        assert_eq!(
            handle_sm_context_release(&reference, None).await.status,
            204
        );
        side_effects_settled().await;
        assert_eq!(easdfs.deletes(), [a], "PSI {psi}");
        easdf::set_for_test(config);
    }
    easdfs.stop().await;
}

/// #3050: a delete that the EASDF does not take is tried again, where the NRF says that the EASDF
/// is by then. One that a repetition does not change is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_delete_is_tried_again_3050() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    reconcile::clear_for_test();
    let mut easdfs = Easdfs::new().await;
    let (a, b, moved) = (
        easdfs.start().await,
        easdfs.start().await,
        easdfs.start().await,
    );
    let supi = "imsi-001010000030501";
    let parked = || reconcile::pending_count("dns_context_delete");
    for (psi, answer, kept) in [(5, 404, 0), (6, 403, 0), (7, 429, 1), (8, 503, 1)] {
        reconcile::clear_for_test();
        *easdfs.answer.lock().unwrap() = answer;
        easdfs.list(&[("easdf-b", b, 2), ("easdf-a", a, 1)]);
        let reference = made(supi, psi).await;
        assert_eq!(
            handle_sm_context_release(&reference, None).await.status,
            204
        );
        side_effects_settled().await;
        assert_eq!((easdfs.deletes(), parked()), (vec![a], kept), "{answer}");
    }

    // Of the one that is left: it fails again, and the EASDF is somewhere else then.
    let reconciled = |result| reconcile::RECONCILED.get(&["dns_context_delete", result]);
    assert_eq!(reconcile::reconcile_once().await, 0);
    assert_eq!((easdfs.deletes(), parked()), (vec![a], 1));
    let saved = serde_json::to_string(&reconcile::snapshot()).unwrap();
    reconcile::clear_for_test();
    reconcile::restore(serde_json::from_str(&saved).unwrap());
    easdfs.list(&[("easdf-b", b, 1), ("EASDF-A", moved, 2)]);
    easdfs.asked.lock().unwrap().clear();
    *easdfs.answer.lock().unwrap() = 204;
    let before = reconciled("delivered");
    assert_eq!(reconcile::reconcile_once().await, 1);
    assert_eq!((easdfs.deletes(), parked()), (vec![moved], 0));
    assert_eq!(reconciled("delivered"), before + 1);
    assert_eq!(*easdfs.asked.lock().unwrap(), [Some("easdf-a".to_string())]);

    // An NRF that no longer knows it: where it was.
    reconcile::restore(serde_json::from_str(&saved).unwrap());
    easdfs.list(&[("easdf-b", b, 1)]);
    assert_eq!(reconcile::reconcile_once().await, 1);
    assert_eq!(easdfs.deletes(), [a]);
    easdfs.stop().await;
}

/// #3050: a session of a state file that names no EASDF: the first one of a discovery, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_of_an_earlier_release_has_no_easdf_3050() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    smf_context_init(64, 256, 512);
    reconcile::clear_for_test();
    let mut easdfs = Easdfs::new().await;
    let a = easdfs.start().await;
    easdfs.list(&[("easdf-a", a, 1)]);
    let ends = |status| {
        *easdfs.answer.lock().unwrap() = status;
        async {
            seed_binding("305002", 5);
            if let Ok(ctx) = smf_self().read() {
                let mut bindings = ctx.policy_bindings.write().unwrap();
                let held = bindings.get_mut("305002").unwrap();
                let mut saved = serde_json::to_value(&*held).unwrap();
                saved["easdf_dns_context_id"] = "ctx-1".into();
                let named = saved.as_object_mut().unwrap().remove("easdf");
                assert!(named.is_some(), "the member of the state file");
                *held = serde_json::from_value(saved).unwrap();
            }
            handle_sm_context_release("305002", None).await;
            side_effects_settled().await;
            reconcile::pending_count("dns_context_delete")
        }
    };
    assert_eq!((ends(204).await, easdfs.deletes()), (0, vec![a]));
    assert_eq!((ends(503).await, easdfs.deletes()), (1, vec![a]));
    // With the leg off by then nobody can be asked.
    easdf::set_for_test(None);
    assert_eq!(reconcile::reconcile_once().await, 1);
    assert_eq!(reconcile::pending_count("dns_context_delete"), 0);
    assert_eq!((ends(204).await, easdfs.deletes()), (0, vec![]));
    easdfs.stop().await;
}

/// #3050: an EASDF that does not answer holds a release up for a limited time.
#[tokio::test]
async fn a_silent_easdf_does_not_hold_a_release_up_3050() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let easdf = easdf::Easdf {
        host: "127.0.0.1".into(),
        port: silent.local_addr().unwrap().port(),
        nf_instance_id: None,
    };
    let deleting = easdf::delete_dns_context(Some(&easdf), "ctx-1", false);
    let limit = UDM_RELEASE_TIMEOUT + std::time::Duration::from_secs(1);
    let done = tokio::time::timeout(limit, deleting).await;
    assert!(matches!(done, Ok(easdf::Deletion::Failed(_))), "{done:?}");
}
