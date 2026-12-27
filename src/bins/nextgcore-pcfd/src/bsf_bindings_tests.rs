use super::*;
use std::sync::atomic::AtomicU16;
use std::sync::Arc;

/// pcfd#1: TS 29.521 PcfBinding body builder emits the mandatory dnn + snssai
/// members and optional supi/ipv4Addr when present.
#[test]
fn pcf_binding_body_has_mandatory_dnn_and_snssai() {
    let b = build_pcf_binding_body(
        None,
        "imsi-001010000000088",
        "internet",
        1,
        Some(0x010203),
        &UeAddresses::from_ipv4("10.45.0.88"),
    );
    assert_eq!(b["dnn"], "internet");
    assert_eq!(b["snssai"]["sst"], 1);
    assert_eq!(b["snssai"]["sd"], "010203");
    assert_eq!(b["supi"], "imsi-001010000000088");
    assert_eq!(b["ipv4Addr"], "10.45.0.88");

    // Without SD and without IPv4
    let b2 = build_pcf_binding_body(None, "imsi-1", "ims", 2, None, &UeAddresses::default());
    assert!(b2["snssai"].get("sd").is_none());
    assert!(b2.get("ipv4Addr").is_none());
}

/// WSB-1: with the PCF self identity available, the PcfBinding carries
/// the mandatory PCF address information — a non-empty pcfIpEndPoints
/// array shaped per TS 29.510 IpEndPoint (ipv4Address/transport/port)
/// — plus pcfId as a UUID; pcfFqdn is emitted ONLY when configured
/// (TS 29.521 §5.3.2, TS29521_Nbsf_Management.yaml PcfBinding).
#[test]
fn pcf_binding_body_carries_pcf_address_info() {
    let info = PcfSelfInfo {
        sbi_addr: "10.45.0.10".to_string(),
        sbi_port: 7777,
        fqdn: None,
        nf_instance_id: "5f4dc3a2-1c8f-4e0b-9d5a-0e2b7f6a1c33".to_string(),
    };
    let b = build_pcf_binding_body(
        Some(&info),
        "imsi-001010000000088",
        "internet",
        1,
        Some(0x010203),
        &UeAddresses::from_ipv4("10.45.0.88"),
    );
    // Existing members unchanged
    assert_eq!(b["dnn"], "internet");
    assert_eq!(b["snssai"]["sst"], 1);
    assert_eq!(b["ipv4Addr"], "10.45.0.88");
    // pcfIpEndPoints: non-empty, TS 29.510 IpEndPoint field names
    let eps = b["pcfIpEndPoints"]
        .as_array()
        .expect("pcfIpEndPoints array");
    assert!(!eps.is_empty());
    assert_eq!(eps[0]["ipv4Address"], "10.45.0.10");
    assert_eq!(eps[0]["port"], 7777);
    assert_eq!(eps[0]["transport"], "TCP");
    // pcfId is a UUID
    let pcf_id = b["pcfId"].as_str().expect("pcfId string");
    assert!(uuid::Uuid::parse_str(pcf_id).is_ok(), "pcfId not a UUID");
    // No FQDN configured -> pcfFqdn must NOT be invented
    assert!(b.get("pcfFqdn").is_none());

    // With a configured FQDN it is emitted alongside the endpoints.
    let info_fqdn = PcfSelfInfo {
        fqdn: Some("pcf.5gc.mnc001.mcc001.3gppnetwork.org".to_string()),
        ..info
    };
    let bf = build_pcf_binding_body(
        Some(&info_fqdn),
        "imsi-001010000000088",
        "internet",
        1,
        None,
        &UeAddresses::default(),
    );
    assert_eq!(bf["pcfFqdn"], "pcf.5gc.mnc001.mcc001.3gppnetwork.org");
    assert!(bf["pcfIpEndPoints"]
        .as_array()
        .is_some_and(|a| !a.is_empty()));

    // Without self info (pre-WSB-1 legacy shape): no PCF address members —
    // this is exactly the body our bsfd 400-rejects (negative-control
    // shape pinned strict-peer in tests/strict_peer_bsfd.rs).
    let legacy = build_pcf_binding_body(
        None,
        "imsi-001010000000088",
        "internet",
        1,
        None,
        &UeAddresses::default(),
    );
    assert!(legacy.get("pcfIpEndPoints").is_none());
    assert!(legacy.get("pcfFqdn").is_none());
    assert!(legacy.get("pcfId").is_none());
}

/// An address the session no longer has is removed at the BSF; `ipDomain` goes with the
/// IPv4 address (TS 29.521 Table 5.6.2.3-1 NOTE 1).
#[test]
fn the_patch_says_all_the_session_has_2869() {
    let info = PcfSelfInfo {
        sbi_addr: "10.45.0.10".to_string(),
        sbi_port: 7777,
        fqdn: None,
        nf_instance_id: "5f4dc3a2-1c8f-4e0b-9d5a-0e2b7f6a1c33".to_string(),
    };
    let mut sess = PcfSess::new(1, 1, 5);
    sess.set_ipv4addr("10.45.0.7");
    sess.set_ipv6prefix("2001:db8:7::/64");
    sess.ip_domain = Some("east".to_string());
    let both = build_pcf_binding_patch(&info, &UeAddresses::of(&sess));
    assert_eq!(both["ipv4Addr"], "10.45.0.7");
    assert_eq!(both["ipDomain"], "east");
    assert_eq!(both["ipv6Prefix"], "2001:db8:7::/64");
    assert_eq!(both["pcfIpEndPoints"][0]["ipv4Address"], "10.45.0.10");

    sess.clear_ipv4addr();
    let one = build_pcf_binding_patch(&info, &UeAddresses::of(&sess));
    let one = one.as_object().unwrap();
    for removed in ["ipv4Addr", "ipDomain", "macAddr48"] {
        assert_eq!(
            one.get(removed),
            Some(&serde_json::Value::Null),
            "{removed}"
        );
    }
    assert_eq!(one["ipv6Prefix"], "2001:db8:7::/64");
}

/// #3563: the BSF finds the UE of an address behind it by the framed routes of the binding. A
/// PcfBindingPatch has no attribute for them (TS 29.521 Table 5.6.2.3-1).
#[test]
fn the_registration_has_the_framed_routes_3563() {
    let info = PcfSelfInfo {
        sbi_addr: "10.45.0.10".to_string(),
        sbi_port: 7777,
        fqdn: None,
        nf_instance_id: "pcf-3563".to_string(),
    };
    let mut sess = PcfSess::new(1, 1, 5);
    sess.framed_routes.ipv4 = vec!["192.168.1.0/24".to_string()];
    let binding = |sess: &PcfSess| {
        let ue = UeAddresses::of(sess);
        build_pcf_binding_body(Some(&info), "imsi-1", "internet", 1, None, &ue)
    };
    let without_an_address = binding(&sess);
    assert!(without_an_address.get("ipv4FrameRouteList").is_none());
    sess.set_ipv4addr("10.45.0.7");
    let b = binding(&sess);
    assert_eq!(
        b["ipv4FrameRouteList"],
        serde_json::json!(["192.168.1.0/24"])
    );
    assert!(b.get("ipv6FrameRouteList").is_none(), "1..N");
    sess.framed_routes.ipv6 = vec!["2001:db8:a::/48".to_string()];
    let b = binding(&sess);
    assert_eq!(
        b["ipv6FrameRouteList"],
        serde_json::json!(["2001:db8:a::/48"])
    );
    let patch = build_pcf_binding_patch(&info, &UeAddresses::of(&sess));
    for list in ["ipv4FrameRouteList", "ipv6FrameRouteList"] {
        assert!(patch.get(list).is_none(), "{list}");
    }
}

#[test]
fn the_mac_addresses_of_a_session_are_bounded_and_checked_2869() {
    let mut sess = PcfSess::new(1, 1, 5);
    for bad in [
        "",
        "0a1b2c3d4e5f",
        "0a-1b-2c-3d-4e",
        "0a-1b-2c-3d-4e-zz",
        "0a-1b-2c-3d-4e-5\u{e9}",
    ] {
        sess.ue_mac_changed(Some(bad), None);
    }
    assert!(sess.ue_macs.is_empty());
    for n in 0..100 {
        let mac = format!("0A-00-00-00-00-{n:02x}");
        sess.ue_mac_changed(Some(&mac), None);
        sess.ue_mac_changed(Some(&mac), None);
    }
    assert_eq!(sess.ue_macs.len(), crate::context::MAX_UE_MACS);
    assert_eq!(
        UeAddresses::of(&sess).mac.as_deref(),
        Some("0a-00-00-00-00-00")
    );
    sess.ue_mac_changed(None, Some("0a:00:00:00:00:00"));
    assert_eq!(
        UeAddresses::of(&sess).mac.as_deref(),
        Some("0a-00-00-00-00-01")
    );
    // Either IP address information or the MAC address (TS 29.521 §4.2.2.2).
    sess.set_ipv4addr("10.45.0.7");
    assert_eq!(UeAddresses::of(&sess), UeAddresses::from_ipv4("10.45.0.7"));
}

/// #1322 (#1321 review): no self identity, no BSF binding, logged once.
#[test]
fn no_bsf_binding_without_a_self_identity_and_it_is_said_once() {
    let logged = AtomicBool::new(false);
    assert!(!has_self_info(None, &logged));
    assert!(logged.load(Ordering::Relaxed));
    assert!(!has_self_info(None, &logged), "and is still a skip");
}

/// A BSF that answers a POST with `refuse` for the SUPIs that end in 9, and 404 with a
/// `cause` to every PATCH. The NRF names it as its own.
async fn bsf_that_answers(
    refuse: Arc<AtomicU16>,
    cause: &'static str,
) -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<Mutex<Vec<String>>>,
) {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let posts = Arc::new(Mutex::new(Vec::new()));
    let (seen, own) = (posts.clone(), Arc::new(AtomicU16::new(0)));
    let port = own.clone();
    let handler = move |req: SbiRequest| {
        let (seen, port) = (seen.clone(), own.load(Ordering::SeqCst));
        let refuse = refuse.load(Ordering::SeqCst);
        async move {
            if req.header.uri.contains("/nnrf-disc/") {
                let bsf = serde_json::json!({ "nfInstances": [{
                    "nfInstanceId": "bsf", "nfType": "BSF", "nfStatus": "REGISTERED",
                    "nfServices": [{
                        "serviceName": "nbsf-management", "scheme": "http",
                        "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }]
                    }]
                }]});
                return SbiResponse::with_status(200).with_json_body(&bsf).unwrap();
            }
            if req.header.method != "POST" {
                let body = serde_json::json!({ "status": 404, "cause": cause });
                return SbiResponse::with_status(404).with_json_body(&body).unwrap();
            }
            let body = req.http.content.as_deref().unwrap_or_default();
            let body: serde_json::Value = serde_json::from_str(body).unwrap();
            let supi = body["supi"].as_str().unwrap().to_string();
            let mut seen = seen.lock().unwrap();
            seen.push(supi.clone());
            if supi.ends_with('9') && refuse != 0 {
                return SbiResponse::with_status(refuse);
            }
            SbiResponse::with_status(201)
                .with_header("Location", format!("{PCF_BINDINGS}/b-{}", seen.len()))
        }
    };
    let (srv, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(handler).await;
    port.store(addr.port(), Ordering::SeqCst);
    (srv, addr.port(), posts)
}

/// A session with an address that waits for the reconciler; its smPolicyId.
fn waiting_session(supi: &str, ip: &str) -> String {
    let ctx = pcf_self();
    let ctx = ctx.read().unwrap();
    let ue = ctx.ue_sm_add(supi).expect("ue");
    let id = ctx.sess_add(ue.id, 5).expect("sess").id;
    ctx.sess_modify(id, |s| s.set_ipv4addr(ip));
    let policy = ctx.sess_find_by_id(id).unwrap().sm_policy_id;
    work(|work| work.insert(policy.clone(), waiting(false)));
    policy
}

fn binding_of(policy: &str) -> Option<String> {
    let ctx = pcf_self();
    let sess = ctx.read().unwrap().sess_find_by_sm_policy_id(policy);
    sess.and_then(|s| s.binding.id)
}

fn is_waiting(policy: &str) -> bool {
    work(|work| work.get(policy).is_some_and(|w| w.state == State::Waiting))
}

/// The context of the process, empty, with a self identity.
fn fresh() -> std::sync::MutexGuard<'static, ()> {
    let guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::test_support::init_context();
    crate::sbi_path::pcf_self_info_set(PcfSelfInfo {
        sbi_addr: "127.0.0.1".into(),
        sbi_port: 7777,
        fqdn: None,
        nf_instance_id: "pcf-2870".into(),
    });
    let ctx = pcf_self();
    let ctx = ctx.read().unwrap();
    for sess in ctx.sess_find_all(|_| true) {
        ctx.sess_remove(sess.id);
    }
    work(|work| work.clear());
    guard
}

/// A session the BSF always fails keeps no other from its turn, and is not given up. A
/// refusal is final.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the PCF context guard, held across the test
async fn one_session_that_fails_does_not_hold_up_the_others_2870() {
    let _ctx = fresh();
    let status = Arc::new(AtomicU16::new(503));
    let (srv, port, posts) = bsf_that_answers(status.clone(), "BINDING_NOT_FOUND").await;
    let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
    let fails = waiting_session("imsi-001010000287009", "10.28.71.9");
    let next = waiting_session("imsi-001010000287001", "10.28.71.1");

    pass().await;
    assert!(is_waiting(&fails), "tried again by the next pass");
    assert!(binding_of(&next).is_some());
    let tries = |supi: &str| posts.lock().unwrap().iter().filter(|s| *s == supi).count();
    assert_eq!(tries("imsi-001010000287009"), 1, "once in a pass");

    status.store(403, Ordering::SeqCst);
    pass().await;
    assert!(!is_waiting(&fails), "a refusal does not wait");
    assert_eq!(binding_of(&fails), None);
    assert_eq!(tries("imsi-001010000287009"), 2);
    srv.stop().await.ok();
}

/// Each binding the BSF does not know is made again once, however many are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the PCF context guard, held across the test
async fn a_bsf_without_any_binding_gets_each_once_3158() {
    let _ctx = fresh();
    let (srv, port, posts) = bsf_that_answers(Arc::default(), "BINDING_NOT_FOUND").await;
    let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
    let policies: Vec<String> = (0..20)
        .map(|n| {
            waiting_session(
                &format!("imsi-0010100003158{n:02}"),
                &format!("10.31.59.{n}"),
            )
        })
        .collect();
    for policy in &policies {
        let ctx = pcf_self();
        let ctx = ctx.read().unwrap();
        let sess = ctx.sess_find_by_sm_policy_id(policy).unwrap();
        assert!(ctx.sess_set_binding(sess.id, policy, "/old", &format!("old-{policy}")));
    }
    work(|work| work.clear());

    pass().await;
    assert_eq!(posts.lock().unwrap().len(), policies.len());
    for policy in &policies {
        assert!(binding_of(policy).is_some_and(|id| id.starts_with("b-")));
    }
    assert_eq!(waiting_count(), 0);
    srv.stop().await.ok();
}

/// A BSF without PATCH says so with a 404 too: that is no lost binding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the PCF context guard, held across the test
async fn a_bsf_without_the_update_operation_keeps_the_binding_3158() {
    let _ctx = fresh();
    let cause = "RESOURCE_URI_STRUCTURE_NOT_FOUND";
    let (srv, port, posts) = bsf_that_answers(Arc::default(), cause).await;
    let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
    let policy = waiting_session("imsi-001010000315801", "10.31.60.1");
    pass().await;
    pass().await;
    assert_eq!(binding_of(&policy).as_deref(), Some("b-1"));
    assert_eq!(posts.lock().unwrap().len(), 1);
    srv.stop().await.ok();
}

/// Sessions come and go while there is no BSF: those that ended do not wait for one, a
/// session that was replaced included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the PCF context guard, held across the test
async fn a_session_that_ended_does_not_wait_for_a_bsf_2870() {
    let _ctx = fresh();
    let down = nextgcore_sbi::test_support::down_port();
    let gone = down.port();
    let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{gone}")).await;
    let queued = || work(|work| work.len());
    let end = |policy: &str| {
        let ctx = pcf_self();
        let ctx = ctx.read().unwrap();
        let sess = ctx.sess_find_by_sm_policy_id(policy).unwrap();
        assert!(ctx.sess_remove(sess.id).is_some());
    };
    let ue = |n: usize| (format!("imsi-0010100002870{n:02}"), format!("10.28.70.{n}"));

    let lives = waiting_session(&ue(0).0, &ue(0).1);
    for n in 1..60 {
        end(&waiting_session(&ue(n).0, &ue(n).1));
    }
    assert_eq!(queued(), 60);
    // The live one is the first in the queue, and ends the pass.
    pass().await;
    assert_eq!(queued(), 1, "the pass takes them out");
    assert!(is_waiting(&lives));

    let old = waiting_session(&ue(61).0, &ue(61).1);
    let request = crate::context::SessCreateRequest {
        supi: &ue(61).0,
        psi: 5,
        dnn: "internet",
        s_nssai: crate::context::SNssai { sst: 1, sd: None },
        origination_ms: None,
    };
    let ctx = pcf_self();
    let made = ctx
        .read()
        .unwrap()
        .sess_create_for_supi(&request)
        .expect("a new association in place of the old one");
    assert_eq!(made.replaced.expect("replaced").0.sm_policy_id, old);
    assert_eq!(waiting_count(), 1, "and so does the count for /metrics");
    assert_eq!(queued(), 1);

    end(&lives);
    assert_eq!(waiting_count(), 0);
}

/// A BSF restart with many sessions: they are listed once, not once for each binding.
#[test]
fn the_bound_sessions_are_listed_once_for_all_that_are_lost_3158() {
    let _ctx = fresh();
    let policies: Vec<String> = (0..10)
        .map(|n| {
            waiting_session(
                &format!("imsi-0010100003159{n:02}"),
                &format!("10.31.61.{n}"),
            )
        })
        .collect();
    for policy in &policies {
        let ctx = pcf_self();
        let ctx = ctx.read().unwrap();
        let sess = ctx.sess_find_by_sm_policy_id(policy).unwrap();
        assert!(ctx.sess_set_binding(sess.id, policy, "/old", &format!("old-{policy}")));
    }
    work(|work| work.clear());

    assert!(queue_all_bound());
    let mut looked_at = Vec::new();
    while let Some(policy) = take_next(&HashSet::new()) {
        assert!(!queue_all_bound(), "the others still have their turn");
        work(|work| work.remove(&policy));
        looked_at.push(policy);
    }
    assert_eq!(looked_at, policies, "each once, the oldest first");
    assert!(queue_all_bound(), "all had their turn: a new loss");
    work(|work| work.clear());
}

/// The reason goes into a warning, and the URI of the query for a binding has the SUPI.
#[test]
fn the_reason_of_a_failure_has_no_supi_2870() {
    let uri = format!("{PCF_BINDINGS}?supi=imsi-001010000287099");
    for (error, want) in [
        (SbiError::InvalidUri(uri.clone()), "invalid-uri"),
        (SbiError::ConnectionError(uri.clone()), "connect"),
        (SbiError::SentButFailed(uri.clone()), "transport"),
        (SbiError::ClientError(uri), "transport"),
        (SbiError::Timeout, "timeout"),
    ] {
        assert_eq!(no_answer(&error), BsfError::Unreachable(want.to_string()));
    }
}
