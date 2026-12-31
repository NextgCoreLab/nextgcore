//! #2870, #3158, #2869: the real pcfd keeps the bindings of its sessions at the real
//! bsfd over HTTP/2. Only the NRF is a stand-in. What an AF would find is asked with the
//! discovery of TS 29.521 §4.2.4.2.
#![allow(clippy::await_holding_lock)] // the PCF context is one per process

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nextgcore_pcfd::bsf_bindings::{pass, queue_restored, waiting_count};
use nextgcore_pcfd::sbi_path::{pcf_self_info_set, PcfSelfInfo};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};

const PCF_ID: &str = "2870aaaa-0000-4000-8000-0000000000cf";
const SM_POLICIES: &str = "/npcf-smpolicycontrol/v1/sm-policies";

/// Whether the NRF knows a BSF.
static BSF_IS_UP: AtomicBool = AtomicBool::new(true);

/// What the BSF has done, without the queries.
static BSF_DID: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Takes its time for a delete: what does not wait for it is done before.
async fn the_bsf(req: SbiRequest) -> SbiResponse {
    let method = req.header.method.clone();
    if method == "DELETE" {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let answer = nextgcore_bsfd::bsf_sbi_request_handler(req).await;
    if method != "GET" {
        BSF_DID.lock().unwrap().push(method);
    }
    answer
}

struct Peers {
    bsf: SbiServer,
    nrf: SbiServer,
    _guard: std::sync::MutexGuard<'static, ()>,
}

impl Peers {
    /// Every test has deleted its sessions: nothing of them is left to do.
    async fn stop(self) {
        pass().await;
        assert_eq!(waiting_count(), 0);
        self.bsf.stop().await.ok();
        self.nrf.stop().await.ok();
    }
}

async fn listen<F, R>(handler: F) -> (SbiServer, u16)
where
    F: Fn(SbiRequest) -> R + Send + Sync + 'static,
    R: std::future::Future<Output = SbiResponse> + Send + 'static,
{
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    server.start(handler).await.expect("listens");
    (server, addr.port())
}

async fn peers() -> Peers {
    let guard = nextgcore_pcfd::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        nextgcore_bsfd::test_support::init_context(64);
        nextgcore_pcfd::test_support::init_context();
    });
    pcf_self_info_set(PcfSelfInfo {
        sbi_addr: "127.0.0.1".to_string(),
        sbi_port: 7999,
        fqdn: None,
        nf_instance_id: PCF_ID.to_string(),
    });
    BSF_IS_UP.store(true, Ordering::SeqCst);
    BSF_DID.lock().unwrap().clear();
    let (bsf, bsf_port) = listen(the_bsf).await;
    let (nrf, nrf_port) = listen(move |req: SbiRequest| async move {
        if !req.header.uri.contains("/nnrf-disc/") {
            return SbiResponse::with_status(404);
        }
        let bsf = json!([{
            "nfInstanceId": "bsf-2870",
            "nfType": "BSF",
            "nfStatus": "REGISTERED",
            "nfServices": [{
                "serviceName": "nbsf-management",
                "scheme": "http",
                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": bsf_port }]
            }]
        }]);
        let found = match BSF_IS_UP.load(Ordering::SeqCst) {
            true => bsf,
            false => json!([]),
        };
        SbiResponse::with_status(200)
            .with_json_body(&json!({ "nfInstances": found }))
            .unwrap()
    })
    .await;
    nextgcore_pcfd::test_support::point_nrf_at(format!("http://127.0.0.1:{nrf_port}")).await;
    Peers {
        bsf,
        nrf,
        _guard: guard,
    }
}

async fn pcf(path: &str, body: Value) -> SbiResponse {
    let request = SbiRequest::post(path).with_json_body(&body).unwrap();
    nextgcore_pcfd::pcf_sbi_request_handler(request).await
}

/// An SM policy create with `with` in it; the smPolicyId and the answer.
async fn create(supi: &str, pdu_type: &str, with: Value) -> (String, Value) {
    let mut body = json!({
        "supi": supi,
        "pduSessionId": 5,
        "pduSessionType": pdu_type,
        "dnn": "internet",
        "notificationUri": "http://127.0.0.1:9/nsmf-callback/v1/sm-policy-notify/1",
        "sliceInfo": { "sst": 1 },
        "servingNetwork": { "mcc": "001", "mnc": "01" },
        "suppFeat": "0"
    });
    for (name, value) in with.as_object().unwrap() {
        body[name] = value.clone();
    }
    let resp = pcf(SM_POLICIES, body).await;
    assert_eq!(resp.status, 201, "{:?}", resp.http.content);
    let answer: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    let id = answer["smPolicyId"].as_str().unwrap().to_string();
    (id, answer)
}

async fn update(policy: &str, body: Value) {
    let resp = pcf(&format!("{SM_POLICIES}/{policy}/update"), body).await;
    assert_eq!(resp.status, 200, "{:?}", resp.http.content);
}

/// What the PCF says it decided (TS 29.512 §4.2.6.3).
async fn read(policy: &str) -> Value {
    let request = SbiRequest::get(format!("{SM_POLICIES}/{policy}"));
    let resp = nextgcore_pcfd::pcf_sbi_request_handler(request).await;
    let control: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    control["policy"].clone()
}

async fn delete(policy: &str) {
    let resp = pcf(&format!("{SM_POLICIES}/{policy}/delete"), json!({})).await;
    assert_eq!(resp.status, 204);
}

/// Whether `found` holds within 10 s.
async fn soon(found: impl Fn() -> bool) -> bool {
    for _ in 0..1000 {
        if found() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// What the BSF answers to a query with a UE address.
async fn discover(name: &str, value: &str) -> (u16, Value) {
    let query = SbiRequest::get("/nbsf-management/v1/pcfBindings").with_param(name, value);
    let resp = nextgcore_bsfd::bsf_sbi_request_handler(query).await;
    let body = resp.http.content.as_deref().unwrap_or("null");
    (resp.status, serde_json::from_str(body).unwrap())
}

/// The binding of `name`=`value` once the BSF has it, which must name this PCF.
async fn found(name: &str, value: &str) -> Value {
    for _ in 0..1000 {
        if let (200, binding) = discover(name, value).await {
            assert_eq!(binding["pcfId"], PCF_ID);
            return binding;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no binding for {name}={value}");
}

fn binding_of(policy: &str) -> Option<String> {
    let ctx = nextgcore_pcfd::context::pcf_self();
    let sess = ctx.read().unwrap().sess_find_by_sm_policy_id(policy);
    sess.and_then(|s| s.binding.id)
}

/// The BSF comes back without its bindings.
fn bsf_restarts() {
    let bsf = nextgcore_bsfd::context::bsf_self();
    bsf.read().unwrap().sess_remove_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_binding_missed_while_the_bsf_was_away_appears_2870() {
    let peers = peers().await;
    BSF_IS_UP.store(false, Ordering::SeqCst);
    let supi = |n: u8| format!("imsi-00101000000287{n}");
    let (stays, _) = create(&supi(1), "IPV4", json!({"ipv4Address": "10.28.70.1"})).await;
    let (ends, _) = create(&supi(2), "IPV4", json!({"ipv4Address": "10.28.70.2"})).await;
    assert!(soon(|| waiting_count() == 2).await, "both wait");
    let mut metrics = String::new();
    nextgcore_pcfd::bsf_bindings::render(&mut metrics);
    assert!(metrics.contains("\npcf_bsf_registrations_pending 2\n"));

    pass().await;
    assert_eq!(waiting_count(), 2, "still no BSF");
    delete(&ends).await;
    BSF_IS_UP.store(true, Ordering::SeqCst);
    pass().await;

    assert_eq!(waiting_count(), 0);
    found("ipv4Addr", "10.28.70.1").await;
    assert!(binding_of(&stays).is_some());
    assert_eq!(discover("ipv4Addr", "10.28.70.2").await.0, 204, "it ended");
    delete(&stays).await;
    peers.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bindings_a_bsf_lost_are_made_again_3158() {
    let peers = peers().await;
    let mut policies = Vec::new();
    for n in 1..=5 {
        let (supi, ip) = (format!("imsi-00101000000315{n}"), format!("10.31.58.{n}"));
        policies.push(create(&supi, "IPV4", json!({ "ipv4Address": ip })).await.0);
        found("ipv4Addr", &ip).await;
    }
    assert!(soon(|| policies.iter().all(|p| binding_of(p).is_some())).await);
    let before: Vec<_> = policies.iter().map(|p| binding_of(p)).collect();
    pass().await;
    let unchanged: Vec<_> = policies.iter().map(|p| binding_of(p)).collect();
    assert_eq!(unchanged, before, "nothing is lost, nothing is made again");

    bsf_restarts();
    assert_eq!(discover("ipv4Addr", "10.31.58.3").await.0, 204);
    pass().await;
    for n in 1..=5 {
        found("ipv4Addr", &format!("10.31.58.{n}")).await;
    }

    // A session that changes notices it by itself.
    bsf_restarts();
    update(&policies[0], json!({"ipv4Address": "10.31.58.99"})).await;
    found("ipv4Addr", "10.31.58.99").await;
    for policy in &policies {
        delete(policy).await;
    }
    peers.stop().await;
}

/// A PCF that kept its session over a restart, with the registration on its way when it
/// went: one binding afterwards, not two that make a query ambiguous.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_session_has_one_binding_3158() {
    let peers = peers().await;
    let ip = json!({"ipv4Address": "10.31.58.200"});
    let (policy, _) = create("imsi-001010000003159", "IPV4", ip).await;
    assert!(soon(|| binding_of(&policy).is_some()).await);
    let held = binding_of(&policy).unwrap();
    {
        let ctx = nextgcore_pcfd::context::pcf_self();
        let ctx = ctx.read().unwrap();
        let sess = ctx.sess_find_by_sm_policy_id(&policy).unwrap();
        assert!(ctx.sess_forget_binding(sess.id, &policy, &held));
    }
    queue_restored();
    pass().await;
    assert_eq!(binding_of(&policy), Some(held));
    found("ipv4Addr", "10.31.58.200").await;
    delete(&policy).await;
    peers.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv6_session_is_found_by_its_prefix_2869() {
    let peers = peers().await;
    let v6 = json!({"ipv6AddressPrefix": "2001:db8:2869:1::/64"});
    let (only_v6, _) = create("imsi-001010000028691", "IPV6", v6).await;
    let binding = found("ipv6Prefix", "2001:db8:2869:1::/64").await;
    assert!(binding.get("ipv4Addr").is_none(), "{binding}");

    let both = json!({"ipv4Address": "10.28.69.2", "ipv6AddressPrefix": "2001:db8:2869:2::/64"});
    let (dual, _) = create("imsi-001010000028692", "IPV4V6", both).await;
    let by_v4 = found("ipv4Addr", "10.28.69.2").await;
    assert_eq!(by_v4, found("ipv6Prefix", "2001:db8:2869:2::/64").await);

    // The BSF can have the binding a moment before the PCF knows its ID.
    assert!(soon(|| binding_of(&dual).is_some()).await);
    // The IPv4 address is released: the binding stays, with the prefix.
    update(&dual, json!({"relIpv4Address": "10.28.69.2"})).await;
    let held = binding_of(&dual);
    let mut gone = false;
    for _ in 0..1000 {
        gone = discover("ipv4Addr", "10.28.69.2").await.0 == 204;
        if gone {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(gone, "the released address finds nothing");
    found("ipv6Prefix", "2001:db8:2869:2::/64").await;
    assert_eq!(binding_of(&dual), held);
    delete(&only_v6).await;
    delete(&dual).await;
    peers.stop().await;
}

/// The smPolicyId of the session that an AF request for `address` finds.
fn session_of(address: &str) -> Option<String> {
    let ctx = nextgcore_pcfd::context::pcf_self();
    let ctx = ctx.read().unwrap();
    let sess = match address.contains(':') {
        true => ctx.sess_find_by_ipv6_ue_addr(address),
        false => ctx.sess_find_by_ipv4addr(address),
    };
    sess.map(|sess| sess.sm_policy_id)
}

/// #2852: what an SMF reports with `UE_IP_CH` (TS 29.512 §4.2.4.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_address_leaves_the_session_and_no_other_one_2852() {
    let peers = peers().await;
    let with = |v4: &str, v6: &str| json!({"ipv4Address": v4, "ipv6AddressPrefix": v6});
    let changed = |mut body: Value| {
        body["repPolicyCtrlReqTriggers"] = json!(["UE_IP_CH"]);
        body
    };
    let addresses = with("10.28.52.1", "2001:db8:2852:1::/64");
    let (first, _) = create("imsi-001010000028521", "IPV4V6", addresses).await;
    let addresses = with("10.28.52.2", "2001:db8:2852:2::/64");
    let (second, _) = create("imsi-001010000028522", "IPV4V6", addresses).await;
    let of = |policy: &String| Some(policy.clone());

    // Addresses that the session does not have.
    for body in [
        json!({"relIpv4Address": "10.28.52.2", "relIpv6AddressPrefix": "2001:db8:2852:2::/64"}),
        json!({"relIpv4Address": "", "relIpv6AddressPrefix": "2001:db8:2852:1::/63"}),
        json!({"relIpv4Address": 7, "relIpv6AddressPrefix": "2001:db8:2852:1::"}),
    ] {
        update(&first, changed(body)).await;
        assert_eq!(session_of("10.28.52.1"), of(&first));
        assert_eq!(session_of("2001:db8:2852:1::9"), of(&first));
        assert_eq!(session_of("10.28.52.2"), of(&second));
        assert_eq!(session_of("2001:db8:2852:2::9"), of(&second));
    }

    // One update with the release and the new addresses.
    let mut body = with("10.28.52.3", "2001:db8:2852:3::/64");
    body["relIpv4Address"] = json!("10.28.52.1");
    body["relIpv6AddressPrefix"] = json!("2001:db8:2852:1::/64");
    update(&first, changed(body)).await;
    for gone in ["10.28.52.1", "2001:db8:2852:1::9"] {
        assert_eq!(session_of(gone), None, "{gone}");
    }
    assert_eq!(session_of("10.28.52.3"), of(&first));
    assert_eq!(session_of("2001:db8:2852:3::9"), of(&first));
    found("ipv4Addr", "10.28.52.3").await;

    // The second session gets the IPv4 address before the first one reports the release.
    update(&second, changed(json!({"ipv4Address": "10.28.52.3"}))).await;
    assert_eq!(session_of("10.28.52.3"), of(&second));
    let released = json!({"relIpv4Address": "10.28.52.3",
        "relIpv6AddressPrefix": "2001:0DB8:2852:0003:0:0:0:0/64"});
    update(&first, changed(released)).await;
    assert_eq!(session_of("10.28.52.3"), of(&second), "it is not lost");
    assert_eq!(session_of("2001:db8:2852:3::9"), None);

    // A release without a new address.
    let next = json!({"ipv4Address": "10.28.52.4"});
    update(&first, changed(next.clone())).await;
    assert_eq!(session_of("10.28.52.4"), of(&first));
    update(&first, changed(json!({"relIpv4Address": "10.28.52.4"}))).await;
    assert_eq!(session_of("10.28.52.4"), None);

    // The same when the session that had it before ends.
    update(&first, changed(next)).await;
    update(&second, changed(json!({"ipv4Address": "10.28.52.4"}))).await;
    delete(&first).await;
    assert_eq!(session_of("10.28.52.4"), of(&second));
    delete(&second).await;
    assert_eq!(session_of("10.28.52.4"), None);
    peers.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ethernet_session_is_found_by_its_mac_address_2869() {
    let peers = peers().await;
    let (policy, answer) = create("imsi-001010000028693", "ETHERNET", json!({})).await;
    let asks = |answer: &Value| {
        let triggers = answer["policyCtrlReqTriggers"].as_array().unwrap().clone();
        triggers.contains(&json!("UE_MAC_CH"))
    };
    assert!(asks(&answer), "the SMF is asked for the address: {answer}");
    assert!(soon(|| waiting_count() == 0).await);
    assert_eq!(binding_of(&policy), None, "no address, no binding");

    let mac = |new: Option<&str>, old: Option<&str>| {
        let mut body = json!({"repPolicyCtrlReqTriggers": ["UE_MAC_CH"]});
        for (name, value) in [("ueMac", new), ("relUeMac", old)] {
            if let Some(value) = value {
                body[name] = json!(value);
            }
        }
        body
    };
    assert!(asks(&read(&policy).await));
    update(&policy, mac(Some("0A:00:00:28:69:01"), None)).await;
    let binding = found("macAddr48", "0a-00-00-28-69-01").await;
    assert!(binding.get("ipv4Addr").is_none());

    // An AF that found this PCF so can have its session here.
    let af = json!({"ascReqData": {
        "notifUri": "http://127.0.0.1:9/af", "suppFeat": "0", "ueMac": "0a-00-00-28-69-01"
    }});
    let path = "/npcf-policyauthorization/v1/app-sessions";
    assert_eq!(pcf(path, af.clone()).await.status, 201);

    // The next host behind the UE, then the first one leaves, then the last.
    update(&policy, mac(Some("0a-00-00-28-69-02"), None)).await;
    update(&policy, mac(None, Some("0a-00-00-28-69-01"))).await;
    found("macAddr48", "0a-00-00-28-69-02").await;
    assert_eq!(pcf(path, af).await.status, 500, "the address left");
    update(&policy, mac(None, Some("0a-00-00-28-69-02"))).await;
    assert!(
        soon(|| binding_of(&policy).is_none()).await,
        "no address left"
    );
    delete(&policy).await;
    peers.stop().await;
}

const SMF: &str = "4053aaaa-0000-4000-8000-0000000000a1";

/// The session of a UE at [`SMF`], with `with` in the create.
async fn at_the_smf(supi: &str, psi: u8, with: Value) -> String {
    let mut body = json!({ "smfId": SMF, "pduSessionId": psi });
    for (name, value) in with.as_object().unwrap() {
        body[name] = value.clone();
    }
    create(supi, "IPV4V6", body).await.0
}

/// An AF that remembers where it was called.
async fn an_af() -> (
    SbiServer,
    u16,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = calls.clone();
    let (server, port) = listen(move |req: SbiRequest| {
        seen.lock().unwrap().push(req.header.uri.clone());
        async { SbiResponse::with_status(204) }
    })
    .await;
    (server, port, calls)
}

/// An SMF that lost its sessions gives their addresses out again, and deletes none of the old
/// policy associations: an AF that asks for the UE of the address must find the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ue_that_got_the_address_of_a_lost_session_is_found_4054() {
    let peers = peers().await;
    let (af, af_port, calls) = an_af().await;
    let ip = json!({ "ipv4Address": "10.40.53.1" });
    let old = at_the_smf("imsi-001010000040531", 5, ip.clone()).await;
    assert_eq!(
        found("ipv4Addr", "10.40.53.1").await["supi"],
        "imsi-001010000040531"
    );
    assert!(soon(|| binding_of(&old).is_some()).await);
    let af_session = json!({ "ascReqData": {
        "notifUri": format!("http://127.0.0.1:{af_port}/af"),
        "suppFeat": "0", "ueIpv4": "10.40.53.1"
    }});
    let app_sessions = "/npcf-policyauthorization/v1/app-sessions";
    assert_eq!(pcf(app_sessions, af_session).await.status, 201);

    let new = at_the_smf("imsi-001010000040532", 5, ip).await;
    assert!(soon(|| binding_of(&new).is_some()).await);
    assert_eq!(
        found("ipv4Addr", "10.40.53.1").await["supi"],
        "imsi-001010000040532"
    );
    assert_eq!(session_of("10.40.53.1"), Some(new.clone()));
    // Never two of them, for which an AF gets a 400.
    assert_eq!(*BSF_DID.lock().unwrap(), ["POST", "DELETE", "POST"]);
    let told = || {
        calls
            .lock()
            .unwrap()
            .iter()
            .any(|uri| uri.ends_with("/af/terminate"))
    };
    assert!(soon(told).await, "the AF of the old session");

    // The delete of the old one was on the way.
    delete(&old).await;
    let again = pcf(&format!("{SM_POLICIES}/{old}/delete"), json!({})).await;
    assert_eq!(again.status, 404);
    found("ipv4Addr", "10.40.53.1").await;
    delete(&new).await;
    af.stop().await.ok();
    peers.stop().await;
}

/// The binding for `name`=`value` once it is the one of `supi`.
async fn found_of(supi: &str, name: &str, value: &str) -> bool {
    for _ in 0..1000 {
        if let (200, binding) = discover(name, value).await {
            if binding["supi"] == supi {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// The address comes with an update, and a session that has another one keeps that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_another_address_loses_the_one_only_4054() {
    let peers = peers().await;
    let supi = |n: u8| format!("imsi-00101000004054{n}");
    let (v4, v6) = ("10.40.54.1", "2001:db8:4054:1::/64");
    let both = json!({ "ipv4Address": v4, "ipv6AddressPrefix": v6 });
    let old = at_the_smf(&supi(1), 5, both).await;
    let new = at_the_smf(&supi(2), 5, json!({ "ipv4Address": "10.40.54.2" })).await;
    assert!(soon(|| binding_of(&old).is_some() && binding_of(&new).is_some()).await);
    let held = binding_of(&old);

    update(&new, json!({ "ipv4Address": v4 })).await;
    assert!(found_of(&supi(2), "ipv4Addr", v4).await);
    assert!(found_of(&supi(1), "ipv6Prefix", v6).await);
    assert_eq!(binding_of(&old), held, "it lives");
    assert_eq!(session_of("2001:db8:4054:1::9"), Some(old.clone()));

    update(&new, json!({ "ipv6AddressPrefix": v6 })).await;
    assert!(found_of(&supi(2), "ipv6Prefix", v6).await);
    assert_eq!(binding_of(&old), None, "it had no other address");
    delete(&new).await;
    peers.stop().await;
}

/// A UE that gets its address again keeps its new session, whatever its PDU session ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_ue_can_have_its_address_again_4054() {
    let peers = peers().await;
    let supi = "imsi-001010000040551";
    let ip = json!({ "ipv4Address": "10.40.55.1" });
    let first = at_the_smf(supi, 5, ip.clone()).await;
    let second = at_the_smf(supi, 5, ip.clone()).await;
    let third = at_the_smf(supi, 6, ip.clone()).await;
    assert!(soon(|| binding_of(&third).is_some()).await);
    assert_eq!(session_of("10.40.55.1"), Some(third.clone()));
    found("ipv4Addr", "10.40.55.1").await;
    for gone in [&first, &second] {
        assert_eq!(binding_of(gone), None);
    }
    update(&third, ip).await;
    found("ipv4Addr", "10.40.55.1").await;
    delete(&third).await;
    peers.stop().await;
}
