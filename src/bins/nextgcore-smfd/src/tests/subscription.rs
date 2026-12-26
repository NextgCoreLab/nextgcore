//! The Session Management Subscription data and what it allows (#2731, TS 23.502
//! §4.3.2.2.1 step 4).

use super::session_release::create;
use super::*;

/// Any DNN, on the slices the create tests use.
pub(super) fn any_dnn() -> serde_json::Value {
    let slices = [None, Some("010203"), Some("0000a1")].map(|sd| {
        serde_json::json!({
            "singleNssai": { "sst": 1, "sd": sd },
            "dnnConfigurations": { "*": {} },
        })
    });
    serde_json::json!(slices)
}

pub(super) fn configured(dnn: &str, config: serde_json::Value) -> (u16, String) {
    let data = serde_json::json!([{
        "singleNssai": { "sst": 1, "sd": "010203" },
        "dnnConfigurations": { dnn: config },
    }]);
    (200, data.to_string())
}

/// A subscription that allows everything but for the operator's `bar` (#2973).
fn with_bar(bar: &str) -> (u16, String) {
    let mut data = any_dnn();
    for entry in data.as_array_mut().unwrap() {
        entry["odbPacketServices"] = bar.into();
    }
    (200, data.to_string())
}

pub(super) type Answer = std::sync::Arc<std::sync::Mutex<(u16, String)>>;
pub(super) type Calls = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;

/// A UDM whose sm-data answer the test sets, and its port. The leg is on.
pub(super) async fn udm_answering() -> (nextgcore_sbi::server::SbiServer, u16, Answer, Calls) {
    let answer: Answer = Default::default();
    let calls: Calls = Default::default();
    let (now, seen) = (answer.clone(), calls.clone());
    let (srv, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let (now, seen) = (now.clone(), seen.clone());
            async move {
                let (method, uri) = (req.header.method.clone(), req.header.uri.clone());
                seen.lock().unwrap().push((method.clone(), uri.clone()));
                if uri.contains("/sm-data") {
                    let (status, body) = now.lock().unwrap().clone();
                    return SbiResponse::with_status(status).with_body(body, "application/json");
                }
                SbiResponse::with_status(if method == "DELETE" { 204 } else { 201 })
            }
        })
        .await;
    udm_at(Some(addr.port()));
    udm::set_for_test(true);
    (srv, addr.port(), answer, calls)
}

pub(super) fn udm_at(port: Option<u16>) {
    match port {
        Some(port) => {
            std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
            std::env::set_var("UDM_SBI_PORT", port.to_string());
        }
        None => {
            std::env::remove_var("UDM_SBI_ADDR");
            std::env::remove_var("UDM_SBI_PORT");
        }
    }
}

/// The status, the application error and the 5GSM cause of a create's answer.
pub(super) fn outcome(resp: &SbiResponse) -> (u16, String, Option<u8>) {
    let body: serde_json::Value = resp
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or_default();
    let gsm = resp.http.parts.iter().find_map(|p| {
        let n1 = p.data.as_ref();
        (n1.len() >= 5 && n1[0] == 0x2E && n1[3] == 0xC3).then(|| n1[4])
    });
    let cause = body["error"]["cause"].as_str().unwrap_or_default();
    (resp.status, cause.to_string(), gsm)
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_follows_the_subscription_2731() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let zero = std::time::Duration::ZERO;
    let (nsacf, nsac_seen) = recording_nsacf(204, 204, zero, zero).await;
    let (srv, port, answer, calls) = udm_answering().await;
    let supi = "imsi-001010000027310";
    let addresses = smf_self().read().unwrap().ipv4_pool.active_count();

    let types = |t: &str| serde_json::json!({ "pduSessionTypes": { "defaultSessionType": t } });
    let ssc = |m: &str| serde_json::json!({ "sscModes": { "defaultSscMode": m } });
    let text = |status: u16, body: &str| (status, body.to_string());
    let up = Some(port);
    let failure = (500, "SYSTEM_FAILURE", 38);
    let refusals = [
        // Nothing for the DNN.
        (up, text(200, "[]"), (403, "DNN_DENIED", 27)),
        (
            up,
            configured("ims", types("IPV4")),
            (403, "DNN_DENIED", 27),
        ),
        (
            up,
            text(404, r#"{"status":404,"cause":"DATA_NOT_FOUND"}"#),
            (403, "DNN_DENIED", 27),
        ),
        // No such subscriber.
        (up, text(404, "{}"), (403, "SUBSCRIPTION_DENIED", 33)),
        // Not known.
        (up, text(503, "{}"), failure),
        (up, text(500, "{}"), failure),
        (up, text(200, "no JSON"), failure),
        (up, text(200, "{}"), failure),
        (Some(closed_port()), text(200, "[]"), failure),
        (None, text(200, "[]"), failure),
        // Barred by the operator (#2973).
        (
            up,
            with_bar("ALL_PACKET_SERVICES"),
            (403, "SUBSCRIPTION_DENIED", 8),
        ),
        // Another type, or another SSC mode.
        (
            up,
            configured("internet", types("IPV6")),
            (403, "PDUTYPE_DENIED", 51),
        ),
        (
            up,
            configured("*", types("ETHERNET")),
            (403, "PDUTYPE_DENIED", 28),
        ),
        (
            up,
            configured("internet", ssc("SSC_MODE_2")),
            (403, "SSC_DENIED", 68),
        ),
    ];
    for (udm, says, (status, cause, gsm)) in refusals {
        let case = format!("{udm:?} {says:?}");
        *answer.lock().unwrap() = says;
        udm_at(udm);
        calls.lock().unwrap().clear();
        nsac_seen.lock().unwrap().clear();
        let resp = handle_sm_context_create(&create(supi, 5, 1, 1, "s", "INITIAL_REQUEST")).await;
        assert_eq!(
            outcome(&resp),
            (status, cause.to_string(), Some(gsm)),
            "{case}"
        );
        if cause == "SSC_DENIED" {
            // No mode is both subscribed and supported: the reject ends with its cause.
            let n1 = resp
                .http
                .parts
                .iter()
                .find(|p| p.data.first() == Some(&0x2E));
            assert_eq!(n1.unwrap().data.len(), 5, "no Allowed SSC mode IE");
        }
        side_effects_settled().await;
        assert_eq!(nsac_order(&nsac_seen, supi), ["INC", "DEC"], "{case}");
        let held = smf_self().read().unwrap().ipv4_pool.active_count();
        assert_eq!(held, addresses, "{case}");
        if udm == up {
            let registration = format!("{supi}/registrations/smf-registrations/5");
            let removed = || {
                let calls = calls.lock().unwrap();
                calls
                    .iter()
                    .any(|(m, u)| m == "DELETE" && u.ends_with(&registration))
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !removed() && std::time::Instant::now() < deadline {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(removed(), "{case}");
        }
    }

    udm_at(up);
    let dual = serde_json::json!({
        "pduSessionTypes": { "defaultSessionType": "IPV6", "allowedSessionTypes": ["IPV4"] },
        "sscModes": { "defaultSscMode": "SSC_MODE_3", "allowedSscModes": ["SSC_MODE_1"] },
    });
    let accepted = [
        (configured("internet", dual), "INITIAL_REQUEST", true),
        (configured("*", types("IPV4V6")), "INITIAL_REQUEST", true),
        (
            configured("INTERNET", types("IPV4")),
            "INITIAL_REQUEST",
            true,
        ),
        // An emergency session needs no subscription, and without the leg nobody is asked.
        (text(404, "{}"), "INITIAL_EMERGENCY_REQUEST", true),
        (text(404, "{}"), "INITIAL_REQUEST", false),
        // Neither is an emergency session barred, nor one at home by a bar for roamers.
        (
            with_bar("ALL_PACKET_SERVICES"),
            "INITIAL_EMERGENCY_REQUEST",
            true,
        ),
        (with_bar("ROAMER_ACCESS_VPLMN_AP"), "INITIAL_REQUEST", true),
    ];
    for (psi, (says, kind, leg)) in (6..).zip(accepted) {
        let case = format!("{says:?} {kind} {leg}");
        *answer.lock().unwrap() = says;
        udm::set_for_test(leg);
        calls.lock().unwrap().clear();
        let resp = handle_sm_context_create(&create(supi, psi, 1, 1, "s", kind)).await;
        assert_eq!(resp.status, 201, "{case}");
        let asked = calls
            .lock()
            .unwrap()
            .iter()
            .any(|(_, u)| u.contains("/sm-data"));
        assert_eq!(asked, leg && kind == "INITIAL_REQUEST", "{case}");
    }
    side_effects_settled().await;
    stop_udm_leg();
    std::env::remove_var("NSACF_URI");
    nsacf.stop().await.ok();
    srv.stop().await.ok();
}

/// A subscription that cannot be read, or no longer has the DNN, leaves a session and
/// its QoS as they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_outlives_a_failed_read_of_its_subscription_2731() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (pcf, pcf_seen) = spawn_recording_pcf(Ok((30_000_000, 70_000_000))).await;
    let (srv, port, answer, _calls) = udm_answering().await;
    let supi = "imsi-001010000027311";
    let reference = seed_pcf_authorised(supi, 7, "pol-2731");
    {
        // Not the configured default, so that a return to it shows.
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.get_mut(&reference).unwrap().ambr_ul_bps = 55_000_000;
    }
    let state = || serde_json::to_value(lookup_policy_binding(&reference)).unwrap();
    let before = state();
    assert!(before.is_object());
    let up = Some(port);
    for (udm, status, body) in [
        (up, 503, "{}"),
        (up, 500, "{}"),
        (up, 404, "{}"),
        (up, 200, "no JSON"),
        (up, 200, "{}"),
        (up, 200, "[]"),
        (Some(closed_port()), 200, "[]"),
        (None, 200, "[]"),
    ] {
        *answer.lock().unwrap() = (status, body.to_string());
        udm_at(udm);
        let resp = smf_sbi_request_handler(sdm_notify(&reference, supi)).await;
        side_effects_settled().await;
        assert_eq!(resp.status, 204, "{udm:?} {status} {body}");
        assert_eq!(state(), before, "{udm:?} {status} {body}");
    }
    assert!(pcf_seen.lock().unwrap().is_empty());

    // The same session follows a subscription that can be read.
    udm_at(up);
    *answer.lock().unwrap() = (200, sm_data_with("40 Mbps", "80 Mbps", 6).to_string());
    let resp = smf_sbi_request_handler(sdm_notify(&reference, supi)).await;
    assert_eq!(resp.status, 204);
    side_effects_settled().await;
    assert_ne!(state(), before);

    std::env::remove_var("PCF_URI");
    stop_udm_leg();
    pcf.stop().await.ok();
    srv.stop().await.ok();
}

/// #2973: a bar set while the UE has a session leaves it alone here: the AMF has it released
/// (TS 29.503 Table 6.1.6.2.8-1, NOTE 2), and the UE is told why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_barred_session_is_released_for_the_amf_2973() {
    use super::session_release::{amf, sent, until};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (srv, _port, answer, _calls) = udm_answering().await;
    // The UE is idle: the AMF does not page it for this, and the release ends at once.
    let (amf_srv, amf_port, posts) = amf((200, "N1_MSG_NOT_TRANSFERRED")).await;
    let supi = "imsi-001010000029730";
    *answer.lock().unwrap() = with_bar("ALL_PACKET_SERVICES");
    for (psi, body, cause) in [
        (
            5,
            serde_json::json!({ "release": true, "cause": "REL_DUE_TO_SUBSCRIPTION_CHANGE" }),
            8,
        ),
        (6, serde_json::json!({ "release": true }), 36),
        // With the change of the AMF in the same request.
        (
            7,
            serde_json::json!({
                "release": true,
                "cause": "REL_DUE_TO_SUBSCRIPTION_CHANGE",
                "servingNfId": "00000000-0000-4000-8000-000000002973",
                "smContextStatusUri": format!(
                    "http://127.0.0.1:{amf_port}/namf-callback/v1/{supi}/sm-context-status/7"
                ),
            }),
            8,
        ),
    ] {
        posts.lock().unwrap().clear();
        let ip = std::net::Ipv4Addr::new(10, 45, 9, 200 + psi);
        let r = seed_established_session(supi, psi, ip);
        if psi != 7 {
            set_amf_1385(&r, amf_port);
        }
        {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let mut bindings = ctx.policy_bindings.write().unwrap();
            let token = serde_json::json!(format!("sdm-{r}"));
            bindings.get_mut(&r).unwrap().sdm_notify_token =
                Some(serde_json::from_value(token).unwrap());
        }
        let resp = smf_sbi_request_handler(sdm_notify(&r, supi)).await;
        assert_eq!(resp.status, 204, "{body}");
        side_effects_settled().await;
        let kept = lookup_policy_binding(&r).expect("kept");
        assert_eq!(kept.release_command, None, "{body}");
        assert!(posts.lock().unwrap().is_empty(), "{body}");

        let request = SbiRequest::post("/modify").with_body(body.to_string(), "application/json");
        let resp = handle_sm_context_update(&r, &request).await;
        assert_eq!(resp.status, 204, "{body}");
        let command = lookup_policy_binding(&r).and_then(|b| b.release_command);
        if let Some(command) = command {
            assert_eq!(
                command,
                policy::build_release_command(psi, 0, cause),
                "{body}"
            );
        }
        until("the release", || lookup_policy_binding(&r).is_none()).await;
        side_effects_settled().await;
        assert_eq!(
            sent(&posts, "/n1-n2-messages").len(),
            1,
            "{body}: the UE is told"
        );
    }
    stop_udm_leg();
    amf_srv.stop().await.ok();
    srv.stop().await.ok();
}

#[test]
fn the_ssc_mode_follows_the_subscription_2731() {
    let sub = |default, modes| udm::SubscribedSmData {
        default_ssc_mode: default,
        ssc_modes: modes,
        ..Default::default()
    };
    let refused = |allowed| Err(udm::SmDataError::SscNotSubscribed { allowed });
    for (sub, requested, supported, selected) in [
        // Nothing stated: the UE's mode, or this SMF's.
        (sub(None, 0), 0, 0b001, Ok(1)),
        (sub(None, 0), 1, 0b001, Ok(1)),
        // The subscribed default for a UE that names none, else one that can be used.
        (sub(Some(2), 0b011), 0, 0b111, Ok(2)),
        (sub(Some(2), 0b011), 0, 0b001, Ok(1)),
        (sub(Some(2), 0b010), 0, 0b001, refused(0)),
        // The UE's mode only when it is subscribed.
        (sub(Some(1), 0b001), 1, 0b111, Ok(1)),
        (sub(Some(1), 0b101), 2, 0b111, refused(0b101)),
    ] {
        assert_eq!(
            sub.select_ssc_mode(requested, supported),
            selected,
            "{sub:?} {requested} {supported}"
        );
    }
}

/// #2669: a create takes its address from the pool of its DNN and slice, and is refused
/// when none is for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_takes_its_address_from_the_pool_of_its_dnn_2669() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let set = |yaml: &str| {
        let entries: Vec<address_pools::SessionYaml> = serde_yaml::from_str(yaml).unwrap();
        let pools = address_pools::Ipv4Pools::new(&address_pools::parse(&entries).unwrap());
        let ctx = smf_self();
        let mut ctx = ctx.write().unwrap();
        std::mem::replace(&mut ctx.ipv4_pool, pools)
    };
    let supi = "imsi-001010000026691";
    let create = |psi| create(supi, psi, 1, 1, "s", "INITIAL_REQUEST");

    let before = set("[{subnet: 10.60.0.0/16}, {subnet: 10.61.0.0/16, dnn: internet}]");
    let created = handle_sm_context_create(&create(5)).await;
    let address = lookup_policy_binding_by(supi, 5).map(|b| b.ue_ip);
    set("[{subnet: 10.61.0.0/16, dnn: ims}]");
    let refused = handle_sm_context_create(&create(6)).await;
    let left = lookup_policy_binding_by(supi, 6).is_some();
    side_effects_settled().await;
    smf_self().write().unwrap().ipv4_pool = before;

    assert_eq!((created.status, address), (201, Some([10, 61, 0, 2])));
    assert_eq!(
        outcome(&refused),
        (403, "DNN_NOT_SUPPORTED".to_string(), Some(27))
    );
    assert!(!left);
}
