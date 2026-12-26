//! The 5QI of the default QoS flow is the PCF's, else the subscribed or the configured one, and
//! a GBR default flow has its bit rates at the NG-RAN, the UE and the UPF (#2741).

use super::pcc_rules::created_pdr;
use super::session_modification::part;
use super::session_release::{contexts_of, create, until};
use super::subscription::{configured, udm_answering};
use super::*;
use n2_transfer::test_view::{setup_request, SetupRequestView};
use n4_build::pfcp_ie::CREATE_QER;
use serde_json::{json, Value};
use std::sync::Mutex;

const M: u64 = 1_000_000;
/// As [`setup_request`] gives them: MFBR DL and UL, GFBR DL and UL.
const RATES: Option<(u64, u64, u64, u64)> = Some((4 * M, 3 * M, 2 * M, M));

fn gbr(five_qi: u8) -> Value {
    json!({
        "5qi": five_qi, "arp": { "priorityLevel": 8 },
        "gbrUl": "1 Mbps", "gbrDl": "2 Mbps", "maxbrUl": "3 Mbps", "maxbrDl": "4 Mbps",
    })
}

/// A PCF that authorises `qos` as the default QoS of each session, and the paths it was sent.
async fn pcf_giving_2741(
    qos: Value,
) -> (nextgcore_sbi::server::SbiServer, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let (pcf, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
        sink.lock().unwrap().push(req.header.uri.clone());
        let decision = json!({ "sessRules": { "r": {
            "sessRuleId": "r", "authDefQos": qos,
            "authSessAmbr": { "uplink": "30 Mbps", "downlink": "70 Mbps" },
        }}});
        let created = req.header.uri.ends_with("/sm-policies");
        async move {
            if !created {
                return SbiResponse::with_status(204);
            }
            SbiResponse::with_status(201)
                .with_header("Location", "/npcf-smpolicycontrol/v1/sm-policies/pol-2741")
                .with_json_body(&decision)
                .unwrap()
        }
    })
    .await;
    std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", at.port()));
    (pcf, seen)
}

async fn asks(supi: &str, psi: u8, dnn: &str) -> SbiResponse {
    let mut request = create(supi, psi, 1, 1, "status", "INITIAL_REQUEST");
    let mut body: Value = serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
    body["dnn"] = dnn.into();
    request.http.content = Some(body.to_string());
    let answer = handle_sm_context_create(&request).await;
    side_effects_settled().await;
    answer
}

fn session(supi: &str, psi: u8) -> (String, context::PolicyBinding) {
    let held = contexts_of(supi);
    held.into_iter()
        .find(|(_, b)| b.psi == psi)
        .expect("the session")
}

/// The one flow of a Setup Request Transfer: its 5QI and rates.
fn only_flow(transfer: &SetupRequestView) -> (u8, Option<(u64, u64, u64, u64)>) {
    assert_eq!(transfer.flows.len(), 1);
    let qos = &transfer.flows[0].1;
    (qos.five_qi.expect("a 5QI"), qos.gbr)
}

/// The octets after the QFI of a QoS flow description with 5QI `five_qi` and [`RATES`]
/// (TS 24.501 Figure 9.11.4.12.2): created, with 5 parameters.
fn described(five_qi: u8) -> Vec<u8> {
    let mut out = vec![0x20, 0x45, 1, 1, five_qi];
    for (id, mbps) in [(2, 1), (3, 2), (4, 3), (5, 4)] {
        out.extend([id, 3, 6, 0, mbps]);
    }
    out
}

/// A DNN's name gives no 5QI: the PCF's is the flow's. A GBR one is at the UPF, the NG-RAN and
/// the UE with its rates, also in the transfers built again; a
/// GBR 5QI without rates refuses the session, and the policy is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pcf_decides_the_default_5qi_2741() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    // Not for a session with a PCF.
    default_flow::configure(xr_flows());
    let supi = "imsi-001010000027410";
    let non_gbr = json!({ "5qi": 9, "arp": { "priorityLevel": 8 } });
    for (psi, qos, five_qi, rates) in [(5, non_gbr, 9, None), (6, gbr(1), 1, RATES)] {
        let (server, _) = pcf_giving_2741(qos).await;
        upf.clear_seen();
        let made = asks(supi, psi, "xr").await;
        assert_eq!(made.status, 201);
        let (reference, held) = session(supi, psi);
        assert_eq!(held.five_qi, five_qi);
        let n2 = part(&made, "n2SmInfo").expect("the transfer");
        let sent = setup_request(&n2);
        assert_eq!(only_flow(&sent), (five_qi, rates));
        // With a non-GBR flow alone (TS 38.413 §9.3.4.1).
        assert_eq!(sent.ambr.is_some(), rates.is_none());
        let n1 = part(&made, "n1SmMsg").expect("the accept");
        let holds = |part: &[u8]| n1.windows(part.len()).any(|w| w == part);
        assert_eq!(holds(&described(five_qi)), rates.is_some(), "{n1:02x?}");
        let qers = qers_2315(&upf.establishment_bodies()[0], CREATE_QER);
        let ambr = (1, Some((30_000, 70_000)));
        let own = (2, Some((3_000, 4_000)));
        match rates {
            Some(_) => assert_eq!(qers, [ambr, own]),
            None => assert_eq!(qers, [ambr]),
        }
        let named = if rates.is_some() { 2 } else { 1 };
        for pdr in [1, 2] {
            let pdr = created_pdr(&upf.establishment_bodies()[0], pdr).expect("the PDR");
            assert_eq!(pdr.2, [named]);
        }
        assert_eq!(held.pcc_sdf_flow.unwrap().qer_id, named);
        let again = [
            activation_response(&reference),
            handover_preparing_response(&reference, None),
        ];
        for resp in again {
            let n2 = part(&resp, "n2SmInfo").expect("the transfer");
            assert_eq!(only_flow(&setup_request(&n2)), (five_qi, rates));
        }
        server.stop().await.ok();
    }

    let without = json!({ "5qi": 1, "arp": { "priorityLevel": 8 } });
    let (server, seen) = pcf_giving_2741(without).await;
    upf.clear_seen();
    let refused = asks(supi, 7, "xr").await;
    assert!(refused.status >= 400, "{}", refused.status);
    assert_eq!(contexts_of(supi).len(), 2);
    assert!(upf.establishment_bodies().is_empty());
    until("the policy's deletion", || {
        let seen = seen.lock().unwrap();
        seen.iter().any(|p| p.ends_with("/pol-2741/delete"))
    })
    .await;
    server.stop().await.ok();
}

fn xr_flows() -> Vec<default_flow::GbrDefaultFlow> {
    let policy: PolicySection = serde_yaml::from_str(
        "gbr_default_flows: [{dnn: XR, five_qi: 87, arp_priority_level: 4, gfbr_ul: 1 Mbps, \
         gfbr_dl: 2 Mbps, mfbr_ul: 3 Mbps, mfbr_dl: 4 Mbps}]",
    )
    .unwrap();
    default_flow::checked(policy.gbr_default_flows).unwrap()
}

/// TS 23.501 §5.7.2.7: without a PCF the subscribed 5QI applies, but for a GBR one, and the
/// configured GBR flow of the DNN before it. A session with a GBR default flow gets no EPS
/// bearer ID (NOTE 3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_5qi_without_a_pcf_2741() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let (udm, _port, says, _calls) = udm_answering().await;
    let supi = "imsi-001010000027411";
    let mut psi = 4;
    for (configuration, subscribed, five_qi, arp, rates) in [
        (Vec::new(), 7, 7, 3, None),
        (Vec::new(), 82, 9, 3, None),
        (xr_flows(), 7, 87, 4, RATES),
    ] {
        psi += 1;
        default_flow::configure(configuration);
        let profile = json!({ "5qi": subscribed, "arp": {
            "priorityLevel": 3, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE",
        }});
        *says.lock().unwrap() = configured("xr", json!({ "5gQosProfile": profile }));
        upf.clear_seen();
        let made = asks(supi, psi, "xr").await;
        assert_eq!(made.status, 201);
        let held = session(supi, psi).1;
        assert_eq!((held.five_qi, held.arp_priority_level), (five_qi, arp));
        let n2 = part(&made, "n2SmInfo").expect("the transfer");
        assert_eq!(only_flow(&setup_request(&n2)), (five_qi, rates));
        let qers = qers_2315(&upf.establishment_bodies()[0], CREATE_QER);
        assert_eq!(qers.len(), 1 + usize::from(rates.is_some()));
    }
    stop_udm_leg();
    udm.stop().await.ok();
}

/// The EPS bearer ID is asked for with a non-GBR default flow alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gbr_default_flow_has_no_eps_bearer_id_2741() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    std::env::remove_var("PCF_URI");
    default_flow::configure(xr_flows());
    let (amf, port, posts) = super::session_release::amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let supi = "imsi-001010000027412";
    for (psi, dnn, asked) in [(5, "internet", 1), (6, "xr", 1)] {
        let mut request = create(supi, psi, 1, port, "status", "INITIAL_REQUEST");
        let content = request.http.content.as_deref().unwrap();
        let mut body: Value = serde_json::from_str(content).unwrap();
        body["dnn"] = dnn.into();
        request.http.content = Some(body.to_string());
        assert_eq!(handle_sm_context_create(&request).await.status, 201);
        side_effects_settled().await;
        let ebis = super::session_release::sent(&posts, "/assign-ebi").len();
        assert_eq!(ebis, asked, "{dnn}");
    }
    amf.stop().await.ok();
}

/// A session that got its EPS bearer ID before the default flow became a GBR one gives it to
/// nobody until the flow is a non-GBR one again: not to the NG-RAN, to the UE that takes the
/// session over, or to the AMF for a move to EPS. The session keeps it for its release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gbr_default_flow_hides_the_eps_bearer_id_2741() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let supi = "imsi-001010000027413";
    assert_eq!(asks(supi, 5, "internet").await.status, 201);
    let (reference, _) = session(supi, 5);
    for (five_qi, given) in [(9, true), (1, false), (9, true)] {
        if let Ok(ctx) = smf_self().read() {
            let mut bindings = ctx.policy_bindings.write().unwrap();
            let b = bindings.get_mut(&reference).unwrap();
            b.mapped_eps_bearer_id = Some(6);
            b.five_qi = five_qi;
            b.default_rates.merge(&gbr(five_qi));
        }
        let setup = activation_response(&reference);
        let n2 = part(&setup, "n2SmInfo").expect("the transfer");
        let e_rab_id = setup_request(&n2).flows[0].2;
        assert_eq!(e_rab_id, given.then_some(6), "5QI {five_qi}");

        let retrieved = handle_sm_context_retrieve(&reference).await;
        let body: Value = serde_json::from_str(retrieved.http.content.as_deref().unwrap()).unwrap();
        use base64::Engine as _;
        let connection = base64::engine::general_purpose::STANDARD
            .decode(body["ueEpsPdnConnection"].as_str().unwrap())
            .unwrap();
        // The APN with its length, the PDN type, the address, the QCI and the EBI.
        assert_eq!(connection.len(), 9 + 6 + usize::from(given));
        assert_eq!(connection.last() == Some(&6), given, "5QI {five_qi}");

        let takes_over = create(supi, 5, 1, 1, "status", "EXISTING_PDU_SESSION");
        let taken = handle_sm_context_create(&takes_over).await;
        assert_eq!(taken.status, 201);
        let n1 = part(&taken, "n1SmMsg").expect("the accept");
        let mapped = n1
            .windows(4)
            .any(|w| w[..2] == [gsm_build::IEI_MAPPED_EPS_BEARER_CONTEXTS, 0] && w[3] == 6 << 4);
        assert_eq!(mapped, given, "5QI {five_qi}: {n1:02x?}");
        let rates = n1.windows(25).any(|w| w == described(five_qi));
        assert_eq!(rates, !given, "5QI {five_qi}: {n1:02x?}");
        assert_eq!(session(supi, 5).1.mapped_eps_bearer_id, Some(6));
    }
}
