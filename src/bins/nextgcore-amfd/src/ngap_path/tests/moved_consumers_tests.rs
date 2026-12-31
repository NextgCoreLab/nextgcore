//! #4016: what a UE or an NG-RAN node sends goes to the NF that subscribed to it, also when that
//! NF came back at another address.

use super::*;
use crate::context::{NonUeN2InfoSubscription, PwsResponseRequest, UeN1N2InfoSubscription};
use crate::ngap_types::{GlobalRanNodeId, NrCgi, PwsCellList, PwsRestartIndication, TaiListItem};
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::test_support::{down_port, poll_until, sbi_server_on_free_port};
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::json;
use std::sync::{Arc, Mutex};

const NF: &str = "6b1d7e3c-0000-4000-8000-0000000040e1";
const SUPI: &str = "imsi-999700000401601";
const UE: u64 = 4_016_001;
const RAN_UE: u32 = 7;
const GNB: u64 = 4_016;
const PLMN: [u8; 3] = [0x00, 0xF1, 0x10];

/// Where the callbacks of this test are. The NRF is that of the process, so tasks of other tests
/// ask it too.
const CALLBACKS: &str = "/cb-4016";

/// The notifications, by their path after [`CALLBACKS`].
type Got = Arc<Mutex<Vec<String>>>;

/// The subscriptions of the test, which end with it also when it fails: one for a message of no
/// UE is found by other tests.
#[derive(Default)]
struct Subscribed {
    of_the_ue: Vec<String>,
    of_nodes: Vec<String>,
}

impl Drop for Subscribed {
    fn drop(&mut self) {
        let shared = crate::context::amf_self();
        let context = shared.read().unwrap_or_else(|e| e.into_inner());
        for id in &self.of_the_ue {
            context.n1n2_subscription_remove(SUPI, id);
        }
        for id in &self.of_nodes {
            context.non_ue_n2_subscription_remove(id);
        }
    }
}

/// The NRF and, at the same port, the NF after its restart. What the NF gets is in `Got`.
async fn nrf_and_nf() -> (nextgcore_sbi::server::SbiServer, u16, Got) {
    let (got, port) = (Got::default(), Arc::new(Mutex::new(0)));
    let (kept, at) = (got.clone(), port.clone());
    let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        let path = request.header.uri.split('?').next().unwrap_or_default();
        let answer = if path == format!("/nnrf-nfm/v1/nf-instances/{NF}") {
            let service = json!({ "scheme": "http", "ipEndPoints": [
                { "ipv4Address": "127.0.0.1", "port": *at.lock().unwrap() }] });
            let profile = json!({ "nfInstanceId": NF, "nfType": "LMF", "nfServices": [service] });
            SbiResponse::ok().with_json_body(&profile).expect("json")
        } else if let Some(callback) = path.strip_prefix(CALLBACKS) {
            kept.lock().unwrap().push(callback.to_string());
            SbiResponse::with_status(204)
        } else {
            SbiResponse::with_status(404)
        };
        async move { answer }
    })
    .await;
    *port.lock().unwrap() = addr.port();
    (server, addr.port(), got)
}

/// The next notification that arrives.
async fn next(got: &Got) -> Option<String> {
    let (limit, pause) = (Duration::from_secs(20), Duration::from_millis(20));
    poll_until(limit, pause, || async { got.lock().unwrap().pop() }).await
}

fn for_ue(id: &str, n1: Option<(&str, String)>, n2: Option<String>) -> UeN1N2InfoSubscription {
    UeN1N2InfoSubscription {
        owner: Some(NF.to_string()),
        subscription_id: id.to_string(),
        n1_message_class: n1.as_ref().map(|(class, _)| class.to_string()),
        n1_notify_callback_uri: n1.map(|(_, uri)| uri),
        n2_information_class: n2.is_some().then(|| "NRPPa".to_string()),
        n2_notify_callback_uri: n2,
        lcs_correlation_id: None,
    }
}

fn of_nodes(class: &str, uri: String) -> NonUeN2InfoSubscription {
    NonUeN2InfoSubscription {
        owner: Some(NF.to_string()),
        subscription_id: format!("sub-4016-{class}"),
        n2_information_class: class.to_string(),
        n2_notify_callback_uri: uri,
        nf_id: Some(NF.to_string()),
        notif_correlation_id: None,
        global_ran_node_gnb_ids: Vec::new(),
        an_type_list: Vec::new(),
        supported_features: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uplink_messages_reach_a_consumer_that_came_back_elsewhere_4016() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_server, port, got) = nrf_and_nf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    let _back = crate::test_support::NrfUriBack(global_context().get_nrf_uri().await);
    global_context()
        .set_nrf_uri(format!("http://127.0.0.1:{port}"))
        .await;
    crate::context::amf_context_init(64, 1024, 4096);
    let gone = down_port();
    let old = |path: &str| format!("http://127.0.0.1:{}{CALLBACKS}{path}", gone.port());

    let mut ngap = test_ngap_server().await;
    let mut ue = UeNasContext::new(UE, RAN_UE, GNB, false);
    ue.amf_ue.supi = Some(SUPI.to_string());
    ngap.ue_auth_state.insert(UE, ue);
    let areas = [("001", "01", 1)];
    insert_pws_test_gnb(&ngap, GNB, 0x4016, crate::context::RatType::Nr, &areas).await;
    let shared = crate::context::amf_self();
    let of_ue = [
        for_ue("sub-4016-lpp", Some(("LPP", old("/lpp"))), None),
        for_ue("sub-4016-updp", Some(("UPDP", old("/updp"))), None),
        // The last by its ID: a message of no UE goes to that one.
        for_ue("zzzzz-4016-nrppa", None, Some(old("/ue-nrppa"))),
    ];
    let mut subscribed = Subscribed::default();
    for subscription in of_ue {
        subscribed
            .of_the_ue
            .push(subscription.subscription_id.clone());
        let guard = shared.read().expect("context");
        assert!(guard.n1n2_subscription_add(SUPI, subscription));
    }

    // From the UE.
    ngap.forward_ul_lpp_to_lmf(GNB, UE, RAN_UE, 3, "LPP", vec![1], None)
        .await
        .expect("LPP");
    assert_eq!(next(&got).await.as_deref(), Some("/lpp"));
    ngap.forward_ul_updp_to_pcf(GNB, UE, RAN_UE, 5, vec![1])
        .await
        .expect("UE policy");
    assert_eq!(next(&got).await.as_deref(), Some("/updp"));

    // From its NG-RAN node: for the UE, and for no UE without and with a subscription for that.
    let (lmf, nrppa) = (NF.as_bytes(), vec![0x20, 0x0B, 0x00]);
    let for_the_ue = crate::gnb_pdus::uplink_ue_associated_nrppa_transport(UE, RAN_UE, lmf, &nrppa);
    let for_no_ue = crate::gnb_pdus::uplink_non_ue_associated_nrppa_transport(lmf, &nrppa);
    for pdu in [&for_the_ue, &for_no_ue] {
        ngap.process_ngap_message(GNB, pdu).await.expect("NRPPa");
        assert_eq!(next(&got).await.as_deref(), Some("/ue-nrppa"));
    }
    let of_nodes = ["NRPPa", "PWS-BCAL", "PWS-RF"].map(|c| of_nodes(c, old(&format!("/{c}"))));
    for subscription in of_nodes {
        subscribed
            .of_nodes
            .push(subscription.subscription_id.clone());
        let guard = shared.read().expect("context");
        assert!(guard.non_ue_n2_subscription_add(subscription));
    }
    ngap.process_ngap_message(GNB, &for_no_ue)
        .await
        .expect("NRPPa");
    assert_eq!(next(&got).await.as_deref(), Some("/NRPPa"));

    // The answer to a warning, and an indication of the node.
    let (message_identifier, serial_number) = (0x4016, 0x4017);
    let request = PwsResponseRequest {
        send_ran_response: true,
        nf_id: Some(NF.to_string()),
        procedure_code: 51,
    };
    shared.read().expect("context").pws_response_request_set(
        message_identifier,
        serial_number,
        request,
    );
    let answer = crate::gnb_pdus::write_replace_warning_answer(
        &crate::ngap_types::WriteReplaceWarningResponse {
            message_identifier,
            serial_number,
            broadcast_completed_area_list: None,
            criticality_diagnostics: None,
        },
    );
    ngap.process_ngap_message(GNB, &answer)
        .await
        .expect("answer");
    assert_eq!(next(&got).await.as_deref(), Some("/PWS-BCAL"));
    let restart = crate::gnb_pdus::pws_restart_indication(&PwsRestartIndication {
        cell_list: PwsCellList::Nr(vec![NrCgi {
            plmn_identity: PLMN,
            nr_cell_identity: 1,
        }]),
        global_ran_node_id: GlobalRanNodeId::GlobalGnbId {
            plmn_identity: PLMN,
            gnb_id: 0x4016,
            gnb_id_len: 32,
        },
        tai_list_for_restart: vec![TaiListItem {
            tai_plmn: PLMN,
            tai_tac: [0, 0, 1],
        }],
        emergency_area_id_list_for_restart: Vec::new(),
    });
    ngap.process_ngap_message(GNB, &restart)
        .await
        .expect("indication");
    assert_eq!(next(&got).await.as_deref(), Some("/PWS-RF"));
}
