//! #3412: the shared delivery of NG-RAN nodes, from the AMF's own Distribution Setup and
//! Release code to this MB-SMF and a stand-in MB-UPF.

use crate::n4mb_change_test::{has_tunnels, tunnel};
use crate::n4mb_restore_test::{created, wait, with_mb_upf};
use crate::{mbsmf_sbi_request_handler, mbsmf_self, TEST_CONTEXT, TEST_N4MB_NODE};
use nextgcore_amfd::context::PlmnId;
use nextgcore_amfd::mbs_broadcast::RanNode;
use nextgcore_amfd::mbs_distribution::{DistributionRequest, Procedure};
use nextgcore_amfd::ngap_mcast::{NgapMcastContext, Tmgi};
use nextgcore_ngap_gen::generated as g;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

const SERVICE_ID: u32 = 0x34_1251;

fn tmgi() -> Tmgi {
    Tmgi::new(SERVICE_ID, [0x00, 0xF1, 0x10])
}

fn session_id() -> g::MBS_SessionID {
    g::MBS_SessionID {
        tmgi: g::TMGI([&tmgi().mbs_service_id[..], &tmgi().plmn_id[..]].concat()),
        nid: None,
        ie_extensions: None,
    }
}

/// The end of the N3mb tunnel at gNB 10.0.0.`gnb`.
fn n3mb(gnb: u8) -> Option<g::UPTransportLayerInformation> {
    let address = u32::from_be_bytes([10, 0, 0, gnb]);
    let bits = (0..32).rev().map(|bit| address >> bit & 1 == 1);
    Some(g::UPTransportLayerInformation::GTPTunnel(g::GTPTunnel {
        transport_layer_address: g::TransportLayerAddress(bits.collect()),
        gtp_teid: g::GTP_TEID(vec![0, 0, 0, gnb]),
        ie_extensions: None,
    }))
}

/// Have gNB `gnb` ask for `procedure`, and return the AMF's answer to it.
async fn ask(amf: &Arc<NgapMcastContext>, gnb: u8, procedure: Procedure) -> g::NGAP_PDU {
    let transfer = match procedure {
        Procedure::Setup => {
            nextgcore_ngap_gen::encode_contained(&g::MBS_DistributionSetupRequestTransfer {
                mbs_session_id: session_id(),
                mbs_area_session_id: None,
                shared_ngu_unicast_tnl_information: n3mb(gnb),
                ie_extensions: None,
            })
        }
        Procedure::Release => {
            nextgcore_ngap_gen::encode_contained(&g::MBS_DistributionReleaseRequestTransfer {
                mbs_session_id: session_id(),
                mbs_area_session_id: None,
                shared_ngu_unicast_tnl_information: n3mb(gnb),
                cause: g::Cause::RadioNetwork(g::CauseRadioNetwork(0)),
                ie_extensions: None,
            })
        }
    }
    .expect("encodes");
    let node = RanNode {
        plmn: PlmnId::new("001", "01"),
        gnb_id: gnb.into(),
        gnb_id_len: 24,
    };
    let request = DistributionRequest {
        procedure,
        tmgi: tmgi(),
        area_session_id: None,
        transfer,
    };
    amf.distribution_request(gnb.into(), node, request);
    for _ in 0..1000 {
        if let Some((to, pdu)) = amf.distribution.take_answers().pop() {
            assert_eq!(to, u64::from(gnb));
            return nextgcore_ngap_gen::decode(&pdu).expect("decodes");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("no answer");
}

fn is_set_up(answer: &g::NGAP_PDU) -> bool {
    matches!(answer, g::NGAP_PDU::SuccessfulOutcome(m)
        if matches!(m.value, g::SuccessfulOutcomeValue::Id_DistributionSetup(_)))
}

/// Each gNB gets the data by its tunnel until it ends the shared delivery. The release of
/// the last one carries the leave indication of the AMF, and is done as well.
#[tokio::test]
async fn the_gnbs_of_the_amf_get_a_multicast_session() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    with_mb_upf(|upf, pfcp| async move {
        let context = mbsmf_self();
        // This MB-SMF, and the NRF that knows it.
        let (_mbsmf, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let handled = async move { mbsmf_sbi_request_handler(request).await };
            TEST_N4MB_NODE.scope(pfcp.clone(), TEST_CONTEXT.scope(context.clone(), handled))
        })
        .await;
        let (_nrf, nrf) = sbi_server_on_free_port(move |_: SbiRequest| async move {
            let service = json!({ "serviceName": "nmbsmf-mbssession", "ipEndPoints": [
                { "ipv4Address": "127.0.0.1", "port": addr.port() }] });
            let profile = json!({ "nfInstanceId": "00000000-3412-4000-8000-000000000001",
                "nfType": "MB_SMF", "nfServices": [service] });
            SbiResponse::with_status(200)
                .with_json_body(&json!({ "nfInstances": [profile] }))
                .unwrap()
        })
        .await;
        let amf = Arc::new(NgapMcastContext::new());
        amf.distribution.use_nrf_for_test(&format!("http://{nrf}"));

        // The session does not exist yet.
        assert!(!is_set_up(&ask(&amf, 1, Procedure::Setup).await));
        created("341251", "MULTICAST").await;
        for gnb in [1, 2] {
            let answer = ask(&amf, gnb, Procedure::Setup).await;
            assert!(is_set_up(&answer), "{answer:?}");
        }
        has_tunnels(&upf, &[tunnel(1, 1), tunnel(2, 2)]).await;
        assert_eq!(amf.distribution.nodes(&tmgi(), None).len(), 2);

        ask(&amf, 1, Procedure::Release).await;
        has_tunnels(&upf, &[tunnel(2, 2)]).await;
        ask(&amf, 2, Procedure::Release).await;
        has_tunnels(&upf, &[]).await;
        let nodes = || {
            mbsmf_self().read().unwrap().all_sessions()[0]
                .ran_nodes
                .len()
        };
        wait(|| nodes() == 0).await;
        assert!(amf.distribution.nodes(&tmgi(), None).is_empty());

        // A gNB that the AMF lost is still stored here. It goes when the AMF leaves.
        for gnb in [1, 2] {
            ask(&amf, gnb, Procedure::Setup).await;
        }
        amf.distribution.keep_only(&[2].into());
        assert_eq!(nodes(), 2);
        ask(&amf, 2, Procedure::Release).await;
        assert_eq!(nodes(), 0);
        has_tunnels(&upf, &[]).await;
    })
    .await;
}
