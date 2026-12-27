//! #3532: a producer that cannot be reached, and another one that gets the request in its
//! place. The resource is at that one, also when the first one is back. The producers are known
//! to the whole process, so [`in_a_process_of_its_own_3532`] runs alone in one.

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::divided::{Nrf, Peer};
use nextgcore_sbi::test_support::down_port;

use super::*;
use crate::sbi_path::{
    amf_nrf_discover, call_ausf_5g_aka_confirm, call_ausf_authenticate_with_resync,
    call_pcf_am_policy_create, call_pcf_am_policy_delete, call_pcf_ue_policy_create,
    call_pcf_ue_policy_delete, call_udm_sdm_subscribe, call_udm_sdm_unsubscribe,
};

const SUPI: &str = "imsi-001010000003532";
const SUCI: &str = "suci-0-001-01-0-0-0-3532";

#[tokio::test]
async fn a_resource_is_at_the_producer_that_answered_3532() {
    let run = tokio::task::spawn_blocking(|| {
        let test = "ngap_path::tests::answering_producer_tests::in_a_process_of_its_own_3532";
        std::process::Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .output()
            .expect("it runs")
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
}

/// Takes every request.
fn answer(request: &SbiRequest) -> SbiResponse {
    let json = |status, body: serde_json::Value| {
        SbiResponse::with_status(status)
            .with_json_body(&body)
            .unwrap()
    };
    match request.header.method.as_str() {
        "POST" => json(
            201,
            serde_json::json!({ "authType": "5G_AKA", "5gAuthData": {
                "rand": "00".repeat(16), "autn": "00".repeat(16), "hxresStar": "00".repeat(16),
            }}),
        )
        .with_header("Location", format!("{}/made", request.header.uri)),
        "PUT" => json(
            200,
            serde_json::json!({ "authResult": "AUTHENTICATION_FAILURE" }),
        ),
        _ => SbiResponse::with_status(204),
    }
}

#[derive(Clone, Copy, Debug)]
enum Resource {
    AmPolicy,
    UePolicy,
    SdmSubscription,
    Authentication,
}

impl Resource {
    fn service(self) -> (&'static str, &'static str) {
        match self {
            // The PCF of the UE policy is found as the one of the AM policy, and is asked for
            // another service of it.
            Self::AmPolicy => ("PCF", "npcf-am-policy-control"),
            Self::UePolicy => ("PCF", "npcf-ue-policy-control"),
            Self::SdmSubscription => ("UDM", "nudm-sdm"),
            Self::Authentication => ("AUSF", "nausf-auth"),
        }
    }

    /// Make it at `producer`. Its ID, and where the AMF says that it is.
    async fn make(self, producer: &Producer) -> (String, (String, u16)) {
        match self {
            Self::AmPolicy => {
                let made = call_pcf_am_policy_create(producer, &serde_json::json!({})).await;
                let (id, _, at) = made.expect("made");
                (id, at)
            }
            Self::UePolicy => {
                let made = call_pcf_ue_policy_create(
                    producer, SUPI, "001", "01", "001", "01", "2a0311", None, "token",
                );
                made.await.expect("made")
            }
            Self::SdmSubscription => {
                let made = call_udm_sdm_subscribe(producer, SUPI, "amf", "token").await;
                let (id, at) = made.expect("made");
                (id, at.expect("the UDM is known"))
            }
            Self::Authentication => {
                let name = "5G:mnc001.mcc001.3gppnetwork.org";
                let plmn = PlmnId::new("001", "01");
                let made = call_ausf_authenticate_with_resync(producer, SUCI, name, &plmn, None);
                let (made, at) = made.await.expect("made");
                (made.auth_ctx_id().to_string(), at)
            }
        }
    }

    /// The next request about it, to `at`.
    async fn go_on(self, id: &str, (host, port): (&str, u16)) {
        match self {
            Self::AmPolicy => call_pcf_am_policy_delete(host, port, id).await,
            Self::UePolicy => call_pcf_ue_policy_delete(host, port, id).await,
            Self::SdmSubscription => {
                let udm = Producer::At(host.to_string(), port);
                call_udm_sdm_unsubscribe(&udm, SUPI, id).await
            }
            Self::Authentication => {
                let plmn = PlmnId::new("001", "01");
                let confirmed = call_ausf_5g_aka_confirm(host, port, &plmn, id, &[0; 16]);
                confirmed.await.map(|_| ())
            }
        }
        .expect("taken");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a_resource_is_at_the_producer_that_answered_3532 runs it"]
async fn in_a_process_of_its_own_3532() {
    let nrf = Nrf::start().await;
    for resource in [
        Resource::AmPolicy,
        Resource::UePolicy,
        Resource::SdmSubscription,
        Resource::Authentication,
    ] {
        let (nf_type, service) = resource.service();
        let (first, second) = (down_port(), Peer::start(answer).await);
        let profile = |id: &str, port: u16| {
            let mut profile = second.profile(id, nf_type, service, serde_json::json!({}));
            profile["nfServices"][0]["ipEndPoints"][0]["port"] = port.into();
            profile
        };
        nrf.lists(vec![
            profile(&format!("{resource:?}-1"), first.port()),
            profile(&format!("{resource:?}-2"), second.addr.port()),
        ]);
        amf_nrf_discover(nf_type, service).await.expect("found");

        let selected = Producer::At("127.0.0.1".to_string(), first.port());
        let (id, at) = resource.make(&selected).await;
        let second_at = ("127.0.0.1".to_string(), second.addr.port());
        assert_eq!(at, second_at, "{resource:?}");
        assert_eq!(second.got().len(), 1, "{resource:?}");

        // The first one is back, and does not know the resource.
        let back = SbiServer::on_listener(SbiServerConfig::new(first.addr()), first.listen());
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let starts = back.start(move |request: SbiRequest| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let answer = answer(&request);
            async move { answer }
        });
        starts.await.expect("it is back");
        resource.go_on(&id, (&at.0, at.1)).await;
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
        let got = second.got();
        assert!(got.len() == 1 && got[0].contains(&id), "{got:?}");
        back.stop().await.expect("stop");
    }
}
