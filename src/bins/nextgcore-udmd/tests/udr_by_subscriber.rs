//! #3511: the UDM asks a UDR that serves the subscriber. The producers are known to the whole
//! process, so this is the only test here.

use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::divided::{supis, Nrf, Peer};
use nextgcore_udmd::sbi_path::{udm_nudr_dr_send_context_get, udm_sbi_discover_and_send_nudr_dr};
use nextgcore_udmd::sdm_udr::{leg_is_made, wait_idle};
use nextgcore_udmd::{ee_amf, udm_self, UdmSdmSubscription};
use serde_json::json;

const OF_A: &str = "imsi-001010000000001";
const OF_B: &str = "imsi-001010000000501";
const OF_NOBODY: &str = "imsi-001010000000901";

async fn udr() -> Peer {
    Peer::start(|request| match request.header.method.as_str() {
        "POST" => SbiResponse::with_status(201)
            .with_header("Location", "/nudr-dr/v2/subscription-data/subs-to-notify/7"),
        _ => SbiResponse::ok().with_body("{}", "application/json"),
    })
    .await
}

fn read(ue_id: &str) -> [String; 1] {
    let path = "context-data/amf-3gpp-access";
    [format!("GET /nudr-dr/v2/subscription-data/{ue_id}/{path}")]
}

async fn the_udr_that_serves_the_subscriber_is_asked() {
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    nextgcore_udmd::test_support::init_context();
    let nrf = Nrf::start().await;
    let (a, b) = (udr().await, udr().await);
    let of = |udr: &Peer, id: &str, start: &str, end: &str, gpsi: &str| {
        let info = json!({"supiRanges": supis(start, end),
                          "gpsiRanges": [{"start": gpsi, "end": gpsi}]});
        udr.profile(id, "UDR", "nudr-dr", json!({"udrInfo": info}))
    };
    let first = of(
        &a,
        "a",
        "001010000000000",
        "001010000000499",
        "4915100000001",
    );
    let second = of(
        &b,
        "b",
        "001010000000500",
        "001010000000899",
        "4915100000002",
    );
    nrf.lists(vec![first.clone(), second.clone()]);
    let get = |ue_id: &'static str| udm_nudr_dr_send_context_get(ue_id, "amf-3gpp-access");

    for _ in 0..4 {
        for (ue_id, asked, other) in [
            (OF_A, &a, &b),
            (OF_B, &b, &a),
            ("msisdn-4915100000001", &a, &b),
            ("msisdn-4915100000002", &b, &a),
        ] {
            assert_eq!(get(ue_id).await.expect("an answer").status, 200);
            assert_eq!(asked.got(), read(ue_id));
            assert_eq!(other.got(), [""; 0], "{ue_id}");
        }
    }
    assert_eq!(nrf.searches(), 1, "the profiles are kept");
    let shared = SbiRequest::get("/nudr-dr/v2/subscription-data/shared-data");
    let shared = udm_sbi_discover_and_send_nudr_dr(0, 0, shared).await;
    assert_eq!(shared.expect("an answer").status, 200, "it is of no UE");
    a.got();
    b.got();

    // The subscription to the changes does not have the SUPI in its path.
    ee_amf::set_notify_base(Some("http://127.0.0.1:9".to_string()));
    for (supi, asked, other) in [(OF_A, &a, &b), (OF_B, &b, &a)] {
        let am_data = vec![format!("/nudm-sdm/v2/{supi}/am-data")];
        let callback = Some("http://127.0.0.1:9/cb".to_string());
        let subscription = UdmSdmSubscription::for_supi(supi, None, callback, am_data);
        let ctx = udm_self();
        ctx.read().unwrap().sdm_subscription_insert(subscription);
        assert_eq!(leg_is_made(supi).await, Ok(()));
        wait_idle().await;
        let got = asked.got();
        let made = "POST /nudr-dr/v2/subscription-data/subs-to-notify";
        assert_eq!(
            got.iter().filter(|line| *line == made).count(),
            1,
            "{got:?}"
        );
        assert_eq!(other.got(), [""; 0], "{supi}");
    }

    // Nobody serves it: the NRF is asked once more, and no UDR.
    std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
    std::env::set_var("UDR_SBI_PORT", a.addr.port().to_string());
    assert_eq!(nrf.searches(), 0);
    for _ in 0..3 {
        let why = get(OF_NOBODY).await.expect_err("nobody serves it");
        assert!(why.contains("serves the subscriber"), "{why}");
        assert!(!why.contains("imsi"), "{why}");
    }
    assert_eq!(nrf.searches(), 1, "and then not for a while");
    assert_eq!((a.got(), b.got()), (vec![], vec![]));

    // The UDR is gone. The pause above does not stop the search for one of the others.
    b.stop().await;
    get(OF_B).await.expect_err("nothing answers");
    assert_eq!(a.got(), [""; 0], "it does not serve the subscriber");
    let stand_in = udr().await;
    let third = of(
        &stand_in,
        "c",
        "001010000000500",
        "001010000000899",
        "4915100000002",
    );
    nrf.lists(vec![first, second, third]);
    assert_eq!(get(OF_B).await.expect("an answer").status, 200);
    assert_eq!(stand_in.got(), read(OF_B));
    assert_eq!(a.got(), [""; 0]);
    assert_eq!(get(OF_A).await.expect("an answer").status, 200);
    assert_eq!(a.got(), read(OF_A));

    a_udr_without_subscription_data_is_not_asked(&nrf, &a, &stand_in).await;
}

/// #3599: `stand_in` serves everybody, and `other` has policy data only.
async fn a_udr_without_subscription_data_is_not_asked(nrf: &Nrf, other: &Peer, stand_in: &Peer) {
    let of = |udr: &Peer, id: &str, info: serde_json::Value| {
        udr.profile(id, "UDR", "nudr-dr", json!({ "udrInfo": info }))
    };
    let policies = of(other, "p", json!({"supportedDataSets": ["POLICY"]}));
    let get = || udm_nudr_dr_send_context_get(OF_A, "amf-3gpp-access");
    let ctx = nextgcore_sbi::context::global_context();
    for info in [json!({"supportedDataSets": ["SUBSCRIPTION"]}), json!({})] {
        ctx.clear_nf_instances().await;
        nrf.lists(vec![policies.clone(), of(stand_in, "s", info)]);
        for _ in 0..4 {
            assert_eq!(get().await.expect("an answer").status, 200);
            assert_eq!(stand_in.got(), read(OF_A));
        }
    }

    // Without another one the request fails. The address could be that of such a UDR.
    ctx.clear_nf_instances().await;
    nrf.lists(vec![policies]);
    std::env::set_var("UDR_SBI_PORT", stand_in.addr.port().to_string());
    let why = get().await.expect_err("there is none");
    assert_eq!(
        why,
        "none of the 1 known UDRs has the data set SUBSCRIPTION"
    );
    assert_eq!((other.got(), stand_in.got()), (vec![], vec![]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udr_that_serves_the_subscriber_is_asked_3511() {
    let test = Box::pin(the_udr_that_serves_the_subscriber_is_asked());
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("no hang");
}
