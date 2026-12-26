//! #3511: the AUSF asks a UDM that serves the subscriber. The producers are known to the whole
//! process, so this is the only test here.

use std::time::Duration;

use nextgcore_ausfd::{ausf_context_init, handle_5g_aka_confirmation, handle_ue_authentication};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::search_again::BACK_OFF;
use nextgcore_sbi::test_support::divided::{supis, Nrf, Peer};
use serde_json::{json, Value};

const RES_STAR: &str = "0123456789abcdef0123456789abcdef";
const OF_A: &str = "imsi-001010000000001";
const OF_B: &str = "imsi-001010000000501";
const OF_NOBODY: &str = "imsi-001010000000901";

async fn udm(supi: &'static str) -> Peer {
    Peer::start(move |request| {
        if request.header.uri.ends_with("/auth-events") {
            let event = format!("{}/e1", request.header.uri);
            return SbiResponse::with_status(201).with_header("Location", event);
        }
        let vector = json!({
            "authType": "5G_AKA",
            "supi": supi,
            "authenticationVector": {
                "avType": "5G_HE_AKA", "rand": "00".repeat(16),
                "autn": "00000000000080000000000000000000",
                "xresStar": RES_STAR, "kausf": "11".repeat(32),
            },
        });
        SbiResponse::ok().with_json_body(&vector).unwrap()
    })
    .await
}

async fn authenticate(id: &str, routing_indicator: Option<Value>) -> SbiResponse {
    let mut body = json!({
        "supiOrSuci": id,
        "servingNetworkName": "5G:mnc001.mcc001.3gppnetwork.org",
    });
    if let Some(routing_indicator) = routing_indicator {
        body["routingIndicator"] = routing_indicator;
    }
    handle_ue_authentication(&SbiRequest::default().with_json_body(&body).unwrap()).await
}

fn cause(response: &SbiResponse) -> String {
    let body = response.http.content.as_deref().expect("a body");
    let body: Value = serde_json::from_str(body).expect("JSON");
    body["cause"].as_str().unwrap_or_default().to_string()
}

fn vector_of(id: &str) -> Vec<String> {
    let path = "security-information/generate-auth-data";
    vec![format!("POST /nudm-ueau/v1/{id}/{path}")]
}

async fn the_udm_that_serves_the_subscriber_is_asked() {
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    ausf_context_init(64);
    let nrf = Nrf::start().await;
    let (a, b) = (udm(OF_A).await, udm(OF_B).await);
    let of = |udm: &Peer, id: &str, start: &str, end: &str, indicators: &[&str]| {
        let info = json!({"supiRanges": supis(start, end), "routingIndicators": indicators});
        udm.profile(id, "UDM", "nudm-ueau", json!({"udmInfo": info}))
    };
    let first = of(&a, "a", "001010000000000", "001010000000499", &["12"]);
    let second = of(&b, "b", "001010000000500", "001010000000899", &["34"]);
    nrf.lists(vec![first.clone(), second.clone()]);

    // By the SUPI, by the Routing Indicator of the SUCI, and by that of the AMF.
    let suci = |indicator: &str| format!("suci-0-001-01-{indicator}-1-27-ab12");
    for _ in 0..4 {
        for (id, given, asked, other) in [
            (OF_A.to_string(), None, &a, &b),
            (OF_B.to_string(), None, &b, &a),
            (suci("12"), None, &a, &b),
            (suci("34"), None, &b, &a),
            (OF_B.to_string(), Some(json!("34")), &b, &a),
            (OF_B.to_string(), Some(json!("0")), &b, &a),
        ] {
            assert_eq!(authenticate(&id, given).await.status, 201, "{id}");
            assert_eq!(asked.got(), vector_of(&id));
            assert_eq!(other.got(), [""; 0], "{id}");
        }
    }
    assert_eq!(nrf.searches(), 1, "the profiles are kept");
    let default = authenticate(&suci("0"), None).await;
    assert_eq!(default.status, 201, "any UDM serves the default one");
    assert_eq!(a.got().len() + b.got().len(), 1);

    for wrong in [
        json!("12345"),
        json!(""),
        json!("1x"),
        json!(12),
        json!(null),
    ] {
        let refused = authenticate(OF_A, Some(wrong.clone())).await;
        assert_eq!(refused.status, 400, "{wrong}");
        assert_eq!(cause(&refused), "OPTIONAL_IE_INCORRECT");
    }

    // Nobody serves it: the NRF is asked once more, and no UDM.
    std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
    std::env::set_var("UDM_SBI_PORT", a.addr.port().to_string());
    let of_nobody = [
        (OF_NOBODY.to_string(), None),
        (suci("56"), None),
        (OF_A.to_string(), Some(json!("34"))),
    ];
    nrf.searches();
    let mut requests = tokio::task::JoinSet::new();
    for (id, given) in (0..10).flat_map(|_| of_nobody.clone()) {
        requests.spawn(async move { authenticate(&id, given).await });
    }
    while let Some(failed) = requests.join_next().await {
        let failed = failed.unwrap();
        assert_eq!(failed.status, 504);
        assert_eq!(cause(&failed), "UPSTREAM_SERVER_ERROR");
    }
    assert_eq!(nrf.searches(), 1, "one for all of them");
    assert_eq!((a.got(), b.got()), (vec![], vec![]));

    // A UDM that registers now is found with the next search.
    let new = udm(OF_NOBODY).await;
    let range = ("001010000000900", "001010000000950");
    let fourth = of(&new, "d", range.0, range.1, &["56"]);
    nrf.lists(vec![first.clone(), second.clone(), fourth]);
    assert_eq!(authenticate(OF_NOBODY, None).await.status, 504);
    assert_eq!(nrf.searches(), 0);
    tokio::time::pause();
    tokio::time::advance(BACK_OFF).await;
    tokio::time::resume();
    for id in [suci("56"), OF_NOBODY.to_string()] {
        assert_eq!(authenticate(&id, None).await.status, 201);
        assert_eq!(new.got(), vector_of(&id));
    }
    assert_eq!(nrf.searches(), 1);
    nrf.lists(vec![first.clone(), second.clone()]);

    // The result goes to a UDM that serves the UE, by its SUPI or the Routing Indicator.
    for _ in 0..4 {
        for (id, supi, asked, other) in [
            (suci("34"), OF_B, &b, &a),
            (OF_A.to_string(), OF_A, &a, &b),
            (OF_B.to_string(), OF_B, &b, &a),
        ] {
            let started = authenticate(&id, None).await;
            let location = started.http.get_header("Location").expect("Location");
            let ctx_id = location.rsplit('/').next().unwrap().to_string();
            asked.got();
            let confirmation = json!({ "resStar": RES_STAR });
            let confirmation = SbiRequest::default().with_json_body(&confirmation).unwrap();
            let confirmed = handle_5g_aka_confirmation(&ctx_id, &confirmation).await;
            assert_eq!(confirmed.status, 200);
            let told = loop {
                match (asked.got(), other.got()) {
                    (got, wrong) if got.is_empty() && wrong.is_empty() => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    told => break told,
                }
            };
            let event = format!("POST /nudm-ueau/v1/{supi}/auth-events");
            assert_eq!(told, (vec![event], vec![]), "{id}");
        }
    }

    b.stop().await;
    let failed = authenticate(OF_B, None).await;
    assert_eq!(failed.status, 504);
    assert_eq!(a.got(), [""; 0], "it does not serve the subscriber");
    let stand_in = udm(OF_B).await;
    let third = of(
        &stand_in,
        "c",
        "001010000000500",
        "001010000000999",
        &["34"],
    );
    nrf.lists(vec![first, second, third]);
    for id in [OF_B, OF_NOBODY] {
        assert_eq!(authenticate(id, None).await.status, 201);
        assert_eq!(stand_in.got(), vector_of(id));
    }
    assert_eq!(a.got(), [""; 0]);
}

#[tokio::test]
async fn the_udm_that_serves_the_subscriber_is_asked_3511() {
    let test = Box::pin(the_udm_that_serves_the_subscriber_is_asked());
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("no hang");
}
