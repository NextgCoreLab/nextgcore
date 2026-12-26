//! #3511: the consent of a user is read at a UDM that serves the user. The NWDAF uses the same
//! library code.

use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::test_support::divided::{supis, Nrf, Peer};
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::user_consent::{Consumer, UserConsents, ANALYTICS};
use serde_json::json;

const OF_A: &str = "imsi-001010000000001";
const OF_B: &str = "imsi-001010000000501";
const OF_NOBODY: &str = "imsi-001010000000901";

async fn udm(supi: &'static str) -> Peer {
    Peer::start(move |request| {
        let uri = &request.header.uri;
        let body = match request.header.method.as_str() {
            "POST" => {
                let made =
                    SbiResponse::with_status(201).with_header("Location", format!("{uri}/7"));
                return made.with_json_body(&json!({})).unwrap();
            }
            _ if uri.ends_with("/id-translation-result") => json!({ "supi": supi }),
            _ => json!({"userConsentPerPurposeList": {"ANALYTICS": "CONSENT_GIVEN"}}),
        };
        SbiResponse::ok().with_json_body(&body).unwrap()
    })
    .await
}

#[tokio::test]
async fn the_udm_that_serves_the_user_is_asked_3511() {
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    let nrf = Nrf::start().await;
    let (a, b) = (udm(OF_A).await, udm(OF_B).await);
    let of = |udm: &Peer, id: &str, supi: (&str, &str), gpsi: (&str, &str)| {
        let info =
            json!({"supiRanges": supis(supi.0, supi.1), "gpsiRanges": supis(gpsi.0, gpsi.1)});
        udm.profile(id, "UDM", "nudm-sdm", json!({ "udmInfo": info }))
    };
    let first = of(
        &a,
        "a",
        ("001010000000000", "001010000000499"),
        ("100", "199"),
    );
    let second = of(
        &b,
        "b",
        ("001010000000500", "001010000000899"),
        ("200", "299"),
    );
    nrf.lists(vec![first.clone(), second.clone()]);
    let consumer = Consumer {
        nrf_uri: format!("http://{}", nrf.peer.addr),
        nf_type: NfType::Dccf,
        nf_instance_id: "dccf-1".into(),
        callback: "http://dccf.example/cb/sdm-notify".into(),
        oauth2: None,
    };
    let consents = UserConsents::new(consumer, Box::new(|_, _| {}));

    for (supi, gpsi, asked, other) in [(OF_A, "msisdn-150", &a, &b), (OF_B, "msisdn-250", &b, &a)] {
        assert!(consents.granted(supi, ANALYTICS).await, "{supi}");
        assert_eq!(consents.supi_of(gpsi).await, Ok(Some(supi.to_string())));
        let user = format!("/nudm-sdm/v2/{supi}");
        let read = format!("GET {user}/uc-data");
        assert_eq!(
            asked.got(),
            [
                read.clone(),
                format!("POST {user}/sdm-subscriptions"),
                read,
                format!("GET /nudm-sdm/v2/{gpsi}/id-translation-result"),
            ]
        );
        assert_eq!(other.got(), [""; 0], "{supi}");
    }
    assert_eq!(nrf.searches(), 1, "the profiles are kept");

    // None serves this one: no consent, and no UDM is asked. The NRF is, for a new one.
    assert_eq!(consents.answer(OF_NOBODY, ANALYTICS).await, None);
    assert!(consents.supi_of("msisdn-350").await.is_err());
    assert_eq!(nrf.searches(), 2);
    assert_eq!((a.got(), b.got()), (vec![], vec![]));
    let c = udm(OF_NOBODY).await;
    let third = of(
        &c,
        "c",
        ("001010000000900", "001010000000999"),
        ("300", "399"),
    );
    nrf.lists(vec![first, second, third]);
    assert_eq!(
        consents.supi_of("msisdn-350").await,
        Ok(Some(OF_NOBODY.to_string()))
    );
    assert_eq!(c.got().len(), 1);
}
