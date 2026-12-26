//! #3511: the UDM of a session is one that serves the subscriber. The NRF is known to the whole
//! process, so [`in_a_process_of_its_own_3511`] runs alone in one.

use nextgcore_sbi::test_support::divided::{supis, Nrf, Peer};

use super::*;

const OF_A: &str = "imsi-001010000000001";
const OF_B: &str = "imsi-001010000000501";
const OF_NOBODY: &str = "imsi-001010000000901";

#[tokio::test]
async fn the_udm_that_serves_the_subscriber_is_asked_3511() {
    let run = tokio::task::spawn_blocking(|| {
        let test = "tests::udm_by_subscriber::in_a_process_of_its_own_3511";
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

async fn udm() -> Peer {
    Peer::start(|request| {
        let uri = &request.header.uri;
        match request.header.method.as_str() {
            "PUT" => SbiResponse::with_status(201),
            "POST" => SbiResponse::with_status(201).with_header("Location", format!("{uri}/s1")),
            "GET" if uri.ends_with("/sm-data") => SbiResponse::ok()
                .with_json_body(&sm_data_with("40 Mbps", "80 Mbps", 6))
                .unwrap(),
            "GET" => SbiResponse::with_status(404),
            _ => SbiResponse::with_status(204),
        }
    })
    .await
}

#[tokio::test]
#[ignore = "the_udm_that_serves_the_subscriber_is_asked_3511 runs it"]
async fn in_a_process_of_its_own_3511() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _restore = crate::context::AmbientRestore::new(&state);
    udm::set_for_test(true);
    let nrf = Nrf::start().await;
    let (a, b) = (udm().await, udm().await);
    std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
    std::env::set_var("UDM_SBI_PORT", a.addr.port().to_string());
    let of = |udm: &Peer, id: &str, start: &str, end: &str| {
        let info = serde_json::json!({ "udmInfo": { "supiRanges": supis(start, end) } });
        let mut profile = udm.profile(id, "UDM", "nudm-sdm", info);
        let mut uecm = profile["nfServices"][0].clone();
        uecm["serviceName"] = "nudm-uecm".into();
        profile["nfServices"].as_array_mut().unwrap().push(uecm);
        profile
    };
    let first = of(&a, "a", "001010000000000", "001010000000499");
    let second = of(&b, "b", "001010000000500", "001010000000899");
    nrf.lists(vec![first, second]);

    let register = |supi| {
        let plmn = Some(("001", "01"));
        udm::register_as_serving_smf(supi, 9, "internet", 1, None, plmn, Default::default(), None)
    };
    let read = |supi| udm::fetch_sm_data(supi, "internet", 1, Some("010203"), None);
    let subscribe =
        |supi| udm::subscribe_sm_data(supi, "http://smf.example/cb", "internet", 1, None, true);
    for _ in 0..4 {
        for (supi, asked, other) in [(OF_A, &a, &b), (OF_B, &b, &a)] {
            assert!(register(supi).await);
            assert!(matches!(read(supi).await, Ok(Some(_))));
            let subscription = subscribe(supi).await.expect("subscribed");
            assert!(udm::unsubscribe_sm_data(supi, &subscription).await);
            assert!(udm::deregister_serving_smf(supi, 9).await);
            let dnn = fetch_subscribed_default_dnn(supi, 1, None).await;
            assert!(matches!(dnn, Err(DefaultDnnError::SdmAnswerUnusable(_))));
            assert_eq!(asked.got().len(), 6);
            assert_eq!(other.got(), [""; 0], "{supi}");
        }
    }
    nrf.searches();

    // None serves this one, and the UDM of the environment is not asked.
    let refused = read(OF_NOBODY).await;
    assert!(matches!(refused, Err(udm::SmDataError::Unavailable)));
    let dnn = fetch_subscribed_default_dnn(OF_NOBODY, 1, None).await;
    assert!(matches!(dnn, Err(DefaultDnnError::NoUdmEndpoint)));
    assert!(!register(OF_NOBODY).await);
    assert!(subscribe(OF_NOBODY).await.is_none());
    assert_eq!((a.got(), b.got()), (vec![], vec![]));
    assert_eq!(nrf.searches(), 4);

    // An NRF that knows no UDM at all leaves it to the environment, as before.
    nrf.lists(vec![]);
    assert!(matches!(read(OF_NOBODY).await, Ok(Some(_))));
    assert_eq!(a.got().len(), 1);
}
