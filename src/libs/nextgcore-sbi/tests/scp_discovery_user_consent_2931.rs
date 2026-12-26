//! #2931: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDM that has the consent of a
//! user, and the subscription to changes stays at the UDM that made it. The setting is read once
//! in a process, so this is the only test here.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::bound_listener;
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::user_consent::{Consumer, UserConsents, ANALYTICS};

const SUPI: &str = "imsi-001010000002931";
const UDM: &str = "http://udm-a.invalid:81";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn from_udm(status: u16) -> SbiResponse {
    SbiResponse::with_status(status).with_header("3gpp-Sbi-Target-apiRoot", UDM)
}

fn given() -> SbiResponse {
    let consents = r#"{"userConsentPerPurposeList":{"ANALYTICS":"CONSENT_GIVEN"}}"#;
    from_udm(200).with_body(consents, "application/json")
}

fn no_udm() -> SbiResponse {
    let problem = r#"{"status":400,"cause":"NF_DISCOVERY_FAILURE"}"#;
    SbiResponse::with_status(400)
        .with_body(problem, "application/problem+json")
        .with_header("Server", "SCP-scp1.5gc.local")
}

async fn the_scp_finds_the_udm() {
    let answers = Arc::new(Mutex::new(Vec::<SbiResponse>::new()));
    let got = Arc::new(Mutex::new(Vec::<SbiRequest>::new()));
    let (listener, addr) = bound_listener().into_parts();
    let scp = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let (next, kept) = (answers.clone(), got.clone());
    scp.start(move |request: SbiRequest| {
        lock(&kept).push(request);
        let answer = lock(&next).remove(0);
        async move { answer }
    })
    .await
    .expect("start");
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var("NEXTGCORE_SBI_SCP", format!("http://{addr}"));
    std::env::set_var("NEXTGCORE_SBI_SCP_DISCOVERY", "scp");
    let own_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Dccf);

    let told = Arc::new(Mutex::new(0));
    let count = told.clone();
    let consumer = Consumer {
        // Nobody is there: this NF asks no NRF.
        nrf_uri: "http://nrf.invalid:80".into(),
        nf_type: NfType::Dccf,
        nf_instance_id: own_id.to_string(),
        callback: "http://dccf.example/cb/sdm-notify".into(),
        oauth2: None,
    };
    let consents = UserConsents::new(consumer, Box::new(move |_, _| *lock(&count) += 1));

    let user = format!("/nudm-sdm/v2/{SUPI}");
    let subscription = format!("{user}/sdm-subscriptions/7");
    let created = from_udm(201)
        .with_header("Location", format!("{UDM}{subscription}"))
        .with_body("{}", "application/json");
    *lock(&answers) = vec![given(), created, given()];
    assert_eq!(consents.answer(SUPI, ANALYTICS).await, Some(true));

    // An SCP that finds no UDM does not say that the user took the consent back.
    *lock(&answers) = vec![no_udm()];
    consents.age();
    assert_eq!(consents.answer(SUPI, ANALYTICS).await, None);
    assert_eq!(*lock(&told), 0);

    // The UDM says so, with a 404. The subscription ends where it was made.
    *lock(&answers) = vec![from_udm(404), from_udm(204)];
    consents.age();
    assert_eq!(consents.answer(SUPI, ANALYTICS).await, Some(false));
    assert_eq!(*lock(&told), 1);

    let got = lock(&got);
    let sent: Vec<_> = got
        .iter()
        .map(|request| {
            let header = |name: &str| request.http.get_header(name).map(String::as_str);
            let discovery = |name: &str| header(&format!("3gpp-Sbi-Discovery-{name}"));
            let target = header("3gpp-Sbi-Target-apiRoot");
            if target.is_none() {
                assert_eq!(discovery("target-nf-type"), Some("UDM"));
                assert_eq!(discovery("service-names"), Some("nudm-sdm"));
                assert_eq!(discovery("supi"), Some(SUPI));
                assert_eq!(discovery("requester-nf-type"), Some("DCCF"));
                assert_eq!(discovery("requester-nf-instance-id"), Some(own_id));
            }
            let line = &request.header;
            (line.method.as_str(), line.uri.as_str(), target)
        })
        .collect();
    let consent = format!("{user}/uc-data");
    let subscriptions = format!("{user}/sdm-subscriptions");
    let read = ("GET", consent.as_str(), None);
    let subscribe = ("POST", subscriptions.as_str(), None);
    let end = ("DELETE", subscription.as_str(), Some(UDM));
    assert_eq!(sent, [read, subscribe, read, read, read, end]);
}

#[tokio::test]
async fn the_scp_finds_the_udm_of_a_consent_2931() {
    let test = Box::pin(the_scp_finds_the_udm());
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("no hang");
}
