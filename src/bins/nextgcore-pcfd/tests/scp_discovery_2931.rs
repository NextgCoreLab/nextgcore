//! #2931: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDR. The setting is read
//! once in a process, so this is the only test here.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nextgcore_pcfd::policy_data_sub::{audit, held, look, renew, unsubscribe, Check, Stopping};
use nextgcore_pcfd::sbi_path::{
    forget_udr, pcf_self_info_set, pcf_udr_am_policy_data, pcf_udr_change_ue_policy_set,
    DocumentChange, PcfSelfInfo, UdrError,
};
use nextgcore_pcfd::udr_required;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::bound_listener;
use nextgcore_sbi::types::NfType;

const SUPI: &str = "imsi-001010000002931";
const UDR: &str = "http://udr-a.invalid:81";
const UDR_ID: &str = "29310000-0000-4000-8000-00000000000d";
const SUBSCRIPTIONS: &str = "/nudr-dr/v2/policy-data/subs-to-notify";

/// Requests to an SCP or an NRF, and its next answers. Without one left it is 500.
#[derive(Clone, Default)]
struct Peer {
    got: Arc<Mutex<Vec<SbiRequest>>>,
    answers: Arc<Mutex<Vec<SbiResponse>>>,
}

impl Peer {
    async fn start(&self) -> (SbiServer, String) {
        let (listener, addr) = bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let peer = self.clone();
        server
            .start(move |request: SbiRequest| {
                lock(&peer.got).push(request);
                let mut answers = lock(&peer.answers);
                let answer = match answers.is_empty() {
                    true => SbiResponse::with_status(500),
                    false => answers.remove(0),
                };
                async move { answer }
            })
            .await
            .expect("start");
        (server, format!("http://{addr}"))
    }

    fn answers<const N: usize>(&self, answers: [SbiResponse; N]) {
        *lock(&self.answers) = answers.into();
        lock(&self.got).clear();
    }

    /// The method, path and target of each request since the last [`Self::answers`]. One
    /// without a target leaves the choice of the UDR to the SCP.
    fn got(&self) -> Vec<(String, String, Option<String>)> {
        let own_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Pcf);
        let got = lock(&self.got);
        got.iter()
            .map(|request| {
                let header = |name: &str| request.http.get_header(name).map(String::as_str);
                let discovery = |name: &str| header(&format!("3gpp-Sbi-Discovery-{name}"));
                let target = header("3gpp-Sbi-Target-apiRoot");
                let (nf_type, service, requester, id) = match target {
                    None => (Some("UDR"), Some("nudr-dr"), Some("PCF"), Some(own_id)),
                    Some(_) => (None, None, None, None),
                };
                assert_eq!(discovery("target-nf-type"), nf_type);
                assert_eq!(discovery("service-names"), service);
                assert_eq!(discovery("requester-nf-type"), requester);
                assert_eq!(discovery("requester-nf-instance-id"), id);
                // A request about a subscriber names it (#3511).
                let of_ue = target.is_none() && request.header.uri.contains(SUPI);
                assert_eq!(discovery("supi"), of_ue.then_some(SUPI));
                // Not for a certain UDR (#3599).
                let any = target.is_none() && discovery("target-nf-instance-id").is_none();
                assert_eq!(discovery("data-set"), any.then_some("P_UE"));
                let line = &request.header;
                let target = target.map(str::to_string);
                (line.method.clone(), line.uri.clone(), target)
            })
            .collect()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn from_udr(status: u16) -> SbiResponse {
    SbiResponse::with_status(status)
        .with_header("3gpp-Sbi-Target-apiRoot", UDR)
        .with_header("3gpp-Sbi-Producer-Id", format!("nfinst={UDR_ID}"))
}

fn am_data() -> SbiResponse {
    from_udr(200).with_body(r#"{"subscCats":["gold"]}"#, "application/json")
}

fn problem(status: u16, cause: &str) -> SbiResponse {
    let problem = serde_json::json!({ "status": status, "cause": cause });
    SbiResponse::with_status(status).with_body(problem.to_string(), "application/problem+json")
}

fn from_scp(status: u16, cause: &str) -> SbiResponse {
    problem(status, cause).with_header("Server", "SCP-scp1.5gc.local")
}

fn no_udr() -> SbiResponse {
    from_scp(400, "NF_DISCOVERY_FAILURE")
}

fn nrf_is_down() -> SbiResponse {
    from_scp(504, "NRF_NOT_REACHABLE")
}

fn udr_is_down() -> SbiResponse {
    from_scp(504, "TARGET_NF_NOT_REACHABLE")
}

fn profile(status: &str) -> SbiResponse {
    SbiResponse::ok().with_body(
        serde_json::json!({ "nfStatus": status }).to_string(),
        "application/json",
    )
}

/// What the NRF answers the PCF itself: UDRs with these SUPIs.
fn listed(udrs: &[&str]) -> SbiResponse {
    let udrs: Vec<_> = udrs
        .iter()
        .map(|digits| {
            serde_json::json!({
                "nfInstanceId": UDR_ID, "nfType": "UDR", "nfStatus": "REGISTERED",
                "fqdn": "udr-a.invalid",
                "nfServices": [{"serviceName": "nudr-dr", "scheme": "http",
                                "ipEndPoints": [{"port": 81}]}],
                "udrInfo": {"supiRanges": [{"start": digits, "end": digits}]},
            })
        })
        .collect();
    let found = serde_json::json!({ "validityPeriod": 3600, "nfInstances": udrs });
    SbiResponse::ok().with_body(found.to_string(), "application/json")
}

fn sent(method: &str, path: &str, target: Option<&str>) -> (String, String, Option<String>) {
    let target = target.map(str::to_string);
    (method.to_string(), path.to_string(), target)
}

async fn policies_are_read_at_the_udr_that_the_scp_finds(scp: &Peer, nrf: &Peer) {
    let am_path = format!("/nudr-dr/v2/policy-data/ues/{SUPI}/am-data");
    let to_scp = sent("GET", &am_path, None);
    let to_known = sent("GET", &am_path, Some(UDR));
    let read = || pcf_udr_am_policy_data(SUPI);

    // Nothing known of a UDR: the setting decides, unless the NRF says that there is none.
    udr_required::set(true);
    scp.answers([nrf_is_down()]);
    assert!(matches!(read().await, Err(UdrError::Unknown(_))));
    scp.answers([udr_is_down()]);
    assert!(matches!(read().await, Err(UdrError::NoAnswer(_))));
    udr_required::set(false);
    scp.answers([nrf_is_down()]);
    assert_eq!(read().await, Ok(None));
    scp.answers([udr_is_down()]);
    assert!(matches!(read().await, Err(UdrError::NoAnswer(_))));
    udr_required::set(true);
    scp.answers([no_udr(), nrf_is_down()]);
    nrf.answers([listed(&[])]);
    assert_eq!(read().await, Ok(None));
    assert_eq!(read().await, Ok(None), "the NRF said that there is none");
    assert_eq!(scp.got(), [to_scp.clone(), to_scp.clone()]);
    forget_udr();

    // The SCP finds none for this subscriber. Whether there are others, the PCF asks itself.
    let not_known = |read| matches!(read, Err(UdrError::Unavailable(_)));
    scp.answers([no_udr(), no_udr(), no_udr(), am_data()]);
    let (of_another, of_it) = ("001010000000001", "001010000002931");
    nrf.answers([listed(&[of_another]), nrf_is_down(), listed(&[of_it])]);
    assert!(not_known(read().await), "it has a UDR, but which?");
    assert!(not_known(read().await), "as the NRF said before");
    let gold = serde_json::json!({ "subscCats": ["gold"] });
    assert_eq!(read().await, Ok(Some(gold.clone())));
    let once = to_scp.clone();
    assert_eq!(
        scp.got(),
        [once.clone(), once.clone(), once, to_known.clone()]
    );
    forget_udr();
    nrf.answers([]);

    scp.answers([am_data(), from_udr(404), from_udr(500)]);
    assert_eq!(read().await, Ok(Some(gold.clone())));
    assert_eq!(read().await, Ok(None), "nothing provisioned");
    assert_eq!(read().await, Err(UdrError::Status(500)));
    assert_eq!(scp.got(), [to_scp.clone(), to_scp.clone(), to_scp.clone()]);
    assert!(lock(&nrf.got).is_empty(), "the PCF discovers no UDR");

    // The UDR is known now. An NRF that is down says nothing about it.
    scp.answers([nrf_is_down(), am_data()]);
    assert_eq!(read().await, Ok(Some(gold)));
    assert_eq!(scp.got(), [to_scp.clone(), to_known]);
    // That it has no policy means something only if it serves the subscriber.
    for (required, expected) in [(true, None), (false, Some(Ok(None)))] {
        udr_required::set(required);
        scp.answers([nrf_is_down(), from_udr(404)]);
        let read = read().await;
        match expected {
            Some(expected) => assert_eq!(read, expected),
            None => assert!(matches!(read, Err(UdrError::Unknown(_))), "{read:?}"),
        }
    }
    assert!(lock(&nrf.got).is_empty());
    // With `true` it is refused only until a discovery for the subscriber is answered: by the
    // SCP, or by the NRF when the PCF asks it.
    udr_required::set(true);
    let nothing = || from_udr(404);
    scp.answers([
        nrf_is_down(),
        nothing(),
        nothing(),
        nrf_is_down(),
        nothing(),
    ]);
    assert!(matches!(read().await, Err(UdrError::Unknown(_))));
    assert_eq!(read().await, Ok(None), "the SCP found the UDR");
    assert!(matches!(read().await, Err(UdrError::Unknown(_))));
    scp.answers([no_udr(), nothing(), nrf_is_down(), nothing()]);
    nrf.answers([listed(&[of_it])]);
    assert_eq!(read().await, Ok(None), "the NRF listed the UDR");
    assert_eq!(read().await, Ok(None), "its profile is known now");
    udr_required::set(false);

    // It is not listed any more: suspended is an outage, deregistered is none.
    scp.answers([no_udr(), no_udr()]);
    let gone = problem(404, "RESOURCE_NOT_FOUND");
    nrf.answers([listed(&[]), profile("SUSPENDED"), listed(&[]), gone]);
    assert!(matches!(read().await, Err(UdrError::Unavailable(_))));
    assert_eq!(read().await, Ok(None));
    let asked: Vec<_> = lock(&nrf.got)
        .iter()
        .map(|r| r.header.uri.clone())
        .collect();
    let of_udr = format!("/nnrf-nfm/v1/nf-instances/{UDR_ID}");
    let search = "/nnrf-disc/v1/nf-instances".to_string();
    assert_eq!(asked, [search.clone(), of_udr.clone(), search, of_udr]);
    assert_eq!(scp.got(), [to_scp.clone(), to_scp]);

    // A document is read and changed.
    let ue_path = format!("/nudr-dr/v2/policy-data/ues/{SUPI}/ue-policy-set");
    let put = |found: Option<&serde_json::Value>| {
        assert!(found.is_none());
        Some(DocumentChange::Put(serde_json::json!({ "upsis": [] })))
    };
    scp.answers([from_udr(404), from_udr(201)]);
    assert_eq!(pcf_udr_change_ue_policy_set(SUPI, put).await, Ok(()));
    let (get, put_to) = (sent("GET", &ue_path, None), sent("PUT", &ue_path, None));
    assert_eq!(scp.got(), [get, put_to]);
}

fn created(id: &str) -> SbiResponse {
    from_udr(201)
        .with_header("Location", format!("{UDR}{SUBSCRIPTIONS}/{id}"))
        .with_body("{}", "application/json")
}

async fn a_subscription_stays_at_its_udr(scp: &Peer, nrf: &Peer) {
    let running: Stopping = Arc::new(|| false);
    // The NRF does not answer the PCF. The SCP may find a UDR all the same.
    nrf.answers([]);
    scp.answers([no_udr()]);
    assert!(look(&running).await.is_err());
    assert!(held().is_empty());

    let path = format!("{SUBSCRIPTIONS}/7");
    scp.answers([created("7"), from_udr(204), from_udr(200)]);
    assert_eq!(look(&running).await, Ok(()));
    let subscription = held().pop().expect("a subscription");
    assert_eq!(renew(&subscription).await, Check::Held(None));
    assert_eq!(audit(&subscription).await, Check::Held(None));
    let at_udr = |method: &str| sent(method, &path, Some(UDR));
    assert_eq!(
        scp.got(),
        [
            sent("POST", SUBSCRIPTIONS, None),
            at_udr("PUT"),
            at_udr("GET")
        ]
    );

    // The UDR is gone: another one has the subscription too, or a new one is needed.
    scp.answers([udr_is_down(), from_udr(200), udr_is_down(), from_udr(404)]);
    assert_eq!(audit(&subscription).await, Check::Held(None));
    let lost = audit(&subscription).await;
    assert!(matches!(lost, Check::Lost(_)), "{lost:?}");
    let to_scp = sent("GET", &path, None);
    assert_eq!(
        scp.got(),
        [at_udr("GET"), to_scp.clone(), at_udr("GET"), to_scp]
    );

    // No UDR at all is not one that lost the subscription.
    scp.answers([udr_is_down(), no_udr()]);
    let unknown = renew(&subscription).await;
    assert!(matches!(unknown, Check::Unknown(_)), "{unknown:?}");

    // The UDR may have got a request that has no answer: no other one gets it.
    for status in [502, 504] {
        let no_cause = SbiResponse::with_status(status).with_header("Server", "SCP-scp1.5gc.local");
        scp.answers([no_cause, from_udr(404)]);
        let unknown = renew(&subscription).await;
        assert!(matches!(unknown, Check::Unknown(_)), "{unknown:?}");
        assert_eq!(scp.got(), [at_udr("PUT")]);
    }
}

/// A UDR of the group `group` at the NRF.
fn of_group(id: &str, host: &str, group: &str) -> serde_json::Value {
    serde_json::json!({
        "nfInstanceId": id, "nfType": "UDR", "nfStatus": "REGISTERED", "fqdn": host,
        "nfServices": [{"serviceName": "nudr-dr", "scheme": "http",
                        "ipEndPoints": [{"port": 81}]}],
        "udrInfo": {"groupId": group},
    })
}

/// #3529: with several UDR groups the PCF names a UDR of each group to the SCP.
async fn each_group_is_named_to_the_scp(scp: &Peer, nrf: &Peer) {
    let running: Stopping = Arc::new(|| false);
    let found = |udrs: Vec<serde_json::Value>| {
        let found = serde_json::json!({ "validityPeriod": 3600, "nfInstances": udrs });
        SbiResponse::ok().with_body(found.to_string(), "application/json")
    };
    let other_id = "29310000-0000-4000-8000-00000000000e";
    let first = || of_group(UDR_ID, "a-by-another-name.invalid", "g1");
    let second = || of_group(other_id, "udr-b.invalid", "g2");
    let named = || -> Vec<(String, Option<String>)> {
        let got = lock(&scp.got);
        let header = |r: &SbiRequest, name: &str| r.http.get_header(name).cloned();
        let id = "3gpp-Sbi-Discovery-target-nf-instance-id";
        got.iter()
            .map(|r| (r.header.method.clone(), header(r, id)))
            .collect()
    };
    let line = |method: &str, id: Option<&str>| (method.to_string(), id.map(str::to_string));

    // One group: when the SCP does not reach the UDR, it goes on to choose any.
    nrf.answers([found(vec![first()])]);
    scp.answers([udr_is_down(), from_udr(200)]);
    assert_eq!(look(&running).await, Ok(()));
    assert_eq!(named(), [line("GET", None), line("GET", None)]);
    let kept = held().pop().expect("the one from before");

    // Two: the one of before is at a UDR of the first, by its ID. The second gets its own.
    nrf.answers([found(vec![first(), second()])]);
    scp.answers([from_udr(200), from_udr(200)]);
    let looked = look(&running).await;
    assert!(looked.is_err(), "200 is no answer to a POST");
    let mut got = named();
    got.sort();
    assert_eq!(got, [line("GET", None), line("POST", Some(other_id))]);
    assert_eq!(held().len(), 1);
    let of_the_other = SbiResponse::with_status(201)
        .with_header("3gpp-Sbi-Target-apiRoot", "http://udr-b.invalid:81")
        .with_header("Location", format!("{SUBSCRIPTIONS}/8"))
        .with_body("{}", "application/json");
    // The two come in any order. For the check of the first a 201 says nothing, so it stays.
    nrf.answers([found(vec![first(), second()])]);
    scp.answers([of_the_other.clone(), of_the_other]);
    let _ = look(&running).await;
    let all = held();
    assert_eq!(all.len(), 2);
    let first_one = all.iter().find(|sub| sub.resource == kept.resource);
    let first_one = first_one.expect("still held");
    assert!(first_one.notify_token.matches(kept.notify_token.as_str()));

    // The SCP does not reach the UDR: it looks for the same one, not for any.
    scp.answers([udr_is_down(), from_udr(200)]);
    assert_eq!(audit(first_one).await, Check::Held(None));
    assert_eq!(named(), [line("GET", None), line("GET", Some(UDR_ID))]);

    // The NRF does not answer: nothing says that a group is gone.
    nrf.answers([]);
    scp.answers([from_udr(200), from_udr(200)]);
    assert_eq!(look(&running).await, Ok(()));
    let all = held();
    assert_eq!(all.len(), 2);
    let first_one = all.iter().find(|sub| sub.resource == kept.resource);
    scp.answers([udr_is_down(), from_udr(200)]);
    let looked = audit(first_one.expect("still held")).await;
    assert_eq!(looked, Check::Held(None));
    let still_named = [line("GET", None), line("GET", Some(UDR_ID))];
    assert_eq!(named(), still_named, "nor that one is left");

    // One group is left. Its UDR goes too, and any other UDR of the group may answer.
    nrf.answers([found(vec![second()])]);
    scp.answers([from_udr(204), udr_is_down(), from_udr(200)]);
    assert_eq!(look(&running).await, Ok(()));
    let to_any = [line("DELETE", None), line("GET", None), line("GET", None)];
    assert_eq!(named(), to_any);
    let second_one = held().pop().expect("that of the second");
    assert_eq!(held().len(), 1);

    // Only the other group is listed now. The old UDR may still answer, but not for it. When it
    // does not, no UDR of the other group is asked to delete it.
    let of_the_first = || created("9");
    nrf.answers([found(vec![first()])]);
    scp.answers([udr_is_down(), no_udr(), of_the_first()]);
    assert_eq!(look(&running).await, Ok(()));
    let anew = [
        line("DELETE", None),
        line("DELETE", Some(other_id)),
        line("POST", None),
    ];
    assert_eq!(named(), anew);
    let first_one = held().pop().expect("a new one");
    assert_eq!(held().len(), 1);
    assert!(!first_one
        .notify_token
        .matches(second_one.notify_token.as_str()));

    // A UDR without policy data gets no subscription, and the SCP may not choose it.
    let mut without = second();
    without["udrInfo"]["supportedDataSets"] = serde_json::json!(["SUBSCRIPTION"]);
    nrf.answers([found(vec![first(), without.clone()])]);
    scp.answers([udr_is_down(), from_udr(404), of_the_first()]);
    assert_eq!(look(&running).await, Ok(()));
    let at_the_first = [
        line("GET", None),
        line("GET", Some(UDR_ID)),
        line("POST", Some(UDR_ID)),
    ];
    assert_eq!(named(), at_the_first);
    assert_eq!(held().len(), 1);
    scp.answers([from_udr(204)]);
    unsubscribe().await;
    nrf.answers([found(vec![without])]);
    scp.answers([]);
    let why = look(&running).await.expect_err("no UDR has policies");
    assert!(why.starts_with("none of the 1 UDRs"), "{why}");
    assert!(why.contains("P_UE"), "{why}");
    assert!(named().is_empty());

    // The SCP does not say which UDR it found: with one group it is one of that.
    let not_said = || {
        SbiResponse::with_status(201)
            .with_header("Location", format!("{SUBSCRIPTIONS}/10"))
            .with_body("{}", "application/json")
    };
    nrf.answers([found(vec![first()]), found(vec![first()])]);
    scp.answers([not_said(), SbiResponse::with_status(200)]);
    assert_eq!(look(&running).await, Ok(()));
    assert_eq!(look(&running).await, Ok(()));
    assert_eq!(named(), [line("POST", None), line("GET", None)]);
    assert_eq!(held().len(), 1);
    scp.answers([from_udr(204)]);
    unsubscribe().await;
    assert!(held().is_empty());
}

async fn the_scp_finds_the_udr() {
    let (scp, nrf) = (Peer::default(), Peer::default());
    let (_scp_server, scp_uri) = scp.start().await;
    let (_nrf_server, nrf_uri) = nrf.start().await;
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    std::env::set_var("NEXTGCORE_SBI_SCP", scp_uri);
    std::env::set_var("NEXTGCORE_SBI_SCP_DISCOVERY", "scp");
    nextgcore_sbi::context::global_context()
        .set_nrf_uri(nrf_uri)
        .await;
    let own_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Pcf);
    assert!(pcf_self_info_set(PcfSelfInfo {
        sbi_addr: "192.0.2.13".to_string(),
        sbi_port: 80,
        fqdn: None,
        nf_instance_id: own_id.to_string(),
    }));

    policies_are_read_at_the_udr_that_the_scp_finds(&scp, &nrf).await;
    a_subscription_stays_at_its_udr(&scp, &nrf).await;
    each_group_is_named_to_the_scp(&scp, &nrf).await;
}

#[tokio::test]
async fn the_scp_finds_the_udr_2931() {
    let test = Box::pin(the_scp_finds_the_udr());
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("no hang");
}
