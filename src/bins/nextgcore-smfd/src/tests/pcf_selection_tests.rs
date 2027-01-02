//! The PCF of a new session (#2725, #2726), what follows from its errors (#2728), and the
//! subscribed default QoS it is told (#2723).

use super::session_release::{contexts_of, create};
use super::subscription::{configured, outcome, udm_answering};
use super::*;
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::server::SbiServer;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Mutex;

const A: &str = "27250000-0000-4000-8000-00000000000a";
const B: &str = "27250000-0000-4000-8000-00000000000b";
const C: &str = "27250000-0000-4000-8000-00000000000c";
const SET: &str = "set2725.pcfset.5gc.mnc001.mcc001";
const POLICIES: &str = "/npcf-smpolicycontrol/v1/sm-policies";

/// One answer: status, headers, body.
pub(super) type Answer = (u16, Vec<(&'static str, String)>, Value);

fn status(status: u16) -> Answer {
    (status, Vec::new(), json!({}))
}

fn problem(status: u16, cause: &str) -> Answer {
    (
        status,
        Vec::new(),
        json!({ "status": status, "cause": cause }),
    )
}

fn wait(status: u16, seconds: &str) -> Answer {
    (status, vec![("Retry-After", seconds.into())], json!({}))
}

fn to(status: u16, location: String) -> Answer {
    (status, vec![("Location", location)], json!({}))
}

/// A PCF that gives the queued answers, then grants everything.
pub(super) struct Pcf {
    server: SbiServer,
    pub(super) port: u16,
    answers: Arc<Mutex<VecDeque<Answer>>>,
    pub(super) seen: Arc<Mutex<Vec<(String, Value)>>>,
}

impl Pcf {
    pub(super) async fn new() -> Self {
        let answers = Arc::new(Mutex::new(VecDeque::<Answer>::new()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (next, log) = (answers.clone(), seen.clone());
        let (server, at) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let path = req.header.uri.split('?').next().unwrap().to_string();
                let body = req.http.content.as_deref().unwrap_or("null");
                let created = path.ends_with("/sm-policies");
                let deleted = path.ends_with("/delete");
                let location = format!("{path}/pol-2725");
                log.lock()
                    .unwrap()
                    .push((path, serde_json::from_str(body).unwrap()));
                let queued = next.lock().unwrap().pop_front();
                let (status, headers, body) = queued.unwrap_or_else(|| match created {
                    true => to(201, location),
                    false if deleted => status(204),
                    false => status(200),
                });
                async move {
                    let answer = SbiResponse::with_status(status).with_json_body(&body);
                    headers
                        .into_iter()
                        .fold(answer.unwrap(), |a, (name, value)| {
                            a.with_header(name, value)
                        })
                }
            })
            .await;
        let port = at.port();
        Self {
            server,
            port,
            answers,
            seen,
        }
    }

    pub(super) fn gives(&self, answers: &[Answer]) {
        *self.answers.lock().unwrap() = answers.iter().cloned().collect();
        self.seen.lock().unwrap().clear();
    }

    fn paths(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter().map(|(path, _)| path.clone()).collect()
    }

    fn creates(&self) -> usize {
        self.paths()
            .iter()
            .filter(|p| p.ends_with(POLICIES))
            .count()
    }

    /// Its NRF profile, with `more` merged into it.
    fn profile(&self, id: &str, priority: u16, more: Value) -> Value {
        let mut profile = json!({
            "nfInstanceId": id, "nfType": "PCF", "nfStatus": "REGISTERED",
            "priority": priority, "ipv4Addresses": ["127.0.0.1"],
            "nfServices": [{
                "serviceInstanceId": "1", "serviceName": "npcf-smpolicycontrol",
                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": self.port }],
            }],
        });
        policy::merge_patch(&mut profile, &more);
        profile
    }
}

/// An NRF: the answer to a query with an S-NSSAI, that to any other, and the queries.
struct Nrf {
    server: SbiServer,
    uri: String,
    for_session: Arc<Mutex<(u16, Value)>>,
    all: Arc<Mutex<Vec<Value>>>,
    queries: Arc<Mutex<Vec<SbiRequest>>>,
}

fn found(profiles: &[Value]) -> (u16, Value) {
    let body = json!({ "validityPeriod": 3600, "nfInstances": profiles });
    (200, body)
}

impl Nrf {
    /// The SMF uses it from now on.
    async fn new() -> Self {
        let for_session = Arc::new(Mutex::new(found(&[])));
        let all = Arc::new(Mutex::new(Vec::<Value>::new()));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let (one, every, log) = (for_session.clone(), all.clone(), queries.clone());
        let (server, at) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let pcf = req.http.get_param("target-nf-type").map(String::as_str) == Some("PCF");
                let (status, body) = match req.http.get_param("snssais") {
                    _ if !pcf => found(&[]),
                    Some(_) => one.lock().unwrap().clone(),
                    None => {
                        let mut listed = every.lock().unwrap().clone();
                        if let Some(id) = req.http.get_param("target-nf-instance-id") {
                            listed.retain(|p| p["nfInstanceId"] == id.as_str());
                        }
                        found(&listed)
                    }
                };
                if pcf {
                    log.lock().unwrap().push(req);
                }
                async move {
                    SbiResponse::with_status(status)
                        .with_json_body(&body)
                        .unwrap()
                }
            })
            .await;
        let uri = format!("http://127.0.0.1:{}", at.port());
        std::env::remove_var("PCF_URI");
        global_context().set_nrf_uri(uri.clone()).await;
        Self {
            server,
            uri,
            for_session,
            all,
            queries,
        }
    }

    fn lists(&self, profiles: &[Value]) {
        *self.for_session.lock().unwrap() = found(profiles);
        *self.all.lock().unwrap() = profiles.to_vec();
    }

    fn answers(&self, status: u16, body: Value) {
        *self.for_session.lock().unwrap() = (status, body);
    }

    async fn stop(self) {
        global_context().clear_nrf_uri().await;
        self.server.stop().await.ok();
    }
}

async fn asks(supi: &str, psi: u8, more: Value) -> SbiResponse {
    let mut request = create(supi, psi, 1, 1, "status", "INITIAL_REQUEST");
    let mut body: Value = serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
    policy::merge_patch(&mut body, &more);
    request.http.content = Some(body.to_string());
    let answer = handle_sm_context_create(&request).await;
    side_effects_settled().await;
    answer
}

fn binding_of(supi: &str, psi: u8) -> (String, context::PolicyBinding) {
    let mut held = contexts_of(supi);
    held.retain(|(_, b)| b.psi == psi);
    held.pop().expect("the session")
}

/// #2725: the NRF is asked for the PCFs of the session. Of what it gives, one that serves
/// another DNN, slice or subscriber gets nothing, whatever its priority.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pcf_serves_the_session_2725() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (nrf, first, second, wrong) = (
        Nrf::new().await,
        Pcf::new().await,
        Pcf::new().await,
        Pcf::new().await,
    );
    let range = |from: &str, to: &str| {
        json!({ "pcfInfo": { "supiRanges": [
        { "start": from, "end": to }] } })
    };
    let id = |n: u8| format!("27250000-0000-4000-8000-0000000000{n:02}");
    let slice = json!({ "sNssais": [{ "sst": 2 }] });
    nrf.lists(&[
        wrong.profile(&id(1), 1, json!({ "pcfInfo": { "dnnList": ["ims"] } })),
        wrong.profile(&id(2), 2, slice),
        wrong.profile(&id(3), 3, range("001010000000000", "001010000000999")),
        first.profile(A, 4, range("001010000027250", "001010000027250")),
        second.profile(B, 5, json!({ "pcfInfo": { "dnnList": ["INTERNET"] } })),
    ]);
    let supi = "imsi-001010000027250";
    assert_eq!(asks(supi, 5, json!({})).await.status, 201);
    let held = binding_of(supi, 5).1;
    assert_eq!(held.sm_policy_pcf.nf_instance_id.as_deref(), Some(A));
    assert_eq!((first.creates(), second.creates()), (1, 0));
    // Another subscriber is not in the range of the first.
    let other = "imsi-001010000027251";
    assert_eq!(asks(other, 5, json!({})).await.status, 201);
    let held = binding_of(other, 5).1;
    assert_eq!(held.sm_policy_pcf.nf_instance_id.as_deref(), Some(B));
    assert_eq!((first.creates(), second.creates()), (1, 1));
    assert!(wrong.paths().is_empty());

    let query = nrf.queries.lock().unwrap()[0].clone();
    let param = |name: &str| query.http.get_param(name).cloned().unwrap_or_default();
    assert_eq!(param("service-names"), "npcf-smpolicycontrol");
    assert_eq!(param("requester-nf-type"), "SMF");
    assert_eq!(
        (param("dnn"), param("supi")),
        ("internet".into(), supi.into())
    );
    let snssais: Value = serde_json::from_str(&param("snssais")).unwrap();
    assert_eq!(snssais, json!([{ "sst": 1, "sd": "010203" }]));
    nrf.stop().await;
}

/// #2725, TS 23.501 §6.3.7.1: the PCF that the AMF selected for the UE comes first, and is
/// the only one, but for its set, when the AMF says that it is to be the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pcf_of_the_amf_comes_first_2725() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (nrf, a, b, c) = (
        Nrf::new().await,
        Pcf::new().await,
        Pcf::new().await,
        Pcf::new().await,
    );
    let in_set = || json!({ "nfSetIdList": [SET] });
    nrf.lists(&[a.profile(A, 1, json!({})), b.profile(B, 2, json!({}))]);
    let unlisted = c.profile(C, 3, in_set());
    nrf.all.lock().unwrap().push(unlisted);
    let supi = "imsi-001010000027252";
    let urn = format!("urn:uuid:{}", B.to_ascii_uppercase());
    let nobody = "27250000-0000-4000-8000-0000000000ff";
    let failure = Err((504, "PEER_NOT_RESPONDING".to_string(), Some(38)));
    let cases = [
        (json!({}), Ok(A)),
        (json!({ "pcfId": B }), Ok(B)),
        (json!({ "pcfId": urn, "samePcfSelectionInd": true }), Ok(B)),
        // Not among those for the session.
        (json!({ "pcfId": C }), Ok(A)),
        (json!({ "pcfId": C, "samePcfSelectionInd": true }), Ok(C)),
        (json!({ "pcfId": nobody }), Ok(A)),
        (
            json!({ "pcfId": nobody, "samePcfSelectionInd": true }),
            failure,
        ),
        // Of no meaning without the ID, or malformed.
        (json!({ "samePcfSelectionInd": true }), Ok(A)),
        (json!({ "pcfId": 7, "samePcfSelectionInd": "yes" }), Ok(A)),
    ];
    for (psi, (amf, expected)) in (5..).zip(cases) {
        let answer = asks(supi, psi, amf.clone()).await;
        match expected {
            Ok(id) => {
                assert_eq!(answer.status, 201, "{amf}");
                let held = binding_of(supi, psi).1;
                assert_eq!(
                    held.sm_policy_pcf.nf_instance_id.as_deref(),
                    Some(id),
                    "{amf}"
                );
            }
            Err(refused) => assert_eq!(outcome(&answer), refused, "{amf}"),
        }
    }
    // The set stands in for a PCF that is gone.
    nrf.lists(&[a.profile(A, 1, json!({})), b.profile(B, 2, in_set())]);
    for (psi, same) in [(14, true), (15, false)] {
        let amf = json!({ "pcfId": nobody, "pcfSetId": SET, "samePcfSelectionInd": same });
        assert_eq!(asks(supi, psi, amf).await.status, 201);
        let held = binding_of(supi, psi).1;
        assert_eq!(held.sm_policy_pcf.nf_instance_id.as_deref(), Some(B));
    }
    nrf.stop().await;
}

/// #2726: an NRF that fails is not a network without a PCF. The PCFs it gave before are
/// used, and without any the session is refused. Nothing of a refused one is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_answer_of_the_nrf_there_is_no_local_policy_2726() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let supi = "imsi-001010000027260";
    let addresses = || smf_self().read().unwrap().ipv4_pool.active_count();
    let before = addresses();
    let refused = (504, "PEER_NOT_RESPONDING".to_string(), Some(38));
    let (nrf, pcf) = (Nrf::new().await, Pcf::new().await);

    // Nothing is known yet.
    for (status, body) in [(500, json!({})), (200, json!([])), (200, json!({}))] {
        nrf.answers(status, body.clone());
        assert_eq!(
            outcome(&asks(supi, 5, json!({})).await),
            refused,
            "{status} {body}"
        );
    }
    assert_eq!((contexts_of(supi).len(), addresses()), (0, before));

    // Known from the create before.
    nrf.lists(&[pcf.profile(A, 1, json!({}))]);
    assert_eq!(asks(supi, 6, json!({})).await.status, 201);
    for (psi, (status, body)) in
        (7..).zip([(503, json!({ "nfInstances": [] })), (200, json!("no"))])
    {
        nrf.answers(status, body);
        assert_eq!(asks(supi, psi, json!({})).await.status, 201);
        let held = binding_of(supi, psi).1;
        assert_eq!(held.sm_policy_pcf.nf_instance_id.as_deref(), Some(A));
    }
    assert_eq!(pcf.creates(), 3);
    // But not for another DNN, for which the NRF was never asked.
    let other = asks(supi, 9, json!({ "dnn": "ims" })).await;
    assert_eq!(outcome(&other), refused);

    // The NRF no longer lists it, so it is not used after that either.
    nrf.lists(&[]);
    assert_eq!(outcome(&asks(supi, 10, json!({})).await), refused);
    nrf.answers(500, json!({}));
    assert_eq!(outcome(&asks(supi, 10, json!({})).await), refused);
    assert_eq!(pcf.creates(), 3);

    // No PCF for the session: local policy only where the operator has said so.
    nrf.lists(&[]);
    pcf_selection::set_no_pcf_listed(pcf_selection::NoPcfListed::LocalPolicy);
    let local = asks(supi, 11, json!({})).await;
    nrf.answers(500, json!({}));
    let failed = asks(supi, 12, json!({})).await;
    pcf_selection::set_no_pcf_listed(pcf_selection::NoPcfListed::Reject);
    assert_eq!(local.status, 201);
    assert_eq!(binding_of(supi, 11).1.sm_policy_id, None);
    assert_eq!(outcome(&failed), refused, "an error is not an empty answer");

    // An NRF that cannot be reached, then none at all.
    let port = nextgcore_sbi::test_support::refused_port();
    global_context()
        .set_nrf_uri(format!("http://127.0.0.1:{port}"))
        .await;
    assert_eq!(outcome(&asks(supi, 13, json!({})).await), refused);
    nrf.stop().await;
    assert_eq!(asks(supi, 14, json!({})).await.status, 201);
    assert_eq!(binding_of(supi, 14).1.sm_policy_id, None);
}

#[test]
fn the_setting_for_no_pcf_is_read_2726() {
    use pcf_selection::NoPcfListed::{LocalPolicy, Reject};
    let read = |yaml: &str| {
        let policy: Result<PolicySection, _> = serde_yaml::from_str(yaml);
        policy.map(|p| p.no_pcf_listed).map_err(|_| ())
    };
    assert_eq!(read("{}"), Ok(Reject));
    assert_eq!(read("no_pcf_listed: reject"), Ok(Reject));
    assert_eq!(read("no_pcf_listed: local_policy"), Ok(LocalPolicy));
    assert_eq!(read("no_pcf_listed: maybe"), Err(()));
}

/// The back-off timer of the reject that `answer` carries, in seconds.
fn back_off(answer: &SbiResponse) -> u32 {
    let n1 = super::session_modification::part(answer, "n1SmMsg").unwrap();
    assert_eq!(n1[5..7], [0x37, 1]);
    seconds_of(n1[7])
}

/// The time that the GPRS timer 3 `timer` stands for (TS 24.008 Table 10.5.163a).
fn seconds_of(timer: u8) -> u32 {
    let unit = match timer >> 5 {
        0b011 => 2,
        0b100 => 30,
        unit => panic!("unit {unit:#05b}"),
    };
    unit * u32::from(timer & 0x1F)
}

/// #3535: the timer follows `Retry-After` within limits, and is not the same for all UEs.
#[test]
fn the_back_off_of_an_overloaded_pcf_3535() {
    for (retry_after, lowest, longest) in [
        (None, 30, 62),
        (Some(0), 10, 42),
        (Some(10), 10, 42),
        (Some(40), 40, 90),
        (Some(300), 300, 600),
        (Some(u64::MAX), 300, 600),
    ] {
        let wait = retry_after.map(std::time::Duration::from_secs);
        let all: std::collections::BTreeSet<_> = (0..=u16::MAX)
            .map(|random| seconds_of(policy::overload_back_off(wait, random)))
            .collect();
        let limits = (all.first().copied(), all.last().copied());
        assert_eq!(limits, (Some(lowest), Some(longest)), "{retry_after:?}");
        assert!(all.len() > 9, "{retry_after:?}: {all:?}");
    }
    // Not where TS 24.501 §6.4.1.4.1 leaves the timer out.
    let to = policy::RejectTo {
        emergency: true,
        ..Default::default()
    };
    assert_eq!(policy::build_overload_reject(5, 1, None, to).len(), 5);
}

/// #2728: a refusal by policy is told from a failure of the PCF, to the AMF and to the UE,
/// and a failure that may pass is tried once more, at another PCF if there is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_pcf_does_not_deny_the_subscriber_2728() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let nrf = Nrf::new().await;
    let supi = "imsi-001010000027280";
    let challenge = vec![("WWW-Authenticate", "Bearer".to_string())];
    let denied = (403, "SUBSCRIPTION_DENIED", 29);
    let failed = (504, "NETWORK_FAILURE", 38);
    let busy = (504, "NETWORK_FAILURE", 26);
    let slice = (403, "EXCEEDED_UE_SLICE_DATA_RATE", 69);
    let cases = [
        // By policy: at once, and nobody else is asked.
        (vec![problem(403, "POLICY_CONTEXT_DENIED")], denied, 1),
        (vec![status(403)], denied, 1),
        (vec![problem(400, "USER_UNKNOWN")], denied, 1),
        (vec![problem(403, "EXCEEDED_UE_SLICE_DATA_RATE")], slice, 1),
        // Not the subscriber's fault, and no better the second time.
        (vec![problem(400, "MANDATORY_IE_MISSING")], failed, 1),
        (vec![status(404)], failed, 1),
        (vec![status(401)], failed, 1),
        (vec![(403, challenge, json!({}))], failed, 1),
        // Twice.
        (vec![status(500), status(500)], failed, 2),
        (vec![status(503), status(503)], busy, 2),
        (vec![wait(429, "1"), status(429)], busy, 2),
        // Longer than the UE waits.
        (vec![wait(503, "60")], busy, 1),
        (
            vec![status(500), problem(403, "POLICY_CONTEXT_DENIED")],
            denied,
            2,
        ),
    ];
    // A PCF each: the client itself holds back from one that said Retry-After.
    for (answers, (code, cause, gsm), requests) in cases {
        let pcf = Pcf::new().await;
        nrf.lists(&[pcf.profile(A, 1, json!({}))]);
        pcf.gives(&answers);
        let answer = asks(supi, 5, json!({})).await;
        let expected = (code, cause.to_string(), Some(gsm));
        assert_eq!(outcome(&answer), expected, "{answers:?}");
        if gsm == 26 {
            // #3535: not the 10 minutes of a full SMF.
            let range = if requests == 1 { 60..=120 } else { 30..=62 };
            let seconds = back_off(&answer);
            assert!(range.contains(&seconds), "{answers:?}: {seconds} s");
        }
        assert_eq!(pcf.creates(), requests, "{answers:?}");
        assert!(contexts_of(supi).is_empty(), "{answers:?}");
        pcf.server.stop().await.ok();
    }

    // A second time with success: (first PCF's answer, requests at each).
    let cases = [
        (status(500), 1, 1),
        (status(503), 1, 1),
        (wait(503, "60"), 1, 1),
        // From a proxy: the PCF may have the association.
        (status(504), 2, 0),
        (status(502), 2, 0),
    ];
    for (psi, (answer, at_first, at_second)) in (6..).zip(cases) {
        let (one, two) = (Pcf::new().await, Pcf::new().await);
        nrf.lists(&[one.profile(A, 1, json!({})), two.profile(B, 2, json!({}))]);
        one.gives(std::slice::from_ref(&answer));
        assert_eq!(asks(supi, psi, json!({})).await.status, 201, "{answer:?}");
        assert_eq!(
            (one.creates(), two.creates()),
            (at_first, at_second),
            "{answer:?}"
        );
        let held = binding_of(supi, psi).1;
        let id = if at_second == 1 { B } else { A };
        assert_eq!(held.sm_policy_pcf.nf_instance_id.as_deref(), Some(id));
        one.server.stop().await.ok();
        two.server.stop().await.ok();
    }

    // Not there at all: the other one, and without another a failure.
    let (one, two) = (Pcf::new().await, Pcf::new().await);
    let profiles = [one.profile(A, 1, json!({})), two.profile(B, 2, json!({}))];
    one.server.stop().await.ok();
    nrf.lists(&profiles);
    assert_eq!(asks(supi, 12, json!({})).await.status, 201);
    assert_eq!(two.creates(), 1);
    nrf.lists(&profiles[..1]);
    let expected = (504, "PEER_NOT_RESPONDING".to_string(), Some(38));
    assert_eq!(outcome(&asks(supi, 13, json!({})).await), expected);
    nrf.stop().await;
}

/// #2728, TS 29.500 §6.10.9.1: a redirect is followed to a PCF that the NRF knows, which
/// then has the association. No other address gets the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_leads_to_a_known_pcf_alone_2728() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (nrf, a, b, stranger) = (
        Nrf::new().await,
        Pcf::new().await,
        Pcf::new().await,
        Pcf::new().await,
    );
    nrf.lists(&[a.profile(A, 1, json!({})), b.profile(B, 2, json!({}))]);
    let supi = "imsi-001010000027281";
    let at = |pcf: &Pcf, path: &str| format!("http://127.0.0.1:{}{path}", pcf.port);

    // Also one that another discovery put in the cache with its services, to which the
    // client itself would follow and not say so.
    let kind = nextgcore_sbi::types::NfType::Pcf;
    let mut cached = nextgcore_sbi::context::NfInstance::new(B, kind);
    cached.ipv4_addresses = vec!["127.0.0.1".to_string()];
    let service = nextgcore_sbi::types::SbiServiceType::NpcfSmpolicycontrol;
    let mut service = nextgcore_sbi::context::NfService::new("npcf-smpolicycontrol", service);
    service.ip_addresses = vec!["127.0.0.1".to_string()];
    service.port = b.port;
    cached.add_service(service);
    global_context().add_nf_instance(cached).await;

    a.gives(&[to(308, at(&b, &format!("/pfx{POLICIES}")))]);
    assert_eq!(asks(supi, 5, json!({})).await.status, 201);
    let (reference, held) = binding_of(supi, 5);
    assert_eq!(held.sm_policy_pcf.nf_instance_id.as_deref(), Some(B));
    let uri = at(&b, &format!("/pfx{POLICIES}/pol-2725"));
    assert_eq!(held.sm_policy_uri, Some(uri));

    // The association moves on, and its next requests go there at once.
    let update = json!({ "repPolicyCtrlReqTriggers": ["RE_TIMEOUT"] });
    let association = held.sm_policy().unwrap();
    b.gives(&[to(307, at(&a, &format!("{POLICIES}/moved-1/update")))]);
    a.gives(&[]);
    assert!(policy::post_sm_policy_update(&association, &update)
        .await
        .is_ok());
    let held = lookup_policy_binding(&reference).unwrap();
    assert_eq!(held.sm_policy_pcf.nf_instance_id.as_deref(), Some(A));
    assert_eq!(
        held.sm_policy_uri,
        Some(at(&a, &format!("{POLICIES}/moved-1")))
    );
    b.gives(&[]);
    let association = held.sm_policy().unwrap();
    assert!(policy::post_sm_policy_update(&association, &update)
        .await
        .is_ok());
    assert!(b.paths().is_empty());
    assert_eq!(a.paths().len(), 2);

    // To the same PCF, with a path alone.
    a.gives(&[to(307, format!("/x{POLICIES}"))]);
    assert_eq!(asks(supi, 6, json!({})).await.status, 201);
    assert_eq!(a.paths(), [POLICIES.to_string(), format!("/x{POLICIES}")]);

    let expected = (504, "PEER_NOT_RESPONDING".to_string(), Some(38));
    let own = || to(307, POLICIES.to_string());
    let mut to_another = to(307, at(&b, POLICIES));
    to_another
        .1
        .push(("3gpp-Sbi-Target-Nf-Id", format!("nfinst={C}")));
    for (answers, requests) in [
        (vec![to(307, at(&stranger, POLICIES))], 1),
        (
            vec![to(308, format!("//127.0.0.1:{}{POLICIES}", stranger.port))],
            1,
        ),
        (vec![to(308, "nonsense".into())], 1),
        (vec![status(307)], 1),
        (vec![to_another], 1),
        (vec![own(), own(), own()], 3),
    ] {
        a.gives(&answers);
        b.gives(&[]);
        assert_eq!(
            outcome(&asks(supi, 7, json!({})).await),
            expected,
            "{answers:?}"
        );
        assert_eq!(a.creates(), requests, "{answers:?}");
        assert!(b.paths().is_empty(), "{answers:?}");
    }
    global_context().remove_nf_instance(B).await;
    assert!(stranger.paths().is_empty());
    nrf.stop().await;
}

/// #2728: an update that a PCF cannot take goes to another one of its set, and is sent once
/// more when there is none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_survives_an_overloaded_pcf_2728() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (nrf, a, b) = (Nrf::new().await, Pcf::new().await, Pcf::new().await);
    let set = || json!({ "nfSetIdList": [SET] });
    nrf.lists(&[a.profile(A, 1, set()), b.profile(B, 2, set())]);
    let endpoint = pcf_selection::known_pcfs().await.remove(0);
    let association = SmPolicyAssociation::at(&endpoint, "pol-1");
    let update = || policy::sm_policy_update(&association, &["RES_MO_RE"], None, None);

    a.gives(&[status(503)]);
    b.gives(&[]);
    assert!(update().await.is_ok());
    assert_eq!((a.paths().len(), b.paths().len()), (1, 1));

    // The set's other PCF does no better: its answer does not hide the first.
    a.gives(&[status(503)]);
    b.gives(&[status(404)]);
    assert!(update().await.is_ok(), "the second time");
    assert_eq!((a.paths().len(), b.paths().len()), (2, 1));

    // A refusal is one, and is not repeated.
    a.gives(&[problem(403, "POLICY_CONTEXT_DENIED")]);
    b.gives(&[]);
    let refused = update().await.unwrap_err();
    assert_eq!(refused.refusal(), Some(("SUBSCRIPTION_DENIED", 29)));
    assert_eq!((a.paths().len(), b.paths().len()), (1, 0));
    nrf.stop().await;
}

/// #2728: what the UE and the AMF are told of a QoS that is not granted.
#[test]
fn a_ue_s_qos_is_refused_with_a_cause_of_the_reject_2728() {
    use policy::PolicyError;
    let rejected = |status, cause: &str| PolicyError::Rejected {
        status,
        detail: json!({ "cause": cause }).to_string(),
    };
    let busy = PolicyError::Overloaded {
        status: 429,
        retry_after: None,
    };
    let n1 = "N1_SM_ERROR";
    for (why, expected) in [
        (rejected(403, "ERROR_CONFLICTING_REQUEST"), None),
        (
            rejected(403, "ERROR_TRAFFIC_MAPPING_INFO_REJECTED"),
            Some((403, n1, 37)),
        ),
        (rejected(403, "POLICY_CONTEXT_DENIED"), Some((403, n1, 29))),
        (
            rejected(500, "SYSTEM_FAILURE"),
            Some((504, "NETWORK_FAILURE", 31)),
        ),
        (
            rejected(404, "CONTEXT_NOT_FOUND"),
            Some((504, "NETWORK_FAILURE", 31)),
        ),
        (busy, Some((504, "NETWORK_FAILURE", 26))),
        (
            PolicyError::Transport(String::new()),
            Some((504, "PEER_NOT_RESPONDING", 31)),
        ),
    ] {
        assert_eq!(ue_request::refusal(&why), expected, "{why}");
    }
}

/// The subscription of [`create`]'s DNN with this default QoS and Session-AMBR.
fn subscribed(five_qi: u8, arp: u8, ambr: &str) -> (u16, String) {
    configured(
        "internet",
        json!({
            "sessionAmbr": { "uplink": ambr, "downlink": ambr },
            "5gQosProfile": default_qos(five_qi, arp),
        }),
    )
}

/// The UDM's notification that the subscription of the session changed.
pub(super) async fn changed(reference: &str, supi: &str) -> SbiResponse {
    let token = lookup_policy_binding(reference).and_then(|b| b.sdm_notify_token);
    let mut request = sdm_notify(reference, supi);
    let token = token.expect("one for each create");
    request.header.uri = format!(
        "/nsmf-callback/v1/{reference}/sdm-notify/{}",
        token.as_str()
    );
    smf_sbi_request_handler(request).await
}

fn default_qos(five_qi: u8, arp: u8) -> Value {
    json!({ "5qi": five_qi, "priorityLevel": 70, "arp": {
        "priorityLevel": arp, "preemptCap": "MAY_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE",
    }})
}

/// #2723, TS 29.512 §4.2.2.6, §4.2.4.5: the PCF is told the subscribed default QoS in the
/// create and at each change, and its answer is what the session gets, the ARP included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pcf_is_told_the_subscribed_default_qos_2723() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (udm, _port, says, _calls) = udm_answering().await;
    let pcf = Pcf::new().await;
    std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", pcf.port));
    let supi = "imsi-001010000027230";
    *says.lock().unwrap() = subscribed(7, 3, "40 Mbps");
    assert_eq!(asks(supi, 5, json!({})).await.status, 201);
    let sent = pcf.seen.lock().unwrap()[0].1.clone();
    assert_eq!(sent["subsDefQos"], default_qos(7, 3));

    let (reference, held) = binding_of(supi, 5);
    // What it was told last is known after a restart.
    let kept = serde_json::to_string(&held).unwrap();
    let kept: context::PolicyBinding = serde_json::from_str(&kept).unwrap();
    assert!(kept.told_pcf.is_some());
    assert_eq!(kept.told_pcf, held.told_pcf);

    let notify = || async {
        let resp = changed(&reference, supi).await;
        assert_eq!(resp.status, 204);
        side_effects_settled().await;
        let bodies: Vec<Value> = pcf
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.1.clone())
            .collect();
        bodies
    };
    let decision = |five_qi: u8, arp: u8| {
        let qos = default_qos(five_qi, arp);
        let rule = json!({ "sessRuleId": "r", "authDefQos": qos });
        (200, Vec::new(), json!({ "sessRules": { "r": rule } }))
    };
    // Nothing new, although the PCF authorised something else.
    pcf.gives(&[]);
    assert!(notify().await.is_empty());

    // The ARP alone, which a comparison of the 5QI and the Session-AMBR does not see.
    *says.lock().unwrap() = subscribed(7, 2, "40 Mbps");
    pcf.gives(&[decision(8, 2)]);
    let only_qos = json!({
        "repPolicyCtrlReqTriggers": ["DEF_QOS_CH"], "subsDefQos": default_qos(7, 2),
    });
    assert_eq!(notify().await, [only_qos]);
    let held = binding_of(supi, 5).1;
    assert_eq!((held.five_qi, held.arp_priority_level), (8, 2));
    assert_eq!(held.def_arp.unwrap().preempt_cap, "MAY_PREEMPT");

    // The Session-AMBR alone.
    *says.lock().unwrap() = subscribed(7, 2, "50 Mbps");
    pcf.gives(&[]);
    let ambr = json!({ "uplink": "50 Mbps", "downlink": "50 Mbps" });
    let only_ambr = json!({ "repPolicyCtrlReqTriggers": ["SE_AMBR_CH"], "subsSessAmbr": ambr });
    assert_eq!(notify().await, [only_ambr]);

    // Both; refused, so told again with the next notification, and then no more.
    *says.lock().unwrap() = subscribed(6, 4, "60 Mbps");
    let ambr = json!({ "uplink": "60 Mbps", "downlink": "60 Mbps" });
    let both = json!({
        "repPolicyCtrlReqTriggers": ["SE_AMBR_CH", "DEF_QOS_CH"],
        "subsSessAmbr": ambr, "subsDefQos": default_qos(6, 4),
    });
    pcf.gives(&[problem(403, "POLICY_CONTEXT_DENIED")]);
    assert_eq!(notify().await, std::slice::from_ref(&both));
    let held = binding_of(supi, 5).1;
    assert_eq!((held.five_qi, held.arp_priority_level), (8, 2), "kept");
    pcf.gives(&[decision(6, 4)]);
    assert_eq!(notify().await, [both]);
    let held = binding_of(supi, 5).1;
    assert_eq!((held.five_qi, held.arp_priority_level), (6, 4));
    pcf.gives(&[]);
    assert!(notify().await.is_empty());

    // An emergency session has no part of it (§4.2.2.6), nor one without a whole profile.
    let mut emergency = create(supi, 6, 1, 1, "s", "INITIAL_EMERGENCY_REQUEST");
    assert_eq!(handle_sm_context_create(&emergency).await.status, 201);
    let no_arp = json!({ "5gQosProfile": { "5qi": 9 } });
    *says.lock().unwrap() = configured("internet", no_arp);
    emergency = create(supi, 7, 1, 1, "s", "INITIAL_REQUEST");
    assert_eq!(handle_sm_context_create(&emergency).await.status, 201);
    side_effects_settled().await;
    let seen = pcf.seen.lock().unwrap().clone();
    let creates: Vec<_> = seen.iter().filter(|s| s.0.ends_with(POLICIES)).collect();
    assert_eq!(creates.len(), 2);
    assert!(creates.iter().all(|s| s.1.get("subsDefQos").is_none()));

    std::env::remove_var("PCF_URI");
    stop_udm_leg();
    udm.stop().await.ok();
}

/// #2723: without a PCF the subscribed ARP is the session's, and so is a changed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_arp_reaches_a_session_without_a_pcf_2723() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let (udm, _port, says, _calls) = udm_answering().await;
    let supi = "imsi-001010000027231";
    *says.lock().unwrap() = subscribed(7, 3, "40 Mbps");
    assert_eq!(asks(supi, 5, json!({})).await.status, 201);
    let (reference, held) = binding_of(supi, 5);
    assert_eq!((held.arp_priority_level, held.told_pcf), (3, None));
    *says.lock().unwrap() = subscribed(7, 5, "40 Mbps");
    let resp = changed(&reference, supi).await;
    assert_eq!(resp.status, 204);
    side_effects_settled().await;
    assert_eq!(binding_of(supi, 5).1.arp_priority_level, 5);
    stop_udm_leg();
    udm.stop().await.ok();
}

/// #2737: a rule that the PCF has charged is counted once, whichever way the decision comes:
/// with the create, a notification, or the answer to an update.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_that_is_not_charged_is_counted_2737() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (udm, _port, says, _calls) = udm_answering().await;
    let pcf = Pcf::new().await;
    std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", pcf.port));
    let not_charged = || {
        let mut metrics = String::new();
        charging::render(&mut metrics);
        let value = metrics.lines().last().unwrap().rsplit(' ').next().unwrap();
        value.parse::<u64>().unwrap()
    };
    // Rules with a charging decision of their own, `null` for one without.
    let decision = |rules: &[(&str, Value)]| {
        let mut all = json!({ "pccRules": {}, "chgDecs": {}, "qosDecs": {
            "q": { "qosId": "q", "defQosFlowIndication": true },
        }});
        for (at, (id, charging)) in rules.iter().enumerate() {
            all["pccRules"][id] = json!({
                "pccRuleId": id, "precedence": 100 + at, "refQosData": ["q"], "flowInfos": [{
                    "flowDescription": format!("permit out ip from 192.0.2.{} to assigned", at + 1),
                    "flowDirection": "BIDIRECTIONAL",
                }],
            });
            if !charging.is_null() {
                all["pccRules"][id]["refChgData"] = json!([format!("c-{id}")]);
                all["chgDecs"][format!("c-{id}")] = charging.clone();
            }
        }
        all
    };
    let supi = "imsi-001010000027370";
    *says.lock().unwrap() = subscribed(7, 3, "40 Mbps");

    let start = not_charged();
    let first = decision(&[
        ("offline", json!({ "offline": true, "online": false })),
        ("online", json!({ "online": true })),
        // The method is the default one of the session.
        ("open", json!({ "ratingGroup": 1 })),
        ("free", json!({ "offline": false, "online": false })),
        ("none", Value::Null),
    ]);
    pcf.gives(&[(
        201,
        vec![("Location", format!("{POLICIES}/pol-2737"))],
        first.clone(),
    )]);
    assert_eq!(asks(supi, 5, json!({})).await.status, 201);
    assert_eq!(not_charged() - start, 3);
    let (reference, held) = binding_of(supi, 5);
    assert_eq!(held.pcc_decisions.pcc_rules.len(), 5);

    // The same again, and one of them charged that was not.
    let mut again = first;
    again["pccRules"]["none"]["refChgData"] = json!(["c-offline"]);
    let body = json!({ "smPolicyDecision": again }).to_string();
    let request = SbiRequest::post("/").with_body(body, "application/json");
    let status = handle_sm_policy_notify(&reference, &request).await.status;
    assert_eq!((status, not_charged() - start), (204, 4));

    *says.lock().unwrap() = subscribed(7, 2, "40 Mbps");
    let more = decision(&[("more", json!({ "offline": true }))]);
    pcf.gives(&[(200, Vec::new(), more)]);
    assert_eq!(changed(&reference, supi).await.status, 204);
    side_effects_settled().await;
    assert_eq!(not_charged() - start, 5);

    udm.stop().await.ok();
    pcf.server.stop().await.ok();
}

/// #4145: the SCP sends the create to another PCF than the one that the SMF named. It names that
/// one, or relays its absolute `Location`, to which it adds nothing (TS 29.500 §6.10.4). The
/// later requests name that PCF. The SCPs of a process are read once, so
/// [`behind_an_scp_4145`] runs alone in one. The SCP is here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_association_is_at_the_pcf_that_the_scp_chose_4145() {
    let seen: Arc<Mutex<Vec<String>>> = Default::default();
    let sink = seen.clone();
    let (scp, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |r: SbiRequest| {
        let to = r.http.get_header("3gpp-Sbi-Target-apiRoot").cloned();
        let to = to.unwrap_or_default();
        let mut sent = sink.lock().unwrap();
        sent.push(format!("{to}{}", r.header.uri));
        let created = |location: &str| {
            SbiResponse::with_status(201)
                .with_body("{}", "application/json")
                .with_header("Location", location)
        };
        let answer = match sent.len() {
            1 => created(&format!("{POLICIES}/1"))
                .with_header("3gpp-Sbi-Target-apiRoot", "http://pcf-b.invalid:82"),
            3 => created(&format!("http://pcf-b.invalid:82{POLICIES}/2")),
            5 => created(&format!("{POLICIES}/3")),
            _ => SbiResponse::with_status(204),
        };
        std::future::ready(answer)
    })
    .await;
    let run = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", "tests::pcf_selection_tests::behind_an_scp_4145"])
            .args(["--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .env(
                "NEXTGCORE_SBI_SCP",
                format!("http://127.0.0.1:{}", at.port()),
            )
            .output()
            .expect("it runs")
    });
    let run = run.await.unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success() && out.contains("1 passed"),
        "{out}{err}"
    );
    scp.stop().await.ok();
    let expected = [
        ("b.invalid:82", 1),
        ("b.invalid:82", 2),
        ("a.invalid:81", 3),
    ];
    let expected = expected.map(|(at, n)| {
        let create = format!("http://pcf-a.invalid:81{POLICIES}");
        [create, format!("http://pcf-{at}{POLICIES}/{n}/delete")]
    });
    assert_eq!(*seen.lock().unwrap(), expected.concat());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "an_association_is_at_the_pcf_that_the_scp_chose_4145 runs it"]
async fn behind_an_scp_4145() {
    let pcf = crate::policy::PcfEndpoint {
        host: "pcf-a.invalid".into(),
        port: 81,
        ..Default::default()
    };
    let session = crate::policy::SmPolicyCreateContext {
        supi: "imsi-001010000004145",
        psi: 5,
        dnn: "internet",
        sst: 1,
        notification_uri: "http://127.0.0.1:9/cb",
        ..Default::default()
    };
    for _ in 0..3 {
        let decision = crate::policy::sm_policy_create(&pcf, &session)
            .await
            .map_err(|e| e.to_string())
            .expect("created");
        let made =
            crate::sm_policy_association::SmPolicyAssociation::created(&decision, &pcf.identity());
        crate::delete_unused_sm_policy(made.expect("an association")).await;
    }
}
