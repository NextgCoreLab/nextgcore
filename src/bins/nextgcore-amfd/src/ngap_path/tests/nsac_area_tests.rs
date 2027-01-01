//! #3008: the NSACFs of an AMF that belongs to an NSAC service area. The NRF, the NSACFs and the
//! other NFs are HTTP servers.

use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::{poll_until, sbi_server_on_free_port};
use serde_json::{json, Value};

use super::handler_tests::{secured_registered_ue, ASSOC};
use super::integrity_failure_tests::PcfEnv;
use super::nsac_area::{slices_elsewhere, SlicesElsewhere};
use super::slice_selection_tests::{stand_in, NssfEnv, Serves};
use super::*;
use crate::gmm_build::registration_type::{INITIAL, MOBILITY_UPDATING};
use crate::test_support::NrfUriBack;

const S1: SNssai = SNssai { sst: 1, sd: None };
const S2A: SNssai = SNssai {
    sst: 2,
    sd: Some(0xA),
};

type Bodies = Arc<std::sync::Mutex<Vec<Value>>>;

/// This AMF belongs to the NSAC service area `north` while held, under `CONTEXT_GUARD`.
pub(super) struct North;

impl North {
    pub(super) fn set() -> Self {
        Self::write(Some("north".to_string()));
        Self
    }

    fn write(area: Option<String>) {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.nsac_service_area = area;
    }
}

impl Drop for North {
    fn drop(&mut self) {
        Self::write(None);
    }
}

/// An NSACF that admits every UE, and what it is asked.
struct Nsacf {
    _server: SbiServer,
    port: u16,
    asked: Bodies,
}

impl Nsacf {
    async fn start() -> Self {
        nextgcore_sbi::test_support::use_dev_profile();
        let asked = Bodies::default();
        let sink = asked.clone();
        let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let body = request.http.content.as_deref().unwrap_or_default();
            let body = serde_json::from_str(body).unwrap_or_default();
            sink.lock().expect("sink").push(body);
            async { SbiResponse::with_status(204) }
        })
        .await;
        Self {
            _server: server,
            port: addr.port(),
            asked,
        }
    }

    /// The profile, with the areas in it, and only for the slices with `sst`.
    fn of(&self, areas: Value, sst: u8) -> Value {
        json!({
            "nfInstanceId": format!("30080000-0000-4000-8000-{:012}", self.port),
            "nfType": "NSACF",
            "ipv4Addresses": ["127.0.0.1"],
            "sNssais": [{ "sst": sst, "wildcardSd": true }],
            "nsacfInfo": { "nsacfCapability": {}, "nsacSaiList": areas },
            "nfServices": [{
                "serviceName": "nnsacf-nsac",
                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": self.port }],
            }],
        })
    }

    /// `nsacServiceArea`, flag, SST and `ueRegInd` of the requests since the last time.
    fn asked(&self) -> Vec<(Value, String, u64, Value)> {
        let bodies = std::mem::take(&mut *self.asked.lock().expect("bodies"));
        let one = |body: &Value| {
            let info = &body["ueACRequestInfo"][0];
            assert_eq!(info["ueRegInd"], Value::Null, "it is of the operation");
            let operation = &info["acuOperationList"][0];
            (
                body["nsacServiceArea"].clone(),
                operation["updateFlag"].as_str().expect("a flag").into(),
                operation["snssai"]["sst"].as_u64().expect("an SST"),
                operation["ueRegInd"].clone(),
            )
        };
        bodies.iter().map(one).collect()
    }
}

/// Of a UE that comes from another AMF with the slice, or not.
fn increase(sst: u64, is_from_there: bool) -> (Value, String, u64, Value) {
    let indication = if is_from_there {
        Value::Bool(true)
    } else {
        Value::Null
    };
    ("north".into(), "INCREASE".into(), sst, indication)
}

/// An NRF that knows `nsacfs` and no other NF, as the NRF of this AMF while held.
struct Nrf {
    _server: SbiServer,
    _back: NrfUriBack,
    nsacfs: Bodies,
    /// It takes the requests and does not answer.
    hangs: Arc<std::sync::atomic::AtomicBool>,
}

impl Nrf {
    async fn with(nsacfs: Vec<Value>) -> Self {
        let nsacfs = Arc::new(std::sync::Mutex::new(nsacfs));
        let known = nsacfs.clone();
        let hangs = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let silent = hangs.clone();
        let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let is_ours = request.http.get_param("target-nf-type").map(String::as_str);
            let found = if is_ours == Some("NSACF") {
                known.lock().expect("NSACFs").clone()
            } else {
                Vec::new()
            };
            let body = json!({ "validityPeriod": 60, "nfInstances": found });
            let is_silent = silent.load(std::sync::atomic::Ordering::SeqCst);
            async move {
                if is_silent {
                    std::future::pending::<()>().await;
                }
                SbiResponse::ok().with_json_body(&body).expect("json")
            }
        })
        .await;
        let back = NrfUriBack(global_context().get_nrf_uri().await);
        let uri = format!("http://127.0.0.1:{}", addr.port());
        global_context().set_nrf_uri(uri).await;
        Self {
            _server: server,
            _back: back,
            nsacfs,
            hangs,
        }
    }
}

fn supi(id: u64) -> String {
    format!("imsi-00101{id:010}")
}

/// What an old AMF transferred for the UE `of`, which had `allowed`.
fn transferred(of: u64, allowed: Value) -> PendingContextTransfer {
    let request = super::guti_registration_request(MOBILITY_UPDATING, 0x0759_3008);
    let guti = parse_registration_request_pdu(&request).and_then(|r| r.guti);
    PendingContextTransfer {
        peer_host: "127.0.0.1".to_string(),
        peer_port: 1,
        presented: guti.expect("a 5G-GUTI"),
        supi: supi(of),
        ue_context: json!({
            "supi": supi(of),
            "mmContextList": [
                { "accessType": "NON_3GPP_ACCESS", "allowedNssai": [{ "sst": 2, "sd": "00000a" }] },
                { "accessType": "3GPP_ACCESS", "allowedNssai": allowed },
            ],
        }),
        to_release: Vec::new(),
        own_updates: Arc::default(),
    }
}

/// A registration of UE `id` with both slices, at an AMF whose NSACFs are in `nsacfs` and,
/// `configured`, at a port. The slices that it has then. After it the UE leaves, and `at` have
/// got all requests.
async fn register(
    at: &[&Nsacf],
    id: u64,
    kind: u8,
    in_an_area: bool,
    nsacfs: Vec<Value>,
    configured: Option<u16>,
    pending: Option<PendingContextTransfer>,
) -> Vec<SNssai> {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _nsac = crate::nsac::NSAC_TEST_LOCK.lock().await;
    let nssai = json!({ "defaultSingleNssais": [{ "sst": 1 }, { "sst": 2, "sd": "00000A" }] });
    let (_nf, port, _) = stand_in(nssai, None).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _pcf = PcfEnv::set(port);
    let _nsacf = configured.map(NssfEnv::set);
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[S1, S2A]);
    let _north = in_an_area.then(North::set);
    let _nrf = Nrf::with(nsacfs).await;
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    secured_registered_ue(&mut server, id, 61);
    server.ue_auth_state.with_mut(id, |state| {
        state.registered = false;
        state.pending_context_transfer = pending.clone().map(Box::new);
        state.amf_ue.supi = Some(supi(id));
        state.amf_ue.registration_type = kind;
        state.amf_ue.requested_nssai = vec![S1, S2A];
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        state.amf_ue.nr_tai.tac = 1;
    });
    let _ = server.complete_registration(ASSOC, id, 61).await;
    server.settle_steps().await;
    let ue = server.ue_auth_state.get(id);
    let is_admitted = |s: &&SNssai| crate::nsac::is_admitted(&supi(id), "3GPP_ACCESS", s);
    let admitted = [S1, S2A].iter().filter(is_admitted).count();
    server.count_out_at_nsacf(id);
    // An INCREASE and a DECREASE for each, while this AMF is in the area.
    let got = || {
        at.iter()
            .map(|n| n.asked.lock().expect("bodies").len())
            .sum::<usize>()
    };
    let all = || async { (got() >= 2 * admitted).then_some(()) };
    let waited = poll_until(Duration::from_secs(5), Duration::from_millis(20), all).await;
    assert!(waited.is_some(), "{} requests", got());
    server.forget_ue(id);
    ue.map(|ue| ue.amf_ue.allowed_nssai.clone())
        .unwrap_or_default()
}

/// SST 1 has an NSACF for the area, and SST 2 only one for the entire PLMN. The one of another
/// area is asked nothing, though it is the first by its ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_slice_is_counted_at_the_nsacf_of_the_area_3008() {
    let (south, north, primary) = (
        Nsacf::start().await,
        Nsacf::start().await,
        Nsacf::start().await,
    );
    let mut other = south.of(json!(["south"]), 1);
    other["nfInstanceId"] = "00000000-0000-4000-8000-000000000000".into();
    let nsacfs = vec![
        other,
        south.of(json!(["south"]), 2),
        primary.of(json!(["ENTIRE_PLMN"]), 2),
        north.of(json!(["south", "north"]), 1),
    ];
    let allowed = register(
        &[&north, &primary],
        30_080_101,
        INITIAL,
        true,
        nsacfs,
        None,
        None,
    )
    .await;
    assert_eq!(allowed, [S1, S2A]);
    for (nsacf, sst) in [(&north, 1), (&primary, 2)] {
        let decrease = ("north".into(), "DECREASE".into(), sst, Value::Null);
        assert_eq!(nsacf.asked(), [increase(sst, false), decrease]);
    }
    assert_eq!(south.asked(), []);
}

/// Without an NSACF for the area the UE has the slice, and is counted nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_nsacf_of_another_area_is_not_asked_3008() {
    let (south, configured) = (Nsacf::start().await, Nsacf::start().await);
    let nsacfs = vec![south.of(json!(["south"]), 1), south.of(json!(["south"]), 2)];
    let allowed = register(
        &[&south],
        30_080_111,
        INITIAL,
        true,
        nsacfs.clone(),
        None,
        None,
    )
    .await;
    assert_eq!(allowed, [S1, S2A]);
    assert_eq!(south.asked(), []);
    // `NSACF_SBI_ADDR` names one.
    let at = Some(configured.port);
    let allowed = register(&[&configured], 30_080_112, INITIAL, true, nsacfs, at, None).await;
    assert_eq!(allowed, [S1, S2A]);
    assert_eq!(
        configured.asked()[..2],
        [increase(1, false), increase(2, false)]
    );
    assert_eq!(south.asked(), []);
}

/// Then there is no request at all, not even one to a default address. So it is also for an AMF
/// that belongs to no area (#4129).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_nsacf_there_is_no_address_3008() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = super::SmfEnvGuard::acquire(1).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _nrf = Nrf::with(Vec::new()).await;
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    let plmn = PlmnId::new("001", "01");
    let of = |snssai, was_elsewhere| crate::nsac::Asked {
        snssai,
        nsacf: None,
        was_elsewhere,
        home: None,
    };
    let asked = super::nsac_area::asked(&[S1, S2A], &plmn, &[S2A], until);
    assert_eq!(asked.await, [of(S1, false), of(S2A, false)]);
    let _north = North::set();
    let asked = super::nsac_area::asked(&[S1, S2A], &plmn, &[S2A], until);
    assert_eq!(asked.await, [of(S1, false), of(S2A, true)]);
}

/// An NRF that takes the request and does not answer: the UE that makes the search is counted at
/// the NSACF that is known, and without one at that of `NSACF_SBI_ADDR`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_nrf_leaves_no_ue_uncounted_3008() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = super::SmfEnvGuard::acquire(1).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _north = North::set();
    let (known, configured) = (Nsacf::start().await, Nsacf::start().await);
    let _nsacf = NssfEnv::set(configured.port);
    let profile = known.of(json!(["north"]), 1);
    let nrf = Nrf::with(vec![profile.clone()]).await;
    let plmn = PlmnId::new("001", "01");
    let ports = |slices: Vec<SNssai>| {
        let plmn = plmn.clone();
        async move {
            let until = tokio::time::Instant::now() + Duration::from_secs(10);
            let asked = super::nsac_area::asked(&slices, &plmn, &[], until).await;
            let port = |asked: crate::nsac::Asked| asked.nsacf.map(|(_, port)| port);
            asked.into_iter().map(port).collect::<Vec<_>>()
        }
    };
    assert_eq!(ports(vec![S1]).await, [Some(known.port)]);
    nrf.hangs.store(true, std::sync::atomic::Ordering::SeqCst);
    let id = profile["nfInstanceId"].as_str().expect("an ID").to_string();
    let change = crate::nrf_subscription::NotifyAction::Evict(id);
    let _ = crate::nrf_subscription::apply_notification("NSACF", &change).await;
    let started = std::time::Instant::now();
    let both = ports(vec![S1, S2A]).await;
    assert_eq!(both, [Some(known.port), Some(configured.port)]);
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(2), "no search: {waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
}

/// `ueRegInd` is for the slices in the Allowed NSSAI of the old AMF, of this UE and for this
/// access, when the UE moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_from_another_amf_is_told_to_the_nsacf_3008() {
    let nsacf = Nsacf::start().await;
    let all = || {
        let north = || json!(["north"]);
        vec![nsacf.of(north(), 1), nsacf.of(north(), 2)]
    };
    let had = json!([{ "sst": 1 }, { "sst": 9 }]);
    for (n, kind, of, told) in [
        (0, MOBILITY_UPDATING, 30_080_120, true),
        (1, INITIAL, 30_080_121, false),
        (2, MOBILITY_UPDATING, 30_080_129, false),
    ] {
        let id = 30_080_120 + n;
        let pending = Some(transferred(of, had.clone()));
        let allowed = register(&[&nsacf], id, kind, true, all(), None, pending).await;
        assert_eq!(allowed, [S1, S2A], "case {n}");
        assert_eq!(
            nsacf.asked()[..2],
            [increase(1, told), increase(2, false)],
            "case {n}"
        );
    }
}

/// An AMF that belongs to no area says nothing of areas.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_area_the_request_is_as_before_3008() {
    let nsacf = Nsacf::start().await;
    let pending = Some(transferred(30_080_131, json!([{ "sst": 1 }])));
    let at = Some(nsacf.port);
    let mobility = MOBILITY_UPDATING;
    let allowed = register(
        &[&nsacf],
        30_080_131,
        mobility,
        false,
        Vec::new(),
        at,
        pending,
    )
    .await;
    assert_eq!(allowed, [S1, S2A]);
    let plain = |sst| (Value::Null, "INCREASE".to_string(), sst, Value::Null);
    assert_eq!(nsacf.asked()[..2], [plain(1), plain(2)]);
}

/// The list that is read of another AMF has an end.
#[test]
fn a_transferred_list_is_read_up_to_its_limit_3008() {
    let mut ue = UeNasContext::new(1, 1, 1, crate::context::nas_security_canary());
    ue.amf_ue.registration_type = MOBILITY_UPDATING;
    let many: Vec<Value> = (1..=200).map(|sst| json!({ "sst": sst })).collect();
    ue.pending_context_transfer = Some(Box::new(transferred(7, many.into())));
    let read: Vec<u8> = slices_elsewhere(&ue, &supi(7))
        .iter()
        .map(|s| s.sst)
        .collect();
    assert_eq!(read, [1, 2, 3, 4, 5, 6, 7, 8]);
    for wrong in [json!("1"), json!([1, { "sst": 256 }, { "sd": "000001" }])] {
        ue.pending_context_transfer = Some(Box::new(transferred(7, wrong)));
        assert_eq!(slices_elsewhere(&ue, &supi(7)), []);
    }
}

/// What a handover brought is for one registration, however it ends.
#[test]
fn the_slices_of_a_handover_are_for_one_registration_3008() {
    let mut ue = UeNasContext::new(1, 1, 1, crate::context::nas_security_canary());
    ue.amf_ue.registration_type = MOBILITY_UPDATING;
    ue.slices_elsewhere = SlicesElsewhere::of_arrival(&[S1]);
    assert_eq!(slices_elsewhere(&ue, "imsi-1"), [], "it has not started");
    ue.slices_elsewhere = SlicesElsewhere::in_registration(ue.slices_elsewhere.take());
    assert_eq!(slices_elsewhere(&ue, "imsi-1"), [S1]);
    ue.slices_elsewhere = SlicesElsewhere::in_registration(ue.slices_elsewhere.take());
    assert_eq!(slices_elsewhere(&ue, "imsi-1"), []);
}

/// When the NRF tells that the NSACF has changed, or it does not answer, the NRF is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_nsacf_that_is_gone_is_replaced_3008() {
    // Its NRF is that of the other tests too, while they hold no lock of this one.
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let plmn = PlmnId::new("001", "01");
    let at = |port: u16| Some(("127.0.0.1".to_string(), port));
    let gone = nextgcore_sbi::test_support::refused_port();
    let (told, last) = (Nsacf::start().await, Nsacf::start().await);
    let mut dead = told.of(json!(["north"]), 1);
    dead["nfServices"][0]["ipEndPoints"][0]["port"] = gone.into();
    dead["nfInstanceId"] = "30080000-0000-4000-8000-0000000000dd".into();
    let find = || crate::sbi_path::nsacf_of_area("north", &S1, &plmn, Duration::from_secs(5));
    let env = super::SmfEnvGuard::acquire(1).await;
    let nrf = Nrf::with(vec![told.of(json!(["north"]), 1)]).await;
    assert_eq!(find().await, at(told.port));
    *nrf.nsacfs.lock().expect("NSACFs") = vec![dead];
    let id = told.of(json!([]), 1)["nfInstanceId"].clone();
    let change = crate::nrf_subscription::NotifyAction::Evict(id.as_str().expect("an ID").into());
    let _ = crate::nrf_subscription::apply_notification("NSACF", &change).await;
    assert_eq!(find().await, at(gone));

    *nrf.nsacfs.lock().expect("NSACFs") = vec![last.of(json!(["north"]), 1)];
    let admission = crate::nsac::tests::admission("imsi-001010030080141", 1, gone);
    let call = crate::sbi_path::call_nsacf_ue_admission(&admission, false);
    assert!(call.await.expect("admitted").unanswered);
    drop(env);
    // Not more often than every five seconds.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let _env = super::SmfEnvGuard::acquire(1).await;
    assert_eq!(find().await, at(last.port));
}

/// The NSACF of the area for a test with an AMF of its own.
pub(super) struct AreaNsacf {
    nsacf: Nsacf,
    _nrf: Nrf,
    _north: North,
}

impl AreaNsacf {
    pub(super) async fn start() -> Self {
        let nsacf = Nsacf::start().await;
        let of = |sst| nsacf.of(json!(["north"]), sst);
        let nrf = Nrf::with(vec![of(1), of(2)]).await;
        Self {
            nsacf,
            _nrf: nrf,
            _north: North::set(),
        }
    }

    /// The SST and `ueRegInd` of each INCREASE since the last time.
    pub(super) fn increases(&self) -> Vec<(u64, bool)> {
        let asked = self.nsacf.asked().into_iter();
        asked
            .filter(|(_, flag, ..)| flag == "INCREASE")
            .map(|(_, _, sst, indication)| (sst, indication == true))
            .collect()
    }
}
