//! Requests that wait for the UE, over the Namf router and the live NGAP path: deferred
//! location (#3386), EnableUEReachability (#2827) and the current location (#2828).

use super::handler_tests::*;
use super::positioning_reach_tests::{cause_of, json_of, live_ue, plain_nas_sent};
use super::*;
use crate::namf_server::test_namf_request_handler as namf;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::UnboundedReceiver;

const LMF_ID: &str = "33860000-0000-4000-8000-0000000000aa";

/// The locks of the process-wide state that these tests use.
struct Locks {
    _context: tokio::sync::MutexGuard<'static, ()>,
    _cache: tokio::sync::MutexGuard<'static, ()>,
    _downlinks: tokio::sync::MutexGuard<'static, ()>,
    _pages: tokio::sync::MutexGuard<'static, ()>,
    _strategy: tokio::sync::MutexGuard<'static, ()>,
}

async fn locks() -> Locks {
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let locks = Locks {
        _context,
        _cache: crate::sbi_path::nf_cache_test_lock().lock().await,
        _downlinks: crate::test_support::POSITIONING_DL_LOCK.lock().await,
        _pages: crate::context::PAGING_MAP_TEST_LOCK.lock().await,
        _strategy: crate::test_support::PAGING_STRATEGY_LOCK.lock().await,
    };
    crate::context::amf_context_init(64, 1024, 4096);
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    locks
}

type Answer = Box<dyn Fn() -> SbiResponse + Send>;

/// A server that records each request as (path, body) and gives `answer`.
async fn stand_in(
    answer: Arc<Mutex<Answer>>,
) -> (SbiServer, u16, UnboundedReceiver<(String, Value)>) {
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    server
        .start(move |req: SbiRequest| {
            if req.header.uri.starts_with("/event/") {
                let wanted = Some("Namf_Location_onUELocationNotification");
                nextgcore_sbi::test_support::assert_callback(&req, wanted);
            }
            let body = req.http.content.as_deref().unwrap_or("null");
            let body = serde_json::from_str(body).expect("JSON");
            let _ = tx.send((req.header.uri.clone(), body));
            let answer = answer.lock().expect("answer")();
            async move { answer }
        })
        .await
        .expect("start");
    (server, addr.port(), rx)
}

fn answers(status: u16, body: Option<Value>) -> Answer {
    Box::new(move || {
        let resp = SbiResponse::with_status(status)
            .with_header("3gpp-Sbi-Producer-Id", format!("nfinst={LMF_ID}"));
        match &body {
            Some(body) => resp.with_json_body(body).expect("json"),
            None => resp,
        }
    })
}

/// An LMF that this AMF asks, and a GMLC.
struct Peers {
    lmf_answer: Arc<Mutex<Answer>>,
    lmf: UnboundedReceiver<(String, Value)>,
    gmlc: UnboundedReceiver<(String, Value)>,
    gmlc_port: u16,
    _servers: [SbiServer; 2],
}

impl Peers {
    async fn new() -> Self {
        let lmf_answer = Arc::new(Mutex::new(answers(204, None)));
        let (lmf_server, port, lmf) = stand_in(lmf_answer.clone()).await;
        std::env::set_var("LMF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("LMF_SBI_PORT", port.to_string());
        let ok = Arc::new(Mutex::new(answers(204, None)));
        let (gmlc_server, gmlc_port, gmlc) = stand_in(ok).await;
        Self {
            lmf_answer,
            lmf,
            gmlc,
            gmlc_port,
            _servers: [lmf_server, gmlc_server],
        }
    }

    fn lmf_answers(&self, status: u16, body: Option<Value>) {
        *self.lmf_answer.lock().expect("answer") = answers(status, body);
    }

    /// A deferred request, with `members` besides or in place of the usual ones.
    fn request(&self, ldr_type: &str, reference: &str, members: Value) -> Value {
        let mut body = json!({
            "lcsClientType": "VALUE_ADDED_SERVICES",
            "lcsLocation": "DEFERRED_LOCATION",
            "ldrType": ldr_type,
            "ldrReference": reference,
            "hgmlcCallBackURI": "http://hgmlc/cb",
            "locationNotificationUri": format!("http://127.0.0.1:{}/event/tok", self.gmlc_port),
        });
        for (member, value) in members.as_object().expect("members") {
            body[member] = value.clone();
        }
        body
    }
}

impl Drop for Peers {
    fn drop(&mut self) {
        std::env::remove_var("LMF_SBI_ADDR");
        std::env::remove_var("LMF_SBI_PORT");
    }
}

async fn next(rx: &mut UnboundedReceiver<(String, Value)>) -> (String, Value) {
    let got = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
    got.expect("a request").expect("channel open")
}

/// Nothing comes for a while.
async fn silent(rx: &mut UnboundedReceiver<(String, Value)>) {
    let got = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
    assert!(got.is_err(), "{got:?}");
}

async fn post(path: String, body: Value) -> SbiResponse {
    namf(SbiRequest::post(path).with_json_body(&body).expect("json")).await
}

async fn provide_pos_info(supi: &str, body: Value) -> SbiResponse {
    post(format!("/namf-loc/v1/{supi}/provide-pos-info"), body).await
}

fn page(ue: u64) -> Option<crate::context::PagingContext> {
    let ctx = crate::context::amf_self();
    let context = ctx.read().expect("ctx");
    context.paging_find(ue)
}

async fn paged(ue: u64) -> crate::context::PagingContext {
    for _ in 0..200 {
        if let Some(page) = page(ue) {
            return page;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("UE {ue} is not paged");
}

/// A CM-IDLE UE, last seen in cell 0x5_1300.
fn idle(ngap: &mut NgapServer, id: u64, supi: &str) {
    let mut stored = idle_registered_ue(id);
    stored.amf_ue.supi = Some(supi.to_string());
    stored.amf_ue.allowed_nssai = vec![crate::context::SNssai { sst: 1, sd: None }];
    stored.association_id = 1;
    let plmn = PlmnId::new("001", "01");
    stored.amf_ue.nr_tai.plmn_id = plmn.clone();
    stored.amf_ue.nr_tai.tac = 0x74;
    stored.amf_ue.nr_cgi.plmn_id = plmn;
    stored.amf_ue.nr_cgi.cell_id = 0x0005_1300;
    ngap.ue_auth_state.insert(id, stored);
}

/// The UE comes back with a Service Request from cell 0x5_1200, as `new`.
async fn back(ngap: &mut NgapServer, old: u64, new: u64) {
    ngap.forced_amf_ue_ngap_id = Some(new);
    let pdu = service_request_initial_ue(protected_service_request([0; 4], old as u32));
    let _ = ngap.handle_initial_ue_message(1, &pdu).await;
    assert!(ngap.ue_auth_state.get(new).is_some(), "the UE is back");
}

/// Two EnableUEReachability and a ProvideLocationInfo with reqCurrentLoc, all at once.
#[allow(clippy::type_complexity)]
fn three_requests(supi: &str) -> [tokio::task::JoinHandle<SbiResponse>; 3] {
    let reach = format!("/namf-mt/v1/ue-contexts/{supi}/ue-reachind");
    let locate = format!("/namf-loc/v1/{supi}/provide-loc-info");
    [
        (reach.clone(), json!({ "reachability": "REACHABLE" })),
        (reach, json!({ "reachability": "REACHABLE" })),
        (locate, json!({ "reqCurrentLoc": true })),
    ]
    .map(|(path, body)| tokio::spawn(post(path, body)))
}

/// #2827, #2828: an idle UE is paged, once for all that wait for it, and they are answered
/// when it is back, with its new cell. Without reqCurrentLoc nobody is paged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_ue_is_paged_for_those_that_need_it() {
    let _locks = locks().await;
    let _guamis = serve_only_local_guami();
    let mut ngap = capturing_ngap_server().await;
    let (old, new, supi) = (28_270_001u64, 28_270_002u64, "imsi-001010000282701");
    idle(&mut ngap, old, supi);

    let resp = post(format!("/namf-loc/v1/{supi}/provide-loc-info"), json!({})).await;
    assert_eq!(resp.status, 200);
    assert_eq!(json_of(&resp)["currentLoc"], false);
    assert!(page(old).is_none(), "the last known location needs no page");

    let waiting = three_requests(supi);
    let first = paged(old).await;
    assert!(!first.holds_transfer(), "a downlink may take the page over");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(waiting.iter().all(|w| !w.is_finished()));
    ngap.process_paging_with(Duration::from_secs(60)).await;
    back(&mut ngap, old, new).await;
    let mut answers = Vec::new();
    for w in waiting {
        let resp = w.await.expect("no panic");
        assert_eq!(resp.status, 200, "{}", cause_of(&resp));
        answers.push(json_of(&resp));
    }
    assert_eq!(answers[0]["reachability"], "REACHABLE");
    assert_eq!(answers[1]["reachability"], "REACHABLE");
    assert_eq!(answers[2]["currentLoc"], true);
    assert_eq!(answers[2]["ratType"], "NR");
    let cell = &answers[2]["location"]["nrLocation"]["ncgi"]["nrCellId"];
    assert_eq!(cell, "000051200");
    assert!(page(old).is_none());
    ngap.forget_ue(new);
}

/// #2827, #2828: a UE that does not answer, and one that cannot be paged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ue_that_does_not_answer_its_page_is_not_reachable() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, supi) = (28_270_011u64, "imsi-001010000282711");
    idle(&mut ngap, ue, supi);
    let [a, b, locate] = three_requests(supi);
    paged(ue).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    while page(ue).is_some() {
        ngap.process_paging_with(Duration::ZERO).await;
    }
    for reach in [a, b] {
        let resp = reach.await.expect("no panic");
        assert_eq!(resp.status, 504);
        assert_eq!(cause_of(&resp), "UE_NOT_RESPONDING");
    }
    let resp = locate.await.expect("no panic");
    assert_eq!(resp.status, 200);
    let body = json_of(&resp);
    assert_eq!(body["currentLoc"], false);
    let cell = &body["location"]["nrLocation"]["ncgi"]["nrCellId"];
    assert_eq!(cell, "000051300", "the last known one");

    // Without a registration area there is nowhere to page it.
    ngap.ue_auth_state.with_mut(ue, |s| s.association_id = 0);
    let [a, _, locate] = three_requests(supi);
    assert_eq!(cause_of(&a.await.expect("no panic")), "UE_NOT_REACHABLE");
    assert_eq!(locate.await.expect("no panic").status, 200);
    assert!(page(ue).is_none());
    ngap.forget_ue(ue);
}

/// #3386, #3104: a deferred request is accepted at once, the idle UE is paged, and only
/// then the LMF is asked, with all that the event needs. The GMLC is told that it is
/// active, and at which LMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deferred_request_waits_for_the_ue_and_reaches_the_lmf() {
    let _locks = locks().await;
    let _guamis = serve_only_local_guami();
    let mut ngap = capturing_ngap_server().await;
    let mut peers = Peers::new().await;
    let (old, new, supi) = (33_860_001u64, 33_860_002u64, "imsi-001010000338601");
    idle(&mut ngap, old, supi);
    let event = json!({ "linearDistance": 50, "occurrenceInfo": "ONE_TIME_EVENT" });
    let area = json!([{ "areaType": "NR_CELL_GLOBAL_IDENTITY" }]);
    let body = peers.request(
        "MOTION",
        "0a1b",
        json!({
            "motionEventInfo": event,
            "evtRptAllowedAreas": area,
            "reportingInd": "OUTSIDE_REPORTING",
            "lcsQoS": { "hAccuracy": 10.0 },
        }),
    );
    // The same request twice is one request.
    for _ in 0..2 {
        let resp = provide_pos_info(supi, body.clone()).await;
        assert_eq!(resp.status, 204, "{}", cause_of(&resp));
    }
    paged(old).await;
    silent(&mut peers.lmf).await;
    back(&mut ngap, old, new).await;

    let (path, input) = next(&mut peers.lmf).await;
    assert!(path.ends_with("/nlmf-loc/v1/determine-location"), "{path}");
    let own = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf);
    for (member, want) in [
        ("supi", json!(supi)),
        ("amfId", json!(own)),
        ("ldrType", json!("MOTION")),
        ("ldrReference", json!("0a1b")),
        ("hgmlcCallBackURI", json!("http://hgmlc/cb")),
        ("motionEventInfo", event),
        ("evtRptAllowedAreas", area),
        ("reportingInd", json!("OUTSIDE_REPORTING")),
        ("locationQoS", json!({ "hAccuracy": 10.0 })),
    ] {
        assert_eq!(input[member], want, "{member}");
    }
    assert_eq!(input["ncgi"]["nrCellId"], "000051200", "where it is now");
    let (path, event) = next(&mut peers.gmlc).await;
    assert!(path.ends_with("/event/tok"), "{path}");
    assert_eq!(event["locationEvent"], "ACTIVATION_OF_DEFERRED_LOCATION");
    assert_eq!(event["supi"], supi);
    assert_eq!(event["ldrReference"], "0a1b");
    assert_eq!(event["hgmlcCallBackURI"], "http://hgmlc/cb");
    assert_eq!(event["servingLMFIdentification"], LMF_ID);
    assert!(event["terminationCause"].is_null() && event["locationEstimate"].is_null());
    silent(&mut peers.lmf).await;
    silent(&mut peers.gmlc).await;
    ngap.forget_ue(new);
}

/// #3386: what the GMLC is told for each answer of the LMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gmlc_hears_what_the_lmf_answered() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let mut peers = Peers::new().await;
    let (ue, supi) = (33_860_011u64, "imsi-001010000338611");
    live_ue(&mut ngap, ue, 200, supi);
    let estimate = json!({ "shape": "POINT", "point": { "lat": 40.0, "lon": -74.0 } });
    let located = json!({ "locationEstimate": estimate, "ageOfLocationEstimate": 0 });
    let refusal = json!({ "status": 403, "cause": "UNSUPPORTED_BY_UE" });
    let active = "ACTIVATION_OF_DEFERRED_LOCATION";
    let ended = "CANCELLATION_OF_DEFERRED_LOCATION";
    let periodic = json!({ "periodicEventInfo":
        { "reportingAmount": 2, "reportingInterval": 10 } });
    let area = json!({ "areaEventInfo": { "areaDefinition": [] } });
    for (n, (ldr_type, info, status, answer, event, cause, has_location)) in [
        (
            "PERIODIC",
            &periodic,
            200,
            Some(&located),
            active,
            None,
            true,
        ),
        ("LEAVING_FROM_AREA", &area, 204, None, active, None, false),
        (
            "ENTERING_INTO_AREA",
            &area,
            403,
            Some(&refusal),
            ended,
            Some("TERMINATION_BY_NETWORK"),
            false,
        ),
        (
            "BEING_INSIDE_AREA",
            &area,
            504,
            None,
            ended,
            Some("TERMINATION_BY_NETWORK"),
            false,
        ),
        (
            "UE_AVAILABLE",
            &json!({}),
            200,
            Some(&located),
            active,
            Some("NORMAL_TERMINATION"),
            true,
        ),
        // It is available even if it cannot be located.
        (
            "UE_AVAILABLE",
            &json!({}),
            504,
            None,
            active,
            Some("NORMAL_TERMINATION"),
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        peers.lmf_answers(status, answer.cloned());
        let reference = format!("0{n}");
        let body = peers.request(ldr_type, &reference, info.clone());
        assert_eq!(provide_pos_info(supi, body).await.status, 204);
        let (_, input) = next(&mut peers.lmf).await;
        let available = ldr_type == "UE_AVAILABLE";
        assert_eq!(input["ldrType"], ldr_type);
        assert_eq!(input["ldrReference"].is_null(), available, "{input}");
        assert_eq!(input["hgmlcCallBackURI"].is_null(), available, "{input}");
        let (_, got) = next(&mut peers.gmlc).await;
        assert_eq!(got["locationEvent"], event, "{ldr_type} {status}");
        assert_eq!(got["terminationCause"].as_str(), cause);
        assert_eq!(got["ldrReference"], reference);
        assert_eq!(got["locationEstimate"].is_object(), has_location);
        assert!(got["ncgi"]["nrCellId"].is_string());
        let lmf = got["servingLMFIdentification"].is_string();
        assert_eq!(lmf, event == active && !available);
    }

    // The GMLC wants no notification, and an immediate request is not a deferred one.
    let mut body = peers.request("MOTION", "0a", json!({ "motionEventInfo": {} }));
    body.as_object_mut()
        .expect("object")
        .remove("locationNotificationUri");
    assert_eq!(provide_pos_info(supi, body.clone()).await.status, 204);
    next(&mut peers.lmf).await;
    body["lcsLocation"] = json!("CURRENT_LOCATION");
    peers.lmf_answers(200, Some(located));
    let resp = provide_pos_info(supi, body).await;
    assert_eq!(resp.status, 200);
    assert_eq!(json_of(&resp)["locationEstimate"], estimate);
    let (_, input) = next(&mut peers.lmf).await;
    assert!(input["ldrType"].is_null(), "{input}");
    silent(&mut peers.gmlc).await;
    ngap.forget_ue(ue);
}

async fn cancel(supi: &str, reference: &str, more: Value) -> SbiResponse {
    let mut body = json!({
        "supi": supi,
        "hgmlcCallBackURI": "http://hgmlc/cb",
        "ldrReference": reference,
    });
    for (member, value) in more.as_object().expect("members") {
        body[member] = value.clone();
    }
    post(format!("/namf-loc/v1/{supi}/cancel-pos-info"), body).await
}

/// The octets of the cancellation for reference 0a1b, after the transaction octet
/// (TS 24.080 §2.4, §4.4.3.76).
fn cancellation() -> Vec<u8> {
    let mut want = vec![
        0x3B, 0x1C, 0x1F, 0xA1, 0x1D, 2, 1, 1, 2, 1, 0x6A, 0x30, 0x15,
    ];
    want.extend([0x80, 2, 0x0A, 0x1B, 0x82, 0x0F]);
    want.extend(b"http://hgmlc/cb");
    want
}

/// #3386, TS 23.273 §6.3.3: a cancellation of a request that waits for its UE ends it and
/// nobody else hears of it. One that comes while the LMF is asked goes to the LMF after
/// its answer, and to the UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_is_not_active_yet_can_be_cancelled() {
    let _locks = locks().await;
    let _guamis = serve_only_local_guami();
    let mut ngap = capturing_ngap_server().await;
    let mut peers = Peers::new().await;
    let (old, new, supi) = (33_860_021u64, 33_860_022u64, "imsi-001010000338621");
    idle(&mut ngap, old, supi);
    // A UE that must not notice is not paged.
    let info = json!({ "motionEventInfo": {}, "ueUnawareInd": true });
    let body = peers.request("MOTION", "0a1b", info);
    assert_eq!(provide_pos_info(supi, body.clone()).await.status, 204);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(page(old).is_none());
    assert_eq!(cancel(supi, "0a1b", json!({})).await.status, 204);
    assert!(page(old).is_none(), "nor for the cancellation");
    back(&mut ngap, old, new).await;
    silent(&mut peers.lmf).await;
    let _ = take_sent_ngap(&mut ngap);

    // The LMF answers when it is let go.
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    *peers.lmf_answer.lock().expect("answer") = Box::new(move || {
        let _ = wait
            .lock()
            .expect("wait")
            .recv_timeout(Duration::from_secs(5));
        SbiResponse::with_status(204)
    });
    assert_eq!(provide_pos_info(supi, body).await.status, 204);
    next(&mut peers.lmf).await;
    assert_eq!(cancel(supi, "0a1b", json!({})).await.status, 204);
    drop(go);
    let (path, got) = next(&mut peers.lmf).await;
    assert!(path.ends_with("/nlmf-loc/v1/cancel-location"), "{path}");
    assert_eq!(got["ldrReference"], "0a1b");
    assert_eq!(got["hgmlcCallBackURI"], "http://hgmlc/cb");
    silent(&mut peers.gmlc).await;
    ngap.process_positioning_downlinks().await;
    let sent = plain_nas_sent_to_new(&mut ngap, new);
    assert_eq!(sent, 1, "the UE is told");
    ngap.forget_ue(new);
}

/// How many downlink NAS transports went to `ue`.
fn plain_nas_sent_to_new(ngap: &mut NgapServer, ue: u64) -> usize {
    let sent = take_sent_ngap(ngap).into_iter();
    sent.filter(|(_, pdu)| {
        matches!(decode_sent(pdu), Sent::DownlinkNas { amf_ue_ngap_id, .. } if amf_ue_ngap_id == ue)
    })
    .count()
}

/// #3386, TS 24.571 §5.2.1.4: the UE gets the cancellation of an active request, without
/// routing information, and its answer ends at the AMF. It is not told when the reports
/// were the gNB's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ue_is_told_of_a_cancellation() {
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let (ue, ran, supi) = (33_860_031u64, 201, "imsi-001010000338631");
    live_ue(&mut ngap, ue, ran, supi);
    let periodic_at_gnb = json!({ "nrppaPeriodicInd": true });
    assert_eq!(cancel(supi, "0a1b", periodic_at_gnb).await.status, 204);
    ngap.process_positioning_downlinks().await;
    assert_eq!(plain_nas_sent(&mut ngap, ue), Vec::<Vec<u8>>::new());

    assert_eq!(cancel(supi, "0a1b", json!({})).await.status, 204);
    ngap.process_positioning_downlinks().await;
    let sent = plain_nas_sent(&mut ngap, ue);
    let [nas] = &sent[..] else {
        panic!("{sent:x?}");
    };
    let message = cancellation();
    assert_eq!(nas[..6], [0x7E, 0, 0x68, 7, 0, message.len() as u8 + 1]);
    assert_eq!((nas[6] & 0x8F, &nas[7..]), (0x0B, &message[..]));

    // RELEASE COMPLETE with a return result.
    let answer = [nas[6] | 0x80, 0x2A, 0x1C, 5, 0xA2, 3, 2, 1, 1];
    let inner = [&[0x7E, 0, 0x67, 7, 0, answer.len() as u8][..], &answer].concat();
    let ul = ue_protect(&inner, 0);
    ngap.handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(ue, ran, &ul))
        .await
        .expect("handled");
    assert_eq!(plain_nas_sent(&mut ngap, ue), Vec::<Vec<u8>>::new());
    ngap.forget_ue(ue);
}

/// A UE between two Paging Time Windows is waited for with a page, which goes out later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deferred_request_waits_for_the_window_3632() {
    use crate::extended_drx::tests::{drx, tmsi_with};
    let _locks = locks().await;
    let mut ngap = capturing_ngap_server().await;
    let peers = Peers::new().await;
    let (ue, supi) = (36_320_001u64, "imsi-001010000363201");
    idle(&mut ngap, ue, supi);
    let long = drx(12, Some(16));
    let tmsi = tmsi_with(long, |w| w.is_some_and(|w| w > Duration::from_secs(3600)));
    ngap.ue_auth_state.with_mut(ue, |s| {
        s.amf_ue.current_guti.tmsi = tmsi;
        s.amf_ue.next_guti = s.amf_ue.current_guti.clone();
        s.amf_ue.extended_drx = Some(long);
    });
    let body = peers.request("MOTION", "0a1b", json!({ "motionEventInfo": {} }));
    assert_eq!(provide_pos_info(supi, body).await.status, 204);
    paged(ue).await;
    ngap.process_paging_with(Duration::ZERO).await;
    assert!(page(ue).expect("it waits").last_sent.is_none());
    assert_eq!(cancel(supi, "0a1b", json!({})).await.status, 204);

    // The UE is told of a cancellation in the same way.
    let ctx = crate::context::amf_self();
    ctx.read().expect("ctx").paging_remove(ue);
    let stored = ngap.ue_auth_state.get(ue).expect("the UE");
    crate::deferred_location::cancel_in_ue(&stored.amf_ue, "0a1b", "http://hgmlc/cb");
    assert!(page(ue).is_some());
    ngap.forget_ue(ue);
}
