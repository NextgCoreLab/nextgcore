//! The LMF's side of an area or motion event against the real AMF handler: what amfd
//! holds for the UE is read as the UE would get it, and the UE's messages are built by
//! amfd and go to the callback URI that amfd holds, through this LMF's router.
use super::*;
use crate::positioning_chain_strict_peer as chain;
use nextgcore_amfd::context::{amf_self, PositioningDlKind};
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const LMF_ID: &str = "lmf-strict-peer";

async fn serve<F>(handler: F) -> (SbiServer, u16)
where
    F: Fn(SbiRequest) -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>>
        + Send
        + Sync
        + 'static,
{
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    server.start(handler).await.expect("server starts");
    (server, addr.port())
}

/// An AMF, an NRF that lists it, an H-GMLC, and one UE.
struct Bed {
    supi: String,
    notified: Arc<Mutex<Vec<Value>>>,
    hgmlc_uri: String,
    servers: Vec<SbiServer>,
    /// The downlink messages not read yet: the class, the correlation and the octets.
    downlinks: Vec<(&'static str, String, Vec<u8>)>,
}

impl Bed {
    async fn new(supi: &str) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::context::lmf_context_init(1024);
        chain::prime_lmf_self();
        lmf_self().read().unwrap().clear_cell_registry_for_test();
        chain::seed_amf_connected_ue(supi);
        chain::seed_capabilities_reported(supi);

        let (amf, amf_port) =
            serve(|req| Box::pin(nextgcore_amfd::namf_request_handler(req))).await;
        let found = json!({ "nfInstances": [{
            "nfInstanceId": "amf-strict-peer",
            "nfServices": [{
                "serviceName": "namf-comm",
                "scheme": "http",
                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": amf_port }]
            }]
        }]})
        .to_string();
        let (nrf, nrf_port) = serve(move |_| {
            let found = found.clone();
            Box::pin(async move { SbiResponse::ok().with_body(found, "application/json") })
        })
        .await;
        crate::global_context()
            .set_nrf_uri(format!("http://127.0.0.1:{nrf_port}"))
            .await;
        let notified: Arc<Mutex<Vec<Value>>> = Arc::default();
        let sink = notified.clone();
        let (gmlc, gmlc_port) = serve(move |req| {
            nextgcore_sbi::test_support::assert_callback(&req, Some("Nlmf_Location_EventNotify"));
            let body = req.http.content.unwrap_or_default();
            sink.lock()
                .unwrap()
                .push(serde_json::from_str(&body).expect("EventNotifyDataExt"));
            Box::pin(async { SbiResponse::no_content() })
        })
        .await;
        Self {
            supi: supi.to_string(),
            notified,
            hgmlc_uri: format!("http://127.0.0.1:{gmlc_port}/gmlc/cb"),
            servers: vec![amf, nrf, gmlc],
            downlinks: Vec::new(),
        }
    }

    async fn stop(self) {
        for server in self.servers {
            let _ = server.stop().await;
        }
    }

    /// An `InputData` for this UE with `event` added.
    fn input(&self, ldr_type: &str, reference: &str, event: Value) -> Value {
        let mut input = json!({
            "supi": self.supi,
            "ldrType": ldr_type,
            "ldrReference": reference,
            "hgmlcCallBackURI": self.hgmlc_uri,
        });
        for (name, value) in event.as_object().unwrap() {
            input[name] = value.clone();
        }
        input
    }

    /// The next downlink message of `class`: its correlation and octets.
    async fn next(&mut self, class: &str) -> (String, Vec<u8>) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let drained = amf_self().read().unwrap().positioning_dl_drain();
            for downlink in drained {
                self.downlinks.push(match downlink.kind {
                    PositioningDlKind::LcsToUe {
                        message,
                        lcs_correlation_id,
                    } => ("LCS", lcs_correlation_id, message),
                    PositioningDlKind::LppToUe {
                        lpp_pdu,
                        lcs_correlation_id,
                    } => ("LPP", lcs_correlation_id.unwrap_or_default(), lpp_pdu),
                    other => panic!("unexpected {other:?}"),
                });
            }
            if let Some(i) = self.downlinks.iter().position(|(c, ..)| *c == class) {
                let (_, corr, octets) = self.downlinks.remove(i);
                return (corr, octets);
            }
            assert!(tokio::time::Instant::now() < deadline, "no {class} message");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn next_lcs(&mut self) -> (String, Message) {
        let (corr, octets) = self.next("LCS").await;
        (corr, Message::decode(&octets).expect("an LCS message"))
    }

    /// Send `octets` of the UE with the routing information `corr`, as amfd relays them.
    async fn uplink(&self, class: &str, corr: &str, octets: &[u8]) -> u16 {
        let callback = {
            let amf = amf_self();
            let amf = amf.read().unwrap();
            let route = amf.lcs_uplink_route_find(&self.supi, corr);
            assert_eq!(
                route.expect("amfd routes it").lmf_id.as_deref(),
                Some(LMF_ID)
            );
            amf.n1n2_subscription_find_n1(&self.supi, class)
                .and_then(|s| s.n1_notify_callback_uri)
                .expect("amfd has where to send it")
        };
        let path = &callback[callback.find("/nlmf-loc").unwrap()..];
        let request = nextgcore_amfd::namf_server::build_n1_message_notify_request(
            path,
            Some("sub"),
            class,
            Some(corr),
            Some(&self.supi),
            octets,
        )
        .unwrap();
        crate::lmf_sbi_request_handler(request).await.status
    }

    async fn uplink_lcs(&self, corr: &str, message: &Message) {
        let octets = message.encode(false).unwrap();
        assert_eq!(self.uplink("LCS", corr, &octets).await, 204);
    }

    /// Invoke `operation` as the UE and return the LMF's answer.
    async fn invoke(&mut self, corr: &str, operation: i64, parameter: Vec<u8>) -> Component {
        let transaction = Transaction {
            value: 4,
            to_originator: false,
        };
        let message = Message {
            kind: MessageType::Register,
            transaction,
            component: Some(Component::Invoke {
                id: 9,
                operation,
                parameter,
            }),
        };
        self.uplink_lcs(corr, &message).await;
        let (answered, answer) = self.next_lcs().await;
        assert_eq!(answered, corr);
        assert_eq!(answer.kind, MessageType::ReleaseComplete);
        assert_eq!(answer.transaction, transaction.answer());
        answer.component.expect("a component")
    }

    async fn report(&mut self, corr: &str, reference: &[u8], event: u8, more: &[u8]) -> Component {
        let parameter = report(&self.hgmlc_uri, reference, event, more);
        self.invoke(corr, operation::EVENT_REPORT, parameter).await
    }

    /// Ask for the event and let the UE accept it. Returns the correlation.
    async fn activate(&mut self, input: Value) -> String {
        let asked = determine(input);
        let (corr, invoke) = self.next_lcs().await;
        self.uplink_lcs(&corr, &accept(&invoke)).await;
        let response = asked.await.unwrap();
        assert_eq!(response.status, 204, "{:?}", response.http.content);
        corr
    }

    async fn notifications(&self, count: usize) -> Vec<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let got = self.notified.lock().unwrap().clone();
            if got.len() >= count {
                assert_eq!(got.len(), count, "{got:?}");
                return got;
            }
            assert!(tokio::time::Instant::now() < deadline, "only {got:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn determine(input: Value) -> tokio::task::JoinHandle<SbiResponse> {
    let request = SbiRequest::post("/nlmf-loc/v1/determine-location")
        .with_body(input.to_string(), "application/json");
    let request = crate::as_test_amf(request);
    tokio::spawn(async move { crate::handle_determine_location(&request).await })
}

fn answer(invoke: &Message, component: Component) -> Message {
    release(invoke.transaction, Some(component))
}

fn accept(invoke: &Message) -> Message {
    answer(
        invoke,
        Component::ReturnResult {
            id: 1,
            result: None,
        },
    )
}

/// An `LCS-EventReportArg` with the members `more` at its end.
fn report(uri: &str, reference: &[u8], event: u8, more: &[u8]) -> Vec<u8> {
    let mut content = vec![0x80, 1, event, 0x81, reference.len() as u8];
    content.extend(reference);
    content.extend([0x82, uri.len() as u8]);
    content.extend(uri.as_bytes());
    content.extend(more);
    [&[0x30, content.len() as u8][..], &content].concat()
}

/// The result of an event report, with or without `normalTermination`.
fn acknowledged(ends: bool) -> Component {
    let result: &[u8] = if ends {
        &[0x30, 3, 0x81, 1, 2]
    } else {
        &[0x30, 0]
    };
    Component::ReturnResult {
        id: 9,
        result: Some((operation::EVENT_REPORT, result.to_vec())),
    }
}

fn refused(error: i64) -> Component {
    Component::ReturnError { id: 9, error }
}

fn ldr(reference: &str) -> Option<LdrContext> {
    lmf_self().read().unwrap().ldr_find(reference)
}

fn area_event(more: Value) -> Value {
    let mut info = json!({ "areaDefinition": [{
        "areaType": "5GS_TRACKING_AREA_IDENTITY",
        "tai": { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" }
    }]});
    for (name, value) in more.as_object().unwrap() {
        info[name] = value.clone();
    }
    json!({ "areaEventInfo": info })
}

fn motion_event(more: Value) -> Value {
    let mut info = json!({ "linearDistance": 50, "reportingLocationReq": false });
    for (name, value) in more.as_object().unwrap() {
        info[name] = value.clone();
    }
    json!({ "motionEventInfo": info })
}

/// #3098: the UE gets the invoke, the consumer gets its answer only after the UE has
/// accepted, and each report is acknowledged and leads to a notification with a location
/// measured for it. A UE that ends the reporting ends the LDR.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_area_event_is_activated_reported_and_ended() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let mut bed = Bed::new("imsi-001010000030981").await;
    let input = bed.input(
        ldr_type::ENTERING_INTO_AREA,
        "0a1b",
        area_event(json!({ "minimumInterval": 10, "reportingDuration": 3600 })),
    );
    let asked = determine(input);
    let (corr, invoke) = bed.next_lcs().await;
    assert_eq!(invoke.kind, MessageType::Register);
    let Some(Component::Invoke {
        id: 1,
        operation: operation::PERIODIC_TRIGGERED_INVOKE,
        parameter,
    }) = &invoke.component
    else {
        panic!("{invoke:?}");
    };
    let has = |octets: &[u8]| parameter.windows(octets.len()).any(|w| w == octets);
    assert!(has(&[0x81, 6, 0x00, 0xf1, 0x10, 0, 0, 1]), "the area");
    assert!(has(&[0x87, 2, 0x0a, 0x1b]), "the LDR reference");
    assert!(has(bed.hgmlc_uri.as_bytes()));
    // What the UE puts in its reports is what amfd routes them by.
    assert!(has(&[&[0x8a, 36], corr.as_bytes()].concat()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!asked.is_finished(), "the UE has not accepted yet");
    bed.uplink_lcs(&corr, &accept(&invoke)).await;
    let response = asked.await.unwrap();
    assert_eq!(response.status, 204, "{:?}", response.http.content);
    assert!(ldr("0a1b").is_some());
    assert!(lmf_self().read().unwrap().ldr_task_is_running("0a1b"));

    // The report is acknowledged first, then the UE is positioned.
    lmf_self().read().unwrap().set_cell_coord(
        "pci-77",
        crate::positioning::TrpCoord::new(40.1, -74.5, 0.0),
    );
    assert_eq!(
        bed.report(&corr, &[0x0a, 0x1b], 1, &[]).await,
        acknowledged(false)
    );
    assert!(bed.notified.lock().unwrap().is_empty());
    let (positioning, lpp) = bed.next("LPP").await;
    let txn = nextgcore_lpp_gen::decode(&lpp)
        .unwrap()
        .transaction_id
        .unwrap()
        .transaction_number
        .0;
    let measured = crate::lpp_fixtures::ecid_lpp(77, 60, 800, txn);
    assert_eq!(bed.uplink("LPP", &positioning, &measured).await, 204);
    let got = bed.notifications(1).await;
    assert_eq!(got[0]["reportedEventType"], "ENTERING_AREA_EVENT");
    assert_eq!(got[0]["ldrReference"], "0a1b");
    assert_eq!(got[0]["supi"], json!(bed.supi));
    assert_eq!(got[0]["servingLMFidentification"], LMF_ID);
    assert!(got[0]["locationEstimate"].is_object(), "{}", got[0]);
    assert!(got[0]["terminationCause"].is_null());

    // Without a cell, no location: the event is told all the same. normalTermination.
    lmf_self().read().unwrap().clear_cell_registry_for_test();
    let last = bed.report(&corr, &[0x0a, 0x1b], 5, &[0x87, 1, 2]).await;
    assert_eq!(last, acknowledged(false));
    let got = bed.notifications(2).await;
    assert_eq!(
        got[1]["reportedEventType"],
        "MAXIMUM_INTERVAL_EXPIRATION_EVENT"
    );
    assert_eq!(got[1]["terminationCause"], "NORMAL_TERMINATION");
    assert!(got[1]["locationEstimate"].is_null());
    assert!(ldr("0a1b").is_none());
    assert!(!lmf_self().read().unwrap().ldr_task_is_running("0a1b"));
    assert_eq!(
        bed.report(&corr, &[0x0a, 0x1b], 1, &[]).await,
        refused(error_code::UNEXPECTED_DATA_VALUE)
    );
    bed.notifications(2).await;
    bed.stop().await;
}

/// #3098: an activation succeeds only when the UE accepts it. A refusal, a UE that does
/// not know the operation, silence, and an AMF without the UE leave no LDR.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_that_the_ue_does_not_accept_is_not_active() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let mut bed = Bed::new("imsi-001010000030982").await;
    let input = bed.input(ldr_type::MOTION, "02", motion_event(json!({})));
    let error = |error| Component::ReturnError { id: 1, error };
    let reject = |problem| Component::Reject {
        id: Some(1),
        problem,
    };
    for (component, cause) in [
        (
            error(error_code::FACILITY_NOT_SUPPORTED),
            "UNSUPPORTED_BY_UE",
        ),
        (reject(lcs_ss::UNRECOGNIZED_OPERATION), "UNSUPPORTED_BY_UE"),
        (error(error_code::UNEXPECTED_DATA_VALUE), "UNSPECIFIED"),
        (reject(lcs_ss::MISTYPED_PARAMETER), "UNSPECIFIED"),
    ] {
        let asked = determine(input.clone());
        let (corr, invoke) = bed.next_lcs().await;
        assert!(ldr("02").is_some(), "stored, so that a cancel finds it");
        bed.uplink_lcs(&corr, &answer(&invoke, component)).await;
        let response = asked.await.unwrap();
        assert_eq!(response.status, 403);
        let body = response.http.content.unwrap();
        assert!(body.contains(&format!("\"{cause}\"")), "{body}");
        assert!(ldr("02").is_none());
    }

    // Silence: the dialogue is released, and an acceptance that comes later is too late.
    let mut short = input.clone();
    short["maxRespTime"] = json!(1);
    let asked = determine(short);
    let (corr, invoke) = bed.next_lcs().await;
    let response = asked.await.unwrap();
    assert_eq!(response.status, 504);
    let (released, release) = bed.next_lcs().await;
    assert_eq!(
        (&released, release.kind),
        (&corr, MessageType::ReleaseComplete)
    );
    assert_eq!(release.transaction, invoke.transaction);
    assert!(ldr("02").is_none());
    bed.uplink_lcs(&corr, &accept(&invoke)).await;
    assert!(ldr("02").is_none());

    // The AMF does not know the UE: it takes no subscription, so nothing is sent.
    let mut unknown = input;
    unknown["supi"] = json!("imsi-001010000030989");
    let response = determine(unknown).await.unwrap();
    assert_eq!(response.status, 504, "{:?}", response.http.content);
    assert!(ldr("02").is_none());
    bed.stop().await;
}

/// #3098: a one-time event ends with its report, and the UE is told so. The reports of
/// another event, another reference or another H-GMLC are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_time_event_ends_with_its_report() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let mut bed = Bed::new("imsi-001010000030983").await;
    let once = motion_event(json!({ "occurrenceInfo": "ONE_TIME_EVENT" }));
    let corr = bed.activate(bed.input(ldr_type::MOTION, "03", once)).await;
    let unexpected = refused(error_code::UNEXPECTED_DATA_VALUE);

    assert_eq!(
        bed.report(&corr, &[3], 1, &[]).await,
        unexpected,
        "an area event"
    );
    assert_eq!(
        bed.report(&corr, &[3], 5, &[]).await,
        unexpected,
        "no interval"
    );
    assert_eq!(bed.report(&corr, &[4], 4, &[]).await, unexpected);
    let other_gmlc = report("http://127.0.0.1/other", &[3], 4, &[]);
    let answer = bed.invoke(&corr, operation::EVENT_REPORT, other_gmlc).await;
    assert_eq!(answer, unexpected);
    let answer = bed.invoke(&corr, operation::EVENT_REPORT, vec![4, 0]).await;
    let reject = |problem| Component::Reject {
        id: Some(9),
        problem,
    };
    assert_eq!(answer, reject(lcs_ss::MISTYPED_PARAMETER));
    let answer = bed.invoke(&corr, 77, vec![0x30, 0]).await;
    assert_eq!(answer, reject(lcs_ss::UNRECOGNIZED_OPERATION));
    assert!(ldr("03").is_some());

    // A REGISTER that cannot be read is answered as well.
    assert_eq!(bed.uplink("LCS", &corr, &[0x4b, 0x3b, 0x1c, 9]).await, 204);
    let (_, answer) = bed.next_lcs().await;
    let badly_structured = Component::Reject {
        id: None,
        problem: Problem::General(2),
    };
    assert_eq!(answer.component, Some(badly_structured));

    assert_eq!(bed.report(&corr, &[3], 4, &[]).await, acknowledged(true));
    let got = bed.notifications(1).await;
    assert_eq!(got[0]["reportedEventType"], "MOTION_EVENT");
    assert_eq!(got[0]["terminationCause"], "NORMAL_TERMINATION");
    assert!(ldr("03").is_none());
    assert_eq!(
        bed.report(&corr, &[3], 4, &[]).await,
        unexpected,
        "a second time"
    );
    bed.notifications(1).await;
    bed.stop().await;
}

/// #3098: the UE cancels (TS 23.273 §6.3.2), in either way it can, and the H-GMLC is told.
/// After a cancellation by the network, the UE's reports are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_is_cancelled_by_the_ue_or_the_network() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let mut bed = Bed::new("imsi-001010000030984").await;
    let input = bed.input(ldr_type::MOTION, "05", motion_event(json!({})));

    let corr = bed.activate(input.clone()).await;
    let uri = bed.hgmlc_uri.clone();
    let mut cancel = vec![0x80, 1, 5, 0x82, uri.len() as u8];
    cancel.extend(uri.as_bytes());
    let cancel = [&[0x30, cancel.len() as u8][..], &cancel].concat();
    let operation = operation::MS_CANCEL_DEFERRED_LOCATION;
    let answer = bed.invoke(&corr, operation, cancel.clone()).await;
    assert_eq!(
        answer,
        Component::ReturnResult {
            id: 9,
            result: None
        }
    );
    let got = bed.notifications(1).await;
    assert_eq!(got[0]["reportedEventType"], "LOCATION_CANCELLATION_EVENT");
    assert_eq!(got[0]["terminationCause"], "TERMINATION_BY_UE");
    assert!(ldr("05").is_none());
    let unexpected = refused(error_code::UNEXPECTED_DATA_VALUE);
    assert_eq!(bed.invoke(&corr, operation, cancel).await, unexpected);

    let corr = bed.activate(input.clone()).await;
    assert_eq!(bed.report(&corr, &[5], 6, &[]).await, acknowledged(false));
    let got = bed.notifications(2).await;
    assert_eq!(got[1]["reportedEventType"], "LOCATION_CANCELLATION_EVENT");
    assert!(ldr("05").is_none());

    let corr = bed.activate(input).await;
    let body = json!({ "hgmlcCallBackURI": uri, "ldrReference": "05" });
    let request = SbiRequest::post("/nlmf-loc/v1/cancel-location")
        .with_body(body.to_string(), "application/json");
    let response = crate::handle_cancel_location(&crate::as_test_amf(request)).await;
    assert_eq!(response.status, 204);
    assert_eq!(bed.report(&corr, &[5], 4, &[]).await, unexpected);
    bed.notifications(2).await;
    bed.stop().await;
}

/// #3098: two events of one UE are activated at the same time, each with a transaction
/// of its own; another UE's subscription answers neither, nor reports for this UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_belongs_to_its_ue_and_its_transaction() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let mut bed = Bed::new("imsi-001010000030985").await;
    let first = determine(bed.input(ldr_type::MOTION, "06", motion_event(json!({}))));
    let (corr_1, invoke_1) = bed.next_lcs().await;
    let second = determine(bed.input(ldr_type::MOTION, "07", motion_event(json!({}))));
    let (corr_2, invoke_2) = bed.next_lcs().await;
    assert_ne!(invoke_1.transaction.value, invoke_2.transaction.value);

    let other = NotifyOwner::ue("imsi-001010000030986");
    let accepted = accept(&invoke_1).encode(false).unwrap();
    handle_uplink(&other, Some(&corr_1), &accepted);
    // The right UE, but the other transaction.
    bed.uplink_lcs(&corr_1, &accept(&invoke_2)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!first.is_finished() && !second.is_finished());

    bed.uplink_lcs(&corr_2, &accept(&invoke_2)).await;
    assert_eq!(second.await.unwrap().status, 204);
    assert!(!first.is_finished());
    bed.uplink_lcs(&corr_1, &accept(&invoke_1)).await;
    assert_eq!(first.await.unwrap().status, 204);

    let parameter = report(&bed.hgmlc_uri, &[6], 4, &[]);
    let found = |ue: &str| {
        let uri = &bed.hgmlc_uri;
        let ctx = lmf_self();
        let c = ctx.read().unwrap();
        c.event_ldr_find(ue, &[6], uri).is_some()
    };
    assert!(found(&bed.supi) && !found("imsi-001010000030986"));
    let foreign = Message {
        kind: MessageType::Register,
        transaction: Transaction {
            value: 0,
            to_originator: false,
        },
        component: Some(Component::Invoke {
            id: 9,
            operation: operation::EVENT_REPORT,
            parameter,
        }),
    };
    handle_uplink(&other, None, &foreign.encode(false).unwrap());
    tokio::time::sleep(Duration::from_millis(100)).await;
    bed.notifications(0).await;
    assert!(ldr("06").is_some());
    bed.stop().await;
}

fn checked(input: Value) -> Result<Plan, (u16, String)> {
    let input: InputData = serde_json::from_value(input).unwrap();
    let ldr_type = input.ldr_type.clone().unwrap();
    plan(&input, &ldr_type).map_err(|r| (r.status, r.http.content.unwrap_or_default()))
}

fn request(ldr_type: &str, event: Value) -> Value {
    let mut input = json!({
        "supi": "imsi-001010000030987",
        "ldrType": ldr_type,
        "ldrReference": "0a",
        "hgmlcCallBackURI": "http://gmlc/cb",
    });
    for (name, value) in event.as_object().unwrap() {
        input[name] = value.clone();
    }
    input
}

/// #3098: what a request needs, and what it may have.
#[test]
fn an_event_request_is_checked() {
    nextgcore_sbi::test_support::use_dev_profile();
    for ldr_type in [
        ldr_type::ENTERING_INTO_AREA,
        ldr_type::LEAVING_FROM_AREA,
        ldr_type::BEING_INSIDE_AREA,
    ] {
        assert!(is_ue_event(ldr_type));
        assert!(checked(request(ldr_type, area_event(json!({})))).is_ok());
        let error = checked(request(ldr_type, motion_event(json!({})))).err();
        assert!(error.is_some_and(|(s, b)| s == 400 && b.contains("areaEventInfo")));
    }
    assert!(!is_ue_event(ldr_type::PERIODIC) && !is_ue_event(ldr_type::UE_AVAILABLE));
    for member in ["ldrReference", "hgmlcCallBackURI", "supi"] {
        let mut input = request(ldr_type::MOTION, motion_event(json!({})));
        input.as_object_mut().unwrap().remove(member);
        let (status, body) = checked(input).err().expect(member);
        assert_eq!(status, 400);
        assert!(body.contains("MANDATORY_IE_MISSING"), "{member}: {body}");
    }
    for wrong in [
        json!({ "linearDistance": 0 }),
        json!({ "linearDistance": 10_001 }),
        json!({ "minimumInterval": 32_768 }),
        json!({ "maximumInterval": 0 }),
        json!({ "samplingInterval": 3_601 }),
        json!({ "reportingDuration": 8_640_001 }),
        json!({ "occurrenceInfo": "SOMETIMES" }),
    ] {
        let error = checked(request(ldr_type::MOTION, motion_event(wrong.clone()))).err();
        assert!(
            error.is_some_and(|(s, b)| s == 400 && b.contains("MANDATORY_IE_INCORRECT")),
            "{wrong}"
        );
    }
    for (member, wrong) in [
        ("reportingAccessTypes", json!(["WLAN"])),
        ("evtRptAllowedAreas", json!([{ "areaType": "CITY" }])),
        ("ldrReference", json!("")),
        ("ldrReference", json!("0a".repeat(256))),
    ] {
        let mut input = request(ldr_type::MOTION, motion_event(json!({})));
        input[member] = wrong;
        assert_eq!(checked(input).err().map(|(s, _)| s), Some(400), "{member}");
    }
    let mut unaware = request(ldr_type::MOTION, motion_event(json!({})));
    unaware["ueUnawareInd"] = json!(true);
    let (status, body) = checked(unaware).err().unwrap();
    assert!(
        status == 403 && body.contains("PAGING_NOT_ALLOWED"),
        "{body}"
    );

    let mut full = request(ldr_type::MOTION, motion_event(json!({})));
    full["ldrReference"] = json!("not-hex");
    full["reportingAccessTypes"] = json!(["NR", "NR_OTHER_SAT"]);
    full["evtRptAllowedAreas"] = area_event(json!({}))["areaEventInfo"]["areaDefinition"].clone();
    full["reportingInd"] = json!("OUTSIDE_REPORTING");
    full["locationQoS"] = json!({ "hAccuracy": 10.0, "responseTime": "NO_DELAY" });
    let plan = checked(full).ok().unwrap();
    assert_eq!(plan.session.reference, b"not-hex");
    assert_eq!(plan.invoke.access_types, [0, 7]);
    assert_eq!(plan.invoke.allowed_area.len(), 1);
    assert_eq!(plan.invoke.report_outside, Some(true));
    let qos = plan.session.request.location_qos.unwrap();
    assert_eq!((qos.h_accuracy, qos.response_time), (Some(10.0), None));
}

/// #3098: the areas in the octets of `AreaIdentification`.
#[test]
fn areas_are_coded_as_their_type_says() {
    let one = |value: Value| areas(&[serde_json::from_value(value).unwrap()]).map(|a| a[0].clone());
    let plmn = json!({ "mcc": "310", "mnc": "410" });
    let area = |area_type, identification: &[u8], extension| {
        Some(Area {
            area_type,
            identification: identification.to_vec(),
            extension,
        })
    };
    let eps = json!({ "areaType": "EPS_TRACKING_AREA_IDENTITY",
        "tai": { "plmnId": plmn, "tac": "abcd" } });
    let expected = [0x13, 0x00, 0x14, 0xab, 0xcd];
    assert_eq!(one(eps), area(AreaType::TrackingArea, &expected, None));
    let ecgi = json!({ "areaType": "E-UTRAN_CELL_GLOBAL_IDENTIFICATION",
        "ecgi": { "plmnId": plmn, "eutraCellId": "1234567" } });
    let expected = [0x13, 0x00, 0x14, 0x12, 0x34, 0x56, 0x70];
    assert_eq!(one(ecgi), area(AreaType::Ecgi, &expected, None));
    let ncgi = json!({ "areaType": "NR_CELL_GLOBAL_IDENTITY",
        "ncgi": { "plmnId": plmn, "nrCellId": "123456789" } });
    let expected = [0x13, 0x00, 0x14, 0x12, 0x34, 0x56, 0x78];
    assert_eq!(one(ncgi), area(AreaType::Ncgi, &expected, Some(0x90)));

    let tai = |area_type: &str, mnc: &str, tac: &str| {
        one(json!({ "areaType": area_type,
            "tai": { "plmnId": { "mcc": "001", "mnc": mnc }, "tac": tac } }))
    };
    assert!(tai("5GS_TRACKING_AREA_IDENTITY", "01", "000001").is_some());
    assert_eq!(tai("5GS_TRACKING_AREA_IDENTITY", "01", "0001"), None);
    assert_eq!(tai("5GS_TRACKING_AREA_IDENTITY", "1", "000001"), None);
    assert_eq!(tai("5GS_TRACKING_AREA_IDENTITY", "01", "00000g"), None);
    assert_eq!(tai("NR_CELL_GLOBAL_IDENTITY", "01", "000001"), None);
    assert_eq!(areas(&[]), None);
}

/// #3098: the UE of a long list of areas must support the ExtendedFacility IE.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_list_of_areas_goes_only_to_a_ue_that_can_read_it() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let mut bed = Bed::new("imsi-001010000030988").await;
    let mut event = area_event(json!({}));
    let area = event["areaEventInfo"]["areaDefinition"][0].clone();
    event["areaEventInfo"]["areaDefinition"] = json!(vec![area; 40]);
    let mut input = bed.input(ldr_type::LEAVING_FROM_AREA, "08", event);
    let response = determine(input.clone()).await.unwrap();
    assert_eq!(response.status, 403);
    assert!(response.http.content.unwrap().contains("UNSUPPORTED_BY_UE"));
    input["extendedFacilityInd"] = json!(true);
    bed.activate(input).await;
    assert!(ldr("08").is_some());
    bed.stop().await;
}

/// #3098: when the LMF holds too many subscriptions, one that an active event needs goes
/// last: without it amfd has nowhere to send the reports.
#[tokio::test]
async fn the_subscription_of_an_active_event_is_kept() {
    nextgcore_sbi::test_support::use_dev_profile();
    let ctx = crate::context::LmfContext::new();
    let amf = namf_client::DiscoveredAmf {
        host: "10.0.0.1".to_string(),
        port: 80,
        scheme: "http".to_string(),
        nf_instance_id: None,
    };
    let ue = "imsi-001010000030990";
    let input = request(
        ldr_type::MOTION,
        motion_event(json!({ "linearDistance": 5 })),
    );
    let mut session = checked(input).ok().unwrap().session;
    session.ue_context_id = ue.to_string();
    let stored = ctx.register_ldr_unless::<()>(
        LdrContext {
            ldr_reference: "0a".to_string(),
            ldr_type: ldr_type::MOTION.to_string(),
            hgmlc_callback_uri: None,
            supi: None,
            periodic_event_info: None,
            owner: None,
            event: Some(session),
        },
        |_| None,
    );
    assert!(stored.is_ok());
    let subscribe = |key: &str, ue: &str| {
        let (start, evicted) = ctx.amf_subscription_begin(key, &amf, Some(ue)).unwrap();
        assert!(ctx.amf_subscription_created(key, &start, "s"));
        evicted.and_then(|s| s.ue_context_id)
    };
    subscribe(&amf.lcs_subscription_key(ue), ue);
    for i in 1..crate::context::MAX_AMF_SUBSCRIPTIONS {
        assert_eq!(subscribe(&format!("k{i}"), &format!("ue{i}")), None);
    }
    assert_eq!(subscribe("new", "new").as_deref(), Some("ue1"));
    assert!(ctx.amf_subscription_holds(&amf.lcs_subscription_key(ue)));
}
