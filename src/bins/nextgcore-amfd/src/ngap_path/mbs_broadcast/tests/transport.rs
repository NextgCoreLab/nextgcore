//! Broadcast Session Transport Requests of stand-in gNBs, relayed to stand-in MB-SMFs
//! (#3254).

use super::*;
use nextgcore_ngap_gen::broadcast_transport::{self as codec, Message};
use nextgcore_sbi::test_support::sbi_server_on_free_port;

/// What an MB-SMF answers to a transport request: a status and a container with its type.
/// Without a status it does not answer.
type Answers = (Option<u16>, Option<(&'static str, Vec<u8>)>);

struct MbSmf {
    _server: nextgcore_sbi::server::SbiServer,
    uri: String,
    /// The transport requests: the body and the container.
    asked: Arc<StdMutex<Vec<(Value, Vec<u8>)>>>,
    answers: Arc<StdMutex<Answers>>,
}

impl MbSmf {
    async fn start(answers: Answers) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let asked: Arc<StdMutex<Vec<(Value, Vec<u8>)>>> = Arc::default();
        let answers = Arc::new(StdMutex::new(answers));
        let (log, script) = (asked.clone(), answers.clone());
        let (server, addr) = sbi_server_on_free_port(move |r: SbiRequest| {
            let body: Value =
                serde_json::from_str(r.http.content.as_deref().unwrap_or("{}")).unwrap();
            let is_request = body["n2MbsSmInfoList"][0]["ngapIeType"] == "BC_TRA_REQ";
            if is_request {
                log.lock()
                    .unwrap()
                    .push((body, r.http.parts[0].data.to_vec()));
            }
            let (status, container) = script.lock().unwrap().clone();
            async move {
                if !is_request {
                    return SbiResponse::with_status(204);
                }
                let Some(status) = status else {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    return SbiResponse::with_status(204);
                };
                let response = SbiResponse::with_status(status);
                let Some((kind, part)) = container else {
                    return response;
                };
                let info = json!([{ "ngapIeType": kind, "ngapData": { "contentId": "a" } }]);
                response
                    .with_json_body(&json!({ "n2MbsSmInfoList": info }))
                    .unwrap()
                    .with_part(SbiPart::with_content(
                        "a",
                        nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
                        bytes::Bytes::from(part),
                    ))
            }
        })
        .await;
        Self {
            _server: server,
            uri: format!("http://{addr}/mbsmf/notify/tok-3254"),
            asked,
            answers,
        }
    }

    fn answers(&self, status: Option<u16>, container: Option<(&'static str, Vec<u8>)>) {
        *self.answers.lock().unwrap() = (status, container);
    }

    fn asked(&self) -> Vec<(Value, Vec<u8>)> {
        self.asked.lock().unwrap().clone()
    }
}

/// gNBs 1 and 2 have the session `svc` of `mbsmf`.
async fn session_of(mbsmf: &MbSmf, svc: &str) -> (NgapServer, Tmgi) {
    crate::test_support::init_context();
    let mut server = server_with_area_gnbs().await;
    let t = tmgi(u32::from_str_radix(svc, 16).unwrap());
    let create = start_create(create_request(svc, &mbsmf.uri, json!({}))).await;
    server.process_mbs_broadcast().await;
    assert_eq!(assocs(&take_sent_ngap(&mut server)), [1, 2]);
    for gnb in [1, 2] {
        let answer = setup_response(&t, Some(response_transfer()));
        server.process_ngap_message(gnb, &answer).await.unwrap();
    }
    assert_eq!(create.await.unwrap().status, 201);
    (server, t)
}

fn request(t: &Tmgi, transfer: Option<&[u8]>) -> Vec<u8> {
    use g::BroadcastSessionTransportRequestProtocolIEs_EntryValue as Ie;
    let entry = |id, value| g::BroadcastSessionTransportRequestProtocolIEs_Entry {
        id: g::ProtocolIE_ID(id),
        criticality: g::Criticality(g::Criticality::REJECT),
        value,
    };
    let id = Ie::Id_MBS_SessionID(crate::ngap_mcast::generated_mbs_session_id(t));
    let mut ies = vec![entry(g::ID_MBS_SESSION_ID, id)];
    ies.extend(transfer.map(|t| {
        let t = g::Id_BroadcastTransportRequestTransfer(t.to_vec());
        entry(
            g::ID_BROADCAST_TRANSPORT_REQUEST_TRANSFER,
            Ie::Id_BroadcastTransportRequestTransfer(t),
        )
    }));
    codec::encode(&Message::Request(g::BroadcastSessionTransportRequest {
        protocol_i_es: g::BroadcastSessionTransportRequestProtocolIEs(ies),
    }))
    .expect("encodes")
}

#[derive(Debug, PartialEq)]
enum Answer {
    Response(Tmgi, Vec<u8>),
    /// The cause of the message, and its transfer.
    Failure(Tmgi, g::Cause, Vec<u8>),
}

fn decoded(pdu: &[u8]) -> Answer {
    use g::BroadcastSessionTransportFailureProtocolIEs_EntryValue as Failure;
    use g::BroadcastSessionTransportResponseProtocolIEs_EntryValue as Response;
    let tmgi = |id: &g::MBS_SessionID| crate::ngap_mcast::tmgi_from_generated(id);
    let (mut id, mut why, mut transfer) = (None, None, None);
    match codec::decode(pdu).expect("decodes").expect("procedure 80") {
        Message::Request(_) => panic!("a request to a gNB"),
        Message::Response(r) => {
            for e in r.protocol_i_es.0 {
                match e.value {
                    Response::Id_MBS_SessionID(v) => id = tmgi(&v),
                    Response::Id_BroadcastTransportResponseTransfer(t) => transfer = Some(t.0),
                    Response::Id_CriticalityDiagnostics(_) => {}
                }
            }
            Answer::Response(id.unwrap(), transfer.unwrap())
        }
        Message::Failure(f) => {
            for e in f.protocol_i_es.0 {
                match e.value {
                    Failure::Id_MBS_SessionID(v) => id = tmgi(&v),
                    Failure::Id_Cause(c) => why = Some(c),
                    Failure::Id_BroadcastTransportFailureTransfer(t) => transfer = Some(t.0),
                    Failure::Id_CriticalityDiagnostics(_) => {}
                }
            }
            Answer::Failure(id.unwrap(), why.unwrap(), transfer.unwrap())
        }
    }
}

/// The next `n` messages to gNBs.
async fn answers(server: &mut NgapServer, n: usize) -> Vec<(u64, Vec<u8>)> {
    let mut all = Vec::new();
    for _ in 0..1000 {
        server.process_mbs_distribution().await;
        all.extend(take_sent_ngap(server));
        if all.len() >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(all.len(), n);
    all
}

async fn exchange(server: &mut NgapServer, association_id: u64, pdu: &[u8]) -> Answer {
    server
        .process_ngap_message(association_id, pdu)
        .await
        .unwrap();
    let sent = answers(server, 1).await;
    assert_eq!(sent[0].0, association_id);
    decoded(&sent[0].1)
}

fn failure_transfer(t: &Tmgi, cause: g::Cause) -> Vec<u8> {
    nextgcore_ngap_gen::encode_contained(&g::BroadcastTransportFailureTransfer {
        mbs_session_id: crate::ngap_mcast::generated_mbs_session_id(t),
        cause,
        criticality_diagnostics: None,
        ie_extensions: None,
    })
    .unwrap()
}

fn no_transport() -> g::Cause {
    let unavailable = g::CauseTransport::TRANSPORT_RESOURCE_UNAVAILABLE;
    g::Cause::Transport(g::CauseTransport(unavailable))
}

fn unspecified() -> g::Cause {
    g::Cause::RadioNetwork(g::CauseRadioNetwork(g::CauseRadioNetwork::UNSPECIFIED))
}

/// TS 23.247 §7.3.7 steps 3 to 6: the MB-SMF gets the container of the gNB and its ID, and
/// the gNB the container of the MB-SMF. The cause of a refusal is that of the MB-SMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broadcast_transport_request_is_answered_by_the_mb_smf_3254() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mbsmf = MbSmf::start((Some(200), Some(("BC_TRA_RSP", vec![7, 7])))).await;
    let (mut server, t) = session_of(&mbsmf, "325401").await;

    let answer = exchange(&mut server, 2, &request(&t, Some(&[1, 2]))).await;
    assert_eq!(answer, Answer::Response(t.clone(), vec![7, 7]));
    let asked = mbsmf.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].1, [1, 2]);
    let body = json!({
        "mbsSessionId": { "tmgi": { "mbsServiceId": "325401",
                                    "plmnId": { "mcc": MCC, "mnc": MNC } } },
        "n2MbsSmInfoList": [{
            "ngapIeType": "BC_TRA_REQ",
            "ngapData": { "contentId": "n2-1" },
            "ranId": { "plmnId": { "mcc": MCC, "mnc": MNC },
                       "gNbId": { "bitLength": 32, "gNBValue": "00000002" } },
        }],
    });
    assert_eq!(asked[0].0, body);

    let refused = failure_transfer(&t, unspecified());
    mbsmf.answers(Some(200), Some(("BC_TRA_FAIL", refused.clone())));
    let answer = exchange(&mut server, 1, &request(&t, Some(&[3]))).await;
    assert_eq!(answer, Answer::Failure(t.clone(), unspecified(), refused));
    crate::context::amf_mcast().broadcast_forget_all();
}

/// Without a usable answer of the MB-SMF the gNB gets a failure of the AMF, and without the
/// session too: then no MB-SMF is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broadcast_transport_request_without_an_answer_fails_3254() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mbsmf = MbSmf::start((None, None)).await;
    let (mut server, t) = session_of(&mbsmf, "325402").await;
    let own = Answer::Failure(
        t.clone(),
        no_transport(),
        failure_transfer(&t, no_transport()),
    );
    let answers = [
        (None, None),
        (Some(204), None),
        (Some(404), None),
        (Some(500), Some(("BC_TRA_RSP", vec![7]))),
        (Some(200), Some(("MBS_SES_RSP", vec![7]))),
        (Some(200), Some(("BC_TRA_RSP", vec![]))),
        (Some(200), Some(("BC_TRA_FAIL", vec![0xFF]))),
    ];
    for (n, (status, container)) in answers.into_iter().enumerate() {
        let what = format!("{status:?} {container:?}");
        mbsmf.answers(status, container);
        let answer = exchange(&mut server, 1, &request(&t, Some(&[1]))).await;
        assert_eq!(answer, own, "{what}");
        assert_eq!(mbsmf.asked().len(), n + 1, "{what}");
    }

    let asked = mbsmf.asked().len();
    // A session that is not here, a gNB (3) that does not have this one, and one that has
    // not answered the setup of its session yet.
    let _create = start_create(create_request("325405", &mbsmf.uri, json!({}))).await;
    server.process_mbs_broadcast().await;
    assert_eq!(assocs(&take_sent_ngap(&mut server)), [1, 2]);
    for (gnb, t) in [(1, tmgi(0x32_54FF)), (3, t.clone()), (1, tmgi(0x32_5405))] {
        let answer = exchange(&mut server, gnb, &request(&t, Some(&[1]))).await;
        let transfer = failure_transfer(&t, unspecified());
        assert_eq!(answer, Answer::Failure(t, unspecified(), transfer));
    }
    assert_eq!(mbsmf.asked().len(), asked);

    // One without its transfer is an error of the gNB, as is an answer.
    for pdu in [
        request(&t, None),
        [&[0x20][..], &request(&t, Some(&[1]))[1..]].concat(),
    ] {
        server.process_ngap_message(1, &pdu).await.unwrap();
        let sent = take_sent_ngap(&mut server);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1[1], g::ID_ERROR_INDICATION);
    }
    crate::context::amf_mcast().broadcast_forget_all();
}

/// The session has two MB-SMFs: the second one is asked when the first one refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_mb_smf_of_a_broadcast_session_is_asked_3254() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let first = MbSmf::start((Some(404), None)).await;
    let (mut server, t) = session_of(&first, "325403").await;
    let second = MbSmf::start((Some(200), Some(("BC_TRA_RSP", vec![8])))).await;
    let mbsmf_id = "00000000-3254-4000-8000-000000000002";
    let joins = create_request("325403", &second.uri, json!({ "mbsmfId": mbsmf_id }));
    assert_eq!(start_create(joins).await.await.unwrap().status, 201);
    let answer = exchange(&mut server, 1, &request(&t, Some(&[1]))).await;
    assert_eq!(answer, Answer::Response(t.clone(), vec![8]));
    assert_eq!((first.asked().len(), second.asked().len()), (1, 1));

    // The first one is not asked in vain when it can.
    first.answers(Some(200), Some(("BC_TRA_RSP", vec![9])));
    let answer = exchange(&mut server, 1, &request(&t, Some(&[1]))).await;
    assert_eq!(answer, Answer::Response(t, vec![9]));
    assert_eq!((first.asked().len(), second.asked().len()), (2, 1));
    crate::context::amf_mcast().broadcast_forget_all();
}

/// The NGAP task does not wait for the MB-SMF, and the requests of one gNB are limited: not
/// those of another one, and again when they are answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_waiting_broadcast_transport_requests_of_a_gnb_are_limited_3254() {
    use crate::mbs_broadcast_transport::MAX_WAITING_PER_GNB;
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mbsmf = MbSmf::start((None, None)).await;
    let (mut server, t) = session_of(&mbsmf, "325404").await;
    let pdu = request(&t, Some(&[1]));
    for _ in 0..MAX_WAITING_PER_GNB {
        server.process_ngap_message(1, &pdu).await.unwrap();
    }
    server.process_ngap_message(2, &pdu).await.unwrap();
    server.process_mbs_distribution().await;
    assert!(take_sent_ngap(&mut server).is_empty(), "all wait");
    let overload = g::CauseMisc::CONTROL_PROCESSING_OVERLOAD;
    let overload = g::Cause::Misc(g::CauseMisc(overload));
    let answer = exchange(&mut server, 1, &pdu).await;
    let transfer = failure_transfer(&t, overload.clone());
    assert_eq!(answer, Answer::Failure(t.clone(), overload, transfer));

    let sent = answers(&mut server, MAX_WAITING_PER_GNB + 1).await;
    assert_eq!(sent.iter().filter(|(to, _)| *to == 2).count(), 1);
    assert_eq!(mbsmf.asked().len(), MAX_WAITING_PER_GNB + 1);
    mbsmf.answers(Some(200), Some(("BC_TRA_RSP", vec![7])));
    let answer = exchange(&mut server, 1, &pdu).await;
    assert_eq!(answer, Answer::Response(t, vec![7]));
    crate::context::amf_mcast().broadcast_forget_all();
}
