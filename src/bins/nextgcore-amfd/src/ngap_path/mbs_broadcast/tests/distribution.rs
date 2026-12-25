//! Distribution Setup and Release of stand-in gNBs, relayed to stand-in MB-SMFs (#3412).

use super::*;
use nextgcore_sbi::test_support::sbi_server_on_free_port;

/// An MB-SMF that answers 404 for a session it does not have.
struct MbSmf {
    _server: nextgcore_sbi::server::SbiServer,
    port: u16,
    /// The bodies and the containers of the ContextUpdates.
    asked: Arc<StdMutex<Vec<(Value, Vec<u8>)>>>,
    /// What it answers to a setup: the `ngapIeType` and the container.
    answer: Arc<StdMutex<Option<(&'static str, Vec<u8>)>>>,
}

impl MbSmf {
    async fn start(answer: Option<(&'static str, Vec<u8>)>) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let asked: Arc<StdMutex<Vec<(Value, Vec<u8>)>>> = Arc::default();
        let answer = Arc::new(StdMutex::new(answer));
        let (log, answers) = (asked.clone(), answer.clone());
        let (server, addr) = sbi_server_on_free_port(move |r: SbiRequest| {
            assert!(r.header.uri.ends_with("/mbs-sessions/contexts/update"));
            let body: Value = serde_json::from_str(r.http.content.as_deref().unwrap()).unwrap();
            let part = r.http.parts[0].data.to_vec();
            let release = body["n2MbsSmInfo"]["ngapIeType"] == "MBS_DIS_REL_REQ";
            log.lock().unwrap().push((body, part));
            let answer = answers.lock().unwrap().clone();
            async move {
                match answer {
                    None => SbiResponse::with_status(404),
                    Some(_) if release => SbiResponse::with_status(204),
                    Some((kind, part)) => {
                        let info =
                            json!({ "ngapIeType": kind, "ngapData": { "contentId": "answer" } });
                        SbiResponse::with_status(200)
                            .with_json_body(&json!({ "n2MbsSmInfo": info }))
                            .unwrap()
                            .with_part(SbiPart::with_content(
                                "answer",
                                nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
                                bytes::Bytes::from(part),
                            ))
                    }
                }
            }
        })
        .await;
        Self {
            _server: server,
            port: addr.port(),
            asked,
            answer,
        }
    }

    fn asked(&self) -> Vec<(Value, Vec<u8>)> {
        self.asked.lock().unwrap().clone()
    }
}

/// An NRF that knows `mbsmfs`, the first one preferred.
async fn nrf(mbsmfs: &[&MbSmf]) -> nextgcore_sbi::server::SbiServer {
    let profiles: Vec<Value> = mbsmfs
        .iter()
        .enumerate()
        .map(|(i, mbsmf)| {
            json!({
                "nfInstanceId": format!("00000000-3412-4000-8000-{i:012}"),
                "nfType": "MB_SMF",
                "priority": i + 1,
                "nfServices": [{ "serviceName": "nmbsmf-mbssession", "ipEndPoints": [
                    { "ipv4Address": "127.0.0.1", "port": mbsmf.port }] }],
            })
        })
        .collect();
    let (server, addr) = sbi_server_on_free_port(move |r: SbiRequest| {
        assert!(r.header.uri.starts_with("/nnrf-disc/v1/nf-instances"));
        let body = json!({ "validityPeriod": 60, "nfInstances": profiles });
        async move { SbiResponse::ok().with_json_body(&body).unwrap() }
    })
    .await;
    let state = &crate::context::amf_mcast().distribution;
    state.forget_all_for_test();
    state.use_nrf_for_test(&format!("http://{addr}"));
    server
}

fn initiating(procedure: u8, value: g::InitiatingMessageValue) -> Vec<u8> {
    nextgcore_ngap_gen::encode(&g::NGAP_PDU::InitiatingMessage(g::InitiatingMessage {
        procedure_code: g::ProcedureCode(procedure),
        criticality: g::Criticality(g::Criticality::REJECT),
        value,
    }))
    .expect("encodes")
}

fn setup_request(t: &Tmgi, area: Option<u16>, transfer: Option<&[u8]>) -> Vec<u8> {
    use g::DistributionSetupRequestProtocolIEs_EntryValue as Ie;
    let entry = |id, value| g::DistributionSetupRequestProtocolIEs_Entry {
        id: g::ProtocolIE_ID(id),
        criticality: g::Criticality(g::Criticality::REJECT),
        value,
    };
    let id = Ie::Id_MBS_SessionID(crate::ngap_mcast::generated_mbs_session_id(t));
    let mut ies = vec![entry(g::ID_MBS_SESSION_ID, id)];
    if let Some(area) = area {
        let area = Ie::Id_MBS_AreaSessionID(g::MBS_AreaSessionID(area));
        ies.push(entry(g::ID_MBS_AREA_SESSION_ID, area));
    }
    if let Some(transfer) = transfer {
        let transfer = Ie::Id_MBS_DistributionSetupRequestTransfer(
            g::Id_MBS_DistributionSetupRequestTransfer(transfer.to_vec()),
        );
        ies.push(entry(
            g::ID_MBS_DISTRIBUTION_SETUP_REQUEST_TRANSFER,
            transfer,
        ));
    }
    let message = g::DistributionSetupRequest {
        protocol_i_es: g::DistributionSetupRequestProtocolIEs(ies),
    };
    let value = g::InitiatingMessageValue::Id_DistributionSetup(message);
    initiating(g::ID_DISTRIBUTION_SETUP, value)
}

fn release_request(t: &Tmgi, transfer: &[u8]) -> Vec<u8> {
    use g::DistributionReleaseRequestProtocolIEs_EntryValue as Ie;
    let entry = |id, value| g::DistributionReleaseRequestProtocolIEs_Entry {
        id: g::ProtocolIE_ID(id),
        criticality: g::Criticality(g::Criticality::REJECT),
        value,
    };
    let id = Ie::Id_MBS_SessionID(crate::ngap_mcast::generated_mbs_session_id(t));
    let transfer = Ie::Id_MBS_DistributionReleaseRequestTransfer(
        g::Id_MBS_DistributionReleaseRequestTransfer(transfer.to_vec()),
    );
    let mut cause = entry(g::ID_CAUSE, Ie::Id_Cause(cause(0)));
    cause.criticality = g::Criticality(g::Criticality::IGNORE);
    let message = g::DistributionReleaseRequest {
        protocol_i_es: g::DistributionReleaseRequestProtocolIEs(vec![
            entry(g::ID_MBS_SESSION_ID, id),
            entry(g::ID_MBS_DISTRIBUTION_RELEASE_REQUEST_TRANSFER, transfer),
            cause,
        ]),
    };
    let value = g::InitiatingMessageValue::Id_DistributionRelease(message);
    initiating(g::ID_DISTRIBUTION_RELEASE, value)
}

fn cause(value: u8) -> g::Cause {
    g::Cause::RadioNetwork(g::CauseRadioNetwork(value))
}

/// The answers of a Distribution procedure to a gNB.
#[derive(Debug, PartialEq)]
enum Answer {
    SetUp(Tmgi, Option<u16>, Vec<u8>),
    Failed(Tmgi, g::Cause, Vec<u8>),
    Released(Tmgi),
    ErrorIndication,
}

fn decoded(pdu: &[u8]) -> Answer {
    use g::DistributionReleaseResponseProtocolIEs_EntryValue as Released;
    use g::DistributionSetupFailureProtocolIEs_EntryValue as Failed;
    use g::DistributionSetupResponseProtocolIEs_EntryValue as SetUp;
    let tmgi = |id: &g::MBS_SessionID| crate::ngap_mcast::tmgi_from_generated(id);
    let (mut id, mut area, mut why, mut transfer) = (None, None, None, None);
    match nextgcore_ngap_gen::decode(pdu).expect("decodes") {
        g::NGAP_PDU::SuccessfulOutcome(m) => match m.value {
            g::SuccessfulOutcomeValue::Id_DistributionSetup(r) => {
                for e in r.protocol_i_es.0 {
                    match e.value {
                        SetUp::Id_MBS_SessionID(v) => id = tmgi(&v),
                        SetUp::Id_MBS_AreaSessionID(v) => area = Some(v.0),
                        SetUp::Id_MBS_DistributionSetupResponseTransfer(t) => transfer = Some(t.0),
                        SetUp::Id_CriticalityDiagnostics(_) => {}
                    }
                }
                Answer::SetUp(id.unwrap(), area, transfer.unwrap())
            }
            g::SuccessfulOutcomeValue::Id_DistributionRelease(r) => {
                for e in r.protocol_i_es.0 {
                    if let Released::Id_MBS_SessionID(v) = e.value {
                        id = tmgi(&v);
                    }
                }
                Answer::Released(id.unwrap())
            }
            other => panic!("unexpected {other:?}"),
        },
        g::NGAP_PDU::UnsuccessfulOutcome(m) => {
            let g::UnsuccessfulOutcomeValue::Id_DistributionSetup(r) = m.value else {
                panic!("not a Distribution Setup Failure");
            };
            for e in r.protocol_i_es.0 {
                match e.value {
                    Failed::Id_MBS_SessionID(v) => id = tmgi(&v),
                    Failed::Id_Cause(c) => why = Some(c),
                    Failed::Id_MBS_DistributionSetupUnsuccessfulTransfer(t) => transfer = Some(t.0),
                    _ => {}
                }
            }
            Answer::Failed(id.unwrap(), why.unwrap(), transfer.unwrap())
        }
        g::NGAP_PDU::InitiatingMessage(m) => {
            assert_eq!(m.procedure_code.0, g::ID_ERROR_INDICATION);
            Answer::ErrorIndication
        }
    }
}

/// Have `association_id` send `pdu`, and return the one answer to it.
async fn exchange(server: &mut NgapServer, association_id: u64, pdu: &[u8]) -> Answer {
    server
        .process_ngap_message(association_id, pdu)
        .await
        .unwrap();
    for _ in 0..1000 {
        server.process_mbs_distribution().await;
        let sent = take_sent_ngap(server);
        if let [(to, answer)] = &sent[..] {
            assert_eq!(*to, association_id);
            return decoded(answer);
        }
        assert!(sent.is_empty());
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("no answer");
}

fn nodes(t: &Tmgi) -> Vec<u32> {
    let nodes = crate::context::amf_mcast().distribution.nodes(t, None);
    let mut ids: Vec<u32> = nodes.iter().map(|n| n.gnb_id).collect();
    ids.sort_unstable();
    ids
}

/// The gNB's container goes to the MB-SMF that has the session, its container to the gNB.
/// The AMF knows then which gNBs an N2MessageTransfer without a list is for, and the MB-SMF
/// is told when the last one leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_distribution_setup_is_answered_by_the_mb_smf_3412() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    crate::test_support::init_context();
    let other = MbSmf::start(None).await;
    let mbsmf = MbSmf::start(Some(("MBS_DIS_SETUP_RSP", vec![7, 7]))).await;
    let _nrf = nrf(&[&other, &mbsmf]).await;
    let mut server = server_with_area_gnbs().await;
    let t = tmgi(0x34_1201);

    let answer = exchange(&mut server, 1, &setup_request(&t, None, Some(&[1, 2]))).await;
    assert_eq!(answer, Answer::SetUp(t.clone(), None, vec![7, 7]));
    let (body, part) = mbsmf.asked()[0].clone();
    assert_eq!(part, [1, 2]);
    let amf = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf);
    let expected = json!({
        "nfcInstanceId": amf,
        "mbsSessionId": { "tmgi": { "mbsServiceId": "341201",
                                     "plmnId": { "mcc": MCC, "mnc": MNC } } },
        "ranNodeId": { "plmnId": { "mcc": MCC, "mnc": MNC },
                       "gNbId": { "bitLength": 32, "gNBValue": "00000001" } },
        "n2MbsSmInfo": { "ngapIeType": "MBS_DIS_SETUP_REQ", "ngapData": { "contentId": "n2" } },
    });
    assert_eq!(body, expected);

    // The MB-SMF is known now, and a repeated setup does not count twice.
    for association_id in [2, 2] {
        exchange(
            &mut server,
            association_id,
            &setup_request(&t, None, Some(&[3])),
        )
        .await;
    }
    assert_eq!((other.asked().len(), mbsmf.asked().len()), (1, 3));
    assert_eq!(nodes(&t), [1, 2]);

    // Only the last one leaves.
    for (association_id, left, leave) in [(1, vec![2], Value::Null), (2, vec![], json!(true))] {
        let answer = exchange(&mut server, association_id, &release_request(&t, &[4])).await;
        assert_eq!(answer, Answer::Released(t.clone()));
        let (body, part) = mbsmf.asked().pop().unwrap();
        assert_eq!(part, [4]);
        assert_eq!(body["n2MbsSmInfo"]["ngapIeType"], "MBS_DIS_REL_REQ");
        assert_eq!(body["leaveInd"], leave);
        assert_eq!(nodes(&t), left);
    }

    // An area session is one of its own, and its ID comes back.
    let answer = exchange(&mut server, 1, &setup_request(&t, Some(5), Some(&[1]))).await;
    assert_eq!(answer, Answer::SetUp(t.clone(), Some(5), vec![7, 7]));
    assert_eq!(mbsmf.asked().pop().unwrap().0["areaSessionId"], 5);
    let of = |area| {
        crate::context::amf_mcast()
            .distribution
            .nodes(&t, Some(area))
    };
    assert_eq!((of(5).len(), of(6).len()), (1, 0));
}

/// TS 23.527 §8.4.1.2 step 3: an N2MessageTransfer without `ranNodeIdList` is for the gNBs
/// with shared delivery. One that is gone or that started again has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_n2_message_without_a_list_goes_to_the_gnbs_with_shared_delivery_3412() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    crate::test_support::init_context();
    let mbsmf = MbSmf::start(Some(("MBS_DIS_SETUP_RSP", vec![7]))).await;
    let _nrf = nrf(&[&mbsmf]).await;
    let mut server = server_with_area_gnbs().await;
    let t = tmgi(0x34_1202);
    for association_id in [1, 2, 3] {
        exchange(
            &mut server,
            association_id,
            &setup_request(&t, None, Some(&[1])),
        )
        .await;
    }
    server.sessions.write().await.remove(&2);
    server.mbs_started_nodes.push(3);
    server.process_mbs_broadcast().await;
    server.process_mbs_distribution().await;
    assert_eq!(nodes(&t), [1]);

    let kind = "MBS_SES_ACT_REQ";
    let transfer = multicast_transfer::transfer_of(kind, &t);
    let request = multicast_transfer::request(0x34_1202, kind, json!({}), Some(transfer));
    let (answer, sent) = multicast_transfer::relay(&mut server, request).await;
    assert_eq!(answer.status, 200);
    assert_eq!(assocs(&sent), [1]);

    // The setup right after an NG Setup counts.
    server.mbs_started_nodes.push(1);
    exchange(&mut server, 1, &setup_request(&t, None, Some(&[1]))).await;
    server.process_mbs_broadcast().await;
    assert_eq!(nodes(&t), [1]);
}

/// A gNB without shared delivery is told so, with the cause of the MB-SMF when it has one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_distribution_setup_that_fails_is_a_failure_3412() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    crate::test_support::init_context();
    let t = tmgi(0x34_1203);
    let unsuccessful = |cause| {
        nextgcore_ngap_gen::encode_contained(&g::MBS_DistributionSetupUnsuccessfulTransfer {
            mbs_session_id: crate::ngap_mcast::generated_mbs_session_id(&t),
            mbs_area_session_id: None,
            cause,
            criticality_diagnostics: None,
            ie_extensions: None,
        })
        .unwrap()
    };
    let refused = unsuccessful(cause(3));
    let mbsmf = MbSmf::start(Some(("MBS_DIS_SETUP_FAIL", refused.clone()))).await;
    let nrf_server = nrf(&[&mbsmf]).await;
    let mut server = server_with_area_gnbs().await;
    let request = setup_request(&t, None, Some(&[1]));

    let answer = exchange(&mut server, 1, &request).await;
    assert_eq!(answer, Answer::Failed(t.clone(), cause(3), refused));

    let unknown = cause(g::CauseRadioNetwork::UNKNOWN_MBS_SESSION_ID);
    let no_transport = g::Cause::Transport(g::CauseTransport(
        g::CauseTransport::TRANSPORT_RESOURCE_UNAVAILABLE,
    ));
    // It does not have the session; its answer is of no use.
    for (answers, why) in [
        (None, unknown.clone()),
        (Some(("MBS_DIS_SETUP_RSP", vec![])), no_transport.clone()),
    ] {
        *mbsmf.answer.lock().unwrap() = answers;
        let answer = exchange(&mut server, 1, &request).await;
        assert_eq!(
            answer,
            Answer::Failed(t.clone(), why.clone(), unsuccessful(why))
        );
    }

    // The NRF knows no MB-SMF.
    let _none = nrf(&[]).await;
    let answer = exchange(&mut server, 1, &request).await;
    let expected = Answer::Failed(t.clone(), no_transport.clone(), unsuccessful(no_transport));
    assert_eq!(answer, expected);
    drop(nrf_server);
    assert!(nodes(&t).is_empty());

    // A release is confirmed all the same, and a request without its transfer is an error.
    let answer = exchange(&mut server, 1, &release_request(&t, &[4])).await;
    assert_eq!(answer, Answer::Released(t.clone()));
    let answer = exchange(&mut server, 1, &setup_request(&t, None, None)).await;
    assert_eq!(answer, Answer::ErrorIndication);
}
