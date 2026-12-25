//! Namf_MBSCommunication N2MessageTransfer to stand-in gNBs (#2838).

use super::*;
use g::MulticastSessionActivationFailureProtocolIEs_EntryValue as FailureIe;

fn node(gnb_id: u32) -> Value {
    json!({
        "plmnId": { "mcc": MCC, "mnc": MNC },
        "gNbId": { "bitLength": 32, "gNBValue": format!("{gnb_id:08X}") },
    })
}

pub(super) fn transfer_of(kind: &str, t: &Tmgi) -> Vec<u8> {
    let mbs_session_id = crate::ngap_mcast::generated_mbs_session_id(t);
    match kind {
        "MBS_SES_ACT_REQ" => {
            nextgcore_ngap_gen::encode_contained(&g::MulticastSessionActivationRequestTransfer {
                mbs_session_id,
                ie_extensions: None,
            })
        }
        "MBS_SES_DEACT_REQ" => {
            nextgcore_ngap_gen::encode_contained(&g::MulticastSessionDeactivationRequestTransfer {
                mbs_session_id,
                ie_extensions: None,
            })
        }
        _ => {
            use g::MulticastSessionUpdateRequestTransferProtocolIEs_EntryValue as Ie;
            let ies = vec![g::MulticastSessionUpdateRequestTransferProtocolIEs_Entry {
                id: g::ProtocolIE_ID(g::ID_MBS_SESSION_ID),
                criticality: g::Criticality(g::Criticality::REJECT),
                value: Ie::Id_MBS_SessionID(mbs_session_id),
            }];
            nextgcore_ngap_gen::encode_contained(&g::MulticastSessionUpdateRequestTransfer {
                protocol_i_es: g::MulticastSessionUpdateRequestTransferProtocolIEs(ies),
            })
        }
    }
    .expect("encodes")
}

/// An N2MessageTransfer for TMGI `svc`, with `more` in place of its members.
pub(super) fn request(svc: u32, kind: &str, more: Value, part: Option<Vec<u8>>) -> SbiRequest {
    let mut body = json!({
        "mbsSessionId": { "tmgi": { "mbsServiceId": format!("{svc:06x}"),
                                     "plmnId": { "mcc": MCC, "mnc": MNC } } },
        "n2MbsSmInfo": { "ngapIeType": kind, "ngapData": { "contentId": "n2" } },
    });
    for (k, v) in more.as_object().unwrap() {
        body[k] = v.clone();
    }
    let request = SbiRequest::post("/namf-mbs-comm/v1/n2-messages/transfer")
        .with_json_body(&body)
        .expect("json");
    match part {
        Some(part) => request.with_part(SbiPart::with_content(
            "n2",
            nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
            bytes::Bytes::from(part),
        )),
        None => request,
    }
}

/// The answer to `request`, while the NGAP task runs; and what the gNBs were sent.
pub(super) async fn relay(
    server: &mut NgapServer,
    request: SbiRequest,
) -> (SbiResponse, Vec<(u64, Vec<u8>)>) {
    let mut answer = tokio::spawn(crate::namf_request_handler(request));
    let answer = loop {
        server.process_mbs_transfers().await;
        let wait = std::time::Duration::from_millis(5);
        if let Ok(answer) = tokio::time::timeout(wait, &mut answer).await {
            break answer.expect("handler");
        }
    };
    (answer, take_sent_ngap(server))
}

/// The procedure, the area session and the transfer of a request to a gNB.
fn decoded(pdu: &[u8]) -> (u8, Option<u16>, Vec<u8>) {
    use g::InitiatingMessageValue as Message;
    let Ok(g::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(pdu) else {
        panic!("not a request");
    };
    let (mut area, mut transfer) = (None, None);
    match m.value {
        Message::Id_MulticastSessionActivation(r) => {
            use g::MulticastSessionActivationRequestProtocolIEs_EntryValue as Ie;
            for e in r.protocol_i_es.0 {
                if let Ie::Id_MulticastSessionActivationRequestTransfer(t) = e.value {
                    transfer = Some(t.0);
                }
            }
        }
        Message::Id_MulticastSessionDeactivation(r) => {
            use g::MulticastSessionDeactivationRequestProtocolIEs_EntryValue as Ie;
            for e in r.protocol_i_es.0 {
                if let Ie::Id_MulticastSessionDeactivationRequestTransfer(t) = e.value {
                    transfer = Some(t.0);
                }
            }
        }
        Message::Id_MulticastSessionUpdate(r) => {
            use g::MulticastSessionUpdateRequestProtocolIEs_EntryValue as Ie;
            for e in r.protocol_i_es.0 {
                match e.value {
                    Ie::Id_MulticastSessionUpdateRequestTransfer(t) => transfer = Some(t.0),
                    Ie::Id_MBS_AreaSessionID(a) => area = Some(a.0),
                    Ie::Id_MBS_SessionID(_) => {}
                }
            }
        }
        other => panic!("unexpected {other:?}"),
    }
    (m.procedure_code.0, area, transfer.expect("a transfer"))
}

/// Each `ngapIeType` goes out as its procedure, with the MB-SMF's container untouched, to
/// the gNB of the list and to no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_n2_message_goes_to_the_listed_gnbs_2838() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    crate::test_support::init_context();
    let mut server = server_with_area_gnbs().await;
    for (kind, procedure, area) in [
        ("MBS_SES_ACT_REQ", g::ID_MULTICAST_SESSION_ACTIVATION, None),
        (
            "MBS_SES_DEACT_REQ",
            g::ID_MULTICAST_SESSION_DEACTIVATION,
            None,
        ),
        ("MBS_SES_UPD_REQ", g::ID_MULTICAST_SESSION_UPDATE, Some(7)),
    ] {
        let transfer = transfer_of(kind, &tmgi(0x28_3801));
        let more = json!({
            "ranNodeIdList": [node(2)], "areaSessionId": 7, "supportedFeatures": "3",
        });
        let request = request(0x28_3801, kind, more, Some(transfer.clone()));
        let (answer, sent) = relay(&mut server, request).await;
        assert_eq!(answer.status, 200);
        let expected = json!({ "result": "N2_INFO_TRANSFER_INITIATED", "supportedFeatures": "1" });
        assert_eq!(body_json(&answer), expected);
        assert_eq!(assocs(&sent), [2], "{kind}");
        assert_eq!(decoded(&sent[0].1), (procedure, area, transfer));
    }
}

/// A gNB of the list that is not connected makes the transfer partial. With none
/// connected, or without a list, nothing is sent and the answer is an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_n2_message_that_reaches_no_gnb_is_an_error_2838() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    crate::test_support::init_context();
    let mut server = server_with_area_gnbs().await;
    let kind = "MBS_SES_ACT_REQ";
    let transfer = transfer_of(kind, &tmgi(0x28_3802));
    let with = |more| request(0x28_3802, kind, more, Some(transfer.clone()));

    let list = json!({ "ranNodeIdList": [node(1), node(9)] });
    let (answer, sent) = relay(&mut server, with(list)).await;
    assert_eq!(answer.status, 200);
    let failed = json!([{ "ranId": node(9), "ranFailureIndication": "NG_RAN_NOT_REACHABLE" }]);
    let partial = json!({ "result": "PARTIAL_N2_INFO_TRANSFER", "failureList": failed });
    assert_eq!(body_json(&answer), partial);
    assert_eq!(assocs(&sent), [1]);

    let (answer, sent) = relay(&mut server, with(json!({ "ranNodeIdList": [node(9)] }))).await;
    assert_eq!(answer.status, 500);
    assert!(sent.is_empty());

    let (answer, sent) = relay(&mut server, with(json!({}))).await;
    assert_eq!(answer.status, 404);
    assert_eq!(body_json(&answer)["cause"], "MBS_SESSION_NOT_FOUND");
    assert!(sent.is_empty());
}

/// Nothing is sent for a request without a usable container, type or list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_n2_message_is_refused_2838() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    crate::test_support::init_context();
    let mut server = server_with_area_gnbs().await;
    let kind = "MBS_SES_ACT_REQ";
    let transfer = transfer_of(kind, &tmgi(0x28_3803));
    let list = json!({ "ranNodeIdList": [node(1)] });
    let good = Some(transfer.clone());
    let unlisted = json!({ "ranNodeIdList": [{ "gNbId": {} }] });
    let no_uri = json!({ "ranNodeIdList": [node(1)], "notifyUri": "nowhere" });
    let no_area = json!({ "ranNodeIdList": [node(1)], "areaSessionId": 70_000 });
    for (what, request) in [
        ("no container", request(0x28_3803, kind, list.clone(), None)),
        (
            "an empty one",
            request(0x28_3803, kind, list.clone(), Some(Vec::new())),
        ),
        (
            "not a transfer",
            request(0x28_3803, kind, list.clone(), Some(vec![0xFF; 3])),
        ),
        (
            "no such type",
            request(0x28_3803, "MBS_SES_REQ", list.clone(), good.clone()),
        ),
        (
            "not a gNB",
            request(0x28_3803, kind, unlisted, good.clone()),
        ),
        ("not a URI", request(0x28_3803, kind, no_uri, good.clone())),
        ("not an area", request(0x28_3803, kind, no_area, good)),
    ] {
        let (answer, sent) = relay(&mut server, request).await;
        assert_eq!(answer.status, 400, "{what}");
        assert!(sent.is_empty(), "{what}");
    }
}

/// TS 29.518 §5.7.2.2 step 2a: a gNB that fails the procedure is reported to `notifyUri`
/// with its cause; one that succeeds is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gnb_that_fails_the_procedure_is_reported_2838() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    crate::test_support::init_context();
    let (_sink, uri, seen) = notify_sink().await;
    let mut server = server_with_area_gnbs().await;
    let t = tmgi(0x28_3804);
    let more = json!({
        "ranNodeIdList": [node(1), node(2)], "notifyUri": uri, "notifyCorrelationId": "c-1",
    });
    let kind = "MBS_SES_ACT_REQ";
    let request = request(0x28_3804, kind, more, Some(transfer_of(kind, &t)));
    let (answer, _) = relay(&mut server, request).await;
    assert_eq!(answer.status, 200);

    let done = crate::ngap_mcast::tests::activation_response(&t);
    server.process_ngap_message(1, &done).await.unwrap();
    let reject = || g::Criticality(g::Criticality::REJECT);
    let cause = g::CauseRadioNetwork(g::CauseRadioNetwork::RADIO_RESOURCES_NOT_AVAILABLE);
    let cause_value = cause.0;
    let ies = vec![
        g::MulticastSessionActivationFailureProtocolIEs_Entry {
            id: g::ProtocolIE_ID(g::ID_MBS_SESSION_ID),
            criticality: reject(),
            value: FailureIe::Id_MBS_SessionID(crate::ngap_mcast::generated_mbs_session_id(&t)),
        },
        g::MulticastSessionActivationFailureProtocolIEs_Entry {
            id: g::ProtocolIE_ID(g::ID_CAUSE),
            criticality: g::Criticality(g::Criticality::IGNORE),
            value: FailureIe::Id_Cause(g::Cause::RadioNetwork(cause)),
        },
    ];
    let failed = g::NGAP_PDU::UnsuccessfulOutcome(g::UnsuccessfulOutcome {
        procedure_code: g::ProcedureCode(g::ID_MULTICAST_SESSION_ACTIVATION),
        criticality: reject(),
        value: g::UnsuccessfulOutcomeValue::Id_MulticastSessionActivation(
            g::MulticastSessionActivationFailure {
                protocol_i_es: g::MulticastSessionActivationFailureProtocolIEs(ies),
            },
        ),
    });
    let failed = nextgcore_ngap_gen::encode(&failed).expect("encodes");
    // The second one answers nothing: it is not reported twice.
    server.process_ngap_message(2, &failed).await.unwrap();
    server.process_ngap_message(2, &failed).await.unwrap();
    assert!(take_sent_ngap(&mut server).is_empty());

    let told = wait_notifies(&seen, 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(seen.lock().unwrap().len(), 1);
    let cause = json!({ "group": 0, "value": cause_value });
    let session = json!({ "tmgi": { "mbsServiceId": "283804",
                                     "plmnId": { "mcc": MCC, "mnc": MNC } } });
    let expected = json!({
        "mbsSessionId": session,
        "failureList": [{ "ranId": node(2), "ranFailureCause": cause }],
        "notifyCorrelationId": "c-1",
    });
    assert_eq!(told[0].0, expected);
}

/// A gNB that does not answer is reported when its time is over.
#[test]
fn a_gnb_that_does_not_answer_is_reported_2838() {
    use crate::mbs_transfer::{FailureReport, McastProcedure, McastTransfer, McastTransfers};
    let transfers = McastTransfers::default();
    let of = |uri: Option<&str>| McastTransfer {
        tmgi: tmgi(0x28_3805),
        area_session_id: Some(3),
        procedure: McastProcedure::Update,
        transfer: Vec::new(),
        nodes: Vec::new(),
        report: uri.map(|uri| FailureReport {
            notify_uri: uri.to_string(),
            correlation_id: None,
            mbs_session_id: json!("the session"),
        }),
    };
    let gnb = RanNode {
        plmn: crate::context::PlmnId::new(MCC, MNC),
        gnb_id: 1,
        gnb_id_len: 32,
    };
    let start = Instant::now();
    let after = |secs| start + std::time::Duration::from_secs(secs);
    transfers.await_answer(&of(Some("http://a")), 1, gnb.clone(), start);
    transfers.await_answer(&of(None), 1, gnb.clone(), start);
    transfers.await_answer(&of(Some("http://b")), 1, gnb, after(5));
    assert!(transfers.expired(after(9)).is_empty());
    let expired = transfers.expired(after(10));
    assert_eq!(
        expired.len(),
        1,
        "without a notifyUri there is no one to tell"
    );
    let failed = json!([{ "ranId": node(1), "ranFailureIndication": "NG_RAN_NOT_REACHABLE" }]);
    assert_eq!(expired[0].0, "http://a");
    let body = json!({ "mbsSessionId": "the session", "areaSessionId": 3, "failureList": failed });
    assert_eq!(expired[0].1, body);
    assert_eq!(transfers.expired(after(15)).len(), 1);
}
