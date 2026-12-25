//! Broadcast MBS sessions that change while they run: gNBs that start again (#3235), a
//! gNB that asks for the release (#3253), and Namf_MBSBroadcast ContextUpdate.

use super::*;

/// The TAC of gNB 3, outside the area of [`create_request`].
const OTHER_TAC: u32 = 0x99;

/// What a Broadcast Session request says beside its procedure and TMGI.
#[derive(Debug, PartialEq)]
enum Sent {
    Setup(Vec<u8>),
    /// The TACs and the transfer, when it has them.
    Modification(Option<Vec<u32>>, Option<Vec<u8>>),
    Release,
}

fn sent_now(server: &mut NgapServer) -> Vec<(u64, Sent)> {
    use g::BroadcastSessionModificationRequestProtocolIEs_EntryValue as Ie;
    let mut all: Vec<(u64, Sent)> = take_sent_ngap(server)
        .into_iter()
        .map(|(association, pdu)| {
            if let Some((_, _, _, transfer)) = setup_or_none(&pdu) {
                return (association, Sent::Setup(transfer));
            }
            if decoded_release(&pdu).is_some() {
                return (association, Sent::Release);
            }
            let Ok(g::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(&pdu) else {
                panic!("not a request");
            };
            assert_eq!(m.procedure_code.0, g::ID_BROADCAST_SESSION_MODIFICATION);
            let g::InitiatingMessageValue::Id_BroadcastSessionModification(r) = m.value else {
                panic!("not a Modification Request");
            };
            let (mut tacs, mut transfer) = (None, None);
            for e in r.protocol_i_es.0 {
                match e.value {
                    Ie::Id_MBS_ServiceArea(g::MBS_ServiceArea::Locationindependent(a)) => {
                        let tais = a.mbs_service_area_tai_list.expect("TAIs").0;
                        let tac =
                            |t: &g::TAI| t.tac.0.iter().fold(0, |n, b| n << 8 | u32::from(*b));
                        tacs = Some(tais.iter().map(tac).collect());
                    }
                    Ie::Id_MBSSessionModificationRequestTransfer(t) => transfer = Some(t.0),
                    _ => {}
                }
            }
            (association, Sent::Modification(tacs, transfer))
        })
        .collect();
    all.sort_by_key(|(association, _)| *association);
    all
}

/// [`decoded_setup`], which asserts the procedure, only for a Setup Request.
fn setup_or_none(pdu: &[u8]) -> Option<(Tmgi, g::S_NSSAI, Vec<g::TAI>, Vec<u8>)> {
    (pdu.get(1) == Some(&g::ID_BROADCAST_SESSION_SETUP)).then(|| decoded_setup(pdu))?
}

fn modification_outcome(t: &Tmgi, success: bool) -> Vec<u8> {
    let session = crate::ngap_mcast::generated_mbs_session_id(t);
    let reject = || g::Criticality(g::Criticality::REJECT);
    let pdu = if success {
        use g::BroadcastSessionModificationResponseProtocolIEs_EntryValue as Ie;
        let ies = vec![
            g::BroadcastSessionModificationResponseProtocolIEs_Entry {
                id: g::ProtocolIE_ID(g::ID_MBS_SESSION_ID),
                criticality: reject(),
                value: Ie::Id_MBS_SessionID(session),
            },
            g::BroadcastSessionModificationResponseProtocolIEs_Entry {
                id: g::ProtocolIE_ID(g::ID_MBS_SESSION_MODIFICATION_RESPONSE_TRANSFER),
                criticality: reject(),
                value: Ie::Id_MBSSessionModificationResponseTransfer(
                    g::Id_MBSSessionModificationResponseTransfer(response_transfer()),
                ),
            },
        ];
        g::NGAP_PDU::SuccessfulOutcome(g::SuccessfulOutcome {
            procedure_code: g::ProcedureCode(g::ID_BROADCAST_SESSION_MODIFICATION),
            criticality: reject(),
            value: g::SuccessfulOutcomeValue::Id_BroadcastSessionModification(
                g::BroadcastSessionModificationResponse {
                    protocol_i_es: g::BroadcastSessionModificationResponseProtocolIEs(ies),
                },
            ),
        })
    } else {
        use g::BroadcastSessionModificationFailureProtocolIEs_EntryValue as Ie;
        let cause = g::CauseRadioNetwork::RADIO_RESOURCES_NOT_AVAILABLE;
        let ies = vec![
            g::BroadcastSessionModificationFailureProtocolIEs_Entry {
                id: g::ProtocolIE_ID(g::ID_MBS_SESSION_ID),
                criticality: reject(),
                value: Ie::Id_MBS_SessionID(session),
            },
            g::BroadcastSessionModificationFailureProtocolIEs_Entry {
                id: g::ProtocolIE_ID(g::ID_CAUSE),
                criticality: g::Criticality(g::Criticality::IGNORE),
                value: Ie::Id_Cause(g::Cause::RadioNetwork(g::CauseRadioNetwork(cause))),
            },
        ];
        g::NGAP_PDU::UnsuccessfulOutcome(g::UnsuccessfulOutcome {
            procedure_code: g::ProcedureCode(g::ID_BROADCAST_SESSION_MODIFICATION),
            criticality: reject(),
            value: g::UnsuccessfulOutcomeValue::Id_BroadcastSessionModification(
                g::BroadcastSessionModificationFailure {
                    protocol_i_es: g::BroadcastSessionModificationFailureProtocolIEs(ies),
                },
            ),
        })
    };
    nextgcore_ngap_gen::encode(&pdu).expect("encodes")
}

fn release_required(t: &Tmgi) -> Vec<u8> {
    use g::BroadcastSessionReleaseRequiredProtocolIEs_Entry as Entry;
    use g::BroadcastSessionReleaseRequiredProtocolIEs_EntryValue as Ie;
    let cause = g::CauseRadioNetwork::RADIO_RESOURCES_NOT_AVAILABLE;
    nextgcore_ngap_gen::encode(&g::NGAP_PDU::InitiatingMessage(g::InitiatingMessage {
        procedure_code: g::ProcedureCode(g::ID_BROADCAST_SESSION_RELEASE_REQUIRED),
        criticality: g::Criticality(g::Criticality::REJECT),
        value: g::InitiatingMessageValue::Id_BroadcastSessionReleaseRequired(
            g::BroadcastSessionReleaseRequired {
                protocol_i_es: g::BroadcastSessionReleaseRequiredProtocolIEs(vec![
                    Entry {
                        id: g::ProtocolIE_ID(g::ID_MBS_SESSION_ID),
                        criticality: g::Criticality(g::Criticality::REJECT),
                        value: Ie::Id_MBS_SessionID(crate::ngap_mcast::generated_mbs_session_id(t)),
                    },
                    Entry {
                        id: g::ProtocolIE_ID(g::ID_CAUSE),
                        criticality: g::Criticality(g::Criticality::IGNORE),
                        value: Ie::Id_Cause(g::Cause::RadioNetwork(g::CauseRadioNetwork(cause))),
                    },
                ]),
            },
        ),
    }))
    .expect("encodes")
}

/// A session that gNBs 1 and 2 have set up, and the MB-SMF was told so.
struct Running {
    server: NgapServer,
    t: Tmgi,
    context_ref: String,
    seen: Seen,
    told: usize,
    _sink: nextgcore_sbi::server::SbiServer,
}

type Told = (Value, Vec<(String, Vec<u8>)>);

impl Running {
    async fn start(svc: &str) -> Self {
        crate::test_support::init_context();
        let (sink, uri, seen) = notify_sink().await;
        let mut server = server_with_area_gnbs().await;
        let t = tmgi(u32::from_str_radix(svc, 16).unwrap());
        let create = start_create(create_request(svc, &uri, json!({}))).await;
        server.process_mbs_broadcast().await;
        assert_eq!(assocs(&take_sent_ngap(&mut server)), [1, 2]);
        for gnb in [1, 2] {
            let answer = setup_response(&t, Some(response_transfer()));
            server.process_ngap_message(gnb, &answer).await.unwrap();
        }
        let created = create.await.unwrap();
        let context_ref = body_json(&created)["mbsContextRef"]
            .as_str()
            .unwrap()
            .into();
        let mut running = Self {
            server,
            t,
            context_ref,
            seen,
            told: 0,
            _sink: sink,
        };
        running.next_told().await;
        running
    }

    /// One pass of the NGAP task over every context, and what it sent.
    async fn pass(&mut self) -> Vec<(u64, Sent)> {
        crate::context::amf_mcast().broadcast_rescan();
        self.server.process_mbs_broadcast().await;
        sent_now(&mut self.server)
    }

    async fn gnb_sends(&mut self, association: u64, pdu: &[u8]) {
        self.server
            .process_ngap_message(association, pdu)
            .await
            .expect("handled");
        let answered: Vec<_> = take_sent_ngap(&mut self.server);
        assert!(answered.is_empty(), "never an Error Indication");
    }

    /// The next notification of the MB-SMF.
    async fn next_told(&mut self) -> Told {
        self.told += 1;
        let all = wait_notifies(&self.seen, self.told).await;
        assert_eq!(all.len(), self.told, "one more notification");
        all[self.told - 1].clone()
    }

    async fn nothing_told(&self) {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(self.seen.lock().unwrap().len(), self.told);
    }

    async fn update(&self, body: Value) -> u16 {
        let path = format!("/namf-mbs-bc/v1/mbs-contexts/{}/update", self.context_ref);
        let request = SbiRequest::post(path).with_json_body(&body).unwrap();
        crate::namf_request_handler(request.with_part(SbiPart::with_content(
            "n2",
            nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
            bytes::Bytes::from(changed_transfer()),
        )))
        .await
        .status
    }

    fn held(&self) -> bool {
        !crate::context::amf_mcast()
            .broadcast_refs_of(&self.t)
            .is_empty()
    }

    async fn lose(&mut self, association: u64) {
        self.server.sessions.write().await.remove(&association);
    }

    async fn end(mut self) {
        let task = delete(&self.context_ref).await;
        for (gnb, _) in self.pass().await {
            self.gnb_sends(gnb, &release_response(&self.t, None)).await;
        }
        task.await.unwrap();
        assert!(!self.held());
    }
}

/// Another transfer than [`setup_transfer`]: the QoS flow has the 5QI 7.
fn changed_transfer() -> Vec<u8> {
    use g::MBSSessionSetupOrModRequestTransferProtocolIEs_EntryValue as Ie;
    let mut transfer =
        nextgcore_ngap_gen::decode_contained::<g::MBSSessionSetupOrModRequestTransfer>(
            &setup_transfer(),
        )
        .unwrap();
    for e in transfer.protocol_i_es.0.iter_mut() {
        if let Ie::Id_MBS_QoSFlowsToBeSetupModList(flows) = &mut e.value {
            let qos = &mut flows.0[0].mb_sqos_flow_level_qos_parameters;
            if let g::QosCharacteristics::NonDynamic5QI(d) = &mut qos.qos_characteristics {
                d.five_qi = g::FiveQI(7);
            }
        }
    }
    let changed = nextgcore_ngap_gen::encode_contained(&transfer).unwrap();
    assert_ne!(changed, setup_transfer());
    changed
}

fn n2() -> Value {
    json!({ "ngapIeType": "MBS_SES_REQ", "ngapData": { "contentId": "n2" } })
}

fn area(tacs: &[u32]) -> Value {
    let tai =
        |tac: &u32| json!({ "plmnId": { "mcc": MCC, "mnc": MNC }, "tac": format!("{tac:06x}") });
    json!({ "taiList": tacs.iter().map(tai).collect::<Vec<_>>() })
}

fn node(gnb_id: &str) -> Value {
    json!({
        "plmnId": { "mcc": MCC, "mnc": MNC },
        "gNbId": { "bitLength": 32, "gNBValue": gnb_id },
    })
}

/// The failure events of a notification: (gNB ID, indication).
fn events(told: &Told) -> Vec<(String, String)> {
    let list = &told.0["operationEvents"][0]["ngranFailureEventList"];
    list.as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            (
                e["ngranId"]["gNbId"]["gNBValue"].as_str().unwrap().into(),
                e["ngranFailureIndication"].as_str().unwrap().into(),
            )
        })
        .collect()
}

/// The containers of a notification: (gNB ID, type).
fn containers(told: &Told) -> Vec<(String, String)> {
    let list = told.0["n2MbsSmInfoList"].as_array();
    list.into_iter()
        .flatten()
        .map(|c| {
            (
                c["ranId"]["gNbId"]["gNBValue"].as_str().unwrap().into(),
                c["ngapIeType"].as_str().unwrap().into(),
            )
        })
        .collect()
}

fn one(gnb: &str, what: &str) -> Vec<(String, String)> {
    vec![(gnb.to_string(), what.to_string())]
}

/// TS 23.527 §8.3.2.2: a gNB that is lost and connects again gets a second Setup Request,
/// and its new tunnel goes to the MB-SMF. So does a gNB that starts for the first time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gnb_that_starts_later_gets_the_session_3235() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("323501").await;
    run.lose(2).await;
    assert_eq!(run.pass().await, []);
    let told = run.next_told().await;
    assert_eq!(events(&told), one("00000002", "NG_RAN_NOT_REACHABLE"));

    let here = [(MCC, MNC, AREA_TAC)];
    insert_pws_test_gnb(&run.server, 4, 0x2, RatType::Nr, &here).await;
    insert_pws_test_gnb(&run.server, 5, 0x5, RatType::Nr, &here).await;
    let setup = || Sent::Setup(setup_transfer());
    assert_eq!(run.pass().await, [(4, setup()), (5, setup())]);
    assert_eq!(run.pass().await, [], "once each");

    let answer = setup_response(&run.t, Some(response_transfer()));
    run.gnb_sends(4, &answer).await;
    let told = run.next_told().await;
    assert_eq!(containers(&told), one("00000002", "MBS_SES_RSP"));
    assert!(told.0.get("operationStatus").is_none(), "no new operation");
    run.gnb_sends(5, &setup_failure(&run.t.clone())).await;
    assert!(run.held(), "gNBs 1 and 2 have it");
    run.end().await;
}

/// The loss of the only gNBs does not end the session: it is started there again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_session_outlives_the_loss_of_every_gnb_3235() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("323502").await;
    run.lose(1).await;
    run.lose(2).await;
    run.pass().await;
    let told = run.next_told().await;
    assert_eq!(events(&told).len(), 2);
    assert!(told.0.get("releasedInd").is_none());
    run.pass().await;
    run.nothing_told().await;

    insert_pws_test_gnb(&run.server, 6, 0x1, RatType::Nr, &[(MCC, MNC, AREA_TAC)]).await;
    assert_eq!(run.pass().await, [(6, Sent::Setup(setup_transfer()))]);
    run.end().await;
}

/// A repeated NG Setup on the same association erases what the gNB had (TS 38.413
/// §8.7.1.1): it is set up at once, without a scan.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_ng_setup_sets_the_session_up_again_3235() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("323503").await;
    run.server.mbs_started_nodes.push(2);
    run.server.process_mbs_broadcast().await;
    let sent = sent_now(&mut run.server);
    assert_eq!(sent, [(2, Sent::Setup(setup_transfer()))]);
    run.nothing_told().await;
    run.end().await;
}

/// TS 23.247 §7.3.6: the gNB that asks for the release gets a Release Request, alone. The
/// MB-SMF gets its Release Response Transfer with the reason. When the other one asks as
/// well, the context is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gnb_that_requires_the_release_is_released_alone_3253() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("325301").await;
    let required = release_required(&run.t);
    run.gnb_sends(1, &required).await;
    run.gnb_sends(1, &required).await;
    run.nothing_told().await;
    assert_eq!(run.pass().await, [(1, Sent::Release)]);

    let released = release_response(&run.t, Some(release_transfer()));
    run.gnb_sends(1, &released).await;
    let told = run.next_told().await;
    assert_eq!(containers(&told), one("00000001", "MBS_SES_REL_RSP"));
    assert_eq!(told.1[0].1, release_transfer());
    assert_eq!(events(&told), one("00000001", "NG_RAN_REQUIRED_RELEASE"));
    assert!(told.0.get("releasedInd").is_none(), "gNB 2 has it");
    assert_eq!(run.pass().await, [], "not set up again at gNB 1");

    run.gnb_sends(2, &required).await;
    assert_eq!(run.pass().await, [(2, Sent::Release)]);
    run.gnb_sends(2, &released).await;
    let told = run.next_told().await;
    assert_eq!(events(&told), one("00000002", "NG_RAN_REQUIRED_RELEASE"));
    assert_eq!(told.0["releasedInd"], true);
    assert!(!run.held());
}

/// A session that the gNB does not have changes nothing; no Error Indication either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_required_for_an_unknown_session_changes_nothing_3253() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("325302").await;
    run.gnb_sends(1, &release_required(&tmgi(0x32_53FF))).await;
    run.gnb_sends(3, &release_required(&run.t.clone())).await;
    assert_eq!(run.pass().await, []);
    run.nothing_told().await;
    run.end().await;
}

/// A gNB that asks for the release and does not answer it is not waited for, and a
/// ContextDelete does not send it a second Release Request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_required_release_without_answer_ends_3253() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("325303").await;
    let required = release_required(&run.t);
    run.gnb_sends(1, &required).await;
    assert_eq!(run.pass().await, [(1, Sent::Release)]);
    tokio::time::sleep(crate::mbs_broadcast::RELEASE_RESPONSE_TIMEOUT).await;
    run.pass().await;
    let told = run.next_told().await;
    assert_eq!(events(&told), one("00000001", "NG_RAN_REQUIRED_RELEASE"));

    run.gnb_sends(2, &required).await;
    assert_eq!(run.pass().await, [(2, Sent::Release)]);
    let deleted = delete(&run.context_ref).await;
    assert_eq!(run.pass().await, [], "it was sent the Release");
    run.gnb_sends(2, &release_response(&run.t.clone(), None))
        .await;
    assert_eq!(deleted.await.unwrap().status, 204);
}

/// TS 23.527 §8.3.2.3 steps 6 and 7: a ContextUpdate with `ranIdList` sends the Setup
/// Request to these gNBs, also when the AMF takes them for set up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_context_update_starts_the_session_at_the_listed_gnbs_3235() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("323504").await;
    let list = json!([node("00000002"), node("0000000A")]);
    let update = json!({ "n2MbsSmInfo": n2(), "ranIdList": list });
    assert_eq!(run.update(update).await, 204);
    assert_eq!(run.pass().await, [(2, Sent::Setup(changed_transfer()))]);
    let told = run.next_told().await;
    let unknown = one("0000000A", "NG_RAN_NOT_REACHABLE");
    assert_eq!(events(&told), unknown, "it is not connected");
    assert!(told.0.get("operationStatus").is_none());

    let answer = setup_response(&run.t, Some(response_transfer()));
    run.gnb_sends(2, &answer).await;
    let told = run.next_told().await;
    assert_eq!(containers(&told), one("00000002", "MBS_SES_RSP"));
    assert_eq!(told.0["operationStatus"], "MBS_SESSION_UPDATE_COMPLETE");
    run.end().await;
}

/// TS 23.247 §7.3.3 step 3: with a new area the gNB that leaves it is released, the new
/// one is set up, and the one that stays is told when its part of the area has changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_service_area_moves_the_session_3235() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("323505").await;
    let both = [(MCC, MNC, AREA_TAC), (MCC, MNC, OTHER_TAC)];
    insert_pws_test_gnb(&run.server, 1, 0x1, RatType::Nr, &both).await;
    let unchanged = |tacs| json!({ "n2MbsSmInfo": n2(), "mbsServiceArea": area(tacs), "n2MbsInfoChangeInd": false });
    assert_eq!(run.update(unchanged(&[OTHER_TAC])).await, 204);
    let sent = run.pass().await;
    let expected = [
        (1, Sent::Modification(Some(vec![OTHER_TAC]), None)),
        (2, Sent::Release),
        (3, Sent::Setup(changed_transfer())),
    ];
    assert_eq!(sent, expected);

    let t = run.t.clone();
    run.gnb_sends(1, &modification_outcome(&t, true)).await;
    assert_eq!(
        containers(&run.next_told().await),
        one("00000001", "MBS_SES_RSP")
    );
    let released = release_response(&t, Some(release_transfer()));
    run.gnb_sends(2, &released).await;
    let told = run.next_told().await;
    assert_eq!(containers(&told), one("00000002", "MBS_SES_REL_RSP"));
    assert!(events(&told).is_empty(), "the MB-SMF wanted it");
    assert!(told.0.get("operationStatus").is_none(), "gNB 3 is left");
    run.gnb_sends(3, &setup_response(&t, None)).await;
    let told = run.next_told().await;
    assert_eq!(told.0["operationStatus"], "MBS_SESSION_UPDATE_COMPLETE");

    // A part of the area that none of them serves: nobody is asked.
    assert_eq!(run.update(unchanged(&[OTHER_TAC, 0x77])).await, 204);
    assert_eq!(run.pass().await, []);
    let told = run.next_told().await;
    assert_eq!(told.0["operationStatus"], "MBS_SESSION_UPDATE_COMPLETE");

    // An area that no gNB serves releases it everywhere, and the MB-SMF keeps the context.
    assert_eq!(run.update(unchanged(&[0x77])).await, 204);
    let sent = run.pass().await;
    assert_eq!(sent, [(1, Sent::Release), (3, Sent::Release)]);
    for gnb in [1, 3] {
        run.gnb_sends(gnb, &release_response(&t, None)).await;
    }
    let told = run.next_told().await;
    assert_eq!(told.0["operationStatus"], "MBS_SESSION_UPDATE_COMPLETE");
    assert!(told.0.get("releasedInd").is_none());
    run.pass().await;
    assert!(run.held());
    run.end().await;
}

/// New QoS flows go to every gNB of the session in a Modification Request. One that
/// refuses them keeps the session. One that still has to answer the last request gets
/// the change after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_container_is_sent_to_every_gnb_3235() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("323506").await;
    let t = run.t.clone();
    let changed = || Sent::Modification(None, Some(changed_transfer()));
    let update = json!({ "n2MbsSmInfo": n2(), "maxResponseTime": 0 });
    assert_eq!(run.update(update.clone()).await, 204);
    assert_eq!(run.pass().await, [(1, changed()), (2, changed())]);
    let told = run.next_told().await;
    assert_eq!(told.0["operationStatus"], "MBS_SESSION_UPDATE_INCOMPLETE");

    assert_eq!(run.update(update).await, 204);
    assert_eq!(run.pass().await, [], "one request at a time");
    run.next_told().await;
    // A failure without a transfer has nothing for the MB-SMF.
    run.gnb_sends(1, &modification_outcome(&t, false)).await;
    assert_eq!(run.pass().await, [(1, changed())]);
    run.gnb_sends(2, &modification_outcome(&t, true)).await;
    run.next_told().await;
    assert_eq!(run.pass().await, [(2, changed())]);
    run.gnb_sends(1, &modification_outcome(&t, false)).await;
    run.nothing_told().await;
    run.gnb_sends(2, &modification_outcome(&t, true)).await;
    let told = run.next_told().await;
    assert_eq!(told.0["operationStatus"], "MBS_SESSION_UPDATE_COMPLETE");
    assert!(run.held());
    run.end().await;
}

/// What is refused changes nothing, and `noNgapSignallingInd` changes only what is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_context_update_is_checked_before_it_is_applied_3235() {
    let _g = crate::test_support::MBS_CONTEXT_LOCK.lock().await;
    let mut run = Running::start("323507").await;
    let bad = |member: &str, value: Value| {
        let mut body = json!({ "n2MbsSmInfo": n2() });
        body[member] = value;
        body
    };
    for (body, status) in [
        (bad("mbsServiceArea", json!({})), 400),
        (bad("mbsServiceAreaInfoList", json!([{}])), 501),
        (
            bad("n2MbsSmInfo", json!({ "ngapIeType": "MBS_SES_RSP" })),
            400,
        ),
        (bad("ranIdList", json!([])), 400),
        (
            bad(
                "ranIdList",
                json!([{ "plmnId": { "mcc": MCC, "mnc": MNC } }]),
            ),
            400,
        ),
        (bad("notifyUri", json!("nowhere")), 400),
        (bad("n2MbsInfoChangeInd", json!("no")), 400),
        (bad("maxResponseTime", json!(-1)), 400),
    ] {
        assert_eq!(run.update(body.clone()).await, status, "{body}");
    }
    let context_ref = std::mem::replace(&mut run.context_ref, "00000000-1".to_string());
    assert_eq!(run.update(json!({ "n2MbsSmInfo": n2() })).await, 404);
    run.context_ref = context_ref;
    assert_eq!(run.pass().await, []);

    let stored = json!({ "n2MbsSmInfo": n2(), "noNgapSignallingInd": true });
    assert_eq!(run.update(stored).await, 204);
    assert_eq!(run.pass().await, []);
    run.nothing_told().await;
    run.server.mbs_started_nodes.push(1);
    assert_eq!(run.pass().await, [(1, Sent::Setup(changed_transfer()))]);
    run.end().await;
}
