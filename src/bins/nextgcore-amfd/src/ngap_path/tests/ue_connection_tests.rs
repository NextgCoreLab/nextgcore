//! What a gNB tells the AMF about one UE: that it does not have its connection (#2679), which
//! PDU sessions it could not take over at an Xn handover (#2681), and how to page it (#2687).

use super::handler_tests::*;
use super::*;
use nextgcore_ngap_gen::generated as g;

/// A UE Radio Capability for Paging: the one of NR, and an extension of a later release.
pub(super) const FOR_PAGING: [u8; 11] = [
    0x50, 0x02, 0x0A, 0x0B, 0x00, 0x00, 0xFF, 0xEE, 0x40, 0x01, 0x2A,
];

fn radio(cause: u8) -> g::Cause {
    g::Cause::RadioNetwork(g::CauseRadioNetwork(cause))
}

/// A gNB answers a message for a UE with ERROR INDICATION, since it does not have the
/// connection: the UE goes CM-IDLE, its SMF stops the user plane, and what comes for it next
/// pages it. Another gNB, another cause and IDs that are not of this connection change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_indication_for_a_connection_releases_it_2679() {
    let _q = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let (_smf, port, calls) = activating_smf().await;
    let mut server = capturing_ngap_server().await;
    let gnb = 26_791;
    seed_gnb_session(&server, gnb).await;
    seed_gnb_session(&server, 26_790).await;
    let (unknown, inconsistent) = (
        g::CauseRadioNetwork::UNKNOWN_LOCAL_UE_NGAP_ID,
        g::CauseRadioNetwork::INCONSISTENT_REMOTE_UE_NGAP_ID,
    );
    let ran = 71u32;
    for (n, (amf_id, ran_id, cause)) in [
        (true, true, unknown),
        (true, false, inconsistent),
        (false, true, unknown),
    ]
    .into_iter()
    .enumerate()
    {
        let ue = 7_267_901u64 + n as u64;
        let supi = format!("imsi-0010100726790{n}");
        secured_registered_ue(&mut server, ue, ran);
        with_supi(&mut server, ue, &supi);
        let on_this_gnb = |s: &mut UeNasContext| s.association_id = gnb;
        server.ue_auth_state.with_mut(ue, on_this_gnb);
        hold_session(&mut server, ue, 1, &format!("ei2679-{n}"), port);
        server.mark_up_active(ue, 1);
        let modify = Some(("PDU_RES_MOD_REQ", Some(&MOD_TRANSFER[..])));
        let resp = n1n2_transfer(&supi, 1, modify, Some(&MOD_CMD)).await;
        assert_eq!(resp.status, 200, "connected");
        server.process_connected_downlinks().await;
        assert_eq!(take_sent_ngap(&mut server).len(), 1, "sent to the gNB");
        calls.lock().expect("calls").clear();

        let named = (amf_id.then_some(ue), ran_id.then_some(ran));
        for (from, (amf, ran), cause) in [
            (26_790, named, radio(cause)),
            (gnb, named, radio(g::CauseRadioNetwork::UNSPECIFIED)),
            (gnb, named, g::Cause::Misc(g::CauseMisc(cause.min(5)))),
            (gnb, (Some(ue), Some(ran + 1)), radio(cause)),
            (gnb, (None, None), radio(cause)),
        ] {
            let pdu = ngap_asn1::build_error_indication_generated(amf, ran, cause);
            let pdu = pdu.expect("encodes");
            server.process_ngap_message(from, &pdu).await.expect("ok");
            server.sbi_offload.settle().await;
            let state = server.ue_auth_state.get(ue).expect("the UE");
            assert!(!state.is_cm_idle(), "case {n}: nothing is released");
            assert!(calls.lock().expect("calls").is_empty());
        }

        let pdu = ngap_asn1::build_error_indication_generated(named.0, named.1, radio(cause));
        let pdu = pdu.expect("encodes");
        server.process_ngap_message(gnb, &pdu).await.expect("ok");
        server.sbi_offload.settle().await;
        let state = server.ue_auth_state.get(ue).expect("still registered");
        assert!(state.registered && state.is_cm_idle(), "case {n}");
        assert!(!server.up_active.contains(&(ue, 1)));
        let seen = std::mem::take(&mut *calls.lock().expect("calls"));
        let [(uri, body)] = seen.as_slice() else {
            panic!("case {n}: one call to the SMF: {seen:?}");
        };
        assert!(uri.ends_with(&format!("/ei2679-{n}/modify")), "{uri}");
        assert_eq!(body["upCnxState"], "DEACTIVATED");
        assert_eq!(take_sent_ngap(&mut server), vec![], "a local release");

        let resp = n1n2_transfer(&supi, 1, modify, Some(&MOD_CMD)).await;
        assert_eq!(resp.status, 202, "case {n}: the UE is paged");
        let ctx = crate::context::amf_self();
        assert!(ctx.read().unwrap().paging_remove(ue).is_some());
        server.forget_ue(ue);
        forget_amf_sessions(ue);
    }
}

/// A UE in CM-IDLE keeps the RAN UE NGAP ID of its last connection, which the gNB has given to
/// another UE since. An NG Reset item and an ERROR INDICATION with that ID alone release the
/// connection of the other UE, whichever record comes first, and leave the idle UE as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ran_ue_ngap_id_names_the_ue_with_the_connection_3492() {
    crate::context::amf_context_init(64, 1024, 4096);
    let mut server = capturing_ngap_server().await;
    server.test_outbound_streams = 5;
    let (gnb, ran) = (34_920u64, 71u32);
    seed_gnb_session(&server, gnb).await;
    let item = crate::ngap_types::UeAssociatedLogicalNgConnectionItem {
        amf_ue_ngap_id: None,
        ran_ue_ngap_id: Some(ran),
    };
    let reset = crate::gnb_pdus::ng_reset(&crate::ngap_types::NgReset {
        cause: crate::ngap_types::Cause::Transport(
            crate::ngap_types::CauseTransport::TransportResourceUnavailable,
        ),
        reset_type: crate::ngap_types::ResetType::PartOfNgInterface(vec![item]),
    });
    let unknown = radio(g::CauseRadioNetwork::UNKNOWN_LOCAL_UE_NGAP_ID);
    let error = ngap_asn1::build_error_indication_generated(None, Some(ran), unknown);
    let error = error.expect("encodes");
    let (low, connected, high) = (7_349_201u64, 7_349_202u64, 7_349_203u64);
    for (what, pdu) in [("NG RESET", &reset), ("ERROR INDICATION", &error)] {
        for idle in [vec![low], vec![high], vec![low, high]] {
            for ue in idle.iter().chain([&connected]) {
                let mut state = UeNasContext::new(*ue, ran, gnb, false);
                state.registered = true;
                state.cm_idle = *ue != connected;
                server.ue_auth_state.insert(*ue, state);
            }
            let case = format!("{what}, idle {idle:?}");

            // What the AMF sends with this ID alone goes on the stream of the connected UE.
            server.send_to_association(gnb, &error).await.expect("sent");
            let stream = take_sent_ngap_with_streams(&mut server)[0].1;
            assert_eq!(u64::from(stream), 1 + connected % 4, "{case}");

            server.process_ngap_message(gnb, pdu).await.expect("ok");
            server.sbi_offload.settle().await;
            take_sent_ngap(&mut server);
            let state = server.ue_auth_state.get(connected).expect("registered");
            assert!(state.is_cm_idle(), "{case}: the connection is released");
            assert!(state.reachability.is_some(), "{case}: its timer runs");
            for ue in &idle {
                let state = server.ue_auth_state.get(*ue).expect("registered");
                assert!(state.is_cm_idle() && state.reachability.is_none(), "{case}");
            }

            // Nobody has the ID now: nothing happens.
            server.process_ngap_message(gnb, pdu).await.expect("ok");
            take_sent_ngap(&mut server);
            for ue in idle.iter().chain([&connected]) {
                assert!(server.ue_auth_state.remove(*ue).is_some(), "{case}");
            }
        }
    }
}

/// One session is switched and one the target could not set up: each SMF is told, the
/// Acknowledge has the first one, and only the second loses its user plane. An entry that is
/// also in the list to switch, or comes twice, or has no SM context, is not told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_switch_tells_the_smf_of_a_failed_session_2681() {
    crate::context::amf_context_init(64, 1024, 4096);
    let (_smf, port, calls) = path_switch_smf().await;
    let mut server = capturing_ngap_server().await;
    let (source, target) = (26_811u64, 26_812u64);
    seed_gnb_session(&server, source).await;
    seed_gnb_session(&server, target).await;
    let ue = 7_268_101u64;
    let mut state = UeNasContext::new(ue, 11, source, false);
    state.registered = true;
    server.ue_auth_state.insert(ue, state);
    for psi in [5, 6, 7] {
        hold_session(&mut server, ue, psi, &format!("ps2681-{psi}"), port);
        server.mark_up_active(ue, psi);
    }
    // Path Switch Request Setup Failed Transfer: cause radioNetwork, slice-not-supported.
    let failed: [(u8, &[u8]); 4] = [
        (6, &[0x01, 0x20]),
        (6, &[0x01, 0x21]),
        (5, &[0x01, 0x22]),
        (9, &[0x01, 0x23]),
    ];
    let request = path_switch_request_with(ue, 67, &[5], &failed);
    let handled = server.handle_path_switch_request(target, &request);
    handled.await.expect("handled");
    settle_offloaded_sbi(&mut server).await;

    let mut seen = calls.lock().expect("calls").clone();
    seen.sort();
    let told = |psi: u8, what: &str| (format!("ps2681-{psi}"), what.to_string());
    let expected = vec![
        told(5, "PATH_SWITCH_REQ at 000000007"),
        told(6, "PATH_SWITCH_SETUP_FAIL [01, 20]"),
    ];
    assert_eq!(seen, expected);
    let sent = take_sent_ngap(&mut server);
    assert_eq!(sent.len(), 1, "{sent:?}");
    let (switched, released) = decoded_path_switch_ack(&sent[0].1).expect("an Acknowledge");
    assert_eq!(switched, vec![(5, transfer_for("ps2681-5"))]);
    assert_eq!(released, vec![]);
    let active = |psi| server.up_active.contains(&(ue, psi));
    assert_eq!([active(5), active(6), active(7)], [true, false, true]);
    server.forget_ue(ue);
    forget_amf_sessions(ue);
}

/// A UE RADIO CAPABILITY INFO INDICATION with this capability, and the one for paging.
fn info_indication(ue: u64, ran: u32, capability: u8, for_paging: Option<&[u8]>) -> Vec<u8> {
    use g::UERadioCapabilityInfoIndicationProtocolIEs_EntryValue as Ie;
    let ies = [
        (
            g::ID_AMF_UE_NGAP_ID,
            Ie::Id_AMF_UE_NGAP_ID(g::AMF_UE_NGAP_ID(ue)),
        ),
        (
            g::ID_RAN_UE_NGAP_ID,
            Ie::Id_RAN_UE_NGAP_ID(g::RAN_UE_NGAP_ID(ran)),
        ),
        (
            g::ID_UE_RADIO_CAPABILITY,
            Ie::Id_UERadioCapability(g::UERadioCapability(vec![capability])),
        ),
    ];
    let ies = ies.map(
        |(id, value)| g::UERadioCapabilityInfoIndicationProtocolIEs_Entry {
            id: g::ProtocolIE_ID(id),
            criticality: g::Criticality(g::Criticality::REJECT),
            value,
        },
    );
    let indication = g::UERadioCapabilityInfoIndication {
        protocol_i_es: g::UERadioCapabilityInfoIndicationProtocolIEs(ies.into()),
    };
    let pdu = nextgcore_ngap_gen::encode(&g::NGAP_PDU::InitiatingMessage(g::InitiatingMessage {
        procedure_code: g::ProcedureCode(g::ID_UE_RADIO_CAPABILITY_INFO_INDICATION),
        criticality: g::Criticality(g::Criticality::IGNORE),
        value: g::InitiatingMessageValue::Id_UERadioCapabilityInfoIndication(indication),
    }));
    ngap_asn1::with_paging_capability(pdu.expect("encodes"), for_paging.unwrap_or_default())
}

/// The UE Radio Capability for Paging of an indication is in each PAGING for the UE and in the
/// INITIAL CONTEXT SETUP REQUEST when it comes back, octet for octet.
// CONTEXT_GUARD serialises the tests of the global context, across the awaits on purpose.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_capability_for_paging_goes_into_paging_and_context_setup_2687() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _pcf = crate::test_support::SMF_ENV_LOCK.lock().await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = ServeFixtureGuami::install();
    let mut server = capturing_ngap_server().await;
    reco_grid(&server, 2_687).await;
    let (old_id, new_id, tmsi) = (7_268_701u64, 7_268_702u64, 0x0268_7001u32);
    let mut stored = idle_ue_for_update(old_id, tmsi);
    let ue_keys = stored.amf_ue.clone();
    stored.cm_idle = false;
    stored.amf_ue.nr_tai = crate::context::Tai5gs {
        plmn_id: PlmnId::new("001", "01"),
        tac: RECO_TAC,
    };
    let (association_id, ran) = (stored.association_id, stored.ran_ue_ngap_id);
    server.ue_auth_state.insert(old_id, stored);

    let kept = |server: &NgapServer| {
        let ue = server.ue_auth_state.get(old_id).expect("the UE").amf_ue;
        ue.ue_radio_capability_for_paging.clone()
    };
    // The one of NR with 2046 octets: one octet more than what is kept.
    let mut long = vec![0x40, 0x87, 0xFE];
    long.resize(2_049, 0);
    for (capability, for_paging, then) in [
        (1, Some(&FOR_PAGING[..]), &FOR_PAGING[..]),
        // The same capability again: what was derived from it stays.
        (1, None, &FOR_PAGING[..]),
        // Another capability: the old one for paging was not derived from it.
        (2, None, &[][..]),
        (3, Some(&[0x40, 0x01, 0x0C][..]), &[0x40, 0x01, 0x0C][..]),
        (4, Some(&long[..]), &[][..]),
        (4, Some(&FOR_PAGING[..]), &FOR_PAGING[..]),
    ] {
        let pdu = info_indication(old_id, ran, capability, for_paging);
        let handled = server.handle_ue_radio_capability_info_indication(association_id, &pdu);
        handled.await.expect("handled");
        assert_eq!(kept(&server), then, "capability {capability}");
    }

    server.ue_auth_state.with_mut(old_id, |s| s.cm_idle = true);
    queue_paging(&server, old_id);
    let paging = crate::context::amf_self()
        .read()
        .unwrap()
        .paging_remove(old_id)
        .expect("queued");
    take_sent_ngap(&mut server);
    server.send_paging(&paging).await.expect("sent");
    let sent = take_sent_ngap(&mut server);
    assert_eq!(sent.len(), 3, "the gNBs of the TA");
    for (_, pdu) in &sent {
        nextgcore_ngap_gen::decode_with_unknown_ies(pdu).expect("decodes");
        let value = ngap_asn1::find_protocol_ie_value(pdu, g::ID_UE_RADIO_CAPABILITY_FOR_PAGING);
        assert_eq!(value.as_deref(), Some(&FOR_PAGING[..]));
    }

    server.forced_amf_ue_ngap_id = Some(new_id);
    let periodic = crate::gmm_build::registration_type::PERIODIC_UPDATING;
    let rr = guti_registration_request(periodic, tmsi);
    let nas = protected_initial_registration(&ue_keys, &rr, &rr, 5);
    let initial = service_request_initial_ue(nas);
    let handled = server.handle_initial_ue_message(ASSOC, &initial);
    handled.await.expect("handled");
    let sent = take_sent_ngap(&mut server);
    let ics = sent.iter().find_map(|(_, pdu)| decode_ics(pdu));
    let ics = ics.expect("an INITIAL CONTEXT SETUP REQUEST");
    assert_eq!(ics.amf_ue_ngap_id, new_id);
    assert_eq!(ics.for_paging.as_deref(), Some(&FOR_PAGING[..]));
    server.ue_auth_state.remove(new_id);
}

/// The IE has its place in the object set, and what does not fit is left out.
#[test]
fn the_capability_for_paging_is_added_at_its_place_2687() {
    let plmn = PlmnId::new("001", "01");
    let attempt = ngap_asn1::PagingAttempt::new(1, 2, false);
    let build = |attempt| {
        ngap_asn1::build_paging_with_attempt_asn1(1, 2, 3, &plmn, 4, attempt).expect("encodes")
    };
    let paging = build(Some(&attempt));
    let with = ngap_asn1::with_paging_capability(paging.clone(), &FOR_PAGING);
    let decoded = nextgcore_ngap_gen::decode_with_unknown_ies(&with);
    let (g::NGAP_PDU::InitiatingMessage(m), _) = decoded.expect("decodes") else {
        panic!("a PAGING");
    };
    let g::InitiatingMessageValue::Id_Paging(decoded) = m.value else {
        panic!("a PAGING");
    };
    let ids: Vec<u16> = decoded.protocol_i_es.0.iter().map(|ie| ie.id.0).collect();
    let expected = [
        g::ID_UE_PAGING_IDENTITY,
        g::ID_TAI_LIST_FOR_PAGING,
        g::ID_UE_RADIO_CAPABILITY_FOR_PAGING,
        g::ID_ASSISTANCE_DATA_FOR_PAGING,
    ];
    assert_eq!(ids, expected);
    let same = ngap_asn1::with_paging_capability(paging.clone(), &[]);
    assert_eq!(same, paging, "none to add");
    let same = ngap_asn1::with_paging_capability(paging.clone(), &[0; 0x4000]);
    assert_eq!(same, paging, "too long");
    let last = ngap_asn1::with_paging_capability(build(None), &FOR_PAGING);
    assert!(last.ends_with(&FOR_PAGING));
}

/// A registration with the NG-RAN-RCU bit deletes the stored radio capability before the INITIAL
/// CONTEXT SETUP REQUEST, so the gNB asks the UE. An ID that the UE gives with it is the new one.
// CONTEXT_GUARD serialises the tests of the global context, across the awaits on purpose.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_radio_capability_update_deletes_the_stored_capability_3466() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _pcf = crate::test_support::SMF_ENV_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = ServeFixtureGuami::install();
    let old_capability = [0x0A; 9];
    let (old, new) = (
        [0x01, 0x05, 0, 0, 0, 0, 0x10],
        [0x01, 0x05, 0, 0, 0, 0, 0x20],
    );
    let update_needed = [0x53, 0x01, 0x02];
    let no_update = [0x53, 0x01, 0x01];
    let mut new_id = vec![0x67, 0x07];
    new_id.extend(new);
    // What the request has, and then if the capability stays, and the ID.
    let cases = [
        (vec![], true, Some(old)),
        (no_update.to_vec(), true, Some(old)),
        (update_needed.to_vec(), false, None),
        ([&update_needed[..], &new_id[..]].concat(), false, Some(new)),
    ];
    for (n, (ies, stays, id)) in cases.into_iter().enumerate() {
        let mut server = capturing_ngap_server().await;
        let n = n as u64;
        let (old_id, ue, tmsi) = (7_346_600 + n, 7_346_610 + n, 0x0346_6000 + n as u32);
        let mut stored = idle_ue_for_update(old_id, tmsi);
        stored.amf_ue.ue_radio_capability = old_capability.to_vec();
        stored.amf_ue.ue_radio_capability_for_paging = FOR_PAGING.to_vec();
        stored.amf_ue.ue_radio_capability_id = Some(old.to_vec());
        stored.amf_ue.ue_radio_capability_id_known_to_ue = true;
        let ue_keys = stored.amf_ue.clone();
        server.ue_auth_state.insert(old_id, stored);
        server.forced_amf_ue_ngap_id = Some(ue);
        let mobility = crate::gmm_build::registration_type::MOBILITY_UPDATING;
        let cleartext = guti_registration_request(mobility, tmsi);
        let mut whole = cleartext.clone();
        whole.extend([0x10, 0x02, 0x00, 0x80]);
        whole.extend(ies);
        let nas = protected_initial_registration(&ue_keys, &cleartext, &whole, 5);
        let initial = service_request_initial_ue(nas);
        let handled = server.handle_initial_ue_message(ASSOC, &initial);
        handled.await.expect("handled");

        let sent = take_sent_ngap(&mut server);
        let mut requests = sent.iter().filter(|(_, pdu)| decode_ics(pdu).is_some());
        let (_, ics) = requests.next().expect("an INITIAL CONTEXT SETUP REQUEST");
        let ie = |id| ngap_asn1::find_protocol_ie_value(ics, id);
        let capability = ie(g::ID_UE_RADIO_CAPABILITY).is_some();
        // The gNB gets the ID instead of the capability, if there is one.
        assert!(!capability, "case {n}");
        let for_paging = ie(g::ID_UE_RADIO_CAPABILITY_FOR_PAGING).is_some();
        assert_eq!(for_paging, stays, "case {n}");
        let has_id = ie(g::ID_UE_RADIO_CAPABILITY_ID).is_some();
        assert_eq!(has_id, id.is_some(), "case {n}");
        let kept = server.ue_auth_state.get(ue).expect("the UE").amf_ue;
        let capability: &[u8] = if stays { &old_capability } else { &[] };
        assert_eq!(kept.ue_radio_capability, capability, "case {n}");
        assert_eq!(kept.ue_radio_capability_id, id.map(|id| id.to_vec()));
        assert_eq!(kept.ue_radio_capability_id_known_to_ue, id.is_some());
        assert!(!kept.ue_radio_capability_id_deletion_owed, "case {n}");
        server.ue_auth_state.remove(ue);
    }
}
