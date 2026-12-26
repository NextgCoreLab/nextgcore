//! #570 RACS tests. Expected octets are derived by hand from TS 24.501 §9.11.3.68,
//! TS 29.571 and X.691 APER, not captured from the encoder.

use super::*;

/// The RACS cache is process-global: tests that touch it hold its lock. The
/// cache is reset when it is taken and again when it is let go (#748), so a
/// test that retires IDs (a Version ID change) leaves nothing for a test that
/// does not take the lock.
pub(crate) fn guard() -> RacsGuard {
    let g = RACS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_for_tests();
    RacsGuard(g)
}

/// See [`guard`].
pub(crate) struct RacsGuard(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

impl Drop for RacsGuard {
    fn drop(&mut self) {
        reset_for_tests();
    }
}

/// PLMN-assigned, Version ID 05, RCI 1: digits `1 05 00000000001` (14), packed low
/// nibble first (§9.11.3.68): 01 05 00 00 00 00 10.
const ID: [u8; 7] = [0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x10];

#[test]
fn nucmf_form_is_base64_of_the_whole_ie() {
    // 67 07 01 05 00 00 00 00 10, base64 (TS 29.571 `Bytes`).
    assert_eq!(to_nucmf(&ID).as_deref(), Some("ZwcBBQAAAAAQ"));
    assert_eq!(from_nucmf("ZwcBBQAAAAAQ").as_deref(), Some(&ID[..]));
    // A wrong IEI, or a length octet that disagrees with the value, is refused.
    let wrong_iei = base64::engine::general_purpose::STANDARD.encode([0x66, 1, 0x01]);
    assert_eq!(from_nucmf(&wrong_iei), None);
    let wrong_len = base64::engine::general_purpose::STANDARD.encode([0x67, 2, 0x01]);
    assert_eq!(from_nucmf(&wrong_len), None);
    assert_eq!(to_nucmf(&[]), None);
}

#[test]
fn id_type_and_version_come_from_the_digits() {
    assert!(is_plmn_assigned(&ID));
    assert_eq!(version_id(&ID), Some(0x05));
    // Manufacturer-assigned (Type Field 0): no Version ID.
    let man = [0x00, 0x00, 0x70, 0xDE, 0x09, 0x00, 0x00, 0x00, 0xA0, 0xCB];
    assert!(!is_plmn_assigned(&man));
    assert_eq!(version_id(&man), None);
}

#[test]
fn tac_is_the_first_eight_pei_digits() {
    assert_eq!(
        tac_from_pei("imeisv-3512345678901234").as_deref(),
        Some("35123456")
    );
    assert_eq!(
        tac_from_pei("imei-351234567890123").as_deref(),
        Some("35123456")
    );
    assert_eq!(tac_from_pei("mac-00-11"), None);
    assert_eq!(tac_from_pei("imei-1234"), None);
}

#[test]
fn the_racs_bit_is_octet_4_bit_8() {
    // nextgsim's 5GMM capability `10 02 00 80`: contents 00 80.
    assert!(gmm_capability_supports_racs(&[0x00, 0x80]));
    assert!(!gmm_capability_supports_racs(&[0x80, 0x00]));
    assert!(!gmm_capability_supports_racs(&[0x01]));
}

#[test]
fn mapping_response_octets() {
    // SuccessfulOutcome (CHOICE index 1 of 3, extensible): 0x20; procedureCode 60:
    // 0x3C; criticality reject: 0x00; open type length 22 (0x16).
    // Value: ext bit 0 + padding 00, IE count 00 02;
    //   IE 264: 01 08, reject 00, open length 08, OCTET STRING length 07 + ID;
    //   IE 117: 00 75, ignore 40, open length 03, OCTET STRING length 02 AA BB.
    let expected = [
        0x20, 0x3C, 0x00, 0x16, 0x00, 0x00, 0x02, 0x01, 0x08, 0x00, 0x08, 0x07, 0x01, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x10, 0x00, 0x75, 0x40, 0x03, 0x02, 0xAA, 0xBB,
    ];
    assert_eq!(
        build_mapping_response(&ID, &[0xAA, 0xBB]).as_deref(),
        Some(&expected[..])
    );
}

#[test]
fn mapping_request_octets_decode_to_the_id() {
    // InitiatingMessage index 0: 0x00; procedureCode 60; criticality reject; open
    // length 15; value: ext 0 + count 1; IE 264 reject, length 08, 07 + ID.
    let request = [
        0x00, 0x3C, 0x00, 0x0F, 0x00, 0x00, 0x01, 0x01, 0x08, 0x00, 0x08, 0x07, 0x01, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x10,
    ];
    assert_eq!(decode_mapping_request(&request).as_deref(), Some(&ID[..]));
    // A response is not a request.
    let response = build_mapping_response(&ID, &[0xAA]).unwrap();
    assert_eq!(decode_mapping_request(&response), None);
}

#[test]
fn info_indication_carries_ids_and_capability() {
    use ngap_gen::UERadioCapabilityInfoIndicationProtocolIEs_Entry as Entry;
    use ngap_gen::UERadioCapabilityInfoIndicationProtocolIEs_EntryValue as Ie;
    let reject = || ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let entry = |id: u16, value: Ie| Entry {
        id: ngap_gen::ProtocolIE_ID(id),
        criticality: reject(),
        value,
    };
    let ies = |with_cap: bool| {
        let mut v = vec![
            entry(10, Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7))),
            entry(85, Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(3))),
        ];
        if with_cap {
            v.push(entry(
                117,
                Ie::Id_UERadioCapability(ngap_gen::UERadioCapability(vec![0xCA, 0xFE])),
            ));
        }
        v
    };
    let pdu = |with_cap| {
        nextgcore_ngap_gen::encode(&ngap_gen::NGAP_PDU::InitiatingMessage(
            ngap_gen::InitiatingMessage {
                procedure_code: ngap_gen::ProcedureCode(
                    ngap_gen::ID_UE_RADIO_CAPABILITY_INFO_INDICATION,
                ),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                value: ngap_gen::InitiatingMessageValue::Id_UERadioCapabilityInfoIndication(
                    ngap_gen::UERadioCapabilityInfoIndication {
                        protocol_i_es: ngap_gen::UERadioCapabilityInfoIndicationProtocolIEs(ies(
                            with_cap,
                        )),
                    },
                ),
            },
        ))
        .unwrap()
    };
    assert_eq!(
        decode_info_indication(&pdu(true)),
        Some(InfoIndication {
            amf_ue_ngap_id: 7,
            ran_ue_ngap_id: 3,
            capability: vec![0xCA, 0xFE],
            for_paging: None,
        })
    );
    // The capability is mandatory (§9.2.13.1).
    assert_eq!(decode_info_indication(&pdu(false)), None);
}

fn ics(nas: bool) -> Vec<u8> {
    let mut ctx = crate::context::AmfContext::new();
    ctx.served_guami.push(crate::context::Guami {
        plmn_id: crate::context::PlmnId::new("999", "70"),
        amf_id: crate::context::AmfId {
            region: 2,
            set: 1,
            pointer: 0,
        },
    });
    crate::ngap_asn1::build_initial_context_setup_request_asn1(
        &ctx,
        1,
        2,
        &[crate::context::SNssai { sst: 1, sd: None }],
        &crate::context::UeSecurityCapability::default(),
        &[0u8; 32],
        nas.then_some(&[0x7E, 0x00][..]),
        None,
    )
    .unwrap()
}

fn ics_ids(pdu: &[u8]) -> Vec<u16> {
    match nextgcore_ngap_gen::decode(pdu).unwrap() {
        ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
            value: ngap_gen::InitiatingMessageValue::Id_InitialContextSetup(r),
            ..
        }) => r.protocol_i_es.0.iter().map(|e| e.id.0).collect(),
        other => panic!("not an ICS: {other:?}"),
    }
}

#[test]
fn ics_gets_the_id_last_and_no_capability() {
    let _g = guard();
    let out = add_capability_ies(ics(true), Some(&ID), Some(&[0xAA]));
    let ids = ics_ids(&out);
    assert_eq!(ids.last(), Some(&ngap_gen::ID_UE_RADIO_CAPABILITY_ID));
    // With an ID the NG-RAN maps it; the capability is not sent too.
    assert!(!ids.contains(&ngap_gen::ID_UE_RADIO_CAPABILITY));
    // Criticality reject (ICS IE set, TS 38.413 §9.2.2.1).
    let ngap_gen::NGAP_PDU::InitiatingMessage(m) = nextgcore_ngap_gen::decode(&out).unwrap() else {
        unreachable!()
    };
    let ngap_gen::InitiatingMessageValue::Id_InitialContextSetup(r) = m.value else {
        unreachable!()
    };
    let last = r.protocol_i_es.0.last().unwrap();
    assert_eq!(last.criticality.0, ngap_gen::Criticality::REJECT);
}

#[test]
fn ics_without_an_id_carries_the_capability_before_the_nas_pdu() {
    let _g = guard();
    let out = add_capability_ies(ics(true), None, Some(&[0xAA, 0xBB]));
    let ids = ics_ids(&out);
    let cap = ids
        .iter()
        .position(|i| *i == ngap_gen::ID_UE_RADIO_CAPABILITY)
        .unwrap();
    let nas = ids.iter().position(|i| *i == ngap_gen::ID_NAS_PDU).unwrap();
    assert!(cap < nas, "117 precedes NAS-PDU in the object set: {ids:?}");
    assert!(!ids.contains(&ngap_gen::ID_UE_RADIO_CAPABILITY_ID));
}

#[test]
fn nothing_to_add_leaves_the_bytes_untouched() {
    let _g = guard();
    let plain = ics(false);
    assert_eq!(add_capability_ies(plain.clone(), None, None), plain);
    assert_eq!(add_capability_ies(plain.clone(), None, Some(&[])), plain);
    // A retired ID is not put in NGAP.
    apply_notification(&serde_json::json!({
        "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
        "manAssOpRequestlist": { "plmnAssiUeRadioCapId": [to_nucmf(&ID).unwrap()] },
    }));
    assert_eq!(add_capability_ies(plain.clone(), Some(&ID), None), plain);
}

#[test]
fn handover_request_and_path_switch_ack_get_the_id() {
    let _g = guard();
    let ho = nextgcore_ngap_gen::encode(&ngap_gen::NGAP_PDU::InitiatingMessage(
        ngap_gen::InitiatingMessage {
            procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_HANDOVER_RESOURCE_ALLOCATION),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
            value: ngap_gen::InitiatingMessageValue::Id_HandoverResourceAllocation(
                ngap_gen::HandoverRequest {
                    protocol_i_es: ngap_gen::HandoverRequestProtocolIEs(vec![
                        ngap_gen::HandoverRequestProtocolIEs_Entry {
                            id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
                            criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
                            value:
                                ngap_gen::HandoverRequestProtocolIEs_EntryValue::Id_AMF_UE_NGAP_ID(
                                    ngap_gen::AMF_UE_NGAP_ID(1),
                                ),
                        },
                    ]),
                },
            ),
        },
    ))
    .unwrap();
    let out = add_capability_ies(ho, Some(&ID), Some(&[0xAA]));
    let ngap_gen::NGAP_PDU::InitiatingMessage(m) = nextgcore_ngap_gen::decode(&out).unwrap() else {
        unreachable!()
    };
    let ngap_gen::InitiatingMessageValue::Id_HandoverResourceAllocation(r) = m.value else {
        unreachable!()
    };
    let ids: Vec<u16> = r.protocol_i_es.0.iter().map(|e| e.id.0).collect();
    assert_eq!(
        ids,
        vec![
            ngap_gen::ID_AMF_UE_NGAP_ID,
            ngap_gen::ID_UE_RADIO_CAPABILITY_ID
        ]
    );

    let psa = nextgcore_ngap_gen::encode(&ngap_gen::NGAP_PDU::SuccessfulOutcome(
        ngap_gen::SuccessfulOutcome {
            procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PATH_SWITCH_REQUEST),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
            value: ngap_gen::SuccessfulOutcomeValue::Id_PathSwitchRequest(
                ngap_gen::PathSwitchRequestAcknowledge {
                    protocol_i_es: ngap_gen::PathSwitchRequestAcknowledgeProtocolIEs(vec![
                        ngap_gen::PathSwitchRequestAcknowledgeProtocolIEs_Entry {
                            id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
                            criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                            value: ngap_gen::PathSwitchRequestAcknowledgeProtocolIEs_EntryValue::Id_AMF_UE_NGAP_ID(
                                ngap_gen::AMF_UE_NGAP_ID(1),
                            ),
                        },
                    ]),
                },
            ),
        },
    ))
    .unwrap();
    let out = add_capability_ies(psa, Some(&ID), None);
    let ngap_gen::NGAP_PDU::SuccessfulOutcome(m) = nextgcore_ngap_gen::decode(&out).unwrap() else {
        unreachable!()
    };
    let ngap_gen::SuccessfulOutcomeValue::Id_PathSwitchRequest(r) = m.value else {
        unreachable!()
    };
    let ids: Vec<u16> = r.protocol_i_es.0.iter().map(|e| e.id.0).collect();
    assert_eq!(
        ids,
        vec![
            ngap_gen::ID_AMF_UE_NGAP_ID,
            ngap_gen::ID_UE_RADIO_CAPABILITY_ID
        ]
    );
}

fn racs_ue() -> crate::context::AmfUe {
    let mut ue = crate::context::AmfUe::default();
    ue.racs_supported = true;
    ue
}

#[test]
fn nas_sends_an_assigned_id_once_and_only_to_a_racs_ue() {
    let _g = guard();
    let mut ue = racs_ue();
    ue.ue_radio_capability_id = Some(ID.to_vec());
    // §9.11.3.68: IEI 67, length 07, value.
    assert_eq!(
        nas_ies_for(&mut ue, NasMessage::RegistrationAccept),
        vec![0x67, 0x07, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x10]
    );
    // #889: sent, but delivered only on the COMPLETE of the armed message.
    assert!(!ue.ue_radio_capability_id_known_to_ue);
    arm_in_flight(&mut ue);
    commit_in_flight(&mut ue);
    assert!(ue.ue_radio_capability_id_known_to_ue);
    assert!(
        nas_ies_for(&mut ue, NasMessage::RegistrationAccept).is_empty(),
        "sent once it is acknowledged"
    );

    let mut no_racs = crate::context::AmfUe::default();
    no_racs.ue_radio_capability_id = Some(ID.to_vec());
    assert!(
        nas_ies_for(&mut no_racs, NasMessage::RegistrationAccept).is_empty(),
        "§5.5.1.2.4: RACS bit required"
    );
}

#[test]
fn a_deleted_id_becomes_the_deletion_indication() {
    let _g = guard();
    let mut ue = racs_ue();
    ue.ue_radio_capability_id = Some(ID.to_vec());
    ue.ue_radio_capability_id_known_to_ue = true;
    let retired = apply_notification(&serde_json::json!({
        "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
        "dicEntryId": 1,
        "manAssOpRequestlist": { "plmnAssiUeRadioCapId": [to_nucmf(&ID).unwrap()] },
    }));
    assert_eq!(retired, vec![ID.to_vec()]);
    // §9.11.3.69: half-octet IEI E in REGISTRATION ACCEPT (table 8.2.7.1.1),
    // "deletion requested" 1.
    assert_eq!(
        nas_ies_for(&mut ue, NasMessage::RegistrationAccept),
        vec![0xE1]
    );
    assert_eq!(ue.ue_radio_capability_id, None);
    // #889: owed until acknowledged, so a message that was not answered does
    // not lose it.
    assert_eq!(
        nas_ies_for(&mut ue, NasMessage::RegistrationAccept),
        vec![0xE1]
    );
    arm_in_flight(&mut ue);
    commit_in_flight(&mut ue);
    assert!(nas_ies_for(&mut ue, NasMessage::RegistrationAccept).is_empty());

    // In a CONFIGURATION UPDATE COMMAND the same IE has IEI A (table 8.2.19.1.1).
    let mut ue = racs_ue();
    ue.ue_radio_capability_id = Some(ID.to_vec());
    assert_eq!(
        nas_ies_for(&mut ue, NasMessage::ConfigurationUpdateCommand),
        vec![0xA1]
    );
}

#[test]
fn a_new_version_id_retires_the_old_ones_and_purges_the_cache() {
    let _g = guard();
    cache_put(&ID, &[0xAA]);
    let newer = [0x01, 0x06, 0x00, 0x00, 0x00, 0x00, 0x10];
    cache_put(&newer, &[0xBB]);
    let purged = apply_notification(&serde_json::json!({
        "eventType": "NEW_VERSION_ID_OF_PLMN_ASSIGNED_IDs",
        "versionId": 6,
    }));
    assert_eq!(purged, vec![ID.to_vec()]);
    assert_eq!(cache_get(&ID), None);
    assert_eq!(cache_get(&newer), Some(vec![0xBB]));
    assert!(is_retired(&ID));
    assert!(!is_retired(&newer));
}

/// A distinct PLMN-assigned ID under Version ID `version` for each `n`.
fn nth_id(version: u8, n: u32) -> Vec<u8> {
    let mut id = vec![0x01, version, 0x00];
    id.extend_from_slice(&n.to_be_bytes());
    id
}

/// #747: the retired-ID set is bounded however many unknown IDs are presented,
/// and evicts the oldest first.
#[test]
fn the_retired_set_is_bounded_and_evicts_the_oldest() {
    let _g = guard();
    let over = DELETED_CAPACITY_FOR_TESTS + 100;
    for n in 0..over as u32 {
        with_cache(|c| c.retire(&nth_id(0x05, n)));
    }
    assert_eq!(deleted_len(), DELETED_CAPACITY_FOR_TESTS);
    assert!(!is_known_deleted(&nth_id(0x05, 0)), "the oldest is evicted");
    assert!(!is_known_deleted(&nth_id(0x05, 99)));
    assert!(is_known_deleted(&nth_id(0x05, 100)));
    assert!(is_known_deleted(&nth_id(0x05, over as u32 - 1)));
    // Retiring an ID already held moves nothing.
    with_cache(|c| c.retire(&nth_id(0x05, over as u32 - 1)));
    assert!(is_known_deleted(&nth_id(0x05, 100)));
    // A notification's deletions go through the same bound.
    let ids: Vec<String> = (0..10u32)
        .map(|n| to_nucmf(&nth_id(0x07, n)).unwrap())
        .collect();
    apply_notification(&serde_json::json!({
        "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
        "manAssOpRequestlist": { "plmnAssiUeRadioCapId": ids },
    }));
    assert_eq!(deleted_len(), DELETED_CAPACITY_FOR_TESTS);
    assert!(is_known_deleted(&nth_id(0x07, 9)));
}

/// #747: a new Version ID drops the retired entries under older ones, which
/// `is_retired` now covers by the Version ID alone.
#[test]
fn a_new_version_id_drops_the_retired_entries_it_covers() {
    let _g = guard();
    with_cache(|c| {
        c.retire(&nth_id(0x05, 1));
        c.retire(&nth_id(0x06, 2));
        // Manufacturer-assigned: no Version ID, so kept.
        c.retire(&[0x00, 0x00, 0x70, 0xDE, 0x09, 0x00, 0x00, 0x00, 0xA0, 0xCB]);
    });
    apply_notification(&serde_json::json!({
        "eventType": "NEW_VERSION_ID_OF_PLMN_ASSIGNED_IDs",
        "versionId": 6,
    }));
    assert_eq!(deleted_len(), 2);
    assert!(!is_known_deleted(&nth_id(0x05, 1)));
    assert!(
        is_retired(&nth_id(0x05, 1)),
        "still retired, by its Version ID"
    );
    assert!(is_known_deleted(&nth_id(0x06, 2)));
    // The FIFO order follows the set, so a later eviction cannot resurrect a
    // dropped entry or skip a live one.
    assert_eq!(with_cache(|c| c.deleted_order.len()), 2);
}

/// #925 review MINOR 1: the two sources of a negative are bounded separately, so
/// a flood of 404s on random IDs cannot evict the UCMF's genuine deletions — and
/// those are what make a UE holding a deleted ID get the deletion indication.
#[test]
fn a_flood_of_404s_cannot_evict_a_notified_deletion() {
    let _g = guard();
    reset_for_tests();
    let notified = nth_id(0x05, 1);
    apply_notification(&serde_json::json!({
        "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
        "manAssOpRequestlist": { "plmnAssiUeRadioCapId": [to_nucmf(&notified).unwrap()] },
    }));
    assert!(is_retired(&notified));

    // Far more manufacturer-assigned 404s than either bound.
    for n in 0..(UNRESOLVED_CAPACITY_FOR_TESTS + 500) as u32 {
        let mut id = nth_id(0x05, n);
        id[0] = 0x00; // Type Field 0: manufacturer-assigned (TS 23.003 §29.2)
        note_unresolved_for_tests(&id);
    }

    assert_eq!(unresolved_len(), UNRESOLVED_CAPACITY_FOR_TESTS);
    assert!(
        is_retired(&notified),
        "the notified deletion survives the flood"
    );
    assert_eq!(deleted_len(), 1, "and the retired set holds only it");
}

/// A manufacturer-assigned ID's 404 is a negative CACHE, not a retirement: the UE
/// is not told to delete an ID the UCMF may yet be provisioned with
/// (TS 29.675, TS 23.501 §5.4.4.1a NOTE 3).
#[test]
fn a_manufacturer_ids_404_retires_nothing() {
    let _g = guard();
    reset_for_tests();
    let mut man = nth_id(0x05, 7);
    man[0] = 0x00; // Type Field 0: manufacturer-assigned
    note_unresolved_for_tests(&man);

    assert!(
        is_known_deleted(&man),
        "it is not asked about again for now"
    );
    assert!(!is_retired(&man), "but nothing is told to delete it");
    assert_eq!(deleted_len(), 0);

    expire_unresolved_for_tests();
    assert!(!is_known_deleted(&man), "and the negative expires");
}

/// A cached mapping clears a stale negative (a Resolve that later succeeds).
#[test]
fn caching_a_mapping_clears_its_negative() {
    let _g = guard();
    reset_for_tests();
    let mut man = nth_id(0x05, 8);
    man[0] = 0x00;
    note_unresolved_for_tests(&man);
    assert!(is_known_deleted(&man));

    cache_put(&man, &[0x01, 0x02]);

    assert!(!is_known_deleted(&man));
    assert_eq!(unresolved_len(), 0);
}

/// #925 re-review MINOR B: a creation notice that names no ID says only that
/// the dictionary changed, so every negative may now be wrong and all of them
/// go. A mixed list takes the same cautious reading. Authoritative deletions
/// are never cleared this way.
#[test]
fn a_creation_notice_that_names_no_id_clears_every_negative() {
    let _g = guard();
    reset_for_tests();
    let mut man = nth_id(0x05, 11);
    man[0] = 0x00;
    let mut other = nth_id(0x05, 12);
    other[0] = 0x00;
    let deleted_by_the_ucmf = nth_id(0x05, 13);
    note_unresolved_for_tests(&man);
    note_unresolved_for_tests(&other);
    apply_notification(&serde_json::json!({
        "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
        "manAssOpRequestlist": {
            "plmnAssiUeRadioCapId": [to_nucmf(&deleted_by_the_ucmf).unwrap()],
        },
    }));

    // No `newDicEntries` at all.
    apply_notification(&serde_json::json!({ "eventType": "CREATION_OF_DICTIONARY_ENTRY" }));

    assert_eq!(unresolved_len(), 0, "every negative is cleared");
    assert!(
        is_retired(&deleted_by_the_ucmf),
        "the UCMF's own deletion is NOT cleared by a creation notice"
    );

    // An entry that names only a typeAllocationCode has the same effect, even
    // beside one that does name an ID.
    note_unresolved_for_tests(&man);
    note_unresolved_for_tests(&other);
    apply_notification(&serde_json::json!({
        "eventType": "CREATION_OF_DICTIONARY_ENTRY",
        "newDicEntries": [
            { "manAssiUeRadioCapId": to_nucmf(&man).unwrap() },
            { "typeAllocationCode": "12345678" },
        ],
    }));
    assert_eq!(unresolved_len(), 0, "a mixed list clears all");
    assert!(is_retired(&deleted_by_the_ucmf));

    // A list where EVERY entry names an ID clears only those.
    note_unresolved_for_tests(&man);
    note_unresolved_for_tests(&other);
    apply_notification(&serde_json::json!({
        "eventType": "CREATION_OF_DICTIONARY_ENTRY",
        "newDicEntries": [{ "manAssiUeRadioCapId": to_nucmf(&man).unwrap() }],
    }));
    assert!(!is_known_deleted(&man), "the named ID is cleared");
    assert!(is_known_deleted(&other), "and only it");
}

/// #748: a deletion keyed on TACs (TS 29.673 `ManAssOpRequestlist.typeAllocationCode`)
/// retires every PLMN-assigned ID cached under them, and only those, and asks
/// the NGAP task to look at the UEs. The TACs stay in the list (#3344).
#[test]
fn a_deletion_by_tac_retires_the_ids_under_it() {
    let _g = guard();
    let other = [0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x20];
    // Manufacturer-assigned (Type Field digit 0) under the deleted TAC: a
    // PLMN-assigned-ID deletion does not touch it (#1046 review m4).
    let manufacturer = [0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x40];
    cache_put_with_tac(&ID, &[0xAA], "35693803");
    cache_put_with_tac(&other, &[0xBB], "86000000");
    cache_put_with_tac(&manufacturer, &[0xCC], "35693803");
    assert!(!take_reassignment(), "nothing retired yet");
    let retired = apply_notification(&serde_json::json!({
        "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
        "dicEntryId": 1,
        "manAssOpRequestlist": { "typeAllocationCode": ["35693803"] },
    }));
    assert_eq!(retired, vec![ID.to_vec()]);
    assert!(is_retired(&ID));
    assert_eq!(cache_get(&ID), None);
    assert!(!is_retired(&other));
    assert_eq!(cache_get(&other), Some(vec![0xBB]));
    assert!(!is_retired(&manufacturer));
    assert_eq!(cache_get(&manufacturer), Some(vec![0xCC]));
    assert!(take_reassignment());
    assert!(!take_reassignment(), "taken once");
    assert!(uses_manufacturer_ids("35693803"));
    assert!(!uses_manufacturer_ids("86000000"));
}

/// #748: an ID deletion and a Version ID change both ask for a re-assignment.
#[test]
fn a_retiring_notification_asks_for_a_reassignment() {
    let _g = guard();
    apply_notification(&serde_json::json!({
        "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
        "dicEntryId": 1,
        "manAssOpRequestlist": { "plmnAssiUeRadioCapId": [to_nucmf(&ID).unwrap()] },
    }));
    assert!(take_reassignment());
    apply_notification(&serde_json::json!({
        "eventType": "NEW_VERSION_ID_OF_PLMN_ASSIGNED_IDs",
        "versionId": 6,
    }));
    assert!(take_reassignment());
}

/// #3344: a UE that registers with a PLMN-assigned ID of a listed type is
/// requested to delete it, once. The ID stays valid for a UE of another type, and
/// a manufacturer-assigned one stays with the UE.
#[test]
fn a_listed_type_is_requested_to_delete_its_plmn_assigned_id_3344() {
    let _g = guard();
    let notice = |tacs: serde_json::Value| {
        apply_notification(&serde_json::json!({
            "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
            "dicEntryId": 1,
            "manAssOpRequestlist": { "typeAllocationCode": tacs },
        }))
    };
    // Nothing usable in the list: no type is switched.
    notice(serde_json::json!([]));
    notice(serde_json::json!("35693803"));
    notice(serde_json::json!([35693803]));
    assert!(!uses_manufacturer_ids("35693803"));
    // Named twice, and again in a second notice.
    notice(serde_json::json!(["35693803", "35693803"]));
    notice(serde_json::json!(["35693803"]));

    let holding = |pei: Option<&str>, id: &[u8]| {
        let mut ue = racs_ue();
        ue.pei = pei.map(str::to_string);
        ue.ue_radio_capability_id = Some(id.to_vec());
        ue.ue_radio_capability_id_known_to_ue = true;
        ue
    };
    let mut ue = holding(Some("imeisv-3569380356438091"), &ID);
    assert!(is_withdrawn(&ue));
    assert_eq!(
        nas_ies_for(&mut ue, NasMessage::RegistrationAccept),
        vec![0xE1]
    );
    assert_eq!(ue.ue_radio_capability_id, None);
    arm_in_flight(&mut ue);
    commit_in_flight(&mut ue);
    assert!(nas_ies_for(&mut ue, NasMessage::RegistrationAccept).is_empty());

    let manufacturer = [0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x40];
    for mut other in [
        holding(Some("imeisv-8600000056438091"), &ID),
        holding(None, &ID),
        holding(Some("imeisv-3569380356438091"), &manufacturer),
    ] {
        assert!(!is_withdrawn(&other));
        assert!(nas_ies_for(&mut other, NasMessage::RegistrationAccept).is_empty());
        assert!(other.ue_radio_capability_id.is_some());
    }
}

/// #3344: the type leaves the list when the UCMF assigns an ID to it again. An
/// entry with a manufacturer-assigned ID, or of another type, leaves it there.
#[test]
fn a_type_leaves_the_list_when_the_ucmf_assigns_to_it_again_3344() {
    let _g = guard();
    let created = |entry: serde_json::Value| {
        apply_notification(&serde_json::json!({
            "eventType": "CREATION_OF_DICTIONARY_ENTRY",
            "dicEntryId": 2,
            "newDicEntries": [entry],
        }))
    };
    apply_notification(&serde_json::json!({
        "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
        "dicEntryId": 1,
        "manAssOpRequestlist": { "typeAllocationCode": ["35693803"] },
    }));
    let id = to_nucmf(&ID).unwrap();
    created(serde_json::json!({ "typeAllocationCode": "35693803", "manAssiUeRadioCapId": id }));
    created(serde_json::json!({ "typeAllocationCode": "86000000", "plmnAssiUeRadioCapId": id }));
    created(serde_json::json!({ "plmnAssiUeRadioCapId": id }));
    assert!(uses_manufacturer_ids("35693803"));
    created(serde_json::json!({ "typeAllocationCode": "35693803", "plmnAssiUeRadioCapId": id }));
    assert!(!uses_manufacturer_ids("35693803"));
}

/// #3466: only the REGISTRATION ACCEPT carries the update out, and once.
#[test]
fn a_capability_update_waits_for_the_registration_accept_3466() {
    let mut ue = crate::context::AmfUe::default();
    ue.ue_radio_capability = vec![1];
    ue.ue_radio_capability_for_paging = vec![2];
    ue.radio_capability_update = RadioCapabilityUpdate::NeededWithoutId;
    nas_ies_for(&mut ue, NasMessage::ConfigurationUpdateCommand);
    assert_eq!(ue.ue_radio_capability, [1]);
    nas_ies_for(&mut ue, NasMessage::RegistrationAccept);
    assert!(ue.ue_radio_capability.is_empty() && ue.ue_radio_capability_for_paging.is_empty());
    ue.ue_radio_capability = vec![3];
    nas_ies_for(&mut ue, NasMessage::RegistrationAccept);
    assert_eq!(
        ue.ue_radio_capability,
        [3],
        "the one that the gNB sent since"
    );
}
