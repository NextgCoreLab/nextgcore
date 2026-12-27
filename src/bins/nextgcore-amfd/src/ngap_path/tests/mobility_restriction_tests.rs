//! The Mobility Restriction List that the NG-RAN node of a UE gets (#2683), read from the
//! messages to it.

use super::am_policy_tests::{locks, notify, pcf, process, registered_ue, RESOURCE};
use super::authenticated_supi_tests::{protected, registered, At};
use super::connection_end_tests::{rig, ASSOC as RIG_ASSOC};
use super::handler_tests::ASSOC;
use super::integrity_failure_tests::service_request_for;
use super::slice_selection_tests::{messages_to_a_ue, update, update_request, Before};
use super::*;
use crate::gmm_build::registration_type::{EMERGENCY, INITIAL, MOBILITY_UPDATING};
use crate::mobility_restriction_list::MobilityRestrictionList;
use nextgcore_ngap_gen::generated as g;
use serde_json::{json, Value};

/// A Mobility Restriction List as the NG-RAN node reads it.
#[derive(Debug, Default, Clone, PartialEq)]
pub(in crate::ngap_path) struct List {
    pub(in crate::ngap_path) serving: Vec<u8>,
    pub(in crate::ngap_path) nid: Option<Vec<u8>>,
    pub(in crate::ngap_path) rats: Option<u8>,
    /// As primary and as secondary RAT.
    pub(in crate::ngap_path) rats_by_role: Option<(u8, u8)>,
    pub(in crate::ngap_path) forbidden: Vec<u32>,
    pub(in crate::ngap_path) allowed: Option<Vec<u32>>,
    pub(in crate::ngap_path) not_allowed: Option<Vec<u32>>,
    pub(in crate::ngap_path) no_epc: bool,
    /// The restrictions of RATs and of the EPC are the same in each of them.
    pub(in crate::ngap_path) equivalent: Vec<Vec<u8>>,
}

pub(super) const PLMN_001_01: [u8; 3] = [0x00, 0xF1, 0x10];
const PLMN_310_410: [u8; 3] = [0x13, 0x00, 0x14];

/// The list with the serving PLMN alone.
pub(in crate::ngap_path) fn only(serving: [u8; 3]) -> List {
    List {
        serving: serving.to_vec(),
        ..List::default()
    }
}

impl List {
    /// The tracking areas are of the serving PLMN. The restrictions of RATs and of the EPC are
    /// for it and for each equivalent PLMN.
    fn read(list: g::MobilityRestrictionList) -> Self {
        let mut read = Self {
            serving: list.serving_plmn.0,
            ..Self::default()
        };
        let equivalent = list.equivalent_plm_ns.map(|e| e.0).unwrap_or_default();
        read.equivalent = equivalent.into_iter().map(|plmn| plmn.0).collect();
        let mut plmns_with_rats = Vec::new();
        let mut no_epc_in = None;
        let tacs = |tacs: Vec<g::TAC>| -> Vec<u32> {
            let number = |tac: g::TAC| tac.0.iter().fold(0, |n, o| (n << 8) | u32::from(*o));
            tacs.into_iter().map(number).collect()
        };
        for item in list.rat_restrictions.map(|r| r.0).unwrap_or_default() {
            plmns_with_rats.push(item.plmn_identity.0);
            let before = (read.rats, read.rats_by_role);
            read.rats = Some(item.rat_restriction_information.0.into_vec()[0]);
            for entry in item.ie_extensions.map(|e| e.0).unwrap_or_default() {
                assert_eq!((entry.id.0, entry.criticality.0), (180, 1));
                use g::RATRestrictions_ItemIE_Extensions_EntryExtensionValue as Value;
                let Value::Id_ExtendedRATRestrictionInformation(info) = entry.extension_value;
                read.rats_by_role = Some((
                    info.primary_rat_restriction.0.into_vec()[0],
                    info.secondary_rat_restriction.0.into_vec()[0],
                ));
            }
            if plmns_with_rats.len() > 1 {
                assert_eq!(before, (read.rats, read.rats_by_role));
            }
        }
        if read.rats.is_some() {
            assert_eq!(plmns_with_rats[0], read.serving);
            assert_eq!(plmns_with_rats[1..], read.equivalent);
        }
        let forbidden = list.forbidden_area_information.map(|f| f.0);
        for item in forbidden.unwrap_or_default() {
            assert_eq!(item.plmn_identity.0, read.serving);
            read.forbidden = tacs(item.forbidden_ta_cs.0);
        }
        let areas = list.service_area_information.map(|s| s.0);
        for item in areas.unwrap_or_default() {
            assert_eq!(item.plmn_identity.0, read.serving);
            read.allowed = item.allowed_ta_cs.map(|a| tacs(a.0));
            read.not_allowed = item.not_allowed_ta_cs.map(|n| tacs(n.0));
        }
        for entry in list.ie_extensions.map(|e| e.0).unwrap_or_default() {
            use g::MobilityRestrictionListIE_Extensions_EntryExtensionValue as Value;
            match entry.extension_value {
                Value::Id_CNTypeRestrictionsForServing(kind) => {
                    assert_eq!((entry.id.0, entry.criticality.0, kind.0), (161, 1, 0));
                    read.no_epc = true;
                }
                Value::Id_CNTypeRestrictionsForEquivalent(items) => {
                    assert_eq!((entry.id.0, entry.criticality.0), (160, 1));
                    assert!(items.0.iter().all(|item| item.cn_type.0 == 0));
                    let plmns = items.0.into_iter().map(|item| item.plmn_identity.0);
                    no_epc_in = Some(plmns.collect::<Vec<_>>());
                }
                Value::Id_NPN_MobilityInformation(
                    g::NPN_MobilityInformation::SNPN_MobilityInformation(snpn),
                ) => {
                    assert_eq!((entry.id.0, entry.criticality.0), (261, 0));
                    assert_eq!(snpn.serving_nid.0.len(), 44);
                    read.nid = Some(snpn.serving_nid.0.into_vec());
                }
                other => panic!("another extension: {other:?}"),
            }
        }
        let expected = read.no_epc && !read.equivalent.is_empty();
        assert_eq!(no_epc_in, expected.then(|| read.equivalent.clone()));
        read
    }
}

/// The procedure code of a message to the NG-RAN node and the list in it. Only the three
/// messages that can have one (TS 38.413 §9.2.2.1, §9.2.3.4, §9.2.5.2) are read.
pub(in crate::ngap_path) fn told(pdu: &[u8]) -> Option<(u8, Option<List>)> {
    let Ok(g::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(pdu) else {
        return None;
    };
    // The list has criticality ignore in each.
    macro_rules! list_of {
        ($message:expr, $value:path) => {
            $message.protocol_i_es.0.into_iter().find_map(|ie| {
                let is_ignored = ie.criticality.0 == g::Criticality::IGNORE;
                match ie.value {
                    $value(list) => {
                        assert!(is_ignored);
                        Some(List::read(list))
                    }
                    _ => None,
                }
            })
        };
    }
    use g::{
        DownlinkNASTransportProtocolIEs_EntryValue as Nas,
        HandoverRequestProtocolIEs_EntryValue as Handover,
        InitialContextSetupRequestProtocolIEs_EntryValue as Setup,
    };
    let list = match m.value {
        g::InitiatingMessageValue::Id_DownlinkNASTransport(m) => {
            list_of!(m, Nas::Id_MobilityRestrictionList)
        }
        g::InitiatingMessageValue::Id_InitialContextSetup(m) => {
            list_of!(m, Setup::Id_MobilityRestrictionList)
        }
        g::InitiatingMessageValue::Id_HandoverResourceAllocation(m) => {
            list_of!(m, Handover::Id_MobilityRestrictionList)
        }
        _ => return None,
    };
    Some((m.procedure_code.0, list))
}

pub(super) const DOWNLINK_NAS: u8 = 4;
const HANDOVER: u8 = 13;
const SETUP: u8 = 14;

pub(super) fn all_told(server: &mut NgapServer) -> Vec<(u8, Option<List>)> {
    let sent = take_sent_ngap(server);
    sent.iter().filter_map(|(_, pdu)| told(pdu)).collect()
}

pub(super) fn area(kind: &str, tacs: &[u32]) -> Value {
    let tacs: Vec<String> = tacs.iter().map(|tac| format!("{tac:06X}")).collect();
    json!({ "restrictionType": kind, "areas": [{ "tacs": tacs }] })
}

/// The PLMN with equivalent ones: no other test has a UE in it.
const SHARING: [u8; 3] = [0x22, 0xF8, 0x30];

fn sharing() -> PlmnId {
    PlmnId::new("228", "03")
}

/// The equivalent PLMNs of [`sharing`], until this is dropped.
struct Equivalent;

impl Equivalent {
    fn set(plmns: &[PlmnId]) -> Self {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        let of_ours = (sharing(), plmns.to_vec());
        ctx.equivalent_plmns = HashMap::from([of_ours]);
        Self
    }
}

impl Drop for Equivalent {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.equivalent_plmns.clear();
    }
}

/// The equivalent PLMNs that the REGISTRATION ACCEPT of `ue` tells it.
fn told_to_the_ue(ue: &AmfUe) -> Option<Vec<nextgcore_nas::common::types::PlmnId>> {
    use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
    let accept = crate::gmm_build::build_registration_accept(ue).expect("it encodes");
    match parse_5gmm_message(&mut accept.into()) {
        Ok(FiveGmmMessage::RegistrationAccept(accept)) => accept.equivalent_plmns,
        other => panic!("not a REGISTRATION ACCEPT: {other:?}"),
    }
}

/// The UE and the NG-RAN node are told the same equivalent PLMNs, with an MNC of 2 and of 3
/// digits. What the subscription restricts there is told to the node (#3522).
#[tokio::test]
async fn both_are_told_the_equivalent_plmns_3522() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let ours = sharing();
    let mut ue = subscribed(json!({}));
    ue.nr_tai.plmn_id = ours.clone();
    let none = only(SHARING);
    assert_eq!((told_to_the_ue(&ue), read_back(&ue, &ours)), (None, none));

    let plmns = [PlmnId::new("310", "410"), PlmnId::new("262", "02")];
    let _set = Equivalent::set(&plmns);
    let nas = [
        nextgcore_nas::common::types::PlmnId::new([3, 1, 0], [4, 1, 0], 3),
        nextgcore_nas::common::types::PlmnId::new([2, 6, 2], [0, 2, 0], 2),
    ];
    assert_eq!(told_to_the_ue(&ue), Some(nas.to_vec()));
    let list = List {
        equivalent: vec![PLMN_310_410.to_vec(), vec![0x62, 0xF2, 0x20]],
        ..only(SHARING)
    };
    assert_eq!(read_back(&ue, &ours), list);

    // Every kind of restriction. `read` checks which PLMNs they are for.
    ue.am_data = Some(json!({
        "forbiddenAreas": [{ "tacs": ["000009"] }],
        "serviceAreaRestriction": area("ALLOWED_AREAS", &[7]),
        "coreNetworkTypeRestrictions": ["EPC"],
        "primaryRatRestrictions": ["EUTRA"],
        "secondaryRatRestrictions": ["NR"],
    }));
    let restricted = List {
        forbidden: vec![9],
        allowed: Some(vec![7]),
        no_epc: true,
        rats: Some(0b1000_0000),
        rats_by_role: Some((0b1000_0000, 0b0100_0000)),
        ..list.clone()
    };
    assert_eq!(read_back(&ue, &ours), restricted);

    // For emergency services only the restrictions fall away.
    let emergency = MobilityRestrictionList::of(&ue, ours.clone(), true);
    assert!(emergency.is_needed());
    assert_eq!(List::read(emergency.to_ngap()), list);

    // Another serving PLMN has none, and neither has an SNPN (TS 24.501 §5.5.1.2.4).
    ue.am_data = None;
    let other = PlmnId::new("310", "410");
    assert_eq!(read_back(&ue, &other), only(PLMN_310_410));
    ue.nr_tai.plmn_id = other;
    assert_eq!(told_to_the_ue(&ue), None);
    ue.nr_tai.plmn_id = ours.clone();
    ue.snpn_nid = Some("7AB01234567".to_string());
    assert_eq!(told_to_the_ue(&ue), None);
    assert!(read_back(&ue, &ours).equivalent.is_empty());
}

/// Both lists have room for 15 equivalent PLMNs.
#[tokio::test]
async fn fifteen_equivalent_plmns_are_told_3522() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let plmns: Vec<_> = (10..25)
        .map(|n| PlmnId::new("310", &n.to_string()))
        .collect();
    let _set = Equivalent::set(&plmns);
    let mut ue = subscribed(json!({ "ratRestrictions": ["EUTRA"] }));
    ue.nr_tai.plmn_id = sharing();
    assert_eq!(told_to_the_ue(&ue).map(|told| told.len()), Some(15));
    let list = read_back(&ue, &sharing());
    assert_eq!((list.equivalent.len(), list.rats), (15, Some(0x80)));
}

fn subscribed(data: Value) -> AmfUe {
    let mut ue = AmfUe::default();
    ue.am_data = Some(data);
    ue.nr_tai.tac = 7;
    ue
}

/// The list of `ue` in each of the messages that can have one.
fn read_back(ue: &AmfUe, serving: &PlmnId) -> List {
    let list = MobilityRestrictionList::of(ue, serving.clone(), false);
    let nas = [0x7E, 0, 0x54];
    let pdu = crate::ngap_asn1::build_downlink_nas_transport_with_ue_data_asn1(
        1,
        2,
        &nas,
        Some(&list),
        &[SNssai { sst: 1, sd: None }],
    );
    let (_, read) = told(&pdu.expect("it encodes")).expect("it decodes");
    let read = read.expect("the list");
    assert_eq!(
        list.is_needed(),
        read != only(plmn_id_to_ngap_bytes(serving))
    );
    read
}

/// Every restriction of the subscription, with an MNC of 2 and of 3 digits.
#[test]
fn the_list_has_each_restriction_2683() {
    for (serving, octets) in [
        (PlmnId::new("001", "01"), PLMN_001_01),
        (PlmnId::new("310", "410"), PLMN_310_410),
    ] {
        let none = only(octets);
        let cases = [
            (json!({}), none.clone()),
            (
                json!({ "forbiddenAreas": [{ "tacs": ["0009", "000008"] }, { "tacs": ["000008"] }] }),
                List {
                    forbidden: vec![8, 9],
                    ..none.clone()
                },
            ),
            (
                json!({ "serviceAreaRestriction": area("ALLOWED_AREAS", &[9, 7]) }),
                List {
                    allowed: Some(vec![7, 9]),
                    ..none.clone()
                },
            ),
            (
                json!({ "serviceAreaRestriction": area("NOT_ALLOWED_AREAS", &[9]) }),
                List {
                    not_allowed: Some(vec![9]),
                    ..none.clone()
                },
            ),
            (
                json!({ "coreNetworkTypeRestrictions": ["EPC"] }),
                List {
                    no_epc: true,
                    ..none.clone()
                },
            ),
            // Without a role: no extension.
            (
                json!({ "ratRestrictions": ["EUTRA", "NR_LEO"] }),
                List {
                    rats: Some(0b1001_0000),
                    ..none.clone()
                },
            ),
            // The primary restriction is in both, for a node that does not know the extension.
            (
                json!({ "primaryRatRestrictions": ["EUTRA"], "secondaryRatRestrictions": ["NR"] }),
                List {
                    rats: Some(0b1000_0000),
                    rats_by_role: Some((0b1000_0000, 0b0100_0000)),
                    ..none.clone()
                },
            ),
            (
                json!({ "primaryRatRestrictions": ["NR_U"] }),
                List {
                    rats: Some(0b0010_0000),
                    rats_by_role: Some((0b0010_0000, 0)),
                    ..none.clone()
                },
            ),
            // One as secondary RAT alone is none for the RAT the UE is served by.
            (
                json!({ "secondaryRatRestrictions": ["EUTRA_U", "NR_U"] }),
                List {
                    rats: Some(0),
                    rats_by_role: Some((0, 0b0011_0000)),
                    ..none.clone()
                },
            ),
            (
                json!({ "primaryRatRestrictions": [], "secondaryRatRestrictions": [] }),
                none.clone(),
            ),
        ];
        for (data, list) in cases {
            assert_eq!(
                read_back(&subscribed(data.clone()), &serving),
                list,
                "{data}"
            );
        }
        let mut ue = subscribed(json!({}));
        ue.snpn_nid = Some("7AB01234567".to_string());
        let nid = Some(vec![0x7A, 0xB0, 0x12, 0x34, 0x56, 0x70]);
        assert_eq!(read_back(&ue, &serving), List { nid, ..none });
    }

    // Emergency services are not restricted.
    let ue = subscribed(json!({ "forbiddenAreas": [{ "tacs": ["000008"] }] }));
    let plmn = PlmnId::new("001", "01");
    assert!(!MobilityRestrictionList::of(&ue, plmn, true).is_needed());
}

/// Of 17 tracking areas the UE and the NG-RAN node get the same 16, the current one among
/// them. The NG-RAN node gets as many forbidden ones as its list has room for.
#[test]
fn a_list_that_is_too_long_is_cut_alike_2683() {
    let serving = PlmnId::new("001", "01");
    let all: Vec<u32> = (100..116).chain([7]).collect();
    for kind in ["ALLOWED_AREAS", "NOT_ALLOWED_AREAS"] {
        let mut ue = subscribed(json!({ "serviceAreaRestriction": area(kind, &all) }));
        ue.nr_tai.plmn_id = serving.clone();
        let list = read_back(&ue, &serving);
        let is_allowed = kind == "ALLOWED_AREAS";
        let (told, other) = if is_allowed {
            (list.allowed, list.not_allowed)
        } else {
            (list.not_allowed, list.allowed)
        };
        let told = told.expect("the service area");
        assert_eq!(other, None);
        assert_eq!(told.len(), 16);
        assert!(told.contains(&7), "{told:?}");
        let ie = crate::mobility_restrictions::service_area_list(&ue).expect("the UE's");
        assert_eq!(ie[0], (u8::from(!is_allowed) << 7) | 15);
        assert_eq!(ie[1..4], PLMN_001_01);
        let number = |tac: &[u8]| u32::from_be_bytes([0, tac[0], tac[1], tac[2]]);
        let mut of_ue: Vec<u32> = ie[4..].chunks(3).map(number).collect();
        of_ue.sort_unstable();
        assert_eq!(told, of_ue);
    }

    let tacs: Vec<String> = (1..=4097).map(|tac| format!("{tac:06X}")).collect();
    let ue = subscribed(json!({ "forbiddenAreas": [{ "tacs": tacs }] }));
    let forbidden = read_back(&ue, &serving).forbidden;
    assert_eq!(forbidden, (1..=4096).collect::<Vec<u32>>());
}

fn policy(kind: &str, tacs: &[u32]) -> Value {
    json!({ "resourceUri": RESOURCE, "servAreaRes": area(kind, tacs) })
}

fn no_policy() -> Value {
    json!({ "resourceUri": RESOURCE, "cause": "UNSPECIFIED" })
}

/// The NG-RAN node of a connected UE gets a changed service area with the message that tells
/// the UE, once, and the end of the restriction as a list with the serving PLMN alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_node_of_a_connected_ue_gets_a_change_2683() {
    let (_pcf, port, _rx) = pcf(json!({}), json!({})).await;
    let _locks = locks(port).await;
    let mut server = capturing_ngap_server().await;
    let id = 2_683_001u64;
    let supi = registered_ue(&mut server, id, 81);
    let allowed = |tacs: &[u32]| List {
        allowed: Some(tacs.to_vec()),
        ..only(PLMN_001_01)
    };
    let steps = [
        ("update", policy("ALLOWED_AREAS", &[2]), Some(allowed(&[2]))),
        (
            "update",
            policy("ALLOWED_AREAS", &[2, 3]),
            Some(allowed(&[2, 3])),
        ),
        ("terminate", no_policy(), Some(only(PLMN_001_01))),
    ];
    for (op, body, list) in steps {
        assert_eq!(notify(&supi, op, body.clone()).await, 204);
        process(&mut server).await;
        assert_eq!(all_told(&mut server), [(DOWNLINK_NAS, list)], "{op} {body}");
        server.ue_auth_state.with_mut(id, |s| s.retx = None);
        // Another command does not repeat it.
        server
            .ue_auth_state
            .with_mut(id, |s| s.service_area_owed = true);
        let again = server.reallocate_guti_via_configuration_update(ASSOC, id, 81);
        again.await.expect("sent");
        assert_eq!(all_told(&mut server), [(DOWNLINK_NAS, None)], "{op} {body}");
        server.ue_auth_state.with_mut(id, |s| s.retx = None);
    }
    server.forget_ue(id);
}

/// A change while the UE is idle pages nobody. The next INITIAL CONTEXT SETUP REQUEST has the
/// restriction, or no list when there is none any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_while_idle_waits_for_the_setup_2683() {
    let mut rig = rig().await;
    let there = area("NOT_ALLOWED_AREAS", &[0x75]);
    let restricted = List {
        not_allowed: Some(vec![0x75]),
        ..only(PLMN_001_01)
    };
    let of = |restriction: &Value| json!({ "serviceAreaRestriction": restriction });
    let cases = [
        (json!({}), of(&there), Some(restricted.clone())),
        (of(&there), json!({}), None),
        (of(&there), of(&there), Some(restricted)),
    ];
    for (n, (before, after, list)) in (2_683u32..).zip(cases) {
        let what = format!("{before} -> {after}");
        let x = registered(&mut rig, n, At::Idle, &[], 1);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
            s.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
            s.amf_ue.nr_tai.tac = 0x74;
            s.amf_ue.am_data = Some(before.clone());
            // What the last connection had.
            let held = MobilityRestrictionList::of(&s.amf_ue, PlmnId::new("001", "01"), false);
            s.gnb_restrictions = Some(Box::new(held)).filter(|l| l.is_needed());
            s.amf_ue.am_data = Some(after.clone());
        });
        {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.service_area_update_add(x.id);
        }
        rig.server.process_service_area_updates().await;
        let sent = take_sent_ngap(&mut rig.server);
        assert!(sent.is_empty(), "{what}: neither a paging nor a command");

        let request = protected(&x, &service_request_for(x.tmsi, &[]), 5);
        let (id, _) = rig.connect(RIG_ASSOC, n, request).await;
        rig.server.settle_steps().await;
        let told = all_told(&mut rig.server);
        let setups: Vec<_> = told.iter().filter(|(kind, _)| *kind == SETUP).collect();
        assert_eq!(setups, [&(SETUP, list)], "{what}");
        assert!(
            told.iter().all(|(kind, l)| *kind == SETUP || l.is_none()),
            "{what}: once"
        );
        let state = rig.server.ue_auth_state.get(id).expect("the UE");
        let owed = rig.server.restrictions_owed_to_gnb(id, &state);
        assert_eq!(owed, None, "{what}: the node has it");
        rig.server.forget_ue(id);
    }
}

/// The Accept of an update on a connection that is set up tells the NG-RAN node, which got no
/// list with the setup, and not when nothing is restricted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_tells_the_node_2683() {
    let forbidden = json!({ "forbiddenAreas": [{ "tacs": ["000002"] }] });
    let list = List {
        forbidden: vec![2],
        ..only(PLMN_001_01)
    };
    let cases = [
        (forbidden.clone(), false, Some(list)),
        (json!({}), false, None),
        // Then the update is accepted for emergency services alone.
        (
            json!({ "forbiddenAreas": [{ "tacs": ["000001"] }] }),
            true,
            None,
        ),
    ];
    for (id, (data, emergency, list)) in (7_268_301u64..).zip(cases) {
        let subscription = json!({ "defaultSingleNssais": [{ "sst": 1 }], "amData": data });
        let before = Before {
            emergency,
            ..Default::default()
        };
        let request = update_request(MOBILITY_UPDATING, None, None, None);
        let got = update(id, request, subscription, before).await;
        got.accept();
        let lists: Vec<_> = got.pdus.iter().filter_map(|p| told(p)?.1).collect();
        assert_eq!(lists, Vec::from_iter(list), "{data}");
    }
}

/// The setup of a registration, and of an update on a new connection, has the list when
/// something is restricted, and for emergency services never.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_setup_of_a_registration_has_the_list_2683() {
    let forbidden = json!({ "forbiddenAreas": [{ "tacs": ["000002"] }] });
    let list = List {
        forbidden: vec![2],
        ..only(PLMN_001_01)
    };
    let cases = [
        (false, INITIAL, &forbidden, Some(&list)),
        (false, INITIAL, &json!({}), None),
        (false, EMERGENCY, &forbidden, None),
        (true, MOBILITY_UPDATING, &forbidden, Some(&list)),
        (true, MOBILITY_UPDATING, &json!({}), None),
    ];
    for (id, (held, kind, data, list)) in (7_268_321u64..).zip(cases) {
        let subscription = json!({ "defaultSingleNssais": [{ "sst": 1 }], "amData": data });
        let slice = [SNssai { sst: 1, sd: None }];
        let (_, sent, _) = messages_to_a_ue(held, kind, id, &slice, subscription, None).await;
        let told: Vec<_> = sent.iter().filter_map(|pdu| told(pdu)).collect();
        assert!(
            told.contains(&(SETUP, list.cloned())),
            "{kind} {data}: {told:?}"
        );
        assert!(told.iter().all(|(kind, l)| *kind == SETUP || l.is_none()));
    }
}

const TARGET: u64 = 97_683;
const TARGET_RAN: u32 = 502;

/// An N2 handover to a target in 310/410 of a UE in 001/01. Its list is for the PLMN of the
/// target, and becomes the one of the UE's node when the UE has arrived: a handover that
/// fails or is cancelled leaves the source's. A change on the way is sent after the arrival.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_has_the_list_of_the_target_2683() {
    let (_pcf, port, _rx) = pcf(json!({}), json!({})).await;
    let _locks = locks(port).await;
    let (_smf, smf_port, _seen) = handover_smf().await;
    let mut server = capturing_ngap_server().await;
    let target_gnb = 0x7_2683u32;
    seed_gnb_session_with_id(&server, ASSOC, 0x7_2682).await;
    seed_gnb_session_with_id(&server, TARGET, target_gnb).await;
    let restricted = |tac: &str| json!({ "forbiddenAreas": [{ "tacs": [tac] }] });
    let forbidden = |serving, tac| List {
        forbidden: vec![tac],
        ..only(serving)
    };
    let cause = || {
        crate::ngap_types::Cause::RadioNetwork(crate::ngap_types::CauseRadioNetwork::Unspecified)
    };
    for (n, (end, data)) in [
        ("notify", restricted("000008")),
        ("notify", json!({})),
        ("notify after a change", restricted("000008")),
        ("failure", restricted("000008")),
        ("cancel", restricted("000008")),
        ("cancel after the acknowledge", restricted("000008")),
    ]
    .into_iter()
    .enumerate()
    {
        let what = format!("{end}, {data}");
        let (ue, ran) = (2_683_201 + n as u64, 90 + n as u32);
        registered_ue(&mut server, ue, ran);
        server.ue_auth_state.with_mut(ue, |s| {
            s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
            s.gnb_has_ue_ambr = false;
            s.amf_ue.am_data = Some(data.clone());
            let list = MobilityRestrictionList::of(&s.amf_ue, PlmnId::new("001", "01"), false);
            s.gnb_restrictions = Some(Box::new(list)).filter(|l| l.is_needed());
        });
        let held = |server: &NgapServer| {
            let state = server.ue_auth_state.get(ue).expect("the UE");
            (state.gnb_restrictions, state.amf_ue.nr_tai.plmn_id.clone())
        };
        let before = held(&server);
        server.sm_context_refs.insert((ue, 1), format!("ref-{ue}"));
        let smf = ("127.0.0.1".to_string(), smf_port);
        server.sm_context_smfs.insert((ue, 1), smf.into());

        let required = crate::gnb_pdus::handover_required(&crate::ngap_types::HandoverRequired {
            amf_ue_ngap_id: ue,
            ran_ue_ngap_id: ran,
            handover_type: crate::ngap_types::HandoverType::Intra5gs,
            cause: cause(),
            target_id: crate::ngap_types::TargetId::TargetRanNodeId {
                global_ran_node_id: crate::ngap_types::GlobalRanNodeId::GlobalGnbId {
                    plmn_identity: PLMN_001_01,
                    gnb_id: target_gnb,
                    gnb_id_len: 22,
                },
                selected_tai: crate::ngap_types::TaiListItem {
                    tai_plmn: PLMN_310_410,
                    tai_tac: [0, 0, 5],
                },
            },
            pdu_session_list: vec![crate::ngap_types::PduSessionResourceItemHoRqd {
                pdu_session_id: 1,
                transfer: vec![0],
            }],
            source_to_target_container: vec![0xAB; 4],
            direct_forwarding_path_availability: None,
        });
        let handled = server.handle_handover_required(ASSOC, &required).await;
        handled.expect("handled");
        drive_sbi(&mut server).await;
        let list = if data == json!({}) {
            only(PLMN_310_410)
        } else {
            forbidden(PLMN_310_410, 8)
        };
        assert_eq!(all_told(&mut server), [(HANDOVER, Some(list))], "{what}");
        assert_eq!(held(&server), before, "{what}");

        if end != "failure" && end != "cancel" {
            let ack = handover_ack_pdu(ue, TARGET_RAN, &[(1, vec![0xA1])]);
            let handled = server
                .handle_handover_request_acknowledge(TARGET, &ack)
                .await;
            handled.expect("handled");
            drive_sbi(&mut server).await;
            assert_eq!(held(&server), before, "{what}");
        }
        match end {
            "failure" => {
                let failure =
                    crate::gnb_pdus::handover_failure(&crate::ngap_types::HandoverFailure {
                        amf_ue_ngap_id: ue,
                        cause: cause(),
                        failure_container: None,
                        criticality_diagnostics: None,
                    });
                let handled = server.handle_handover_failure(TARGET, &failure).await;
                handled.expect("handled");
            }
            "cancel" | "cancel after the acknowledge" => {
                let cancel = crate::gnb_pdus::handover_cancel(&crate::ngap_types::HandoverCancel {
                    amf_ue_ngap_id: ue,
                    ran_ue_ngap_id: ran,
                    cause: cause(),
                });
                let handled = server.handle_handover_cancel(ASSOC, &cancel).await;
                handled.expect("handled");
            }
            _ => {
                if end == "notify after a change" {
                    server.ue_auth_state.with_mut(ue, |s| {
                        s.amf_ue.am_data = Some(restricted("000009"));
                    });
                }
                let notify = crate::gnb_pdus::handover_notify(&crate::ngap_types::HandoverNotify {
                    amf_ue_ngap_id: ue,
                    ran_ue_ngap_id: TARGET_RAN,
                    user_location_info: crate::ngap_types::UserLocationInformation::Nr {
                        nr_cgi_plmn: PLMN_310_410,
                        nr_cell_identity: 0x42,
                        tai_plmn: PLMN_310_410,
                        tai_tac: [0, 0, 5],
                        nid: None,
                    },
                });
                let handled = server.handle_handover_notify(TARGET, &notify).await;
                handled.expect("handled");
            }
        }
        drive_sbi(&mut server).await;
        take_sent_ngap(&mut server);
        assert!(!server.handover_restrictions.contains_key(&ue), "{what}");

        process(&mut server).await;
        let changed = all_told(&mut server);
        let now = held(&server);
        // The HANDOVER REQUEST had the UE-AMBR (#3501).
        let owes_ambr = server.ue_ambr_owed(ue).is_some();
        assert_eq!(owes_ambr, !end.starts_with("notify"), "{what}");
        if end.starts_with("notify") {
            assert_eq!(now.1, PlmnId::new("310", "410"), "{what}");
            let state = server.ue_auth_state.get(ue).expect("the UE");
            let current = server.restriction_list(ue, &state.amf_ue);
            assert_eq!(now.0.as_deref(), Some(&current), "{what}");
        } else {
            assert_eq!(now, before, "{what}");
        }
        let told_after = if end == "notify after a change" {
            vec![(DOWNLINK_NAS, Some(forbidden(PLMN_310_410, 9)))]
        } else {
            vec![]
        };
        assert_eq!(changed, told_after, "{what}");
        server.forget_ue(ue);
    }
}
