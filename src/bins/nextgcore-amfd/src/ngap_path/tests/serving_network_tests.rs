//! The network a UE registers from: the serving SNPN comes from the gNB (#2937), and what the
//! REGISTRATION REQUEST says about networks is read from the elements of TS 24.501 §8.2.6
//! (#2936). RedCap comes from the gNB too.

use super::authenticated_supi_tests::{
    answers, as_suci, as_x, kind, protected, registered, the_challenge, At, Method,
};
use super::connection_end_tests::{ended, peers, rig, uplink, ASSOC};
use super::eap_authentication_tests::Ausf;
use super::handler_tests::registration_accept_of_plain;
use super::integrity_failure_tests::ue_reads;
use super::unconfirmed_identity_tests::{as_itself, Rig};
use super::*;
use crate::gmm_build::registration_type::{EMERGENCY, INITIAL, MOBILITY_UPDATING};
use crate::ngap_types::UserLocationInformation;

const NID: &str = "7AB01234567";
/// NID [`NID`] and 001/01, 999/70 as elements of a REGISTRATION REQUEST.
const NID_IE: [u8; 8] = [0x32, 0x06, 0xA7, 0x0B, 0x21, 0x43, 0x65, 0x07];
const DISASTER_001_01: [u8; 5] = [0x16, 0x03, 0x00, 0xF1, 0x10];
const DISASTER_999_70: [u8; 5] = [0x16, 0x03, 0x99, 0xF9, 0x07];
const DISASTER_INITIAL: u8 = 7;
const DISASTER_UPDATING: u8 = 6;

/// A cell with TAI PLMN 999/70 and NR CGI PLMN 001/01, of the SNPN `nid`.
fn cell_of(nid: Option<&str>) -> UserLocationInformation {
    UserLocationInformation::Nr {
        nr_cgi_plmn: [0x00, 0xF1, 0x10],
        nr_cell_identity: 0x51200,
        tai_plmn: [0x99, 0xF9, 0x07],
        tai_tac: [0, 0, 0x74],
        nid: nid.map(str::to_string),
    }
}

fn parsed(ies: &[u8]) -> ParsedRegistrationRequest {
    let nas = [&as_itself(1)[..], ies].concat();
    parse_registration_request_pdu(&nas).expect("a request")
}

/// The last element of a request, to see that the ones before it end where they should.
const LAST: [u8; 4] = [0x2F, 0x02, 0x01, 0x07];

#[test]
fn the_network_elements_are_read_2936() {
    let slice_7 = |req: &ParsedRegistrationRequest| {
        assert_eq!(req.requested_nssai.last().map(|s| s.sst), Some(7));
    };
    let req = parsed(&[&NID_IE[..], &DISASTER_999_70, &LAST].concat());
    assert_eq!(req.guti_nid.as_deref(), Some(NID));
    assert_eq!(req.disaster_plmn, Some(PlmnId::new("999", "70")));
    assert!(!req.disaster_roaming, "the registration type says that");
    slice_7(&req);
    let req = parsed(&[&DISASTER_001_01[..], &LAST].concat());
    assert_eq!(req.disaster_plmn, Some(PlmnId::new("001", "01")));
    slice_7(&req);

    // Too short, or a digit that is none: the element is ignored, the rest is read.
    for bad in [&[0x32u8, 0x05, 1, 2, 3, 4, 5][..], &[0x32, 0x00]] {
        let req = parsed(&[bad, &LAST].concat());
        assert_eq!(req.guti_nid, None, "{bad:02x?}");
        slice_7(&req);
    }
    for bad in [
        &[0x16u8, 0x02, 0x99, 0xF9][..],
        &[0x16, 0x03, 0x9A, 0xF9, 0x07],
    ] {
        let req = parsed(&[bad, &LAST].concat());
        assert_eq!(req.disaster_plmn, None, "{bad:02x?}");
        slice_7(&req);
    }
    for cut in 0..NID_IE.len() {
        assert_eq!(parsed(&NID_IE[..cut]).guti_nid, None, "cut at {cut}");
    }

    // The N5GC indication is one octet whatever its spare bits, and the LADN indication has a
    // length of two octets.
    for octet in 0xA0..=0xAFu8 {
        slice_7(&parsed(&[&[octet][..], &LAST].concat()));
    }
    slice_7(&parsed(
        &[&[0x74, 0x00, 0x02, 0x2F, 0x02][..], &LAST].concat(),
    ));
}

/// The private elements of earlier versions: 0xA6, 0xA7 and 0xA9 with a length.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_the_private_elements_is_refused_2936() {
    let mut rig = Rig::new().await;
    let private: [&[u8]; 3] = [
        &[0xA6, 0x06, 0x7A, 0xB0, 0x12, 0x34, 0x56, 0x70],
        &[0xA7, 0x01, 0x01],
        &[0xA9, 0x01, 0x01],
    ];
    for (n, ie) in (0u32..).zip(private) {
        let nas = [&as_itself(41)[..], ie].concat();
        let (id, _) = rig.connect(ASSOC, 2936 + n, nas).await;
        let (nas, released) = answers(&mut rig);
        assert_eq!(nas, [[0x7E, 0, message_type::REGISTRATION_REJECT, 96]]);
        assert!(released && !rig.server.ue_auth_state.contains(id));
    }
}

#[test]
fn the_registration_type_names_the_procedure_2936() {
    let with = |octet: u8| {
        let mut nas = as_itself(1);
        nas[3] = 0x70 | octet;
        parse_registration_request_pdu(&nas).expect("a request")
    };
    let procedures = [1, 1, 2, 3, 4, 5, 2, 1];
    for (octet, procedure) in (0u8..).zip(procedures) {
        for follow_on in [0, 0x08] {
            let req = with(octet | follow_on);
            assert_eq!(req.registration_type, procedure, "{octet}");
            assert_eq!(req.disaster_roaming, octet >= 6, "{octet}");
            assert_eq!(req.follow_on_request, follow_on != 0, "{octet}");
        }
    }
    // On a connection without a context, and for the PDU sessions of an update.
    let on_a_connection = |octet: u8| {
        let mut nas = as_itself(1);
        nas[3] = 0x70 | octet;
        let ul = super::handler_tests::uplink_nas_transport(1, 1, &nas);
        let crate::ngap_asn1::NasTransportDecode::Proceed { message, .. } =
            crate::ngap_asn1::decode_uplink_nas_transport_asn1(&ul)
        else {
            panic!("it decodes");
        };
        fresh_context_for_initial_registration(1, &message).is_some()
    };
    assert_eq!(
        [1, 2, 4, 6, 7].map(on_a_connection),
        [true, false, true, false, true]
    );
    let sessions = |octet: u8| {
        let mut nas = as_itself(1);
        nas[3] = 0x70 | octet;
        nas.extend_from_slice(&[0x50, 0x02, 0x20, 0x00]);
        registration_update_session_ies(&nas).is_some()
    };
    assert_eq!([1, 2, 6, 7].map(sessions), [false, true, true, false]);
}

/// Which PLMN has the disaster condition: a) to c) of TS 24.501 §5.5.1.2.4.
#[test]
fn the_plmn_with_the_disaster_condition_2936() {
    let plmn = |mcc: &str, mnc: &str| PlmnId::new(mcc, mnc);
    let guti = |mcc: &str, mnc: &str| {
        Some(Guti5gs {
            plmn_id: plmn(mcc, mnc),
            ..Default::default()
        })
    };
    let request = ParsedRegistrationRequest {
        disaster_plmn: Some(plmn("262", "01")),
        additional_guti: guti("999", "71"),
        guti: guti("999", "72"),
        ..Default::default()
    };
    let serving = plmn("999", "70");
    let of = |req: &ParsedRegistrationRequest| serving_network::plmn_with_disaster(req, &serving);
    assert_eq!(of(&request), Some(plmn("262", "01")), "the one it names");
    let mut request = ParsedRegistrationRequest {
        disaster_plmn: None,
        ..request
    };
    assert_eq!(
        of(&request),
        Some(plmn("999", "71")),
        "of its Additional GUTI"
    );
    request.additional_guti = None;
    assert_eq!(of(&request), Some(plmn("999", "72")), "of its 5G-GUTI");
    request.guti = guti("262", "02");
    assert_eq!(of(&request), None, "of another country");
    request.guti = None;
    request.plmn = Some(plmn("999", "73"));
    assert_eq!(of(&request), Some(plmn("999", "73")), "of its SUCI");
}

/// A UE that registers for disaster roaming is served like any other and told so, in an
/// initial registration and in an update; the next ordinary request ends that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disaster_roaming_is_accepted_as_a_normal_registration_2936() {
    let mut rig = rig().await;
    let _ausf = Ausf::of(&rig, vec![Method::Aka.starts()]).await;
    let request = [&as_suci(42, DISASTER_INITIAL)[..], &DISASTER_001_01].concat();
    let (id, _) = rig.connect(ASSOC, 2950, request).await;
    the_challenge(&mut rig, "disaster roaming initial registration");
    let ue = rig.server.ue_auth_state.get(id).expect("the UE").amf_ue;
    assert_eq!(ue.registration_type, INITIAL);
    assert!(ue.disaster_roaming);

    let x = registered(&mut rig, 2951, At::Connected, &[], 1);
    let kinds = [
        (5u32, DISASTER_UPDATING, true),
        (6, MOBILITY_UPDATING, false),
    ];
    for (count, asked, as_normal) in kinds {
        let request = [&as_x(&x, asked)[..], &DISASTER_999_70].concat();
        uplink(
            &mut rig.server,
            x.id,
            x.ran,
            &protected(&x, &request, count),
        )
        .await;
        rig.server.settle_steps().await;
        let (nas, _) = answers(&mut rig);
        let accept = nas
            .iter()
            .find(|n| kind(n) == message_type::REGISTRATION_ACCEPT);
        let accept = accept.unwrap_or_else(|| panic!("{asked}: {nas:02x?}"));
        let ue = rig.server.ue_auth_state.get(x.id).expect("X").amf_ue;
        assert_eq!(ue.registration_type, MOBILITY_UPDATING, "{asked}");
        let accept = registration_accept_of_plain(&ue_reads(&ue, accept));
        let result = accept.registration_result;
        assert_eq!(result.disaster_roaming_as_normal, as_normal, "{asked}");
        rig.server.ue_auth_state.with_mut(x.id, |s| s.retx = None);
    }
}

/// The list of served SNPNs is compared with what the gNB says. What the UE says changes
/// nothing, and a cell without a NID is not one of a served SNPN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_served_snpns_are_registered_from_2937() {
    let mut rig = Rig::new().await;
    let other = "00000000000";
    let served =
        serving_network::parse_served_nids(&format!(" {} ,,FFFFFFFFFFF", NID.to_lowercase()));
    assert_eq!(served, [NID, "FFFFFFFFFFF"]);
    assert_eq!(serving_network::parse_served_nids(""), [""; 0]);
    assert_eq!(
        serving_network::parse_served_nids("7ab"),
        ["7AB"],
        "or every SNPN would be served"
    );
    let cases: [(&[String], Option<&str>, &[u8], Option<u8>); 9] = [
        (&served, Some(NID), &[], None),
        (&served, Some("FFFFFFFFFFF"), &[], None),
        (&served, Some(other), &[], Some(75)),
        (&served, None, &[], Some(15)),
        // The NID of the SNPN that assigned a 5G-GUTI: not the serving one.
        (&served, Some(other), &NID_IE, Some(75)),
        (&served, None, &NID_IE, Some(15)),
        (&served, Some(NID), &[0x32, 0x06, 0, 0, 0, 0, 0, 0], None),
        (&[], Some(other), &[], None),
        (&[], None, &[], None),
    ];
    for (n, (served, nid, ies, refused)) in (0u32..).zip(cases) {
        let what = format!("{served:?}, {nid:?}, {ies:02x?}");
        rig.server.served_nids = served.to_vec();
        let ausf = Ausf::of(&rig, vec![Method::Aka.starts()]).await;
        let request = [&as_itself(43)[..], ies].concat();
        let cell = cell_of(nid);
        let (id, _) = rig
            .connect_from(ASSOC, 2960 + n, request, cell, false)
            .await;
        if let Some(cause) = refused {
            let (nas, released) = answers(&mut rig);
            let reject = [0x7E, 0, message_type::REGISTRATION_REJECT, cause];
            assert_eq!(nas, [reject], "{what}");
            assert!(released && !rig.server.ue_auth_state.contains(id), "{what}");
            assert!(ausf.asked().is_empty(), "{what}: no authentication");
            continue;
        }
        the_challenge(&mut rig, &what);
        // TS 33.501 Annex I.3.2, with the PLMN of the TAI.
        let name = "5G:mnc070.mcc999.3gppnetwork.org".to_string();
        let name = nid.map_or(name.clone(), |nid| format!("{name}:{nid}"));
        assert_eq!(ausf.asked()[0].1["servingNetworkName"], name, "{what}");
    }

    // For emergency services any network does.
    rig.server.served_nids = served;
    let _ausf = Ausf::of(&rig, vec![Method::Aka.starts()]).await;
    let request = as_suci(43, EMERGENCY);
    rig.connect_from(ASSOC, 2970, request, cell_of(None), false)
        .await;
    the_challenge(&mut rig, "an emergency registration");
}

/// A registered UE that comes into a network that is not served is not registered any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_from_an_unserved_network_ends_the_registration_2937() {
    let mut rig = rig().await;
    let _queue = crate::namf_server::dereg_queue_test_lock().lock().await;
    rig.server.served_nids = vec![NID.to_string()];
    let kinds = [(MOBILITY_UPDATING, Some("00000000000"), 75), (3, None, 15)];
    for (n, (asked, nid, cause)) in (2980u32..).zip(kinds) {
        let (_nf, port, seen) = peers(&mut rig, "").await;
        let x = registered(&mut rig, n, At::Idle, &[5], port);
        let request = protected(&x, &as_x(&x, asked), 5);
        let (id, _) = rig
            .connect_from(ASSOC, n, request, cell_of(nid), false)
            .await;
        let (nas, released) = answers(&mut rig);
        assert_eq!(nas.len(), 1, "{asked}: {nas:02x?}");
        assert_eq!(kind(&nas[0]), message_type::REGISTRATION_REJECT, "{asked}");
        assert_eq!(nas[0].last(), Some(&cause), "{asked}");
        assert!(released, "{asked}");
        for id in [x.id, id] {
            assert!(!rig.server.ue_auth_state.contains(id), "{asked}");
        }
        let release = "POST /nsmf-pdusession/v1/sm-contexts/sm-x-5/release";
        let ends = ended(&seen, 3).await;
        assert!(ends.iter().any(|r| r == release), "{asked}: {ends:?}");
    }

    // One that cannot be checked says nothing about the registration.
    let x = registered(&mut rig, 2985, At::Idle, &[], 1);
    let request = as_x(&x, MOBILITY_UPDATING);
    let cell = cell_of(None);
    let (id, _) = rig.connect_from(ASSOC, 2985, request, cell, false).await;
    assert_eq!(answers(&mut rig).0[0].last(), Some(&15));
    assert!(!rig.server.ue_auth_state.contains(id));
    assert!(rig.server.ue_auth_state.contains(x.id));
}

/// The NID goes with the location: a UE that moves has the one of its new cell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_serving_nid_follows_the_location_2937() {
    let mut rig = Rig::new().await;
    let x = registered(&mut rig, 2990, At::Idle, &[], 1);
    rig.server.ue_auth_state.with_mut(x.id, large_ambr);
    let request = super::integrity_failure_tests::service_request_for(x.tmsi, &[]);
    let request = protected(&x, &request, 5);
    let cell = cell_of(Some(NID));
    let (id, ran) = rig.connect_from(ASSOC, 2990, request, cell, true).await;
    rig.server.settle_steps().await;
    let ue = |rig: &Rig| rig.server.ue_auth_state.get(id).expect("X").amf_ue;
    let now = ue(&rig);
    assert_eq!(now.snpn_nid.as_deref(), Some(NID));
    assert_eq!(now.nr_tai.plmn_id, PlmnId::new("999", "70"));
    assert_eq!(now.nr_cgi.plmn_id, PlmnId::new("001", "01"));
    assert!(now.redcap_indication);
    let capped = (now.ue_ambr.downlink, now.ue_ambr.uplink);
    assert_eq!(capped, crate::context::REDCAP_UE_AMBR_CAP_BPS);

    let status = protected(&x, &[0x7E, 0, message_type::GMM_STATUS, 0x6F], 6);
    for nid in [Some("00000000000"), None] {
        let msg = crate::gnb_pdus::uplink_nas_transport(&crate::ngap_types::UplinkNasTransport {
            amf_ue_ngap_id: id,
            ran_ue_ngap_id: ran,
            nas_pdu: status.clone(),
            user_location_info: cell_of(nid),
        });
        let handled = rig.server.handle_uplink_nas_transport(ASSOC, &msg).await;
        handled.expect("handled");
        assert_eq!(ue(&rig).snpn_nid.as_deref(), nid);
    }
    assert!(ue(&rig).redcap_indication, "it is still that UE");
}

/// A 5G-GUTI that another SNPN assigned names nobody here, although it looks like one of
/// this AMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guti_of_another_snpn_is_not_looked_up_2936() {
    let mut rig = Rig::new().await;
    for (n, serving, identified) in [(2995u32, Some(NID), true), (2996, None, false)] {
        let _ausf = Ausf::of(&rig, vec![Method::Aka.starts()]).await;
        let x = registered(&mut rig, n, At::Idle, &[], 1);
        let request = [&as_x(&x, INITIAL)[..], &NID_IE].concat();
        let cell = cell_of(serving);
        let (id, _) = rig.connect_from(ASSOC, n, request, cell, false).await;
        rig.server.settle_steps().await;
        let (nas, _) = answers(&mut rig);
        let expected = if identified {
            message_type::AUTHENTICATION_REQUEST
        } else {
            message_type::IDENTITY_REQUEST
        };
        assert_eq!(nas.iter().map(|n| kind(n)).collect::<Vec<_>>(), [expected]);
        rig.server.forget_ue(id);
        rig.server.forget_ue(x.id);
    }
}

fn large_ambr(s: &mut UeNasContext) {
    s.amf_ue.ue_ambr.downlink = 1_000_000_000;
    s.amf_ue.ue_ambr.uplink = 1_000_000_000;
}

/// What the connection of an authenticated copy says becomes the UE's, before anything is
/// asked of another NF.
#[test]
fn the_networks_of_a_copy_become_the_ues_2936() {
    let mut live = UeNasContext::new(1, 1, ASSOC, false);
    large_ambr(&mut live);
    let mut copy = UeNasContext::new(2, 2, ASSOC, false);
    copy.amf_ue.snpn_nid = Some(NID.to_string());
    copy.amf_ue.redcap_indication = true;
    copy.amf_ue.disaster_roaming = true;
    take_connection_and_security(&mut live, copy);
    let ue = &live.amf_ue;
    assert_eq!(ue.snpn_nid.as_deref(), Some(NID));
    assert!(ue.disaster_roaming);
    let capped = (ue.ue_ambr.downlink, ue.ue_ambr.uplink);
    assert_eq!(capped, crate::context::REDCAP_UE_AMBR_CAP_BPS);
}

/// A request that is not proven to be X's, on X's connection, changes nothing of X: neither
/// one from an unserved cell, nor one for disaster roaming that somebody else sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unproven_request_leaves_the_registration_2937() {
    let mut rig = rig().await;
    let method = Method::Aka;
    let other = vec![
        method.starts(),
        method.confirms(Some("imsi-999700000009999")),
    ];
    let _ausf = Ausf::of(&rig, other).await;
    let x = registered(&mut rig, 3010, At::Connected, &[], 1);
    // A plain message is processed before the secure exchange only.
    let not_secured = |s: &mut UeNasContext| s.secure_exchange = false;
    rig.server.ue_auth_state.with_mut(x.id, not_secured);
    let request = as_suci(45, DISASTER_UPDATING);
    uplink(&mut rig.server, x.id, x.ran, &request).await;
    the_challenge(&mut rig, "disaster roaming");
    uplink(&mut rig.server, x.id, x.ran, &method.response()).await;
    let ue = rig.server.ue_auth_state.get(x.id).expect("X").amf_ue;
    assert!(!ue.disaster_roaming);

    rig.server.served_nids = vec![NID.to_string()];
    let x = registered(&mut rig, 3011, At::Connected, &[], 1);
    rig.server.ue_auth_state.with_mut(x.id, not_secured);
    let msg = crate::gnb_pdus::uplink_nas_transport(&crate::ngap_types::UplinkNasTransport {
        amf_ue_ngap_id: x.id,
        ran_ue_ngap_id: x.ran,
        nas_pdu: as_x(&x, MOBILITY_UPDATING),
        user_location_info: cell_of(None),
    });
    answers(&mut rig);
    let handled = rig.server.handle_uplink_nas_transport(ASSOC, &msg).await;
    handled.expect("handled");
    assert_eq!(answers(&mut rig).0[0].last(), Some(&15));
    let s = rig.server.ue_auth_state.get(x.id).expect("X is kept");
    assert!(s.registered);
}

/// The gNB says that the UE is a RedCap UE: its UE-AMBR is capped, also when the UE is
/// authenticated on a copy of its context and that becomes the UE's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redcap_comes_from_the_gnb_2936() {
    let mut rig = Rig::new().await;
    for (n, redcap) in [(3000u32, true), (3001, false)] {
        let _ausf = Ausf::of(&rig, vec![Method::Aka.starts()]).await;
        let cell = cell_of(None);
        let (id, _) = rig
            .connect_from(ASSOC, n, as_itself(44), cell, redcap)
            .await;
        the_challenge(&mut rig, "the request");
        let ue = rig.server.ue_auth_state.get(id).expect("the UE").amf_ue;
        assert_eq!(ue.redcap_indication, redcap);
    }

    let x = registered(&mut rig, 3002, At::Idle, &[], 1);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        large_ambr(s);
        s.amf_ue.pei = Some("imeisv-1".to_string());
    });
    let (_nf, _, _) = peers(&mut rig, "").await;
    let method = Method::Aka;
    let answers = vec![
        method.starts(),
        method.confirms(Some(super::authenticated_supi_tests::X)),
    ];
    let _ausf = Ausf::of(&rig, answers).await;
    let request = as_x(&x, MOBILITY_UPDATING);
    let unverified = super::authenticated_supi_tests::with_a_wrong_mac(&x, &request);
    let cell = cell_of(Some(NID));
    let ue = rig.connect_from(ASSOC, 3002, unverified, cell, true).await;
    let keys = super::authentication_result_tests::is_authenticated(&mut rig, ue, method).await;
    let complete = super::authentication_result_tests::complete_with(&keys, &request);
    uplink(&mut rig.server, ue.0, ue.1, &complete).await;
    let s = rig.server.ue_auth_state.get(ue.0).expect("X").amf_ue;
    assert_eq!(s.supi.as_deref(), Some(super::authenticated_supi_tests::X));
    assert!(s.redcap_indication);
    let capped = (s.ue_ambr.downlink, s.ue_ambr.uplink);
    assert_eq!(capped, crate::context::REDCAP_UE_AMBR_CAP_BPS);
    rig.server.udm_override = None;
}

/// The scripts of the paging demos find the cell a UE answers in by this text.
#[test]
fn the_log_line_of_an_initial_ue_message() {
    let message = crate::ngap_asn1::InitialUeMessageData {
        ran_ue_ngap_id: 7,
        nas_pdu: vec![0; 23],
        user_location_info: cell_of(None),
        rrc_establishment_cause: 3,
        ue_context_request: false,
        redcap_indication: false,
    };
    assert_eq!(
        initial_ue_message_log_line(&message),
        "Initial UE Message: ran_ue_ngap_id=7, nas_pdu_len=23, tac=116, nci=0x51200"
    );
}
