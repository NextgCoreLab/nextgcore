//! The EPS PDN connection a session has when it moves to EPS over N26 (#2736).

use super::*;
use crate::eps_transfer::Asked;
use base64::Engine as _;
use nextgcore_gtp::v2::{Gtp2IeType, Gtp2PdnConnectionIe};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};

/// The S5/S8 address of the SMF in these tests.
pub(crate) const PGW_C: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));

/// A session with EPS bearer 6 on its default flow, and the TEID of its PGW-C F-TEID.
fn seeded(supi: &str, psi: u8) -> (String, u32) {
    let reference = seed_registered_session(supi, psi, "internet");
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let binding = context::PolicyBinding {
        supi: supi.into(),
        psi,
        dnn: "internet".into(),
        five_qi: 9,
        arp_priority_level: 8,
        ambr_ul_bps: 1_000_000,
        ambr_dl_bps: 2_000_001,
        mapped_eps_bearer_id: Some(6),
        nsac_plmn: Some(("001".into(), "01".into())),
        ..context::PolicyBinding::snapshot_default()
    };
    let mut bindings = ctx.policy_bindings.write().unwrap();
    bindings.insert(reference.clone(), binding);
    let mut uplinks = ctx.upf_ul_endpoints.write().unwrap();
    uplinks.insert(reference.clone(), (0x2736_0001, [10, 0, 0, 8]));
    let sess = ctx.sess_find_by_sm_context_ref(&reference).unwrap();
    (reference, sess.smf_n4_teid)
}

fn change(reference: &str, what: impl FnOnce(&mut context::PolicyBinding)) {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let mut bindings = ctx.policy_bindings.write().unwrap();
    what(bindings.get_mut(reference).unwrap());
}

fn asked(body: Value) -> Asked {
    Asked::of(Some(&body.to_string()))
}

fn json_of(resp: &SbiResponse) -> Value {
    serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap()
}

/// The octets of the `ueEpsPdnConnection` in an answer.
pub(crate) fn container(resp: &SbiResponse) -> Vec<u8> {
    assert_eq!(resp.status, 200, "{:?}", resp.http.content);
    let body = json_of(resp);
    let encoded = body["ueEpsPdnConnection"].as_str().unwrap();
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap()
}

/// The status and the application error of a refusal.
pub(super) fn refusal(resp: &SbiResponse) -> (u16, String) {
    let cause = json_of(resp)["cause"].as_str().unwrap_or_default().into();
    (resp.status, cause)
}

fn decoded(container: &[u8]) -> Gtp2PdnConnectionIe {
    let ie = Gtp2PdnConnectionIe::from_container(container).unwrap();
    Gtp2PdnConnectionIe::decode(&ie.value).unwrap()
}

/// The octets of TS 29.274 Tables 7.3.6-2 and 7.3.6-3, written out by hand.
#[tokio::test]
async fn the_container_is_the_pdn_connection_ie_2736() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let (reference, teid) = seeded("imsi-001010000027361", 7);
    let resp = retrieve_sm_context(&reference, &Asked::default(), PGW_C);
    let got = container(&resp);

    let mut want = vec![109, 0, 147, 0];
    // APN: internet.mnc001.mcc001.gprs, each label behind its length.
    want.extend_from_slice(&[71, 0, 28, 0]);
    want.extend_from_slice(b"\x08internet\x06mnc001\x06mcc001\x04gprs");
    // IPv4 Address, Linked EPS Bearer ID.
    want.extend_from_slice(&[74, 0, 4, 0, 10, 45, 0, 2]);
    want.extend_from_slice(&[73, 0, 1, 0, 6]);
    // PGW S5/S8 F-TEID for the control plane: IPv4, interface type 7.
    want.extend_from_slice(&[87, 0, 9, 0, 0x87]);
    want.extend_from_slice(&teid.to_be_bytes());
    want.extend_from_slice(&[192, 0, 2, 7]);
    // Bearer Context: EBI, the reserved SGW F-TEID, the PGW-U F-TEID (interface type 5), QoS.
    want.extend_from_slice(&[93, 0, 57, 0]);
    want.extend_from_slice(&[73, 0, 1, 0, 6]);
    want.extend_from_slice(&[87, 0, 9, 0, 0x81, 0, 0, 0, 0, 0, 0, 0, 0]);
    want.extend_from_slice(&[87, 0, 9, 1, 0x85, 0x27, 0x36, 0, 1, 10, 0, 0, 8]);
    // PCI set, priority level 8, PVI set; QCI 9; no rates.
    want.extend_from_slice(&[80, 0, 22, 0, 0x61, 9]);
    want.extend_from_slice(&[0; 20]);
    // APN-AMBR in kbit/s, rounded up.
    want.extend_from_slice(&[72, 0, 8, 0, 0, 0, 3, 0xE8, 0, 0, 7, 0xD1]);
    want[2] = (want.len() - 4) as u8;
    assert_eq!(got, want);

    // This SMF reads it back, as for a move from EPS.
    let read = eps_iwk::parse_eps_pdn_connection(&got).unwrap();
    assert_eq!(read.pgw_c_control_fteid, Some((teid, [192, 0, 2, 7])));
    assert_eq!((read.linked_ebi, read.qci), (Some(6), 9));

    let body = json_of(&resp);
    assert_eq!(body["pduSessionId"], 7);
    assert_eq!(body["dnn"], "internet");
    assert_eq!(body["upCnxState"], "ACTIVATED");
}

/// The SD is six hex digits, or absent. The APN has one Operator Identifier.
#[tokio::test]
async fn the_sd_and_the_apn_have_their_formats_2736() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let (reference, _) = seeded("imsi-001010000027362", 7);
    for (sd, want) in [
        (None, json!({ "sst": 1 })),
        (Some(0xAB), json!({ "sst": 1, "sd": "0000AB" })),
    ] {
        if let Ok(ctx) = smf_self().read() {
            let id = ctx.sess_find_by_sm_context_ref(&reference).unwrap().id;
            ctx.sess_modify(id, |s| s.s_nssai.sd = sd);
        }
        let resp = retrieve_sm_context(&reference, &Asked::default(), PGW_C);
        assert_eq!(json_of(&resp)["sNssai"], want);
    }
    let plmn = |mnc: &str| Some(("310".to_string(), mnc.to_string()));
    for (dnn, plmn, want) in [
        ("ims", plmn("26"), "ims.mnc026.mcc310.gprs"),
        ("ims", plmn("260"), "ims.mnc260.mcc310.gprs"),
        (
            "ims.mnc001.mcc001.gprs",
            plmn("260"),
            "ims.mnc001.mcc001.gprs",
        ),
        ("ims", None, "ims"),
    ] {
        change(&reference, |b| {
            b.dnn = dnn.into();
            b.nsac_plmn = plmn;
        });
        let resp = retrieve_sm_context(&reference, &Asked::default(), PGW_C);
        let apn = decoded(&container(&resp)).apn().unwrap().to_string();
        assert_eq!(apn, want);
    }
}

/// The router reads the request's body: a kept back default bearer keeps the session in 5GS.
#[tokio::test]
async fn the_default_bearer_can_be_kept_back_2736() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (reference, _) = seeded("imsi-001010000027363", 7);
    let request = sm_op_1860(
        &reference,
        "retrieve",
        json!({ "smContextType": "EPS_PDN_CONNECTION", "notToTransferEbiList": [5, 6] }),
        None,
    );
    let resp = smf_sbi_request_handler(request).await;
    let kept_back = (403, "DEFAULT_EBI_NOT_TRANSFERRED".to_string());
    assert_eq!(refusal(&resp), kept_back);
    let other = asked(json!({ "notToTransferEbiList": [5, 7] }));
    let resp = retrieve_sm_context(&reference, &other, PGW_C);
    assert_eq!(decoded(&container(&resp)).linked_ebi().unwrap(), 6);
}

/// Without an EPS bearer ID, or asked for something else, the container is empty. A session
/// that the MME could not take is refused.
#[tokio::test]
async fn a_session_without_an_eps_equivalent_stays_2736() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let (reference, _) = seeded("imsi-001010000027364", 7);
    let any = Asked::default();
    for kind in ["SM_CONTEXT", "AF_COORDINATION_INFO"] {
        let other = asked(json!({ "smContextType": kind }));
        assert!(container(&retrieve_sm_context(&reference, &other, PGW_C)).is_empty());
    }
    let refused = (403, "TARGET_MME_CAPABILITY".to_string());
    assert_eq!(
        refusal(&retrieve_sm_context(&reference, &any, None)),
        refused
    );

    // A 5QI of the operator, without a QCI.
    change(&reference, |b| b.five_qi = 200);
    assert_eq!(
        refusal(&retrieve_sm_context(&reference, &any, PGW_C)),
        refused
    );
    change(&reference, |b| b.five_qi = 9);

    if let Ok(ctx) = smf_self().read() {
        ctx.upf_ul_endpoints.write().unwrap().remove(&reference);
    }
    assert_eq!(
        refusal(&retrieve_sm_context(&reference, &any, PGW_C)),
        refused
    );

    change(&reference, |b| b.mapped_eps_bearer_id = None);
    assert!(container(&retrieve_sm_context(&reference, &any, PGW_C)).is_empty());
}

/// `targetMmeCap` decides on the PDN type of a session without an IP address.
#[tokio::test]
async fn the_mme_decides_on_the_pdn_type_2736() {
    use context::PduSessionType::{Ethernet, Ipv4, Unstructured};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let (reference, _) = seeded("imsi-001010000027365", 7);
    let refused = Err((403, "TARGET_MME_CAPABILITY".to_string()));
    for (session, non_ip, ethernet, want) in [
        (Ipv4, false, false, Ok(None)),
        (Unstructured, true, false, Ok(Some(4u8))),
        (Unstructured, false, true, refused.clone()),
        (Ethernet, true, true, Ok(Some(5))),
        (Ethernet, true, false, Ok(Some(4))),
        (Ethernet, false, false, refused),
    ] {
        if let Ok(ctx) = smf_self().read() {
            let id = ctx.sess_find_by_sm_context_ref(&reference).unwrap().id;
            ctx.sess_modify(id, |s| s.session_type = session);
        }
        let mme = json!({ "nonIpSupported": non_ip, "ethernetSupported": ethernet });
        let asked = asked(json!({ "targetMmeCap": mme }));
        let resp = retrieve_sm_context(&reference, &asked, PGW_C);
        let got = match resp.status {
            200 => {
                let pdn = decoded(&container(&resp));
                // Only an IP session has an address.
                assert_eq!(pdn.ipv4_address().is_some(), session == Ipv4);
                let ie = pdn.get_ie(Gtp2IeType::PdnType as u8, 0);
                Ok(ie.map(|ie| ie.value[0]))
            }
            _ => Err(refusal(&resp)),
        };
        assert_eq!(got, want, "{session:?} {non_ip} {ethernet}");
    }
}

/// Each EPS bearer has its context, a dedicated one with its TFT, tunnel and rates, unless the
/// AMF keeps it back.
#[tokio::test]
async fn a_dedicated_bearer_has_its_context_2736() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let (reference, _) = seeded("imsi-001010000027366", 7);
    if let Ok(ctx) = smf_self().read() {
        let sess = ctx.sess_find_by_sm_context_ref(&reference).unwrap();
        // 6 is the default one, 8 has no TFT and 9 no QCI: both would be refused by the MME.
        let bearers = [
            (6, 9, false),
            (7, 1, true),
            (8, 1, false),
            (9, 86, true),
            (10, 82, true),
        ];
        for (ebi, qci, with_tft) in bearers {
            let bearer = ctx.bearer_add(sess.id).unwrap();
            ctx.bearer_modify(bearer.id, |b| {
                b.ebi = ebi;
                b.pgw_s5u_teid = 0x70;
                b.pgw_s5u_addr = Some(Ipv4Addr::new(10, 0, 0, 9));
                b.qos.index = qci;
                b.qos.arp_priority_level = 2;
                b.qos.arp_preempt_vuln = true;
                b.qos.mbr_uplink = 128_000;
                b.qos.mbr_downlink = 256_000;
                b.qos.gbr_uplink = 64_000;
                b.qos.gbr_downlink = 96_000;
            });
            if with_tft {
                let mut pf = ctx.pf_add(bearer.id).unwrap();
                pf.identifier = 1;
                pf.precedence = 10;
                pf.flow_description = Some("permit out 17 from 192.0.2.1 5000 to assigned".into());
                ctx.pf_update(&pf);
            }
        }
    }
    let resp = retrieve_sm_context(&reference, &Asked::default(), PGW_C);
    let bearers = decoded(&container(&resp)).bearer_contexts().unwrap();
    let ebis: Vec<u8> = bearers.iter().map(|b| b.ebi().unwrap()).collect();
    assert_eq!(ebis, [6, 7, 10]);
    let delay_critical = bearers[2].bearer_qos().unwrap().unwrap();
    assert_eq!((delay_critical.qci, delay_critical.gbr_dl), (82, 96));
    let tft = bearers[1].get_ie(Gtp2IeType::BearerTft as u8, 0).unwrap();
    // "Create new TFT" with one filter: its identifier, precedence and 14 octets of contents.
    assert_eq!((tft.value[0], tft.value[2], tft.value[3]), (0x21, 10, 14));
    let tunnel = bearers[1].fteid(1).unwrap().unwrap();
    assert_eq!((tunnel.teid, tunnel.ipv4_addr), (0x70, Some([10, 0, 0, 9])));
    let qos = bearers[1].bearer_qos().unwrap().unwrap();
    assert_eq!((qos.pci, qos.pl, qos.pvi, qos.qci), (false, 2, true, 1));
    assert_eq!((qos.mbr_ul, qos.mbr_dl), (128, 256));
    assert_eq!((qos.gbr_ul, qos.gbr_dl), (64, 96));

    let without = asked(json!({ "notToTransferEbiList": [7, 10] }));
    let resp = retrieve_sm_context(&reference, &without, PGW_C);
    let bearers = decoded(&container(&resp)).bearer_contexts().unwrap();
    assert_eq!(bearers.len(), 1);
}
