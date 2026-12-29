//! TS 33.501 §8.5.2: a UE that is idle in 5GS moves to EPS, from its TAU REQUEST to the TAU ACCEPT,
//! through this MME and the real AMF, with sockets between them. The UE has K_AMF and derives its
//! keys itself.

use crate::context::MmeContext;
use crate::gtp_path::lock_s11;
use crate::idle_mode_tests::{recv, wait_pdu};
use crate::nas_security::nas_mac_calculate;
use crate::s11_handler::{BearerContextCreated, CreateSessionResponseData};
use nextgcore_amfd::context::{amf_context_init, amf_self, AmfUe, AssignedEbi, EbiArp, Guti5gs};
use nextgcore_crypt::kdf::{
    nextgcore_kdf_kasme_prime, nextgcore_kdf_nas_5gs, nextgcore_kdf_nas_eps,
};
use nextgcore_s1ap_gen::generated as g;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

const CONTEXT_REQUEST: u8 = 130;
const CONTEXT_RESPONSE: u8 = 131;
const CREATE_SESSION_REQUEST: u8 = 32;
const TAU_ACCEPT: u8 = 0x49;
const TAU_REJECT: u8 = 0x4b;
const UE: u64 = 0x3508_5200;
const KAMF: [u8; 32] = [0x85; 32];
/// The uplink COUNT of the last 5G NAS message, and the downlink COUNT to use next.
const UL_COUNT: u32 = 0x02ff;
const DL_COUNT: u32 = 0x0407;
const KSI: u8 = 5;
/// 128-NIA2.
const NIA2: u8 = 2;
/// The UE's PDN connection as its SMF gives it (TS 29.274 Table 7.3.6-2): EBI 6, APN "internet".
const PDN_CONNECTION: &str = "bQBjAEcACQAIaW50ZXJuZXRKAAQACi0AAkkAAQAGVwAJAIcAADUhwAACB10ALABJ\
                              AAEABlAAFgBhCQAAAAAAAAAAAAAAAAAAAAAAAAAAVwAJAYUAADUiwAACB0gACAAAAAPoAAAH0A==";

/// The uplink COUNT the AMF has of the UE.
fn count_at_the_amf() -> u32 {
    let ctx = amf_self();
    let guard = ctx.read().unwrap();
    guard.amf_ue_with_mut(UE, |ue| ue.ul_count).unwrap()
}

/// The UE, registered in 5GS with a PDU session at `smf`.
fn registered_in_5gs(smf: SocketAddr) -> Guti5gs {
    amf_context_init(64, 1024, 4096);
    let guti = Guti5gs {
        plmn_id: nextgcore_amfd::context::PlmnId {
            mcc1: 0,
            mcc2: 0,
            mcc3: 1,
            mnc1: 0,
            mnc2: 1,
            mnc3: 0x0f,
        },
        amf_region_id: 0xab,
        amf_set_id: 0x026d,
        amf_pointer: 0x2a,
        tmsi: 0x3508_5201,
    };
    let mut ue = AmfUe::new(UE, 1);
    ue.supi = Some("imsi-001010035085201".into());
    ue.current_guti = guti.clone();
    ue.kamf = KAMF;
    ue.knas_int = nextgcore_kdf_nas_5gs(2, NIA2, &KAMF);
    ue.selected_int_algorithm = NIA2;
    ue.security_context_available = true;
    ue.nas_ksi = KSI;
    (ue.ul_count, ue.ul_count_established) = (UL_COUNT, true);
    ue.dl_count = DL_COUNT;
    ue.assigned_ebis.push(AssignedEbi {
        ebi: 6,
        pdu_session_id: 1,
        arp: EbiArp {
            priority_level: 8,
            preempt_cap: "NOT_PREEMPT".into(),
            preempt_vuln: "PREEMPTABLE".into(),
        },
        revocation: None,
    });
    let ctx = amf_self();
    let guard = ctx.read().unwrap();
    guard.amf_ue_publish(&ue, 1, 1);
    let mut sess = guard.sess_add(UE, 1).unwrap();
    sess.sm_context_ref = Some("8520".into());
    sess.sm_context_resource_uri =
        Some(format!("http://{smf}/nsmf-pdusession/v1/sm-contexts/8520"));
    assert!(guard.sess_update(&sess));
    guti
}

/// The TAU REQUEST with the GUTI mapped from `guti`, protected by the UE with uplink COUNT `count`.
fn tau_request(guti: &Guti5gs, count: u32) -> Vec<u8> {
    let mut pdu = vec![0x17, 0, 0, 0, 0, count as u8, 0x07, 0x48, KSI << 4];
    pdu.extend([0x0b, 0xf6]);
    let mapped = nextgcore_nas::interworking::five_g_guti_to_eps_guti(
        &nextgcore_nas::fiveg::types::FiveGGuti {
            plmn_id: nextgcore_nas::common::types::PlmnId::new([0, 0, 1], [0, 1, 0], 2),
            amf_region_id: guti.amf_region_id,
            amf_set_id: guti.amf_set_id,
            amf_pointer: guti.amf_pointer,
            tmsi: guti.tmsi,
        },
    );
    let mut plmn = bytes::BytesMut::new();
    mapped.plmn_id.put_nas_octets(&mut plmn);
    pdu.extend(&plmn);
    pdu.extend(mapped.mme_gid.to_be_bytes());
    pdu.push(mapped.mme_code);
    pdu.extend(mapped.m_tmsi.to_be_bytes());
    // UE status: 5GMM-REGISTERED.
    pdu.extend([0x6d, 0x01, 0x02]);
    let knas_int = nextgcore_kdf_nas_5gs(2, NIA2, &KAMF);
    // NAS connection identifier 1, 3GPP access; uplink.
    let mac = nas_mac_calculate(NIA2, &knas_int, count, 1, 0, &pdu[5..]);
    pdu[1..5].copy_from_slice(&mac);
    pdu
}

fn downlink_nas(pdu: &g::S1AP_PDU) -> Option<Vec<u8>> {
    let g::S1AP_PDU::InitiatingMessage(g::InitiatingMessage {
        value: g::InitiatingMessageValue::Id_downlinkNASTransport(dl),
        ..
    }) = pdu
    else {
        return None;
    };
    dl.protocol_i_es.0.iter().find_map(|ie| match &ie.value {
        g::DownlinkNASTransportProtocolIEs_EntryValue::Id_NAS_PDU(nas) => Some(nas.0.clone()),
        _ => None,
    })
}

/// Switches N26 off, and removes the UE from the AMF, also after a failed test.
struct Moving;

impl Drop for Moving {
    fn drop(&mut self) {
        crate::n26_path::set_for_test(false);
        crate::n26_path::clear_pending_context_requests_for_test();
        let ctx = amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        for sess in guard.sess_list_for_ue(UE) {
            guard.sess_remove(sess.id);
        }
        guard.amf_ue_unpublish(UE);
    }
}

#[test]
fn an_idle_ue_moves_with_the_security_context_of_its_tau_request() {
    let _guard = lock_s11();
    // The stand-in SMF has no TLS.
    use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
    set_sbi_profile_override(SbiProfile::Dev);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_smf, smf) = runtime.block_on(nextgcore_sbi::test_support::sbi_server_on_free_port(
        |_: SbiRequest| async {
            let body = format!(r#"{{"ueEpsPdnConnection":"{PDN_CONNECTION}"}}"#);
            SbiResponse::with_status(200).with_body(body, "application/json")
        },
    ));
    let guti = registered_in_5gs(smf);
    let _moving = Moving;
    let any = "127.0.0.1:0".parse().unwrap();
    let amf = runtime
        .block_on(nextgcore_amfd::n26_path::N26Server::open(
            any,
            1,
            "127.0.0.1".parse().unwrap(),
        ))
        .unwrap();
    crate::n26_path::serve_for_test();
    crate::n26_path::set_for_test(true);

    // What the MME sends to the AMF passes here, and the answer goes to the MME's handler with the
    // context of this test.
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    relay
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut ctx = MmeContext::new();
    ctx.amf_n26 = relay.local_addr().unwrap().to_string().parse().unwrap();
    crate::moved_ue::clear_for_test();
    let (sgw, _route) = crate::idle_mode_tests::sgw(Default::default());
    ctx.sgwc_list = vec![sgw.local_addr().unwrap()];
    // An eNB id that no other test taps.
    let enb_at = "127.0.0.1:36412".parse().unwrap();
    let enb_id = (0..8520).map(|_| ctx.enb_add(enb_at)).last().unwrap();
    crate::s1ap_path::tap_enb_for_test(enb_id);
    // The TAU REQUEST on a new S1 connection, and the UE's MME context with the answer.
    let answer_to = |enb_ue_s1ap_id: u32, request: &[u8], cause: u8| {
        let enb_ue_id = ctx.enb_ue_add(enb_id, enb_ue_s1ap_id);
        crate::nas_dispatch::nas_eps_handle_uplink(
            &ctx,
            crate::nas_dispatch::UplinkNas {
                enb_ue_id,
                nas_pdu: request,
                s_tmsi: None,
            },
        );
        let (asked, _) = recv(&relay, CONTEXT_REQUEST);
        relay.send_to(&asked.encode(), amf.local_addr()).unwrap();
        let (answer, at) = recv(&relay, CONTEXT_RESPONSE);
        let given = answer.get_ie(nextgcore_gtp::v2::Gtp2IeType::Cause as u8, 0);
        assert_eq!(given.unwrap().value[0], cause);
        let seq = answer.header.sequence_number;
        crate::n26_path::handle_context_response(&ctx, &answer, seq, at);
        if cause == 16 {
            // The PDN connection goes to the Serving GW before the UE is answered (#3703).
            recv(&sgw, CREATE_SESSION_REQUEST);
            let mme_ue_id = ctx.enb_ue_find_by_id(enb_ue_id).unwrap().mme_ue_id;
            let sessions = ctx.mme_ue_find_by_id(mme_ue_id).unwrap().sess_list;
            let created = CreateSessionResponseData {
                cause: 16,
                sgw_s11_teid: 0x3508_5203,
                bearer_contexts: vec![BearerContextCreated {
                    ebi: 6,
                    cause: 16,
                    sgw_s1u_teid: 0x3508_5204,
                    ..Default::default()
                }],
                ..Default::default()
            };
            crate::moved_ue::answered(&ctx, sessions[0], Some(&created));
        }
        let nas = wait_pdu(enb_id, downlink_nas);
        let mme_ue_id = ctx.enb_ue_find_by_id(enb_ue_id).unwrap().mme_ue_id;
        (nas, ctx.mme_ue_find_by_id(mme_ue_id).unwrap())
    };

    // A changed request with the GUTI of the UE.
    let mut changed = tau_request(&guti, UL_COUNT + 1);
    changed[4] ^= 1;
    let (nas, ue) = answer_to(1, &changed, 92);
    assert_eq!(nas[..2], [0x07, TAU_REJECT]);
    assert!(!ue.security_context_available && ue.imsi_bcd.is_empty());
    assert_eq!(count_at_the_amf(), UL_COUNT);

    // The UE's: the overflow counter of its COUNT went on.
    let request = tau_request(&guti, UL_COUNT + 1);
    let (nas, ue) = answer_to(2, &request, 16);
    assert_eq!(count_at_the_amf(), UL_COUNT + 1);
    let kasme = nextgcore_kdf_kasme_prime(&KAMF, UL_COUNT + 1);
    assert_eq!((ue.kasme, ue.ul_count), (kasme, UL_COUNT + 1));
    assert_eq!((ue.nas_eps.mme_ksi.tsc, ue.nas_eps.mme_ksi.ksi), (1, KSI));
    assert_eq!(nas[7], TAU_ACCEPT, "{nas:02x?}");
    assert_eq!(nas[5], DL_COUNT as u8);
    let knas_int = nextgcore_kdf_nas_eps(2, NIA2, &kasme);
    let mac = nas_mac_calculate(NIA2, &knas_int, DL_COUNT, 0, 1, &nas[5..]);
    assert_eq!(nas[1..5], mac, "the MAC the UE calculates");

    // The same request again, on another connection.
    let (nas, ue) = answer_to(3, &request, 92);
    assert_eq!(nas[..2], [0x07, TAU_REJECT]);
    assert!(!ue.security_context_available && ue.imsi_bcd.is_empty());
    assert_eq!(count_at_the_amf(), UL_COUNT + 1);
}
