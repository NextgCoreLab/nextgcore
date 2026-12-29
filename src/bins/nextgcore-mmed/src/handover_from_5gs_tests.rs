//! #3706: a handover from 5GS, from the Forward Relocation Request to the TAU ACCEPT, with sockets
//! to a stand-in Serving GW and to the source AMF, whose messages the real AMF code builds and
//! reads, and with the tapped S1 connection of the target eNB.

use super::*;
use crate::context::{mme_self, MmeUe};
use crate::gtp_path::{lock_s11, S11TestRoute};
use crate::idle_mode_tests::{is_release_command, recv, wait_pdu};
use crate::moved_ue::tests as moved;
use crate::moved_ue::tests::{answer, bearers, creates, ie, lbi, nothing_more, oi, sgw_u};
use crate::s1ap_gen::test_codec::{builder, decode_s1ap_pdu};
use crate::s1ap_handler::{expire_handover_preparations, HANDOVER_PREPARATION_SUPERVISION};
use nextgcore_amfd::context::AmfUe;
use nextgcore_amfd::n26_build as amf_build;
use nextgcore_gtp::v2::xact::Gtp2XactConfig;
use nextgcore_gtp::v2::{
    Gtp2IeType, Gtp2IndicationIe, Gtp2Message, Gtp2MmContextIe, Gtp2PdnConnectionIe,
};
use nextgcore_s1ap::{Cause, CauseRadioNetwork, ErabAdmittedItem, HandoverRequest, S1apMessage};
use std::net::UdpSocket;

const CREATE: u8 = 32;
const MODIFY: u8 = 34;
const DELETE: u8 = 36;
const RELOCATION_RESPONSE: u8 = 134;
const COMPLETE_NOTIFICATION: u8 = 135;
const ACCEPTED: u8 = 16;
const REFUSED: u8 = n26_build::CAUSE_RELOCATION_FAILURE;
const PLMN: [u8; 3] = [0x00, 0xF1, 0x10];
const TAC: u16 = 0x0706;
const TO_TARGET: [u8; 3] = [0xA7, 0x37, 0x06];
const TO_SOURCE: [u8; 4] = [0xB7, 0x37, 0x06, 0x00];
const AMF_TEID: u32 = 0x3706_00AF;
const ENB_UE: u32 = 0x37_0601;

/// The source AMF, the MME's N26 socket, the Serving GW and the target eNB.
struct Rig {
    amf: UdpSocket,
    server: N26Server,
    sgw: UdpSocket,
    _route: S11TestRoute,
    enb_id: u64,
    macro_id: u32,
}

impl Rig {
    /// The eNB with `macro_id`, which no other test has.
    fn new(macro_id: u32) -> Self {
        let (sgw, _route) = moved::setup();
        crate::n26_path::serve_for_test();
        let ctx = mme_self();
        let enb_id = ctx.enb_add(format!("127.0.0.1:{}", macro_id & 0xffff).parse().unwrap());
        ctx.enb_set_s1_connected_for_test(enb_id, &PLMN, nextgcore_s1ap::EnbId::Macro(macro_id));
        crate::s1ap_path::tap_enb_for_test(enb_id);
        let amf = UdpSocket::bind("127.0.0.1:0").unwrap();
        amf.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let any = "127.0.0.1:0".parse().unwrap();
        Self {
            amf,
            server: N26Server::open(
                any,
                Gtp2XactConfig::default(),
                3,
                "127.0.0.1".parse().unwrap(),
            )
            .unwrap(),
            sgw,
            _route,
            enb_id,
            macro_id,
        }
    }

    fn request(&self, seq: u32, imsi: &str, connections: &[Gtp2PdnConnectionIe]) -> Gtp2Message {
        self.request_with(seq, imsi, connections, &mm_context(), &TO_TARGET)
    }

    fn request_with(
        &self,
        seq: u32,
        imsi: &str,
        connections: &[Gtp2PdnConnectionIe],
        mm: &Gtp2MmContextIe,
        container: &[u8],
    ) -> Gtp2Message {
        let connections: Vec<_> = connections.iter().map(|c| c.to_ie(0)).collect();
        amf_build::build_forward_relocation_request(
            seq,
            Some(imsi),
            &Gtp2FTeidIe::new_ipv4(
                nextgcore_amfd::n26_path::N26_AMF_GTP_C,
                AMF_TEID,
                [127, 0, 0, 1],
            ),
            mm,
            &connections,
            container,
            &amf_build::encode_enb_target_identification(
                &PLMN,
                nextgcore_amfd::ngap_types::NgEnbId::Macro(self.macro_id),
                TAC.to_be_bytes(),
            )
            .unwrap(),
            &PLMN,
        )
    }

    fn send(&self, request: &Gtp2Message) {
        self.amf
            .send_to(&request.encode(), self.server.local_addr())
            .unwrap();
    }

    /// A handover of `imsi` begins with the PDN connections of `ebis`.
    fn begin(&self, seq: u32, imsi: &str, ebis: &[&[u8]]) -> Vec<(Gtp2Message, SocketAddr)> {
        let connections: Vec<_> = ebis
            .iter()
            .map(|ebis| moved::connection(ebis, 0xA0 + u32::from(ebis[0])))
            .collect();
        self.send(&self.request(seq, imsi, &connections));
        creates(&self.sgw, ebis.len())
    }

    /// The octets of the next Forward Relocation Response.
    fn octets(&self) -> Vec<u8> {
        let mut buf = [0u8; 4096];
        loop {
            let (len, _) = self.amf.recv_from(&mut buf).expect("an answer");
            if buf[1] == RELOCATION_RESPONSE {
                return buf[..len].to_vec();
            }
        }
    }

    /// The next Forward Relocation Response, as the AMF reads it.
    fn response(&self, seq: u32) -> amf_build::ForwardRelocationResponseData {
        let msg = Gtp2Message::decode(&mut bytes::Bytes::from(self.octets())).unwrap();
        assert_eq!(msg.header.sequence_number, seq);
        assert_eq!(msg.header.teid, Some(AMF_TEID));
        amf_build::parse_forward_relocation_response(&msg).unwrap()
    }

    fn no_response(&self) {
        let wait = |ms| self.amf.set_read_timeout(Some(Duration::from_millis(ms)));
        wait(150).unwrap();
        let mut buf = [0u8; 64];
        assert!(self.amf.recv_from(&mut buf).is_err(), "type {}", buf[1]);
        wait(3000).unwrap();
    }

    fn handover_request(&self) -> HandoverRequest {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            for pdu in crate::s1ap_path::take_tapped_for_test(self.enb_id) {
                if let Ok(S1apMessage::HandoverRequest(request)) = decode_s1ap_pdu(&pdu) {
                    return request;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("no HANDOVER REQUEST");
    }

    fn uplink(&self, pdu: &[u8]) -> Vec<S1apSend> {
        crate::s1ap_handler::handle_s1ap_message(mme_self(), self.enb_id, pdu)
    }

    fn acknowledge(&self, mme_ue_s1ap_id: u32, ebis: &[u8]) -> Vec<S1apSend> {
        let admitted = ebis.iter().map(|ebi| ErabAdmittedItem {
            erab_id: *ebi,
            transport_layer_address: vec![10, 37, 6, 1],
            gtp_teid: enb_u(*ebi),
            dl_transport_layer_address: None,
            dl_gtp_teid: None,
            ul_transport_layer_address: None,
            ul_gtp_teid: None,
        });
        let msg = HandoverRequestAcknowledge {
            mme_ue_s1ap_id,
            enb_ue_s1ap_id: ENB_UE,
            erab_admitted_list: admitted.collect(),
            erab_failed_list: Vec::new(),
            target_to_source_container: TO_SOURCE.to_vec(),
        };
        self.uplink(&builder::build_handover_request_acknowledge(&msg).unwrap())
    }

    /// A preparation with an answer for the AMF: the PDN connection of EBI 6.
    fn prepared(&self, seq: u32, imsi: &str) -> MmeUe {
        let asked = self.begin(seq, imsi, &[&[6]]);
        answer(&self.sgw, &asked[0], ACCEPTED, &[6]);
        let request = self.handover_request();
        assert!(self.acknowledge(request.mme_ue_s1ap_id, &[6]).is_empty());
        assert_eq!(self.response(seq).cause, ACCEPTED);
        context(imsi)
    }

    /// The UE is on the eNB.
    fn notify(&self, mme_ue_s1ap_id: u32) -> Vec<S1apSend> {
        let msg = nextgcore_s1ap::HandoverNotify {
            mme_ue_s1ap_id,
            enb_ue_s1ap_id: ENB_UE,
            eutran_cgi: nextgcore_s1ap::EutranCgi {
                plmn_identity: PLMN,
                cell_identity: 0x37_0607,
            },
            tai: nextgcore_s1ap::Tai {
                plmn_identity: PLMN,
                tac: TAC + 1,
            },
        };
        self.uplink(&builder::build_handover_notify(&msg).unwrap())
    }

    /// The Serving GW is told to delete EBI `ebi`, and that the PDN GW does not hear of it.
    fn deleted_at_the_serving_gw_only(&self, ebi: u8) -> (Gtp2Message, SocketAddr) {
        let delete = recv(&self.sgw, DELETE);
        assert_eq!((lbi(&delete.0), oi(&delete.0)), (ebi, false));
        assert_eq!(delete.0.header.teid, Some(moved::SGW_TEID));
        delete
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let ctx = mme_self();
        let ues: Vec<u64> = {
            let pool = ctx.enb_ue_pool.read().unwrap_or_else(|e| e.into_inner());
            let here = pool.values().filter(|ue| ue.enb_id == self.enb_id);
            here.map(|ue| ue.mme_ue_id).collect()
        };
        for id in ues {
            crate::network_detach::delete_pdn_connections_locally(ctx, id);
            ctx.mme_ue_remove(id);
        }
        self.server.close();
        ctx.enb_remove(self.enb_id);
        crate::n26_path::clear_forward_relocation_sources_for_test();
        unanswered().clear();
        crate::moved_ue::clear_for_test();
        crate::gtp_path::clear_pending_creates_for_test();
    }
}

fn enb_u(ebi: u8) -> u32 {
    0x3706_E000 + u32::from(ebi)
}

/// The MM Context of the real AMF.
fn mm_context() -> Gtp2MmContextIe {
    let mut ue = AmfUe::new(0x3706, 1);
    ue.kamf = [0x36; 32];
    ue.nas_ksi = 3;
    ue.ul_count = 0x0106;
    ue.selected_enc_algorithm = 0;
    ue.selected_int_algorithm = 2;
    amf_build::build_handover_mm_context(&ue, 0x0206)
}

fn context(imsi: &str) -> MmeUe {
    let ctx = mme_self();
    let id = ctx.mme_ue_find_by_imsi(imsi).expect("the UE's context");
    ctx.mme_ue_find_by_id(id).unwrap()
}

/// Nothing of the UE is left here.
fn gone(ue: &MmeUe) {
    let ctx = mme_self();
    moved::wait_until("the context goes", || ctx.mme_ue_is_gone(ue.id));
    assert!(ctx.enb_ue_find_by_id(ue.enb_ue_id).is_none());
    assert!(!crate::n26_path::forward_relocation_in_flight(ue.id));
    assert!(!crate::moved_ue::waits(ue.id) && unanswered().get(&ue.id).is_none());
    let sessions = ctx.sess_pool.read().unwrap();
    assert!(sessions.values().all(|s| s.mme_ue_id != ue.id));
    let bearers = ctx.bearer_pool.read().unwrap();
    assert!(bearers.values().all(|b| b.mme_ue_id != ue.id));
}

fn is_release(sends: &[S1apSend]) -> bool {
    let decoded = |s: &S1apSend| nextgcore_s1ap_gen::decode(&s.pdu).unwrap();
    sends.len() == 1 && is_release_command(&decoded(&sends[0])).is_some()
}

/// The issue: the Serving GW and the target eNB have the UE's bearers before the AMF may send the
/// UE, and the AMF gets the eNB's container. When the UE is here, the AMF and the Serving GW hear
/// of it, and its TAU is answered from the context that is here already.
#[test]
fn a_handover_from_5gs_is_prepared_before_the_ue_comes_3706() {
    let _guard = lock_s11();
    let rig = Rig::new(0x3_7061);
    let imsi = "001010003706001";
    let connections = [
        moved::connection(&[7, 5], 0xA7),
        moved::connection(&[6], 0xA6),
    ];
    let request = rig.request(0x37061, imsi, &connections);
    rig.send(&request);
    let asked = creates(&rig.sgw, 2);
    for ((msg, _), default) in asked.iter().zip([6, 7]) {
        assert_eq!(lbi(msg), default);
        assert!(!oi(msg), "the PDN GW does not hear of a preparation");
        let pgw = bytes::Bytes::from(ie(msg, Gtp2IeType::FTeid, 1));
        let teid = Gtp2FTeidIe::decode(&pgw).unwrap().teid;
        assert_eq!(teid, 0xA0 + u32::from(default));
        // The TAI of the Target Identification; the cell is not known.
        let tai = [0x08, PLMN[0], PLMN[1], PLMN[2], 0x07, 0x06];
        assert_eq!(ie(msg, Gtp2IeType::Uli, 0), tai);
    }
    // The AMF repeats its request: nothing begins again.
    rig.send(&request);
    nothing_more(&rig.sgw);
    answer(&rig.sgw, &asked[0], ACCEPTED, &[6]);
    let mm = mm_context();
    let ue = context(imsi);
    assert!(ue.imsi_authenticated);
    assert_eq!((ue.nh, ue.nhcc), (mm.nh.unwrap(), 2));
    rig.no_response();
    let tapped = crate::s1ap_path::take_tapped_for_test(rig.enb_id);
    assert!(tapped.is_empty(), "the other PDN connection is open");

    answer(&rig.sgw, &asked[1], ACCEPTED, &[5, 7]);
    let to_enb = rig.handover_request();
    let kind = nextgcore_s1ap::HandoverType::FiveGsToEps;
    assert_eq!(to_enb.handover_type, kind);
    assert_eq!(to_enb.source_to_target_container, TO_TARGET);
    let security = &to_enb.security_context;
    assert_eq!(security.next_hop_chaining_count, 2, "as the AMF gave it");
    assert_eq!(Some(security.next_hop_parameter), mm.nh);
    let mut erabs: Vec<_> = (to_enb.erab_list.iter())
        .map(|e| (e.erab_id, e.gtp_teid))
        .collect();
    erabs.sort_unstable();
    assert_eq!(erabs, [5, 6, 7].map(|ebi| (ebi, sgw_u(ebi))));
    rig.no_response();

    assert!(rig
        .acknowledge(to_enb.mme_ue_s1ap_id, &[5, 6, 7])
        .is_empty());
    let octets = rig.octets();
    let msg = Gtp2Message::decode(&mut bytes::Bytes::from(octets.clone())).unwrap();
    let response = amf_build::parse_forward_relocation_response(&msg).unwrap();
    assert_eq!((msg.header.sequence_number, response.cause), (0x37061, 16));
    assert_eq!(response.target_to_source_container, Some(TO_SOURCE.into()));
    assert_eq!(response.mme_fteid.unwrap().teid, ue.id as u32);
    let mut ebis: Vec<_> = response.set_up_bearers.iter().map(|b| b.ebi).collect();
    ebis.sort_unstable();
    assert_eq!(ebis, [5, 6, 7]);
    // Repeated once more, the request gets the same answer, and a repeated acknowledge none.
    rig.send(&request);
    assert_eq!(rig.octets(), octets);
    assert!(rig
        .acknowledge(to_enb.mme_ue_s1ap_id, &[5, 6, 7])
        .is_empty());
    rig.no_response();
    nothing_more(&rig.sgw);

    assert!(rig.notify(to_enb.mme_ue_s1ap_id).is_empty());
    let (told, _) = recv(&rig.amf, COMPLETE_NOTIFICATION);
    assert_eq!(told.header.teid, Some(AMF_TEID));
    let (modify, _) = recv(&rig.sgw, MODIFY);
    let mut switched: Vec<_> = bearers(&modify)
        .iter()
        .map(|b| (b.ebi().unwrap(), b.fteid(0).unwrap().unwrap().teid))
        .collect();
    switched.sort_unstable();
    assert_eq!(switched, [5, 6, 7].map(|ebi| (ebi, enb_u(ebi))));
    let uli = ie(&modify, Gtp2IeType::Uli, 0);
    let cell = [0x18, 0x00, 0xF1, 0x10, 0x07, 0x07, 0x00, 0xF1, 0x10, 0x00];
    assert_eq!(uli[..10], cell, "where the UE is now");
    assert_eq!(uli[10..], [0x37, 0x06, 0x07]);
    // No limit is left.
    let ctx = mme_self();
    let later = Instant::now() + 2 * UE_LIMIT;
    assert!(expire_handover_preparations(ctx, later).is_empty());
    assert_eq!(context(imsi).id, ue.id);

    // The UE says that it was registered in 5GS, and nobody asks the AMF for the context again.
    let mut tau = vec![0x17, 0, 0, 0, 0, 0x07, 0x07, 0x48, 0xB0];
    tau.extend([
        0x0b, 0xf6, 0x00, 0xf1, 0x10, 0x00, 0x02, 0x01, 0, 0, 0x37, 0x06, 0x6d, 0x01, 0x02,
    ]);
    let say = |pdu: &[u8]| {
        let uplink = crate::nas_dispatch::UplinkNas {
            enb_ue_id: ue.enb_ue_id,
            nas_pdu: pdu,
            s_tmsi: None,
        };
        crate::nas_dispatch::nas_eps_handle_uplink(ctx, uplink);
    };
    // Only the one with the right MAC has an answer.
    for pdu in [&tau[..], &tau[6..]] {
        say(pdu);
        let tapped = crate::s1ap_path::take_tapped_for_test(rig.enb_id);
        assert!(tapped.is_empty());
    }
    let knas_int = nextgcore_crypt::kdf::nextgcore_kdf_nas_eps(0x02, 2, &mm.kasme);
    let mac = crate::nas_security::nas_mac_calculate(2, &knas_int, 0x0107, 0, 0, &tau[5..]);
    tau[1..5].copy_from_slice(&mac);
    say(&tau);
    let accept = wait_pdu(rig.enb_id, moved::downlink_nas);
    assert_eq!(accept[7], 0x49, "a TAU ACCEPT: {accept:02x?}");
    assert!(!crate::n26_path::context_response_to_come(ue.id));
}

/// What the target eNB does not admit is not in the AMF's answer, and the Serving GW hears of it
/// when the UE is here. A PDN connection counts as a whole when its default bearer is not admitted.
#[test]
fn bearers_that_the_enb_does_not_admit_are_left_out_3706() {
    let _guard = lock_s11();
    let rig = Rig::new(0x3_7062);
    let imsi = "001010003706002";
    let asked = rig.begin(0x37062, imsi, &[&[6, 8], &[7, 9], &[10]]);
    answer(&rig.sgw, &asked[0], ACCEPTED, &[6, 8]);
    answer(&rig.sgw, &asked[1], ACCEPTED, &[7, 9]);
    // The Serving GW does not take the third one.
    answer(&rig.sgw, &asked[2], 73, &[]);
    let to_enb = rig.handover_request();
    let mut erabs: Vec<_> = to_enb.erab_list.iter().map(|e| e.erab_id).collect();
    erabs.sort_unstable();
    assert_eq!(erabs, [6, 7, 8, 9]);
    // 7 is a default bearer, 8 is not.
    rig.acknowledge(to_enb.mme_ue_s1ap_id, &[6, 9]);
    let response = rig.response(0x37062);
    assert_eq!(response.cause, ACCEPTED);
    let ebis: Vec<_> = response.set_up_bearers.iter().map(|b| b.ebi).collect();
    assert_eq!(ebis, [6]);
    rig.notify(to_enb.mme_ue_s1ap_id);
    let (modify, _) = recv(&rig.sgw, MODIFY);
    let named = |instance: u8| {
        let kind = Gtp2IeType::BearerContext as u8;
        let of_kind = modify.ies.iter().filter(|ie| ie.ie_type == kind);
        let mut ebis: Vec<u8> = of_kind
            .filter(|ie| ie.instance == instance)
            .map(|ie| nextgcore_gtp::v2::Gtp2BearerContextIe::decode(&ie.value).unwrap())
            .map(|b| b.ebi().unwrap())
            .collect();
        ebis.sort_unstable();
        ebis
    };
    assert_eq!((named(0), named(1)), (vec![6], vec![7, 8, 9]));
}

/// A handover that this MME cannot take is refused, and nothing of it stays anywhere.
#[test]
fn a_handover_that_cannot_be_taken_is_refused_3706() {
    let _guard = lock_s11();
    let rig = Rig::new(0x3_7063);
    // The Serving GW takes no PDN connection.
    let imsi = "001010003706003";
    let asked = rig.begin(0x37063, imsi, &[&[6]]);
    let ue = context(imsi);
    answer(&rig.sgw, &asked[0], 73, &[]);
    let refused = |seq| {
        let response = rig.response(seq);
        assert_eq!(response.cause, REFUSED);
        assert!(response.target_to_source_container.is_none());
    };
    refused(0x37063);
    gone(&ue);
    nothing_more(&rig.sgw);
    let tapped = crate::s1ap_path::take_tapped_for_test(rig.enb_id);
    assert!(tapped.is_empty(), "the eNB is not asked");

    // The eNB refuses.
    let begin = |seq, imsi| {
        let asked = rig.begin(seq, imsi, &[&[6]]);
        answer(&rig.sgw, &asked[0], ACCEPTED, &[6]);
        (rig.handover_request().mme_ue_s1ap_id, context(imsi))
    };
    let (id, ue) = begin(0x37064, "001010003706004");
    let failure = nextgcore_s1ap::HandoverFailure {
        mme_ue_s1ap_id: id,
        cause: Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
    };
    let sent = rig.uplink(&builder::build_handover_failure(&failure).unwrap());
    assert!(sent.is_empty(), "the eNB has nothing to release");
    refused(0x37064);
    rig.deleted_at_the_serving_gw_only(6);
    gone(&ue);

    // The eNB admits no default bearer: it releases what it has.
    let (id, ue) = begin(0x37065, "001010003706005");
    assert!(is_release(&rig.acknowledge(id, &[9])));
    refused(0x37065);
    rig.deleted_at_the_serving_gw_only(6);
    gone(&ue);
    nothing_more(&rig.sgw);
}

/// The AMF has its answer in time, also when the Serving GW or the eNB is silent. After it the UE
/// has longer than the AMF and the gNB wait.
#[test]
fn a_preparation_has_a_limit_3706() {
    let _guard = lock_s11();
    let rig = Rig::new(0x3_7066);
    let ctx = mme_self();
    let after = |limit: Duration| {
        let early = limit - Duration::from_secs(1);
        assert!(expire_handover_preparations(ctx, Instant::now() + early).is_empty());
        rig.no_response();
        expire_handover_preparations(ctx, Instant::now() + limit)
    };
    // The Serving GW is silent; then its answer comes too late.
    let imsi = "001010003706006";
    let asked = rig.begin(0x37066, imsi, &[&[6]]);
    let ue = context(imsi);
    assert!(after(HANDOVER_PREPARATION_SUPERVISION).is_empty());
    assert_eq!(rig.response(0x37066).cause, REFUSED);
    gone(&ue);
    answer(&rig.sgw, &asked[0], ACCEPTED, &[6]);
    rig.deleted_at_the_serving_gw_only(6);

    // The eNB is silent; then its answer comes too late.
    let imsi = "001010003706007";
    let asked = rig.begin(0x37067, imsi, &[&[6]]);
    answer(&rig.sgw, &asked[0], ACCEPTED, &[6]);
    let id = rig.handover_request().mme_ue_s1ap_id;
    let ue = context(imsi);
    assert!(after(HANDOVER_PREPARATION_SUPERVISION).is_empty());
    assert_eq!(rig.response(0x37067).cause, REFUSED);
    rig.deleted_at_the_serving_gw_only(6);
    gone(&ue);
    let sent = rig.acknowledge(id, &[6]);
    assert_eq!(sent.len(), 1, "an ERROR INDICATION: the eNB releases it");
    assert!(!is_release(&sent));
    rig.no_response();

    // The UE never comes.
    let ue = rig.prepared(0x37068, "001010003706008");
    assert!(is_release(&after(UE_LIMIT)));
    rig.no_response();
    rig.deleted_at_the_serving_gw_only(6);
    gone(&ue);
    nothing_more(&rig.sgw);
}

/// The AMF cancels: the eNB and the Serving GW release, and the next handover of the UE waits until
/// the Serving GW has answered, since a repeated deletion could hit it.
#[test]
fn a_new_preparation_waits_for_the_end_of_the_old_one_3706() {
    let _guard = lock_s11();
    let rig = Rig::new(0x3_7069);
    let ctx = mme_self();
    let imsi = "001010003706009";
    let ue = rig.prepared(0x37069, imsi);
    let cancel = amf_build::build_relocation_cancel_request(0x3706A, Some(ue.id as u32), None);
    let at = rig.amf.local_addr().unwrap();
    let response = crate::n26_path::handle_relocation_cancel_request(ctx, &cancel, at);
    assert_eq!(response.header.teid, Some(AMF_TEID));
    assert_eq!(response.get_ie(2, 0).unwrap().value[0], ACCEPTED);
    wait_pdu(rig.enb_id, is_release_command);
    gone(&ue);
    let delete = rig.deleted_at_the_serving_gw_only(6);

    let connections = [moved::connection(&[6], 0xA6)];
    rig.send(&rig.request(0x3706B, imsi, &connections));
    moved::wait_until("held", || crate::gtp_path::creates_held_for_test(imsi) == 1);
    nothing_more(&rig.sgw);
    let settle = |delete: &(Gtp2Message, SocketAddr)| {
        crate::gtp_path::on_delete_session_settled(ctx, delete.0.header.sequence_number);
    };
    settle(&delete);
    let asked = creates(&rig.sgw, 1);

    // Another one while the first waits for the Serving GW: the AMF gave the first one up.
    let ue = context(imsi);
    rig.send(&rig.request(0x3706C, imsi, &connections));
    assert_eq!(rig.response(0x3706B).cause, REFUSED);
    gone(&ue);
    answer(&rig.sgw, &asked[0], ACCEPTED, &[6]);
    let delete = rig.deleted_at_the_serving_gw_only(6);
    nothing_more(&rig.sgw);
    settle(&delete);
    let asked = creates(&rig.sgw, 1);
    answer(&rig.sgw, &asked[0], ACCEPTED, &[6]);
    let id = rig.handover_request().mme_ue_s1ap_id;
    rig.acknowledge(id, &[6]);
    assert_eq!(rig.response(0x3706C).cause, ACCEPTED);

    // One that ends while it is held leaves nothing that a later one would wait for.
    let ue = context(imsi);
    end_and_send(ctx, ue.id, Why::Cancelled);
    let delete = rig.deleted_at_the_serving_gw_only(6);
    rig.send(&rig.request(0x3706D, imsi, &connections));
    moved::wait_until("held", || crate::gtp_path::creates_held_for_test(imsi) == 1);
    end_and_send(ctx, context(imsi).id, Why::Cancelled);
    assert_eq!(rig.response(0x3706D).cause, REFUSED);
    settle(&delete);
    nothing_more(&rig.sgw);
    assert!(!crate::moved_ue::late_answer_to_come(imsi));
}

/// The eNB releases the UE that it waits for, or its S1 connection is reset; or the UE attaches in
/// EPS meanwhile. The UE's PDN connections are in 5GS, so the PDN GW does not hear of it.
#[test]
fn a_preparation_ends_with_its_s1_connection_or_context_3706() {
    let _guard = lock_s11();
    let rig = Rig::new(0x3_706E);
    let ctx = mme_self();
    let s1ap_id = |ue: &MmeUe| {
        let enb_ue = ctx.enb_ue_find_by_id(ue.enb_ue_id).unwrap();
        enb_ue.mme_ue_s1ap_id
    };
    let ue = rig.prepared(0x3706E, "001010003706014");
    let request = nextgcore_s1ap::UeContextReleaseRequest {
        mme_ue_s1ap_id: s1ap_id(&ue),
        enb_ue_s1ap_id: ENB_UE,
        cause: Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
    };
    let sent = crate::s1ap_handler::handle_ue_context_release_request(ctx, rig.enb_id, &request);
    assert!(is_release(&sent));
    rig.deleted_at_the_serving_gw_only(6);
    gone(&ue);

    let imsi = "001010003706015";
    let asked = rig.begin(0x3706F, imsi, &[&[6]]);
    answer(&rig.sgw, &asked[0], ACCEPTED, &[6]);
    rig.handover_request();
    let ue = context(imsi);
    let reset = nextgcore_s1ap::Reset {
        cause: Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
        reset_type: nextgcore_s1ap::ResetType::S1Interface,
    };
    crate::s1ap_handler::handle_reset(ctx, rig.enb_id, &reset);
    assert_eq!(rig.response(0x3706F).cause, REFUSED);
    rig.deleted_at_the_serving_gw_only(6);
    gone(&ue);

    let ue = rig.prepared(0x37070, "001010003706016");
    crate::nas_dispatch::end_context(ctx, &ue);
    wait_pdu(rig.enb_id, is_release_command);
    rig.deleted_at_the_serving_gw_only(6);
    gone(&ue);

    // Whatever else removes the context: the AMF does not wait for an answer.
    let imsi = "001010003706017";
    rig.begin(0x37071, imsi, &[&[6]]);
    let ue = context(imsi);
    crate::network_detach::delete_pdn_connections_locally(ctx, ue.id);
    ctx.enb_ue_remove(ue.enb_ue_id);
    ctx.mme_ue_remove(ue.id);
    assert_eq!(rig.response(0x37071).cause, REFUSED);
    gone(&ue);
}

/// A request without what the handover needs is refused before anything is asked for: the IMSI that
/// the UE is authenticated for, the {NH, NCC} pair, the source to target container. The Context
/// Response of a TAU needs that IMSI too.
#[test]
fn a_context_without_what_it_needs_is_refused_3706() {
    let _guard = lock_s11();
    let rig = Rig::new(0x3_7072);
    let ctx = mme_self();
    let imsi = "001010003706018";
    let connections = [moved::connection(&[6], 0xA6)];
    let before = ctx.mme_ue_pool.read().unwrap().len();
    let without_imsi = |mut msg: Gtp2Message| {
        msg.ies.retain(|ie| ie.ie_type != Gtp2IeType::Imsi as u8);
        msg
    };
    let not_authenticated = |mut msg: Gtp2Message| {
        msg.ies
            .retain(|ie| ie.ie_type != Gtp2IeType::Indication as u8);
        let mut buf = bytes::BytesMut::new();
        let indication = Gtp2IndicationIe {
            uimsi: true,
            ..Default::default()
        };
        indication.encode(&mut buf, 0);
        msg.add_ie(nextgcore_gtp::v2::Gtp2Ie::decode(&mut buf.freeze()).unwrap());
        msg
    };
    let good = |seq| rig.request(seq, imsi, &connections);
    let mut no_nh = mm_context();
    (no_nh.nhi, no_nh.nh) = (false, None);
    let requests = [
        (without_imsi(good(0x37072)), REFUSED),
        (not_authenticated(good(0x37073)), REFUSED),
        (
            rig.request_with(0x37074, imsi, &connections, &no_nh, &TO_TARGET),
            n26_build::CAUSE_MANDATORY_IE_INCORRECT,
        ),
        (
            rig.request_with(0x37075, imsi, &connections, &mm_context(), &[]),
            n26_build::CAUSE_CONDITIONAL_IE_MISSING,
        ),
    ];
    for (request, cause) in &requests {
        rig.send(request);
        assert_eq!(rig.response(request.header.sequence_number).cause, *cause);
    }
    nothing_more(&rig.sgw);
    assert_eq!(ctx.mme_ue_pool.read().unwrap().len(), before);
    assert!(ctx.mme_ue_find_by_imsi(imsi).is_none());

    let mut response = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(131, 0, 1));
    response.add_ie(nextgcore_gtp::v2::Gtp2CauseIe::new(16).to_ie(0));
    response.ies.extend(good(1).ies);
    let imsi_of = |msg| n26_build::parse_context_response(&msg).unwrap().imsi_bcd;
    assert_eq!(imsi_of(response.clone()).as_deref(), Some(imsi));
    assert_eq!(imsi_of(not_authenticated(response.clone())), None);
    let data = n26_build::parse_context_response(&without_imsi(response)).unwrap();
    let id = ctx.mme_ue_add(crate::context::NEXTGCORE_INVALID_POOL_ID);
    let installed = crate::n26_path::install_transferred_context_for_test(ctx, id, &data);
    assert!(installed.is_err());
    let ue = ctx.mme_ue_find_by_id(id).unwrap();
    ctx.mme_ue_remove(id);
    assert!(!ue.security_context_available && ue.sess_list.is_empty());
}

/// The cache of answers is for the same message only (TS 29.274 §7.6): another initial message
/// with the sequence number of the Forward Relocation Request is worked on. One for a relocation
/// that this MME does not know gets "Context not found" at TEID 0 (§5.5.2).
#[test]
fn the_cache_answers_only_its_own_message_type_and_an_unknown_notification_is_refused() {
    let _guard = lock_s11();
    let rig = Rig::new(0x3_7076);
    rig.prepared(0x37076, "001010003706019");
    rig.send(
        &nextgcore_amfd::n26_eps_to_5gs::build_forward_relocation_complete_notification(
            0x37076,
            0x3706_DEAD,
        ),
    );
    let (told, _) = recv(&rig.amf, 136);
    assert_eq!(told.header.sequence_number, 0x37076);
    assert_eq!(told.header.teid, Some(0));
    let cause = told.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value[0];
    assert_eq!(cause, n26_build::CAUSE_CONTEXT_NOT_FOUND);
}

/// The TAU REQUEST of a UE that the handover brought, with the uplink COUNT `count` (0x0107 is the
/// first one).
fn tau_after_handover(count: u32) -> Vec<u8> {
    let mut tau = vec![0x17, 0, 0, 0, 0, count as u8, 0x07, 0x48, 0xB0];
    tau.extend([
        0x0b, 0xf6, 0x00, 0xf1, 0x10, 0x00, 0x02, 0x01, 0, 0, 0x37, 0x06, 0x6d, 0x01, 0x02,
    ]);
    let kasme = mm_context().kasme;
    let knas_int = nextgcore_crypt::kdf::nextgcore_kdf_nas_eps(0x02, 2, &kasme);
    let mac = crate::nas_security::nas_mac_calculate(2, &knas_int, count, 0, 0, &tau[5..]);
    tau[1..5].copy_from_slice(&mac);
    tau
}

/// #3786: after a handover the TAU that ends it brings the subscription. One that fails its check
/// asks nothing, and a repeated one asks once.
#[test]
fn the_tau_after_a_handover_brings_the_subscription_3786() {
    use crate::moved_subscription::tests::{accepts, asked, fails, hss};
    use crate::moved_subscription::{expire, on_answer};
    let _guard = lock_s11();
    let ctx = mme_self();
    for (n, answer_of_hss) in [
        (1u32, Some(accepts(&["corp", "ims"]))),
        (2, Some(fails(0, Some(5421)))),
        (3, Some(fails(3004, None))),
        (4, None),
    ] {
        let rig = Rig::new(0x3_7860 + n);
        let imsi = format!("00101000378600{n}");
        for request in rig.begin(0x3_7860 + n, &imsi, &[&[5], &[6]]) {
            let ebi = lbi(&request.0);
            answer(&rig.sgw, &request, ACCEPTED, &[ebi]);
        }
        let to_enb = rig.handover_request();
        rig.acknowledge(to_enb.mme_ue_s1ap_id, &[5, 6]);
        rig.notify(to_enb.mme_ue_s1ap_id);
        recv(&rig.sgw, MODIFY);
        let ue = context(&imsi);
        hss().insert(ue.id, Vec::new());
        let say = |pdu: &[u8]| {
            let uplink = crate::nas_dispatch::UplinkNas {
                enb_ue_id: ue.enb_ue_id,
                nas_pdu: pdu,
                s_tmsi: None,
            };
            crate::nas_dispatch::nas_eps_handle_uplink(ctx, uplink);
        };
        let mut wrong = tau_after_handover(0x0107);
        wrong[1] ^= 1;
        say(&wrong);
        say(&wrong[6..]);
        assert!(asked(ue.id).is_empty());

        say(&tau_after_handover(0x0107));
        let numbers = asked(ue.id);
        assert_eq!(numbers.len(), 1);
        say(&tau_after_handover(0x0108));
        assert_eq!(asked(ue.id), numbers);
        assert!(crate::s1ap_path::take_tapped_for_test(rig.enb_id).is_empty());

        let refused = n == 2;
        match answer_of_hss {
            Some(ula) => on_answer(ctx, ue.id, numbers[0], Ok(ula)),
            None => expire(ctx, Instant::now() + crate::moved_ue::LIMIT),
        }
        let nas = wait_pdu(rig.enb_id, moved::downlink_nas);
        let now = ctx.mme_ue_find_by_id(ue.id).unwrap();
        if refused {
            assert_eq!(nas, [0x07, 0x4b, 15]);
            let mut deleted = [recv(&rig.sgw, DELETE).0, recv(&rig.sgw, DELETE).0]
                .map(|delete| (lbi(&delete), oi(&delete)));
            deleted.sort_unstable();
            assert_eq!(deleted, [(5, false), (6, false)]);
            assert!(now.sess_list.is_empty());
        } else {
            assert_eq!(nas[7], 0x49, "a TAU ACCEPT: {nas:02x?}");
            assert_eq!(now.session.len(), if n == 1 { 2 } else { 0 });
            assert_eq!(now.sess_list, ue.sess_list);
        }
        assert!(!crate::moved_ue::waits(ue.id));
        hss().remove(&ue.id);
    }
}
