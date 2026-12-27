//! #3703: the PDN connections of a UE that came from 5GS, against the global context with a real
//! S11 socket, a stand-in Serving GW and the tapped S1 connection, as `idle_mode_tests` does.

use super::*;
use crate::context::{EpsTai, PlmnId};
use crate::gtp_path::{lock_s11, S11TestRoute};
use crate::idle_mode_tests::{ics, ics_nas_pdu, is_release_command, recv, sgw, wait_pdu};
use crate::n26_build::ContextResponseData;
use nextgcore_gtp::v2::xact::Gtp2XactConfig;
use nextgcore_gtp::v2::{
    Gtp2AmbrIe, Gtp2ApnIe, Gtp2BearerContextIe, Gtp2BearerQosIe, Gtp2CauseIe, Gtp2EbiIe,
    Gtp2FTeidIe, Gtp2Header, Gtp2Ie, Gtp2IeType, Gtp2IndicationIe, Gtp2Message, Gtp2MmContextIe,
    Gtp2PaaIe, Gtp2PdnConnectionIe,
};
use nextgcore_s1ap_gen::generated as g;
use std::net::{SocketAddr, UdpSocket};

const CREATE: u8 = 32;
const DELETE: u8 = 36;
const TAU_ACCEPT: u8 = 0x49;
const TAU_REJECT: u8 = 0x4b;
const KASME: [u8; 32] = [0x37; 32];
/// The COUNTs of the 5G context, which the mapped one goes on with.
const UL_COUNT: u32 = 0x0105;
const DL_COUNT: u32 = 0x0207;
/// The S11 TEID the stand-in Serving GW gives.
const SGW_TEID: u32 = 0x3703_0011;
const PGW: [u8; 4] = [10, 37, 0, 3];
const UE_IPV4: [u8; 4] = [10, 45, 37, 3];

struct Moved {
    mme_ue_id: u64,
    enb_ue_id: u64,
    enb_id: u64,
    imsi: String,
}

impl Moved {
    fn ue(&self) -> Option<crate::context::MmeUe> {
        mme_self().mme_ue_find_by_id(self.mme_ue_id)
    }

    /// The default EBIs of the PDN connections the UE has.
    fn connections(&self) -> Vec<u8> {
        let ctx = mme_self();
        let sessions = self.ue().map(|ue| ue.sess_list).unwrap_or_default();
        sessions
            .iter()
            .filter_map(|id| ctx.default_ebi(&ctx.sess_find_by_id(*id)?))
            .collect()
    }

    /// Every NAS message type the eNB got since the last call, for the UE.
    fn nas(&self) -> Vec<Vec<u8>> {
        crate::s1ap_path::take_tapped_for_test(self.enb_id)
            .iter()
            .filter_map(|pdu| downlink_nas(&nextgcore_s1ap_gen::decode(pdu).ok()?))
            .collect()
    }
}

impl Drop for Moved {
    fn drop(&mut self) {
        let ctx = mme_self();
        crate::network_detach::delete_pdn_connections_locally(ctx, self.mme_ue_id);
        ctx.mme_ue_remove(self.mme_ue_id);
        ctx.enb_ue_remove(self.enb_ue_id);
        clear_for_test();
        crate::gtp_path::clear_pending_creates_for_test();
    }
}

/// A PDN connection of the Context Response: the default bearer first in `ebis`. `pgw` is the PDN
/// GW's control plane TEID, 0 for none.
fn connection(ebis: &[u8], pgw: u32) -> Gtp2PdnConnectionIe {
    let mut pdn = Gtp2PdnConnectionIe::new();
    pdn.add_ie(Gtp2ApnIe::from_string(&format!("apn{}", ebis[0])).to_ie(0));
    pdn.add_ie(Gtp2Ie::from_slice(Gtp2IeType::IpAddress as u8, 0, &UE_IPV4));
    pdn.add_ie(Gtp2EbiIe::new(ebis[0]).to_ie(0));
    pdn.add_ie(Gtp2FTeidIe::new_ipv4(7, pgw, PGW).to_ie(0));
    // The default bearer need not be the first one in the list.
    for ebi in ebis.iter().rev() {
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(*ebi);
        let mut qos = Gtp2BearerQosIe::new(9, 1_000, 2_000, 300, 400);
        (qos.pl, qos.pci, qos.pvi) = (8, true, false);
        bearer.set_bearer_qos(&qos);
        bearer.set_fteid(1, &Gtp2FTeidIe::new_ipv4(5, pgw_u(*ebi), PGW));
        pdn.add_ie(bearer.to_ie(0));
    }
    pdn.add_ie(Gtp2AmbrIe::new(1_000, 2_000).to_ie(0));
    pdn
}

fn pgw_u(ebi: u8) -> u32 {
    0x3703_5000 + u32::from(ebi)
}

fn sgw_u(ebi: u8) -> u32 {
    0x3703_1000 + u32::from(ebi)
}

/// The UE `n` came from 5GS with `connections`; its context is installed.
fn installed(n: u32, connections: Vec<Gtp2PdnConnectionIe>) -> Moved {
    let ctx = mme_self();
    let enb_id = ctx.enb_add(format!("127.0.0.1:{}", 37030 + n).parse().unwrap());
    let enb_ue_id = ctx.enb_ue_add(enb_id, 0x37_0300 + n);
    let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
    ctx.enb_ue_associate_mme_ue(enb_ue_id, mme_ue_id);
    let tai = EpsTai {
        plmn_id: PlmnId::new("001", "01"),
        tac: 1,
    };
    (ctx.mme_ue_pool
        .write()
        .unwrap()
        .get_mut(&mme_ue_id)
        .unwrap())
    .tai = tai;
    let imsi = format!("0010100037030{n:02}");
    let data = ContextResponseData {
        cause: crate::n26_build::CAUSE_REQUEST_ACCEPTED,
        imsi_bcd: Some(imsi.clone()),
        mm_context: Some(Gtp2MmContextIe {
            kasme: KASME,
            ksi_asme: 3,
            nas_uplink_count: UL_COUNT,
            nas_downlink_count: DL_COUNT,
            used_nas_integrity_algorithm: 2,
            used_nas_cipher: 0,
            ..Default::default()
        }),
        pdn_connections: connections,
        amf_fteid: None,
    };
    crate::n26_path::install_transferred_context_for_test(ctx, mme_ue_id, &data).unwrap();
    let ue = Moved {
        mme_ue_id,
        enb_ue_id,
        enb_id,
        imsi,
    };
    crate::s1ap_path::tap_enb_for_test(enb_id);
    ue
}

fn start_now(ue: &Moved) -> MovedTau {
    let tau = MovedTau::for_test(ue.enb_ue_id);
    start(mme_self(), ue.mme_ue_id, tau);
    tau
}

fn setup() -> (UdpSocket, S11TestRoute) {
    mme_self().init();
    clear_for_test();
    crate::gtp_path::clear_pending_creates_for_test();
    sgw(Gtp2XactConfig::default())
}

fn ie(msg: &Gtp2Message, kind: Gtp2IeType, instance: u8) -> Vec<u8> {
    let ie = msg.get_ie(kind as u8, instance);
    ie.unwrap_or_else(|| panic!("IE {kind:?} at instance {instance}"))
        .value
        .to_vec()
}

fn bearers(msg: &Gtp2Message) -> Vec<Gtp2BearerContextIe> {
    let all = msg.ies.iter();
    all.filter(|ie| ie.ie_type == Gtp2IeType::BearerContext as u8 && ie.instance == 0)
        .map(|ie| Gtp2BearerContextIe::decode(&ie.value).unwrap())
        .collect()
}

fn lbi(msg: &Gtp2Message) -> u8 {
    ie(msg, Gtp2IeType::Ebi, 0)[0]
}

fn oi(msg: &Gtp2Message) -> bool {
    let indication = bytes::Bytes::from(ie(msg, Gtp2IeType::Indication, 0));
    Gtp2IndicationIe::decode(&indication).unwrap().oi
}

/// The Serving GW answers `request` with `cause`; `created` bearers have a user plane, the other
/// ones of the request not.
fn answer(sgw: &UdpSocket, request: &(Gtp2Message, SocketAddr), cause: u8, created: &[u8]) {
    let (msg, from) = request;
    let sender = bytes::Bytes::from(ie(msg, Gtp2IeType::FTeid, 0));
    let mme_teid = Gtp2FTeidIe::decode(&sender).unwrap().teid;
    let header = Gtp2Header::new(33, mme_teid, msg.header.sequence_number);
    let mut rsp = Gtp2Message::new(header);
    rsp.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    if cause == 16 {
        rsp.add_ie(Gtp2FTeidIe::new_ipv4(11, SGW_TEID, [10, 37, 0, 1]).to_ie(0));
        for asked in bearers(msg) {
            let ebi = asked.ebi().unwrap();
            let mut bearer = Gtp2BearerContextIe::new();
            bearer.set_ebi(ebi);
            let created = created.contains(&ebi);
            bearer.set_cause(&Gtp2CauseIe::new(if created { 16 } else { 73 }));
            if created {
                let sgw_u = Gtp2FTeidIe::new_ipv4(1, sgw_u(ebi), [10, 37, 0, 2]);
                bearer.set_fteid(0, &sgw_u);
            }
            rsp.add_bearer_context(0, &bearer);
        }
    }
    sgw.send_to(&rsp.encode(), from).unwrap();
}

/// Read `n` Create Session Requests, in the order of their default bearers.
fn creates(sgw: &UdpSocket, n: usize) -> Vec<(Gtp2Message, SocketAddr)> {
    let mut all: Vec<_> = (0..n).map(|_| recv(sgw, CREATE)).collect();
    all.sort_by_key(|(msg, _)| lbi(msg));
    all
}

fn nothing_more(sgw: &UdpSocket) {
    sgw.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut buf = [0u8; 2048];
    let got = sgw.recv_from(&mut buf);
    assert!(got.is_err(), "message type {} at the Serving GW", buf[1]);
    sgw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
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

/// The EPS bearer context status of a TAU ACCEPT that is protected as the UE expects it: with the
/// NAS keys of the mapped context and the next downlink COUNT.
fn accepted(nas: &[u8]) -> u16 {
    assert_eq!(nas[7], TAU_ACCEPT, "a TAU ACCEPT: {nas:02x?}");
    let knas_int = nextgcore_crypt::kdf::nextgcore_kdf_nas_eps(0x02, 2, &KASME);
    let mac = crate::nas_security::nas_mac_calculate(2, &knas_int, DL_COUNT, 0, 1, &nas[5..]);
    assert_eq!(nas[1..5], mac, "the MAC the UE calculates");
    let status = nas[8..].windows(4).find(|w| w[..2] == [0x57, 2]);
    let status = status.expect("an EPS bearer context status");
    u16::from(status[2]) | u16::from(status[3]) << 8
}

fn wait_accept(ue: &Moved) -> u16 {
    accepted(&wait_pdu(ue.enb_id, downlink_nas))
}

/// The issue: every PDN connection goes to the Serving GW with what it needs to reach the PDN GW,
/// all bearers included, and the UE is answered when all have an answer.
#[test]
fn every_pdn_connection_goes_to_the_serving_gw_before_the_accept_3703() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    // The dedicated bearer has the lower number: the AMF names the default one.
    let two = vec![connection(&[7, 5], 0xA7), connection(&[6], 0xA6)];
    let ue = installed(1, two);
    start_now(&ue);
    let asked = creates(&sgw, 2);
    for ((msg, _), (default, ebis)) in asked.iter().zip([(6, vec![6]), (7, vec![5, 7])]) {
        assert_eq!(msg.header.teid, Some(0), "no context at the Serving GW yet");
        assert_eq!(lbi(msg), default);
        assert!(oi(msg), "the Serving GW tells the PDN GW at once");
        let pgw = bytes::Bytes::from(ie(msg, Gtp2IeType::FTeid, 1));
        let pgw = Gtp2FTeidIe::decode(&pgw).unwrap();
        let teid = 0xA0 + u32::from(default);
        assert_eq!((pgw.interface_type, pgw.teid), (7, teid));
        assert_eq!(pgw.ipv4_addr, Some(PGW));
        let paa = bytes::Bytes::from(ie(msg, Gtp2IeType::Paa, 0));
        assert_eq!(Gtp2PaaIe::decode(&paa).unwrap().ipv4_addr, Some(UE_IPV4));
        let mut got = Vec::new();
        for bearer in bearers(msg) {
            let ebi = bearer.ebi().unwrap();
            let pgw = bearer.fteid(3).unwrap().expect("the PDN GW's user plane");
            assert_eq!((pgw.interface_type, pgw.teid), (5, pgw_u(ebi)));
            let qos = bearer.bearer_qos().unwrap().unwrap();
            assert_eq!((qos.qci, qos.pl, qos.pci, qos.pvi), (9, 8, true, false));
            assert_eq!((qos.mbr_ul, qos.mbr_dl), (1_000, 2_000));
            assert_eq!((qos.gbr_ul, qos.gbr_dl), (300, 400));
            got.push(ebi);
        }
        got.sort_unstable();
        assert_eq!(got, ebis);
    }
    answer(&sgw, &asked[0], 16, &[6]);
    let ctx = mme_self();
    // The context has bit/s, as after any other procedure: the eNB and the UE get these.
    let id = ctx.bearer_of_ue_by_ebi(ue.mme_ue_id, 5).unwrap();
    let qos = ctx.bearer_find_by_id(id).unwrap().qos;
    assert_eq!((qos.mbr.uplink, qos.mbr.downlink), (1_000_000, 2_000_000));
    assert_eq!((qos.gbr.uplink, qos.gbr.downlink), (300_000, 400_000));
    let has_user_plane = |ebi| {
        let id = ctx.bearer_of_ue_by_ebi(ue.mme_ue_id, ebi).unwrap();
        ctx.bearer_find_by_id(id).unwrap().sgw_s1u_teid == sgw_u(ebi)
    };
    wait_until("the first answer", || has_user_plane(6));
    assert!(ue.nas().is_empty(), "the other PDN connection is open");
    answer(&sgw, &asked[1], 16, &[5, 7]);
    assert_eq!(wait_accept(&ue), 1 << 5 | 1 << 6 | 1 << 7);
    assert!(has_user_plane(5) && has_user_plane(7));
    assert!(!waits(ue.mme_ue_id));
    assert_eq!(ctx.mme_ue_find_by_imsi(&ue.imsi), Some(ue.mme_ue_id));
    nothing_more(&sgw);
}

/// The active flag: the user plane comes with the TAU ACCEPT, under a K_eNB from the COUNT of
/// the TAU REQUEST, which a repeated one does not change.
#[test]
fn the_active_flag_brings_the_user_plane_with_the_accept_3703() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    let ue = installed(2, vec![connection(&[5], 0xA5)]);
    let tau = MovedTau {
        active_flag: true,
        ..MovedTau::for_test(ue.enb_ue_id)
    };
    start(mme_self(), ue.mme_ue_id, tau);
    let asked = creates(&sgw, 1);
    if let Some(ue) = (mme_self().mme_ue_pool.write().unwrap()).get_mut(&ue.mme_ue_id) {
        ue.ul_count += 3;
    }
    answer(&sgw, &asked[0], 16, &[5]);
    let ((erabs, key, _), nas) = wait_pdu(ue.enb_id, |pdu| Some((ics(pdu)?, ics_nas_pdu(pdu)?)));
    assert_eq!(erabs, [5]);
    assert_eq!(
        key,
        nextgcore_crypt::kdf::nextgcore_kdf_kenb(&KASME, UL_COUNT)
    );
    assert_eq!(accepted(&nas), 1 << 5);
}

/// A PDN connection the Serving GW refuses, one whose default bearer it does not create and one
/// without the PDN GW's address are given up; a dedicated bearer goes alone. The UE hears which
/// bearers are left, and a bearer it does not have itself is released.
#[test]
fn what_has_no_user_plane_is_given_up_3703() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    let ue = installed(
        3,
        vec![
            connection(&[5, 6], 0xA5),
            connection(&[7], 0xA7),
            connection(&[8, 9], 0xA8),
            connection(&[10], 0),
        ],
    );
    start_now(&ue);
    let asked = creates(&sgw, 3);
    answer(&sgw, &asked[0], 16, &[5]);
    answer(&sgw, &asked[1], 73, &[]);
    answer(&sgw, &asked[2], 16, &[9]);
    assert_eq!(wait_accept(&ue), 1 << 5);
    assert_eq!(ue.connections(), [5]);
    // The refused one was ended by the Serving GW; the one without default bearer exists there.
    let (delete, _) = recv(&sgw, DELETE);
    assert_eq!((lbi(&delete), oi(&delete)), (8, true));
    assert_eq!(delete.header.teid, Some(SGW_TEID));
    nothing_more(&sgw);
}

/// No PDN connection is left: the UE is refused with EMM cause #40, so it attaches anew, and
/// nothing of it stays.
#[test]
fn without_any_pdn_connection_the_ue_is_refused_3703() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    let ue = installed(4, vec![connection(&[5], 0xA5)]);
    start_now(&ue);
    answer(&sgw, &creates(&sgw, 1)[0], 72, &[]);
    let mut reject = None;
    wait_pdu(ue.enb_id, |pdu| {
        reject = reject.take().or_else(|| downlink_nas(pdu));
        is_release_command(pdu)
    });
    assert_eq!(reject.unwrap()[..3], [0x07, TAU_REJECT, 40]);
    assert!(ue.connections().is_empty());
}

/// The time is over: the UE is answered with what there is. The answer that comes later is for a
/// PDN connection nobody has, so it is deleted at both gateways, and a new PDN connection of the
/// UE waits until that is done.
#[test]
fn the_ue_does_not_wait_for_a_slow_serving_gw_3703() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    let ctx = mme_self();
    let two = vec![connection(&[5], 0xA5), connection(&[6], 0xA6)];
    let ue = installed(5, two);
    let tau = start_now(&ue);
    let asked = creates(&sgw, 2);
    answer(&sgw, &asked[0], 16, &[5]);
    wait_until("the first answer", || book().asked.len() == 1);
    expire(ctx, tau.received + LIMIT - Duration::from_millis(1));
    assert!(ue.nas().is_empty(), "still in time");
    expire(ctx, tau.received + LIMIT);
    assert_eq!(wait_accept(&ue), 1 << 5);
    assert_eq!(ue.connections(), [5]);

    let hold = || {
        let action = GtpCreateAction::UplinkNasTransport;
        crate::gtp_path::defer_create_while_replaced(&ue.imsi, ue.mme_ue_id, 0, 0, action)
    };
    assert!(hold(), "the late answer is to come");
    answer(&sgw, &asked[1], 16, &[6]);
    let (delete, from) = recv(&sgw, DELETE);
    assert_eq!((lbi(&delete), oi(&delete)), (6, true));
    assert_eq!(delete.header.teid, Some(SGW_TEID));
    assert!(hold(), "the deletion has no answer");
    assert_eq!(ue.connections(), [5], "the late one did not come back");
    let header = Gtp2Header::new(37, 0, delete.header.sequence_number);
    let mut done = Gtp2Message::new(header);
    done.add_ie(Gtp2CauseIe::new(16).to_ie(0));
    sgw.send_to(&done.encode(), from).unwrap();
    wait_until("nothing is held", || {
        crate::gtp_path::creates_held_for_test(&ue.imsi) == 0
    });
    assert!(!hold());
}

/// A Serving GW that is silent: when the retransmissions are over the UE has its answer.
#[test]
fn a_silent_serving_gw_gives_no_pdn_connection_3703() {
    let _guard = lock_s11();
    let _setup = setup();
    drop(_setup);
    let (_sgw, _route) = sgw(Gtp2XactConfig {
        t3_response: Duration::from_millis(50),
        n3_requests: 1,
        ..Default::default()
    });
    let ue = installed(6, vec![connection(&[5], 0xA5)]);
    start_now(&ue);
    let reject = wait_pdu(ue.enb_id, downlink_nas);
    assert_eq!(reject[..3], [0x07, TAU_REJECT, 40]);
    assert!(book().asked.is_empty());
}

/// The S1 connection is lost during the wait: the UE never heard that it is in EPS, so its PDN
/// connections end at both gateways and the context goes.
#[test]
fn a_lost_s1_connection_ends_the_pdn_connections_3703() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    let ue = installed(7, vec![connection(&[5], 0xA5)]);
    start_now(&ue);
    let asked = creates(&sgw, 1);
    mme_self().enb_ue_deassociate_mme_ue(ue.enb_ue_id, ue.mme_ue_id);
    mme_self().enb_ue_remove(ue.enb_ue_id);
    answer(&sgw, &asked[0], 16, &[5]);
    let (delete, _) = recv(&sgw, DELETE);
    assert_eq!((lbi(&delete), oi(&delete)), (5, true));
    wait_until("the context goes", || ue.ue().is_none());
}

/// The UE detaches during the wait: the PDN connection the Serving GW has is deleted at once, the
/// other one when its answer comes. No TAU ACCEPT follows.
#[test]
fn a_detach_during_the_wait_ends_every_pdn_connection_3703() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    let two = vec![connection(&[5], 0xA5), connection(&[6], 0xA6)];
    let ue = installed(8, two);
    start_now(&ue);
    let asked = creates(&sgw, 2);
    answer(&sgw, &asked[0], 16, &[5]);
    wait_until("the first answer", || book().asked.len() == 1);
    // A switch-off DETACH REQUEST, protected with the mapped context.
    let knas_int = nextgcore_crypt::kdf::nextgcore_kdf_nas_eps(0x02, 2, &KASME);
    let mut signed = vec![(UL_COUNT + 1) as u8, 0x07, 0x45, 0x09];
    signed.extend([
        0x0b, 0xf6, 0x00, 0xf1, 0x10, 0x00, 0x02, 0x01, 0, 0, 0x37, 0x03,
    ]);
    let mac = crate::nas_security::nas_mac_calculate(2, &knas_int, UL_COUNT + 1, 0, 0, &signed);
    let nas_pdu = [&[0x17][..], &mac, &signed].concat();
    crate::nas_dispatch::nas_eps_handle_uplink(
        mme_self(),
        crate::nas_dispatch::UplinkNas {
            enb_ue_id: ue.enb_ue_id,
            nas_pdu: &nas_pdu,
            s_tmsi: None,
        },
    );
    let (first, _) = recv(&sgw, DELETE);
    assert_eq!((lbi(&first), oi(&first)), (5, true));
    nothing_more(&sgw);
    assert!(!waits(ue.mme_ue_id));
    answer(&sgw, &asked[1], 16, &[6]);
    let (second, _) = recv(&sgw, DELETE);
    assert_eq!((lbi(&second), oi(&second)), (6, true));
    assert!(ue.nas().is_empty(), "no TAU ACCEPT");
}

/// A TAU REQUEST from 5GS with the active flag, as the UE protects it with its 5G context.
fn tau_request() -> Vec<u8> {
    let mut pdu = vec![0x17, 0xde, 0xad, 0xbe, 0xef, 0x06, 0x07, 0x48, 0x08];
    pdu.extend([
        0x0b, 0xf6, 0x00, 0xf1, 0x10, 0x00, 0x02, 0x01, 0, 0, 0x37, 0x03,
    ]);
    // UE status: 5GMM-REGISTERED.
    pdu.extend([0x6d, 0x01, 0x02]);
    pdu
}

/// A repeated TAU REQUEST changes nothing, neither while the old AMF is asked nor while the
/// Serving GW is.
#[test]
fn a_repeated_tau_request_starts_nothing_3703() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    let ctx = mme_self();
    let ue = installed(9, vec![connection(&[5], 0xA5)]);
    // As before the Context Response, where the MME has no security context.
    let secure = |on: bool| {
        let mut pool = ctx.mme_ue_pool.write().unwrap();
        pool.get_mut(&ue.mme_ue_id)
            .unwrap()
            .security_context_available = on;
    };
    let repeat = || {
        let uplink = crate::nas_dispatch::UplinkNas {
            enb_ue_id: ue.enb_ue_id,
            nas_pdu: &tau_request(),
            s_tmsi: None,
        };
        crate::nas_dispatch::nas_eps_handle_uplink(ctx, uplink);
        ue.nas()
    };
    secure(false);
    // N26 is off here, so a TAU REQUEST that is not taken for a repeated one is refused at once.
    assert_eq!(repeat().len(), 1, "the first one is worked on");
    let pending = crate::n26_path::PendingContextRequest {
        mme_ue_id: ue.mme_ue_id,
        tau: MovedTau::for_test(ue.enb_ue_id),
    };
    crate::n26_path::record_pending_context_request_for_test(0x3703, pending);
    assert!(repeat().is_empty(), "the old AMF is asked already");
    crate::n26_path::take_pending_context_request(0x3703);

    start_now(&ue);
    let asked = creates(&sgw, 1);
    assert!(repeat().is_empty(), "the Serving GW is asked already");
    secure(true);
    assert!(
        repeat().is_empty(),
        "protected with the 5G context, so discarded"
    );
    nothing_more(&sgw);
    answer(&sgw, &asked[0], 16, &[5]);
    assert_eq!(wait_accept(&ue), 1 << 5, "one answer");
}

/// The MME still had the UE from before: the older context goes, without a deletion that would
/// hit the PDN connection that moves. One that the UE does not have any more is deleted.
#[test]
fn an_older_context_of_the_ue_goes_3703() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    let ctx = mme_self();
    let two = vec![connection(&[5], 0xA5), connection(&[6], 0xA6)];
    let old = installed(10, two);
    start_now(&old);
    for asked in creates(&sgw, 2) {
        answer(&sgw, &asked, 16, &[5, 6]);
    }
    wait_accept(&old);
    let new = installed(10, vec![connection(&[7], 0xA5)]);
    assert!(old.ue().is_none());
    assert_eq!(ctx.mme_ue_find_by_imsi(&new.imsi), Some(new.mme_ue_id));
    let (delete, _) = recv(&sgw, DELETE);
    assert_eq!((lbi(&delete), oi(&delete)), (6, true));
    nothing_more(&sgw);
}

/// TS 33.501 §8.5.2 step 3: the old AMF gets the TAU REQUEST as the UE sent it, with the eKSI, the
/// NAS-MAC and the sequence number, which the AMF needs to verify it.
#[test]
fn the_old_amf_gets_the_tau_request_with_its_mac_3703() {
    use crate::n26_path::{serve_for_test, set_for_test};
    let _guard = lock_s11();
    let amf = UdpSocket::bind("127.0.0.1:0").unwrap();
    amf.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    serve_for_test();
    let mut ctx = MmeContext::default();
    ctx.amf_n26_list = vec![amf.local_addr().unwrap()];
    let enb_id = ctx.enb_add("127.0.0.1:37099".parse().unwrap());
    let enb_ue_id = ctx.enb_ue_add(enb_id, 0x37_0399);
    set_for_test(true);
    crate::nas_dispatch::nas_eps_handle_uplink(
        &ctx,
        crate::nas_dispatch::UplinkNas {
            enb_ue_id,
            nas_pdu: &tau_request(),
            s_tmsi: None,
        },
    );
    set_for_test(false);
    let (request, _) = recv(&amf, 130);
    crate::n26_path::clear_pending_context_requests_for_test();
    let complete = ie(&request, Gtp2IeType::CompleteRequestMessage, 0);
    assert_eq!(complete[0], 1, "a complete TAU request message");
    assert_eq!(complete[1..], tau_request());
}
