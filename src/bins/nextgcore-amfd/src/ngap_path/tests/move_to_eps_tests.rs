//! What the SMF is asked for when a UE moves to the EPS.

use super::handler_tests::record_session;
use super::handover_restriction_tests::retrieving_smf;
use super::*;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};

/// The SMF that has the SM context gives the PDN connection, also when another SMF would be
/// selected (#3405). That one is asked for a session without a record of its SMF only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_of_the_session_is_asked_3405() {
    const UE: u64 = 3_405_001;
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let asked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&asked);
    let (_selected, selected_at) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            sink.lock().unwrap().push(request.header.uri);
            async { SbiResponse::with_status(404) }
        })
        .await;
    let _env = SmfEnvGuard::acquire(selected_at.port()).await;
    crate::test_support::init_context();
    let (_serving, serving_port) = retrieving_smf().await;
    let mut server = test_ngap_server().await;

    let mut ue = crate::context::AmfUe::default();
    ue.id = UE;
    for (psi, smf_port) in [(1, Some(serving_port)), (2, None)] {
        let sm_ref = format!("ref-3405-{psi}");
        record_session(&mut server, UE, psi, &sm_ref, smf_port);
        ue.assigned_ebis.push(crate::context::AssignedEbi {
            ebi: 5 + psi,
            pdu_session_id: psi,
            arp: crate::context::EbiArp {
                priority_level: 8,
                preempt_cap: "NOT_PREEMPT".into(),
                preempt_vuln: "PREEMPTABLE".into(),
            },
        });
    }
    let n26 = crate::n26_path::N26Server::open("127.0.0.1:0".parse().unwrap(), 1).await;
    let given = n26.expect("N26").retrieve_pdn_connections(&ue).await;
    assert_eq!(given.len(), 1, "the PDN connection of session 1");
    let asked = asked.lock().unwrap();
    assert_eq!(
        *asked,
        ["/nsmf-pdusession/v1/sm-contexts/ref-3405-2/retrieve"]
    );
}

/// The TRACKING AREA UPDATE REQUEST of `eps_request_tests`, with the type octet of the Complete
/// Request Message, and K_ASME' of its COUNT 0x0106; both calculated by other programs.
#[rustfmt::skip]
const TAU: [u8; 25] = [
    1, 0x17, 0x42, 0x5f, 0x93, 0x01, 0x06,
    0x07, 0x48, 0x48,
    0x0b, 0xf6, 0x00, 0xf1, 0x10, 0x00, 0x02, 0x01, 0xc0, 0x35, 0x08, 0x52,
    0x6d, 0x01, 0x02,
];
#[rustfmt::skip]
const KASME: [u8; 32] = [
    0x79, 0x7d, 0x35, 0xd2, 0xeb, 0xac, 0xd1, 0xee, 0xe3, 0xa8, 0xcc, 0x23, 0x1c, 0xfd, 0xf2, 0x5e,
    0xa3, 0x56, 0x5d, 0xb3, 0xc9, 0x72, 0xa9, 0xa4, 0x6f, 0x6d, 0x77, 0xae, 0x1d, 0x24, 0x5b, 0xe0,
];

/// TS 33.501 §8.5.2: the context leaves the AMF only for a request that the UE protected with it,
/// also when the MME says that it validated the UE. K_ASME' and the uplink COUNT of the answer are
/// of that request, and the request is good once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_context_goes_to_the_mme_for_the_ues_own_request() {
    use nextgcore_gtp::v2 as gtp;
    const UE: u64 = 3_508_520;
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::test_support::init_context();
    let (_smf, smf_port) = retrieving_smf().await;
    let _env = SmfEnvGuard::acquire(smf_port).await;
    let mut server = test_ngap_server().await;
    record_session(&mut server, UE, 1, "ref-8520", Some(smf_port));

    let mut ue = crate::context::AmfUe::new(UE, 1);
    ue.supi = Some("imsi-001010000008520".into());
    ue.current_guti = crate::context::Guti5gs {
        // 001/01: the MNC has two digits.
        plmn_id: crate::context::PlmnId {
            mcc3: 1,
            mnc2: 1,
            mnc3: 0x0f,
            ..Default::default()
        },
        amf_region_id: 2,
        amf_set_id: 1,
        amf_pointer: 1,
        tmsi: 0x0035_0852,
    };
    ue.kamf = [0x5a; 32];
    ue.knas_int = nextgcore_crypt::kdf::nextgcore_kdf_nas_5gs(2, 2, &ue.kamf);
    ue.selected_int_algorithm = 2;
    ue.security_context_available = true;
    ue.nas_ksi = 4;
    ue.ul_count = 0x0105;
    ue.ul_count_established = true;
    ue.assigned_ebis.push(crate::context::AssignedEbi {
        ebi: 6,
        pdu_session_id: 1,
        arp: crate::context::EbiArp {
            priority_level: 8,
            preempt_cap: "NOT_PREEMPT".into(),
            preempt_vuln: "PREEMPTABLE".into(),
        },
    });
    let ctx = crate::context::amf_self();
    ctx.read().unwrap().amf_ue_publish(&ue, 1, 1);
    let count = || {
        let guard = ctx.read().unwrap();
        guard.amf_ue_with_mut(UE, |ue| ue.ul_count).unwrap()
    };
    let guti = nextgcore_nas::interworking::five_g_guti_to_eps_guti(
        &nextgcore_nas::fiveg::types::FiveGGuti {
            plmn_id: crate::gmm_build::to_nextgcore_plmn(&ue.current_guti.plmn_id),
            amf_region_id: 2,
            amf_set_id: 1,
            amf_pointer: 1,
            tmsi: 0x0035_0852,
        },
    );
    let mut guti_ie = bytes::BytesMut::new();
    guti.plmn_id.put_nas_octets(&mut guti_ie);
    guti_ie.extend_from_slice(&guti.mme_gid.to_be_bytes());
    guti_ie.extend_from_slice(&[guti.mme_code]);
    guti_ie.extend_from_slice(&guti.m_tmsi.to_be_bytes());

    let n26 = crate::n26_path::N26Server::open("127.0.0.1:0".parse().unwrap(), 1)
        .await
        .expect("N26");
    let mme = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ask = |seq: u32, request: Option<&[u8]>| {
        let header = gtp::Gtp2Header::new(gtp::Gtp2MessageType::ContextRequest as u8, 0, seq);
        let mut msg = gtp::Gtp2Message::new(header);
        msg.add_ie(gtp::Gtp2Ie::from_slice(
            gtp::Gtp2IeType::Guti as u8,
            0,
            &guti_ie,
        ));
        if let Some(request) = request {
            let complete = gtp::Gtp2IeType::CompleteRequestMessage as u8;
            msg.add_ie(gtp::Gtp2Ie::from_slice(complete, 0, request));
        }
        // MSV: "the new MME has successfully authenticated the UE" (TS 29.274 §8.12).
        let indication = gtp::Gtp2IeType::Indication as u8;
        msg.add_ie(gtp::Gtp2Ie::from_slice(indication, 0, &[0, 0, 1]));
        let (mme, n26) = (&mme, &n26);
        async move {
            mme.send_to(&msg.encode(), n26.local_addr()).await.unwrap();
            let mut buf = [0u8; 2048];
            let len = tokio::time::timeout(Duration::from_secs(10), mme.recv(&mut buf))
                .await
                .expect("a Context Response")
                .unwrap();
            let answer = bytes::Bytes::copy_from_slice(&buf[..len]);
            gtp::Gtp2Message::decode(&mut answer.clone()).unwrap()
        }
    };
    let cause = |msg: &gtp::Gtp2Message| {
        msg.get_ie(gtp::Gtp2IeType::Cause as u8, 0)
            .map(|ie| ie.value[0])
    };
    let mut other_key = TAU;
    other_key[9] = 0x38;
    let mut wrong_mac = TAU;
    wrong_mac[2] ^= 1;
    let plain = [&TAU[..1], &TAU[7..]].concat();
    let refusals = [None, Some(&plain[..]), Some(&other_key), Some(&wrong_mac)];
    for (seq, request) in (1..).zip(refusals) {
        let answer = ask(seq, request).await;
        assert_eq!(cause(&answer), Some(92), "User authentication failed");
        assert_eq!(answer.ies.len(), 1, "nothing but the cause");
        assert_eq!(count(), 0x0105);
    }

    let answer = ask(10, Some(&TAU)).await;
    assert_eq!(cause(&answer), Some(16));
    let mm = answer
        .get_ie(gtp::Gtp2IeType::MmContext as u8, 0)
        .expect("the MM Context");
    let mm = gtp::Gtp2MmContextIe::decode(&mm.value).unwrap();
    assert_eq!((mm.kasme, mm.nas_uplink_count), (KASME, 0x0106));
    assert_eq!((mm.ksi_asme, mm.used_nas_integrity_algorithm), (4, 2));
    assert_eq!(count(), 0x0106);

    let again = ask(11, Some(&TAU)).await;
    assert_eq!((cause(&again), again.ies.len()), (Some(92), 1));
    assert_eq!(count(), 0x0106);
}
