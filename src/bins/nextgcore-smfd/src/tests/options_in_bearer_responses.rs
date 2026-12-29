//! #3827: the SGW-C passes on the protocol configuration options that a UE puts in its answer to
//! an EPS bearer context request. The bearer is the same with them.

use super::*;
use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2CauseIe, Gtp2FTeidIe, Gtp2Header};

const UE_REFUSES: u8 = 88;

/// The answer of the SGW-C to `asked`, for the bearer 6, with the options.
async fn answers(
    sgw: &Sgw,
    asked: &Gtp2Message,
    teid: u32,
    cause: u8,
    options: Option<(Gtp2IeType, &[u8])>,
) {
    let kind = asked.header.message_type + 1;
    let mut msg = Gtp2Message::new(Gtp2Header::new(kind, teid, asked.header.sequence_number));
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    let mut bearer = Gtp2BearerContextIe::new();
    bearer.set_ebi(6);
    bearer.set_cause(&Gtp2CauseIe::new(cause));
    if asked.header.message_type == kind::CREATE_BEARER_REQUEST && cause == 16 {
        let (sgw_teid, address) = SGW_U_OF_6;
        bearer.set_fteid(2, &Gtp2FTeidIe::new_ipv4(4, sgw_teid, address.octets()));
    }
    msg.add_bearer_context(0, &bearer);
    if let Some((ie, contents)) = options {
        msg.add_ie(Gtp2Ie::from_slice(ie as u8, 0, contents));
    }
    sgw.send(&msg).await;
}

/// The packet filters of the bearer 6.
fn filters(answer: &Gtp2Message) -> usize {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let bearer = ctx.bearer_find_by_ebi(at(answer).id, 6);
    bearer.map_or(0, |b| b.pf_ids.len())
}

/// Refused and accepted Create, Update and Delete Bearer Responses, without options, with the
/// 5GSM cause of a UE in a PCO, and with an extended PCO that is longer than a PCO can be.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn options_change_nothing_in_a_bearer_response_3827() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let _port = SgwPort::of(&sgw);
    sgw.pgw.set_local_pcc_rules(vec![rule(&[FROM_ANY])]);
    let long = [&[0x80, 0, 0x22, 1, 83, 0xff, 0, 255][..], &[7; 255]].concat();
    let cases = [
        (0xb1, None),
        (0xb2, Some((Gtp2IeType::Pco, &[0x80, 0, 0x22, 1, 83][..]))),
        (0xb3, Some((Gtp2IeType::Epco, &long[..]))),
    ];
    for (ue, options) in cases {
        // Create Bearer Response: no bearer, and with another connection the bearer 6.
        let answer = sgw.create(ue, IPV4, true, SGW_U, &PCO).await;
        let teid = teid_of(&answer);
        let asked = sgw.is_asked().await;
        assert_eq!(asked.header.message_type, kind::CREATE_BEARER_REQUEST);
        assert_eq!(at(&answer).bearer_ids.len(), 2);
        answers(&sgw, &asked, teid, UE_REFUSES, options).await;
        until("the bearer is gone", || at(&answer).bearer_ids.len() == 1).await;
        sgw.delete(teid).await;

        let answer = sgw.create(ue, IPV4, true, SGW_U, &PCO).await;
        let teid = teid_of(&answer);
        let asked = sgw.is_asked().await;
        answers(&sgw, &asked, teid, 16, options).await;
        until("bearer 6 is active", || {
            flow_of_6(&answer) == Some(QFI_OF_6)
        })
        .await;
        assert_eq!(filters(&answer), 1);

        // Update Bearer Response.
        let fill = |msg: &mut Gtp2Message| command(msg, Some(6), op::ADD_PACKET_FILTERS, FROM_V4);
        let asked = sgw.ask(kind::BEARER_RESOURCE_COMMAND, teid, fill).await;
        assert_eq!(asked.header.message_type, kind::UPDATE_BEARER_REQUEST);
        answers(&sgw, &asked, teid, UE_REFUSES, options).await;
        assert!(sgw.has_no_request().await);
        assert_eq!(filters(&answer), 1);
        let asked = sgw.ask(kind::BEARER_RESOURCE_COMMAND, teid, fill).await;
        assert_eq!(asked.header.message_type, kind::UPDATE_BEARER_REQUEST);
        answers(&sgw, &asked, teid, 16, options).await;
        until("the new filter is there", || filters(&answer) == 2).await;

        // Delete Bearer Response.
        let fill = |msg: &mut Gtp2Message| {
            let mut bearer = Gtp2BearerContextIe::new();
            bearer.set_ebi(6);
            msg.add_bearer_context(0, &bearer);
        };
        let asked = sgw.ask(kind::DELETE_BEARER_COMMAND, teid, fill).await;
        assert_eq!(asked.header.message_type, kind::DELETE_BEARER_REQUEST);
        assert_eq!(flow_of_6(&answer), Some(QFI_OF_6));
        answers(&sgw, &asked, teid, 16, options).await;
        until("bearer 6 is gone", || flow_of_6(&answer).is_none()).await;
        assert_eq!(at(&answer).bearer_ids.len(), 1);
        sgw.delete(teid).await;
    }
}
