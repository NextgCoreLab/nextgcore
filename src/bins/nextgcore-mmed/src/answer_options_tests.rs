//! #3827: the protocol configuration options in the UE's answer to an EPS bearer context request
//! go to the Serving GW (TS 29.274 Tables 7.2.4-1, 7.2.10.2-1, 7.2.16-1).

use super::*;
use nextgcore_gtp::v2::{Gtp2EbiIe, Gtp2Header, Gtp2Ie, ProtocolOptions};

const CREATE: u8 = 96;
const UPDATE: u8 = 98;
const DELETE: u8 = 100;

/// The container 0022H, the 5GSM cause of the UE (TS 24.008 §10.5.6.3).
const CAUSE_83: [u8; 5] = [0x80, 0, 0x22, 1, 83];
const CAUSE_84: [u8; 5] = [0x80, 0, 0x22, 1, 84];

fn pco(contents: &[u8]) -> Vec<u8> {
    [&[0x27, contents.len() as u8], contents].concat()
}

fn epco(contents: &[u8]) -> Vec<u8> {
    let len = (contents.len() as u16).to_be_bytes();
    [&[0x7b, len[0], len[1]], contents].concat()
}

/// A Serving GW and an attached UE.
struct Setup {
    _guard: std::sync::MutexGuard<'static, ()>,
    sgw: UdpSocket,
    route: crate::gtp_path::S11TestRoute,
    ue: Ue,
}

fn setup(tac: u16) -> Setup {
    let _guard = lock_s11();
    crate::bearer_activation::clear_for_test();
    crate::bearer_deactivation::clear_for_test();
    let (sgw, route) = sgw(Gtp2XactConfig::default());
    let ue = attached(tac);
    crate::s1ap_path::tap_enb_for_test(ue.enb_id);
    Setup {
        _guard,
        sgw,
        route,
        ue,
    }
}

impl Setup {
    fn request(&self, raw: &[u8]) {
        let mme = self.route.server.local_addr();
        self.sgw.send_to(raw, mme).unwrap();
    }

    /// The UE answers with `head` (the message type, and the cause of a reject) and `optional`.
    fn answers(&self, ebi: u8, head: &[u8], optional: &[u8]) {
        ue_esm(&self.ue, ebi, &[head, optional].concat());
    }

    /// The cause and the PCO and ePCO IEs of the next message of `msg_type`.
    fn response(&self, msg_type: u8) -> (u8, Vec<(u8, Vec<u8>)>) {
        let (rsp, _) = recv(&self.sgw, msg_type);
        let cause = rsp.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value[0];
        let kinds = [Gtp2IeType::Pco as u8, Gtp2IeType::Epco as u8];
        let options = rsp.ies.iter().filter(|ie| kinds.contains(&ie.ie_type));
        let options = options.map(|ie| (ie.ie_type, ie.value.to_vec()));
        (cause, options.collect())
    }
}

/// Create Bearer Request for `n` bearers.
fn create_request(teid: u32, seq: u32, n: usize) -> Vec<u8> {
    let raw = cbr(teid, seq);
    let mut m = Gtp2Message::decode(&mut bytes::Bytes::from(raw)).unwrap();
    let bc = m.bearer_context(0).unwrap().unwrap();
    for _ in 1..n {
        m.add_bearer_context(0, &bc);
    }
    m.encode().to_vec()
}

/// Delete Bearer Request for dedicated bearers.
fn delete_request(teid: u32, seq: u32, ebis: &[u8]) -> Vec<u8> {
    let mut m = Gtp2Message::new(Gtp2Header::new(99, teid, seq));
    for ebi in ebis {
        m.add_ie(Gtp2EbiIe::new(*ebi).to_ie(1));
    }
    m.encode().to_vec()
}

/// An ACCEPT and a REJECT of each procedure, with a PCO, an ePCO, both or none.
#[test]
fn the_options_of_the_ue_are_in_the_response_3827() {
    let s = setup(0x3827);
    let teid = s.ue.local_teid;
    let long = [
        &[0x80, 0, 0x22, 1, 83, 0xff, 0, 255][..],
        &[7; 255],
        &[0; 90],
    ]
    .concat();
    let cases: [(Vec<u8>, Vec<(u8, Vec<u8>)>); 4] = [
        (pco(&CAUSE_83), vec![(78, CAUSE_83.to_vec())]),
        (epco(&long), vec![(197, long.clone())]),
        (
            [pco(&CAUSE_83), epco(&CAUSE_84)].concat(),
            vec![(197, CAUSE_84.to_vec())],
        ),
        (vec![], vec![]),
    ];
    let mut seq = 0x3_8270;
    for (optional, options) in cases {
        seq += 0x10;
        // Refused, then accepted: the bearer 6 stays for what follows.
        for (n, head, cause) in [(0, &[0xc7, 31][..], 88), (1, &[0xc6], 16)] {
            s.request(&cbr(teid, seq + n));
            let ebi = wait_pdu(s.ue.enb_id, erab_setup)[0].0;
            erab_setup_response(&s.ue, &[ebi], &[]);
            s.answers(ebi, head, &optional);
            assert_eq!(s.response(CREATE), (cause, options.clone()));
        }
        let ctx = mme_self();
        let ebi = (6..=15).find(|e| ctx.bearer_find_by_ebi(s.ue.mme_ue_id, *e).is_some());
        let ebi = ebi.expect("the accepted bearer");
        for (n, head, cause) in [(2, &[0xcb, 31][..], 88), (3, &[0xca], 16)] {
            s.request(&ubr(teid, seq + n, ebi, true, false, Some(1000)));
            wait_pdu(s.ue.enb_id, erab_modify);
            s.answers(ebi, head, &optional);
            erab_modify_response(&s.ue, &[ebi]);
            assert_eq!(s.response(UPDATE), (cause, options.clone()));
        }
        s.request(&delete_request(teid, seq + 4, &[ebi]));
        wait_pdu(s.ue.enb_id, is_erab_release_command);
        s.answers(ebi, &[0xce], &optional);
        assert_eq!(s.response(DELETE), (16, options));
    }
    release(&s.ue);
}

/// The response has room for the options of one answer.
#[test]
fn the_first_options_of_several_bearers_count_3827() {
    let s = setup(0x3828);
    let teid = s.ue.local_teid;
    s.request(&create_request(teid, 0x3_8281, 3));
    let ebis = [6, 7, 8];
    let mut asked = Vec::new();
    wait_pdu(s.ue.enb_id, |p| {
        asked.extend(erab_setup(p).into_iter().flatten().map(|e| e.0));
        (asked == ebis).then_some(())
    });
    erab_setup_response(&s.ue, &ebis, &[]);
    s.answers(8, &[0xc6], &pco(&CAUSE_84));
    s.answers(6, &[0xc6], &[]);
    s.answers(7, &[0xc6], &pco(&CAUSE_83));
    assert_eq!(s.response(CREATE), (16, vec![(78, CAUSE_83.to_vec())]));

    s.request(&delete_request(teid, 0x3_8282, &ebis));
    wait_pdu(s.ue.enb_id, is_erab_release_command);
    s.answers(8, &[0xce], &[]);
    s.answers(7, &[0xce], &pco(&CAUSE_84));
    s.answers(6, &[0xce], &pco(&CAUSE_83));
    assert_eq!(s.response(DELETE), (16, vec![(78, CAUSE_84.to_vec())]));
    release(&s.ue);
}

/// TS 24.301 §7.7.1: an optional part with an error does not undo the answer. Empty options are
/// none.
#[test]
fn an_optional_part_with_an_error_is_ignored_3827() {
    let s = setup(0x3829);
    with_dedicated(&s.ue, 6);
    let too_long = [0x27, 9, 0x80, 0];
    for (n, optional) in [(1, &too_long[..]), (2, &[0x27, 0]), (3, &[0x7b, 0])] {
        let seq = 0x3_8290 + n;
        s.request(&ubr(s.ue.local_teid, seq, 6, false, true, Some(1000 + n)));
        wait_pdu(s.ue.enb_id, |p| {
            erab_modify(p).map(|_| ()).or_else(|| dl_nas(p).map(|_| ()))
        });
        erab_modify_response(&s.ue, &[6]);
        s.answers(6, &[0xca], optional);
        assert_eq!(s.response(UPDATE), (16, vec![]));
    }
    release(&s.ue);
}

/// The NBIFOM container (33) and an unknown IE before the options.
#[test]
fn the_options_are_found_behind_other_ies_3827() {
    let others = [0x33, 2, 1, 2, 0xc1, 0x15, 1, 9];
    let optional = [&others[..], &pco(&CAUSE_83)].concat();
    let options = ProtocolOptions::new(false, &CAUSE_83);
    let read = crate::esm_handler::answer_options;
    assert_eq!(read(&optional, false), options);
    assert_eq!(read(&[&[31], &optional[..]].concat(), true), options);
    assert_eq!(read(&[], true), None);
    // What a log line can show of them.
    assert_eq!(format!("{:?}", options.unwrap()), "PCO of 5 octets");
    let ie = Gtp2Ie::from_slice(Gtp2IeType::Pco as u8, 0, &CAUSE_83);
    assert_eq!(read(&optional, false).unwrap().to_ie(), ie);
}
