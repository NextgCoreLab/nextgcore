//! The request of a UE that moves to EPS, against a message that HMAC-SHA-256 and AES-CMAC of other
//! programs protected: K_AMF is 32 octets 0x5A, the algorithm 128-NIA2, the uplink NAS COUNT 0x0106.

use super::*;

const KAMF: [u8; 32] = [0x5a; 32];
/// K_NASint of 128-NIA2 (TS 33.501 Annex A.8).
const KNAS_INT: [u8; 16] = [
    0x63, 0x07, 0x84, 0x27, 0xee, 0xf3, 0xeb, 0xad, 0x1d, 0xd0, 0x9b, 0x8c, 0xb4, 0x11, 0xcc, 0x47,
];
/// The TRACKING AREA UPDATE REQUEST: eKSI 4, the mapped GUTI, 5GMM-REGISTERED. The first octet is
/// the type of the Complete Request Message.
#[rustfmt::skip]
const TAU: [u8; 25] = [
    1, 0x17, 0x42, 0x5f, 0x93, 0x01, 0x06,
    0x07, 0x48, 0x48,
    0x0b, 0xf6, 0x00, 0xf1, 0x10, 0x00, 0x02, 0x01, 0xc0, 0x35, 0x08, 0x52,
    0x6d, 0x01, 0x02,
];

/// The UE as the AMF has it, after the uplink COUNT 0x0105.
fn ue() -> AmfUe {
    let mut ue = AmfUe::new(1, 1);
    ue.kamf = KAMF;
    ue.knas_int = KNAS_INT;
    ue.selected_int_algorithm = 2;
    ue.security_context_available = true;
    ue.nas_ksi = 4;
    ue.ul_count = 0x0105;
    ue.ul_count_established = true;
    ue
}

/// `message` is refused as `why`, and nothing of the UE changed.
fn refused(mut ue: AmfUe, message: &[u8], why: Unverified) {
    let before = format!("{ue:?}");
    let counts = (ue.ul_count, ue.ul_count_established);
    assert_eq!(verify(&mut ue, message), Err(why));
    assert_eq!((ue.ul_count, ue.ul_count_established), counts);
    assert_eq!(format!("{ue:?}"), before);
}

#[test]
fn the_uplink_count_of_the_request_is_stored() {
    let mut ue = ue();
    assert_eq!(verify(&mut ue, &TAU), Ok(0x0106));
    assert_eq!(ue.ul_count, 0x0106);
    // The access the UE registered over does not matter: the MAC is as over 3GPP access.
    let mut other = self::ue();
    other.access_type = 2;
    assert_eq!(verify(&mut other, &TAU), Ok(0x0106));
}

/// The sequence number is less than the stored one: the overflow counter went on.
#[test]
fn the_count_goes_over_the_end_of_the_sequence_number() {
    let mut ue = ue();
    ue.ul_count = 0x00fe;
    assert_eq!(verify(&mut ue, &TAU), Ok(0x0106));
}

#[test]
fn a_request_is_accepted_once() {
    let mut ue = ue();
    verify(&mut ue, &TAU).unwrap();
    refused(ue.clone(), &TAU, Unverified::OldCount);
    // Later the same sequence number is of a higher COUNT, for which the MAC is wrong.
    ue.ul_count = 0x0108;
    refused(ue, &TAU, Unverified::WrongMac);
}

#[test]
fn a_context_request_without_the_message_is_refused() {
    refused(ue(), &[], Unverified::NoMessage);
    refused(ue(), &[1], Unverified::NotProtected);
    for len in 2..10 {
        refused(ue(), &TAU[..len], Unverified::NoMessage);
    }
    // A spare type, and an ATTACH REQUEST that is a TAU REQUEST.
    for kind in [0, 2, 255] {
        let mut message = TAU;
        message[0] = kind;
        refused(ue(), &message, Unverified::NoMessage);
    }
}

#[test]
fn an_unprotected_request_is_refused() {
    let plain = [&TAU[..1], &TAU[7..]].concat();
    refused(ue(), &plain, Unverified::NotProtected);
    // Ciphered, or with a new context: neither is a request of an idle UE.
    for first in [0x27, 0x37, 0x47, 0x7e] {
        let mut message = TAU;
        message[1] = first;
        refused(ue(), &message, Unverified::NotProtected);
    }
}

#[test]
fn a_request_that_names_another_key_is_refused() {
    let mut other = ue();
    other.nas_ksi = 3;
    refused(other, &TAU, Unverified::OtherKey);
}

/// Each octet that the MAC is over, and the MAC itself.
#[test]
fn a_changed_request_is_refused() {
    for at in [2, 5, 6, 12, 21, 24] {
        let mut message = TAU;
        message[at] ^= 0x10;
        refused(ue(), &message, Unverified::WrongMac);
    }
}

#[test]
fn a_ue_without_an_integrity_key_is_refused() {
    let mut none = ue();
    none.security_context_available = false;
    refused(none, &TAU, Unverified::NoContext);
    // 5G-IA0, with the MAC it has.
    let mut null = ue();
    null.selected_int_algorithm = 0;
    let mut message = TAU;
    message[2..6].fill(0);
    refused(null, &message, Unverified::NoContext);
}

/// TS 33.501 §8.5.3: the ATTACH REQUEST passes the same check.
#[test]
fn an_attach_request_is_checked_the_same() {
    let mut message = TAU;
    (message[0], message[8]) = (0, 0x41);
    refused(ue(), &message, Unverified::WrongMac);
    let mac = nas_mac_calculate(2, &KNAS_INT, 0x0106, 0, direction::UPLINK, &message[6..]);
    message[2..6].copy_from_slice(&mac);
    assert_eq!(verify(&mut ue(), &message), Ok(0x0106));
}
