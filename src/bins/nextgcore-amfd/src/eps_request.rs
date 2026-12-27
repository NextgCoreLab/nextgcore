//! The check of the EPS NAS message with which an idle UE moves to EPS (TS 33.501 §8.5.2, §8.5.3).
//!
//! The UE protects its TRACKING AREA UPDATE REQUEST or ATTACH REQUEST with the 5G NAS security
//! context it has, "as it is done for a 5G NAS message over a 3GPP access". The MME cannot check
//! it and forwards the complete message in the Context Request; the AMF checks it.

use crate::context::AmfUe;
use crate::nas_security::{candidate_ul_count, direction, nas_mac_calculate};

/// Complete Request Message types (TS 29.274 Table 8.46-1).
const COMPLETE_ATTACH_REQUEST: u8 = 0;
const COMPLETE_TAU_REQUEST: u8 = 1;
/// EMM message types (TS 24.301 Table 9.8.1).
const ATTACH_REQUEST: u8 = 0x41;
const TAU_REQUEST: u8 = 0x48;
/// The first octet of an EMM message: the security header type "integrity protected" (1) or
/// "plain" (0), and the EMM protocol discriminator (TS 24.301 §9.2, §9.3.1). Neither message is
/// ever ciphered (§4.4.5).
const INTEGRITY_PROTECTED_EMM: u8 = 0x17;
const PLAIN_EMM: u8 = 0x07;
/// The access type of 3GPP access, whose NAS connection identifier is in the MAC.
const ACCESS_3GPP: u8 = 0;

/// Why the message does not show that the UE sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unverified {
    /// The Context Request has none, or no ATTACH or TAU REQUEST.
    NoMessage,
    /// It is not integrity protected.
    NotProtected,
    /// The AMF has no 5G NAS security context of the UE, or one with 5G-IA0.
    NoContext,
    /// The eKSI names another security context.
    OtherKey,
    /// The NAS COUNT was used before.
    OldCount,
    /// The NAS-MAC is wrong.
    WrongMac,
}

/// Check `complete_request`, the value of the Complete Request Message IE, with the 5G NAS security
/// context of `ue`. The uplink NAS COUNT of the message is stored, and returned: K_ASME' is of it
/// (§8.6.1). A message that is refused changes nothing in `ue`.
pub fn verify(ue: &mut AmfUe, complete_request: &[u8]) -> Result<u32, Unverified> {
    let (kind, message) = complete_request
        .split_first()
        .ok_or(Unverified::NoMessage)?;
    let expected = match *kind {
        COMPLETE_ATTACH_REQUEST => ATTACH_REQUEST,
        COMPLETE_TAU_REQUEST => TAU_REQUEST,
        _ => return Err(Unverified::NoMessage),
    };
    if message.first() != Some(&INTEGRITY_PROTECTED_EMM) {
        return Err(Unverified::NotProtected);
    }
    // Octet 1, the MAC, the sequence number and the plain message, whose third octet has the eKSI
    // in bits 5 to 8 (TS 24.301 §8.2.4, §8.2.29).
    let (Some(mac), Some(protected)) = (message.get(1..5), message.get(5..)) else {
        return Err(Unverified::NoMessage);
    };
    let &[sqn, PLAIN_EMM, message_type, eksi, ..] = protected else {
        return Err(Unverified::NoMessage);
    };
    if message_type != expected {
        return Err(Unverified::NoMessage);
    }
    if !ue.security_context_available || ue.selected_int_algorithm == 0 {
        return Err(Unverified::NoContext);
    }
    // The value only: the type says how the UE got the context.
    if (eksi >> 4) & 0x07 != ue.nas_ksi & 0x07 {
        return Err(Unverified::OtherKey);
    }
    let stored = ue.ul_count & 0x00ff_ffff;
    let count = candidate_ul_count(stored, sqn);
    if ue.ul_count_established && count <= stored {
        return Err(Unverified::OldCount);
    }
    let calculated = nas_mac_calculate(
        ue.selected_int_algorithm,
        &ue.knas_int,
        count,
        ACCESS_3GPP,
        direction::UPLINK,
        protected,
    );
    if !nextgcore_crypt::ct::ct_eq(&calculated, mac) {
        return Err(Unverified::WrongMac);
    }
    ue.ul_count = count;
    ue.ul_count_established = true;
    Ok(count)
}

#[cfg(test)]
#[path = "eps_request_tests.rs"]
mod tests;
