//! The PDN type of a connection that starts in EPS (#3542, TS 23.401 §5.3.1.1), or that a UE takes
//! there from 5GS without N26 (#3818).
//!
//! What an APN may have is configured as for 5GS ([`crate::session_types`]). The numbers of the
//! IP types are the same in EPS and 5GS. No other type is served here.

use crate::context::{PduSessionType, SmfSess};
use crate::gtp_build::Gtp2Cause;
use crate::gtp_handler::CreateSessionRequest;
use crate::policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use crate::session_types::{Allowed, Refused};

/// What a Create Session Request asks for, and what its APN may have.
#[derive(Debug, Clone, Copy)]
pub struct Asked {
    requested: u8,
    allowed: Allowed,
}

impl Asked {
    /// `Err` when the APN never has the type. `dual` is the Dual Address Bearer Flag: without
    /// it a connection has one IP version.
    pub fn new(requested: u8, dual: bool, configured: Allowed) -> Result<Self, Gtp2Cause> {
        let allowed = match dual {
            true => configured,
            false => configured.one_at_a_time(),
        };
        let served = [IPV4, IPV6, IPV4V6].contains(&requested);
        if !served || allowed.select(Some(requested)).is_err() {
            return Err(Gtp2Cause::PreferredPdnTypeNotSupported);
        }
        Ok(Self { requested, allowed })
    }

    pub fn may_have_ipv4(&self) -> bool {
        self.allowed.may_have_ipv4(Some(self.requested))
    }

    /// Whether a prefix is of use, with an IPv4 address (`v4`) or without.
    pub fn wants_ipv6(&self, v4: bool) -> bool {
        self.allowed.wants_ipv6(Some(self.requested), v4)
    }

    /// Whether an answer needs to know if there could be a prefix: for another connection of
    /// the UE too.
    pub fn may_use_ipv6(&self) -> bool {
        self.wants_ipv6(false) || (self.requested == IPV4V6 && self.allowed.has_either())
    }

    /// The type and the cause of the answer. `v4` and `v6`: there is an address, and a prefix or
    /// a UPF that could serve one. The UE that gets one IP version of two is told that a second
    /// connection can have the other one (cause 19) only when that is so now.
    pub fn choose(&self, v4: bool, v6: bool) -> Option<(u8, Gtp2Cause)> {
        let chosen = self.allowed.choose(Some(self.requested), v4, v6, false);
        let selected = match chosen {
            Ok((selected, _)) => selected,
            Err(Refused::NotAllowed(_) | Refused::NoneLeft) => return None,
        };
        let one_each = !self.allowed.has_both_at_once() && self.allowed.has_either();
        let cause = match selected == self.requested {
            true => Gtp2Cause::RequestAccepted,
            false if one_each && v4 && v6 => Gtp2Cause::NewPdnTypeDueToSingleAddressBearerOnly,
            false => Gtp2Cause::NewPdnTypeDueToNetworkPreference,
        };
        Some((selected, cause))
    }
}

/// The cause of the answer to `req`, whose UE wants to keep the PDU session `sess`. The connection
/// has all addresses of the session, or `Err`: with "Context Not Found" the UE asks for a new one.
/// `either`: the DNN has both IP versions, so that the UE can have the other one with a second
/// connection.
pub(crate) fn of_session(
    sess: &SmfSess,
    req: &CreateSessionRequest,
    either: bool,
) -> Result<Gtp2Cause, Gtp2Cause> {
    let asked = req.pdn_type;
    if ![IPV4, IPV6, IPV4V6].contains(&asked) {
        return Err(Gtp2Cause::PreferredPdnTypeNotSupported);
    }
    let address = sess.address();
    let held = address.pdu_session_type();
    let is_ip = !address.is_none() && sess.session_type == PduSessionType::of(held);
    match (held, asked) {
        _ if !is_ip => Err(Gtp2Cause::ContextNotFound),
        (IPV4V6, IPV4V6) if !req.dual_address_bearer => Err(Gtp2Cause::ContextNotFound),
        _ if held == asked => Ok(Gtp2Cause::RequestAccepted),
        (_, IPV4V6) if either => Ok(Gtp2Cause::NewPdnTypeDueToSingleAddressBearerOnly),
        (_, IPV4V6) => Ok(Gtp2Cause::NewPdnTypeDueToNetworkPreference),
        _ => Err(Gtp2Cause::ContextNotFound),
    }
}

#[cfg(test)]
#[path = "tests/pdn_type.rs"]
mod tests;
