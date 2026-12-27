//! The user plane tunnel between this UPF and the SMF (N4-u, TS 29.244 §5.3.1): Source and
//! Destination Interface "CP-function" (#2668).
//!
//! The SMF answers the Router and Neighbor Solicitations of a UE (TS 23.501 §5.8.2.2.3). It
//! gives the session a PDR for these packets whose FAR sends them to a GTP-U tunnel of the SMF,
//! and a PDR for what the SMF sends back, on an F-TEID of its own. Which packets go to the SMF
//! is the SMF's choice alone; this UPF limits how many.

use crate::data_plane::{SRC_INTF_ACCESS, SRC_INTF_CORE, SRC_INTF_CP};
use crate::n4_build::{
    FailedRule, ParsedCreateFar, ParsedOuterHeaderCreation, ParsedPdi, ParsedUpdateFar,
};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// How many packets of one session go to the SMF at once, and then in a second. A host sends
/// at most 3 Router Solicitations, 4 seconds apart, and one Neighbor Solicitation a second for
/// an address (RFC 4861 §10).
pub(crate) const BURST: f64 = 20.0;
pub(crate) const PER_SECOND: f64 = 10.0;

/// The packets that may still go to the SMF, or be answered (#3626), and when that was counted.
#[derive(Debug, Default)]
pub(crate) struct Limit(Mutex<Option<(f64, Instant)>>);

impl Limit {
    /// Whether one more packet may go to the SMF at `now`.
    pub(crate) fn allows(&self, now: Instant) -> bool {
        self.allows_of(BURST, PER_SECOND, now)
    }

    /// Whether one more packet may go at `now`, with `burst` at once and then `per_second`.
    pub(crate) fn allows_of(&self, burst: f64, per_second: f64, now: Instant) -> bool {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (left, at) = slot.unwrap_or((burst, now));
        let more = now.saturating_duration_since(at).as_secs_f64() * per_second;
        let left = (left + more).min(burst);
        let allowed = left >= 1.0;
        *slot = Some((if allowed { left - 1.0 } else { left }, now.max(at)));
        allowed
    }
}

/// Destination Interface SGi-LAN/N6-LAN, which our SMF gives the uplink to the data network.
pub(crate) const N6_LAN: u8 = 2;

/// Whether packets come from this Source Interface (Table 8.2.2-1): not from an N6-LAN of its
/// own, the LI Function, 5G VN Internal or a spare value.
fn is_source(interface: u8) -> bool {
    matches!(interface, SRC_INTF_ACCESS | SRC_INTF_CORE | SRC_INTF_CP)
}

/// Whether packets can go to this Destination Interface (Table 8.2.24-1). SGi-LAN/N6-LAN is
/// N6, as Core without a tunnel is.
fn is_destination(interface: u8) -> bool {
    is_source(interface) || interface == N6_LAN
}

/// Why this UPF cannot apply `pdi`.
fn pdi_refusal(pdi: &ParsedPdi) -> Option<&'static str> {
    if !is_source(pdi.source_interface) {
        return Some("a Source Interface this UP function does not have");
    }
    (pdi.source_interface == SRC_INTF_CP && pdi.local_f_teid.is_none())
        .then_some("Source Interface CP-function without a local F-TEID")
}

/// Whether `ohc` names a GTP-U tunnel.
fn is_tunnel(ohc: Option<&ParsedOuterHeaderCreation>) -> bool {
    ohc.is_some_and(|o| o.teid != 0 && (o.ipv4.is_some() || o.ipv6.is_some()))
}

const NO_TUNNEL: &str = "Destination Interface CP-function without a GTP-U tunnel";
const NO_SUCH_DESTINATION: &str = "a Destination Interface this UP function does not have";

fn far_refusal(far: &ParsedCreateFar) -> Option<&'static str> {
    let to = far.forwarding_parameters.as_ref()?;
    if !is_destination(to.destination_interface) {
        return Some(NO_SUCH_DESTINATION);
    }
    let tunnel = is_tunnel(to.outer_header_creation.as_ref());
    (to.destination_interface == SRC_INTF_CP && !tunnel).then_some(NO_TUNNEL)
}

/// `held`: the Destination Interface that the FAR has now. A FAR that is moved to the CP
/// function gets its tunnel with that; the one it had was of another interface.
fn far_update_refusal(far: &ParsedUpdateFar, held: Option<u8>) -> Option<&'static str> {
    let interface = far.destination_interface.or(held)?;
    if !is_destination(interface) {
        return Some(NO_SUCH_DESTINATION);
    }
    let tunnel = match &far.outer_header_creation {
        Some(ohc) => is_tunnel(ohc.as_ref()),
        None => held == Some(SRC_INTF_CP),
    };
    (interface == SRC_INTF_CP && !tunnel).then_some(NO_TUNNEL)
}

/// The first PDR or FAR of a request that this UPF cannot apply for its interface, and why.
/// `held` gives the Destination Interface of a FAR of the session.
pub(crate) fn refused<'a>(
    pdis: impl IntoIterator<Item = (u16, &'a ParsedPdi)>,
    created: &[ParsedCreateFar],
    updated: &[ParsedUpdateFar],
    held: impl Fn(u32) -> Option<u8>,
) -> Option<(FailedRule, &'static str)> {
    let mut pdrs = pdis
        .into_iter()
        .filter_map(|(id, pdi)| Some((FailedRule::Pdr(id), pdi_refusal(pdi)?)));
    let mut created_fars =
        (created.iter()).filter_map(|far| Some((FailedRule::Far(far.far_id), far_refusal(far)?)));
    let mut updated_fars = updated.iter().filter_map(|far| {
        let why = far_update_refusal(far, held(far.far_id))?;
        Some((FailedRule::Far(far.far_id), why))
    });
    pdrs.next()
        .or_else(|| created_fars.next())
        .or_else(|| updated_fars.next())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_session_sends_the_smf_so_many_packets_2668() {
        let limit = Limit::default();
        let start = Instant::now();
        let sent = |at: Instant| (0..100).filter(|_| limit.allows(at)).count();
        assert_eq!(sent(start), 20, "at once");
        assert_eq!(sent(start + Duration::from_millis(50)), 0);
        assert_eq!(sent(start + Duration::from_secs(1)), 10, "in a second");
        // Quiet for an hour is no more than at the start, and a clock that goes back is no gain.
        let later = start + Duration::from_secs(3600);
        assert_eq!(sent(later), 20);
        assert_eq!((sent(start), sent(later)), (0, 0));
    }

    /// Of an Update FAR: what is refused depends on what the session has.
    #[test]
    fn an_updated_far_keeps_a_tunnel_to_the_smf_2668() {
        let tunnel = ParsedOuterHeaderCreation {
            description: 0x0100,
            teid: 5,
            ipv4: Some([127, 0, 0, 1].into()),
            ipv6: None,
            port: None,
        };
        let no_teid = ParsedOuterHeaderCreation {
            teid: 0,
            ..tunnel.clone()
        };
        let no_address = ParsedOuterHeaderCreation {
            ipv4: None,
            ..tunnel.clone()
        };
        let (new, removed) = (Some(Some(tunnel)), Some(None));
        for (to, ohc, held, refused) in [
            (None, None, Some(3), false),
            (None, new.clone(), Some(3), false),
            (None, removed.clone(), Some(3), true),
            (None, Some(Some(no_teid)), Some(3), true),
            (None, Some(Some(no_address)), Some(3), true),
            (Some(3), new.clone(), Some(0), false),
            // The tunnel it has is the gNB's.
            (Some(3), None, Some(0), true),
            (Some(3), None, None, true),
            (Some(0), None, Some(3), false),
            (Some(1), removed.clone(), Some(3), false),
            (None, removed, Some(0), false),
            (None, None, None, false),
            (Some(2), None, Some(0), false),
            (Some(4), new, Some(0), true),
        ] {
            let far = ParsedUpdateFar {
                far_id: 1,
                destination_interface: to,
                outer_header_creation: ohc.clone(),
                ..Default::default()
            };
            let why = far_update_refusal(&far, held);
            assert_eq!(why.is_some(), refused, "{to:?} {ohc:?} {held:?}: {why:?}");
        }
    }
}
