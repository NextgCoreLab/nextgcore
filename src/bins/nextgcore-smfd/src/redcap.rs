//! The Session-AMBR of a RedCap UE (TS 38.306 §4.2.21): its radio does not carry what another
//! UE's does, so the SMF holds the Session-AMBR that is authorized to a ceiling.
//!
//! The ceiling is for the whole session: the decision at the establishment, each later one of
//! the PCF, and a change of the subscription (#4045).

use crate::context::PolicyBinding;
use crate::policy::PolicyDecision;

/// The ceiling in bit/s, downlink and uplink: 150 and 50 Mbps, or `REDCAP_SESS_AMBR_DL_BPS` and
/// `REDCAP_SESS_AMBR_UL_BPS`.
fn ceiling() -> (u64, u64) {
    let of = |name: &str, default| {
        let set = std::env::var(name).ok();
        set.and_then(|v| v.parse().ok()).unwrap_or(default)
    };
    (
        of("REDCAP_SESS_AMBR_DL_BPS", 150_000_000),
        of("REDCAP_SESS_AMBR_UL_BPS", 50_000_000),
    )
}

/// Hold the Session-AMBR of `decision` to the ceiling. One of zero is none, so it is above it.
pub(crate) fn cap(decision: &mut PolicyDecision) {
    let (downlink, uplink) = ceiling();
    let held = |ambr: u64, most: u64| if ambr == 0 { most } else { ambr.min(most) };
    let (dl, ul) = (decision.sess_ambr_dl_bps, decision.sess_ambr_ul_bps);
    decision.sess_ambr_dl_bps = held(dl, downlink);
    decision.sess_ambr_ul_bps = held(ul, uplink);
    if (decision.sess_ambr_dl_bps, decision.sess_ambr_ul_bps) != (dl, ul) {
        log::info!(
            "RedCap UE: session-AMBR reduced from UL/DL {ul}/{dl} to {}/{} bps",
            decision.sess_ambr_ul_bps,
            decision.sess_ambr_dl_bps
        );
    }
}

/// [`cap`] for a decision on the session `binding`, if its UE is a RedCap one.
pub(crate) fn cap_for(binding: &PolicyBinding, decision: &mut PolicyDecision) {
    if binding.redcap {
        cap(decision);
    }
}
