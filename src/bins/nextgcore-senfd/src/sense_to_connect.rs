//! Demo `d442s-sense-to-connect` (nextgsim#451): senfd tells the SenE whose
//! report fed a tracked object which SenE the object is about to be nearest
//! to, in a SEN2 `HINT` (`docs/sen2-v0.md` §5.4). It needs demo
//! `d442a-senf-tracking`, which owns the tracker and the AF's truth that the
//! HINT's validation verdict rests on.
//!
//! - `hints`: the HINT rides the answer to the SenE's next report.
//! - `no-hints`: the same HINTs are computed and logged with
//!   ` not sent (no-hints)`, and none is sent: the arm that shows the gNB's
//!   handover without them.
//!
//! Off (no block, the kill switch or the demo's own switch): nothing is
//! computed, held or sent, and the SEN2 answers are as without the demo.

use crate::sen2::HintMode;

/// The demo's key under `demo:`.
pub const DEMO_KEY: &str = "d442s-sense-to-connect";

/// The plan's modes (§5 "Toggle"); `hints` is the story.
pub const MODES: &[&str] = &["hints", "no-hints"];

/// What this build registers for the demo.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: MODES,
    requires: &[crate::sensing_demo::DEMO_KEY],
};

/// The SEN2 HINT mode for the installed demo state: off unless this demo is
/// active.
pub fn hint_mode() -> HintMode {
    mode_of(nextgcore_demo::active_mode(DEMO_KEY))
}

fn mode_of(mode: Option<&str>) -> HintMode {
    match mode {
        Some("hints") => HintMode::Send,
        Some(_) => HintMode::LogOnly,
        None => HintMode::Off,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_mode_maps_to_its_hint_mode() {
        assert_eq!(mode_of(None), HintMode::Off);
        assert_eq!(mode_of(Some("hints")), HintMode::Send);
        assert_eq!(mode_of(Some("no-hints")), HintMode::LogOnly);
    }
}
