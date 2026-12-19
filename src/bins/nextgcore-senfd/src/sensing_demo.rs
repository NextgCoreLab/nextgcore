//! Demo `d442a-senf-tracking` (nextgsim#469, Act 1 of the drone sensing story).
//!
//! Only the demo's own behaviour is gated: its modes, the SEN2 capture
//! (`senf.sen2.capture_path`, [`crate::capture`], opened only while this demo
//! is active) and, as it lands, the assistance (truth) route. Nsenf,
//! SEN2 and the NRF registration are platform code (#2438) and run in every
//! build.
//!
//! The modes are accepted and announced (banner, the `nextg_demo_enabled`
//! series). `static-selection` turns SenE selection's re-selection off
//! (`main`'s `selection_mode`, nextgsim#469 C5); the tracker's modes are read
//! as C4 of the plan lands them.

/// The demo's key under `demo:`.
pub const DEMO_KEY: &str = "d442a-senf-tracking";

/// The senfd modes of the plan (§5 "Toggle"): `honest` is the story; the others
/// are its arms (`per-sene`: one objectId per SenE; `static-selection`: no
/// re-selection; `hold`: no prediction; `one-of-one`: confirm on one detection).
pub const MODES: &[&str] = &[
    "honest",
    "per-sene",
    "static-selection",
    "hold",
    "one-of-one",
];

/// What this build registers for the demo.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: MODES,
    requires: &[],
};
