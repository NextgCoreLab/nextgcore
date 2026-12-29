//! The offline network-state snapshot of issue #25: non-normative 6G research, built only with
//! the feature `6g-extensions`. No network function uses this crate; the example
//! `export_network_state` is the program. See `docs/network-state-snapshot.md`.

#[cfg(feature = "6g-extensions")]
pub mod state_export;

#[cfg(feature = "6g-extensions")]
pub use state_export::{
    registrations_by_type, NetworkStateSnapshot, NfRegistrationEntry, SessionSummary,
    SliceQuotaEntry, StateExportError,
};
