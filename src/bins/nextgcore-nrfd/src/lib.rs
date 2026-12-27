//! NextGCore NRF (Network Repository Function) Library
//!
//! This crate implements the NRF (Network Repository Function) for 5G core networks.
//! The NRF is responsible for:
//! - NF registration and deregistration
//! - NF discovery
//! - NF status notifications
//! - Subscription management

pub mod access;
pub mod cca_time;
pub mod context;
pub mod event;
pub mod json_limits;
pub mod mbs_sessions;
pub mod metrics;
pub mod nf_sm;
pub mod nnrf_build;
pub mod nnrf_handler;
pub mod notify;
pub mod nrf_sm;
pub mod other_plmns;
mod saver;
pub mod sbi_path;
pub mod searches;
pub mod selection;
pub mod serving_area;
pub mod subscriber_groups;
pub mod timer;
pub mod token_refusal_log;

// Re-export commonly used types
pub use context::{nrf_context_final, nrf_context_init, nrf_self, NrfAssoc, NrfContext};
pub use event::{NrfEvent, NrfEventId, NrfTimerId};
pub use nf_sm::{nrf_nf_fsm_fini, nrf_nf_fsm_init, NfSmContext, NfState};
pub use nrf_sm::{nrf_sm_debug, NrfSmContext, NrfState};
pub use timer::{nrf_timer_get_name, timer_manager, NrfTimerManager};

// Re-export handler types
pub use nnrf_handler::{
    apply_json_patch, discover_profiles, init_nf_manager, json_merge_patch, nf_manager,
    nrf_nnrf_handle_nf_discover, nrf_nnrf_handle_nf_register, nrf_nnrf_handle_nf_status_subscribe,
    nrf_nnrf_handle_nf_status_unsubscribe, DiscoveryOptions, DiscoveryQuery, HandlerResult,
    NfInstanceManager, NfProfile, PatchError, SubscriptionData,
};

// Re-export SBI path functions
pub use sbi_path::{nrf_sbi_close, nrf_sbi_is_running, nrf_sbi_open, SbiServer, SbiServerConfig};
