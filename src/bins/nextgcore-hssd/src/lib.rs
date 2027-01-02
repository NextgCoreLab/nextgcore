//! NextGCore HSS (Home Subscriber Server) Library
//!
//! This crate implements the HSS (Home Subscriber Server) for LTE/EPC networks.
//! The HSS is responsible for:
//! - Subscriber authentication (S6a interface with MME)
//! - IMS authentication (Cx interface with I-CSCF/S-CSCF)
//! - Non-3GPP authentication (SWx interface with 3GPP AAA)
//! - Subscriber data management

pub mod context;
pub mod cx_path;
mod cx_registration;
pub mod event;
pub mod fd_path;
pub mod s6a_path;
pub mod sm;
pub mod subscriber_watch;
pub mod swx_path;
pub mod timer;
pub mod udm_client;

// Re-export commonly used types
pub use context::{
    hss_context_final, hss_context_init, hss_context_parse_config, hss_self, HssContext, HssImpi,
    HssImpu, HssImsi,
};
pub use cx_path::{hss_cx_final, hss_cx_init, CxService};
pub use event::{HssEvent, HssEventId, HssTimerId};
pub use fd_path::{
    hss_applications, hss_fd_final, hss_fd_init, HssDiamStats, HssDiamStatsCx, HssDiamStatsS6a,
    HssDiamStatsSwx,
};
pub use s6a_path::{
    arm_restart_reset, claim_running_marker, hss_diameter_serve, hss_s6a_bind, hss_s6a_final,
    hss_s6a_init, hss_s6a_run_server, hss_s6a_send_clr, hss_s6a_send_dsr, hss_s6a_send_idr,
    hss_s6a_send_rsr_to_all, hss_s6a_serve, hss_s6a_set_identity, release_running_marker,
    sweep_pending_requests,
};
pub use sm::{hss_sm_debug, HssSmContext, HssState};
pub use swx_path::{hss_swx_final, hss_swx_init};
pub use timer::{hss_timer_get_name, timer_manager, HssTimerManager};
