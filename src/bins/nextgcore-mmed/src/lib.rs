//! NextGCore MME (Mobility Management Entity), as a library.
//!
//! The modules live here so that the tests of another NF can drive the MME's real handlers
//! in-process (#3703). `src/main.rs` is the daemon around it.

pub mod bearer_activation;
pub mod bearer_deactivation;
pub mod bearer_resource;
pub mod config;
pub mod context;
pub mod emm_build;
pub mod emm_handler;
pub mod esm_build;
pub mod esm_handler;
pub mod esm_information;
pub mod fd_path;
pub mod gtp_path;
pub mod handover_from_5gs;
pub mod handover_switch;
pub mod moved_subscription;
pub mod moved_ue;
pub mod n26_build;
pub mod n26_path;
pub mod nas_dispatch;
pub mod nas_path;
pub mod nas_security;
pub mod nas_timer;
pub mod network_detach;
pub mod overload;
pub mod paging;
pub mod pdn_connection;
pub mod s11_build;
pub mod s11_handler;
pub mod s1ap_build;
pub mod s1ap_gen;
pub mod s1ap_handler;
pub mod s1ap_path;
pub mod s6a_handler;
pub mod s6a_queue;
pub mod sbc_handler;
pub mod sbc_message;
pub mod sbcap_handler;
pub mod sbcap_path;
pub mod sgsap_build;
pub mod sgsap_handler;
pub mod sm;
pub mod without_n26;

#[cfg(test)]
mod bearer_resource_tests;
#[cfg(test)]
mod detach_tests;
#[cfg(test)]
mod idle_mode_tests;
#[cfg(test)]
mod move_from_5gs_tests;
#[cfg(test)]
mod pdn_connection_tests;
#[cfg(test)]
mod property_tests;
