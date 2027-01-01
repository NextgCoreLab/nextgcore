//! NextGCore UDM (Unified Data Management) Library
//!
//! This crate implements the UDM network function for 5G core network.
//! UDM provides subscriber data management, authentication credential processing,
//! and subscription management services.

/// Daemon entrypoint + SBI request handlers, moved verbatim from the former
/// `main.rs` for Wave-6 H1 lib-targetization; the binary is now a thin wrapper
/// around [`app::run`]. Peer NF crates drive `udm_sbi_request_handler` (and the
/// sub-handlers below) in-process for strict-peer tests.
pub mod app;
pub mod av_algorithm; // #115: which f1-f5* algorithm generates a subscriber's AVs
pub mod consumer_gate; // #1866 TS 29.503 §5.4: Nudm_UEAU is the AUSF's only
pub mod context;
mod data_restoration; // #2979 TS 29.504 §5.2.2.9: the UDR may have lost data
pub mod ee_amf; // #1440 TS 23.502 §4.15.3.2.3 step 3a: AMF-detected EE events subscribed at the AMF
mod ee_state; // #4044 TS 23.527 §6.2.3: the EE subscriptions outlive a restart
pub mod event;
pub mod metrics;
#[cfg(feature = "nes")]
pub mod nes_driver; // issue #22 Network Energy Saving runtime (off by default)
pub mod notify;
mod notify_queue; // #83 Nudm_SDM Data Change Notification / Nudm_EE Event Occurrence
pub mod nudm_handler;
pub mod sbi_path;
pub mod sdm_udr; // #1775 TS 23.502 §4.5.1: the UDR's am-data change, notified to the AMF
/// Wave-6 F-04: Steering-of-Roaming injection into Nudm_SDM am-data via the
/// real Nausf_SoRProtection producer (TS 33.501 §6.14.2.1, TS 29.503/29.509).
mod slice_groups; // #3913 TS 29.503 §6.1.8: a consumer without the feature Nssrg
mod sm_data; // #2783/#2786 TS 29.503 §5.2.2.2.5: the sm-data of one slice and DNN
mod sms; // #3865 TS 29.503 §5.3.2.13: where a short message for a UE goes
pub mod sor;
pub mod timer;
/// UDM lifecycle + timer FSM. Its request-routing half, the per-UE / per-session
/// child FSMs (`ue_sm`, `sess_sm`), the `nudr_handler` behind them and the
/// `sbi_response` helpers they used were removed in #242: nothing ever
/// constructed the `UdmEvent::sbi_server` they switched on, so they were
/// structurally unreachable while reading as a working Nudm/Nudr request path.
/// `udmd`'s one request path is `app.rs`'s `udm_sbi_route`.
pub mod udm_sm;
pub mod uecm;
mod upstream; // #3569 TS 29.500 §6.4.2: what a consumer is told of a UDR that fails
/// Wave-6 F-05: UE-Parameters-Update injection into Nudm_SDM am-data via the
/// real Nausf_UPUProtection producer (TS 33.501 §6.15.2.1, TS 29.503/29.509).
pub mod upu;

// Re-export commonly used types
pub use context::{
    udm_context_final, udm_context_init, udm_self, AuthEvent, UdmContext, UdmEeSubscription,
    UdmSdmSubscription, UdmSess, UdmUe,
};
pub use event::{UdmEvent, UdmEventId, UdmTimerId};
pub use timer::{timer_manager, timer_type_to_timer_id, udm_timer_get_name, UdmTimerManager};
pub use udm_sm::{UdmSmContext, UdmState};

// Wave-6 H1: expose the real SBI request handler + the sub-handlers peer NF
// crates drive for strict-peer tests (am-data GET + SoR/UPU ack), plus `run`.
pub use app::{handle_get_am_data, handle_sor_ack, handle_upu_ack, run, udm_sbi_request_handler};

/// Helpers for in-process strict-peer tests in *other* crates. Not gated behind
/// `#[cfg(test)]` because cfg(test) items are invisible across crate
/// boundaries; a dev-dependency test in a peer crate must seed the
/// process-global UDM context.
pub mod test_support {
    use std::sync::Mutex;

    /// Process-wide lock so strict-peer tests that touch the global UDM context
    /// run serially (the UDM context is process-global; parallel tests race).
    ///
    /// It also serializes udmd's tests that write the process-global SBI NF-instance
    /// cache (`nextgcore_sbi::context::global_context()`): registering NF profiles,
    /// evicting them, and `udm_sbi_close`, which clears it (#898). A test that does any
    /// of these must hold it.
    ///
    /// #1357: it is also the lock of the context's SDM/EE subscription lists. A UECM
    /// registration or deregistration notifies every subscription covering its SUPI,
    /// `anyUE` ones included, so a test that makes one holds it too.
    pub static CONTEXT_GUARD: Mutex<()> = Mutex::new(());

    /// Initialize the process-global UDM context for in-process strict-peer
    /// tests (wraps [`crate::context::udm_context_init`] with test capacities).
    pub fn init_context() {
        crate::context::udm_context_init(64, 64);
    }

    /// #1822 item 6: the NF instances udmd's own tests cached in the process-global
    /// SBI NF-instance cache through [`cache_nf_instance_for_test`], not yet removed.
    #[cfg(test)]
    static CACHED_FOR_TEST: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// Cache `instance` in the process-global SBI NF-instance cache for the
    /// running test only: the test's [`CachedNfCleanup`] removes it. Before
    /// #1822 the AMFs the ee_amf and app tests cached outlived them, pointing at
    /// servers that were gone, and #1771's Namf_MT test had to clear them first.
    #[cfg(test)]
    pub(crate) async fn cache_nf_instance_for_test(instance: nextgcore_sbi::context::NfInstance) {
        CACHED_FOR_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(instance.id.clone());
        nextgcore_sbi::context::global_context()
            .add_nf_instance(instance)
            .await;
    }

    /// Removes, when dropped, every NF instance [`cache_nf_instance_for_test`]
    /// cached, so a test leaves the cache as it found it even when it panics. Hold
    /// it while holding [`CONTEXT_GUARD`] (declared after it, so it drops first).
    /// Needs a multi-thread runtime: the removal is async and runs in
    /// `block_in_place`.
    #[cfg(test)]
    pub(crate) struct CachedNfCleanup;

    #[cfg(test)]
    impl Drop for CachedNfCleanup {
        fn drop(&mut self) {
            let ids =
                std::mem::take(&mut *CACHED_FOR_TEST.lock().unwrap_or_else(|e| e.into_inner()));
            if ids.is_empty() {
                return;
            }
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    let ctx = nextgcore_sbi::context::global_context();
                    for id in &ids {
                        ctx.remove_nf_instance(id).await;
                    }
                })
            });
        }
    }
}

// Re-export SBI path functions
pub use sbi_path::{
    udm_amf_send_mt_ue_context_info, udm_ausf_send_sor_protect, udm_ausf_send_upu_protect,
    udm_nrf_discover, udm_nudr_dr_send_auth_status_delete, udm_nudr_dr_send_auth_status_put,
    udm_nudr_dr_send_auth_subscription_get, udm_nudr_dr_send_auth_subscription_patch,
    udm_nudr_dr_send_context_delete, udm_nudr_dr_send_context_get, udm_nudr_dr_send_context_patch,
    udm_nudr_dr_send_context_put, udm_nudr_dr_send_provisioned_data_get,
    udm_nudr_dr_send_provisioned_data_get_with_params, udm_nudr_dr_send_subscription_data_delete,
    udm_nudr_dr_send_subscription_data_get, udm_nudr_dr_send_subscription_data_patch,
    udm_nudr_dr_send_subscription_data_put, udm_sbi_close, udm_sbi_discover_and_send_nudr_dr,
    udm_sbi_is_running, udm_sbi_open, udm_sbi_send_request, SbiServer, SbiServerConfig, SbiXact,
};

// Wave-6 F-04: expose the am-data SoR injection entry point for strict-peer
// tests (F-07) driving the real handler in-process.
pub use sor::maybe_inject_sor_info;

// Wave-6 F-05: expose the am-data UPU injection entry point for strict-peer
// tests (F-07) driving the real handler in-process.
pub use upu::maybe_inject_upu_info;
