//! NextGCore PCF (Policy Control Function) Library
//!
//! The PCF module tree lives in this library crate (Wave-6 H1
//! lib-targetization, mirroring nextgcore-udrd/udmd) so that:
//! - the `nextgcore-pcfd` binary consumes it like any other crate, and
//! - peer NF crates and this package's own integration tests can call the
//!   real builders (e.g. [`bsf_bindings::build_pcf_binding_body`]) in-process
//!   for strict-peer tests instead of hand-rolled lenient mocks.

pub mod af_events; // #2845: the outcome of an AF's resources, as the SMF reports it
pub mod af_service_info; // #2842: an app session's service information and its merge patch
pub mod am_policy; // #2864: the access and mobility policy decision
/// Daemon entrypoint + SBI request handlers, moved verbatim from the former
/// `main.rs` for Wave-6 H1 lib-targetization; the binary is now a thin wrapper
/// around [`app::run`]. Peer NF crates drive `pcf_sbi_request_handler` (and the
/// AM/SM/UE-policy sub-handlers below) in-process for strict-peer tests.
/// nextgsim#465: the per-session Session-AMBR override layer (demo-only).
#[cfg(feature = "ambr-override")]
pub mod ambr_override;
pub mod app;
pub mod bsf_bindings; // #2870 #3158 #2869: what the BSF holds of each session
pub mod bsf_cleanup; // #3009: tells the BSF which bindings are still valid
pub mod bsf_reconcile; // #1877: failed BSF binding deregistrations, retried until delivered
#[cfg(test)]
mod callback_uri_tests;
/// nextgsim#465: the User Data Congestion Session-AMBR controller (demo-only).
#[cfg(feature = "demo-d441a-congestion-loop")]
pub mod congestion_loop;
pub mod context;
/// #1621 review B1: the operator setting `pcf.policy.emergency_dnns`.
pub mod emergency_dnn;
pub mod eth_flow; // #3545: the flows of an AF as the PCC rules have them
pub mod event;
pub mod event_queue; // #2868: reports of policy control events, sent by a task per subscription
pub mod framed_routes; // #3563: the networks behind the UE of a session
/// nextgsim#798: the geofence Session-AMBR policy (demo-only).
#[cfg(feature = "demo-d442f-geofence-policy")]
pub mod geofence_policy;
/// #2855: the home PLMN of a subscriber, and the setting `pcf.policy.home_plmns`.
pub mod home_plmn;
pub mod ims; // #3866: the N5 procedures of a P-CSCF, behind `pcf.ims`
/// Issue #24: intent-driven closed-loop policy controller (non-normative 6G
/// research spike, off by default). Crate-internal like `intent_policy`; the
/// `pcf.intent` YAML block + `--features intent-loop` activate it.
#[cfg(feature = "intent-loop")]
pub(crate) mod intent_loop;
/// Intent-policy translation (TS 28.312-inspired research scaffolding),
/// consumed by the feature-gated `intent_loop` controller (issue #24). Kept
/// crate-internal (mirrors udrd's non-public `nudr_handler` precedent) and
/// NOT part of the public crate API. Without the `intent-loop` feature
/// nothing references it; the conditional allowance documents that intent —
/// the workspace-wide `dead_code = "allow"` (src/Cargo.toml) already
/// suppresses the lint in both configurations.
#[cfg_attr(not(feature = "intent-loop"), allow(dead_code))]
mod intent_policy;
pub mod metrics;
mod no_udr; // #3607: policies made without a UDR, told once
pub mod npcf_eventexposure; // TS 29.523: policy-control event exposure
pub mod npcf_handler;
pub mod nudr_handler;
pub mod pcf_sm;
pub mod policy_create; // #3921: what changes while an AM or SM policy create is open
pub mod policy_data_change; // #2966: the UEs of a policy data notification
pub mod policy_data_sub; // #1458: the UDR policy-data subscription maintainer
pub mod qos_mon; // #2221: the authorised QoS monitoring policy (qosMonDecs / refQosMon)
pub mod reused_address; // #4054: an SMF gives the address of a lost session out again
pub mod rule_status; // #2315: the SMF's PCC rule reports, and the rules held back for them
pub mod sbi_path;
/// #1402: the operator setting `pcf.policy.session_ambr_cap`.
pub mod session_ambr_cap;
pub mod sip_forks; // #3866: several early dialogues in one app session
pub mod sm_notify; // #2854: one SM policy UpdateNotify at a time, built when it is sent
pub mod sm_policy_build;
pub mod timer;
pub mod transfer_policy; // #2874: background data transfer (`bdtRefId`)
/// #1639: the operator setting `pcf.policy.udr_required`.
pub mod udr_required;
pub mod ue_policy; // Rel-16: URSP rule provisioning (TS 23.503)
pub mod ue_policy_sections; // #2862: the UE policy sections in the UDR's UePolicySet
pub mod ue_policy_state; // #2863: the UE policy associations over a restart
pub mod ue_rules;
pub mod ursp_components; // #3106: the operator's members for the newer URSP components
pub mod usage_allowance; // #2873: what a usage limit allows, and what an SMF reports
pub mod usage_mon; // #2873: usage monitoring control (TS 29.512 feature 5)
pub mod vplmn_qos; // #1541: VPLMN-QoS-Control (TS 29.512 feature 49)

// Re-export the WSB-1/H2 strict-peer surface (PcfBinding body builder and
// the PCF self identity it reads) and the shared SM policy decision builder.
pub use bsf_bindings::{build_pcf_binding_body, pcf_register_bsf_binding, pcf_update_bsf_binding};
pub use sbi_path::{pcf_deregister_bsf_binding, pcf_self_info, pcf_self_info_set, PcfSelfInfo};
pub use sm_policy_build::{build_sm_policy_decision, SmPolicyDecisionParts};

// Wave-6 H1: expose the real SBI request handler + the sub-handlers peer NF
// crates drive for strict-peer tests (UE-policy create, SM-policy create/
// update-notify, AM-policy create), plus `run`.
pub use app::{
    handle_am_policy_create, handle_sm_policy_create, handle_sm_policy_update_notify,
    handle_ue_policy_create, pcf_sbi_request_handler, run,
};

// #92: the UE-policy handlers whose behaviour the serving-AMF / callback tests drive
// end to end — the update must NOTIFY the consumer, the delete must terminate-notify,
// and the CM-state callback must retry a parked delivery rather than let it die.
// Exported for the same reason the create handler above is: the tests assert what the
// REAL handler does, not what a reimplementation of it would do.
pub use app::{
    handle_ue_policy_connectivity_notify, handle_ue_policy_delete,
    handle_ue_policy_delivery_failure, handle_ue_policy_update,
};

// #1518: the PolicyDataChangeNotification handler, for a test that drives a policy
// data change in process. The route in front of it admits only the held
// subscription's token, which an in-process test does not have.
pub use app::handle_policy_data_change_notify;

/// Helpers for in-process strict-peer tests in *other* crates. Not gated behind
/// `#[cfg(test)]` because cfg(test) items are invisible across crate
/// boundaries; a dev-dependency test in a peer crate must seed the
/// process-global PCF context.
pub mod test_support {
    use std::sync::Mutex;

    /// Process-wide lock so strict-peer tests that touch the global PCF context
    /// run serially (the PCF context is process-global; parallel tests race).
    pub static CONTEXT_GUARD: Mutex<()> = Mutex::new(());

    /// The UE and session capacity every test initializes the process-global PCF
    /// context with (#1714).
    ///
    /// `PcfContext::init` is first-call-wins and no test finalizes the context, so
    /// its capacity holds for the whole test binary and every UE a test creates
    /// stays. At 64, the lib run under `demo-d441a-congestion-loop` (whose tests
    /// add UEs) filled `max_num_of_ue`, and whichever tests ran last had their SM
    /// policy creates refused (400 `CREATION_FAILED`). Finalizing between tests is
    /// not safe: not every test that touches the context holds [`CONTEXT_GUARD`].
    /// The capacity limits are tested on their own `PcfContext` instances
    /// (`context::tests`), so the global needs only to be large enough never to
    /// bind.
    pub const TEST_CAPACITY: usize = 4096;

    /// Initialize the process-global PCF context for tests, with
    /// [`TEST_CAPACITY`] (wraps [`crate::context::pcf_context_init`]).
    pub fn init_context() {
        crate::context::pcf_context_init(TEST_CAPACITY, TEST_CAPACITY);
    }

    /// Point the process-global NRF URI at a test's mock, dropping every cached SBI
    /// client first (#529).
    ///
    /// The client cache (`nextgcore_sbi::context::global_context`) is process-global and
    /// keyed by host:port, but each cached client's HTTP/2 connection is driven by a task
    /// on the tokio runtime that FIRST used it -- and every `#[tokio::test]` has its own
    /// runtime. A client another test created toward this mock dies with that test's
    /// runtime, and the next request through it fails with "dispatch task is gone":
    /// `a_change_for_one_slice_does_not_reauthorise_another_slices_session` saw exactly
    /// that on its NRF discovery, so nothing was re-authorised. Clearing here means the
    /// clients a test uses are created on its own runtime. Call it with
    /// [`CONTEXT_GUARD`] held, as every test that touches the NRF URI must.
    pub async fn point_nrf_at(uri: impl Into<String>) {
        let ctx = nextgcore_sbi::context::global_context();
        ctx.clear_clients().await;
        ctx.set_nrf_uri(uri).await;
    }

    /// [`point_nrf_at`], undone when the returned guard drops, even when the test
    /// panics (#1621 review m2): the NRF URI is cleared, the cached SBI clients
    /// dropped and the remembered UDR forgotten
    /// ([`crate::sbi_path::forget_udr`]). Without it a test that stopped its mock
    /// left the next test discovering, or reading, a server that is gone (the #1607
    /// leak). Take it with [`CONTEXT_GUARD`] held, and declare it after that guard
    /// so it drops first.
    pub async fn scoped_nrf_at(uri: impl Into<String>) -> NrfUriGuard {
        point_nrf_at(uri).await;
        NrfUriGuard(())
    }

    /// Guard returned by [`scoped_nrf_at`]; declared beside [`CONTEXT_GUARD`],
    /// whose process-global NRF URI it restores.
    #[must_use = "the NRF URI is restored when this guard drops"]
    pub struct NrfUriGuard(());

    impl Drop for NrfUriGuard {
        fn drop(&mut self) {
            crate::sbi_path::forget_udr();
            // The NRF URI and the client cache sit behind tokio locks. Drop cannot
            // await, and may run on a runtime worker, so a short-lived thread with
            // its own runtime does the clearing and is joined before the drop ends.
            let _ = std::thread::spawn(|| {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread().build() {
                    rt.block_on(async {
                        let ctx = nextgcore_sbi::context::global_context();
                        ctx.clear_nrf_uri().await;
                        ctx.clear_clients().await;
                    });
                }
            })
            .join();
        }
    }

    /// `pcf.policy.emergency_dnns` pinned to `dnns` for as long as the returned
    /// guard lives (#1621 review B1). Holds
    /// [`crate::emergency_dnn::EMERGENCY_DNNS_LOCK`] and restores the previous list
    /// on drop. Taken AFTER `CONTEXT_GUARD` by tests that hold both.
    pub fn emergency_dnns(dnns: &[&str]) -> EmergencyDnnsGuard {
        let guard = crate::emergency_dnn::EMERGENCY_DNNS_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let previous = crate::emergency_dnn::get();
        crate::emergency_dnn::set(dnns.iter().map(|d| d.to_string()).collect());
        EmergencyDnnsGuard {
            previous,
            _guard: guard,
        }
    }

    /// `pcf.ims` pinned to `on` for as long as the returned guard lives (#3866). Taken AFTER
    /// `CONTEXT_GUARD`.
    pub fn ims(on: bool) -> ImsGuard {
        let guard = crate::ims::IMS_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let previous = crate::ims::get();
        crate::ims::set(on);
        ImsGuard {
            previous,
            _guard: guard,
        }
    }

    /// Guard returned by [`ims`].
    pub struct ImsGuard {
        previous: bool,
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for ImsGuard {
        fn drop(&mut self) {
            crate::ims::set(self.previous);
        }
    }

    /// Guard returned by [`emergency_dnns`].
    pub struct EmergencyDnnsGuard {
        previous: Vec<String>,
        // Declared last so it drops after `Drop::drop` has restored the list.
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for EmergencyDnnsGuard {
        fn drop(&mut self) {
            crate::emergency_dnn::set(std::mem::take(&mut self.previous));
        }
    }

    /// `PCF_UE_POLICY_DELIVERY` pinned to `enabled` for as long as the returned guard
    /// lives (#541). Holds [`crate::ue_policy::DELIVERY_ENV_LOCK`], so no other test can
    /// change the variable underneath the holder, and restores the previous value on
    /// drop. Every test that sets the variable, or whose assertions depend on delivery
    /// being on or off, takes one of these instead of calling `std::env::set_var`.
    pub fn ue_policy_delivery(enabled: bool) -> UePolicyDeliveryEnv {
        let guard = crate::ue_policy::DELIVERY_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let previous = std::env::var_os(crate::ue_policy::DELIVERY_ENV);
        std::env::set_var(
            crate::ue_policy::DELIVERY_ENV,
            if enabled { "on" } else { "off" },
        );
        UePolicyDeliveryEnv {
            previous,
            _guard: guard,
        }
    }

    /// `pcf.policy.session_ambr_cap` pinned to `cap` for as long as the returned
    /// guard lives (#1402). Holds [`crate::session_ambr_cap::SESSION_AMBR_CAP_LOCK`],
    /// so no other test can change the setting underneath the holder, and restores
    /// the previous value on drop. Every test that sets the setting, or whose
    /// assertions depend on it, takes one of these. Taken AFTER `CONTEXT_GUARD` by
    /// tests that hold both.
    pub fn session_ambr_cap(cap: crate::session_ambr_cap::SessionAmbrCap) -> SessionAmbrCapGuard {
        let guard = crate::session_ambr_cap::SESSION_AMBR_CAP_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let previous = crate::session_ambr_cap::get();
        crate::session_ambr_cap::set(cap);
        SessionAmbrCapGuard {
            previous,
            _guard: guard,
        }
    }

    /// `pcf.policy.udr_required` pinned to `required` for as long as the returned
    /// guard lives (#1639). Holds [`crate::udr_required::UDR_REQUIRED_LOCK`] and
    /// restores the previous value on drop. Every test that sets the setting, or
    /// whose assertions depend on it, takes one of these. Taken AFTER
    /// `CONTEXT_GUARD` by tests that hold both.
    pub fn udr_required(required: bool) -> UdrRequiredGuard {
        let guard = crate::udr_required::UDR_REQUIRED_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let previous = crate::udr_required::get();
        crate::udr_required::set(required);
        UdrRequiredGuard {
            previous,
            _guard: guard,
        }
    }

    /// `pcf.policy.am_categories` for a test (#2864), as the JSON of the setting. Taken
    /// AFTER `CONTEXT_GUARD`, which every test that decides an AM policy holds; dropping
    /// it leaves no category.
    pub fn am_categories(setting: serde_json::Value) -> AmCategoriesGuard {
        let root = serde_json::json!({ "pcf": { "policy": { "am_categories": setting } } });
        let root = serde_yaml::to_value(root).expect("the setting is plain data");
        let categories = crate::am_policy::from_config_root(&root).expect("a valid setting");
        crate::am_policy::set(categories);
        AmCategoriesGuard(())
    }

    /// Guard returned by [`am_categories`].
    pub struct AmCategoriesGuard(());

    impl Drop for AmCategoriesGuard {
        fn drop(&mut self) {
            crate::am_policy::set(Vec::new());
        }
    }

    /// Guard returned by [`udr_required`].
    pub struct UdrRequiredGuard {
        previous: bool,
        // Declared last so it drops after `Drop::drop` has restored the setting.
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for UdrRequiredGuard {
        fn drop(&mut self) {
            crate::udr_required::set(self.previous);
        }
    }

    /// Guard returned by [`session_ambr_cap`].
    pub struct SessionAmbrCapGuard {
        previous: crate::session_ambr_cap::SessionAmbrCap,
        // Declared last so it drops after `Drop::drop` has restored the setting.
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for SessionAmbrCapGuard {
        fn drop(&mut self) {
            crate::session_ambr_cap::set(self.previous);
        }
    }

    /// Guard returned by [`ue_policy_delivery`].
    pub struct UePolicyDeliveryEnv {
        previous: Option<std::ffi::OsString>,
        // Declared last so it drops after `Drop::drop` has restored the variable.
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for UePolicyDeliveryEnv {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(v) => std::env::set_var(crate::ue_policy::DELIVERY_ENV, v),
                None => std::env::remove_var(crate::ue_policy::DELIVERY_ENV),
            }
        }
    }
}
