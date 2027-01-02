//! NextGCore AMF (Access and Mobility Management Function)
//!
//! The whole AMF network function lives in this library crate (Wave-6 H1
//! lib-targetization) so peer NF crates can drive the real Namf SBI request
//! handler ([`namf_server::namf_request_handler`]) in-process from strict-peer
//! integration tests instead of hand-rolled lenient mocks; `src/main.rs` is a
//! thin wrapper around [`run`].

pub mod am_policy; // the AM policy of the PCF (TS 29.507)
pub(crate) mod am_policy_renewal; // a new AM policy association for one that the PCF lost
pub mod amf_sm;
pub mod configured_nssai;
pub mod congestion; // NAS-level congestion control posture (TS 24.501 §5.3.5)
pub mod context;
pub mod deferred_location; // #3386: deferred 5GC-MT-LR (TS 23.273 §6.3.1, §6.3.3)
#[cfg(feature = "demo-d440a-ai-paging")]
pub mod demo_d440a; // nextgsim#462: demo d440a-ai-paging over paging.strategy recommended-first
#[cfg(feature = "demo-d440c-nwdaf-paging")]
pub mod demo_d440c; // nextgsim#464: demo d440c-nwdaf-paging over paging.strategy nwdaf-mobility
mod ebi_revocation; // EPS bearer IDs of less important QoS flows (TS 23.502 §4.11.1.4.1)
pub mod emergency; // #203: Emergency services (TS 23.167)
mod eps_request; // the request with which an idle UE moves to EPS (TS 33.501 §8.5.2)
pub mod event;
mod event_delivery; // the notifications of an event subscription (TS 29.518 §5.3.2.4)
pub mod event_targets; // which UEs an event subscription is about (TS 29.518 §6.2.6.2.2)
pub mod extended_drx; // extended DRX in CM-IDLE (TS 23.501 §5.31.7.2)
pub mod gmm_build;
pub mod gmm_handler;
pub mod gmm_sm;
pub mod location_reporting; // TS 23.502 §4.10: the location reports needed from the gNBs
pub mod mbs_broadcast; // #1796: Namf_MBSBroadcast contexts + NGAP Broadcast Session Setup/Release
pub mod mbs_broadcast_transport; // #3254: the NG-U transport of a broadcast session for a gNB
pub mod mbs_distribution; // #3412: shared delivery of multicast MBS sessions
pub mod mbs_transfer; // #2838: Namf_MBSCommunication N2MessageTransfer to the multicast session procedures
pub mod metrics;
pub mod mobility_restriction_list; // what the NG-RAN node is told of them (TS 38.413 §9.3.1.85)
pub mod mobility_restrictions; // where a UE may register and use services (TS 23.501 §5.3.4.1.1)
pub mod n26_build; // #408: Forward Relocation build/parse (TS 29.274 §7.3.1-§7.3.4)
pub mod n26_eps_to_5gs; // #418: EPS→5GS handover, AMF as target (TS 23.502 §4.11.1.2.2)
pub mod n26_moved; // #3746: the PDU sessions that went to the EPS
pub mod n26_path; // #347: the N26 leg toward an MME (TS 23.502 §4.11.1.3.2)
pub mod n2_security; // what protects N2 (TS 33.501 §9.2)
pub mod namf_handler;
pub mod namf_server;
pub mod nas_security;
pub mod ngap_asn1;
pub mod ngap_handler;
pub mod ngap_mcast; // MBS: NGAP multicast session procedures (TS 38.413 / TS 23.247)
pub mod ngap_path;
pub mod ngap_sm;
pub mod ngap_types; // #417 B3.1: NGAP domain values (moved from nextgcore-ngap)
pub mod nrf_subscription; // #668: NF status subscriptions at the NRF (TS 29.510 §5.2.2.5)
pub mod nsac; // #1876: NSAC UE counts out as well as in, with a reconciler
pub mod nssf_availability; // the slices served here (TS 29.531 §5.3.2.2)
pub mod nssf_subscription; // changed slice groups (TS 29.531 §5.3.2.3)
pub mod nwdaf_mobility; // nextgsim#464: UE Mobility analytics for paging (TS 23.501 §5.4.3.1)
mod operator_barring; // the operator determined barring of packet services (TS 23.015)
mod peer_amf; // the keys of a UE from another AMF (TS 33.501 §6.9.2.3.3)
pub(crate) mod peer_end; // requests that end something at a peer, tried again (#3699)
pub(crate) mod policy_end; // the end of AM and UE policy associations (TS 23.502 §4.16.3.2)
pub mod positioning; // LCS: LMF positioning relay (NRPPa N2 / LPP N1) — TS 23.273
pub mod power_saving; // MICO mode (TS 23.501 §5.4.1.3)
pub mod racs; // #570: RACS on the AMF (TS 23.501 §5.4.4.1a, TS 29.673)
pub(crate) mod sbi_offload; // #796: SBI work off the NGAP task
pub mod sbi_path;
pub(crate) mod sdm_notify; // #1748: Nudm_SDM data change notification (TS 29.503 §5.2.2.5.2)
pub mod slice_information; // what the NSSF says of them (TS 23.501 §5.15.14)
pub mod slice_mapping; // the home S-NSSAIs of a roamer's slices (TS 23.501 §5.15.6)
pub mod slice_selection; // the slices of a UE (TS 23.501 §5.15.5.2.1)
pub mod smf_selection; // the DNN of a PDU session (TS 23.501 §5.6.1)
pub mod sms; // SMS over NAS: the SMSF of a UE (TS 23.502 §4.13.3)
pub mod snpn; // Rel-16: SNPN authentication (TS 23.501 §5.30)
mod steering;
pub mod timer;
pub mod ue_store; // #341: the one authoritative live-UE store
pub mod xn_handover; // Rel-15: Xn path switch and N2 handover (TS 23.502 §4.9)

#[cfg(test)]
mod property_tests;
// #417 stage B: the X.691 sink the hand-derived NGAP goldens are written with.
#[cfg(test)]
pub(crate) mod amf_pdus;
#[cfg(test)]
pub(crate) mod aper_golden;
#[cfg(test)]
pub(crate) mod gnb_pdus;

// Wave-6 H1: expose the real Namf SBI request handler + the N1N2MessageTransfer
// consumer so peer NF crates (lmfd/udmd/smfd/pcfd) can drive them in-process
// for strict-peer tests (TS 29.518 Namf_Communication).
pub use namf_server::{handle_n1_n2_message_transfer_request, namf_request_handler};

/// Helpers for in-process strict-peer tests in *other* crates. Not gated behind
/// `#[cfg(test)]` because cfg(test) items are invisible across crate
/// boundaries; a dev-dependency test in a peer crate must be able to seed the
/// process-global AMF context.
pub mod test_support {
    // tokio mutexes (#643): the async tests hold these across `.await`, which a
    // std guard must not do (`clippy::await_holding_lock`). Sync tests take them
    // with `blocking_lock()`, async ones with `.lock().await`; a tokio mutex
    // does not poison, so no test inherits a sibling's panic.
    //
    // Await right at the call: `let _g = CONTEXT_GUARD.lock().await;`. A future
    // bound to `_g` compiles but takes no lock. `tests/async_test_guards_awaited.rs`
    // fails any lock or async guard helper that is not awaited at its call,
    // in this crate and in every crate that uses this module.
    use tokio::sync::Mutex;

    /// Process-wide lock so strict-peer tests that touch the global AMF context
    /// run serially. The AMF context is process-global, so parallel tests would
    /// race (cf. the known-flaky `namf_server::tests::
    /// test_ue_context_transfer_error_paths`).
    pub static CONTEXT_GUARD: Mutex<()> = Mutex::const_new(());

    /// Puts back the NRF URI a test replaced, even when the test panics.
    #[cfg(test)]
    pub(crate) struct NrfUriBack(pub(crate) Option<String>);

    #[cfg(test)]
    impl Drop for NrfUriBack {
        fn drop(&mut self) {
            use nextgcore_sbi::context::global_context;
            let previous = self.0.take();
            std::thread::scope(|s| {
                s.spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .expect("cleanup runtime");
                    rt.block_on(async {
                        match previous {
                            Some(uri) => global_context().set_nrf_uri(uri).await,
                            None => global_context().clear_nrf_uri().await,
                        }
                    });
                });
            });
        }
    }

    #[cfg(test)]
    thread_local! {
        static CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// In a record, counts how often this thread clones it.
    #[cfg(test)]
    #[derive(Default)]
    pub(crate) struct CountedClones;

    #[cfg(test)]
    impl Clone for CountedClones {
        fn clone(&self) -> Self {
            CLONES.set(CLONES.get() + 1);
            Self
        }
    }

    /// How many records this thread has cloned.
    #[cfg(test)]
    pub(crate) fn clones_on_this_thread() -> usize {
        CLONES.get()
    }

    /// Serialises tests that set the SMF endpoint environment variables
    /// (`SMF_SBI_ADDR` / `SMF_SBI_PORT`). The process environment is global, so the
    /// lock lives here beside the other shared-state guards rather than in one
    /// module's `mod tests`.
    ///
    /// Holding this lock alone is enough only for a test that reads the environment
    /// (`smf_sbi_target`). A test that RESOLVES an SMF must take the `ngap_path` tests'
    /// `SmfEnvGuard` instead. Resolution consults the process-wide NF discovery cache
    /// before the environment, and sibling tests seed SMFs there, so a call made while
    /// they run would reach their SMF (#1034, #1064). `SmfEnvGuard` takes
    /// `sbi_path::nf_cache_test_lock` first, then this lock.
    ///
    /// #1933: it guards the PCF endpoint variables (`PCF_SBI_ADDR` / `PCF_SBI_PORT`)
    /// too. The tests that point them at a recording stand-in already set them under
    /// `SmfEnvGuard`, so this is that global's one lock, not a second. Every test that
    /// RESOLVES the PCF takes it as well -- a registration that reaches the Accept
    /// (the UE policy create, and the AM policy create before it), a deregistration
    /// of a UE holding a policy association, a PCF termination callback -- or its
    /// Npcf call lands on whichever stand-in a sibling has pointed the variables at
    /// (an unexpected `POST /npcf-ue-policy-control/v1/policies`, #1933).
    /// `assert_pcf_env_lock_held` (test builds) enforces that at each resolution
    /// site. A test holding other locks takes this one AFTER `CONTEXT_GUARD`,
    /// [`CONNECTED_DOWNLINK_LOCK`] and `sbi_path::nf_cache_test_lock`, and BEFORE
    /// [`AUSF_ENV_LOCK`], `context::PAGING_MAP_TEST_LOCK`, the Namf
    /// `dereg_queue_test_lock` and [`PAGING_STRATEGY_LOCK`] -- the order the existing
    /// `SmfEnvGuard` tests already use, so no two tests can deadlock.
    pub static SMF_ENV_LOCK: Mutex<()> = Mutex::const_new(());

    /// #2039: a test that replaces part of the process-wide AMF context (the served
    /// GUAMIs, `served_guami`, read by every GUTI resolution; the NAS algorithm orders,
    /// #2410) must hold [`CONTEXT_GUARD`]. Two GUAMI guards
    /// each save the list and put it back on drop, so one held outside the lock
    /// restored a stale (empty) list in the middle of a sibling's registration:
    /// "the UNACKNOWLEDGED 5G-GUTI must identify the UE" at shuffle seed 1, every
    /// run. Called by those guards; panics when nobody holds the lock, so a test
    /// that forgets it fails deterministically.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn assert_context_guard_held(what: &str) {
        if CONTEXT_GUARD.try_lock().is_ok() {
            panic!(
                "{what} replaces part of the process-wide AMF context with CONTEXT_GUARD \
                 free: take it (#2039)"
            );
        }
    }

    /// #2039: the association most handler tests put their UEs on (their `ASSOC`
    /// constant, and the literal `1`). The UE store is process-wide, so an
    /// association-wide release of it (an SCTP association loss, a whole-interface
    /// NG Reset) idles every running test's UE on it: about sixty in a full run,
    /// whose activations are then rolled back and whose Accepts are not sent.
    #[cfg(test)]
    pub(crate) const SHARED_TEST_ASSOCIATION: u64 = 1;

    /// Test-only: refuse an association-wide release of
    /// [`SHARED_TEST_ASSOCIATION`] (#2039), so a test that would idle its
    /// siblings' UEs fails by name, deterministically, instead of making
    /// unrelated SMF-session tests flake. A test that releases a whole association
    /// uses one of its own.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn refuse_releasing_the_shared_test_association(association_id: u64, what: &str) {
        if association_id == SHARED_TEST_ASSOCIATION {
            panic!(
                "{what} of association {association_id}, which every handler test's UEs \
                 share: it would idle them all (#2039); use an association of this test's own"
            );
        }
    }

    /// Test-only enforcement of [`SMF_ENV_LOCK`] for the PCF endpoint (#1933): every
    /// site that resolves the PCF calls this first, and it panics when nobody holds
    /// the lock. As with [`assert_paging_strategy_lock_held`], a test that resolves
    /// the PCF without the lock then fails deterministically whenever it runs alone,
    /// and in most parallel runs too.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn assert_pcf_env_lock_held() {
        if SMF_ENV_LOCK.try_lock().is_ok() {
            panic!(
                "the PCF endpoint was resolved with SMF_ENV_LOCK free: take it in this \
                 test (#1933)"
            );
        }
    }

    /// Serialises tests that drain the process-global connected-UE downlink queue
    /// (`AmfContext::connected_downlink_queue`, drained by
    /// `NgapServer::process_connected_downlinks`). A drain takes EVERY queued item,
    /// so two such tests in parallel steal each other's transfers. A tokio mutex,
    /// because the guard is held across the drain's `.await`s.
    ///
    /// A test that takes several locks takes them in this order, or two tests can wait for each
    /// other: the emergency policy or congestion guard, `REACHABILITY_SWEEP_TEST_LOCK`,
    /// [`CONTEXT_GUARD`], this one, `NSAC_TEST_LOCK`, `nf_cache_test_lock`, [`SMF_ENV_LOCK`],
    /// [`AUSF_ENV_LOCK`], `DEREG_QUEUE_TEST_LOCK`, [`POSITIONING_DL_LOCK`],
    /// [`UE_AMBR_MODIFICATION_LOCK`], `PAGING_MAP_TEST_LOCK`, [`PAGING_STRATEGY_LOCK`].
    pub static CONNECTED_DOWNLINK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// #1776: serialises tests that read or drain the process-global UE-AMBR
    /// modification queue (`AmfContext::ue_ambr_modification_queue`, drained by
    /// `NgapServer::process_ue_ambr_modifications`), for the reason given for
    /// [`CONNECTED_DOWNLINK_LOCK`]. A test that also takes the Namf tests'
    /// `DEREG_QUEUE_TEST_LOCK` takes that one first.
    pub static UE_AMBR_MODIFICATION_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    /// Serialises tests that drain the process-global positioning / UE-policy
    /// downlink queue (`AmfContext::positioning_dl_queue`, drained by
    /// `NgapServer::process_positioning_downlinks`), for the reason given for
    /// [`CONNECTED_DOWNLINK_LOCK`].
    pub static POSITIONING_DL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Serialises tests that set the process-global paging strategy
    /// (`AmfContext::paging_strategy`, read by every page the AMF queues) with tests
    /// that queue a page under the default (#1588). Under `nwdaf-mobility` a page
    /// queued by another test waits for an NWDAF query, counts into the
    /// process-global hint outcomes, and takes an in-flight permit; under
    /// `recommended-first` it is paged on stored cells. `CONTEXT_GUARD` does not
    /// cover it: the downlink tests that page hold their own queue locks instead.
    /// Take it last, after any other lock, and take no other lock while holding it,
    /// so a holder never waits on another. Sync tests take it with
    /// `blocking_lock()`.
    pub static PAGING_STRATEGY_LOCK: Mutex<()> = Mutex::const_new(());

    /// Test-only enforcement of [`PAGING_STRATEGY_LOCK`] (#1588 review): every reader
    /// of the paging strategy calls this, and it panics when nobody holds the lock.
    /// A test that reads the strategy without the lock then fails deterministically
    /// whenever it runs alone, and in most parallel runs too.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn assert_paging_strategy_lock_held() {
        if PAGING_STRATEGY_LOCK.try_lock().is_ok() {
            panic!(
                "the paging strategy was read with PAGING_STRATEGY_LOCK free: take it in \
                 this test (#1588)"
            );
        }
    }

    /// Serialises tests that set the AUSF endpoint environment variables
    /// (`AUSF_SBI_ADDR` / `AUSF_SBI_PORT`), for the same reason as
    /// [`SMF_ENV_LOCK`].
    ///
    /// #1974: and every test that RESOLVES the AUSF (a registration reaching
    /// `start_authentication`), including the ones that rely on NO AUSF being
    /// reachable: while a sibling's stand-in AUSF is pointed at, their
    /// Nausf_UEAuthentication call reaches it and succeeds, so the failure arm they
    /// assert never runs (`an_ausf_failure_whose_reject_cannot_be_sent_still_releases_the_ue`),
    /// and the sibling's stand-in sees a request it did not expect
    /// (`a_callback_while_the_ausf_confirms_is_kept_1774`'s "the UE").
    /// `assert_ausf_env_lock_held` enforces it at the resolution sites.
    pub static AUSF_ENV_LOCK: Mutex<()> = Mutex::const_new(());

    /// Test-only enforcement of [`AUSF_ENV_LOCK`] (#1974), as
    /// [`assert_pcf_env_lock_held`] is for the PCF.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn assert_ausf_env_lock_held() {
        if AUSF_ENV_LOCK.try_lock().is_ok() {
            panic!(
                "the AUSF endpoint was resolved with AUSF_ENV_LOCK free: take it in this \
                 test (#1974)"
            );
        }
    }

    /// The stand-in for a producer at `port` of this host.
    #[cfg(test)]
    pub(crate) fn loopback(port: u16) -> nextgcore_sbi::delegated::Producer {
        nextgcore_sbi::delegated::Producer::At("127.0.0.1".to_string(), port)
    }

    /// Serialises tests that set the UCMF endpoint environment variables
    /// (`UCMF_SBI_ADDR` / `UCMF_SBI_PORT`), for the same reason as
    /// [`SMF_ENV_LOCK`].
    pub static UCMF_ENV_LOCK: Mutex<()> = Mutex::const_new(());

    /// The lock for the process-global broadcast MBS contexts, declared beside
    /// them in `crate::context` (#1822 item 2) and re-exported here for the peer
    /// crates' tests (mbsmfd, #1758).
    pub use crate::context::MBS_CONTEXT_LOCK;

    /// Initialize the process-global AMF context for in-process strict-peer
    /// tests (wraps [`crate::context::amf_context_init`] with test capacities).
    pub fn init_context() {
        crate::context::amf_context_init(64, 1024, 4096);
    }
}

use anyhow::Result;
use clap::Parser;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

// ---------------------------------------------------------------------------
// Typed YAML configuration structs
// ---------------------------------------------------------------------------

/// `maxnoofEPLMNs` (TS 38.413 §9.3.1.85), and the room of the PLMN list for the UE (TS 24.008
/// §10.5.1.13).
const MAX_EQUIVALENT_PLMNS: usize = 15;

#[derive(Debug, Default, Clone, Deserialize)]
struct PlmnIdYaml {
    mcc: Option<serde_yaml::Value>,
    mnc: Option<serde_yaml::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct AmfIdYaml {
    region: Option<u8>,
    set: Option<u16>,
    pointer: Option<u8>,
}

#[derive(Debug, Default, Deserialize)]
struct GuamiYaml {
    plmn_id: Option<PlmnIdYaml>,
    amf_id: Option<AmfIdYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct TaiYaml {
    plmn_id: Option<PlmnIdYaml>,
    tac: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
struct SNssaiYaml {
    sst: Option<u8>,
    sd: Option<u32>,
}

/// An entry of `amf.default_dnn`.
#[derive(Debug, Default, Deserialize)]
struct DefaultDnnYaml {
    s_nssai: SNssaiYaml,
    dnn: String,
}

#[derive(Debug, Default, Deserialize)]
struct PlmnSupportYaml {
    plmn_id: Option<PlmnIdYaml>,
    s_nssai: Option<Vec<SNssaiYaml>>,
    equivalent_plmns: Option<Vec<PlmnIdYaml>>,
}

#[derive(Debug, Default, Deserialize)]
struct SecurityYaml {
    integrity_order: Option<Vec<String>>,
    ciphering_order: Option<Vec<String>>,
    /// The horizontal K_AMF derivation of a handover to another AMF (TS 33.501 §6.9.2.3.3). Off
    /// when absent.
    horizontal_derivation_at_handover: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct NetworkNameYaml {
    full: Option<String>,
    short: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct NrfClientYaml {
    uri: String,
}

#[derive(Debug, Default, Deserialize)]
struct SbiClientYaml {
    nrf: Option<Vec<NrfClientYaml>>,
}

#[derive(Debug, Default, Deserialize)]
struct SbiYaml {
    client: Option<SbiClientYaml>,
    /// `amf.sbi.server[]`: the first entry is the SBI listen address unless
    /// `AMF_SBI_ADDR` / `AMF_SBI_PORT` name one (#1311).
    server: Option<Vec<ListenServerYaml>>,
}

/// Wave-6 H9 NAS-security canary knob (`amf.nas.use_nextgcore_security`).
/// Default OFF (absent → legacy byte-for-byte NAS path). The `AMF_NAS_SECURITY`
/// env override takes precedence over this yaml value; see
/// `context::resolve_nas_security_canary`.
#[derive(Debug, Default, Deserialize)]
struct NasYaml {
    use_nextgcore_security: Option<bool>,
}

/// The `amf.emergency` block (#361).
///
/// `allow_unauthenticated` is the regulatory switch TS 33.501 §10.2.2.2 and §6.7.3.6 require
/// to be configurable: whether an EMERGENCY registration the network could not authenticate
/// (e.g. the AUSF is unreachable) proceeds with NIA0/NEA0 restricted to the emergency DNN, or
/// is refused. Default `true`; see `emergency::EmergencyPolicy` for the §5.1.2 argument and
/// `specs/decide-unauthenticated-emergency-registration.md` for the full one. The
/// `AMF_EMERGENCY_ALLOW_UNAUTHENTICATED` env override takes precedence.
#[derive(Debug, Default, Deserialize)]
struct EmergencyYaml {
    allow_unauthenticated: Option<bool>,
    /// #2033: the Emergency Configuration Data's S-NSSAI (TS 23.501 §5.16.4.1).
    s_nssai: Option<SNssaiYaml>,
}

/// A single `<timer>: { value: <seconds> }` entry under `amf.time`.
///
/// The nesting under `value` mirrors the shipped configs
/// (`docker/rust/configs/5gc/amf.yaml`, `k8s/manifests/configmap.yaml`,
/// `deploy/helm/.../configmap.yaml`), all of which write
/// `time: { t3512: { value: 540 } }`.
#[derive(Debug, Default, Deserialize)]
struct TimerValueYaml {
    value: Option<u64>,
}

/// The `amf.time` block: 5GMM timers the AMF signals to the UE, in seconds.
///
/// Both are IEs of the Registration Accept: `t3512` as GPRS Timer 3, `t3502` as
/// GPRS Timer 2 and only when it is set (TS 24.501 §8.2.7.18).
///
/// Read from the AMF's own file at the start; no shared library reads it.
#[derive(Debug, Default, Deserialize)]
struct TimeYaml {
    t3502: Option<TimerValueYaml>,
    t3512: Option<TimerValueYaml>,
}

/// The `amf.paging` block (#1442).
#[derive(Debug, Default, Deserialize)]
struct PagingYaml {
    /// `registration-area` (the default), `recommended-first` or `nwdaf-mobility`
    /// (nextgsim#464). Any other value fails the parse, and so startup.
    strategy: Option<context::PagingStrategy>,
}

#[derive(Debug, Default, Deserialize)]
struct AmfSection {
    amf_name: Option<String>,
    /// TS 23.501 §5.19.3, TS 38.413 §9.3.1.32: the weight with which a gNB gives this AMF its
    /// new UEs. 255 when absent.
    relative_capacity: Option<u8>,
    network_name: Option<NetworkNameYaml>,
    guami: Option<Vec<GuamiYaml>>,
    tai: Option<Vec<TaiYaml>>,
    plmn_support: Option<Vec<PlmnSupportYaml>>,
    /// #2794, TS 23.501 §5.15.5.2.1: by local policy, add every Subscribed S-NSSAI served
    /// here to the Allowed NSSAI, not only the requested ones. Off when absent.
    allow_all_subscribed_nssai: Option<bool>,
    /// N2 handovers between this AMF and others of the PLMN (TS 23.502 §4.9.1.3). On when
    /// absent.
    inter_amf_handover: Option<bool>,
    /// TS 23.501 §5.6.1: the DNN of a PDU session for which the UE names none, on a slice
    /// whose subscription has no default DNN.
    default_dnn: Option<Vec<DefaultDnnYaml>>,
    /// When the NSSF is asked: `when-needed` (the default) or `always`.
    ask_nssf: Option<String>,
    /// TS 29.531 §5.3.2.2: tell the NSSF which slices are served in which tracking area. Off
    /// when absent.
    report_slices: Option<bool>,
    /// TS 29.536 §4.1A: the NSAC service area that this AMF belongs to.
    nsac_service_area: Option<String>,
    /// #4020: the home PLMNs whose roamers are counted for the S-NSSAI of that PLMN too.
    #[serde(default)]
    nsac_home_plmns: Vec<PlmnDigitsYaml>,
    /// TS 23.501 §5.3.4.3.1: the priorities of the slice groups (NSAG), local policy.
    slice_group_priority: Option<Vec<SliceGroupPriorityYaml>>,
    security: Option<SecurityYaml>,
    sbi: Option<SbiYaml>,
    /// `amf.ngap.server[]`: the first entry is the NGAP listen address unless
    /// `--ngap-addr` names one (#1311).
    ngap: Option<NgapYaml>,
    nas: Option<NasYaml>,
    time: Option<TimeYaml>,
    emergency: Option<EmergencyYaml>,
    paging: Option<PagingYaml>,
    /// TS 23.501 §5.16.3.2: tell the UEs that voice over IMS works here. Off when absent.
    ims_voice_over_ps: Option<bool>,
    /// MICO mode for the UEs that ask for it (#3632).
    mico: Option<power_saving::Settings>,
    /// Extended DRX for the UEs that ask for it (#3632).
    extended_drx: Option<extended_drx::Settings>,
    /// How fast the UEs are restored at the UDM after a data loss (#3567).
    udm_restoration: Option<nextgcore_sbi::restoration_run::Pace>,
}

/// The DNNs of `amf.default_dnn`.
fn default_dnns(entries: &[DefaultDnnYaml]) -> anyhow::Result<Vec<smf_selection::ConfiguredDnn>> {
    let one = |e: &DefaultDnnYaml| {
        let sst = e.s_nssai.sst.unwrap_or_default();
        if sst == 0 || matches!(e.dnn.as_str(), "" | "*") {
            anyhow::bail!("amf.default_dnn needs an S-NSSAI with an SST from 1 and one DNN");
        }
        Ok(smf_selection::ConfiguredDnn {
            s_nssai: context::SNssai {
                sst,
                sd: e.s_nssai.sd,
            },
            dnn: e.dnn.clone(),
        })
    };
    entries.iter().map(one).collect()
}

/// Whether `amf.ask_nssf` is `always`.
fn always_ask_nssf(setting: Option<&str>) -> anyhow::Result<bool> {
    match setting {
        None | Some("when-needed") => Ok(false),
        Some("always") => Ok(true),
        Some(other) => anyhow::bail!("amf.ask_nssf is when-needed or always, not {other:?}"),
    }
}

/// The area of `amf.nsac_service_area`.
fn nsac_service_area(setting: Option<&str>) -> anyhow::Result<Option<String>> {
    match setting.map(str::trim) {
        Some("" | nextgcore_sbi::nsacf_selection::ENTIRE_PLMN) => anyhow::bail!(
            "amf.nsac_service_area is the name of one NSAC service area; leave it out when the \
             network has none"
        ),
        area => Ok(area.map(str::to_string)),
    }
}

/// A PLMN as a setting has it.
#[derive(Debug, Default, Deserialize)]
struct PlmnDigitsYaml {
    #[serde(default)]
    mcc: serde_yaml::Value,
    #[serde(default)]
    mnc: serde_yaml::Value,
}

/// The PLMNs of `amf.nsac_home_plmns`.
fn nsac_home_plmns(entries: &[PlmnDigitsYaml]) -> anyhow::Result<Vec<context::PlmnId>> {
    use nextgcore_core::plmn::{config_digits, PlmnPart};
    let one = |(at, plmn): (usize, &PlmnDigitsYaml)| {
        let field = |name: &str| format!("amf.nsac_home_plmns[{at}].{name}");
        let mcc = config_digits(&field("mcc"), PlmnPart::Mcc, &plmn.mcc)?;
        let mnc = config_digits(&field("mnc"), PlmnPart::Mnc, &plmn.mnc)?;
        Ok(context::PlmnId::new(&mcc, &mnc))
    };
    let plmns: Result<_, String> = entries.iter().enumerate().map(one).collect();
    plmns.map_err(anyhow::Error::msg)
}

/// An entry of `amf.slice_group_priority`.
#[derive(Debug, Default, Deserialize)]
struct SliceGroupPriorityYaml {
    nsag_id: Option<i64>,
    priority: Option<i64>,
}

/// The priorities of `amf.slice_group_priority`.
fn slice_group_priorities(
    entries: &[SliceGroupPriorityYaml],
) -> anyhow::Result<slice_information::Priorities> {
    let mut priorities = slice_information::Priorities::new();
    for entry in entries {
        let octet = |value: Option<i64>| value.and_then(|value| u8::try_from(value).ok());
        let (Some(id), Some(priority)) = (octet(entry.nsag_id), octet(entry.priority)) else {
            anyhow::bail!(
                "amf.slice_group_priority needs an nsag_id and a priority from 0 to 255: {entry:?}"
            );
        };
        if priorities.insert(id, priority).is_some() {
            anyhow::bail!("amf.slice_group_priority names the nsag_id {id} twice");
        }
    }
    Ok(priorities)
}

#[derive(Debug, Default, Deserialize)]
struct AmfYaml {
    amf: Option<AmfSection>,
}

/// What to say at the start about the null algorithm in a list of `amf.security` (#3985). `kind`
/// is "integrity" or "ciphering".
fn null_algorithm_warning(kind: &str, order: &[u8]) -> Option<String> {
    let null = if kind == "integrity" { "NIA0" } else { "NEA0" };
    let at = order.iter().position(|n| *n == 0)?;
    if order[at..].iter().any(|n| *n != 0) {
        return Some(format!(
            "amf.security.{kind}_order has {null} before other algorithms. It is taken as the \
             last one: a UE gets it only when it has none of the others"
        ));
    }
    (kind == "ciphering" && at == 0).then(|| {
        "amf.security.ciphering_order has NEA0 alone: NAS messages are not ciphered".to_string()
    })
}

/// The lists `AmfApp::resolve_lists` resolved from a configuration, ready to apply.
/// `None` for a list the file leaves out.
struct ResolvedLists {
    guami: Option<Vec<context::Guami>>,
    tai: Option<Vec<context::ServedTai>>,
    plmn_support: Option<Vec<context::PlmnSupport>>,
    equivalent_plmns: HashMap<context::PlmnId, Vec<context::PlmnId>>,
    /// `amf.security.integrity_order`, as NIA numbers (#2402).
    integrity_order: Option<Vec<u8>>,
    /// `amf.security.ciphering_order`, as NEA numbers (#2402).
    ciphering_order: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// OAuth2 rollout (Wave-6 H8): opt-in producer verification + outbound consumer
// token install. Default OFF so the matched-sim E2E path is byte-unchanged;
// the docker `amf-oauth2.yaml` overlay (or NEXTGCORE_SBI_OAUTH2_REQUIRE=1) sets
// `amf.sbi.oauth2.require: true`. TS 33.501 §13.4.1, TS 29.510 §5.4.2.
// ---------------------------------------------------------------------------

/// Process-wide OAuth2 client for automatic Bearer-token acquisition on
/// outbound SBI calls (installed only when OAuth2 enforcement is enabled).
static OAUTH2_CLIENT: std::sync::OnceLock<Option<Arc<nextgcore_sbi::oauth::OAuth2Client>>> =
    std::sync::OnceLock::new();

/// The shared OAuth2 client, if SBI OAuth2 enforcement is enabled (Wave-6 H8
/// Phase A). Outbound SBI clients attach a token via `client.with_oauth2`.
fn oauth2_client() -> Option<Arc<nextgcore_sbi::oauth::OAuth2Client>> {
    OAUTH2_CLIENT.get().and_then(|opt| opt.clone())
}

/// Attach the process-wide OAuth2 client (when enforcement is on) so the
/// outbound request carries an NRF-issued Bearer token scoped to `target`
/// (aud = the target NF type, TS 33.501 §13.4.1). A no-op when enforcement is
/// off — the matched-sim default — because `oauth2_client()` is then `None`,
/// so the outbound wire is byte-unchanged. Wave-6 H8 Phase A (consumer attach).
pub(crate) fn attach_oauth2(
    client: nextgcore_sbi::client::SbiClient,
    target: nextgcore_sbi::types::NfType,
) -> nextgcore_sbi::client::SbiClient {
    match oauth2_client() {
        Some(oauth2) => client.with_oauth2(oauth2, target),
        None => client,
    }
}

/// The outbound OAuth2 client this AMF requests its access tokens with. It asks
/// as this process's AMF NF Instance ID, which the NRF issues as the token's
/// `sub`: the identity an SMF binds an SM context to (#1860) and the one this
/// AMF names as `servingNfId` on an AMF change, so the two must stay one value
/// (#1931).
pub(crate) fn amf_oauth2_client(nrf_uri: &str) -> Arc<nextgcore_sbi::oauth::OAuth2Client> {
    Arc::new(nextgcore_sbi::oauth::OAuth2Client::new(
        nrf_uri,
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf)
            .to_string(),
        nextgcore_sbi::types::NfType::Amf,
    ))
}

/// Parse the opt-in `sbi.oauth2.require` knob (Wave-6 H8). Default false so the
/// matched-sim path is untouched. Honors `NEXTGCORE_SBI_OAUTH2_REQUIRE` first
/// (overlay-friendly), then the yaml `<nf>.sbi.oauth2.require` (root-key
/// agnostic: true iff any top-level section sets it).
fn oauth2_required(config_path: &str) -> bool {
    if let Ok(v) = std::env::var("NEXTGCORE_SBI_OAUTH2_REQUIRE") {
        return matches!(v.trim(), "1" | "true" | "TRUE" | "yes");
    }
    let Ok(content) = std::fs::read_to_string(config_path) else {
        return false;
    };
    let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(&content) else {
        return false;
    };
    value.as_mapping().is_some_and(|map| {
        map.values().any(|section| {
            section
                .get("sbi")
                .and_then(|s| s.get("oauth2"))
                .and_then(|o| o.get("require"))
                .and_then(|r| r.as_bool())
                .unwrap_or(false)
        })
    })
}

/// Apply OAuth2 producer enforcement to `cfg` and install the outbound OAuth2
/// client (Wave-6 H8). The server verifies incoming Bearer tokens against the
/// NRF JWKS and requires `aud` to include NfType::Amf; with no NRF URI
/// configured it fails closed (503, per nextgcore-sbi server.rs).
async fn apply_oauth2_enforcement(
    mut cfg: nextgcore_sbi::server::SbiServerConfig,
) -> nextgcore_sbi::server::SbiServerConfig {
    let nrf_uri = nextgcore_sbi::context::global_context().get_nrf_uri().await;
    cfg.require_oauth2 = true;
    cfg.oauth2_jwks_uri = nrf_uri.as_deref().map(|uri| {
        nextgcore_sbi::oauth::JwksCache::for_nrf(uri)
            .jwks_uri()
            .to_string()
    });
    cfg = cfg.with_expected_audience_nf_type(nextgcore_sbi::types::NfType::Amf);
    if let Some(uri) = nrf_uri.as_deref() {
        let _ = OAUTH2_CLIENT.set(Some(amf_oauth2_client(uri)));
        // #1667: the same client gives this NF's own NRF calls their access token.
        nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(OAUTH2_CLIENT.get().cloned().flatten());
    }
    log::info!(
        "OAuth2 enforcement enabled (JWKS: {})",
        cfg.oauth2_jwks_uri.as_deref().unwrap_or("UNCONFIGURED")
    );
    cfg
}

/// NextGCore AMF - Access and Mobility Management Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-amfd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Access and Mobility Management Function")]
struct Args {
    /// Configuration file path
    #[arg(short, long, default_value = "/etc/nextgcore/amf.yaml")]
    config: String,

    /// Log level (trace, debug, info, warn, error). Without it, the config
    /// file's `logger.level`, else `info`; `RUST_LOG` overrides (#691).
    #[arg(short, long)]
    log_level: Option<String>,

    /// Disable color output
    #[arg(long)]
    no_color: bool,

    /// Deprecated, no effect: the process stays in the foreground
    #[arg(short, long)]
    daemon: bool,

    /// NGAP bind address, `ip:port`. Without it, `amf.ngap.server[0]` from the
    /// config file (#1311), else loopback (#1308): a gNB on another host needs one
    /// of the two set to an address of the AMF it can reach.
    #[arg(long)]
    ngap_addr: Option<String>,

    /// SCTP transport backend: "userspace" (sctp-proto over UDP, matched
    /// nextgsim gNB) or "kernel" (native Linux kernel SCTP for a standard
    /// external RAN; needs the `kernel-sctp` build feature + libsctp).
    #[arg(long, default_value = "userspace")]
    sctp_backend: String,
}

/// `<section>.<if>.server[]` entries, for the listen addresses (#1311).
#[derive(Debug, Default, Deserialize)]
struct ListenServerYaml {
    address: Option<String>,
    port: Option<u16>,
    /// `amf.sbi.server[0].advertise` (#1322): the host peers are told, when it is
    /// not the bind address.
    advertise: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ListenIfYaml {
    server: Option<Vec<ListenServerYaml>>,
}

#[derive(Debug, Default, Deserialize)]
struct NgapYaml {
    server: Option<Vec<ListenServerYaml>>,
    sctp: Option<NgapSctpYaml>,
    security: Option<n2_security::N2SecurityYaml>,
    /// How long an association may exist without a successful NG Setup (#3141).
    setup_timeout_ms: Option<u64>,
    /// How long an orderly stop waits after the AMF STATUS INDICATION (#2685).
    removal_wait_ms: Option<u64>,
    /// The AMF that takes over the GUAMIs of this one when it stops (#2685).
    backup_amf_name: Option<String>,
}

impl NgapYaml {
    fn removal(&self) -> std::result::Result<Removal, String> {
        let wait_ms = self.removal_wait_ms.unwrap_or(DEFAULT_REMOVAL_WAIT_MS);
        if !(100..=10_000).contains(&wait_ms) {
            return Err(format!(
                "amf.ngap.removal_wait_ms: {wait_ms} is not within 100 to 10000"
            ));
        }
        if let Some(name) = &self.backup_amf_name {
            // TS 38.413 §9.3.3.21: PrintableString (SIZE(1..150, ...)).
            if !ngap_asn1::is_amf_name(name) {
                return Err(format!(
                    "amf.ngap.backup_amf_name: {name:?} is not a PrintableString of 1 to 150 \
                     characters"
                ));
            }
        }
        Ok(Removal {
            wait: std::time::Duration::from_millis(wait_ms),
            backup_amf_name: self.backup_amf_name.clone(),
        })
    }

    fn setup_timeout(&self) -> std::result::Result<std::time::Duration, String> {
        let Some(ms) = self.setup_timeout_ms else {
            return Ok(ngap_path::DEFAULT_NG_SETUP_TIMEOUT);
        };
        let timeout = std::time::Duration::from_millis(ms);
        if timeout <= ngap_path::NG_SETUP_TIME_TO_WAIT {
            return Err(format!(
                "amf.ngap.setup_timeout_ms: {ms} leaves no time for another try after the \
                 {:?} that a refused gNB is told to wait",
                ngap_path::NG_SETUP_TIME_TO_WAIT
            ));
        }
        Ok(timeout)
    }
}

/// `amf.ngap.removal_wait_ms` when it is not set.
const DEFAULT_REMOVAL_WAIT_MS: u64 = 1_000;

/// What the gNBs are told when this AMF stops (#2685).
#[derive(Debug, Clone)]
struct Removal {
    wait: std::time::Duration,
    backup_amf_name: Option<String>,
}

impl Default for Removal {
    fn default() -> Self {
        Self {
            wait: std::time::Duration::from_millis(DEFAULT_REMOVAL_WAIT_MS),
            backup_amf_name: None,
        }
    }
}

/// `amf.ngap.sctp`: when the userspace SCTP backend gives up a gNB that stopped answering
/// (#2673), and how many associations either backend holds (#2674). A key left out keeps its
/// default; an unknown one is a mistake.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NgapSctpYaml {
    heartbeat_interval_ms: Option<u64>,
    rto_initial_ms: Option<u64>,
    rto_min_ms: Option<u64>,
    rto_max_ms: Option<u64>,
    max_retransmissions: Option<usize>,
    max_associations: Option<u32>,
}

impl NgapSctpYaml {
    fn resolve(&self) -> std::result::Result<ngap_path::NgapSctpConfig, String> {
        let mut config = ngap_path::NgapSctpConfig::default();
        let detection = &mut config.failure_detection;
        for (value, field) in [
            (
                self.heartbeat_interval_ms,
                &mut detection.heartbeat_interval,
            ),
            (self.rto_initial_ms, &mut detection.rto_initial),
            (self.rto_min_ms, &mut detection.rto_min),
            (self.rto_max_ms, &mut detection.rto_max),
        ] {
            if let Some(ms) = value {
                *field = std::time::Duration::from_millis(ms);
            }
        }
        if let Some(max) = self.max_retransmissions {
            detection.max_retransmissions = max;
        }
        detection
            .check()
            .map_err(|why| format!("amf.ngap.sctp: {why}"))?;
        if let Some(max) = self.max_associations {
            if max == 0 {
                return Err("amf.ngap.sctp: max_associations must be at least 1".to_string());
            }
            config.max_associations = max;
        }
        Ok(config)
    }
}

/// The listen addresses the config file names (#1311): the first `server` of
/// `amf.ngap` and of `amf.sbi`, as (address, port).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ConfigListen {
    ngap: Option<(String, Option<u16>)>,
    sbi: Option<(String, Option<u16>)>,
    sbi_advertise: Option<String>,
}

fn first_server(servers: Option<&Vec<ListenServerYaml>>) -> Option<(String, Option<u16>)> {
    let entry = servers?.first()?;
    Some((entry.address.clone()?, entry.port))
}

impl ConfigListen {
    fn of(section: &AmfSection) -> Self {
        Self {
            ngap: first_server(section.ngap.as_ref().and_then(|n| n.server.as_ref())),
            sbi: first_server(section.sbi.as_ref().and_then(|s| s.server.as_ref())),
            sbi_advertise: section
                .sbi
                .as_ref()
                .and_then(|s| s.server.as_ref())
                .and_then(|s| s.first())
                .and_then(|e| e.advertise.clone()),
        }
    }
}

/// #1311: the NGAP listen address. `--ngap-addr`, else `amf.ngap.server[0]`, else
/// `127.0.0.1:38412` (#1308: never a wider default).
fn resolve_ngap_addr(cli: Option<&str>, config: &ConfigListen) -> Result<SocketAddr> {
    if let Some(cli) = cli {
        return cli
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid NGAP address '{cli}': {e}"));
    }
    match config.ngap.clone() {
        Some((address, port)) => {
            nextgcore_core::sockaddr::parse_listen_addr(&address, port.unwrap_or(38412))
                .map_err(|e| anyhow::anyhow!("Invalid amf.ngap.server address '{address}': {e}"))
        }
        None => Ok(SocketAddr::from(([127, 0, 0, 1], 38412))),
    }
}

/// #1311, #1322: the SBI endpoint. The bind is `AMF_SBI_ADDR` / `AMF_SBI_PORT`,
/// else `amf.sbi.server[0]`, else `127.0.0.1:7777`. The host peers are told (the
/// NRF NFProfile and every callback URI) is `NEXTGCORE_SBI_ADVERTISE`, else
/// `amf.sbi.server[0].advertise`, else the bind when it is not a wildcard.
fn resolve_sbi(
    env_addr: Option<String>,
    env_port: Option<u16>,
    config: &ConfigListen,
) -> nextgcore_core::sockaddr::SbiEndpoint {
    let yaml = config.sbi.clone();
    nextgcore_core::sockaddr::SbiEndpoint::resolve(
        env_addr.as_deref(),
        env_port,
        None,
        yaml.as_ref().map(|(a, _)| a.as_str()),
        yaml.as_ref().and_then(|(_, p)| *p),
        config.sbi_advertise.as_deref(),
        7777,
    )
}

/// #1322: the advertised SBI host and port, or why the AMF must not start. Every
/// callback URI the AMF hands a peer is mandatory in its request (TS 29.502
/// `smContextStatusUri`, TS 29.503 `deregCallbackUri`, TS 29.507
/// `notificationUri`, ...), so with a wildcard bind and nothing reachable to
/// advertise there is no URI to omit them for: the AMF refuses to start.
fn advertised_endpoint(
    sbi: &nextgcore_core::sockaddr::SbiEndpoint,
) -> Result<(String, u16), String> {
    sbi.registration_host()
        .map(|host| (host.to_string(), sbi.port))
        .map_err(|why| format!("refusing to start: {why}"))
}

/// AMF application state
pub struct AmfApp {
    /// Running flag
    running: Arc<AtomicBool>,
    /// Timer manager
    timer_manager: timer::TimerManager,
    /// Metrics
    metrics: metrics::AmfMetrics,
    /// NGAP event channel sender
    ngap_event_tx: Option<mpsc::Sender<event::AmfEvent>>,
    /// NGAP event channel receiver
    ngap_event_rx: Option<mpsc::Receiver<event::AmfEvent>>,
    /// The listen addresses the config file names, read with the rest of it.
    config_listen: ConfigListen,
    /// `amf.ngap.sctp`; `None` when the file does not have it.
    ngap_sctp: Option<ngap_path::NgapSctpConfig>,
    /// `amf.ngap.security` (#2688).
    n2_security: n2_security::N2Security,
    /// `amf.ngap.setup_timeout_ms` (#3141).
    ng_setup_timeout: std::time::Duration,
    /// `amf.ngap.removal_wait_ms` and `amf.ngap.backup_amf_name` (#2685).
    removal: Removal,
    /// The SBI bind and advertised host (#1322), resolved in `init`.
    sbi: nextgcore_core::sockaddr::SbiEndpoint,
}

impl AmfApp {
    /// Create a new AMF application
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel(1024);
        Self {
            running: Arc::new(AtomicBool::new(true)),
            timer_manager: timer::TimerManager::new(),
            metrics: metrics::AmfMetrics::new(),
            ngap_event_tx: Some(tx),
            ngap_event_rx: Some(rx),
            config_listen: ConfigListen::default(),
            ngap_sctp: None,
            n2_security: Default::default(),
            ng_setup_timeout: ngap_path::DEFAULT_NG_SETUP_TIMEOUT,
            removal: Removal::default(),
            sbi: nextgcore_core::sockaddr::SbiEndpoint {
                host: nextgcore_core::sockaddr::DEFAULT_LISTEN_HOST.to_string(),
                port: 7777,
                advertise: Some(nextgcore_core::sockaddr::DEFAULT_LISTEN_HOST.to_string()),
            },
        }
    }

    /// Initialize the AMF application
    pub async fn init(&mut self, config_path: &str) -> Result<()> {
        log::info!("Initializing AMF...");

        // Initialize AMF context
        context::amf_context_init(64, 1024, 4096);

        // Load configuration from YAML file
        self.load_config(config_path).await?;

        // #1322: resolve the SBI endpoint before anything can build a URI on it,
        // and refuse to start when there is nothing reachable to advertise.
        self.sbi = resolve_sbi(
            std::env::var("AMF_SBI_ADDR").ok(),
            std::env::var("AMF_SBI_PORT")
                .ok()
                .and_then(|p| p.parse().ok()),
            &self.config_listen,
        );
        let (host, port) = advertised_endpoint(&self.sbi).map_err(|why| {
            anyhow::anyhow!(
                "{why}. Set NEXTGCORE_SBI_ADVERTISE or amf.sbi.server[0].advertise, or bind \
                 AMF_SBI_ADDR to a reachable address"
            )
        })?;
        sbi_path::set_advertised_sbi(host, port);

        // Initialize SBI
        sbi_path::amf_sbi_open().await?;

        log::info!("AMF initialized successfully");
        Ok(())
    }

    /// Load configuration from YAML file
    async fn load_config(&mut self, config_path: &str) -> Result<()> {
        log::info!("Loading configuration from: {config_path}");

        // #1313 review: no file is no config, but a file that is there and cannot be
        // read or parsed fails startup. Falling back to the defaults would turn a
        // typo into an AMF listening on loopback with no warning.
        let config_content = match std::fs::read_to_string(config_path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                log::warn!("Config file '{config_path}' not found. Using defaults.");
                return Ok(());
            }
            Err(e) => anyhow::bail!("cannot read the config file '{config_path}': {e}"),
        };

        let yaml: AmfYaml = serde_yaml::from_str(&config_content)
            .map_err(|e| anyhow::anyhow!("config file '{config_path}' does not parse: {e}"))?;

        let mut amf_section = match yaml.amf {
            Some(s) => s,
            None => {
                log::warn!("No 'amf' section in config file");
                return Ok(());
            }
        };
        self.config_listen = ConfigListen::of(&amf_section);

        // #1070 re-review m1: everything that can refuse the configuration is resolved
        // and checked HERE, before the first write to any process-wide state (the NAS
        // canary, the emergency policy, the NRF URI, the AMF context). A refused load
        // leaves the AMF exactly as it was, rather than half-applied.
        let lists = Self::resolve_lists(&mut amf_section)
            .map_err(|why| anyhow::anyhow!("{config_path}: {why}"))?;
        let ng_setup_timeout = match &amf_section.ngap {
            Some(ngap) => ngap
                .setup_timeout()
                .map_err(|why| anyhow::anyhow!("{config_path}: {why}"))?,
            None => ngap_path::DEFAULT_NG_SETUP_TIMEOUT,
        };
        let removal = match &amf_section.ngap {
            Some(ngap) => ngap
                .removal()
                .map_err(|why| anyhow::anyhow!("{config_path}: {why}"))?,
            None => Removal::default(),
        };
        let n2_security = amf_section
            .ngap
            .as_ref()
            .and_then(|n| n.security.as_ref())
            .map(n2_security::N2SecurityYaml::resolve)
            .transpose()
            .map_err(|why| anyhow::anyhow!("{config_path}: {why}"))?
            .unwrap_or_default();
        self.ngap_sctp = amf_section
            .ngap
            .as_ref()
            .and_then(|n| n.sctp.as_ref())
            .map(NgapSctpYaml::resolve)
            .transpose()
            .map_err(|why| anyhow::anyhow!("{config_path}: {why}"))?;
        self.n2_security = n2_security;
        self.ng_setup_timeout = ng_setup_timeout;
        self.removal = removal;

        // Wave-6 H9 NAS-security canary (nas-06 Phase-6): seed the process-wide
        // runtime knob from `AMF_NAS_SECURITY` env (override) or the yaml
        // `amf.nas.use_nextgcore_security` key. Default OFF keeps the legacy
        // byte-for-byte NAS path; flip is a manual docker gate (see WS-H H9).
        let nas_canary = context::resolve_nas_security_canary(
            std::env::var("AMF_NAS_SECURITY").ok().as_deref(),
            amf_section
                .nas
                .as_ref()
                .and_then(|n| n.use_nextgcore_security),
        );
        context::set_nas_security_canary(nas_canary);

        // #361: the unauthenticated-emergency regulatory switch. Seeded HERE, beside the NAS
        // canary and before `init_ngap` builds the `EmergencyHandler` that reads it, because
        // TS 33.501 §5.1.2 makes this a per-deployment legal question the software cannot
        // infer: it is mandatory in some jurisdictions and forbidden in others. Default ON —
        // see `emergency::EmergencyPolicy`.
        emergency::set_allow_unauthenticated_emergency(emergency::EmergencyPolicy::resolve(
            std::env::var("AMF_EMERGENCY_ALLOW_UNAUTHENTICATED")
                .ok()
                .as_deref(),
            amf_section
                .emergency
                .as_ref()
                .and_then(|e| e.allow_unauthenticated),
        ));

        // Seed NRF URI into SBI context for NF registration
        if let Some(sbi) = &amf_section.sbi {
            if let Some(client) = &sbi.client {
                if let Some(nrf_list) = &client.nrf {
                    if let Some(nrf) = nrf_list.first() {
                        log::info!("NRF URI configured: {}", nrf.uri);
                        nextgcore_sbi::context::global_context()
                            .set_nrf_uri(&nrf.uri)
                            .await;
                    }
                }
            }
        }

        // THE process AMF context (#363). This used to be a second, injected
        // `AmfContext` instance distinct from `context::amf_self()`, which meant every
        // field set below was inert for any reader that went through the global -- and
        // the 5GMM timers had to be written to BOTH to work around it. There is now one
        // instance, so there is nothing to keep in step.
        //
        // A `std::sync::RwLockWriteGuard` is `!Send` and so must not be held across an
        // `.await`. It is not: the only `.await` in this function is the NRF-URI seed
        // above, which completes before the guard is taken. Keep it that way -- the
        // compiler will refuse a new `.await` below this line, which is the point.
        let ctx_arc = context::amf_self();
        // Write THROUGH the poison. This replaced a `tokio::sync::RwLock`, which cannot
        // poison, so refusing to apply the configuration on a poisoned lock would be a
        // NEW failure mode -- and the one it would produce is the worst available: an
        // AMF running with default `integrity_order`/`ciphering_order` and no operator
        // signal that the YAML was ignored.
        let mut ctx = ctx_arc.write().unwrap_or_else(|e| e.into_inner());

        // AMF name
        if let Some(name) = amf_section.amf_name {
            log::info!("AMF name: {name}");
            ctx.amf_name = Some(name);
        }
        ctx.relative_capacity = amf_section
            .relative_capacity
            .unwrap_or(context::DEFAULT_RELATIVE_CAPACITY);

        // Network name
        if let Some(nn) = amf_section.network_name {
            if let Some(full) = nn.full {
                ctx.full_name = context::NetworkName { name: full };
            }
            if let Some(short) = nn.short {
                ctx.short_name = context::NetworkName { name: short };
            }
        }

        // #1070 review: every list the configuration names REPLACES the context's, rather
        // than being appended to it. Appending merged the file with whatever an earlier
        // load (or a test) had left there, so a second load duplicated every GUAMI, TAI,
        // PLMN and algorithm. A list the configuration leaves out keeps its current value.
        if let Some(guamis) = lists.guami {
            for guami in &guamis {
                log::info!(
                    "Configured GUAMI: PLMN {}/{}, AMF Region={}, Set={}",
                    guami.plmn_id.mcc(),
                    guami.plmn_id.mnc(),
                    guami.amf_id.region,
                    guami.amf_id.set
                );
            }
            ctx.num_of_served_guami = guamis.len();
            ctx.served_guami = guamis;
        }
        if let Some(tais) = lists.tai {
            for served_tai in &tais {
                log::info!(
                    "Configured TAI: PLMN {}/{}, TAC={}",
                    served_tai.list0.plmn_id.mcc(),
                    served_tai.list0.plmn_id.mnc(),
                    served_tai.list0.tac.first().copied().unwrap_or(0)
                );
            }
            ctx.num_of_served_tai = tais.len();
            ctx.served_tai = tais;
        }
        if let Some(plmns) = lists.plmn_support {
            for plmn_support in &plmns {
                log::info!(
                    "Configured PLMN support: PLMN {}/{}, {} S-NSSAIs",
                    plmn_support.plmn_id.mcc(),
                    plmn_support.plmn_id.mnc(),
                    plmn_support.num_of_s_nssai
                );
            }
            ctx.num_of_plmn_support = plmns.len();
            ctx.plmn_support = plmns;
            ctx.equivalent_plmns = lists.equivalent_plmns;
        }
        ctx.allow_all_subscribed_nssai = amf_section.allow_all_subscribed_nssai.unwrap_or(false);
        ctx.inter_amf_handover = amf_section.inter_amf_handover.unwrap_or(true);
        let derive_kamf = amf_section.security.as_ref();
        let derive_kamf = derive_kamf.and_then(|s| s.horizontal_derivation_at_handover);
        ctx.horizontal_derivation_at_handover = derive_kamf.unwrap_or(false);
        ctx.default_dnn = default_dnns(amf_section.default_dnn.as_deref().unwrap_or_default())?;
        ctx.always_ask_nssf = always_ask_nssf(amf_section.ask_nssf.as_deref())?;
        ctx.report_slices = amf_section.report_slices.unwrap_or(false);
        ctx.nsac_service_area = nsac_service_area(amf_section.nsac_service_area.as_deref())?;
        ctx.nsac_home_plmns = nsac_home_plmns(&amf_section.nsac_home_plmns)?;
        ctx.ims_voice_over_ps = amf_section.ims_voice_over_ps.unwrap_or(false);
        ctx.mico = amf_section.mico.clone().unwrap_or_default();
        if let Err(why) = ctx.mico.check() {
            anyhow::bail!("amf.mico: {why}");
        }
        ctx.extended_drx = amf_section.extended_drx.clone().unwrap_or_default();
        if let Err(why) = ctx.extended_drx.check() {
            anyhow::bail!("amf.extended_drx: {why}");
        }
        if let Some(warning) = ctx.extended_drx.warning() {
            log::warn!("{warning}");
        }
        let priorities = amf_section.slice_group_priority.as_deref();
        ctx.slice_group_priority = slice_group_priorities(priorities.unwrap_or_default())?;
        // #2033: the emergency S-NSSAI. SST 0 is no slice (TS 23.501 §5.15.2.2), refused
        // as `plmn_support` refuses it; unset is the default S-NSSAI.
        if let Some(n) = amf_section
            .emergency
            .as_ref()
            .and_then(|e| e.s_nssai.as_ref())
        {
            let sst = n.sst.unwrap_or(1);
            if sst == 0 {
                return Err(anyhow::anyhow!(
                    "amf.emergency.s_nssai has SST 0, which is not a slice (TS 23.501 §5.15.2.2)"
                ));
            }
            ctx.emergency_s_nssai = Some(context::SNssai { sst, sd: n.sd });
            log::info!("Emergency S-NSSAI: sst={sst} sd={:?}", n.sd);
        } else if nextgcore_sbi::security::SbiProfile::resolve().is_production() {
            // #2041 (the #2037 question): not required. The fallback is this AMF's default
            // S-NSSAI, the first `plmn_support` one, a slice it serves, and a production AMF
            // that offers no emergency service should still start. But emergency sessions
            // and the unauthenticated-emergency NGAP Allowed NSSAI then ride an ordinary
            // slice, so a production start says so.
            let fallback = ctx.emergency_s_nssai();
            log::warn!(
                "amf.emergency.s_nssai is unset: emergency services use the default S-NSSAI \
                 sst={} sd={:?} (TS 23.501 §5.16.4.1 Emergency Configuration Data); set it to \
                 the operator's emergency slice",
                fallback.sst,
                fallback.sd
            );
        }

        // Security algorithms, resolved (and refused if unknown, #2402) with the lists.
        if let Some(order) = lists.integrity_order {
            if let Some(warning) = null_algorithm_warning("integrity", &order) {
                log::warn!("{warning}");
            }
            ctx.num_of_integrity_order = order.len();
            ctx.integrity_order = order;
        }
        if let Some(order) = lists.ciphering_order {
            if let Some(warning) = null_algorithm_warning("ciphering", &order) {
                log::warn!("{warning}");
            }
            ctx.num_of_ciphering_order = order.len();
            ctx.ciphering_order = order;
        }

        // 5GMM timers (`amf.time`). Previously dropped: the shipped configs all
        // declare `time.t3512.value: 540`, but nothing read it, so the emitted
        // T3512 came solely from the context default and agreed with the YAML
        // only by coincidence. A config change was silently inert.
        //
        // #363 removed the double write that used to stand here. `ctx` IS the global
        // now, so `build_registration_accept` -- which reads `amf_self()` -- sees this
        // write like every other reader. A second `amf_self().write()` here would not
        // merely be redundant, it would DEADLOCK: `std::sync::RwLock` is not reentrant
        // and this function already holds the write guard.
        let timers = amf_section.time.unwrap_or_default();
        Self::apply_timer_conf(&mut ctx, &timers);

        if let Some(pace) = amf_section.udm_restoration {
            pace.check()
                .map_err(|e| anyhow::anyhow!("amf.udm_restoration: {e}"))?;
            ctx.udm_restoration = ngap_path::udm_restoration::UdmRestoration::new(pace);
        }

        // #1442: the paging strategy. A configuration that leaves it out keeps the
        // default, `registration-area`, today's behaviour.
        if let Some(strategy) = amf_section.paging.and_then(|p| p.strategy) {
            ctx.paging_strategy = strategy;
        }
        log::info!("Paging strategy: {}", ctx.paging_strategy.as_str());

        log::info!(
            "AMF configuration loaded: {} GUAMI, {} TAI, {} PLMN support, T3512={}s",
            ctx.num_of_served_guami,
            ctx.num_of_served_tai,
            ctx.num_of_plmn_support,
            ctx.t3512_value
        );

        Ok(())
    }

    /// Apply the parsed `amf.time` timers to one `AmfContext`.
    ///
    /// Split out because the values must land in two distinct contexts (see the
    /// call site), and because it makes the mapping unit-testable without
    /// standing up an `AmfApp` or touching process-wide state.
    ///
    /// An absent key leaves the context default untouched. A present `0` is
    /// applied rather than rejected: `gmm_build::encode_gprs_timer3_seconds`
    /// maps 0 to the spec's "timer is deactivated" unit (TS 24.008
    /// Table 10.5.163b), so it is a meaningful configuration.
    ///
    /// A T3502 that GPRS timer 2 cannot have gives a warning and is not sent. It
    /// does not stop the start: before #3849 the key had no effect.
    fn apply_timer_conf(ctx: &mut context::AmfContext, timers: &TimeYaml) {
        if let Some(seconds) = timers.t3512.as_ref().and_then(|t| t.value) {
            log::info!("T3512 periodic registration update timer: {seconds}s");
            ctx.t3512_value = seconds;
        }
        if let Some(seconds) = timers.t3502.as_ref().and_then(|t| t.value) {
            ctx.t3502_value = gmm_build::gprs_timer2(seconds);
            if ctx.t3502_value.is_some() {
                log::info!("T3502 timer in the Registration Accept: {seconds}s");
            } else {
                log::warn!(
                    "amf.time.t3502: {seconds} s cannot be sent: the timer can have up to 31 \
                     times 2 s, 1 min or 6 min (TS 24.008 §10.5.7.4). The UEs use their \
                     default of 12 minutes"
                );
            }
        }
    }

    /// Resolve a PLMN ID from the typed YAML struct. `field` names the `plmn_id`
    /// block in the error, e.g. `amf.guami[0].plmn_id`.
    ///
    /// `Ok(None)` when the block leaves the MCC or the MNC out: the entry has no
    /// usable PLMN ID, and the caller skips it as before. `Err` when either is
    /// present but malformed (#2115): a YAML number (`mcc: 1` used to configure
    /// MCC **100**, because [`context::PlmnId::new`] reads digits from the left),
    /// or a string that is not 3 (MCC) / 2-3 (MNC) digits (TS 23.003 §2.2,
    /// TS 29.571). See [`nextgcore_core::plmn`].
    fn resolve_plmn_id(field: &str, plmn: PlmnIdYaml) -> Result<Option<context::PlmnId>, String> {
        use nextgcore_core::plmn::{config_digits, PlmnPart};
        let digits = |value: Option<serde_yaml::Value>, part: PlmnPart| {
            value
                .map(|v| config_digits(&format!("{field}.{}", part.key()), part, &v))
                .transpose()
        };
        let mcc = digits(plmn.mcc, PlmnPart::Mcc)?;
        let mnc = digits(plmn.mnc, PlmnPart::Mnc)?;
        Ok(match (mcc, mnc) {
            (Some(mcc), Some(mnc)) => Some(context::PlmnId::new(&mcc, &mnc)),
            _ => None,
        })
    }

    /// Build a runtime Guami from its typed YAML representation (`amf.guami[index]`).
    fn resolve_guami(index: usize, entry: GuamiYaml) -> Result<Option<context::Guami>, String> {
        let Some(plmn) = entry.plmn_id else {
            return Ok(None);
        };
        let Some(plmn_id) = Self::resolve_plmn_id(&format!("amf.guami[{index}].plmn_id"), plmn)?
        else {
            return Ok(None);
        };
        let amf_id_yaml = entry.amf_id.unwrap_or_default();
        Ok(Some(context::Guami {
            plmn_id,
            amf_id: context::AmfId {
                region: amf_id_yaml.region.unwrap_or(0),
                set: amf_id_yaml.set.unwrap_or(0),
                pointer: amf_id_yaml.pointer.unwrap_or(0),
            },
        }))
    }

    /// Build a runtime ServedTai from its typed YAML representation (`amf.tai[index]`).
    fn resolve_tai(index: usize, entry: TaiYaml) -> Result<Option<context::ServedTai>, String> {
        let Some(plmn) = entry.plmn_id else {
            return Ok(None);
        };
        let Some(plmn_id) = Self::resolve_plmn_id(&format!("amf.tai[{index}].plmn_id"), plmn)?
        else {
            return Ok(None);
        };
        Ok(Some(context::ServedTai {
            list0: context::Tai0List {
                plmn_id,
                tac: vec![entry.tac.unwrap_or(0)],
            },
            ..Default::default()
        }))
    }

    /// Resolve every entry of a configured list with `resolve`, which is given the
    /// entry's index, keeping the usable ones. The first refused entry fails the
    /// whole list.
    fn resolve_entries<Y, T>(
        entries: Vec<Y>,
        resolve: impl Fn(usize, Y) -> Result<Option<T>, String>,
    ) -> Result<Vec<T>, String> {
        let mut resolved = Vec::with_capacity(entries.len());
        for (index, entry) in entries.into_iter().enumerate() {
            if let Some(item) = resolve(index, entry)? {
                resolved.push(item);
            }
        }
        Ok(resolved)
    }

    /// Resolve the configuration's GUAMI, TAI and PLMN support lists, taking them out of
    /// `section`, and refuse a configuration the AMF cannot serve with. `None` for a list
    /// the file leaves out. Writes nothing: `load_config` applies the result only once
    /// every check has passed (#1070 re-review m1).
    ///
    /// Refused (#1070 re-review m2):
    /// - a `plmn_support` list that resolves to no PLMN (`[]`, or no entry with a usable
    ///   PLMN ID). The NG Setup Response's PLMN Support List is SIZE(1..maxnoofPLMNs)
    ///   (TS 38.413 §9.2.6.2), so every NG Setup would fail;
    /// - a `guami` list that resolves to no GUAMI, for the same reason: the Served GUAMI
    ///   List is SIZE(1..maxnoofServedGUAMIs);
    /// - a PLMN with no usable S-NSSAI (see [`AmfApp::resolve_plmn_support`]);
    /// - a malformed MCC or MNC in any GUAMI, TAI or PLMN support entry, a YAML
    ///   number among them (#2115, see [`AmfApp::resolve_plmn_id`]).
    fn resolve_lists(section: &mut AmfSection) -> Result<ResolvedLists, String> {
        let guami = section
            .guami
            .take()
            .map(|entries| Self::resolve_entries(entries, Self::resolve_guami))
            .transpose()?;
        if guami.as_ref().is_some_and(Vec::is_empty) {
            return Err(
                "amf.guami resolves to no GUAMI (empty, or no entry with a usable \
                 PLMN ID); the NG Setup Response's Served GUAMI List must hold at least one \
                 (TS 38.413 §9.2.6.2)"
                    .to_string(),
            );
        }
        let tai = section
            .tai
            .take()
            .map(|entries| Self::resolve_entries(entries, Self::resolve_tai))
            .transpose()?;
        let entries = section.plmn_support.as_deref();
        let equivalent_plmns = Self::resolve_equivalent_plmns(entries.unwrap_or_default())?;
        let plmn_support = match section.plmn_support.take() {
            None => None,
            Some(entries) => {
                let resolved = Self::resolve_entries(entries, Self::resolve_plmn_support)?;
                if resolved.is_empty() {
                    return Err("amf.plmn_support resolves to no PLMN (empty, or no entry \
                         with a usable PLMN ID); the NG Setup Response's PLMN Support List \
                         must hold at least one (TS 38.413 §9.2.6.2)"
                        .to_string());
                }
                Some(resolved)
            }
        };
        // #2402: an algorithm name that is not one is refused, not read as the null
        // algorithm. `NIA-2` or `128NIA2` used to become NIA0/NEA0 at the position it
        // held, so a typo in `ciphering_order` gave every UE that supports none of the
        // entries before it no ciphering (every UE supports NEA0, TS 33.501 §5.11.1.1).
        let security = section.security.as_ref();
        let integrity_order = security
            .and_then(|s| s.integrity_order.as_deref())
            .map(|names| {
                Self::resolve_algorithm_order(
                    names,
                    "amf.security.integrity_order",
                    Self::parse_integrity_algorithm,
                )
            })
            .transpose()?;
        let ciphering_order = security
            .and_then(|s| s.ciphering_order.as_deref())
            .map(|names| {
                Self::resolve_algorithm_order(
                    names,
                    "amf.security.ciphering_order",
                    Self::parse_ciphering_algorithm,
                )
            })
            .transpose()?;
        Ok(ResolvedLists {
            guami,
            tai,
            plmn_support,
            equivalent_plmns,
            integrity_order,
            ciphering_order,
        })
    }

    /// #2402: the algorithm numbers `names` stand for, in order, or an error naming
    /// `key` and the first name `parse` does not know.
    fn resolve_algorithm_order(
        names: &[String],
        key: &str,
        parse: fn(&str) -> Option<u8>,
    ) -> Result<Vec<u8>, String> {
        names
            .iter()
            .map(|name| {
                parse(name).ok_or_else(|| {
                    format!(
                        "{key} names {name:?}, which is not an algorithm this AMF knows \
                         (NIA0-NIA3 / NEA0-NEA3, or 128-NIA1-3 / 128-NEA1-3; TS 33.501 \
                         §5.11.1); refusing it rather than reading it as the null algorithm"
                    )
                })
            })
            .collect()
    }

    /// Build a runtime PlmnSupport from its typed YAML representation. `Ok(None)` for an
    /// entry with no usable PLMN, as before; `Err` for a PLMN with no usable S-NSSAI
    /// (#1060 review): TS 38.413 §9.3.1.17 makes the Slice Support List SIZE(1..), so an
    /// NG Setup Response for it could not be built -- the AMF must not start on it.
    fn resolve_plmn_support(
        index: usize,
        entry: PlmnSupportYaml,
    ) -> Result<Option<context::PlmnSupport>, String> {
        let Some(plmn) = entry.plmn_id else {
            return Ok(None);
        };
        let Some(plmn_id) =
            Self::resolve_plmn_id(&format!("amf.plmn_support[{index}].plmn_id"), plmn)?
        else {
            return Ok(None);
        };
        // #920 follow-up: SST 0 is not a slice (TS 23.501 §5.15.2.2 standardises SST
        // values from 1). A configured SST 0 is refused -- logged and left out -- rather
        // than advertised in NG Setup and handed out as the default S-NSSAI.
        let s_nssai_list: Vec<context::SNssai> = entry
            .s_nssai
            .unwrap_or_default()
            .into_iter()
            .filter_map(|n| {
                let sst = n.sst.unwrap_or(1);
                if sst == 0 {
                    log::error!(
                        "amf.plmn_support: S-NSSAI with SST 0 (sd {:?}) is not a slice \
                         (TS 23.501 §5.15.2.2); ignored",
                        n.sd
                    );
                    return None;
                }
                Some(context::SNssai { sst, sd: n.sd })
            })
            .collect();
        if s_nssai_list.is_empty() {
            return Err(format!(
                "amf.plmn_support for PLMN {}/{} has no usable S-NSSAI (none \
                 configured, or every one is SST 0); the NG Setup Response's Slice Support \
                 List must hold at least one (TS 38.413 §9.3.1.17)",
                plmn_id.mcc(),
                plmn_id.mnc()
            ));
        }
        let num_of_s_nssai = s_nssai_list.len();
        Ok(Some(context::PlmnSupport {
            plmn_id,
            num_of_s_nssai,
            s_nssai: s_nssai_list,
        }))
    }

    /// The `equivalent_plmns` of the `plmn_support` entries, by the PLMN of the entry. One that
    /// cannot be sent as it is fails the load.
    fn resolve_equivalent_plmns(
        entries: &[PlmnSupportYaml],
    ) -> Result<HashMap<context::PlmnId, Vec<context::PlmnId>>, String> {
        let mut of_plmns = HashMap::new();
        for (index, entry) in entries.iter().enumerate() {
            let listed = entry.equivalent_plmns.as_deref().unwrap_or_default();
            if listed.is_empty() {
                continue;
            }
            let key = format!("amf.plmn_support[{index}]");
            let serving = entry.plmn_id.clone().unwrap_or_default();
            let Some(serving) = Self::resolve_plmn_id(&format!("{key}.plmn_id"), serving)? else {
                return Err(format!("{key} has equivalent_plmns and no plmn_id"));
            };
            let mut equivalent = Vec::new();
            for (n, plmn) in listed.iter().enumerate() {
                let key = format!("{key}.equivalent_plmns[{n}]");
                let plmn = Self::resolve_plmn_id(&key, plmn.clone())?
                    .ok_or_else(|| format!("{key} needs an mcc and an mnc"))?;
                if plmn == serving || equivalent.contains(&plmn) {
                    return Err(format!(
                        "{key} is {}/{}, which is the PLMN of the entry or named twice",
                        plmn.mcc(),
                        plmn.mnc()
                    ));
                }
                equivalent.push(plmn);
            }
            if equivalent.len() > MAX_EQUIVALENT_PLMNS {
                return Err(format!(
                    "{key}.equivalent_plmns has {} entries, and a UE takes \
                     {MAX_EQUIVALENT_PLMNS} (TS 24.008 §10.5.1.13, TS 38.413 §9.3.1.85)",
                    equivalent.len()
                ));
            }
            if of_plmns.insert(serving, equivalent).is_some() {
                return Err(format!(
                    "{key}: another entry of the same PLMN has equivalent_plmns already"
                ));
            }
        }
        Ok(of_plmns)
    }

    /// The NIA number an `integrity_order` name stands for (case-insensitive), or
    /// `None` for a name that is not one (#2402).
    fn parse_integrity_algorithm(name: &str) -> Option<u8> {
        match name.to_uppercase().as_str() {
            "NIA0" => Some(0),
            "NIA1" | "128-NIA1" => Some(1),
            "NIA2" | "128-NIA2" => Some(2),
            "NIA3" | "128-NIA3" => Some(3),
            _ => None,
        }
    }

    /// The NEA number a `ciphering_order` name stands for (case-insensitive), or
    /// `None` for a name that is not one (#2402).
    fn parse_ciphering_algorithm(name: &str) -> Option<u8> {
        match name.to_uppercase().as_str() {
            "NEA0" => Some(0),
            "NEA1" | "128-NEA1" => Some(1),
            "NEA2" | "128-NEA2" => Some(2),
            "NEA3" | "128-NEA3" => Some(3),
            _ => None,
        }
    }

    /// Initialize NGAP server (async)
    pub async fn init_ngap(
        &mut self,
        ngap_addr: SocketAddr,
        sctp_backend: ngap_path::SctpBackend,
    ) -> Result<()> {
        log::info!("Initializing NGAP server on {ngap_addr}...");
        for warning in self.n2_security.warnings(&ngap_addr) {
            log::warn!("{warning}");
        }

        let event_tx = self
            .ngap_event_tx
            .take()
            .ok_or_else(|| anyhow::anyhow!("NGAP event sender already taken"))?;

        let sctp = self.ngap_sctp.unwrap_or_default();
        match sctp_backend {
            ngap_path::SctpBackend::Userspace => log::info!("N2 SCTP: {sctp:?}"),
            ngap_path::SctpBackend::Kernel => {
                log::info!("N2 SCTP: at most {} associations", sctp.max_associations);
                if sctp.failure_detection != Default::default() {
                    log::warn!(
                        "the kernel SCTP backend finds a lost gNB by the host's net.sctp \
                         settings; of amf.ngap.sctp it uses max_associations only"
                    );
                }
            }
        }
        ngap_path::amf_ngap_open(
            Some(ngap_addr),
            sctp_backend,
            sctp,
            self.n2_security.dtls.clone(),
            self.ng_setup_timeout,
            event_tx,
        )
        .await?;

        log::info!("NGAP server initialized on {ngap_addr}");
        Ok(())
    }

    /// Run the AMF main loop (async version)
    pub async fn run_async(&mut self) -> Result<()> {
        log::info!("AMF running (async mode)...");

        // Take the event receiver
        let mut event_rx = self.ngap_event_rx.take();

        // NGAP socket poll cadence: amf_ngap_poll() drives SCTP accept/handshake
        // and reads at most one datagram per call, so this interval bounds the
        // NG Setup handshake latency — it must stay in the milliseconds (a 10s
        // tick made the gNB's SCTP handshake time out).
        let mut ngap_poll = tokio::time::interval(tokio::time::Duration::from_millis(10));

        loop {
            // Drain all pending events without sleeping between them, then
            // block until the next event or heartbeat tick arrives.
            tokio::select! {
                // An event is ready on the mpsc channel — process it immediately.
                Some(event) = async {
                    if let Some(ref mut rx) = event_rx { rx.recv().await } else { None }
                } => {
                    self.handle_event(event).await;
                    // Drain any additional events that arrived back-to-back.
                    if let Some(ref mut rx) = event_rx {
                        while let Ok(event) = rx.try_recv() {
                            self.handle_event(event).await;
                        }
                    }
                }

                // Periodic tick: run NGAP poll and check the shutdown flag.
                _ = ngap_poll.tick() => {
                    if !self.running.load(Ordering::SeqCst) {
                        break;
                    }
                    // Drain everything ready on the socket before yielding.
                    loop {
                        match ngap_path::amf_ngap_poll().await {
                            Ok(true) => log::debug!("Processed NGAP message"),
                            Ok(false) => break,
                            Err(e) => {
                                log::warn!("NGAP poll error: {e}");
                                break;
                            }
                        }
                    }
                }
            }

            if !self.running.load(Ordering::SeqCst) {
                break;
            }
        }

        log::info!("AMF main loop exited");
        Ok(())
    }

    /// Handle an AMF event
    async fn handle_event(&self, event: event::AmfEvent) {
        log::debug!("Handling event: {:?}", event.id);

        match event.id {
            event::AmfEventId::NgapMessage => {
                if let Some(ref ngap_data) = event.ngap {
                    log::debug!("NGAP message event: gnb_id={:?}", ngap_data.gnb_id);
                    // Process through NGAP FSM
                    // Note: Route to appropriate gNB FSM
                    // gNB FSM lookup and dispatch handled by ngap_path and ngap_sm modules
                }
            }
            event::AmfEventId::NgapTimer => {
                log::debug!("NGAP timer event");
            }
            _ => {
                log::debug!("Unhandled event type: {:?}", event.id);
            }
        }
    }

    /// Run the AMF main loop (sync version, for backwards compatibility)
    pub fn run(&self) -> Result<()> {
        log::info!("AMF running...");

        while self.running.load(Ordering::SeqCst) {
            // Process events
            // In a real implementation, this would:
            // 1. Poll for NGAP messages from gNBs
            // 2. Poll for SBI messages from other NFs
            // 3. Process timer events
            // 4. Handle state machine transitions

            // For now, just sleep briefly
            std::thread::sleep(std::time::Duration::from_millis(100));
        }

        log::info!("AMF main loop exited");
        Ok(())
    }

    /// Shutdown the AMF application
    pub fn shutdown(&mut self) {
        log::info!("Shutting down AMF...");

        // Close SBI
        sbi_path::amf_sbi_close();

        // Finalize AMF context
        context::amf_context_final();

        log::info!("AMF shutdown complete");
    }

    /// Shutdown the AMF application (async version)
    pub async fn shutdown_async(&mut self) {
        log::info!("Shutting down AMF...");

        // #74: AMFStatusChangeNotify (TS 29.518 §5.2.2.5.3) BEFORE the NRF
        // deregistration. §5.2.2.5.1.1 names the AMF planned-removal procedure
        // (TS 23.501 §5.21.2.2) as the procedure the AMFStatusChange service exists
        // for, and this is that moment — so this call is what makes
        // `/namf-comm/v1/subscriptions` a registry something READS rather than a
        // write-only store.
        //
        // Ordered FIRST deliberately: after `deregister_self()` the NRF has already
        // dropped this profile, so a subscriber notified then learns nothing it could
        // not have learned from the NRF, and this AMF may be mid-teardown when it
        // tries. Bounded per subscriber inside the notifier, so a hung subscriber
        // cannot hold the shutdown open.
        // `AMF_UNAVAILABLE`, not `UNAVAILABLE`: the `StatusChange` enum is
        // `AMF_UNAVAILABLE` / `AMF_AVAILABLE`
        // (`TS29518_Namf_Communication.yaml:4479-4486`).
        sbi_path::notify_amf_status_change("AMF_UNAVAILABLE").await;

        // #235: NFDeregister (TS 29.510 5.2.2.2.3) next, so the NRF stops
        // handing this profile to consumers instead of waiting out its
        // supervision timer. Only the async path can do it — the sync
        // `shutdown()` above cannot await, and has no caller.
        nssf_subscription::shutdown().await;
        // #668: NFStatusUnsubscribe before NFDeregister, bounded.
        nrf_subscription::shutdown().await;

        nextgcore_sbi::heartbeat::deregister_self().await;

        // #2685: the gNBs choose another AMF from here on. After the NRF, so that the AMF
        // they choose is not looked for here; before the contexts are stored, so that what
        // the gNBs still end is part of them.
        ngap_path::amf_ngap_announce_removal(
            self.removal.backup_amf_name.as_deref(),
            self.removal.wait,
        )
        .await;

        // #686: the UE contexts' last stable state reaches the store before the NG
        // associations go.
        ngap_path::amf_ngap_flush_ue_contexts().await;

        // Close NGAP
        ngap_path::amf_ngap_close().await;

        // Close SBI, awaited (#673): the teardown is complete before the context
        // is finalised.
        sbi_path::amf_sbi_close_async().await;

        // Finalize AMF context
        context::amf_context_final();

        log::info!("AMF shutdown complete");
    }

    /// Signal the application to stop
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    /// Get the running flag for signal handlers
    pub fn running_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.running)
    }

    /// Get metrics reference
    pub fn metrics(&self) -> &metrics::AmfMetrics {
        &self.metrics
    }

    /// Get timer manager reference
    pub fn timer_manager(&self) -> &timer::TimerManager {
        &self.timer_manager
    }
}

impl Default for AmfApp {
    fn default() -> Self {
        Self::new()
    }
}

/// The environment variable naming the AMF's `/metrics` port (#1334).
pub const METRICS_PORT_ENV: &str = "AMF_METRICS_PORT";

/// The demos this build can run: `d440a-ai-paging` and `d440c-nwdaf-paging`,
/// each under its feature; none in a default build.
pub fn demo_registry() -> nextgcore_demo::DemoRegistry {
    #[allow(unused_mut)]
    let mut specs: Vec<nextgcore_demo::DemoSpec> = Vec::new();
    #[cfg(feature = "demo-d440a-ai-paging")]
    specs.push(demo_d440a::DEMO_SPEC);
    #[cfg(feature = "demo-d440c-nwdaf-paging")]
    specs.push(demo_d440c::DEMO_SPEC);
    nextgcore_demo::DemoRegistry::new(&specs)
}

/// The config file's root, for the `demo:` block. A missing file is no block,
/// as for the rest of the config (`load_config`).
fn config_root(config_path: &str) -> Result<serde_yaml::Value> {
    match std::fs::read_to_string(config_path) {
        Ok(content) => serde_yaml::from_str(&content)
            .map_err(|e| anyhow::anyhow!("config file '{config_path}' does not parse: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(serde_yaml::Value::Null),
        Err(e) => anyhow::bail!("cannot read the config file '{config_path}': {e}"),
    }
}

/// Validate and install the `demo:` block, once per process, then apply what an
/// active demo changes: `d440a-ai-paging` and `d440c-nwdaf-paging` each force the
/// effective paging strategy, which is logged. Both at once fail startup: each
/// would supersede the other's strategy.
fn init_demos(config_path: &str) -> Result<()> {
    let root = config_root(config_path)?;
    let active = nextgcore_demo::DemoConfig::from_root(&root)
        .and_then(|c| c.validate(&demo_registry()))
        .map_err(|e| anyhow::anyhow!("{e} ({e:?})"))?;
    check_one_paging_demo(&active)?;
    nextgcore_demo::init_from_root(&root, &demo_registry())
        .map_err(|e| anyhow::anyhow!("{e} ({e:?})"))?;
    #[cfg(feature = "demo-d440a-ai-paging")]
    if let Some(mode) = demo_d440a::mode() {
        let ctx = context::amf_self();
        let mut guard = ctx.write().unwrap_or_else(|e| e.into_inner());
        let configured = guard.paging_strategy;
        guard.paging_strategy = demo_d440a::effective_strategy(configured, Some(mode));
        nextgcore_demo::demo_log!(
            warn,
            demo_d440a::DEMO_KEY,
            "Paging strategy: {} (mode {mode} supersedes amf.paging.strategy: {})",
            guard.paging_strategy.as_str(),
            configured.as_str()
        );
    }
    #[cfg(feature = "demo-d440c-nwdaf-paging")]
    if let Some(mode) = demo_d440c::mode() {
        let ctx = context::amf_self();
        let mut guard = ctx.write().unwrap_or_else(|e| e.into_inner());
        let configured = guard.paging_strategy;
        guard.paging_strategy = demo_d440c::effective_strategy(configured, Some(mode));
        nextgcore_demo::demo_log!(
            warn,
            demo_d440c::DEMO_KEY,
            "Paging strategy: {} (mode {mode} supersedes amf.paging.strategy: {})",
            guard.paging_strategy.as_str(),
            configured.as_str()
        );
    }
    Ok(())
}

/// The paging demos this build has, in `active`: at most one may run, since each
/// forces the effective paging strategy. Checked before anything is installed.
fn check_one_paging_demo(active: &nextgcore_demo::ActiveDemos) -> Result<()> {
    let paging: Vec<&str> = active
        .entries()
        .map(|(k, _)| k)
        .filter(|k| ["d440a-ai-paging", "d440c-nwdaf-paging"].contains(k))
        .collect();
    if paging.len() > 1 {
        anyhow::bail!(
            "demos {} both set the paging strategy; enable one (PagingDemoConflict)",
            paging.join(" and ")
        );
    }
    Ok(())
}

#[tokio::main]
pub async fn run() -> Result<()> {
    // Parse command line arguments
    let args = Args::parse();

    // Initialize logging
    // RUST_LOG if set, else --log-level: the same for every NF (#691).
    nextgcore_core::log::nf_log_init(
        &nextgcore_core::log::nf_log_level(args.log_level.as_deref(), Some(&args.config)),
        args.no_color,
    );
    nextgcore_core::no_effect::DAEMON.warn_if(args.daemon);

    log::info!("NextGCore AMF v{}", env!("CARGO_PKG_VERSION"));
    log::info!("Configuration: {}", args.config);

    // Create AMF application
    let mut app = AmfApp::new();

    // Setup signal handlers
    let running = app.running_flag();
    ctrlc::set_handler(move || {
        log::info!("Received shutdown signal");
        running.store(false, Ordering::SeqCst);
    })?;

    // Initialize (async)
    app.init(&args.config).await?;

    // nextgsim#458: the `demo:` block. Checked against the demos this build was
    // compiled with, so an unknown key or mode, or a demo whose cargo feature is
    // not built, fails start-up. With no demo active nothing changes.
    init_demos(&args.config)?;

    // Parse NGAP address + SCTP backend and initialize NGAP server
    // #1311: the listen addresses in the config file are honoured; the command line
    // and the environment override them.
    let config_listen = app.config_listen.clone();
    let ngap_addr = resolve_ngap_addr(args.ngap_addr.as_deref(), &config_listen)?;
    nextgcore_core::sockaddr::warn_if_loopback_listener(
        "NGAP",
        &ngap_addr,
        "--ngap-addr or amf.ngap.server",
    );
    let sctp_backend = ngap_path::SctpBackend::parse(&args.sctp_backend)?;
    app.init_ngap(ngap_addr, sctp_backend).await?;

    // The N26 leg toward an MME (#347), behind the `AMF_N26_INTERWORKING` runtime switch.
    //
    // This call is what makes `n26_path::N26Server::handle_context_request` reachable in
    // production: `n26_open` binds the socket and spawns the receive loop that dispatches to
    // it. Without this line the whole module would be the "correct but unreachable" defect
    // this tree keeps growing.
    //
    // The address comes from `AMF_N26_ADDR` rather than the YAML, matching how `AMF_SBI_ADDR`
    // and `AMF_SBI_PORT` are read a few lines below: amfd reads its listeners from the
    // environment and its *identities* (GUAMI, TAI, PLMN) from the config file, and N26 is a
    // listener. Default port 2124 rather than TS 29.274 §4.1's 2123, because a combined-core
    // host runs the SMF's S5/S8 socket on 2123 and two GTPv2-C listeners cannot share it;
    // an explicit `AMF_N26_PORT` overrides.
    //
    // A bind failure is NOT fatal: an AMF whose N26 socket did not come up is still a working
    // standalone 5GC, and taking the daemon down would turn an interworking misconfiguration
    // into a total 5G outage. `n26_open` forces the switch back off in that case, so
    // `iwk_n26_posture` cannot advertise an interface that has no socket.
    //
    // #2073: N26 is the explicit exception to the #2056 production rule that a configured
    // listener that cannot be bound is fatal at start-up (docs-book configuration/overview.md,
    // "The N26 exception"). Interworking without N26 is a specified mode (TS 23.501 §5.17.2.3),
    // and the UE is told so (IWK N26 = 1), so the degraded AMF is a conformant one; a metrics
    // listener has no such fallback.
    ebi_revocation::init_from_env();
    {
        let n26_bind: Option<SocketAddr> = std::env::var("AMF_N26_ADDR").ok().and_then(|addr| {
            let port: u16 = std::env::var("AMF_N26_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(2124);
            match nextgcore_core::sockaddr::parse_listen_addr(&addr, port) {
                Ok(sock) => Some(sock),
                Err(e) => {
                    log::warn!("Invalid AMF_N26_ADDR '{addr}:{port}': {e}; N26 is not bound");
                    None
                }
            }
        });
        // TS 23.007 §18 restart counter. `AMF_RESTART_COUNTER` mirrors mmed's
        // `MME_RESTART_COUNTER` override; 0 means "not available", which is the truthful
        // value for an AMF that does not persist one.
        let restart_counter = std::env::var("AMF_RESTART_COUNTER")
            .ok()
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(0);
        if let Err(e) = n26_path::n26_open(n26_bind, restart_counter).await {
            log::error!(
                "Failed to open the N26 path: {e}. The AMF continues WITHOUT N26: every UE is \
                 told IWK N26 = 1 ('interworking without N26 supported') and standalone 5GC \
                 service is unaffected."
            );
        }
    }

    // Start the Namf SBI HTTP/2 server (TS 29.518: namf-comm, namf-evts,
    // namf-mt, namf-loc) on the bind address. Peers are told the advertised host
    // instead, which `init` resolved apart from it (#1322).
    let (sbi_addr, sbi_port) = (app.sbi.host.clone(), app.sbi.port);
    let sbi_sock: SocketAddr = nextgcore_core::sockaddr::parse_listen_addr(&sbi_addr, sbi_port)
        .map_err(|e| anyhow::anyhow!("Invalid SBI address '{sbi_addr}:{sbi_port}': {e}"))?;
    nextgcore_core::sockaddr::warn_if_loopback_listener(
        "SBI",
        &sbi_sock,
        "AMF_SBI_ADDR or amf.sbi.server",
    );
    let mut sbi_server_config = nextgcore_sbi::server::SbiServerConfig::new(sbi_sock);
    // Issue #63: resolve the SBI security profile, PRODUCTION by default. The
    // production profile requires OAuth2, so the outbound token client is
    // installed too -- a producer that demands tokens must also present them.
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    if sbi_profile.is_production() || oauth2_required(&args.config) {
        sbi_server_config = apply_oauth2_enforcement(sbi_server_config).await;
    }
    let nrf_uri = nextgcore_sbi::context::global_context()
        .get_nrf_uri()
        .await
        .unwrap_or_default();
    sbi_server_config = nextgcore_sbi::security::apply_sbi_security_profile(
        sbi_server_config,
        sbi_profile,
        nextgcore_sbi::types::NfType::Amf,
        &nrf_uri,
    )?;
    // Issue #63 criterion 2: the profile decided the listener's scheme, so record
    // it BEFORE the NF profile is built. Otherwise the AMF registers an `http://`
    // URL for a TLS listener and every peer that discovers it fails to connect.
    sbi_path::set_sbi_tls_active(sbi_profile.is_production());
    if !sbi_profile.is_production() && namf_server::inter_amf_handover::is_on() {
        log::warn!(
            "SBI profile dev: in a handover or a re-allocation between AMFs the keys of the UE \
             are given and taken without mutual TLS. Never use this outside of a test network"
        );
    }
    // Before the NF profile is built, which offers what is decided here.
    let accept_any = std::env::var(namf_server::amf_reallocation::ACCEPT_ANY).ok();
    namf_server::amf_reallocation::configure(
        sbi_profile.is_production(),
        oauth2_required(&args.config),
        !nrf_uri.is_empty(),
        accept_any.as_deref(),
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    // #273: perform the producer half of TS 29.500 §6.4. The heartbeat worker
    // registered below publishes this AMF's UE load (registered UEs against
    // `max_num_of_ue`) to the process reporter on every tick, and this makes each
    // Namf response carry the resulting `3gpp-Sbi-Oci` once that load crosses the
    // overload threshold. Before this, an AMF at capacity answered 503 with no way
    // for a consumer to know to back off (§6.4.3.2).
    sbi_server_config = sbi_server_config.with_self_overload_reporting();
    // #1421: the callbacks this AMF subscribed for are admitted on their own
    // token when the listener requires OAuth2 (a notification carries no bearer).
    let sbi_server = namf_server::sbi_server(sbi_server_config);
    sbi_server
        .start(namf_server::namf_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start Namf SBI server: {e}"))?;
    log::info!("Namf SBI HTTP/2 server listening on {sbi_sock}");

    // #1334: the Prometheus endpoint, on NEXTGCORE_METRICS_BIND (loopback by default,
    // #837) and AMF_METRICS_PORT (9090). Non-fatal, like smfd's: an AMF that cannot
    // expose metrics still serves the RAN and its peers.
    let _metrics = nextgcore_metrics::nf::serve_nf_metrics(
        "AMF",
        METRICS_PORT_ENV,
        std::sync::Arc::new(metrics::render_prometheus),
    )
    .await;

    // Register with NRF (if configured). #1482: a failed first attempt is retried
    // in the background; the heartbeat and the #668 status-subscription
    // maintainer start after the attempt that succeeds.
    let (advertised_host, advertised_port) = sbi_path::advertised_sbi_host_port();
    let registration = nextgcore_sbi::heartbeat::register_or_retry(
        "AMF",
        Default::default(),
        move || {
            let host = advertised_host.clone();
            async move {
                sbi_path::amf_nrf_register(&host, advertised_port)
                    .await
                    .map(nextgcore_sbi::heartbeat::registered_id)
            }
        },
        |nf_instance_id| {
            // #668: subscribe at the NRF to status changes of every NF type the
            // discovery cache holds, and keep the subscriptions renewed, so a
            // deregistered or moved peer is dropped from the cache when the NRF
            // says so instead of on the first failed request. Its own task: a
            // slow or blackholed NRF delays nothing else.
            let _ = nrf_subscription::spawn_maintainer(nf_instance_id.clone());
            // G2-2: PATCH a real NFProfile "/load" gauge to NRF each heartbeat
            // (registered UEs vs configured capacity; TS 29.510 §5.2.2.3.2).
            nextgcore_sbi::heartbeat::spawn_heartbeat_worker_with_load(nf_instance_id, 5, || {
                let ctx = crate::context::amf_self();
                let load = ctx.read().map(|c| c.get_ue_load()).unwrap_or(0);
                load.clamp(0, 100) as u8
            });
        },
    )
    .await;
    // The UCMF subscription below names this AMF by the id it registers (or is
    // still retrying) under; amf_nrf_register derives the same pinned id.
    let amf_nf_instance_id = match registration {
        nextgcore_sbi::heartbeat::Registration::Registered(id) => id,
        nextgcore_sbi::heartbeat::Registration::Retrying => {
            nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf)
                .to_string()
        }
        nextgcore_sbi::heartbeat::Registration::NotConfigured => String::new(),
    };

    // #664: a request that cannot reach a cached peer re-discovers through this
    // and is resent once, instead of failing the UE's procedure.
    sbi_path::register_rediscovery_hook();
    // #1876: NSACF DECREASEs that failed are retried from here on.
    drop(nsac::spawn_reconciler());

    // Discover AUSF and SMF from NRF
    if sbi_path::found_by_the_scp(sbi_path::SbiServiceType::NausfAuth).is_some() {
        log::info!(
            "the SCP discovers the AUSF, the UDM and the NSSF, and the SMF and the PCF of a UE"
        );
    } else if let Err(e) = sbi_path::amf_nrf_discover("AUSF", "nausf-auth").await {
        log::warn!("AUSF discovery failed (will retry on demand): {e}");
    }
    if let Err(e) = sbi_path::amf_nrf_discover("SMF", "nsmf-pdusession").await {
        log::warn!("SMF discovery failed (will retry on demand): {e}");
    }

    nssf_subscription::spawn_maintainer();

    // #570: subscribe to the UCMF's dictionary notifications (TS 29.673 §5.2.2.4),
    // so deleted or out-of-version UE radio capability IDs are not put in NGAP and
    // UEs holding them are told. In the background, with retries: the UCMF may come
    // up after the AMF, and a deployment without one (no RACS) just logs.
    tokio::spawn(async move {
        for attempt in 1..=30u32 {
            match racs::ucmf_subscribe(&amf_nf_instance_id).await {
                Ok(()) => {
                    log::info!("Subscribed to UCMF dictionary notifications");
                    return;
                }
                Err(e) if attempt == 30 => {
                    log::info!("No UCMF subscription (RACS notifications unavailable): {e}");
                }
                Err(e) => log::debug!("UCMF subscription attempt {attempt} failed: {e}"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        }
    });

    log::info!("NextGCore AMF ready");

    // Run async main loop
    app.run_async().await?;

    // Stop the Namf SBI server before tearing the context down
    if let Err(e) = sbi_server.stop().await {
        log::warn!("Failed to stop Namf SBI server: {e}");
    }

    // Shutdown (async version)
    app.shutdown_async().await;

    log::info!("NextGCore AMF terminated");
    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// #1308 / #1305: with no `--ngap-addr` the NGAP listener binds loopback, not
    /// every interface, and so does the `amf_ngap_open(None, ..)` default.
    #[test]
    fn ngap_listener_defaults_to_loopback() {
        let args = Args::parse_from(["nextgcore-amfd"]);
        assert_eq!(args.ngap_addr, None);
        let addr = resolve_ngap_addr(None, &ConfigListen::default()).unwrap();
        assert_eq!(addr, "127.0.0.1:38412".parse::<SocketAddr>().unwrap());
        assert_eq!(ngap_path::DEFAULT_NGAP_ADDR, "127.0.0.1");
        let explicit = Args::parse_from(["nextgcore-amfd", "--ngap-addr", "0.0.0.0:38412"]);
        assert_eq!(explicit.ngap_addr.as_deref(), Some("0.0.0.0:38412"));
    }

    /// #1311: `amf.ngap.server` and `amf.sbi.server` are the listen addresses when
    /// the command line / environment name none, and those override them. An IPv6
    /// address is taken as is (#1306). No YAML: loopback.
    /// #1322: the advertised host is the YAML `advertise`, else the bind when it is
    /// not a wildcard; a wildcard bind with nothing to advertise refuses to start.
    #[test]
    fn a_wildcard_bind_with_nothing_to_advertise_refuses_to_start_1322() {
        let listen = |yaml: &str| {
            let y: AmfYaml = serde_yaml::from_str(yaml).unwrap();
            ConfigListen::of(&y.amf.unwrap())
        };
        let adv = listen(
            "amf:\n  sbi:\n    server:\n      - address: 0.0.0.0\n        port: 7778\n        advertise: 10.0.0.5\n",
        );
        let ep = nextgcore_core::sockaddr::SbiEndpoint {
            advertise: adv.sbi_advertise.clone(),
            ..resolve_sbi(None, None, &adv)
        };
        assert_eq!(ep.host, "0.0.0.0");
        assert_eq!(advertised_endpoint(&ep), Ok(("10.0.0.5".to_string(), 7778)));
        for wildcard in ["0.0.0.0", "::", "[::]"] {
            let ep = nextgcore_core::sockaddr::SbiEndpoint {
                host: wildcard.into(),
                port: 7777,
                advertise: None,
            };
            let why = advertised_endpoint(&ep).unwrap_err();
            assert!(why.starts_with("refusing to start"), "{why}");
        }
        let bound = nextgcore_core::sockaddr::SbiEndpoint {
            host: "10.0.0.6".into(),
            port: 7777,
            advertise: Some("10.0.0.6".into()),
        };
        assert_eq!(
            advertised_endpoint(&bound),
            Ok(("10.0.0.6".to_string(), 7777))
        );
    }

    #[test]
    fn the_yaml_listen_addresses_are_bound_unless_overridden_1311() {
        let listen = |yaml: &str| {
            let y: AmfYaml = serde_yaml::from_str(yaml).unwrap();
            ConfigListen::of(&y.amf.unwrap())
        };
        let cfg = listen(
            "amf:\n  ngap:\n    server:\n      - address: 10.0.0.5\n        port: 38413\n  sbi:\n    server:\n      - address: fd00::5\n        port: 7778\n",
        );
        assert_eq!(
            resolve_ngap_addr(None, &cfg).unwrap(),
            "10.0.0.5:38413".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_ngap_addr(Some("0.0.0.0:38412"), &cfg).unwrap(),
            "0.0.0.0:38412".parse::<SocketAddr>().unwrap(),
            "the command line wins"
        );
        let sbi = |e: nextgcore_core::sockaddr::SbiEndpoint| (e.host, e.port);
        assert_eq!(
            sbi(resolve_sbi(None, None, &cfg)),
            ("fd00::5".to_string(), 7778)
        );
        assert_eq!(
            sbi(resolve_sbi(Some("0.0.0.0".into()), None, &cfg)),
            ("0.0.0.0".to_string(), 7778),
            "the environment wins, field by field"
        );
        let no_port = listen("amf:\n  ngap:\n    server:\n      - address: 10.0.0.5\n");
        assert_eq!(resolve_ngap_addr(None, &no_port).unwrap().port(), 38412);
        assert_eq!(
            sbi(resolve_sbi(None, None, &ConfigListen::default())),
            ("127.0.0.1".to_string(), 7777)
        );
        let bogus = listen("amf:\n  ngap:\n    server:\n      - address: bogus\n");
        assert!(
            resolve_ngap_addr(None, &bogus).is_err(),
            "an unparsable address is refused, never widened"
        );
    }

    /// #1313 review: now that a config that does not parse fails startup, every
    /// shipped amf.yaml must parse (the compose file, the sample, and the one the
    /// k8s ConfigMap embeds).
    #[test]
    fn the_shipped_configs_parse() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        for rel in ["docker/rust/configs/5gc/amf.yaml", "configs/amf.yaml"] {
            let text = std::fs::read_to_string(root.join(rel)).unwrap();
            serde_yaml::from_str::<AmfYaml>(&text).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }
        let cm: serde_yaml::Value = serde_yaml::from_str(
            &std::fs::read_to_string(root.join("k8s/manifests/configmap.yaml")).unwrap(),
        )
        .unwrap();
        let text = cm["data"]["amf.yaml"]
            .as_str()
            .expect("the ConfigMap's amf.yaml");
        serde_yaml::from_str::<AmfYaml>(text).expect("k8s amf.yaml");
        // #1312 (#1317 review): and as the Helm chart renders it (CI installs helm
        // and sets NEXTGCORE_HELM_REQUIRED, so this is never skipped there).
        if let Some(text) = nextgcore_core::helm_render::helm_rendered_config(&root, "amf.yaml") {
            serde_yaml::from_str::<AmfYaml>(&text).expect("Helm amf.yaml");
        }
    }

    /// #2069: the chart renders global.plmn quoted, so amfd's own parser
    /// ([`AmfApp::resolve_lists`]) reads the exact digits of a leading-zero
    /// PLMN into its GUAMI, TAI and PLMN support lists, in the dev and the
    /// production profile: TS 23.003's test PLMN 001-01 and a 3-digit MNC 070
    /// (TS 23.003 §2.2). A PLMN that lost its leading zeros on the way (an
    /// unquoted `mcc: 001` in a values file reaches the chart as 1) would
    /// configure MCC 100: `PlmnId::new` reads "1" as its first digit.
    ///
    /// REVERT-VERIFIED: with `nextgcore.plmnId` rendering the digits through
    /// `int` (the leading zeros dropped, as a number keeps them), the "the
    /// GUAMI's PLMN" assertion fails (("100", "10") for 001-01). The template's
    /// unquoted form alone does not fail it: serde_yaml 0.9 reads an unquoted
    /// `001` as a string; nextgcore-core's
    /// `every_rendered_config_carries_the_plmn_digits_quoted_2069` covers that.
    #[test]
    fn the_helm_chart_s_leading_zero_plmn_reaches_the_amf_2069() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        for profile in ["dev", "production"] {
            for (mcc, mnc, imsi) in [
                ("001", "01", "001010000000001"),
                ("001", "070", "001070000000001"),
            ] {
                let args = [
                    format!("global.sbiProfile={profile}"),
                    format!("global.plmn.mcc={mcc}"),
                    format!("global.plmn.mnc={mnc}"),
                    format!("subscriber.imsi={imsi}"),
                ];
                let mut extra = Vec::new();
                for a in &args {
                    extra.extend(["--set-string", a.as_str()]);
                }
                let Some(rendered) = nextgcore_core::helm_render::render_chart_with(&root, &extra)
                else {
                    return;
                };
                let case = format!("{profile}, PLMN {mcc}-{mnc}");
                let text = nextgcore_core::helm_render::config_in(&rendered, "amf.yaml")
                    .expect("amf.yaml");
                let mut section = serde_yaml::from_str::<AmfYaml>(&text)
                    .expect("Helm amf.yaml")
                    .amf
                    .expect("amf:");
                let lists = AmfApp::resolve_lists(&mut section).expect("the lists resolve");
                let want = (mcc.to_string(), mnc.to_string());
                let digits = |p: &context::PlmnId| (p.mcc(), p.mnc());
                let guami = lists.guami.expect("amf.guami");
                assert_eq!(guami.len(), 1, "{case}: one GUAMI");
                assert_eq!(digits(&guami[0].plmn_id), want, "{case}: the GUAMI's PLMN");
                let tai = lists.tai.expect("amf.tai");
                assert_eq!(tai.len(), 1, "{case}: one TAI");
                assert_eq!(
                    digits(&tai[0].list0.plmn_id),
                    want,
                    "{case}: the TAI's PLMN"
                );
                let support = lists.plmn_support.expect("amf.plmn_support");
                assert_eq!(support.len(), 1, "{case}: one supported PLMN");
                assert_eq!(
                    digits(&support[0].plmn_id),
                    want,
                    "{case}: the supported PLMN"
                );
            }
        }
    }

    /// #2688: DTLS on N2 from the values of the Helm chart: what amfd reads, the backend, the
    /// protocol of the port and the Secret. Values that would leave N2 unprotected fail the render.
    #[test]
    fn the_helm_chart_puts_n2_under_dtls_2688() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let render = |values: &[&str]| {
            let args: Vec<&str> = values.iter().flat_map(|v| ["--set", *v]).collect();
            nextgcore_core::helm_render::try_render_chart_with(&root, &args)
        };
        let ngap = |rendered: &str| {
            let text = nextgcore_core::helm_render::config_in(rendered, "amf.yaml").unwrap();
            let yaml = serde_yaml::from_str::<AmfYaml>(&text).expect("Helm amf.yaml");
            assert!(yaml.amf.is_some(), "amf:");
            let yaml: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
            yaml["amf"]["ngap"]["security"].clone()
        };
        let Some(default) = render(&[]) else { return };
        let default = default.expect("the default values render");
        assert_eq!(ngap(&default)["mode"], "off");
        assert_eq!(ngap(&default)["external_protection"], false);
        assert!(!default.contains("protocol: SCTP") && !default.contains("n2-tls"));

        let kernel = "amf.ngap.sctpBackend=kernel";
        let secret = "amf.ngap.security.secretName=my-n2";
        let required = "amf.ngap.security.mode=required";
        let dtls = render(&[
            kernel,
            secret,
            required,
            "amf.ngap.security.gnbs[0].name=gnb-1.ran.example",
            "amf.ngap.security.gnbs[0].gnb_id=1",
        ])
        .unwrap()
        .expect("DTLS renders");
        let security = ngap(&dtls);
        assert_eq!(security["mode"], "required");
        assert_eq!(security["certificate"], "/etc/nextgcore/n2/tls.crt");
        assert_eq!(security["private_key"], "/etc/nextgcore/n2/tls.key");
        assert_eq!(security["ca"], "/etc/nextgcore/n2/ca.crt");
        assert_eq!(security["gnbs"][0]["name"], "gnb-1.ran.example");
        assert_eq!(security["gnbs"][0]["gnb_id"], 1);
        // The port of the pod and of the Service.
        assert_eq!(dtls.matches("protocol: SCTP").count(), 2);
        assert!(dtls.contains(r#""--sctp-backend", "kernel"]"#));
        assert!(dtls.contains("mountPath: /etc/nextgcore/n2\n"));
        assert!(dtls.contains("secretName: my-n2\n"));

        for (values, text) in [
            (&["amf.ngap.security.mode=false"][..], "in quotes"),
            (&["amf.ngap.security.mode=on"], "in quotes"),
            (&["amf.ngap.sctpBackend=sctp"], "use userspace or kernel"),
            (&[required, secret], "needs amf.ngap.sctpBackend=kernel"),
            (&[required, kernel], "needs amf.ngap.security.secretName"),
            (&[kernel, secret], "the mode is off"),
            (
                &["amf.ngap.security.externalProtection=yes"],
                "is not true or false",
            ),
        ] {
            let error = render(values).unwrap().expect_err(text);
            assert!(error.contains(text), "{values:?}: {error}");
        }
    }

    /// #3141: the time for NG Setup has a default, and one within the Time to Wait of an NG
    /// SETUP FAILURE is refused.
    #[test]
    fn the_ng_setup_time_leaves_room_for_another_try() {
        let resolve = |yaml: &str| {
            let ngap: NgapYaml = serde_yaml::from_str(yaml).unwrap();
            ngap.setup_timeout()
        };
        let ms = std::time::Duration::from_millis;
        assert_eq!(resolve("{}").unwrap(), ms(30_000));
        assert_eq!(resolve("{setup_timeout_ms: 1001}").unwrap(), ms(1001));
        for bad in ["{setup_timeout_ms: 1000}", "{setup_timeout_ms: 0}"] {
            assert!(resolve(bad).is_err(), "{bad}");
        }
    }

    /// #2685: what the gNBs are told at the stop, and for how long it waits.
    #[test]
    fn the_removal_settings_are_read_and_nonsense_is_refused() {
        let resolve = |yaml: &str| {
            let ngap: NgapYaml = serde_yaml::from_str(yaml).unwrap();
            ngap.removal()
                .map(|r| (r.wait.as_millis(), r.backup_amf_name))
        };
        assert_eq!(resolve("{}").unwrap(), (1_000, None));
        let set = resolve("{removal_wait_ms: 100, backup_amf_name: amf-2.example}").unwrap();
        assert_eq!(set, (100, Some("amf-2.example".to_string())));
        for bad in [
            "{removal_wait_ms: 99}",
            "{removal_wait_ms: 10001}",
            "{backup_amf_name: ''}",
            "{backup_amf_name: amf_2}",
        ] {
            assert!(resolve(bad).is_err(), "{bad}");
        }
    }

    /// #2673: `amf.ngap.sctp` reaches the transport's settings; a value that cannot work,
    /// and a key nobody reads, fail startup.
    #[tokio::test]
    async fn the_ngap_sctp_settings_are_read_and_nonsense_is_refused() {
        let ms = std::time::Duration::from_millis;
        let resolve = |sctp: &str| {
            serde_yaml::from_str::<NgapSctpYaml>(sctp)
                .map_err(|e| e.to_string())
                .and_then(|y| y.resolve())
        };
        assert_eq!(resolve("{}").unwrap(), ngap_path::NgapSctpConfig::default());
        assert_eq!(
            resolve(
                "{heartbeat_interval_ms: 30000, rto_initial_ms: 2000, rto_min_ms: 1500, \
                 rto_max_ms: 60000, max_retransmissions: 10, max_associations: 64}"
            )
            .unwrap(),
            ngap_path::NgapSctpConfig {
                failure_detection: nextgcore_sctp::FailureDetection {
                    heartbeat_interval: ms(30_000),
                    rto_initial: ms(2_000),
                    rto_min: ms(1_500),
                    rto_max: ms(60_000),
                    max_retransmissions: 10,
                },
                max_associations: 64,
            }
        );
        for bad in [
            "{heartbeat_interval_ms: 0}",
            "{rto_min_ms: 0}",
            "{max_retransmissions: 0}",
            "{max_associations: 0}",
            "{rto_max_ms: 900}",
            "{heartbeat_ms: 5000}",
            "{heartbeat_interval_ms: 5s}",
        ] {
            assert!(resolve(bad).is_err(), "{bad}");
        }

        let dir = std::env::temp_dir().join(format!("amfd-sctpcfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("amf.yaml");
        std::fs::write(&file, "amf:\n  ngap:\n    sctp:\n      rto_max_ms: 900\n").unwrap();
        let err = AmfApp::new()
            .load_config(file.to_str().unwrap())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("amf.ngap.sctp") && err.contains("RTO.Max"),
            "{err}"
        );
    }

    /// #2688: a protection that cannot work stops the start.
    #[tokio::test]
    async fn an_ngap_security_that_cannot_work_stops_the_start_2688() {
        let dir = std::env::temp_dir().join(format!("amfd-n2sec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("amf.yaml");
        for (security, why) in [
            ("{mode: required}", "certificate"),
            ("{mode: requierd}", "requierd"),
            ("{external_protecton: true}", "external_protecton"),
        ] {
            let yaml = format!("amf:\n  ngap:\n    security: {security}\n");
            std::fs::write(&file, yaml).unwrap();
            let loaded = AmfApp::new().load_config(file.to_str().unwrap()).await;
            let err = format!("{:#}", loaded.unwrap_err());
            assert!(err.contains(why), "{err}");
        }
    }

    /// #1313 review: a config file that does not parse fails startup; a missing one
    /// leaves the defaults.
    #[tokio::test]
    async fn a_config_that_does_not_parse_fails_startup() {
        let dir = std::env::temp_dir().join(format!("amfd-badcfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("amf.yaml");
        std::fs::write(&bad, "amf:\n  ngap: [\n").unwrap();
        let mut app = AmfApp::new();
        let err = app
            .load_config(bad.to_str().unwrap())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not parse"), "{err}");
        assert!(AmfApp::new()
            .load_config("/nonexistent/amf.yaml")
            .await
            .is_ok());
    }

    /// **#1442.** `amf.paging.strategy` takes exactly the two spellings; an unknown
    /// value fails the parse (so `load_config` refuses it, as any parse error), and a
    /// configuration without the key keeps `registration-area`.
    #[test]
    fn the_paging_strategy_parses_and_an_unknown_value_is_refused() {
        let parse = |yaml: &str| serde_yaml::from_str::<AmfYaml>(yaml);
        let strategy = |yaml: &str| {
            parse(yaml)
                .expect("parses")
                .amf
                .and_then(|a| a.paging)
                .and_then(|p| p.strategy)
        };
        assert_eq!(
            strategy("amf:\n  paging:\n    strategy: recommended-first\n"),
            Some(context::PagingStrategy::RecommendedFirst)
        );
        assert_eq!(
            strategy("amf:\n  paging:\n    strategy: registration-area\n"),
            Some(context::PagingStrategy::RegistrationArea)
        );
        assert_eq!(
            strategy("amf:\n  paging:\n    strategy: nwdaf-mobility\n"),
            Some(context::PagingStrategy::NwdafMobility)
        );
        assert_eq!(
            context::PagingStrategy::NwdafMobility.as_str(),
            "nwdaf-mobility"
        );
        assert_eq!(strategy("amf:\n  amf_name: x\n"), None);
        assert_eq!(
            context::PagingStrategy::default(),
            context::PagingStrategy::RegistrationArea,
            "the default is today's behaviour"
        );
        let err = parse("amf:\n  paging:\n    strategy: nearest\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown variant"), "{err}");
    }

    /// #3567: `amf.udm_restoration` is applied, and a value that no run can work with is
    /// refused.
    #[tokio::test]
    async fn the_config_loader_applies_the_restoration_pace_3567() {
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
        context::amf_context_init(64, 1024, 4096);
        let file = std::env::temp_dir().join(format!("amf-3567-{}.yaml", std::process::id()));
        let path = file.to_str().unwrap().to_string();
        let load = |set: &'static str| {
            std::fs::write(&file, format!("amf:\n  udm_restoration:\n    {set}\n")).unwrap();
            let path = path.clone();
            async move { AmfApp::new().load_config(&path).await }
        };
        let pace = || {
            let ctx = context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.udm_restoration.pace()
        };
        load("per_second: 20").await.expect("applied");
        assert_eq!((pace().per_second, pace().at_once), (20.0, 8));
        let refused = load("at_once: 0").await.expect_err("refused").to_string();
        assert!(refused.contains("amf.udm_restoration"), "{refused}");
        load("at_once: 8").await.expect("the default again");
        assert_eq!(pace(), Default::default());
        std::fs::remove_file(&file).unwrap();
    }

    /// **#1442.** `load_config` applies `amf.paging.strategy` to the context the
    /// NGAP path reads, and refuses an unknown value.
    #[tokio::test]
    async fn the_config_loader_applies_the_paging_strategy() {
        use std::io::Write;
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
        context::amf_context_init(64, 1024, 4096);
        let strategy = || {
            context::amf_self()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .paging_strategy
        };
        assert_eq!(strategy(), context::PagingStrategy::RegistrationArea);

        let path = unique_fixture_path("nextgcore-amfd-1442-paging-strategy.yaml");
        let write = |yaml: &str| {
            let mut f = std::fs::File::create(&path).expect("write the fixture config");
            f.write_all(yaml.as_bytes())
                .expect("write the fixture config");
        };
        write("amf:\n  amf_name: amf-1442\n  paging:\n    strategy: nearest\n");
        let err = AmfApp::new()
            .load_config(path.to_str().expect("utf-8"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not parse"), "{err}");
        assert_eq!(
            strategy(),
            context::PagingStrategy::RegistrationArea,
            "a refused load changes nothing"
        );

        write("amf:\n  amf_name: amf-1442\n  paging:\n    strategy: recommended-first\n");
        let loaded = AmfApp::new()
            .load_config(path.to_str().expect("utf-8"))
            .await;
        let applied = strategy();
        // Restore before asserting, so a failure cannot leak the strategy.
        context::amf_self()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .paging_strategy = context::PagingStrategy::default();
        remove_fixture(&path);
        loaded.expect("the fixture config must load");
        assert_eq!(applied, context::PagingStrategy::RecommendedFirst);
    }

    /// **#920 follow-up.** A configured S-NSSAI with SST 0 -- not a slice, TS 23.501
    /// §5.15.2.2 -- is refused at load and left out, so it is neither advertised nor handed
    /// out as the default; the other S-NSSAIs of the entry, and a missing SST (SST 1), stay.
    #[test]
    fn a_configured_sst_0_is_refused() {
        let entry: PlmnSupportYaml = serde_yaml::from_str(
            "plmn_id: { mcc: 001, mnc: 01 }\ns_nssai:\n  - sst: 0\n    sd: 9\n  - sst: 2\n  - sd: 5\n",
        )
        .expect("yaml");
        let resolved = AmfApp::resolve_plmn_support(0, entry)
            .expect("a usable S-NSSAI is left")
            .expect("the PLMN resolves");
        assert_eq!(
            resolved
                .s_nssai
                .iter()
                .map(|s| (s.sst, s.sd))
                .collect::<Vec<_>>(),
            vec![(2, None), (1, Some(5))]
        );
        assert_eq!(resolved.num_of_s_nssai, 2);
    }

    /// **#1060 review.** An entry whose every S-NSSAI is SST 0 -- or that names none --
    /// leaves the PLMN with no slice, and an NG Setup Response for it cannot be built (the
    /// Slice Support List is SIZE(1..)): the configuration is refused at load, naming the
    /// cause, instead of starting an AMF that fails every NG Setup.
    #[test]
    fn a_plmn_with_no_usable_s_nssai_fails_the_configuration() {
        for yaml in [
            "plmn_id: { mcc: 001, mnc: 01 }\ns_nssai:\n  - sst: 0\n  - sst: 0\n    sd: 1\n",
            "plmn_id: { mcc: 001, mnc: 01 }\n",
        ] {
            let entry: PlmnSupportYaml = serde_yaml::from_str(yaml).expect("yaml");
            let err = AmfApp::resolve_plmn_support(0, entry).expect_err(yaml);
            assert!(err.contains("no usable S-NSSAI"), "{err}");
        }
    }

    /// #2402: each algorithm spelling the AMF accepted before maps as it did, in any case,
    /// and a name that is not an algorithm is `None`, not 0 (the null algorithm).
    #[test]
    fn algorithm_names_map_to_their_numbers_and_unknown_ones_to_none() {
        for (names, n) in [
            (&["NIA0", "nia0"][..], 0u8),
            (&["NIA1", "128-NIA1", "128-nia1"][..], 1),
            (&["NIA2", "128-NIA2", "nia2"][..], 2),
            (&["NIA3", "128-NIA3", "Nia3"][..], 3),
        ] {
            for name in names {
                assert_eq!(AmfApp::parse_integrity_algorithm(name), Some(n), "{name}");
                let nea = name.replace("IA", "EA").replace("ia", "ea");
                assert_eq!(AmfApp::parse_ciphering_algorithm(&nea), Some(n), "{nea}");
            }
        }
        for name in ["NIA-2", "128NIA2", "NIA4", "", "EIA2", "NEA2", "128-NIA0"] {
            assert_eq!(AmfApp::parse_integrity_algorithm(name), None, "{name:?}");
        }
        for name in ["NEA-2", "128NEA2", "NEA4", "", "EEA2", "NIA2", "128-NEA0"] {
            assert_eq!(AmfApp::parse_ciphering_algorithm(name), None, "{name:?}");
        }
    }

    /// #3985: a null algorithm before others, and no ciphering at all, are said at the start.
    #[test]
    fn a_null_algorithm_before_others_is_said_3985() {
        let said = |kind, order: &[u8]| null_algorithm_warning(kind, order).unwrap_or_default();
        for order in [&[0u8, 1, 2][..], &[2, 0, 1], &[0, 0, 3]] {
            for (kind, null) in [("integrity", "NIA0"), ("ciphering", "NEA0")] {
                let start = format!("amf.security.{kind}_order has {null} before other algorithms");
                assert!(said(kind, order).starts_with(&start), "{kind} {order:?}");
            }
        }
        assert!(said("ciphering", &[0]).ends_with("NAS messages are not ciphered"));
        for order in [&[2u8, 1, 0][..], &[2, 1], &[]] {
            for kind in ["integrity", "ciphering"] {
                assert_eq!(said(kind, order), "", "{kind} {order:?}");
            }
        }
    }

    /// #2402: an unknown name in `integrity_order` or `ciphering_order` stops the load
    /// with an error naming the key and the value, and nothing of the configuration is
    /// applied (it is refused with the lists, before the first write). Before, the name
    /// was read as NIA0/NEA0 at the position it held: `[ NEA-2, NEA1 ]` gave every UE
    /// no ciphering.
    #[tokio::test]
    async fn an_unknown_algorithm_name_refuses_the_configuration() {
        use std::io::Write;

        let _policy = crate::emergency::emergency_policy_test_guard().await;
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        context::amf_context_init(64, 1024, 4096);
        let ctx_arc = context::amf_self();
        let before = {
            let c = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
            (
                c.integrity_order.clone(),
                c.ciphering_order.clone(),
                c.amf_name.clone(),
            )
        };
        for (key, orders, bad) in [
            (
                "amf.security.integrity_order",
                "integrity_order: [ NIA2, NIA-2 ]\n    ciphering_order: [ NEA2 ]",
                "NIA-2",
            ),
            (
                "amf.security.ciphering_order",
                "integrity_order: [ NIA2 ]\n    ciphering_order: [ 128NEA2, NEA1 ]",
                "128NEA2",
            ),
        ] {
            let yaml = format!("amf:\n  amf_name: amf-2402\n  security:\n    {orders}\n");
            let path = unique_fixture_path("nextgcore-amfd-2402-algorithm-name.yaml");
            std::fs::File::create(&path)
                .and_then(|mut f| f.write_all(yaml.as_bytes()))
                .expect("write the fixture config");
            let err = AmfApp::new()
                .load_config(path.to_str().expect("utf-8 temp path"))
                .await
                .expect_err("an unknown algorithm name must refuse the configuration")
                .to_string();
            remove_fixture(&path);
            assert!(
                err.contains(key) && err.contains(&format!("{bad:?}")),
                "the error names the key and the value: {err}"
            );
            let c = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                (
                    c.integrity_order.clone(),
                    c.ciphering_order.clone(),
                    c.amf_name.clone()
                ),
                before,
                "{key}: a refused configuration applies nothing"
            );
        }
    }

    /// A fixture path inside a directory nothing else touches (#601).
    ///
    /// `std::env::temp_dir()` is host-wide: two amfd test binaries running at once (two
    /// worktrees, two agents, a CI matrix sharing /tmp) would otherwise race on one fixed
    /// filename, one deleting or rewriting it while the other loads it. The directory is named
    /// for this process AND this fixture, so neither a concurrent process nor a sibling test in
    /// this process can create, rewrite or remove it. Pair with [`remove_fixture`].
    fn unique_fixture_path(file_name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nextgcore-amfd-{}-{}",
            std::process::id(),
            file_name
        ));
        std::fs::create_dir_all(&dir).expect("create the fixture dir");
        dir.join(file_name)
    }

    /// Remove a [`unique_fixture_path`] file and its (now empty, single-owner) directory.
    fn remove_fixture(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }

    #[test]
    fn test_amf_app_creation() {
        let app = AmfApp::new();
        assert!(app.running.load(Ordering::SeqCst));
    }

    /// **#2033:** `amf.emergency.s_nssai` reaches the context the Initial Context Setup
    /// reads its emergency Allowed NSSAI from, and SST 0 (no slice) refuses to start.
    ///
    /// REVERT-VERIFIED: with the loader not reading the key, the context's emergency
    /// S-NSSAI stays `None` and the first assertion fails.
    #[tokio::test]
    async fn the_config_loader_reads_the_emergency_s_nssai_2033() {
        use std::io::Write;
        let _policy = crate::emergency::emergency_policy_test_guard().await;
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        context::amf_context_init(64, 1024, 4096);
        let load = |name: &str, yaml: &str| {
            let path = unique_fixture_path(name);
            std::fs::File::create(&path)
                .and_then(|mut f| f.write_all(yaml.as_bytes()))
                .expect("write the fixture config");
            path
        };
        let path = load(
            "nextgcore-amfd-2033-emergency-snssai.yaml",
            "amf:\n  amf_name: amf-2033\n  relative_capacity: 100\n  \
             allow_all_subscribed_nssai: true\n  \
             inter_amf_handover: false\n  security:\n    \
             horizontal_derivation_at_handover: true\n  emergency:\n    \
             s_nssai: { sst: 1, sd: 8243 }\n  default_dnn:\n    \
             - { s_nssai: { sst: 2 }, dnn: ims }\n  ask_nssf: always\n  \
             report_slices: true\n  \
             nsac_service_area: ' north '\n  \
             nsac_home_plmns: [{ mcc: '262', mnc: '01' }, { mcc: '310', mnc: '260' }]\n  \
             ims_voice_over_ps: true\n  \
             mico: { enabled: false, max_t3512: 7200 }\n  \
             extended_drx: { max_cycle_ms: 20480, paging_time_window_ms: 5120 }\n  \
             slice_group_priority:\n    - { nsag_id: 7, priority: 0 }\n    \
             - { nsag_id: 0, priority: 255 }\n",
        );
        AmfApp::new()
            .load_config(path.to_str().expect("utf-8"))
            .await
            .expect("loads");
        remove_fixture(&path);
        assert_eq!(
            context::amf_self()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .emergency_s_nssai,
            Some(context::SNssai {
                sst: 1,
                sd: Some(8243)
            })
        );
        // #2794: the local policy of the Allowed NSSAI, off when absent.
        let policy = || {
            context::amf_self()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .allow_all_subscribed_nssai
        };
        assert!(policy());
        // #3874
        let capacity = || {
            let ctx = context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.relative_capacity
        };
        assert_eq!(capacity(), 100);
        assert!(!namf_server::inter_amf_handover::is_on());
        assert!(namf_server::handover_to_amf::derives_kamf());
        let default_dnn = || {
            let ctx = context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.default_dnn.clone()
        };
        let ims = smf_selection::ConfiguredDnn {
            s_nssai: context::SNssai { sst: 2, sd: None },
            dnn: "ims".to_string(),
        };
        assert_eq!(default_dnn(), vec![ims]);
        // #3393
        let nssf = || {
            let ctx = context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            (
                (ctx.always_ask_nssf, ctx.report_slices),
                ctx.slice_group_priority.clone(),
            )
        };
        let priorities = slice_information::Priorities::from([(7, 0), (0, 255)]);
        assert_eq!(nssf(), ((true, true), priorities));
        // #3008
        let area = || {
            let ctx = context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.nsac_service_area.clone()
        };
        assert_eq!(area().as_deref(), Some("north"));
        // #4020
        let homes = || {
            let ctx = context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.nsac_home_plmns.clone()
        };
        let both = [("262", "01"), ("310", "260")];
        assert_eq!(
            homes(),
            both.map(|(mcc, mnc)| context::PlmnId::new(mcc, mnc))
        );
        // #3866
        let voice = || {
            let ctx = context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.ims_voice_over_ps
        };
        assert!(voice());
        // #3632
        let mico = || {
            let ctx = context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            (ctx.mico.clone(), ctx.extended_drx.clone())
        };
        let set = power_saving::Settings {
            enabled: false,
            max_t3512: 7200,
        };
        let set_drx = extended_drx::Settings {
            enabled: true,
            max_cycle_ms: 20_480,
            paging_time_window_ms: 5_120,
        };
        assert_eq!(mico(), (set, set_drx));
        for (setting, wrong) in [
            ("relative_capacity", "relative_capacity: 256"),
            ("relative_capacity", "relative_capacity: -1"),
            ("nsac_service_area", "nsac_service_area: ' '"),
            ("nsac_service_area", "nsac_service_area: ENTIRE_PLMN"),
            (
                "nsac_home_plmns[0].mnc",
                "nsac_home_plmns: [{ mcc: '262', mnc: 1 }]",
            ),
            (
                "nsac_home_plmns[1].mcc",
                "nsac_home_plmns: [{ mcc: '262', mnc: '01' }, { mcc: '26', mnc: '01' }]",
            ),
            (
                "nsac_home_plmns[0].mnc",
                "nsac_home_plmns: [{ mcc: '262' }]",
            ),
            ("mico", "mico: { max_t3512: 3601 }"),
            ("mico", "mico: { max_t3512: 0 }"),
            ("extended_drx", "extended_drx: { max_cycle_ms: 10000 }"),
            ("extended_drx", "extended_drx: { paging_time_window_ms: 0 }"),
            ("ask_nssf", "ask_nssf: sometimes"),
            ("ask_nssf", "ask_nssf: ''"),
            (
                "slice_group_priority",
                "slice_group_priority: [{ nsag_id: 1, priority: 256 }]",
            ),
            (
                "slice_group_priority",
                "slice_group_priority: [{ nsag_id: 256, priority: 1 }]",
            ),
            (
                "slice_group_priority",
                "slice_group_priority: [{ nsag_id: 1, priority: -1 }]",
            ),
            (
                "slice_group_priority",
                "slice_group_priority: [{ nsag_id: 1 }]",
            ),
            (
                "slice_group_priority",
                "slice_group_priority: [{ priority: 1 }]",
            ),
            (
                "slice_group_priority",
                "slice_group_priority: [{ nsag_id: 1, priority: 1 }, { nsag_id: 1, priority: 2 }]",
            ),
        ] {
            let yaml = format!("amf:\n  amf_name: amf-3393\n  {wrong}\n");
            let path = load("nextgcore-amfd-3393-nssf.yaml", &yaml);
            let refused = AmfApp::new()
                .load_config(path.to_str().expect("utf-8"))
                .await;
            remove_fixture(&path);
            let why = format!("{:#}", refused.expect_err(wrong));
            assert!(why.contains(&format!("amf.{setting}")), "{wrong}: {why}");
        }
        for wrong in [
            "s_nssai: { sst: 0 }, dnn: ims",
            "s_nssai: {}, dnn: ims",
            "s_nssai: { sst: 1 }, dnn: ''",
            "s_nssai: { sst: 1 }, dnn: '*'",
            "s_nssai: { sst: 1 }",
        ] {
            let yaml = format!("amf:\n  amf_name: amf-2814\n  default_dnn:\n    - {{ {wrong} }}\n");
            let path = load("nextgcore-amfd-2814-default-dnn.yaml", &yaml);
            let refused = AmfApp::new()
                .load_config(path.to_str().expect("utf-8"))
                .await;
            remove_fixture(&path);
            assert!(refused.is_err(), "{wrong}");
        }
        let path = load(
            "nextgcore-amfd-2794-no-policy.yaml",
            "amf:\n  amf_name: amf-2033\n",
        );
        AmfApp::new()
            .load_config(path.to_str().expect("utf-8"))
            .await
            .expect("loads");
        remove_fixture(&path);
        assert!(!policy());
        assert!(!voice());
        assert_eq!(capacity(), 255);
        assert!(namf_server::inter_amf_handover::is_on());
        assert!(!namf_server::handover_to_amf::derives_kamf());
        assert_eq!(default_dnn(), vec![]);
        assert_eq!(nssf(), ((false, false), Default::default()));
        let path = load(
            "nextgcore-amfd-2033-emergency-snssai-sst0.yaml",
            "amf:\n  amf_name: amf-2033\n  emergency:\n    s_nssai: { sst: 0 }\n",
        );
        let refused = AmfApp::new()
            .load_config(path.to_str().expect("utf-8"))
            .await;
        remove_fixture(&path);
        assert!(refused.is_err(), "SST 0 is not a slice");
        context::amf_self()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .emergency_s_nssai = None;
    }

    /// **#361:** `amf.emergency.allow_unauthenticated: false` from the YAML actually reaches the
    /// `EmergencyHandler` that enforces it.
    ///
    /// This is the wiring the regulatory switch is worthless without, and the shape of the AMF's
    /// startup makes it non-obvious: `load_config` runs inside `AmfApp::init`, while the handler
    /// that needs the answer is constructed LATER inside `NgapServer::new` under `init_ngap`. So
    /// the value travels through a process-global rather than a constructor argument, and the
    /// thing that can silently break is exactly that hand-off — a knob parsed into a struct field
    /// nobody reads is the defect class this tree keeps finding (#363's two `AmfContext`s, #341's
    /// two UE stores).
    ///
    /// Asserted through `EmergencyHandler::new()`, i.e. the SAME construction path `NgapServer`
    /// uses, so the test cannot pass by reading the global the loader just wrote while the real
    /// handler ignores it.
    ///
    /// `false` is the direction that has to work: `true` is the default, so a loader that
    /// dropped the key entirely would pass a `true` assertion.
    #[tokio::test]
    async fn the_config_loader_seeds_the_unauthenticated_emergency_policy() {
        use std::io::Write;

        // The posture is process-global; take the lock declared beside it in `emergency.rs`,
        // which also resets it to the shipped default so this test is not reading a
        // predecessor's value.
        let _policy = crate::emergency::emergency_policy_test_guard().await;
        // ...and the context guard, because `load_config` writes the global AmfContext too.
        let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        // The env override outranks the YAML, so it must be clear for the YAML to be what is
        // under test here. Its precedence is covered by `EmergencyPolicy::resolve`'s own test.
        std::env::remove_var("AMF_EMERGENCY_ALLOW_UNAUTHENTICATED");
        context::amf_context_init(64, 1024, 4096);

        assert!(
            crate::emergency::EmergencyHandler::new()
                .policy()
                .allow_unauthenticated,
            "precondition: a handler built before any config reads the shipped default (ON)"
        );

        let yaml = r#"
amf:
  amf_name: amf-361
  emergency:
    allow_unauthenticated: false
"#;
        // A distinct filename from every sibling config test (they share this process's fixture
        // dir), inside a directory no other test process shares (#601).
        let path = unique_fixture_path("nextgcore-amfd-361-emergency-policy.yaml");
        {
            let mut f = std::fs::File::create(&path).expect("write the fixture config");
            f.write_all(yaml.as_bytes())
                .expect("write the fixture config");
        }

        AmfApp::new()
            .load_config(path.to_str().expect("utf-8 temp path"))
            .await
            .expect("the fixture config must load");

        assert!(
            !crate::emergency::allow_unauthenticated_emergency().allow_unauthenticated,
            "the YAML value must reach the process-wide policy"
        );
        assert!(
            !crate::emergency::EmergencyHandler::new()
                .policy()
                .allow_unauthenticated,
            "and a handler constructed AFTERWARDS -- as `NgapServer::new` does, under \
             `init_ngap`, which runs after `load_config` -- must adopt it. This is the \
             hand-off: the handler is built later than the config is read, so the value \
             travels through a global and this is the assertion that it arrives"
        );

        // Restore, so a later test in this process does not inherit a forbidding posture and
        // silently assert the pre-#361 refusal as if it were the default.
        crate::emergency::set_allow_unauthenticated_emergency(
            crate::emergency::EmergencyPolicy::default(),
        );
        remove_fixture(&path);
    }

    /// #363: there is ONE `AmfContext` in the process, so everything the config loader
    /// writes is read back by the readers that go through `context::amf_self()` — which
    /// is every reader in the crate except the 8 sites that used to hold an injected
    /// instance.
    ///
    /// Before this change the loader filled a *second, distinct* `AmfContext` that only
    /// `NgapServer` could see. `integrity_order`, `ciphering_order`, `served_guami`,
    /// `served_tai` and PLMN support were therefore inert for every reader that went
    /// through the global, and the 5GMM timers worked only because `apply_timer_conf`
    /// was called TWICE, once per instance.
    ///
    /// **Deleting that double write is this change's revert-verification**, and this is
    /// the test that fails if the split comes back: with two instances the loader's
    /// write lands on the injected one and `amf_self()` still reports the defaults.
    ///
    /// The fixture deliberately avoids every default. `t3512` is **777**, not 540 —
    /// 540 is both `AmfContext::new()`'s default *and* what every shipped config
    /// declares, so a test using it would pass whether or not the YAML was read at all.
    /// That coincidence is the whole reason the T3512 bug went unnoticed. The algorithm
    /// orders are `NIA3,NIA1` / `NEA3,NEA1`: non-empty (the default is empty) and in a
    /// non-preference order, so the assertion cannot be satisfied by the fallback mask.
    #[tokio::test]
    async fn the_config_loader_writes_the_context_the_ngap_readers_read() {
        use std::io::Write;

        let yaml = r#"
amf:
  amf_name: amf-363
  guami:
    - plmn_id: { mcc: 001, mnc: 01 }
      amf_id: { region: 7, set: 9, pointer: 3 }
  tai:
    - plmn_id: { mcc: 001, mnc: 01 }
      tac: 363
  plmn_support:
    - plmn_id: { mcc: "228", mnc: "03" }
      s_nssai: [ { sst: 1 } ]
      equivalent_plmns: [ { mcc: "262", mnc: "02" } ]
    - plmn_id: { mcc: 001, mnc: 01 }
      s_nssai:
        - sst: 3
          sd: 999
  security:
    integrity_order: [ NIA3, NIA1 ]
    ciphering_order: [ NEA3, NEA1 ]
  time:
    t3512:
      value: 777
    t3502:
      value: 1080
"#;
        let path = unique_fixture_path("nextgcore-amfd-363-one-context.yaml");
        {
            let mut f = std::fs::File::create(&path).expect("write the fixture config");
            f.write_all(yaml.as_bytes())
                .expect("write the fixture config");
        }

        // The context is process-global AND a sibling's `amf_context_final` can empty
        // it between the save below and the read after the load -- the save/restore
        // dance cannot defend against that on its own, so hold the one lock that
        // serialises global-context tests. Observed as roughly 1 workspace run in 4
        // once #341 gave `fini` more state to clear.
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;

        // The loader REPLACES these lists (#1070 review), so the restore puts the saved
        // contents back.
        context::amf_context_init(64, 1024, 4096);
        let ctx_arc = context::amf_self();
        let saved = {
            let c = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
            (
                c.integrity_order.clone(),
                c.ciphering_order.clone(),
                c.served_guami.clone(),
                c.served_tai.clone(),
                c.plmn_support.clone(),
                c.num_of_integrity_order,
                c.num_of_ciphering_order,
                c.num_of_served_guami,
                c.num_of_served_tai,
                c.num_of_plmn_support,
                c.t3512_value,
                c.t3502_value,
                c.amf_name.clone(),
            )
        };

        AmfApp::new()
            .load_config(path.to_str().expect("utf-8 temp path"))
            .await
            .expect("the fixture config must load");

        {
            let c = ctx_arc.read().unwrap_or_else(|e| e.into_inner());

            // The security-relevant pair, which #363 names as the one to worry about:
            // written to the injected instance only, so inert for a global reader.
            assert_eq!(
                c.integrity_order,
                [3u8, 1u8],
                "integrity_order must reach the global context IN ORDER"
            );
            assert_eq!(
                c.ciphering_order,
                [3u8, 1u8],
                "ciphering_order must reach the global context IN ORDER"
            );
            // Asserted through the registration path's OWN reader.
            assert_eq!(
                ngap_path::allowed_nas_algorithms(&c),
                (vec![3, 1], vec![3, 1]),
                "the NAS algorithms the registration path selects from must be the \
                 configured ones in their order, not the default"
            );

            assert_eq!(
                c.t3512_value, 777,
                "T3512 must come from the YAML; 540 would be the default AND what every \
                 shipped config says, so it cannot distinguish the two"
            );
            let t3502 = c.t3502_value.map(|timer| timer.value);
            assert_eq!(
                t3502,
                Some(0x43),
                "T3502 must come from the YAML: 3 times 6 min"
            );
            assert_eq!(c.amf_name.as_deref(), Some("amf-363"));

            let guami = c.served_guami.last().expect("a GUAMI was configured");
            assert_eq!(
                (guami.amf_id.region, guami.amf_id.set, guami.amf_id.pointer),
                (7, 9, 3),
                "served_guami must reach the global context: sites that build the UECM \
                 registration, the UE policy association and the Handover Request all \
                 read it from there"
            );
            let tai = c.served_tai.last().expect("a TAI was configured");
            assert_eq!(
                tai.list0.tac,
                vec![363],
                "served_tai must reach the global context: NG Setup matches against it"
            );
            let plmn = c.plmn_support.last().expect("PLMN support was configured");
            assert_eq!(
                plmn.s_nssai.first().map(|s| (s.sst, s.sd)),
                Some((3, Some(999))),
                "plmn_support must reach the global context: it is the PLMN default the \
                 Allowed NSSAI selection falls back to"
            );
            // Of a PLMN that no other test has a UE in.
            let equivalent = c.equivalent_plmns.get(&context::PlmnId::new("228", "03"));
            let expected = vec![context::PlmnId::new("262", "02")];
            assert_eq!(equivalent, Some(&expected), "#3522");
        }

        {
            let mut c = ctx_arc.write().unwrap_or_else(|e| e.into_inner());
            c.equivalent_plmns.clear();
            c.integrity_order = saved.0;
            c.ciphering_order = saved.1;
            c.served_guami = saved.2;
            c.served_tai = saved.3;
            c.plmn_support = saved.4;
            c.num_of_integrity_order = saved.5;
            c.num_of_ciphering_order = saved.6;
            c.num_of_served_guami = saved.7;
            c.num_of_served_tai = saved.8;
            c.num_of_plmn_support = saved.9;
            c.t3512_value = saved.10;
            c.t3502_value = saved.11;
            c.amf_name = saved.12;
        }
        remove_fixture(&path);
    }

    /// The lists `load_config` fills, saved and put back by the tests below.
    type SavedLists = (
        Vec<context::Guami>,
        Vec<context::ServedTai>,
        Vec<context::PlmnSupport>,
        Vec<u8>,
        Vec<u8>,
    );

    fn save_lists(c: &context::AmfContext) -> SavedLists {
        (
            c.served_guami.clone(),
            c.served_tai.clone(),
            c.plmn_support.clone(),
            c.integrity_order.clone(),
            c.ciphering_order.clone(),
        )
    }

    fn restore_lists(c: &mut context::AmfContext, saved: SavedLists) {
        c.num_of_served_guami = saved.0.len();
        c.served_guami = saved.0;
        c.num_of_served_tai = saved.1.len();
        c.served_tai = saved.1;
        c.num_of_plmn_support = saved.2.len();
        c.plmn_support = saved.2;
        c.num_of_integrity_order = saved.3.len();
        c.integrity_order = saved.3;
        c.num_of_ciphering_order = saved.4.len();
        c.ciphering_order = saved.4;
    }

    /// What a test compares of [`SavedLists`]: each list's entries, by PLMN and id.
    fn list_fingerprint(saved: &SavedLists) -> Vec<String> {
        let mut out: Vec<String> = saved
            .0
            .iter()
            .map(|g| {
                format!(
                    "guami {}/{} {}/{}/{}",
                    g.plmn_id.mcc(),
                    g.plmn_id.mnc(),
                    g.amf_id.region,
                    g.amf_id.set,
                    g.amf_id.pointer
                )
            })
            .collect();
        out.extend(saved.1.iter().map(|t| {
            format!(
                "tai {}/{} {:?}",
                t.list0.plmn_id.mcc(),
                t.list0.plmn_id.mnc(),
                t.list0.tac
            )
        }));
        out.extend(
            saved
                .2
                .iter()
                .map(|p| format!("plmn {}/{}", p.plmn_id.mcc(), p.plmn_id.mnc())),
        );
        out
    }

    /// The equivalent PLMNs of each served PLMN, and the lists that fail the load (#3522).
    #[test]
    fn the_equivalent_plmns_are_checked_at_the_load_3522() {
        let load = |of_first: &str, of_second: &str| {
            let entry = |plmn: &str, equivalent: &str| {
                format!(
                    "  - plmn_id: {plmn}\n    s_nssai: [ {{ sst: 1 }} ]\n    \
                     equivalent_plmns: [{equivalent}]\n"
                )
            };
            let first = entry("{ mcc: \"001\", mnc: \"01\" }", of_first);
            let second = entry("{ mcc: \"310\", mnc: \"410\" }", of_second);
            let yaml = format!("plmn_support:\n{first}{second}");
            let mut section: AmfSection = serde_yaml::from_str(&yaml).expect("yaml");
            AmfApp::resolve_lists(&mut section).map(|lists| lists.equivalent_plmns)
        };
        let plmn = |mcc: &str, mnc: &str| format!("{{ mcc: \"{mcc}\", mnc: \"{mnc}\" }}");
        let id = context::PlmnId::new;
        assert_eq!(load("", ""), Ok(HashMap::new()));
        let two = format!("{}, {}", plmn("310", "410"), plmn("262", "02"));
        let expected = HashMap::from([
            (id("001", "01"), vec![id("310", "410"), id("262", "02")]),
            (id("310", "410"), vec![id("001", "01")]),
        ]);
        assert_eq!(load(&two, &plmn("001", "01")), Ok(expected));

        let many = |n: u32| {
            let plmns = (100..100 + n).map(|mnc| plmn("310", &mnc.to_string()));
            plmns.collect::<Vec<_>>().join(", ")
        };
        assert_eq!(
            load(&many(15), "").map(|of| of[&id("001", "01")].len()),
            Ok(15)
        );
        let twice = format!("{0}, {0}", plmn("262", "02"));
        for (listed, why) in [
            (plmn("001", "01"), "is the PLMN of the entry or named twice"),
            (twice, "is the PLMN of the entry or named twice"),
            (many(16), "has 16 entries"),
            ("{ mcc: \"262\" }".to_string(), "needs an mcc and an mnc"),
            (plmn("26", "02"), "amf.plmn_support[0].equivalent_plmns[0]"),
            ("{ mcc: 262, mnc: \"02\" }".to_string(), "not a string"),
        ] {
            let refused = load(&listed, "").expect_err(&listed);
            assert!(refused.contains(why), "{listed}: {refused}");
        }
    }

    /// **#1070 re-review m2.** A `plmn_support` or `guami` list that resolves to nothing
    /// -- empty, or no entry with a usable PLMN ID -- is refused at load: the NG Setup
    /// Response's PLMN Support List and Served GUAMI List are both SIZE(1..)
    /// (TS 38.413 §9.2.6.2), so the AMF would fail every NG Setup.
    #[test]
    fn a_list_that_resolves_to_nothing_fails_the_configuration() {
        let ok_guami = "guami:\n  - plmn_id: { mcc: 001, mnc: 01 }\n";
        let ok_plmn =
            "plmn_support:\n  - plmn_id: { mcc: 001, mnc: 01 }\n    s_nssai: [ { sst: 1 } ]\n";
        let unresolvable_plmns = "plmn_support:\n  - plmn_id: { mcc: 001 }\n    \
             s_nssai: [ { sst: 1 } ]\n  - s_nssai: [ { sst: 1 } ]\n";
        for (yaml, want) in [
            (
                format!("{ok_guami}plmn_support: []\n"),
                "resolves to no PLMN",
            ),
            (
                format!("{ok_guami}{unresolvable_plmns}"),
                "resolves to no PLMN",
            ),
            (format!("guami: []\n{ok_plmn}"), "resolves to no GUAMI"),
            (
                format!("guami:\n  - amf_id: {{ region: 1 }}\n{ok_plmn}"),
                "resolves to no GUAMI",
            ),
        ] {
            let mut section: AmfSection = serde_yaml::from_str(&yaml).expect("yaml");
            let err = AmfApp::resolve_lists(&mut section)
                .err()
                .unwrap_or_else(|| panic!("must be refused: {yaml}"));
            assert!(err.contains(want), "{yaml}: {err}");
        }
        // Both present and resolvable: accepted. A list left out is `None`, not refused.
        let mut section: AmfSection =
            serde_yaml::from_str(&format!("{ok_guami}{ok_plmn}")).expect("yaml");
        let lists = AmfApp::resolve_lists(&mut section).expect("accepted");
        assert_eq!(lists.guami.map(|g| g.len()), Some(1));
        assert_eq!(lists.plmn_support.map(|p| p.len()), Some(1));
        assert!(lists.tai.is_none());
    }

    /// **#2115.** A malformed MCC or MNC in any GUAMI, TAI or PLMN support entry fails
    /// the configuration, naming the field. A YAML number is refused even when it lost
    /// nothing (`999`), because it cannot be told from one that did: `mcc: 1` used to
    /// configure MCC **100** (`PlmnId::new` reads digits from the left). The quoted form
    /// and serde_yaml's string reading of an unquoted `001` are accepted as written.
    #[test]
    fn a_numeric_or_malformed_plmn_fails_the_configuration_2115() {
        let guami = |plmn: &str| format!("guami:\n  - plmn_id: {plmn}\n");
        let tai = |plmn: &str| {
            format!("tai:\n  - plmn_id: {{ mcc: \"001\", mnc: \"01\" }}\n  - plmn_id: {plmn}\n")
        };
        let plmn_support = |plmn: &str| {
            format!("plmn_support:\n  - plmn_id: {plmn}\n    s_nssai: [ {{ sst: 1 }} ]\n")
        };
        for (yaml, want) in [
            (
                guami("{ mcc: 1, mnc: \"01\" }"),
                "amf.guami[0].plmn_id.mcc=1 reached the configuration as a number",
            ),
            (
                guami("{ mcc: 999, mnc: \"70\" }"),
                "amf.guami[0].plmn_id.mcc=999 reached the configuration as a number",
            ),
            (
                tai("{ mcc: \"999\", mnc: 70 }"),
                "amf.tai[1].plmn_id.mnc=70 reached the configuration as a number",
            ),
            (
                plmn_support("{ mcc: \"001\", mnc: 1 }"),
                "amf.plmn_support[0].plmn_id.mnc=1 reached the configuration as a number",
            ),
            (
                guami("{ mcc: \"1\", mnc: \"01\" }"),
                "amf.guami[0].plmn_id.mcc=\"1\": an MCC is 3 digits (TS 23.003 §2.2)",
            ),
            (
                tai("{ mcc: \"0011\", mnc: \"01\" }"),
                "amf.tai[1].plmn_id.mcc=\"0011\": an MCC is 3 digits",
            ),
            (
                plmn_support("{ mcc: \"001\", mnc: \"0700\" }"),
                "amf.plmn_support[0].plmn_id.mnc=\"0700\": an MNC is 2 or 3 digits",
            ),
            (
                plmn_support("{ mcc: \"001\", mnc: true }"),
                "amf.plmn_support[0].plmn_id.mnc is not a digit string",
            ),
        ] {
            let mut section: AmfSection = serde_yaml::from_str(&yaml).expect("yaml");
            let err = AmfApp::resolve_lists(&mut section)
                .err()
                .unwrap_or_else(|| panic!("must be refused: {yaml}"));
            assert!(err.contains(want), "{yaml}: {err}");
        }

        // Accepted as written, leading zeros and all.
        let mut section: AmfSection = serde_yaml::from_str(&format!(
            "{}{}{}",
            guami("{ mcc: \"001\", mnc: \"070\" }"),
            tai("{ mcc: 001, mnc: 01 }"),
            plmn_support("{ mcc: \"999\", mnc: \"70\" }"),
        ))
        .expect("yaml");
        let lists = AmfApp::resolve_lists(&mut section).expect("accepted");
        let guami = lists.guami.expect("guami");
        assert_eq!(
            (guami[0].plmn_id.mcc(), guami[0].plmn_id.mnc()),
            ("001".into(), "070".into())
        );
        let tai = lists.tai.expect("tai");
        assert_eq!(
            (tai[1].list0.plmn_id.mcc(), tai[1].list0.plmn_id.mnc()),
            ("001".into(), "01".into())
        );
        let plmns = lists.plmn_support.expect("plmn_support");
        assert_eq!(
            (plmns[0].plmn_id.mcc(), plmns[0].plmn_id.mnc()),
            ("999".into(), "70".into())
        );
    }

    /// **#2115.** `load_config` itself refuses a numeric MCC -- the step `AmfApp::init`
    /// propagates to start-up -- naming the file and the field, and applies nothing.
    #[tokio::test]
    async fn a_numeric_mcc_aborts_the_load_2115() {
        use std::io::Write;

        let yaml = r#"
amf:
  amf_name: amf-2115-refused
  guami:
    - plmn_id: { mcc: "999", mnc: "70" }
      amf_id: { region: 9, set: 9, pointer: 9 }
  plmn_support:
    - plmn_id: { mcc: 1, mnc: "01" }
      s_nssai:
        - sst: 1
"#;
        let path = unique_fixture_path("nextgcore-amfd-2115-numeric-mcc.yaml");
        std::fs::File::create(&path)
            .and_then(|mut f| f.write_all(yaml.as_bytes()))
            .expect("write the fixture config");
        let path_str = path.to_str().expect("utf-8 temp path").to_owned();

        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        context::amf_context_init(64, 1024, 4096);
        let ctx_arc = context::amf_self();
        let (saved, name_before) = {
            let c = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
            (save_lists(&c), c.amf_name.clone())
        };
        let before = list_fingerprint(&saved);

        let err = AmfApp::new()
            .load_config(&path_str)
            .await
            .expect_err("a numeric MCC must fail the load")
            .to_string();
        assert!(err.contains(&path_str), "the error names the file: {err}");
        assert!(
            err.contains("amf.plmn_support[0].plmn_id.mcc=1 reached the configuration as a number"),
            "the error names the field: {err}"
        );
        {
            let c = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
            let after = list_fingerprint(&save_lists(&c));
            assert_eq!(after, before, "a refused load leaves every list as it was");
            assert!(
                !after.iter().any(|entry| entry.contains("plmn 100/")),
                "MCC 100 is never configured: {after:?}"
            );
            assert_eq!(c.amf_name, name_before, "and the AMF name");
        }

        restore_lists(
            &mut ctx_arc.write().unwrap_or_else(|e| e.into_inner()),
            saved,
        );
        remove_fixture(&path);
    }

    /// **#1070 review m3.** A list the configuration names replaces the context's list.
    /// `load_config` used to append, so a second load of the same file doubled every
    /// GUAMI, TAI, PLMN and algorithm, and a load after anything else had written them
    /// merged the two.
    #[tokio::test]
    async fn loading_a_config_replaces_the_lists_it_names() {
        use std::io::Write;

        let yaml = r#"
amf:
  guami:
    - plmn_id: { mcc: "999", mnc: "70" }
      amf_id: { region: 2, set: 1, pointer: 0 }
  tai:
    - plmn_id: { mcc: "999", mnc: "70" }
      tac: 1070
  plmn_support:
    - plmn_id: { mcc: "999", mnc: "70" }
      s_nssai:
        - sst: 1
    - plmn_id: { mcc: 001, mnc: 01 }
      s_nssai:
        - sst: 2
  security:
    integrity_order: [ NIA2 ]
    ciphering_order: [ NEA0 ]
"#;
        let path = unique_fixture_path("nextgcore-amfd-1070-replace.yaml");
        std::fs::File::create(&path)
            .and_then(|mut f| f.write_all(yaml.as_bytes()))
            .expect("write the fixture config");
        let path_str = path.to_str().expect("utf-8 temp path").to_owned();

        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        context::amf_context_init(64, 1024, 4096);
        let ctx_arc = context::amf_self();
        let saved = save_lists(&ctx_arc.read().unwrap_or_else(|e| e.into_inner()));

        let mut app = AmfApp::new();
        for load in 1..=2 {
            app.load_config(&path_str)
                .await
                .expect("the fixture config must load");
            let c = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
            let plmns: Vec<(String, String)> = c
                .plmn_support
                .iter()
                .map(|p| (p.plmn_id.mcc(), p.plmn_id.mnc()))
                .collect();
            assert_eq!(
                plmns,
                [("999".into(), "70".into()), ("001".into(), "01".into())],
                "load {load}: plmn_support must be exactly the configured list"
            );
            assert_eq!(c.num_of_plmn_support, 2, "load {load}");
            assert_eq!(c.served_guami.len(), 1, "load {load}: served_guami");
            assert_eq!(c.num_of_served_guami, 1, "load {load}");
            assert_eq!(c.served_tai.len(), 1, "load {load}: served_tai");
            assert_eq!(c.num_of_served_tai, 1, "load {load}");
            assert_eq!(c.integrity_order, [2u8], "load {load}: integrity_order");
            assert_eq!(c.num_of_integrity_order, 1, "load {load}");
            assert_eq!(c.ciphering_order, [0u8], "load {load}: ciphering_order");
            assert_eq!(c.num_of_ciphering_order, 1, "load {load}");
        }

        restore_lists(
            &mut ctx_arc.write().unwrap_or_else(|e| e.into_inner()),
            saved,
        );
        remove_fixture(&path);
    }

    /// **#1070 review m2.** A PLMN with no usable S-NSSAI fails `load_config` itself, the
    /// step `AmfApp::init` propagates to start-up. The error names the file and the PLMN
    /// as MCC/MNC (m1). Nothing of the file is applied (#1070 re-review m1): its
    /// `amf_name`, GUAMI and TAI, which come before `plmn_support`, are not written either.
    #[tokio::test]
    async fn a_plmn_with_no_usable_s_nssai_aborts_the_load() {
        use std::io::Write;

        let yaml = r#"
amf:
  amf_name: amf-1070-refused
  guami:
    - plmn_id: { mcc: "999", mnc: "70" }
      amf_id: { region: 9, set: 9, pointer: 9 }
  tai:
    - plmn_id: { mcc: "999", mnc: "70" }
      tac: 10700
  plmn_support:
    - plmn_id: { mcc: 001, mnc: 01 }
      s_nssai:
        - sst: 1
    - plmn_id: { mcc: "999", mnc: "70" }
      s_nssai:
        - sst: 0
"#;
        let path = unique_fixture_path("nextgcore-amfd-1070-no-slice.yaml");
        std::fs::File::create(&path)
            .and_then(|mut f| f.write_all(yaml.as_bytes()))
            .expect("write the fixture config");
        let path_str = path.to_str().expect("utf-8 temp path").to_owned();

        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        context::amf_context_init(64, 1024, 4096);
        let ctx_arc = context::amf_self();
        let (saved, name_before) = {
            let c = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
            (save_lists(&c), c.amf_name.clone())
        };
        let before = list_fingerprint(&saved);

        let err = AmfApp::new()
            .load_config(&path_str)
            .await
            .expect_err("a PLMN with no usable S-NSSAI must fail the load")
            .to_string();
        assert!(err.contains(&path_str), "the error names the file: {err}");
        assert!(
            err.contains("PLMN 999/70 has no usable S-NSSAI"),
            "the error names the PLMN as MCC/MNC: {err}"
        );
        {
            let c = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                list_fingerprint(&save_lists(&c)),
                before,
                "a refused load leaves every list as it was"
            );
            assert_eq!(c.amf_name, name_before, "and the AMF name");
        }

        restore_lists(
            &mut ctx_arc.write().unwrap_or_else(|e| e.into_inner()),
            saved,
        );
        remove_fixture(&path);
    }

    #[test]
    fn test_amf_app_stop() {
        let app = AmfApp::new();
        assert!(app.running.load(Ordering::SeqCst));
        app.stop();
        assert!(!app.running.load(Ordering::SeqCst));
    }

    #[test]
    fn test_amf_app_running_flag() {
        let app = AmfApp::new();
        let flag = app.running_flag();
        assert!(flag.load(Ordering::SeqCst));
        app.stop();
        assert!(!flag.load(Ordering::SeqCst));
    }

    #[test]
    fn test_amf_app_metrics() {
        let app = AmfApp::new();
        app.metrics().inc(metrics::GlobalMetric::RmRegInitReq);
        assert_eq!(app.metrics().get(metrics::GlobalMetric::RmRegInitReq), 1);
    }

    /// The `amf.time` block deserializes from the shape the shipped configs
    /// actually use — `time: { t3512: { value: 540 } }`, nested under `value`,
    /// as written by `docker/rust/configs/5gc/amf.yaml`,
    /// `k8s/manifests/configmap.yaml` and the Helm configmap template.
    #[test]
    fn amf_time_block_parses_the_shipped_config_shape() {
        let yaml: AmfYaml = serde_yaml::from_str(
            "amf:\n  amf_name: nextgcore-amf0\n  time:\n    t3512:\n      value: 540\n",
        )
        .expect("shipped time block must deserialize");

        let time = yaml.amf.expect("amf section").time.expect("time block");
        assert_eq!(time.t3512.and_then(|t| t.value), Some(540));
    }

    /// A configured T3512 must reach the context field that
    /// `build_registration_accept` reads. Before this wiring the YAML key was
    /// parsed by nothing at all, so the emitted timer came only from the context
    /// default and matched the config by coincidence.
    #[test]
    fn configured_t3512_overrides_the_context_default() {
        let mut ctx = context::AmfContext::new();
        assert_eq!(ctx.t3512_value, 540, "context default, per amf.yaml");

        let timers = TimeYaml {
            t3502: None,
            t3512: Some(TimerValueYaml { value: Some(3240) }),
        };
        AmfApp::apply_timer_conf(&mut ctx, &timers);

        assert_eq!(ctx.t3512_value, 3240, "YAML must win over the default");
        assert_eq!(ctx.t3502_value, None, "absent key: the IE is not sent");
    }

    /// #3849: T3502 is a GPRS timer 2 (TS 24.008 §10.5.7.4); a value that it cannot have is
    /// not sent.
    #[test]
    fn t3502_is_a_gprs_timer_2_or_is_not_sent() {
        for (seconds, octet) in [
            (0, Some(0)),
            (62, Some(0x1F)),
            (300, Some(0x25)),
            (720, Some(0x42)),
            (11_160, Some(0x5F)),
            (63, None),
            (888, None),
            (11_520, None),
        ] {
            let mut ctx = context::AmfContext::new();
            let timers = TimeYaml {
                t3502: Some(TimerValueYaml {
                    value: Some(seconds),
                }),
                t3512: None,
            };
            AmfApp::apply_timer_conf(&mut ctx, &timers);
            assert_eq!(
                ctx.t3502_value.map(|timer| timer.value),
                octet,
                "{seconds} s"
            );
        }
    }

    /// An absent `time` block must not zero the timers: `unwrap_or_default()` at
    /// the call site yields an all-`None` `TimeYaml`, which has to be a no-op
    /// rather than an assignment of 0 (which would encode as "deactivated").
    #[test]
    fn absent_time_block_leaves_timer_defaults_intact() {
        let mut ctx = context::AmfContext::new();
        let before = (ctx.t3512_value, ctx.t3502_value);

        AmfApp::apply_timer_conf(&mut ctx, &TimeYaml::default());

        assert_eq!((ctx.t3512_value, ctx.t3502_value), before);
    }

    /// An explicit 0 is a real setting — TS 24.008 Table 10.5.163b has a
    /// "timer is deactivated" unit — so it is applied, not filtered out.
    #[test]
    fn explicit_zero_t3512_is_applied_not_ignored() {
        let mut ctx = context::AmfContext::new();
        let timers = TimeYaml {
            t3502: None,
            t3512: Some(TimerValueYaml { value: Some(0) }),
        };
        AmfApp::apply_timer_conf(&mut ctx, &timers);
        assert_eq!(ctx.t3512_value, 0, "0 means deactivated, not unset");
    }
}

#[cfg(test)]
mod oauth2_h8_tests {
    //! Wave-6 H8 (Phase B) strict-peer OAuth2 enforcement triplet: the real
    //! `namf_server::namf_request_handler` is mounted behind nextgcore-sbi's
    //! server-side OAuth2 verification (TS 33.501 §13.4.1). A missing or
    //! wrong-audience Bearer is rejected (401) before the handler runs; a valid
    //! NRF-audience token (aud=AMF, ES256-signed against the served JWKS) passes.
    use nextgcore_sbi::client::SbiClient;
    use nextgcore_sbi::message::SbiRequest;
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use nextgcore_sbi::types::NfType;
    use std::net::SocketAddr;
    use std::time::Duration;

    fn build_es256_token(
        sk: &p256::ecdsa::SigningKey,
        kid: &str,
        aud: &str,
        scope: &str,
    ) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use p256::ecdsa::{signature::Signer, Signature};
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
        let claims = serde_json::json!({
            "iss": "NRF", "sub": "amf-1", "aud": aud,
            "scope": scope, "exp": exp, "iat": 0
        })
        .to_string();
        let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(claims.as_bytes());
        let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{h}.{p}.{s}")
    }

    fn jwks_for(sk: &p256::ecdsa::SigningKey, kid: &str) -> serde_json::Value {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let point = sk.verifying_key().to_encoded_point(false);
        serde_json::json!({"keys":[{
            "kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":kid,
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }]})
    }

    async fn start_server(jwks: serde_json::Value) -> (SbiServer, u16) {
        crate::context::amf_context_init(64, 1024, 4096);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let mut cfg = SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port)));
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(jwks);
        cfg = cfg.with_expected_audience_nf_type(NfType::Amf);
        let server = SbiServer::on_listener(cfg, port_listener);
        server
            .start(crate::namf_server::namf_request_handler)
            .await
            .expect("server start");
        (server, port)
    }

    #[test]
    fn test_oauth2_require_knob_parses_and_defaults_off() {
        let dir = std::env::temp_dir();
        let off = dir.join(format!("amf-h8-off-{}.yaml", std::process::id()));
        std::fs::write(
            &off,
            "amf:\n  sbi:\n    client:\n      nrf:\n        - uri: http://x\n",
        )
        .unwrap();
        assert!(!crate::oauth2_required(off.to_str().unwrap()));
        let on = dir.join(format!("amf-h8-on-{}.yaml", std::process::id()));
        std::fs::write(&on, "amf:\n  sbi:\n    oauth2:\n      require: true\n").unwrap();
        assert!(crate::oauth2_required(on.to_str().unwrap()));
        let _ = std::fs::remove_file(off);
        let _ = std::fs::remove_file(on);
    }

    #[tokio::test]
    async fn test_oauth2_missing_token_rejected_401() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let (server, port) = start_server(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            client.get("/namf-comm/v1/subscriptions"),
        )
        .await
        .expect("bounded")
        .expect("response");
        assert_eq!(resp.status, 401, "unauthenticated request must be 401");
        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn test_oauth2_wrong_audience_rejected_403() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let (server, port) = start_server(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let token = build_es256_token(&sk, "nrf-es256", "UDM", "namf-comm");
        let req = SbiRequest::get("/namf-comm/v1/subscriptions")
            .with_header("Authorization", format!("Bearer {token}"));
        let resp = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
            .await
            .expect("bounded")
            .expect("response");
        assert_eq!(resp.status, 403, "wrong-audience token must be 403 (#1766)");
        // #1779 review m2: the gate's claim mismatch, not a handler's own 403.
        let problem: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap_or_default();
        assert_eq!(problem["cause"], "ACCESS_TOKEN_CLAIM_MISMATCH", "{problem}");
        assert_eq!(problem["invalidParams"][0]["param"], "aud", "{problem}");
        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn test_oauth2_valid_token_reaches_handler() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let (server, port) = start_server(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let token = build_es256_token(&sk, "nrf-es256", "AMF", "namf-comm");
        let req = SbiRequest::get("/namf-comm/v1/subscriptions/does-not-exist")
            .with_header("Authorization", format!("Bearer {token}"));
        let resp = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
            .await
            .expect("bounded")
            .expect("response");
        assert_ne!(resp.status, 401, "valid token must not be 401");
        assert_ne!(resp.status, 403, "valid token must not be 403");
        server.stop().await.expect("stop");
    }
}
