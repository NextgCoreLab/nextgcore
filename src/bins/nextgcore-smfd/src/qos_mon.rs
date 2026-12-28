//! `QOS_MON` event exposure through per QoS flow QoS monitoring (#1390).
//!
//! A consumer subscribing to `QOS_MON` (TS 29.508 §4.2.2.2) for a UE gets the
//! packet delays of the QoS flow of its PDU session's default QoS rule measured
//! between the PSA UPF and the UE (TS 23.501 §5.33.3.2):
//! - **N4.** One SRR per subscription and session (TS 29.244 §5.39.2: separate
//!   SRRs for separate requesters), with one QoS Monitoring per QoS flow Control
//!   Information (IE 242) for the default QFI: DL, UL and round-trip packet
//!   delay, Periodic, Measurement Period = the subscription's `repPeriod` (or
//!   [`DEFAULT_PERIOD_SECS`]). Only toward a UPF that advertised QFQM (§5.24.4.1).
//! - **N2.** The flow's QoS Monitoring Request (TS 38.413 §9.3.1.12, id 181)
//!   `both` in a PDU Session Resource Modify Request Transfer (TS 23.502 §4.3.3.2
//!   step 3b, with the N1 PDU SESSION MODIFICATION COMMAND restating the
//!   Session-AMBR, as every SMF-requested modification here does), and `stop`
//!   when the last subscription goes. While monitored, every Setup Request
//!   Transfer of the session (re-activation, handover) carries `both` again.
//! - **Reports.** A Session Report Request with SESR (§5.24.4.3) is mapped, by
//!   SRR ID, to its subscription and sent as an `Nsmf_EventExposure_Notify`
//!   QOS_MON with `ulDelays` / `dlDelays` / `rtDelays` (one element each,
//!   §4.2.3.2 item 12 NOTE 8), or `pdmf` for a measurement failure.
//!
//! No `QOS_MON` subscription, or one that did not negotiate the QoSMonitoring
//! feature (TS 29.508 Table 5.8-1): nothing is requested on N4 or N2.
//!
//! Lifecycle (#1390 review): an SRR is reserved before its Create is awaited, so
//! concurrent installs on a session take distinct SRR IDs; the task with an N4
//! request in flight for an SRR owns it and, when the request returns, settles it
//! against the subscription as stored then (Update SRR on a new `repPeriod`,
//! Remove SRR when the subscription is gone or no longer covers the session). A
//! PUT reconciles the SRRs it holds the same way.
//! The RAN leg is serialised per session: one task sends the QoS Monitoring
//! Requests, awaiting each N1N2MessageTransfer (with its 409 retries) and
//! re-deciding when it returns, and sends T3591's retransmissions too, so the
//! last request the AMF receives matches the session's SRRs.
//!
//! Not modelled, stated: the PCC-rule path (TS 29.512 QosMonitoringData, the
//! UPEAS `appIds` / `defQosSupp` matching), Event Triggered reporting with
//! thresholds (they come with that path), and direct UPF reporting (DRQOS).

use std::collections::HashMap;
use std::sync::Mutex;

use crate::event_exposure::{self, EventSubscription, QosMonResult};
use crate::n2_transfer::QosMonitoringRequest;
use nextgcore_pfcp::qos_monitoring::{
    QosMonitoringMeasurement, QosMonitoringPerQosFlowControlInformation, QosMonitoringReport,
    ReportingFrequency, RequestedQosMonitoring, TypedIe,
};

/// The Measurement Period when the subscription names no `repPeriod`.
pub const DEFAULT_PERIOD_SECS: u32 = 10;

/// How long the SMF waits after the user plane activates before the
/// SMF-requested modification that turns monitoring on, so the AMF has finished
/// the PDU Session Resource Setup it is in the middle of.
const AFTER_ACTIVATION: std::time::Duration = std::time::Duration::from_millis(500);

/// Where an SRR is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SrrState {
    /// Reserved: a task owns it and has an N4 request for it in flight (Create,
    /// Update or Remove). When that returns, the owner reconciles it with the
    /// subscription as it is then ([`settle`]); nobody else sends N4 for it.
    Pending,
    /// At the UPF with `sent`; no N4 request in flight.
    Installed,
    /// Its Remove SRR is in flight (#1390 review round 2). The entry keeps its
    /// SRR ID until the Remove returns, so no install can reuse the ID and have
    /// its Create overtaken by this Remove at the UPF. It serves nobody.
    Removing,
}

/// One SRR of a session: the requester it serves, a QOS_MON subscription (its
/// ID) or a PCF QoS monitoring decision (`pcc:<qmId>`, #2208).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Srr {
    sub: String,
    id: u8,
    /// The QoS Monitoring per QoS flow Control Information last sent to the UPF.
    sent: Controls,
    state: SrrState,
    /// The subscription changed (PUT, DELETE) while the SRR was [`Pending`]:
    /// its owner looks again before settling it.
    ///
    /// [`Pending`]: SrrState::Pending
    recheck: bool,
}

/// The IE 242s of one SRR.
type Controls = Vec<QosMonitoringPerQosFlowControlInformation>;

/// The monitoring of one session: its SRRs, one per subscription.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SessionMon {
    srrs: Vec<Srr>,
    /// #2208: the PSA advertised GPQM and the method is `gtpu_path`: the SRRs ask
    /// for GTPUPM, and the UL PDR gets Transport Delay Reporting.
    gtpupm: bool,
    /// The SMF-side SEID of the session's N4 session at the PSA.
    smf_seid: Option<u64>,
    /// #2208: the preceding UL GTP-U peer the PSA's UL PDR holds in its Transport
    /// Delay Reporting (IE 271), `None` when it holds none.
    tdr_peer: Option<std::net::IpAddr>,
    /// #2208: the same for the session's I-UPF's UL PDR.
    tdr_iupf_peer: Option<std::net::IpAddr>,
    /// A task owns the IE 271 leg ([`sync_transport_delay`]).
    tdr_busy: bool,
    /// The access peer or the SRRs changed while [`Self::tdr_busy`]: its owner
    /// looks again.
    tdr_dirty: bool,
    /// The NG-RAN was last asked to measure (`both`), not to stop.
    ran_on: bool,
    /// An N2 QoS Monitoring Request was held back by another 5GSM procedure:
    /// sent when the session is idle again ([`on_gsm_idle`]).
    n2_deferred: bool,
    /// A task owns the session's RAN leg ([`drive_ran`]): it alone sends the
    /// QoS Monitoring Requests, one awaited N1N2MessageTransfer at a time, so
    /// they reach the AMF in the order they were decided (#1390 review round 3).
    n2_busy: bool,
    /// `both` must be sent even if the NG-RAN was last asked for it: a new gNB
    /// (Xn path switch), or a request held back.
    n2_force: bool,
    /// T3591 expired at this attempt (#1390 review round 4): [`drive_ran`]
    /// resends the armed request, unless a newer one goes out first.
    n2_retransmit: Option<u32>,
}

impl SessionMon {
    fn installed(&self) -> bool {
        self.srrs.iter().any(|e| e.state == SrrState::Installed)
    }

    /// Whether an SRR is installed or being installed: the NG-RAN must not be
    /// told to stop.
    fn live(&self) -> bool {
        self.srrs.iter().any(|e| e.state != SrrState::Removing)
    }

    /// Whether `sub` holds an SRR that is not being removed.
    fn serves(&self, sub: &str) -> bool {
        self.srrs
            .iter()
            .any(|e| e.sub == sub && e.state != SrrState::Removing)
    }

    fn position(&self, sub: &str, id: u8) -> Option<usize> {
        self.srrs.iter().position(|e| e.sub == sub && e.id == id)
    }
}

/// Monitored sessions, by SM context reference. Its lock is the mutex itself;
/// tests that touch it hold `TEST_LOCK`, declared beside it.
static SESSIONS: Mutex<Option<HashMap<String, SessionMon>>> = Mutex::new(None);

/// Serialises tests that touch [`SESSIONS`] (one lock per process-global).
#[cfg(test)]
pub(crate) static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn with<T>(f: impl FnOnce(&mut HashMap<String, SessionMon>) -> T) -> T {
    let mut g = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

/// #2270 follow-up: told whenever a task lets go of a session's IE 271 leg
/// ([`SessionMon::tdr_busy`]), for [`transport_delay_in_place`].
static TDR_IDLE: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// #2270 follow-up (R47 on #2285): a task's claim on session `r`'s IE 271 leg
/// ([`SessionMon::tdr_busy`]).
///
/// The owner lets go in the same locked step in which it decides it is done,
/// then [`Self::disarm`]s the claim. A task arriving in between finds the leg
/// free and sends itself. (Clearing the flag later, at the drop, lost it: that
/// task saw the leg owned, flagged `tdr_dirty` and returned, and the owner was
/// already leaving, R47's MAJOR at 46869e39.)
///
/// A claim dropped still armed (the owner panicked, or the session went) lets
/// go then: it clears the flag, tidies the entry and tells [`TDR_IDLE`], so a
/// panic cannot park the session's later installs in
/// [`transport_delay_in_place`].
#[must_use = "the leg is let go when this drops"]
pub(crate) struct TdrClaim {
    r: String,
    armed: bool,
}

impl TdrClaim {
    /// Claim `r`'s leg, or (`None`) flag its owner to look again.
    pub(crate) fn try_claim(r: &str) -> Option<Self> {
        let claimed = with(|m| {
            let Some(s) = m.get_mut(r) else {
                return false;
            };
            if s.tdr_busy {
                s.tdr_dirty = true;
                return false;
            }
            s.tdr_busy = true;
            true
        });
        claimed.then(|| Self {
            r: r.to_string(),
            armed: true,
        })
    }

    /// The owner let go under the lock already: tell [`TDR_IDLE`], and leave
    /// the flag alone at the drop (another task may own the leg by then).
    fn disarm(&mut self) {
        self.armed = false;
        TDR_IDLE.notify_waiters();
    }
}

impl Drop for TdrClaim {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        with(|m| {
            if let Some(s) = m.get_mut(&self.r) {
                s.tdr_busy = false;
            }
            tidy(m, &self.r);
        });
        TDR_IDLE.notify_waiters();
    }
}

/// #2270 follow-up: test-only, run right after an IE 271 owner has decided it
/// is done (and, with the fix, let go), before it returns, for the test of that
/// window.
#[cfg(test)]
#[allow(clippy::type_complexity)]
static TDR_EXIT_HOOK_FOR_TEST: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);

#[cfg(test)]
pub(crate) fn on_tdr_exit_for_test(hook: impl FnOnce() + Send + 'static) {
    *TDR_EXIT_HOOK_FOR_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
}

fn tdr_exit_hook() {
    #[cfg(test)]
    if let Some(hook) = TDR_EXIT_HOOK_FOR_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        hook();
    }
}

/// #2270 follow-up: test-only, a session entry that [`tidy`] keeps (its RAN leg
/// on), with nothing for IE 271 to send.
#[cfg(test)]
pub(crate) fn seed_session_for_test(r: &str) {
    with(|m| m.entry(r.to_string()).or_default().ran_on = true);
}

/// #2270 follow-up: test-only, claim session `r`'s IE 271 leg as another task's
/// [`sync_transport_delay`] would.
#[cfg(test)]
pub(crate) fn try_claim_for_test(r: &str) -> Option<TdrClaim> {
    TdrClaim::try_claim(r)
}

/// #2270 follow-up: test-only, holds session `r`'s IE 271 leg as another task's
/// [`sync_transport_delay`] would while its Update PDR is in flight. Let go when
/// dropped.
#[cfg(test)]
#[must_use = "the leg is held until this drops"]
pub(crate) struct TransportDelayLegHeld(#[allow(dead_code)] TdrClaim);
// (Dropped armed: it lets go then, as a panicking owner's claim does.)

#[cfg(test)]
impl TransportDelayLegHeld {
    pub(crate) fn hold(r: &str) -> Self {
        with(|m| {
            m.entry(r.to_string()).or_default();
        });
        Self(TdrClaim::try_claim(r).expect("the leg is free"))
    }
}

/// #2270 follow-up: whether a task owns session `r`'s IE 271 leg.
/// A QoS Monitoring Request of the session is held back.
#[cfg(test)]
pub(crate) fn hold_back_for_test(r: &str) {
    with(|m| m.entry(r.to_string()).or_default().n2_deferred = true);
}

#[cfg(test)]
pub(crate) fn is_held_back_for_test(r: &str) -> bool {
    with(|m| m.get(r).is_some_and(|s| s.n2_deferred))
}

#[cfg(test)]
pub(crate) fn leg_owned_for_test(r: &str) -> bool {
    with(|m| m.get(r).is_some_and(|s| s.tdr_busy))
}

/// Drop a session's entry once it holds nothing.
fn tidy(m: &mut HashMap<String, SessionMon>, r: &str) {
    if m.get(r).is_some_and(|s| {
        s.srrs.is_empty()
            && !s.ran_on
            && !s.n2_deferred
            && !s.n2_busy
            && s.n2_retransmit.is_none()
            && s.tdr_peer.is_none()
            && s.tdr_iupf_peer.is_none()
            && !s.tdr_busy
    }) {
        m.remove(r);
    }
}

/// Whether the session's default flow is monitored: its Setup Request Transfers
/// then carry the QoS Monitoring Request.
pub fn active_on(sm_context_ref: &str) -> bool {
    with(|m| m.get(sm_context_ref).is_some_and(SessionMon::installed))
}

/// The session is released: its SRRs went with the N4 session.
pub fn forget(sm_context_ref: &str) {
    with(|m| m.remove(sm_context_ref));
}

/// The [`drive_ran`] tasks running, for tests: one must not outlive its test,
/// whose locks guard the 5GSM timers it arms (#723).
#[cfg(test)]
static DRIVES_FOR_TEST: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One [`drive_ran`] task counted in [`DRIVES_FOR_TEST`], for as long as its
/// future lives. Counted down when the future is dropped, however it ends
/// (#2501): a task cancelled with the runtime of a test that panicked kept the
/// count up, and every later test failed in [`quiesce_for_test`].
#[cfg(test)]
struct DriveCounted;

#[cfg(test)]
impl DriveCounted {
    fn new() -> Self {
        DRIVES_FOR_TEST.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self
    }
}

#[cfg(test)]
impl Drop for DriveCounted {
    fn drop(&mut self) {
        DRIVES_FOR_TEST.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Spawn `drive`, a [`drive_ran`] task. Under test it is counted (for
/// `quiesce_for_test`) until it ends or is dropped.
fn spawn_drive(drive: impl std::future::Future<Output = ()> + Send + 'static) {
    #[cfg(test)]
    let counted = DriveCounted::new();
    tokio::spawn(async move {
        #[cfg(test)]
        let _counted = counted;
        drive.await;
    });
}

/// The number of [`drive_ran`] tasks counted now, for tests.
#[cfg(test)]
pub(crate) fn drives_for_test() -> usize {
    DRIVES_FOR_TEST.load(std::sync::atomic::Ordering::SeqCst)
}

/// [`spawn_drive`], for tests.
#[cfg(test)]
pub(crate) fn spawn_drive_for_test(drive: impl std::future::Future<Output = ()> + Send + 'static) {
    spawn_drive(drive);
}

/// Wait until no [`drive_ran`] task runs, for tests to call before they
/// release their locks. Panics after 15 s: a drive that hangs is a failure, not
/// something to wait out (#1390 review round 4).
#[cfg(test)]
pub(crate) async fn quiesce_for_test() {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while DRIVES_FOR_TEST.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "a qos_mon RAN-leg task still runs after 15 s"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Whether no task is sending the session's QoS Monitoring Requests, for tests.
#[cfg(test)]
pub(crate) fn ran_idle_for_test(sm_context_ref: &str) -> bool {
    with(|m| m.get(sm_context_ref).is_none_or(|s| !s.n2_busy))
}

#[cfg(test)]
pub(crate) fn clear_for_test() {
    with(|m| m.clear());
}

/// An SRR operation, for the `N4Hold` test seam (#1997).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SrrOp {
    /// The Create SRR of [`install`], once its SRR ID is reserved.
    Create,
    /// The Remove SRR of [`settle`], once the entry is [`SrrState::Removing`].
    Remove,
}

/// Armed [`N4Hold`]s, each taken by the first SRR operation of its kind (#1997).
/// A process-global of this module: guarded, like [`SESSIONS`], by [`TEST_LOCK`].
#[cfg(test)]
#[allow(clippy::type_complexity)]
static N4_HOLDS_FOR_TEST: Mutex<
    Vec<(
        SrrOp,
        std::sync::Arc<tokio::sync::Notify>,
        std::sync::Arc<tokio::sync::Notify>,
    )>,
> = Mutex::new(Vec::new());

/// A test seam (#1997): the next SRR operation of a kind signals `reached` with
/// its state already taken under the lock (the SRR ID reserved, or the entry
/// Removing) and waits for [`Self::release`] before it sends its N4 request. A
/// test then orders a DELETE against a new subscription deterministically,
/// where a `join!` left the order to the scheduler: under load the new
/// subscription's install yielded before its reservation, X's Remove returned
/// first, and its ID was then legitimately free (TS 29.244 Table 7.5.4.19-1).
/// Dropping it, a failed assertion included, disarms it and releases a waiter.
#[cfg(test)]
pub(crate) struct N4Hold {
    op: SrrOp,
    reached: std::sync::Arc<tokio::sync::Notify>,
    proceed: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(test)]
impl N4Hold {
    pub(crate) fn arm(op: SrrOp) -> Self {
        let hold = Self {
            op,
            reached: std::sync::Arc::new(tokio::sync::Notify::new()),
            proceed: std::sync::Arc::new(tokio::sync::Notify::new()),
        };
        N4_HOLDS_FOR_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((op, hold.reached.clone(), hold.proceed.clone()));
        hold
    }

    /// Wait (at most 15 s, then panic) until the held operation has reached the
    /// hold.
    pub(crate) async fn reached(&self) {
        tokio::time::timeout(std::time::Duration::from_secs(15), self.reached.notified())
            .await
            .unwrap_or_else(|_| panic!("no {:?} SRR reached its hold in 15 s", self.op));
    }

    /// Let the held operation send its N4 request.
    pub(crate) fn release(&self) {
        self.proceed.notify_one();
    }
}

#[cfg(test)]
impl Drop for N4Hold {
    fn drop(&mut self) {
        N4_HOLDS_FOR_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(_, r, _)| !std::sync::Arc::ptr_eq(r, &self.reached));
        self.release();
    }
}

/// Stop at an armed `N4Hold` for `op`, if any.
#[cfg(test)]
async fn n4_hold(op: SrrOp) {
    let hold = {
        let mut holds = N4_HOLDS_FOR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        holds
            .iter()
            .position(|(o, _, _)| *o == op)
            .map(|i| holds.remove(i))
    };
    if let Some((_, reached, proceed)) = hold {
        reached.notify_one();
        proceed.notified().await;
    }
}

/// No holds outside tests.
#[cfg(not(test))]
async fn n4_hold(_op: SrrOp) {}

/// The SRR IDs installed on a session (sorted), for tests and logs.
pub fn srr_ids(sm_context_ref: &str) -> Vec<u8> {
    let mut v: Vec<u8> = with(|m| {
        m.get(sm_context_ref)
            .map(|s| {
                s.srrs
                    .iter()
                    .filter(|e| e.state == SrrState::Installed)
                    .map(|e| e.id)
                    .collect()
            })
            .unwrap_or_default()
    });
    v.sort_unstable();
    v
}

/// The subscription an SRR of a session reports for.
fn subscription_of(sm_context_ref: &str, srr_id: u8) -> Option<String> {
    with(|m| {
        m.get(sm_context_ref)?
            .srrs
            .iter()
            .find(|e| e.id == srr_id && e.state != SrrState::Removing)
            .map(|e| e.sub.clone())
    })
}

/// The IE 242 of a subscription's SRR for the session's default `qfi`.
pub fn control_for(qfi: u8, period_secs: u32) -> QosMonitoringPerQosFlowControlInformation {
    QosMonitoringPerQosFlowControlInformation {
        qfis: vec![qfi],
        requested_qos_monitoring: RequestedQosMonitoring {
            dlpd: true,
            ulpd: true,
            rppd: true,
            ..Default::default()
        },
        reporting_frequency: ReportingFrequency {
            evett: false,
            perio: true,
        },
        packet_delay_thresholds: None,
        minimum_wait_time: None,
        measurement_period: Some(period_secs),
        extra: Vec::new(),
    }
}

/// Whether `sub` asks for QoS monitoring this SMF can report: QOS_MON, with
/// the QoSMonitoring feature negotiated (TS 29.508 §4.2.3.2 item 12: the delays
/// are reported "if the QoSMonitoring feature is supported").
fn monitors(sub: &EventSubscription) -> bool {
    sub.events
        .iter()
        .any(|e| e == event_exposure::event::QOS_MON)
        && sub.supports(event_exposure::feature::QOS_MONITORING)
}

/// Whether `sub` monitors the session `r` (its SUPI / PDU session filters).
fn covers(sub: &EventSubscription, r: &str) -> bool {
    monitors(sub)
        && crate::lookup_policy_binding(r)
            .is_some_and(|b| sub.matches(event_exposure::event::QOS_MON, &(&b).into()))
}

/// The Measurement Period `sub` asks for.
fn period_of(sub: &EventSubscription) -> u32 {
    event_exposure::periodic_rep_period(sub).unwrap_or(DEFAULT_PERIOD_SECS)
}

/// What the SRR serving `sub_id` on `r` should be now: its IE 242s, or `None`
/// when it should not exist (the subscription is gone, no longer asks for QoS
/// monitoring, or no longer covers the session; the PCF's decision is removed or
/// no PCC rule references it, #2208).
fn desired(sub_id: &str, r: &str) -> Option<Controls> {
    let qfi = crate::lookup_policy_binding(r)?.qfi;
    let gtpupm = with(|m| m.get(r).is_some_and(|s| s.gtpupm));
    if let Some(qm_id) = sub_id.strip_prefix(crate::pcc_qos_mon::REQUESTER_PREFIX) {
        return crate::pcc_qos_mon::policy(r, qm_id).map(|p| vec![p.control(qfi, gtpupm)]);
    }
    event_exposure::find(sub_id)
        .filter(|sub| covers(sub, r))
        .map(|sub| {
            let mut c = control_for(qfi, period_of(&sub));
            c.requested_qos_monitoring.gtpupm = gtpupm;
            vec![c]
        })
}

/// A short description of `c` for logs.
fn describe(c: &Controls) -> String {
    c.iter()
        .map(|c| {
            let q = &c.requested_qos_monitoring;
            let f = &c.reporting_frequency;
            format!(
                "QFI {:?} DL={} UL={} RP={} GTPUPM={} event={} periodic={} period={:?}",
                c.qfis, q.dlpd, q.ulpd, q.rppd, q.gtpupm, f.evett, f.perio, c.measurement_period
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The sessions (SM context references, sorted) a QOS_MON subscription covers.
fn sessions_for(sub: &EventSubscription) -> Vec<String> {
    let mut v: Vec<String> = crate::context::smf_self()
        .read()
        .ok()
        .and_then(|ctx| {
            ctx.policy_bindings.read().ok().map(|b| {
                b.iter()
                    .filter(|(_, pb)| sub.matches(event_exposure::event::QOS_MON, &(*pb).into()))
                    .map(|(r, _)| r.clone())
                    .collect()
            })
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// A new QOS_MON subscription: monitoring on every session it covers that has
/// its user plane.
pub async fn subscribed(sub: &EventSubscription) {
    if !sub
        .events
        .iter()
        .any(|e| e == event_exposure::event::QOS_MON)
    {
        return;
    }
    if !monitors(sub) {
        log::info!(
            "QOS_MON subscription {} did not negotiate the QoSMonitoring feature (TS 29.508 \
             §4.2.3.2 item 12, Table 5.8-1): stored, but nothing can be reported to it",
            sub.id
        );
        return;
    }
    for r in sessions_for(sub) {
        install(&r, &sub.id).await;
        want_ran(&r, false);
    }
}

/// A QOS_MON subscription was replaced (PUT, #1390 review M2): the SRRs it holds
/// are reconciled with the new document (removed where it no longer covers the
/// session or asks for QOS_MON, updated where the period changed), and the
/// sessions it newly covers are installed.
pub async fn replaced(sub: &EventSubscription) {
    reconcile(&sub.id).await;
    subscribed(sub).await;
}

/// A QOS_MON subscription is gone (DELETE): its SRRs are removed, and the
/// NG-RAN is told to stop where no other remains.
pub async fn unsubscribed(sub_id: &str) {
    reconcile(sub_id).await;
}

/// Bring every SRR serving `sub_id` in line with the subscription as stored now.
/// An SRR another task owns ([`SrrState::Pending`]) is flagged for its owner to
/// look again; the rest are taken over and settled here.
async fn reconcile(sub_id: &str) {
    let mine: Vec<(String, u8, Controls)> = with(|m| {
        let mut out = Vec::new();
        for (r, s) in m.iter_mut() {
            for e in s.srrs.iter_mut().filter(|e| e.sub == sub_id) {
                match e.state {
                    SrrState::Pending => e.recheck = true,
                    SrrState::Installed => {
                        e.state = SrrState::Pending;
                        out.push((r.clone(), e.id, e.sent.clone()));
                    }
                    SrrState::Removing => {}
                }
            }
        }
        out
    });
    for (r, id, sent) in mine {
        settle(&r, sub_id, id, sent).await;
        sync_transport_delay(&r).await;
    }
}

/// The PCF's QoS monitoring policy of session `r` changed (#2208): the SRRs of
/// the PCF's decisions are brought in line with it (installed where a PCC rule
/// now references a decision, updated or removed where the decision changed or
/// is no longer referenced), and the NG-RAN told.
pub async fn on_policy_changed(r: &str) {
    let prefix = crate::pcc_qos_mon::REQUESTER_PREFIX;
    let mine: Vec<(String, u8, Controls)> = with(|m| {
        let mut out = Vec::new();
        if let Some(s) = m.get_mut(r) {
            for e in s.srrs.iter_mut().filter(|e| e.sub.starts_with(prefix)) {
                match e.state {
                    SrrState::Pending => e.recheck = true,
                    SrrState::Installed => {
                        e.state = SrrState::Pending;
                        out.push((e.sub.clone(), e.id, e.sent.clone()));
                    }
                    SrrState::Removing => {}
                }
            }
        }
        out
    });
    for (key, id, sent) in mine {
        settle(r, &key, id, sent).await;
    }
    let mut any = false;
    for key in crate::pcc_qos_mon::requesters(r) {
        any |= install(r, &key).await;
    }
    sync_transport_delay(r).await;
    want_ran(r, any);
}

/// The session's user plane is active (a PDU Session Resource Setup Response):
/// QOS_MON subscriptions covering it that it is not monitored for yet are
/// installed, and the NG-RAN told.
pub fn on_user_plane_active(sm_context_ref: &str) {
    let Some(b) = crate::lookup_policy_binding(sm_context_ref) else {
        return;
    };
    // #2208: the PCF's QoS monitoring decisions the session's PCC rules
    // reference, beside the QOS_MON subscriptions covering it.
    let keys: Vec<String> = event_exposure::matching(event_exposure::event::QOS_MON, &(&b).into())
        .into_iter()
        .filter(monitors)
        .map(|s| s.id)
        .chain(crate::pcc_qos_mon::requesters(sm_context_ref))
        .collect();
    if keys.is_empty() {
        return;
    }
    let r = sm_context_ref.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(AFTER_ACTIVATION).await;
        let mut any = false;
        for key in &keys {
            any |= install(&r, key).await;
        }
        sync_transport_delay(&r).await;
        want_ran(&r, any);
    });
}

/// An Xn handover moved the session to another gNB (PATH_SWITCH_REQ, #1390
/// review m6). The Path Switch Request Acknowledge Transfer carries no QoS flow
/// parameters, and the target learns the source's QoS Monitoring Request only if
/// its XnAP carried it, so a monitored session asks the new gNB again (after
/// [`AFTER_ACTIVATION`], so the AMF has finished the path switch).
pub fn on_path_switch(sm_context_ref: &str) {
    if !active_on(sm_context_ref) {
        return;
    }
    let r = sm_context_ref.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(AFTER_ACTIVATION).await;
        want_ran(&r, true);
    });
}

/// The QoS Monitoring Request the session's NG-RAN needs now, from its SRRs
/// under the lock: `both` while one is installed (unless the NG-RAN was last
/// asked for it, and nothing forces a resend), `stop` once none is installed or
/// being installed and the NG-RAN was measuring, else nothing. An SRR still
/// being installed asks again when it settles.
fn ran_wanted(s: &mut SessionMon) -> Option<QosMonitoringRequest> {
    if s.installed() {
        let force = std::mem::take(&mut s.n2_force);
        (force || !s.ran_on).then_some(QosMonitoringRequest::Both)
    } else {
        s.n2_force = false;
        (s.ran_on && !s.live()).then_some(QosMonitoringRequest::Stop)
    }
}

/// The session's SRRs changed (or its gNB did, `force`): bring the NG-RAN in
/// line (#1390 review round 3). One task per session sends, awaiting each
/// N1N2MessageTransfer and looking again when it returns, so a `stop` decided
/// before a `both` cannot reach the AMF after it, and the last request sent
/// always matches [`active_on`].
fn want_ran(r: &str, force: bool) {
    claim_ran(r, |s| s.n2_force |= force);
}

/// T3591 expired for the session's QoS Monitoring Request at `attempt` (#1390
/// review round 4): its owner resends it, after the transfer it may have in
/// flight, so a retransmission of an older request cannot reach the AMF after a
/// newer one.
pub fn retransmit_due(r: &str, attempt: u32) {
    claim_ran(r, |s| s.n2_retransmit = Some(attempt));
}

/// T3591 expired at `attempt` and a resend of `both` is wanted (as after a path
/// switch), both before the owner's next pass, for tests (#1390 follow-up).
#[cfg(test)]
pub(crate) fn retransmit_due_with_a_new_request_for_test(r: &str, attempt: u32) {
    claim_ran(r, |s| {
        s.n2_retransmit = Some(attempt);
        s.n2_force = true;
    });
}

/// Note what the session's RAN leg needs (`note`) and start its owner,
/// [`drive_ran`], unless one runs: it sees the note on its next pass.
fn claim_ran(r: &str, note: impl FnOnce(&mut SessionMon)) {
    let start = with(|m| {
        let s = m.entry(r.to_string()).or_default();
        note(s);
        let start = !s.n2_busy;
        s.n2_busy = true;
        start
    });
    if start {
        let r = r.to_string();
        spawn_drive(async move { drive_ran(&r).await });
    }
}

/// One step of [`drive_ran`].
enum RanStep {
    /// Decide and send this request.
    Send(QosMonitoringRequest),
    /// Resend T3591's armed request at this attempt.
    Resend(u32),
}

/// The task owning a session's RAN leg (see [`want_ran`]).
async fn drive_ran(r: &str) {
    loop {
        // A retransmission due when a new request is decided is held aside
        // while the request goes out: a Sent request supersedes it (it re-arms
        // T3591), a NotSent one does not, and it is resent then.
        let mut due = None;
        let step = with(|m| {
            let s = m.get_mut(r)?;
            if let Some(want) = ran_wanted(s) {
                due = s.n2_retransmit.take();
                return Some(RanStep::Send(want));
            }
            if let Some(attempt) = s.n2_retransmit.take() {
                return Some(RanStep::Resend(attempt));
            }
            s.n2_busy = false;
            tidy(m, r);
            None
        });
        let want = match step {
            None => return,
            Some(RanStep::Resend(attempt)) => {
                crate::retransmit_qos_monitoring(r, attempt).await;
                continue;
            }
            Some(RanStep::Send(want)) => want,
        };
        let outcome = crate::signal_qos_monitoring(r, want).await;
        let next = with(|m| {
            let Some(s) = m.get_mut(r) else {
                return After::Stop;
            };
            match outcome {
                crate::QosMonitoringSignal::Sent => {
                    s.ran_on = want == QosMonitoringRequest::Both;
                    s.n2_deferred = false;
                    After::Next
                }
                // #1390 follow-up: nothing was armed, so T3591 still runs on the
                // request before and its retransmission is due: the one held
                // aside, or a later attempt that fell due during the Send.
                crate::QosMonitoringSignal::NotSent => match s.n2_retransmit.take().or(due) {
                    Some(attempt) => After::Resend(attempt),
                    None => {
                        s.n2_busy = false;
                        tidy(m, r);
                        After::Stop
                    }
                },
                // m5: sent from `on_gsm_idle` once the procedure ends. A
                // retransmission due is dropped: another procedure replaced
                // T3591.
                crate::QosMonitoringSignal::Deferred => {
                    s.n2_deferred = true;
                    s.n2_retransmit = None;
                    s.n2_busy = false;
                    tidy(m, r);
                    After::Stop
                }
            }
        });
        match next {
            After::Next => {}
            After::Resend(attempt) => {
                // Then one more pass: what is wanted may have changed, and a
                // request NotSent again ends it.
                crate::retransmit_qos_monitoring(r, attempt).await;
            }
            After::Stop => {
                // Review round 4 m3: the procedure that held the request back
                // may have ended before `n2_deferred` was set, its `on_gsm_idle`
                // finding nothing to send. Looked at again now it is set: either
                // that call or this one sends it.
                if outcome == crate::QosMonitoringSignal::Deferred
                    && !crate::qos_monitoring_held_back(r)
                {
                    on_gsm_idle(r);
                }
                return;
            }
        }
    }
}

/// What [`drive_ran`] does after a request's outcome.
enum After {
    /// Look again.
    Next,
    /// Resend T3591's armed request at this attempt, then look again.
    Resend(u32),
    /// The owner is released.
    Stop,
}

/// The session's 5GSM procedure ended (its T3591 / T3592 stopped or was
/// exhausted, #1390 review m5): an N2 QoS Monitoring Request it held back is
/// sent now, for what the session needs then: `both` while an SRR is installed,
/// `stop` if the NG-RAN was measuring and none is.
pub fn on_gsm_idle(sm_context_ref: &str) {
    let deferred = with(|m| {
        m.get_mut(sm_context_ref)
            .is_some_and(|s| std::mem::take(&mut s.n2_deferred))
    });
    if deferred {
        log::info!(
            "ref={sm_context_ref}: the 5GSM procedure ended; sending the QoS Monitoring \
             Request it held back"
        );
        want_ran(sm_context_ref, true);
    }
}

/// Install the SRR of requester `key` (a QOS_MON subscription's ID, or
/// `pcc:<qmId>`) on the session, unless it has one already. Returns whether it
/// was newly installed.
async fn install(sm_context_ref: &str, key: &str) -> bool {
    if with(|m| m.get(sm_context_ref).is_some_and(|s| s.serves(key))) {
        return false;
    }
    if crate::lookup_policy_binding(sm_context_ref).is_none() {
        return false;
    }
    let Some(upf_seid) = crate::lookup_upf_seid(sm_context_ref) else {
        log::info!("ref={sm_context_ref}: no N4 session yet; QoS monitoring waits for it");
        return false;
    };
    let smf_seid = crate::smf_n4_seid_for(sm_context_ref);
    let Some(client) = crate::pfcp_path::client_for_session(smf_seid) else {
        return false;
    };
    let features = client.association().await.up_function_features;
    if !features.is_some_and(|f| f.qfqm) {
        log::warn!(
            "ref={sm_context_ref}: QoS monitoring for {key} but {} did not advertise QFQM \
             (TS 29.244 §5.24.4.1): no QoS monitoring requested",
            client.peer()
        );
        return false;
    }
    // #2208: GTP-U path measurement (TS 23.501 §5.33.3.3) when the operator
    // configured it and the PSA can do it (GPQM, TS 29.244 §5.24.5); otherwise the
    // per QoS flow method, which a QFQM PSA always can.
    let gtpupm = crate::pcc_qos_mon::method() == crate::pcc_qos_mon::Method::GtpuPath
        && features.is_some_and(|f| f.gpqm);
    if crate::pcc_qos_mon::method() == crate::pcc_qos_mon::Method::GtpuPath && !gtpupm {
        log::warn!(
            "ref={sm_context_ref}: smf.qos_monitoring.method is gtpu_path but {} did not \
             advertise GPQM (TS 29.244 §5.24.5): per QoS flow measurement requested instead",
            client.peer()
        );
    }
    let smf_seid = crate::smf_n4_seid_for(sm_context_ref);
    with(|m| {
        let s = m.entry(sm_context_ref.to_string()).or_default();
        s.gtpupm = gtpupm;
        s.smf_seid = Some(smf_seid);
    });
    let Some(want) = desired(key, sm_context_ref) else {
        with(|m| tidy(m, sm_context_ref));
        return false;
    };
    // #1390 review M1: the SRR ID is reserved under the lock, before the N4
    // request is awaited, so a concurrent install on the session (another
    // subscription, or the same one from a PDU_RES_SETUP_RSP) picks another.
    let reserved = with(|m| {
        let s = m.entry(sm_context_ref.to_string()).or_default();
        if s.serves(key) {
            return Err(None);
        }
        // An ID whose Remove SRR is still in flight (Removing) is not free.
        let id = (1..=u8::MAX)
            .find(|id| !s.srrs.iter().any(|e| e.id == *id))
            .ok_or(Some(()))?;
        s.srrs.push(Srr {
            sub: key.to_string(),
            id,
            sent: want.clone(),
            state: SrrState::Pending,
            recheck: false,
        });
        Ok(id)
    });
    let srr_id = match reserved {
        Ok(id) => id,
        Err(None) => return false,
        Err(Some(())) => {
            log::warn!("ref={sm_context_ref}: no free SRR ID for {key}");
            return false;
        }
    };
    // #2208: the PSA's UL PDR names its preceding UL GTP-U peer before the GTPUPM
    // SRR asks it to measure (TS 29.244 §5.24.5.3).
    transport_delay_in_place(sm_context_ref).await;
    n4_hold(SrrOp::Create).await;
    let params = crate::n4_build::SessionModificationParams {
        create_srrs: vec![(srr_id, want.clone())],
        ..Default::default()
    };
    match crate::pfcp_modify_with(smf_seid, upf_seid, &params).await {
        Ok(_) => {
            log::info!(
                "ref={sm_context_ref}: QoS monitoring requested from the UPF for {key}: SRR \
                 {srr_id}, {}",
                describe(&want)
            );
            // #1390 review M3: a DELETE (or a PUT) may have come while the Create
            // was in flight: settle against the subscription as it is now.
            settle(sm_context_ref, key, srr_id, want).await
        }
        Err(e) => {
            log::warn!("ref={sm_context_ref}: Create SRR for {key} failed: {e}");
            // The reservation is rolled back.
            with(|m| {
                if let Some(s) = m.get_mut(sm_context_ref) {
                    if let Some(i) = s.position(key, srr_id) {
                        s.srrs.remove(i);
                    }
                }
                tidy(m, sm_context_ref);
            });
            sync_transport_delay(sm_context_ref).await;
            // Another removal may have held back its `stop` for this install.
            if with(|m| m.get(sm_context_ref).is_some_and(|s| s.ran_on)) {
                want_ran(sm_context_ref, false);
            }
            false
        }
    }
}

/// What [`settle`] does next with an SRR it owns.
enum Next {
    /// It matches the subscription: installed.
    Done,
    /// The requester wants other IE 242s.
    Update(Controls),
    /// The subscription no longer wants it: Remove SRR (the entry is
    /// [`SrrState::Removing`] until it returns).
    Remove,
    /// The session forgot it (released): nothing to send.
    Gone,
}

/// How many Updates [`settle`] follows before it stops chasing a subscription
/// replaced faster than the UPF answers.
const SETTLE_PASSES: usize = 8;

/// Settle the SRR `id` serving `sub_id` on `r`, owned by the caller (state
/// [`SrrState::Pending`]) with `sent` the period the UPF holds: Update SRR
/// while the subscription wants another period, Remove SRR (and `stop` to the
/// NG-RAN when the session has no other SRR installed or being installed) when
/// it wants none. Returns whether the SRR ends installed.
async fn settle(r: &str, sub_id: &str, id: u8, mut sent: Controls) -> bool {
    for pass in 0..=SETTLE_PASSES {
        let want = desired(sub_id, r);
        let last_pass = pass == SETTLE_PASSES;
        let next = with(|m| {
            let Some(s) = m.get_mut(r) else {
                return Next::Gone;
            };
            let Some(i) = s.position(sub_id, id) else {
                return Next::Gone;
            };
            let e = &mut s.srrs[i];
            if std::mem::take(&mut e.recheck) && !last_pass {
                // The subscription changed after `want` was read: read it again.
                return Next::Update(sent.clone());
            }
            match want {
                // The last pass settles on what the UPF holds (review round 2
                // minor: but never keeps an SRR nobody wants).
                Some(p) if p == sent || last_pass => {
                    e.state = SrrState::Installed;
                    e.sent = sent.clone();
                    Next::Done
                }
                Some(p) => Next::Update(p),
                None => {
                    e.state = SrrState::Removing;
                    Next::Remove
                }
            }
        });
        match next {
            Next::Done => return true,
            Next::Gone => return false,
            Next::Update(p) if p == sent => continue,
            Next::Update(p) => {
                if send_update(r, id, &p).await {
                    log::info!(
                        "ref={r}: QoS monitoring SRR {id} now {} ({sub_id} replaced)",
                        describe(&p)
                    );
                    sent = p;
                }
                // A failed Update leaves the UPF on `sent`: settled there, and the
                // next PUT tries again.
                else if with(|m| {
                    m.get_mut(r)
                        .and_then(|s| {
                            let i = s.position(sub_id, id)?;
                            s.srrs[i].sent = sent.clone();
                            s.srrs[i].state = SrrState::Installed;
                            Some(())
                        })
                        .is_some()
                }) {
                    return true;
                }
            }
            Next::Remove => {
                n4_hold(SrrOp::Remove).await;
                send_remove(r, id, sub_id).await;
                // #1390 review round 2: only now is the SRR ID free, and `stop`
                // is decided now, counting SRRs installed or being installed.
                let known = with(|m| {
                    let Some(s) = m.get_mut(r) else {
                        return false;
                    };
                    if let Some(i) = s.position(sub_id, id) {
                        s.srrs.remove(i);
                    }
                    true
                });
                // `stop` if this was the last SRR installed or being installed.
                if known {
                    want_ran(r, false);
                }
                // #2208: the last GTPUPM SRR gone, IE 271 goes too.
                sync_transport_delay(r).await;
                return false;
            }
        }
    }
    unreachable!("the last pass always settles")
}

/// Update SRR `id` on `r` to `controls` (TS 29.244 Table 7.5.4.20-1).
async fn send_update(r: &str, id: u8, controls: &Controls) -> bool {
    let Some(upf_seid) = crate::lookup_upf_seid(r) else {
        return false;
    };
    let params = crate::n4_build::SessionModificationParams {
        update_srrs: vec![(id, controls.clone())],
        ..Default::default()
    };
    match crate::pfcp_modify_with(crate::smf_n4_seid_for(r), upf_seid, &params).await {
        Ok(_) => true,
        Err(e) => {
            log::warn!("ref={r}: Update SRR {id} failed: {e}");
            false
        }
    }
}

/// Remove SRR `id` on `r` (TS 29.244 Table 7.5.4.19-1).
async fn send_remove(r: &str, id: u8, sub_id: &str) {
    let params = crate::n4_build::SessionModificationParams {
        remove_srr_ids: vec![id],
        ..Default::default()
    };
    let Some(upf_seid) = crate::lookup_upf_seid(r) else {
        return;
    };
    match crate::pfcp_modify_with(crate::smf_n4_seid_for(r), upf_seid, &params).await {
        Ok(_) => log::info!("ref={r}: QoS monitoring SRR {id} removed (subscription {sub_id})"),
        Err(e) => {
            log::warn!("ref={r}: Remove SRR {id} (QOS_MON subscription {sub_id}) failed: {e}")
        }
    }
}

/// The PSA's preceding UL GTP-U peer for session SEID `smf_seid`: the GTP-U peer
/// its access-side FAR (FAR 2) forwards to, the NG-RAN or, behind an I-UPF, the
/// I-UPF's N9 address (TS 29.244 §5.24.5.3). `None` while the FAR forwards
/// nowhere (no user plane).
fn preceding_peer(smf_seid: u64) -> Option<std::net::IpAddr> {
    let handle = crate::context::smf_self();
    let ctx = handle.read().ok()?;
    let peers = ctx.far_peers.read().ok()?;
    peers
        .get(&smf_seid)?
        .get(&crate::DL_FAR_ID)
        .filter(|p| p.access && p.forwarding)
        .map(|p| p.ip)
}

/// The Transport Delay Reporting (IE 271) the PSA's UL PDR should hold now
/// (#2208): its preceding UL GTP-U peer while a GTPUPM SRR is on the PSA or on
/// its way there, else none. An SRR being removed still counts (#2501): IE 271
/// goes only once its Remove SRR is answered, the reverse of the install order
/// ([`transport_delay_in_place`] before the Create SRR), so the PSA never holds
/// an SRR measuring by GTP-U path without its preceding peer. [`settle`] syncs
/// the leg again when the removed SRR leaves the session.
fn transport_delay_wanted(
    s: &SessionMon,
    peer: Option<std::net::IpAddr>,
) -> Option<std::net::IpAddr> {
    (s.gtpupm && !s.srrs.is_empty()).then_some(peer).flatten()
}

/// Bring the Transport Delay Reporting (IE 271, TS 29.244 Table 7.5.2.2-6) of
/// the PSA's UL PDR in line with the session (#2208, §5.24.5.3): "the SMF shall
/// include Transport Delay Reporting IE in the UL Create PDR" of the PSA, naming
/// its preceding UL GTP-U peer, while the flow is measured by GTP-U path
/// monitoring; a new peer (a handover, an I-UPF) is sent as an Update PDR, and
/// the IE is deactivated (an empty IE 271, Table 7.5.4.2-1) when the last GTPUPM
/// SRR goes. One task per session sends, looking again after each request, so the
/// last Update PDR the PSA gets names the current peer.
pub async fn sync_transport_delay(r: &str) {
    // Let go when it drops, however this returns or unwinds (R47 on #2285).
    let Some(mut claim) = TdrClaim::try_claim(r) else {
        return;
    };
    sync_transport_delay_claimed(r, &mut claim).await;
}

/// #2270 follow-up: [`sync_transport_delay`], waiting first for another task that
/// owns the leg to let go of it, so IE 271 is in place when this returns. A plain
/// [`sync_transport_delay`] that finds the leg owned only flags the owner and
/// returns, and `install` then sent its Create SRR while the owner's Update PDR
/// (spawned by `on_session_request` after the policy's own N4 request) was still
/// on its way: the PSA got the SRR first ("IE 271 before the GTPUPM SRR" failed
/// under load).
pub(crate) async fn transport_delay_in_place(r: &str) {
    loop {
        let idle = TDR_IDLE.notified();
        tokio::pin!(idle);
        // Before the look, so a let-go between the look and the wait is not missed.
        idle.as_mut().enable();
        if !with(|m| m.get(r).is_some_and(|s| s.tdr_busy)) {
            sync_transport_delay(r).await;
            // Taken by another task between the look and the claim: wait for it.
            if !with(|m| m.get(r).is_some_and(|s| s.tdr_busy)) {
                return;
            }
            continue;
        }
        idle.await;
    }
}

/// The loop of [`sync_transport_delay`], run while its caller holds `claim`.
/// Each exit lets go of the leg under the lock it decides in, then disarms it.
async fn sync_transport_delay_claimed(r: &str, claim: &mut TdrClaim) {
    loop {
        let psa_seid = crate::lookup_upf_seid(r).map(|_| crate::smf_n4_seid_for(r));
        let peer = psa_seid.and_then(preceding_peer);
        // #2208: an I-UPF on N9 measures the N3 delay toward the NG-RAN with its own
        // IE 271 (TS 29.244 §5.24.5.3: "the SMF shall include ... in the UL Create
        // PDR ... of the PSA and of each I-UPF"); the PSA's preceding peer is then
        // the I-UPF, the peer its FAR 2 forwards to.
        let leg = psa_seid.and_then(crate::iupf::leg_of);
        let iupf_peer = leg.and_then(|l| preceding_peer(l.smf_seid));
        let step = with(|m| {
            let s = m.get_mut(r)?;
            s.tdr_dirty = false;
            let want = transport_delay_wanted(s, peer);
            let want_iupf = if leg.is_some() {
                transport_delay_wanted(s, iupf_peer)
            } else {
                None
            };
            let psa = (want != s.tdr_peer).then_some(want);
            let iupf = (want_iupf != s.tdr_iupf_peer).then_some(want_iupf);
            if psa.is_none() && iupf.is_none() {
                s.tdr_busy = false;
                tidy(m, r);
                return None;
            }
            Some((psa, iupf))
        });
        let Some((psa, iupf)) = step else {
            claim.disarm();
            tdr_exit_hook();
            return;
        };
        let mut sent_psa = None;
        let mut sent_iupf = None;
        if let (Some(want), Some(upf_seid)) = (psa, crate::lookup_upf_seid(r)) {
            if send_transport_delay(r, crate::smf_n4_seid_for(r), upf_seid, want, "PSA").await {
                sent_psa = Some(want);
            }
        }
        if let (Some(want), Some(l)) = (iupf, leg) {
            if send_transport_delay(r, l.smf_seid, l.upf_seid, want, "I-UPF").await {
                sent_iupf = Some(want);
            }
        }
        let ok = sent_psa.is_some() || sent_iupf.is_some();
        let again = with(|m| {
            let Some(s) = m.get_mut(r) else {
                return false;
            };
            if let Some(w) = sent_psa {
                s.tdr_peer = w;
            }
            if let Some(w) = sent_iupf {
                s.tdr_iupf_peer = w;
            }
            // A failed request is retried only when something changes again.
            if ok || std::mem::take(&mut s.tdr_dirty) {
                return true;
            }
            s.tdr_busy = false;
            tidy(m, r);
            false
        });
        if !again {
            claim.disarm();
            tdr_exit_hook();
            return;
        }
    }
}

/// Send the UL PDR's Transport Delay Reporting `want` (or its deactivation) to
/// the UPF of N4 session (`smf_seid`, `upf_seid`), the `role` of session `r`.
async fn send_transport_delay(
    r: &str,
    smf_seid: u64,
    upf_seid: u64,
    want: Option<std::net::IpAddr>,
    role: &str,
) -> bool {
    let ie = want.map(
        |ip| nextgcore_pfcp::qos_monitoring::TransportDelayReporting {
            preceding_ul_gtpu_peer: crate::n4_build::remote_gtpu_peer(ip),
            ..Default::default()
        },
    );
    let params = crate::n4_build::SessionModificationParams {
        update_pdr_transport_delay: vec![(crate::UL_PDR_ID, ie)],
        ..Default::default()
    };
    match crate::pfcp_modify_with(smf_seid, upf_seid, &params).await {
        Ok(_) => {
            log::info!(
                "ref={r}: {role} UL PDR Transport Delay Reporting {} (TS 29.244 §5.24.5.3)",
                match want {
                    Some(ip) => format!("with preceding UL GTP-U peer {ip}"),
                    None => "deactivated".into(),
                }
            );
            true
        }
        Err(e) => {
            log::warn!("ref={r}: {role} Update PDR with Transport Delay Reporting failed: {e}");
            false
        }
    }
}

/// A Session Establishment or Modification of SEID `smf_seid` was accepted
/// (#2208): if it moved the access-side FAR of a session whose PSA measures by
/// GTP-U path, its IE 271 follows the new peer.
pub fn on_session_request(smf_seid: u64) {
    // #2208: an I-UPF leg's request moves the I-UPF's NG-RAN peer.
    let smf_seid = crate::iupf::psa_seid_of(smf_seid);
    let r = with(|m| {
        m.iter()
            .find(|(_, s)| s.gtpupm && s.smf_seid == Some(smf_seid))
            .map(|(r, _)| r.clone())
    });
    if let Some(r) = r {
        tokio::spawn(async move { sync_transport_delay(&r).await });
    }
}

/// The QoS Monitoring Reports of a Session Report Request with SESR (Table
/// 7.5.8.6-1): (SRR ID, report), in order. A malformed one is skipped.
pub fn reports_in(payload: &[u8]) -> Vec<(u8, QosMonitoringReport)> {
    let mut out = Vec::new();
    for sr in ies(payload, crate::n4_build::pfcp_ie::SESSION_REPORT) {
        let Some(srr_id) = ies(&sr, crate::n4_build::pfcp_ie::SRR_ID)
            .first()
            .and_then(|v| v.first().copied())
        else {
            log::warn!("Session Report IE without an SRR ID: skipped");
            continue;
        };
        for v in ies(&sr, QosMonitoringReport::IE_TYPE as u16) {
            match QosMonitoringReport::decode_value(&v) {
                Ok(r) => out.push((srr_id, r)),
                Err(e) => log::warn!("SRR {srr_id}: malformed QoS Monitoring Report: {e}"),
            }
        }
    }
    out
}

/// The values of every top-level IE of `ie_type` in `data`.
pub(crate) fn ies(data: &[u8], ie_type: u16) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 4 <= data.len() {
        let t = u16::from_be_bytes([data[at], data[at + 1]]);
        let l = u16::from_be_bytes([data[at + 2], data[at + 3]]) as usize;
        let end = at + 4 + l;
        if end > data.len() {
            break;
        }
        if t == ie_type {
            out.push(data[at + 4..end].to_vec());
        }
        at = end;
    }
    out
}

/// A report's measurement as a QOS_MON result.
pub fn result_of(m: &QosMonitoringMeasurement) -> QosMonResult {
    QosMonResult {
        ul_delay: m.uplink_packet_delay,
        dl_delay: m.downlink_packet_delay,
        rt_delay: m.round_trip_packet_delay,
        failure: m.packet_delay_measurement_failure,
    }
}

/// A Session Report Request with SESR for the session `smf_seid`: each QoS
/// Monitoring Report goes to the subscription its SRR serves.
pub async fn on_session_report(smf_seid: u64, payload: &[u8]) {
    let reports = reports_in(payload);
    if reports.is_empty() {
        log::warn!(
            "Session Report for SEID {smf_seid:#x} set SESR but carried no QoS Monitoring Report"
        );
        return;
    }
    // The SEID the UPF echoes is the CP F-SEID the PFCP session was established
    // with, `smf_n4_seid_for(ref)`, not what `sess_find_by_seid` indexes (as #540
    // found for Downlink Data Reports).
    let refs: Vec<String> = crate::context::smf_self()
        .read()
        .ok()
        .and_then(|ctx| {
            ctx.pfcp_sessions
                .read()
                .ok()
                .map(|m| m.keys().cloned().collect())
        })
        .unwrap_or_default();
    let Some(r) = refs
        .into_iter()
        .find(|r| crate::smf_n4_seid_for(r) == smf_seid)
    else {
        log::info!("QoS monitoring report for SEID {smf_seid:#x}: no SM context");
        return;
    };
    let Some(b) = crate::lookup_policy_binding(&r) else {
        return;
    };
    for (srr_id, rep) in reports {
        let result = result_of(&rep.qos_monitoring_measurement);
        log::info!(
            "QoS monitoring report ref={r} SRR {srr_id} QFI {}: DL {:?} ms UL {:?} ms RTT {:?} ms{}",
            rep.qfi,
            result.dl_delay,
            result.ul_delay,
            result.rt_delay,
            if result.failure { " (measurement failure)" } else { "" }
        );
        // #2208: an SRR of a PCF QoS monitoring decision reports to the decision's
        // target, not to a subscription.
        if let Some(qm_id) = subscription_of(&r, srr_id)
            .as_deref()
            .and_then(|k| k.strip_prefix(crate::pcc_qos_mon::REQUESTER_PREFIX))
        {
            crate::pcc_qos_mon::deliver(&r, qm_id, &result).await;
            continue;
        }
        // #1390 review M2: the subscription as it is now must still cover the
        // session (a PUT may have narrowed it while the SRR was being removed).
        let Some(sub) = subscription_of(&r, srr_id)
            .and_then(|id| event_exposure::find(&id))
            .filter(|sub| {
                monitors(sub) && sub.matches(event_exposure::event::QOS_MON, &(&b).into())
            })
        else {
            log::info!("ref={r}: SRR {srr_id} serves no live QOS_MON subscription covering the session: not notified");
            continue;
        };
        let Some(body) = event_exposure::build_qos_mon_notification(&sub, &(&b).into(), &result)
        else {
            log::info!(
                "ref={r}: SRR {srr_id}: a measurement failure, but subscription {} did not \
                 negotiate PacketDelayFailureReport: not notified",
                sub.id
            );
            continue;
        };
        // nextgsim#471: the demo adds the PSA UPF's N6 delays (a vendor-specific
        // member); with the demo off the body is what it was.
        #[cfg(feature = "demo-d443a-edge-budget")]
        let body = {
            let mut body = body;
            let upf_key = crate::demo_d443a::psa_upf_key(smf_seid);
            crate::demo_d443a::extend(&mut body, upf_key.as_deref(), &r);
            body
        };
        let qos_mon = event_exposure::event::QOS_MON;
        event_exposure::deliver(&sub.id, qos_mon, vec![body], &[&b.supi]);
    }
}

#[cfg(test)]
#[path = "qos_mon_tests.rs"]
pub(crate) mod tests;
