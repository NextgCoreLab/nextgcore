//! #2658: N4 Session Deletions until the UPF confirms them.
//!
//! A released session's PFCP Session Deletion was sent once. When it failed, the SMF
//! dropped the session all the same and gave its UE address to the next session, while
//! the UPF still had the old one: the UPF kept forwarding for it, and refused the new
//! session on that address.
//!
//! Now a deletion is recorded here before it is sent, and stays until its UPF says the
//! session is gone:
//!
//! - **Ended by** the UPF accepting the deletion, answering that it has no such session
//!   (cause 65), or losing its sessions: a restart, a release of the association, or a new
//!   association in which it did not keep them (TS 29.244 §6.2.6.2).
//! - **Retried** when the UPF is associated again with its sessions kept, and every
//!   [`RETRY_PERIOD`] while it is associated. Each pass sends under one association only:
//!   a UPF that restarted gives the same SEIDs to new sessions.
//! - **The address** is held in the pool ([`Ipv4Pool::hold`]) for as long, so no other
//!   session gets it. It is freed without the UPF's word in two cases: the UPF is no
//!   longer configured, or it has had no association for the time `HOLD_ENV` sets.
//! - **Durable** with the SMF state (`pendingN4Deletions`), like the sessions.
//!
//! The record needs no size limit of its own: it holds at most the sessions a UPF had.
//!
//! [`Ipv4Pool::hold`]: crate::session_extensions::Ipv4Pool::hold

use crate::pfcp_path::{self, pfcp_cause, pfcp_message_type, PfcpClient};
use crate::{n4_build, restoration, smf_self};
use anyhow::Result;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How often the unconfirmed deletions are sent again.
pub const RETRY_PERIOD: Duration = Duration::from_secs(30);

/// After how many seconds without an association with the UPF the address of an
/// unconfirmed deletion is freed all the same. Unset or 0: never.
pub const HOLD_ENV: &str = "SMF_N4_DELETION_ADDRESS_HOLD_SECS";

/// A session whose deletion its UPF has not confirmed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub smf_seid: u64,
    pub upf_seid: u64,
    /// The UPF's durable identity ([`PfcpClient::recovery_time_stamp_key`]).
    pub upf: String,
    /// The UE address held for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
}

struct Entry {
    pending: Pending,
    /// Being sent now, so no other sender takes it.
    in_flight: bool,
    /// Since when its UPF has had no association, as far as [`free_overdue`] saw.
    unreachable_since: Instant,
}

/// By SMF-side SEID. Never held while the SMF context is taken: the snapshot takes
/// this under the context's guard.
static PENDING: Mutex<BTreeMap<u64, Entry>> = Mutex::new(BTreeMap::new());

fn lock() -> MutexGuard<'static, BTreeMap<u64, Entry>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

fn persist() {
    if let Ok(ctx) = smf_self().read() {
        ctx.persist();
    }
}

fn end_hold(address: Option<Ipv4Addr>) {
    if let (Some(addr), Ok(ctx)) = (address, smf_self().read()) {
        ctx.ipv4_pool.end_hold(addr);
    }
}

/// The UPF has no such session any more: forget the deletion, free its address.
fn confirmed(smf_seid: u64) {
    let Some(entry) = lock().remove(&smf_seid) else {
        return;
    };
    pfcp_path::forget_session_peer(smf_seid);
    end_hold(entry.pending.address);
    persist();
}

/// One Session Deletion, recorded from [`Self::begin`] on.
///
/// Begin it before the SM context is dropped: the address is then held when the context
/// releases it, and the session's UPF is still known. Dropping it unsent, as a cancelled
/// request does, leaves the deletion to the next retry.
#[must_use = "the deletion is sent by `send`"]
pub struct Deletion {
    smf_seid: u64,
    upf_seid: u64,
    client: Option<Arc<PfcpClient>>,
    /// Whether this one sends it (another may be sending it already).
    owner: bool,
}

impl Deletion {
    pub fn begin(smf_seid: u64, upf_seid: u64, address: Option<Ipv4Addr>) -> Self {
        let client = pfcp_path::client_for_session(smf_seid);
        let mut deletion = Deletion {
            smf_seid,
            upf_seid,
            client,
            owner: true,
        };
        let Some(upf) = deletion
            .client
            .as_ref()
            .map(|c| c.recovery_time_stamp_key())
        else {
            return deletion;
        };
        // Held before it is recorded, so a recorded address is always a held one.
        let address = address.filter(|a| smf_self().read().is_ok_and(|ctx| ctx.ipv4_pool.hold(*a)));
        let mut set = lock();
        if let Some(entry) = set.get_mut(&smf_seid) {
            deletion.owner = !std::mem::replace(&mut entry.in_flight, true);
            let extra = if entry.pending.address.is_none() {
                entry.pending.address = address;
                None
            } else {
                address
            };
            drop(set);
            end_hold(extra);
            return deletion;
        }
        set.insert(
            smf_seid,
            Entry {
                pending: Pending {
                    smf_seid,
                    upf_seid,
                    upf,
                    address,
                },
                in_flight: true,
                unreachable_since: Instant::now(),
            },
        );
        deletion
    }

    /// Send it. An error leaves it recorded, to be sent again.
    pub async fn send(self) -> Result<()> {
        let client = self
            .client
            .clone()
            .ok_or_else(|| anyhow::anyhow!("PFCP client not initialised"))?;
        if !self.owner {
            anyhow::bail!("a PFCP Session Deletion for this session is already being sent");
        }
        if !lock().contains_key(&self.smf_seid) {
            // The UPF lost its sessions since `begin`: this SEID may be another's now.
            return Ok(());
        }
        if !client.is_associated().await {
            anyhow::bail!("no established PFCP association with {}", client.peer());
        }
        log::info!("PFCP Session Deletion: UPF SEID={:#x}", self.upf_seid);
        // Session Deletion Request has no message-body IEs (TS 29.244 7.5.6)
        let payload = n4_build::build_session_deletion_request();
        let answer = client
            .session_request(
                pfcp_message_type::SESSION_DELETION_REQUEST,
                self.smf_seid,
                Some(self.upf_seid),
                &payload,
            )
            .await
            .map_err(|e| anyhow::anyhow!("PFCP Session Deletion failed: {e}"))?;
        match judge(self.smf_seid, &answer) {
            Answer::Deleted => {
                log::info!("PFCP Session Deletion successful");
                Ok(())
            }
            Answer::Refused(why, gone) => {
                // #193: a deletion the UPF answers with "no such context" has already
                // achieved its purpose at the UPF; what remains is the SMF's own
                // belief in the session, which reconciliation removes.
                if gone {
                    restoration::reconcile_session_not_found(self.upf_seid).await;
                }
                anyhow::bail!("{why}")
            }
        }
    }
}

impl Drop for Deletion {
    fn drop(&mut self) {
        if !self.owner {
            return;
        }
        let parked = {
            let mut set = lock();
            set.get_mut(&self.smf_seid).map(|e| {
                e.in_flight = false;
                (e.pending.upf.clone(), e.pending.address.is_some())
            })
        };
        if let Some((upf, held)) = parked {
            log::warn!(
                "UPF {upf} has not confirmed the deletion of SEID {:#x}; it is sent again{}",
                self.upf_seid,
                if held {
                    ", and the session's address is not given out until then"
                } else {
                    ""
                }
            );
            persist();
        }
    }
}

enum Answer {
    Deleted,
    /// Why, and whether the UPF has no such session.
    Refused(String, bool),
}

/// What the UPF's answer says, ending the deletion when the session is gone.
fn judge(smf_seid: u64, (kind, body): &(u8, Vec<u8>)) -> Answer {
    if *kind != pfcp_message_type::SESSION_DELETION_RESPONSE {
        let why = format!("unexpected PFCP response type {kind} to Session Deletion");
        return Answer::Refused(why, false);
    }
    match pfcp_path::parse_cause(body) {
        Some(pfcp_cause::REQUEST_ACCEPTED) => {
            confirmed(smf_seid);
            Answer::Deleted
        }
        Some(cause) => {
            let gone = restoration::cause_means_session_gone(cause);
            if gone {
                confirmed(smf_seid);
            }
            let why = format!(
                "PFCP Session Deletion rejected: cause {cause} ({})",
                pfcp_path::cause_name(cause)
            );
            Answer::Refused(why, gone)
        }
        None => Answer::Refused(
            "PFCP Session Deletion Response missing mandatory Cause IE".to_string(),
            false,
        ),
    }
}

/// `client`'s UPF has none of its earlier sessions any more: their deletions are done.
pub fn sessions_lost(client: &PfcpClient, why: &str) {
    let n = end_all(|p| p.upf == client.recovery_time_stamp_key());
    if n > 0 {
        log::info!(
            "UPF {}: {why}; {n} unconfirmed session deletion(s) are done",
            client.recovery_time_stamp_key()
        );
    }
}

/// End every deletion `which` names, those being sent included. Returns how many.
fn end_all(which: impl Fn(&Pending) -> bool) -> usize {
    let ended: Vec<Pending> = {
        let mut set = lock();
        let seids: Vec<u64> = set
            .values()
            .filter(|e| which(&e.pending))
            .map(|e| e.pending.smf_seid)
            .collect();
        seids
            .iter()
            .filter_map(|s| set.remove(s))
            .map(|e| e.pending)
            .collect()
    };
    for p in &ended {
        pfcp_path::forget_session_peer(p.smf_seid);
        end_hold(p.address);
    }
    if !ended.is_empty() {
        persist();
    }
    ended.len()
}

/// Send `client`'s unconfirmed deletions again, one after the other, all under the
/// association it has now. Stops when the UPF does not answer or the association changes.
pub async fn retry(client: &PfcpClient) {
    if !client.is_associated().await {
        return;
    }
    let generation = client.association_generation().await;
    let key = client.recovery_time_stamp_key();
    let due: Vec<u64> = lock()
        .values()
        .filter(|e| e.pending.upf == key && !e.in_flight)
        .map(|e| e.pending.smf_seid)
        .collect();
    let payload = n4_build::build_session_deletion_request();
    for smf_seid in due {
        let upf_seid = {
            let mut set = lock();
            let Some(e) = set.get_mut(&smf_seid).filter(|e| !e.in_flight) else {
                continue;
            };
            e.in_flight = true;
            e.pending.upf_seid
        };
        let _free = InFlight(smf_seid);
        let sent = client
            .session_request_within(
                generation,
                pfcp_message_type::SESSION_DELETION_REQUEST,
                smf_seid,
                Some(upf_seid),
                &payload,
            )
            .await;
        match sent {
            Ok(answer) => match judge(smf_seid, &answer) {
                Answer::Deleted | Answer::Refused(_, true) => {
                    log::info!("UPF {key}: SEID {upf_seid:#x} deleted on retry")
                }
                Answer::Refused(why, false) => {
                    log::warn!("UPF {key}: SEID {upf_seid:#x} still not deleted: {why}")
                }
            },
            Err(e) => {
                log::warn!("UPF {key}: session deletions wait for the UPF ({e})");
                return;
            }
        }
    }
}

/// Lets the next sender have the deletion, if it is still recorded.
struct InFlight(u64);

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Some(e) = lock().get_mut(&self.0) {
            e.in_flight = false;
        }
    }
}

/// [`retry`] in its own task, for an association just set up (its caller holds it).
pub fn spawn_retry(client: &PfcpClient) {
    let key = client.recovery_time_stamp_key();
    if !lock().values().any(|e| e.pending.upf == key) {
        return;
    }
    let client = pfcp_path::global_pool()
        .into_iter()
        .find(|c| c.recovery_time_stamp_key() == key);
    if let (Some(client), Ok(rt)) = (client, tokio::runtime::Handle::try_current()) {
        rt.spawn(async move { retry(&client).await });
    }
}

/// Drop the deletions of UPFs that are not configured any more: nothing can be sent to
/// them, and no session is served by them. Call it once the UPF pool is known.
pub fn drop_unconfigured() {
    let known: std::collections::HashSet<String> = pfcp_path::global_pool()
        .iter()
        .map(|c| c.recovery_time_stamp_key())
        .collect();
    if known.is_empty() {
        return;
    }
    let n = end_all(|p| !known.contains(&p.upf));
    if n > 0 {
        log::warn!(
            "{n} session deletion(s) were waiting for a UPF that is not configured any more: \
             dropped, their addresses are free"
        );
    }
}

/// The hold [`HOLD_ENV`] sets, `None` for no limit.
fn hold_limit() -> Option<Duration> {
    let value = std::env::var(HOLD_ENV).ok()?;
    match value.trim().parse::<u64>() {
        Ok(0) => None,
        Ok(secs) => Some(Duration::from_secs(secs)),
        Err(_) => {
            log::warn!("{HOLD_ENV}={value:?} is not a number of seconds; no limit is applied");
            None
        }
    }
}

/// Free the addresses whose UPF has had no association for `limit`. One that is
/// associated keeps its sessions and may still forward for them, however long it has not
/// confirmed. The deletions stay and are retried.
fn free_overdue(limit: Duration) {
    let associated: std::collections::HashSet<String> = pfcp_path::global_pool()
        .iter()
        .filter(|c| c.is_associated_sync())
        .map(|c| c.recovery_time_stamp_key())
        .collect();
    let mut overdue: Vec<(String, Ipv4Addr)> = Vec::new();
    for e in lock().values_mut() {
        if associated.contains(&e.pending.upf) {
            e.unreachable_since = Instant::now();
        } else if e.unreachable_since.elapsed() >= limit {
            if let Some(address) = e.pending.address.take() {
                overdue.push((e.pending.upf.clone(), address));
            }
        }
    }
    for (upf, address) in &overdue {
        log::warn!(
            "UPF {upf} has been away for {} s with a session deletion unconfirmed: {address} \
             is free again ({HOLD_ENV})",
            limit.as_secs()
        );
        end_hold(Some(*address));
    }
    if !overdue.is_empty() {
        persist();
    }
}

/// Retry every [`RETRY_PERIOD`] for the life of the process.
pub fn spawn_retrier() -> tokio::task::JoinHandle<()> {
    let limit = hold_limit();
    if let Some(limit) = limit {
        log::info!(
            "The addresses of unconfirmed session deletions are freed once their UPF has had no \
             association for {} s",
            limit.as_secs()
        );
    }
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(RETRY_PERIOD);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            if lock().is_empty() {
                continue;
            }
            if let Some(limit) = limit {
                free_overdue(limit);
            }
            // One task per UPF: a silent one costs its own time only.
            for client in pfcp_path::global_pool() {
                spawn_retry(&client);
            }
        }
    })
}

/// Say, when no address is left, that `held` of them wait for a UPF, and for which.
pub fn log_held_addresses(held: usize) {
    if held == 0 {
        return;
    }
    let upfs: std::collections::BTreeSet<String> = lock()
        .values()
        .filter(|e| e.pending.address.is_some())
        .map(|e| e.pending.upf.clone())
        .collect();
    log::error!(
        "{held} UE address(es) of released sessions are not given out: UPF(s) {upfs:?} have not \
         confirmed the session deletions. They are freed when the UPF answers. If it never \
         will, remove it from UPF_PFCP_ADDR or set {HOLD_ENV}, and restart the SMF"
    );
}

/// The recorded deletions, for the durable snapshot.
pub fn snapshot() -> Vec<Pending> {
    lock().values().map(|e| e.pending.clone()).collect()
}

/// Restore them (boot). The caller has put the addresses back into `pool`; one that no
/// restored session has (`in_use`) was released already.
pub fn restore(
    pending: Vec<Pending>,
    pool: &crate::session_extensions::Ipv4Pool,
    in_use: impl Fn(Ipv4Addr) -> bool,
) {
    let mut set = lock();
    for mut p in pending {
        p.address = p.address.filter(|a| pool.hold(*a));
        if let Some(a) = p.address.filter(|a| !in_use(*a)) {
            pool.release(a);
        }
        set.insert(
            p.smf_seid,
            Entry {
                pending: p,
                in_flight: false,
                unreachable_since: Instant::now(),
            },
        );
    }
}

/// The gauges, for `/metrics`.
pub fn render(out: &mut String) {
    use std::fmt::Write as _;
    let held = smf_self()
        .read()
        .map(|ctx| ctx.ipv4_pool.held_after_release())
        .unwrap_or(0);
    for (name, help, value) in [
        (
            "smf_n4_deletions_unconfirmed",
            "PFCP Session Deletions the UPF has not confirmed yet",
            lock().len(),
        ),
        (
            "smf_ipv4_pool_held_addresses",
            "UE IPv4 addresses of released sessions kept back until the UPF confirms the \
             session deletion",
            held,
        ),
    ] {
        nextgcore_metrics::nf::write_header(out, name, "gauge", help);
        let _ = writeln!(out, "{name} {value}");
    }
}

/// The SEIDs recorded now, for a test to restore ([`crate::context::SeededState`]).
#[cfg(test)]
pub(crate) fn recorded_for_test() -> std::collections::HashSet<u64> {
    lock().keys().copied().collect()
}

/// Drop what a test recorded: every deletion not in `keep`. `pool` is the caller's, who
/// has the context's guard.
#[cfg(test)]
pub(crate) fn retain_for_test(
    keep: &std::collections::HashSet<u64>,
    pool: &crate::session_extensions::Ipv4Pool,
) {
    lock().retain(|seid, e| {
        let kept = keep.contains(seid);
        if let Some(a) = e.pending.address.filter(|_| !kept) {
            pool.end_hold(a);
        }
        kept
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{smf_context_init, SeededState, SmfContext, PROCESS_STATE_TEST_LOCK};
    use crate::tests::seed_established_session;

    fn seid_of(reference: &str) -> u64 {
        crate::context::derive_cp_n4_seid(reference)
    }

    fn recorded(reference: &str) -> Option<Pending> {
        lock().get(&seid_of(reference)).map(|e| e.pending.clone())
    }

    /// Whether the pool would give `addr` to a new session.
    fn is_free(addr: Ipv4Addr) -> bool {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let free = ctx.ipv4_pool.reserve(addr);
        if free {
            ctx.ipv4_pool.release(addr);
        }
        free
    }

    fn deletions(upf: &pfcp_path::stand_in::StandInUpf) -> usize {
        upf.seen()
            .iter()
            .filter(|t| **t == pfcp_message_type::SESSION_DELETION_REQUEST)
            .count()
    }

    /// The AMF releases a session, and its UPF refuses the deletion. Its address is not
    /// given out until the UPF confirms; before, the next session got it at once while
    /// the UPF still forwarded it for the old one.
    #[tokio::test]
    async fn an_address_waits_until_the_upf_confirms_the_deletion_2658() {
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = SeededState::track();
        smf_context_init(64, 256, 512);
        let upf = pfcp_path::stand_in::associated_upf().await;
        let ip = Ipv4Addr::new(10, 45, 9, 101);
        let reference = seed_established_session("imsi-001010000026581", 5, ip);
        pfcp_path::record_session_upf(seid_of(&reference), &upf.client);
        upf.clear_seen();

        upf.answer_sessions_with(pfcp_cause::REQUEST_REJECTED);
        let answer = crate::handle_sm_context_release(&reference, None).await;
        assert_eq!(answer.status, 204, "the AMF's release is done all the same");
        assert_eq!(deletions(&upf), 1);
        assert!(!is_free(ip), "the UPF still has the session");
        assert_eq!(recorded(&reference).and_then(|p| p.address), Some(ip));
        let mut metrics = String::new();
        render(&mut metrics);
        assert!(
            metrics.contains("smf_ipv4_pool_held_addresses 1\n")
                && metrics.contains("smf_n4_deletions_unconfirmed 1\n"),
            "{metrics}"
        );

        // Refused again: still kept.
        retry(&upf.client).await;
        assert_eq!(deletions(&upf), 2);
        assert!(!is_free(ip));

        upf.answer_sessions_with(pfcp_cause::REQUEST_ACCEPTED);
        retry(&upf.client).await;
        assert_eq!(deletions(&upf), 3);
        assert!(is_free(ip), "confirmed: free");
        assert_eq!(recorded(&reference), None);
        retry(&upf.client).await;
        assert_eq!(deletions(&upf), 3, "and nothing is sent any more");
    }

    /// "No such session" is a confirmation too.
    #[tokio::test]
    async fn a_upf_without_the_session_confirms_it_2658() {
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = SeededState::track();
        smf_context_init(64, 256, 512);
        let upf = pfcp_path::stand_in::associated_upf().await;
        let ip = Ipv4Addr::new(10, 45, 9, 102);
        let reference = seed_established_session("imsi-001010000026582", 5, ip);
        upf.answer_sessions_with(pfcp_cause::SESSION_CONTEXT_NOT_FOUND);
        let _ = crate::handle_sm_context_release(&reference, None).await;
        assert!(is_free(ip));
        assert_eq!(recorded(&reference), None);
    }

    /// A release while the UPF is away is sent once it is back. A UPF that lost its
    /// sessions meanwhile has nothing to confirm.
    #[tokio::test]
    async fn a_restarted_upf_ends_the_wait_2658() {
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = SeededState::track();
        smf_context_init(64, 256, 512);
        let upf = pfcp_path::stand_in::unassociated_upf().await;
        let ip = Ipv4Addr::new(10, 45, 9, 103);
        let reference = seed_established_session("imsi-001010000026583", 5, ip);
        let _ = crate::handle_sm_context_release(&reference, None).await;
        assert!(!is_free(ip), "not confirmed: the UPF was not even asked");
        // No session is left to ask retention for, so the UPF keeps none.
        upf.client.associate().await.expect("associated");
        assert!(is_free(ip));
        assert_eq!(recorded(&reference), None);
        assert_eq!(
            deletions(&upf),
            0,
            "a deletion would name an unknown session"
        );
    }

    /// A caller that goes away in the middle leaves the deletion to the retry.
    #[tokio::test]
    async fn a_cancelled_release_is_retried_2658() {
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = SeededState::track();
        smf_context_init(64, 256, 512);
        let upf = pfcp_path::stand_in::associated_upf().await;
        let ip = Ipv4Addr::new(10, 45, 9, 104);
        let reference = seed_established_session("imsi-001010000026584", 5, ip);
        upf.delay_deletions(60_000);
        let cut = tokio::time::timeout(
            Duration::from_millis(200),
            crate::handle_sm_context_release(&reference, None),
        )
        .await;
        assert!(cut.is_err(), "the release was cut off");
        assert!(!is_free(ip));
        upf.delay_deletions(0);
        retry(&upf.client).await;
        assert!(is_free(ip));
    }

    /// Never for ever: a UPF taken out of the configuration, or the configured limit.
    #[tokio::test]
    async fn an_address_is_not_held_for_ever_2658() {
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = SeededState::track();
        smf_context_init(64, 256, 512);
        let upf = pfcp_path::stand_in::associated_upf().await;
        upf.answer_sessions_with(pfcp_cause::REQUEST_REJECTED);
        let ip = Ipv4Addr::new(10, 45, 9, 105);
        let reference = seed_established_session("imsi-001010000026585", 5, ip);
        let _ = crate::handle_sm_context_release(&reference, None).await;

        free_overdue(Duration::ZERO);
        assert!(!is_free(ip), "an associated UPF may still forward for it");
        drop_unconfigured();
        assert!(!is_free(ip), "its UPF is configured");

        upf.client.set_assoc_state_for_test(false, None, None).await;
        free_overdue(Duration::from_secs(3600));
        assert!(!is_free(ip), "the limit has not passed");
        free_overdue(Duration::ZERO);
        assert!(is_free(ip), "the limit has passed");
        assert!(
            recorded(&reference).is_some_and(|p| p.address.is_none()),
            "the UPF is still asked to delete the session"
        );

        let other = seed_established_session("imsi-001010000026586", 5, ip);
        let _ = crate::handle_sm_context_release(&other, None).await;
        assert!(!is_free(ip));
        for seid in [seid_of(&reference), seid_of(&other)] {
            lock().get_mut(&seid).unwrap().pending.upf = "gone.example:8805".to_string();
        }
        drop_unconfigured();
        assert!(is_free(ip), "its UPF is not configured any more");
        assert_eq!((recorded(&reference), recorded(&other)), (None, None));
    }

    /// A restart forgets neither the deletion nor the hold.
    #[tokio::test]
    async fn a_restart_keeps_the_unconfirmed_deletions_2658() {
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = SeededState::track();
        let ip = Ipv4Addr::new(10, 45, 9, 106);
        let pending = Pending {
            smf_seid: 0x2658,
            upf_seid: 0x99,
            upf: "upf.example:8805".to_string(),
            address: Some(ip),
        };
        let path = std::env::temp_dir().join(format!("smf-2658-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut before = SmfContext::new().into_global_for_test();
        before.init(64, 256, 512);
        before.set_state_file(path.clone()).unwrap();
        assert!(before.ipv4_pool.reserve(ip));
        restore(vec![pending.clone()], &before.ipv4_pool, |_| false);
        before.persist();
        retain_for_test(&Default::default(), &before.ipv4_pool);
        assert!(before.ipv4_pool.reserve(ip), "the test's own hold ended");

        let mut after = SmfContext::new().into_global_for_test();
        after.init(64, 256, 512);
        after.set_state_file(path.clone()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(snapshot(), vec![pending]);
        assert!(!after.ipv4_pool.reserve(ip), "still held");
        after.ipv4_pool.end_hold(ip);
        assert!(after.ipv4_pool.reserve(ip), "and free once confirmed");
        lock().clear();
    }
}
