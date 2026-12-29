//! The N4 sessions a UPF may have and no SM context has: released ones until the UPF
//! confirms the deletion (#2658), and ones whose establishment got no usable answer
//! (#3169).
//!
//! A deletion is recorded here before it is sent, an establishment before it is sent and
//! until its session is stored. A record ends when its UPF has no session of it:
//!
//! - **Deleted**: the UPF accepted the deletion or answered that it has no such session
//!   (cause 65), or refused the establishment.
//! - **Lost**: a restart, a release of the association, or a new association in which the
//!   UPF did not keep its sessions (TS 29.244 §6.2.6.2).
//! - **Retried** when the UPF is associated again with its sessions kept, and every
//!   [`RETRY_PERIOD`] while it is associated. Each pass sends under one association only:
//!   a UPF that restarted gives the same SEIDs to new sessions.
//!
//! **An establishment without an answer** may have made a session whose UP F-SEID only the
//! answer carries. The request stays outstanding, so a late answer still names it. When
//! none comes, the retry asks again ([`ask_again`]): it sends the same establishment, with
//! the same CP F-SEID, twice. A UPF that replaces a session by its CP F-SEID then no longer
//! has the first of the two, and so nothing older either. With one that keeps both, nobody
//! can say whether a third is left: both are deleted, and the record stays.
//!
//! **The address** is held in the pool ([`Ipv4Pool::hold`]) for as long, so no other
//! session gets it. It is freed without the UPF's word in two cases: the UPF is no longer
//! configured, or it has had no association for the time `HOLD_ENV` sets.
//!
//! **A prefix** (#2668) is held longer when a UPF is lost: until its next association. Nobody
//! confirms a deletion then, and a UPF that only did not answer may forward for the old session
//! until it deletes it with the new association (TS 29.244 §6.2.6.2.2). Its rest in the pool
//! starts after that ([`keep_prefixes`]).
//!
//! **An I-UPF's session** ([`crate::iupf`]) is recorded here while it is established. It has
//! no address, and its PDU session goes on through the PSA. Its deletions have a queue of
//! their own.
//!
//! The records are durable with the SMF state (`pendingN4Deletions`), like the sessions.
//! They need no size limit of their own: each has an address of the pool, belongs to a PDU
//! session that had one, or is one of the sessions a UPF had.
//!
//! [`Ipv4Pool::hold`]: crate::session_extensions::Ipv4Pool::hold

use crate::context::state_records;
use crate::pfcp_path::{self, pfcp_cause, pfcp_message_type, PfcpAnswer, PfcpClient};
use crate::pfcp_path::{find_ie, PfcpRequestError};
use crate::session_address::SessionAddress;
use crate::{n4_build, restoration, smf_self};
use anyhow::Result;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How often the unconfirmed deletions are sent again.
pub const RETRY_PERIOD: Duration = Duration::from_secs(30);

/// After how many seconds without an association with the UPF the address of an
/// unconfirmed deletion is freed all the same. Unset or 0: never.
pub const HOLD_ENV: &str = "SMF_N4_DELETION_ADDRESS_HOLD_SECS";

/// What a UPF may have under one SMF-side SEID.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub smf_seid: u64,
    /// The sessions to delete, by UP F-SEID. `upfSeid`, one, in a state file of before
    /// #3169.
    #[serde(default, alias = "upfSeid", deserialize_with = "one_or_more")]
    pub upf_seids: Vec<u64>,
    /// #3169: the body (hex) of an establishment, while it is not known whether the UPF
    /// set up a session for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub establishment: Option<String>,
    /// The UPF's durable identity ([`PfcpClient::recovery_time_stamp_key`]).
    pub upf: String,
    /// The UE address held for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    /// The UE prefix held for it (#2668). An SMF before that ignores it, and gives the
    /// prefix out again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<Ipv6Addr>,
    /// Its UPF is lost: nothing to delete, but `prefix` is held until the UPF's next
    /// association. An SMF before #2668 drops such a record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub away: bool,
}

impl Pending {
    fn held(&self) -> SessionAddress {
        SessionAddress {
            v4: self.address,
            v6: self.prefix,
        }
    }

    fn set_held(&mut self, held: SessionAddress) {
        (self.address, self.prefix) = (held.v4, held.v6);
    }
}

fn one_or_more<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Vec<u64>, D::Error> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Seids {
        One(u64),
        More(Vec<u64>),
    }
    Ok(match serde::Deserialize::deserialize(from)? {
        Seids::One(seid) => vec![seid],
        Seids::More(seids) => seids,
    })
}

struct Entry {
    pending: Pending,
    /// The session tries a UPF's tunnel ([`crate::cp_tunnel`]): no state file has it.
    probe: bool,
    /// Being sent now, so no other sender takes it.
    in_flight: bool,
    /// Its establishment is still running: nothing is left behind so far.
    establishing: bool,
    /// How many establishments are without an answer.
    unanswered: usize,
    /// The UPF keeps sessions with one CP F-SEID side by side: asking again tells nothing.
    keeps_both: bool,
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

fn end_hold(address: SessionAddress) {
    if address.is_none() {
        return;
    }
    if let Ok(ctx) = smf_self().read() {
        address.end_hold(&ctx);
    }
}

impl Entry {
    fn new(pending: Pending) -> Self {
        Entry {
            unanswered: usize::from(pending.establishment.is_some()),
            pending,
            probe: false,
            in_flight: false,
            establishing: false,
            keeps_both: false,
            unreachable_since: Instant::now(),
        }
    }

    /// One establishment was answered.
    fn note(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Session(upf_seid) => self.add(upf_seid),
            Outcome::Refused => {}
            Outcome::Unclear => return,
        }
        self.unanswered = self.unanswered.saturating_sub(1);
        if self.unanswered == 0 {
            self.pending.establishment = None;
        }
    }

    fn add(&mut self, upf_seid: u64) {
        if !self.pending.upf_seids.contains(&upf_seid) {
            self.pending.upf_seids.push(upf_seid);
        }
    }

    fn is_over(&self) -> bool {
        !self.pending.away
            && self.pending.upf_seids.is_empty()
            && self.pending.establishment.is_none()
    }

    /// Whether a retry has something to send.
    fn is_due(&self) -> bool {
        !self.in_flight
            && !self.pending.away
            && (!self.pending.upf_seids.is_empty()
                || self.pending.establishment.is_some() && !self.keeps_both)
    }
}

/// Change the record of `smf_seid`, if there is one. It ends, and frees its address, once
/// the UPF has no session of it.
fn update(smf_seid: u64, change: impl FnOnce(&mut Entry)) {
    // Its record and its address.
    let _change = state_records::change();
    let ended = {
        let mut set = lock();
        let Some(entry) = set.get_mut(&smf_seid) else {
            return;
        };
        change(entry);
        if entry.is_over() {
            set.remove(&smf_seid)
        } else {
            None
        }
    };
    if let Some(entry) = ended {
        forget(&entry.pending);
        persist();
    }
}

/// What an ended record leaves to clear.
fn forget(p: &Pending) {
    pfcp_path::forget_session_peer(p.smf_seid);
    pfcp_path::forget_late_answers(p.smf_seid);
    end_hold(p.held());
}

/// What a UPF's answer to a Session Establishment says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// It has this session, by UP F-SEID.
    Session(u64),
    /// It has none.
    Refused,
    /// Neither.
    Unclear,
}

impl Outcome {
    fn of((kind, body): &PfcpAnswer) -> Self {
        if *kind != pfcp_message_type::SESSION_ESTABLISHMENT_RESPONSE {
            return Outcome::Unclear;
        }
        let upf_seid = find_ie(body, n4_build::pfcp_ie::F_SEID)
            .and_then(|v| Some(u64::from_be_bytes(v.get(1..9)?.try_into().ok()?)))
            .filter(|seid| *seid != 0);
        match (pfcp_path::parse_cause(body), upf_seid) {
            // TS 29.244 Table 8.2.1-1: 1 to 63 accept, 64 to 255 reject.
            (Some(1..=63), Some(seid)) => Outcome::Session(seid),
            (Some(64..), _) => Outcome::Refused,
            _ => Outcome::Unclear,
        }
    }
}

/// One Session Establishment, recorded from [`Self::begin`] until the caller has stored
/// the session ([`Self::established`]). Dropped before that, as when the UPF does not
/// answer or the caller goes away, it leaves the record: a session the UPF has, or may
/// have, is deleted.
#[must_use = "a session that is not `established` is deleted"]
pub struct Establishment {
    smf_seid: u64,
    client: Arc<PfcpClient>,
    /// [`Self::end`] deletes the session itself.
    ends: bool,
}

impl Establishment {
    /// `address`: the UE's, which waits with the session; an I-UPF's session has none.
    pub fn begin(
        client: &Arc<PfcpClient>,
        smf_seid: u64,
        address: impl Into<SessionAddress>,
        body: &[u8],
    ) -> Self {
        Self::begin_as(client, smf_seid, address.into(), body, false)
    }

    /// A session with no UE, which [`Self::end`] ends again.
    pub fn begin_probe(client: &Arc<PfcpClient>, smf_seid: u64, body: &[u8]) -> Self {
        Self::begin_as(client, smf_seid, SessionAddress::default(), body, true)
    }

    fn begin_as(
        client: &Arc<PfcpClient>,
        smf_seid: u64,
        address: SessionAddress,
        body: &[u8],
        probe: bool,
    ) -> Self {
        let address = hold(address);
        let hex = body.iter().map(|b| format!("{b:02x}")).collect();
        let mut entry = Entry::new(Pending {
            smf_seid,
            upf_seids: Vec::new(),
            establishment: Some(hex),
            upf: client.recovery_time_stamp_key(),
            address: address.v4,
            prefix: address.v6,
            away: false,
        });
        entry.probe = probe;
        entry.in_flight = true;
        entry.establishing = true;
        // An SMF-side SEID is not used twice, and an earlier attempt with it was refused.
        let earlier = lock().insert(smf_seid, entry);
        end_hold(earlier.map(|e| e.pending.held()).unwrap_or_default());
        persist();
        Self {
            smf_seid,
            client: client.clone(),
            ends: false,
        }
    }

    /// Sent once its record is on disk.
    pub async fn send(&self, body: &[u8]) -> Result<PfcpAnswer, PfcpRequestError> {
        let _ = crate::state_writer::written().await;
        let answer = self
            .client
            .session_request(
                pfcp_message_type::SESSION_ESTABLISHMENT_REQUEST,
                self.smf_seid,
                Some(0),
                body,
            )
            .await?;
        update(self.smf_seid, |e| e.note(Outcome::of(&answer)));
        Ok(answer)
    }

    /// The session is stored: it is the SM context's now. Persists both.
    pub fn established(self) {
        let _change = state_records::change();
        let entry = lock().remove(&self.smf_seid);
        end_hold(entry.map(|e| e.pending.held()).unwrap_or_default());
        persist();
    }

    /// Delete the session of a probe now. When the UPF does not confirm it, it is sent again,
    /// as every other deletion is.
    pub async fn end(mut self) {
        let client = self.client.clone();
        self.ends = true;
        drop(self);
        retry(&client).await;
    }
}

impl Drop for Establishment {
    fn drop(&mut self) {
        let left = lock().get_mut(&self.smf_seid).map(|e| {
            e.in_flight = false;
            e.establishing = false;
            (e.pending.clone(), e.probe)
        });
        let Some((left, probe)) = left else {
            return;
        };
        if self.ends {
            return;
        }
        if probe {
            return spawn_retry(&self.client);
        }
        log::warn!(
            "UPF {} {} a session for SEID {:#x} that no SM context has: it is deleted{}",
            left.upf,
            if left.upf_seids.is_empty() {
                "may have"
            } else {
                "has"
            },
            self.smf_seid,
            if !left.held().is_none() {
                ", and its address is not given out until then"
            } else {
                ""
            }
        );
        persist();
        if !left.upf_seids.is_empty() {
            spawn_retry(&self.client);
        }
    }
}

/// The UPF answered an establishment nobody waits for any more (#3169).
pub fn late_answer(client: &PfcpClient, smf_seid: u64, answer: &PfcpAnswer) {
    let outcome = Outcome::of(answer);
    log::info!(
        "UPF {}: late answer to the Session Establishment of SEID {smf_seid:#x}: {outcome:?}",
        client.recovery_time_stamp_key()
    );
    update(smf_seid, |e| e.note(outcome));
    if lock().get(&smf_seid).is_some_and(Entry::is_due) {
        spawn_retry(client);
    }
}

/// Hold `address` for a record, before it is recorded: a recorded one is always held.
fn hold(address: SessionAddress) -> SessionAddress {
    let handle = smf_self();
    let held = handle.read().map(|ctx| address.hold(&ctx));
    held.unwrap_or_default()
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
    pub fn begin(smf_seid: u64, upf_seid: u64, address: impl Into<SessionAddress>) -> Self {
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
        let address = hold(address.into());
        let mut set = lock();
        if let Some(entry) = set.get_mut(&smf_seid) {
            deletion.owner = !std::mem::replace(&mut entry.in_flight, true);
            entry.add(upf_seid);
            let extra = if entry.pending.held().is_none() {
                entry.pending.set_held(address);
                SessionAddress::default()
            } else {
                address
            };
            drop(set);
            end_hold(extra);
            return deletion;
        }
        let mut entry = Entry::new(Pending {
            smf_seid,
            upf_seids: vec![upf_seid],
            establishment: None,
            upf,
            address: address.v4,
            prefix: address.v6,
            away: false,
        });
        entry.in_flight = true;
        set.insert(smf_seid, entry);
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
        let _ = crate::state_writer::written().await;
        let recorded = |e: &Entry| e.pending.upf_seids.contains(&self.upf_seid);
        if !lock().get(&self.smf_seid).is_some_and(recorded) {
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
        match judge(self.smf_seid, self.upf_seid, &answer) {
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
                (e.pending.upf.clone(), !e.pending.held().is_none())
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
fn judge(smf_seid: u64, upf_seid: u64, (kind, body): &PfcpAnswer) -> Answer {
    let confirmed = || update(smf_seid, |e| e.pending.upf_seids.retain(|s| *s != upf_seid));
    if *kind != pfcp_message_type::SESSION_DELETION_RESPONSE {
        let why = format!("unexpected PFCP response type {kind} to Session Deletion");
        return Answer::Refused(why, false);
    }
    match pfcp_path::parse_cause(body) {
        Some(pfcp_cause::REQUEST_ACCEPTED) => {
            confirmed();
            crate::usage_mon::on_session_deleted(smf_seid, body);
            Answer::Deleted
        }
        Some(cause) => {
            let gone = restoration::cause_means_session_gone(cause);
            if gone {
                confirmed();
                crate::usage_mon::on_session_deleted(smf_seid, &[]);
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

/// The records of `client`'s UPF that an end of its association ends. An establishment still
/// being sent may make its session after it.
fn is_lost(e: &Entry, upf: &str) -> bool {
    e.pending.upf == upf && !(e.establishing && e.pending.establishment.is_some())
}

/// The association with `client`'s UPF has ended, and with it the sessions: they need no
/// deletion. A prefix stays held until [`associated_anew`].
pub fn sessions_lost(client: &PfcpClient, why: &str) {
    let key = client.recovery_time_stamp_key();
    let _change = state_records::change();
    let with_prefix: Vec<Pending> = lock()
        .values_mut()
        .filter(|e| is_lost(e, &key) && e.pending.prefix.is_some() && !e.pending.away)
        .map(|e| {
            let before = e.pending.clone();
            e.pending.away = true;
            e.pending.address = None;
            e.pending.establishment = None;
            e.pending.upf_seids.clear();
            e.unanswered = 0;
            Pending {
                prefix: None,
                ..before
            }
        })
        .collect();
    with_prefix.iter().for_each(forget);
    let n = with_prefix.len() + end_all(|e| is_lost(e, &key) && !e.pending.away);
    if !with_prefix.is_empty() {
        persist();
    }
    if n > 0 {
        log::info!("UPF {key}: {why}; {n} session(s) no SM context has are gone with it");
    }
}

/// Hold the prefixes of the sessions `lost` with `client`'s UPF until [`associated_anew`]. Call
/// it before they are released.
pub fn keep_prefixes(client: &PfcpClient, lost: &crate::restoration::SessionScope) {
    let upf = client.recovery_time_stamp_key();
    let prefixes: Vec<(u64, Ipv6Addr)> = {
        let ctx = smf_self();
        let Ok(ctx) = ctx.read() else { return };
        let bindings = ctx.policy_bindings.read();
        let of = |r: &String| bindings.as_ref().ok()?.get(r)?.ue_ipv6;
        let in_5gs = lost.refs.iter();
        let in_5gs = in_5gs.filter_map(|r| Some((crate::smf_n4_seid_in(&ctx, r), of(r)?)));
        // #3542
        let in_eps = lost.epc_sess_ids.iter().filter_map(|id| {
            let sess = ctx.sess_find_by_id(*id)?;
            Some((sess.smf_n4_seid, sess.address().v6?))
        });
        in_5gs.chain(in_eps).collect()
    };
    for (smf_seid, prefix) in &prefixes {
        let held = hold(SessionAddress {
            v4: None,
            v6: Some(*prefix),
        });
        let mut set = lock();
        if set.contains_key(smf_seid) || held.is_none() {
            drop(set);
            end_hold(held);
            continue;
        }
        let pending = Pending {
            smf_seid: *smf_seid,
            upf_seids: Vec::new(),
            establishment: None,
            upf: upf.clone(),
            address: None,
            prefix: held.v6,
            away: true,
        };
        set.insert(*smf_seid, Entry::new(pending));
    }
    if !prefixes.is_empty() {
        persist();
    }
}

/// `client`'s UPF has a new association. It has deleted the sessions of before, unless it
/// `retained` those that this SMF still knew.
pub fn associated_anew(client: &PfcpClient, retained: bool) {
    let key = client.recovery_time_stamp_key();
    let n = end_all(|e| is_lost(e, &key) && (e.pending.away || !retained));
    if n > 0 {
        log::info!("UPF {key}: a new association; {n} session(s) no SM context has are over");
    }
}

/// End every record `which` names, those being sent included. Returns how many.
fn end_all(which: impl Fn(&Entry) -> bool) -> usize {
    let _change = state_records::change();
    let ended: Vec<Pending> = {
        let mut set = lock();
        let seids: Vec<u64> = set
            .values()
            .filter(|e| which(e))
            .map(|e| e.pending.smf_seid)
            .collect();
        seids
            .iter()
            .filter_map(|s| set.remove(s))
            .map(|e| e.pending)
            .collect()
    };
    ended.iter().for_each(forget);
    if !ended.is_empty() {
        persist();
    }
    ended.len()
}

/// Settle `client`'s records, one after the other, all under the association it has now.
/// Stops when the UPF does not answer or the association changes.
pub async fn retry(client: &PfcpClient) {
    if !client.is_associated().await {
        return;
    }
    let generation = client.association_generation().await;
    let key = client.recovery_time_stamp_key();
    let due: Vec<u64> = lock()
        .values()
        .filter(|e| e.pending.upf == key && e.is_due())
        .map(|e| e.pending.smf_seid)
        .collect();
    for smf_seid in due {
        let taken = match lock().get_mut(&smf_seid).filter(|e| e.is_due()) {
            Some(e) => {
                e.in_flight = true;
                e.pending.clone()
            }
            None => continue,
        };
        let _free = InFlight(smf_seid);
        let settled = settle(client, generation, &taken).await;
        if let Err(e) = settled {
            log::warn!("UPF {key}: session deletions wait for the UPF ({e})");
            return;
        }
    }
}

/// Delete the sessions of `p`, and find those it does not know.
async fn settle(client: &PfcpClient, generation: u64, p: &Pending) -> Result<(), PfcpRequestError> {
    for upf_seid in &p.upf_seids {
        delete(client, generation, p.smf_seid, *upf_seid).await?;
    }
    // A late answer may have come meanwhile.
    let open = |e: &Entry| e.pending.establishment.clone();
    let body = lock().get(&p.smf_seid).and_then(open);
    match body.as_deref().and_then(from_hex) {
        Some(body) => ask_again(client, generation, p.smf_seid, &body).await,
        None => Ok(()),
    }
}

/// Send one Session Deletion of a retry. `true` when the UPF did not have the session.
async fn delete(
    client: &PfcpClient,
    generation: u64,
    smf_seid: u64,
    upf_seid: u64,
) -> Result<bool, PfcpRequestError> {
    let answer = client
        .session_request_within(
            generation,
            pfcp_message_type::SESSION_DELETION_REQUEST,
            smf_seid,
            Some(upf_seid),
            &n4_build::build_session_deletion_request(),
        )
        .await?;
    let key = client.recovery_time_stamp_key();
    // One that tries a UPF comes and goes now and then.
    let probe = lock().get(&smf_seid).is_some_and(|e| e.probe);
    let level = if probe {
        log::Level::Debug
    } else {
        log::Level::Info
    };
    Ok(match judge(smf_seid, upf_seid, &answer) {
        Answer::Refused(why, false) => {
            log::warn!("UPF {key}: SEID {upf_seid:#x} still not deleted: {why}");
            false
        }
        gone => {
            log::log!(level, "UPF {key}: SEID {upf_seid:#x} deleted on retry");
            matches!(gone, Answer::Refused(..))
        }
    })
}

/// Find out what the UPF made of an establishment it never answered (#3169), as the
/// module documentation says.
async fn ask_again(
    client: &PfcpClient,
    generation: u64,
    smf_seid: u64,
    body: &[u8],
) -> Result<(), PfcpRequestError> {
    let mut made = Vec::new();
    for _ in 0..2 {
        update(smf_seid, |e| e.unanswered += 1);
        let answer = client
            .session_request_within(
                generation,
                pfcp_message_type::SESSION_ESTABLISHMENT_REQUEST,
                smf_seid,
                Some(0),
                body,
            )
            .await?;
        let outcome = Outcome::of(&answer);
        update(smf_seid, |e| e.note(outcome));
        match outcome {
            Outcome::Session(upf_seid) => made.push(upf_seid),
            _ => break,
        }
    }
    let key = client.recovery_time_stamp_key();
    let [first, second] = made[..] else {
        log::warn!(
            "UPF {key}: an establishment without an answer (SEID {smf_seid:#x}) is still open; \
             asked again later"
        );
        for upf_seid in made {
            delete(client, generation, smf_seid, upf_seid).await?;
        }
        return Ok(());
    };
    if first == second || delete(client, generation, smf_seid, first).await? {
        log::info!("UPF {key}: only its latest session has the CP F-SEID {smf_seid:#x}");
        update(smf_seid, |e| {
            e.unanswered = 0;
            e.pending.establishment = None;
            e.pending.upf_seids = vec![second];
        });
    } else {
        log::warn!(
            "UPF {key} keeps sessions with the same CP F-SEID side by side, so it may still have \
             one for SEID {smf_seid:#x} that it never named. The session's address is not given \
             out until the UPF answers the establishment or loses its sessions"
        );
        update(smf_seid, |e| e.keeps_both = true);
    }
    delete(client, generation, smf_seid, second).await?;
    Ok(())
}

fn from_hex(hex: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = hex.chars().map(|c| Some(c.to_digit(16)? as u8)).collect();
    Some(
        digits?
            .chunks(2)
            .map(|d| d[0] << 4 | d.get(1).copied().unwrap_or(0))
            .collect(),
    )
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
    if !lock().values().any(|e| e.pending.upf == key && e.is_due()) {
        return;
    }
    let client = pfcp_path::n4_clients()
        .into_iter()
        .find(|c| c.recovery_time_stamp_key() == key);
    if let (Some(client), Ok(rt)) = (client, tokio::runtime::Handle::try_current()) {
        rt.spawn(async move { retry(&client).await });
    }
}

/// Drop the deletions of UPFs that are not configured any more: nothing can be sent to
/// them, and no session is served by them. Call it once the UPF pool is known.
pub fn drop_unconfigured() {
    let known: std::collections::HashSet<String> = pfcp_path::n4_clients()
        .iter()
        .map(|c| c.recovery_time_stamp_key())
        .collect();
    if known.is_empty() {
        return;
    }
    let n = end_all(|e| !known.contains(&e.pending.upf));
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
    let mut overdue: Vec<(String, SessionAddress)> = Vec::new();
    let _change = state_records::change();
    for e in lock().values_mut() {
        if associated.contains(&e.pending.upf) {
            e.unreachable_since = Instant::now();
        } else if e.unreachable_since.elapsed() >= limit {
            let held = e.pending.held();
            if !held.is_none() {
                e.pending.set_held(SessionAddress::default());
                overdue.push((e.pending.upf.clone(), held));
            }
        }
    }
    for (upf, address) in &overdue {
        log::warn!(
            "UPF {upf} has been away for {} s with a session deletion unconfirmed: the session's \
             address is free again ({HOLD_ENV})",
            limit.as_secs()
        );
        end_hold(*address);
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
            for client in pfcp_path::n4_clients() {
                crate::unknown_downlink::spawn_retry(&client);
            }
            if lock().is_empty() {
                continue;
            }
            if let Some(limit) = limit {
                free_overdue(limit);
            }
            // One task per UPF: a silent one costs its own time only.
            for client in pfcp_path::n4_clients() {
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
        .filter(|e| !e.pending.held().is_none())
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
    let set = lock();
    let durable = set.values().filter(|e| !e.probe);
    durable.map(|e| e.pending.clone()).collect()
}

/// Whether the UPF still has, or may have, the session `smf_seid` that no SM context has.
pub fn is_recorded(smf_seid: u64) -> bool {
    lock().contains_key(&smf_seid)
}

/// Restore them (boot). The caller has put the addresses back into `pool`; one that no
/// restored session has (`in_use`) was released already. A record with nothing left to
/// do would never end: it is dropped, and its address freed.
pub fn restore(
    pending: Vec<Pending>,
    ctx: &crate::context::SmfContext,
    in_use: impl Fn(SessionAddress) -> bool,
) {
    let mut set = lock();
    let mut waiting = 0;
    let mut upfs = std::collections::BTreeSet::new();
    for mut p in pending {
        let held = p.held().hold(ctx);
        p.set_held(held);
        if !in_use(held) {
            held.release(ctx);
        }
        let entry = Entry::new(p);
        if entry.is_over() {
            held.end_hold(ctx);
            continue;
        }
        if !held.is_none() {
            waiting += 1;
            upfs.insert(entry.pending.upf.clone());
        }
        set.insert(entry.pending.smf_seid, entry);
    }
    if waiting > 0 {
        log::warn!(
            "{waiting} session(s) of before the restart may still be at UPF(s) {upfs:?}: their UE \
             addresses are not given out until the UPF confirms the deletion or loses its sessions"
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
    let count = |which: fn(&Entry) -> bool| lock().values().filter(|e| which(e)).count();
    for (name, help, value) in [
        (
            "smf_n4_deletions_unconfirmed",
            "Sessions a UPF has or may have and no SM context has, until their deletion is \
             confirmed",
            count(|e| !e.establishing && !e.pending.away),
        ),
        (
            "smf_n4_establishments_unanswered",
            "Those of smf_n4_deletions_unconfirmed whose PFCP Session Establishment the UPF has \
             not answered",
            count(|e| !e.establishing && e.pending.establishment.is_some()),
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
    ctx: &crate::context::SmfContext,
) {
    lock().retain(|seid, e| {
        let kept = keep.contains(seid);
        if !kept {
            e.pending.held().end_hold(ctx);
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
            upf_seids: vec![0x99],
            establishment: Some("00ff".to_string()),
            upf: "upf.example:8805".to_string(),
            address: Some(ip),
            prefix: None,
            away: false,
        };
        let path = std::env::temp_dir().join(format!("smf-2658-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut before = SmfContext::new().into_global_for_test();
        before.init(64, 256, 512);
        before.set_state_file(path.clone()).unwrap();
        assert!(before.ipv4_pool.reserve(ip));
        restore(vec![pending.clone()], &before, |_| false);
        before.persist_now();
        retain_for_test(&Default::default(), &before);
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

        // #3169: a record as written before it, and one with nothing left to do.
        let old = |json| serde_json::from_value::<Pending>(json).unwrap();
        let json = serde_json::json!({ "smfSeid": 7, "upfSeid": 0x99, "upf": "u", "address": ip });
        restore(vec![old(json)], &after, |_| false);
        assert_eq!(snapshot()[0].upf_seids, [0x99]);
        lock().clear();
        after.ipv4_pool.end_hold(ip);
        assert!(after.ipv4_pool.reserve(ip));
        let json = serde_json::json!({ "smfSeid": 7, "upf": "u", "address": ip });
        restore(vec![old(json)], &after, |_| false);
        assert!(snapshot().is_empty(), "it is over");
        assert!(after.ipv4_pool.reserve(ip), "and its address free");
    }

    /// #3542: an address that waits is named in the log: at the restart, each time the UPF does
    /// not answer the deletion, and when no other one is left.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_upf_that_does_not_answer_is_in_the_log_3542() {
        use pfcp_path::stand_in;
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = SeededState::track();
        assert!(nextgcore_core::test_log::init());
        smf_context_init(64, 256, 512);
        let brief = Duration::from_millis(20);
        let (_, silent) = stand_in::client_with_silent_peer().await;
        let own = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let to = silent.local_addr().unwrap();
        let client =
            PfcpClient::new(own, to, [127, 0, 0, 1]).with_deletion_timer_for_test(brief, 1);
        let upf = client.recovery_time_stamp_key();
        let ip = Ipv4Addr::new(10, 45, 9, 107);
        let pending = Pending {
            smf_seid: 0x3542,
            upf_seids: vec![0x99],
            establishment: None,
            upf: upf.clone(),
            address: Some(ip),
            prefix: None,
            away: false,
        };
        let watch = nextgcore_core::test_log::watch(upf);
        let said = |what: &str| {
            let lines = watch.records();
            lines.iter().filter(|l| l.contains(what)).count()
        };
        {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            assert!(ctx.ipv4_pool.reserve(ip));
            restore(vec![pending], &ctx, |_| false);
        }
        assert_eq!(said("1 session(s) of before the restart"), 1);

        for n in 1..=2 {
            // The silence before has ended the association.
            client.set_assoc_state_for_test(true, None, None).await;
            retry(&client).await;
            assert_eq!(said("session deletions wait for the UPF"), n);
            assert!(!is_free(ip), "the UPF may still have the session");
        }
        log_held_addresses(1);
        assert_eq!(said("are not given out: UPF(s)"), 1);
    }

    /// #2668: nor the prefix of a UPF that is lost. It rests from the next association, also
    /// one that keeps sessions.
    #[tokio::test]
    async fn a_restart_keeps_the_prefixes_of_a_lost_upf_2668() {
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        let _seeded = SeededState::track();
        let upf = pfcp_path::stand_in::associated_upf().await;
        let prefix: Ipv6Addr = "2001:db8:7:5::".parse().unwrap();
        let away = Pending {
            smf_seid: 0x2668,
            upf_seids: Vec::new(),
            establishment: None,
            upf: upf.client.recovery_time_stamp_key(),
            address: None,
            prefix: Some(prefix),
            away: true,
        };
        let subnet = serde_yaml::from_str::<Vec<_>>("[{subnet: '2001:db8:7::/48'}]").unwrap();
        let subnets = crate::address_pools::parse(&subnet, true).unwrap().1;
        let path = std::env::temp_dir().join(format!("smf-2668-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let context = || {
            let mut ctx = SmfContext::new().into_global_for_test();
            ctx.init(64, 256, 512);
            ctx.ipv6_pool = crate::ipv6_pools::Ipv6Pools::new(&subnets);
            ctx.set_state_file(path.clone()).unwrap();
            ctx
        };
        let before = context();
        assert!(before.ipv6_pool.reserve(prefix));
        restore(vec![away.clone()], &before, |_| false);
        before.persist_now();
        lock().clear();

        let mut after = context();
        let _ = std::fs::remove_file(&path);
        assert_eq!(snapshot(), vec![away]);
        assert!(after.ipv6_pool.resting().is_empty());
        assert!(!after.ipv6_pool.reserve(prefix), "still held");
        let pool = std::mem::take(&mut after.ipv6_pool);
        let ctx = smf_self();
        let own = std::mem::replace(&mut ctx.write().unwrap().ipv6_pool, pool);
        associated_anew(&upf.client, true);
        assert!(snapshot().is_empty());
        let used = std::mem::replace(&mut ctx.write().unwrap().ipv6_pool, own);
        let resting = used.resting();
        assert_eq!(resting.first().map(|r| r.0), Some(prefix));
    }
}
