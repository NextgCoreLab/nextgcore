//! DCCF global context and subscription registry
//!
//! Tracks:
//! - Data subscriptions (consumers subscribing to network events)
//! - Producer subscriptions held on their behalf
//! - Fan-out state (which consumer URIs should receive a given notification)

use nextgcore_sbi::callback_auth::CallbackToken;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::watch;

use crate::data_mgmt::{DataManagementSubsc, DataSource, SubscriptionScope};

/// A registered data-management subscription (#112).
///
/// Before this it was `(id, notify_uri)` and nothing else: the correlation id was
/// never stored, and neither was what the consumer had actually subscribed TO —
/// which is why the fan-out could not be keyed on anything.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DccfSubscription {
    /// Subscription ID (UUID), the resource key.
    pub id: String,
    /// What this subscription covers — the fan-out key.
    pub scope: SubscriptionScope,
    /// The subscription resource, with the consumer's callback URI and correlation ID.
    pub resource: DataManagementSubsc,
    /// #1909: the verified NF Instance ID of the consumer that created the
    /// subscription (`nextgcore_sbi::owner_binding`), the only one that may
    /// read, replace or delete it. Never the self-declared `nfId`. `None` when
    /// created with no verified identity (`dev`).
    pub owner: Option<String>,
    /// #3321: the DCCF that transferred it here, while its consumer has not used it yet.
    /// There is no `owner` then ([`crate::transfer`]).
    #[serde(default)]
    pub transferred_by: Option<String>,
    /// #2906: how the consent of its users was checked.
    #[serde(default)]
    pub consent: crate::consent::Checked,
}

/// A producer `EventExposure` subscription the DCCF created on consumers' behalf
/// (#112, TS 23.288 §5A.2 — the coordination the DCCF exists to perform).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProducerSubscription {
    /// The data specification and target this producer subscription covers. Two
    /// consumers with the same one share the producer subscription, which is the
    /// de-duplication that reduces producer load.
    pub scope: SubscriptionScope,
    /// Producer NF instance the subscription was created on.
    pub producer_id: String,
    /// Resource URI returned by the producer, used to delete it later. `None`
    /// while the create is in flight.
    pub resource_uri: Option<String>,
    /// The token in the `notificationURI` handed to the producer (#1518): only a
    /// notification presenting it is fanned out, and only to this subscription's
    /// consumers.
    pub notify_token: CallbackToken,
    /// Which claim created this entry (#1747 review): a late record or abandon of an
    /// earlier claim of the same scope never acts on it.
    #[serde(skip)]
    pub claim_seq: u64,
    /// Told `true` once the producer has created it; dropped with the entry when
    /// the create fails (#2899). Consumers that joined in flight wait on it.
    #[serde(skip)]
    pub created: Arc<watch::Sender<bool>>,
    /// Consumer subscription ids currently relying on it. The producer
    /// subscription is removed when this empties — refcounting, so one
    /// consumer's unsubscribe cannot cut off another's data.
    pub consumers: HashSet<String>,
}

/// Subscriptions with the producer subscriptions they rely on: what the state file has, and
/// what a shutdown ends.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Held {
    pub subscriptions: Vec<DccfSubscription>,
    pub producers: Vec<ProducerSubscription>,
}

/// DCCF process-wide context
struct DccfContext {
    /// Active data subscription IDs (Ndccf_DataManagement)
    subscriptions: HashSet<String>,
    /// Subscription metadata (ID -> callback URI)
    subscription_map: HashMap<String, DccfSubscription>,
    /// Producer subscriptions the DCCF holds on consumers' behalf, keyed by a
    /// canonical form of their scope (#112).
    producer_subs: HashMap<String, ProducerSubscription>,
    /// Maximum allowed subscriptions
    max_subscriptions: usize,
    /// Total notifications fanned out
    fanout_count: u64,
}

static CONTEXT: OnceLock<Mutex<DccfContext>> = OnceLock::new();

/// The ONE lock serialising every test that touches process-global DCCF state
/// (#112).
///
/// This module and `main.rs`'s `data_management_tests` both mutate the same
/// `CONTEXT` singleton — the subscription map, the producer-subscription registry
/// and `fanout_count`. They previously had a private guard each, which is two
/// disjoint agreements about the same variable: `data_management_tests` clears the
/// subscription map between cases and would do so while a `context::tests` case
/// held a subscription it was about to assert on. One green run proved nothing;
/// the failure was order-dependent.
///
/// It also guards the process-global coordination switch, `coordination.rs`'s
/// `COORDINATION_ENABLED` and `COORDINATION_CONFIG`, which tests flip with
/// `coordination::set_coordination_for_test` (#1785, #1822 item 3): the
/// data-management tests switch coordination on under this lock, and
/// `coordination_is_off_by_default` switched it off without the lock, mid-way
/// through their coordination. `set_coordination_for_test` panics when this lock
/// is free.
///
/// A single lock is the fix, not a second one. `unwrap_or_else(|e| e.into_inner())`
/// at every acquisition, so one panicking test does not poison the rest.
pub static GLOBAL_TEST_LOCK: Mutex<()> = Mutex::new(());

fn ctx() -> &'static Mutex<DccfContext> {
    CONTEXT.get().expect("value expected")
}

/// Initialize the DCCF context (call once at startup).
pub fn dccf_context_init(max_subscriptions: usize) {
    CONTEXT.get_or_init(|| {
        Mutex::new(DccfContext {
            subscriptions: HashSet::new(),
            subscription_map: HashMap::new(),
            producer_subs: HashMap::new(),
            max_subscriptions,
            fanout_count: 0,
        })
    });
}

// ---------------------------------------------------------------------------
// Subscription management (Ndccf_DataManagement_Subscribe)
// ---------------------------------------------------------------------------

/// Registers a new subscription with an optional consumer callback URI.
/// Returns false if capacity is exhausted.
pub fn dccf_context_add_subscription(sub_id: String) -> bool {
    dccf_context_add_subscription_with_uri(sub_id, String::new())
}

/// Registers a new subscription with a consumer callback URI.
/// Returns false if capacity is exhausted.
///
/// Kept for the pre-#112 tests. A
/// subscription registered this way has an EMPTY scope, so it receives nothing
/// from the keyed fan-out — see `dccf_context_fanout_notify`.
pub fn dccf_context_add_subscription_with_uri(sub_id: String, notify_uri: String) -> bool {
    dccf_context_store_subscription(DccfSubscription {
        id: sub_id,
        scope: SubscriptionScope::default(),
        resource: DataManagementSubsc {
            notif_uri: notify_uri,
            ..Default::default()
        },
        owner: None,
        transferred_by: None,
        consent: Default::default(),
    })
}

/// Store a fully-populated subscription record (#112). Returns false when
/// capacity is exhausted. A `PUT` goes through [`dccf_context_replace_subscription`].
pub fn dccf_context_store_subscription(sub: DccfSubscription) -> bool {
    let mut c = ctx().lock().unwrap();
    let replacing = c.subscriptions.contains(&sub.id);
    if !replacing && c.subscriptions.len() >= c.max_subscriptions {
        log::warn!(
            "[DCCF] subscription capacity exhausted ({})",
            c.max_subscriptions
        );
        return false;
    }
    if sub.scope.events.is_empty() {
        // The handler refuses such a request (#3279). Delivering to it is the
        // disclosure defect #112 names.
        log::warn!(
            "[DCCF] subscription {} names no event: it gets nothing",
            log_id(&sub.id)
        );
    }
    c.subscription_map.insert(sub.id.clone(), sub.clone());
    c.subscriptions.insert(sub.id);
    true
}

/// What became of a replacement.
#[derive(Debug, PartialEq, Eq)]
pub enum Replacement {
    /// The record is the new one.
    Done,
    /// The subscription was deleted meanwhile.
    Gone,
    /// Another update was applied meanwhile.
    Changed,
    /// It belongs to another NF meanwhile (#3321).
    Taken,
}

impl DccfSubscription {
    /// Whether it is still in the hands that it was in when `seen` was read.
    fn held_as(&self, seen: &Self) -> bool {
        self.owner == seen.owner && self.transferred_by == seen.transferred_by
    }
}

/// How a log line names a subscription: the ID of one that was transferred is a secret until
/// its consumer uses it (#3321). The same in all lines of this process.
pub fn log_id(sub_id: &str) -> String {
    static KEY: OnceLock<std::collections::hash_map::RandomState> = OnceLock::new();
    let key = KEY.get_or_init(Default::default);
    let hash = std::hash::BuildHasher::hash_one(key, sub_id);
    format!("#{:08x}", hash as u32)
}

/// Replace a subscription that still exists, with the scope and the owner of `seen`, in one
/// step (#2908): a `PUT` never brings a deleted subscription back.
pub fn dccf_context_replace_subscription(
    seen: &DccfSubscription,
    sub: DccfSubscription,
) -> Replacement {
    let mut c = ctx().lock().unwrap();
    match c.subscription_map.get_mut(&sub.id) {
        None => Replacement::Gone,
        Some(stored) if !stored.held_as(seen) => Replacement::Taken,
        Some(stored) if stored.scope != seen.scope => Replacement::Changed,
        Some(stored) => {
            *stored = sub;
            drop(c);
            crate::state::changed();
            Replacement::Done
        }
    }
}

/// The stored record for a subscription id.
pub fn dccf_context_get_subscription(sub_id: &str) -> Option<DccfSubscription> {
    ctx().lock().unwrap().subscription_map.get(sub_id).cloned()
}

/// Removes a subscription.  Returns true if it existed.
pub fn dccf_context_remove_subscription(sub_id: &str) -> bool {
    let mut c = ctx().lock().unwrap();
    c.subscription_map.remove(sub_id);
    let removed = c.subscriptions.remove(sub_id);
    drop(c);
    if removed {
        crate::state::changed();
    }
    removed
}

/// Remove a subscription for the NF that may do so as of `seen`, in one step.
pub fn dccf_context_remove_held(seen: &DccfSubscription) -> Replacement {
    let mut c = ctx().lock().unwrap();
    match c.subscription_map.get(&seen.id) {
        None => return Replacement::Gone,
        Some(stored) if !stored.held_as(seen) => return Replacement::Taken,
        Some(_) => {}
    }
    c.subscription_map.remove(&seen.id);
    c.subscriptions.remove(&seen.id);
    drop(c);
    crate::state::changed();
    Replacement::Done
}

/// Remove the subscriptions for which `ends` holds, and return them.
pub fn dccf_context_take_where(ends: impl Fn(&DccfSubscription) -> bool) -> Vec<DccfSubscription> {
    let mut c = ctx().lock().unwrap();
    let all = c.subscription_map.values();
    let ended: Vec<_> = all.filter(|s| ends(s)).cloned().collect();
    for sub in &ended {
        c.subscription_map.remove(&sub.id);
        c.subscriptions.remove(&sub.id);
    }
    drop(c);
    if !ended.is_empty() {
        crate::state::changed();
    }
    ended
}

/// All subscriptions.
pub fn dccf_context_subscriptions() -> Vec<DccfSubscription> {
    let c = ctx().lock().unwrap();
    c.subscription_map.values().cloned().collect()
}

/// What is to be kept: the producer subscriptions that were created, and the subscriptions
/// that one of them serves. Another subscription is still being made, and its consumer has
/// no answer yet.
pub fn dccf_context_held() -> Held {
    let c = ctx().lock().unwrap();
    let created = |p: &&ProducerSubscription| p.resource_uri.is_some();
    let producers: Vec<_> = c.producer_subs.values().filter(created).cloned().collect();
    let served = |s: &&DccfSubscription| {
        let mut own = producers.iter().filter(|p| p.scope == s.scope);
        own.any(|p| p.consumers.contains(&s.id))
    };
    let subscriptions = c
        .subscription_map
        .values()
        .filter(served)
        .cloned()
        .collect();
    Held {
        subscriptions,
        producers,
    }
}

/// Take back what [`dccf_context_held`] gave before a restart. Returned are the producer
/// subscriptions that no subscription uses: an update was cut off.
pub fn dccf_context_restore(held: Held) -> Held {
    let mut c = ctx().lock().unwrap();
    for sub in held.subscriptions {
        c.subscriptions.insert(sub.id.clone());
        c.subscription_map.insert(sub.id.clone(), sub);
    }
    let mut unused = Vec::new();
    for mut producer in held.producers {
        let subs = &c.subscription_map;
        let scope = &producer.scope;
        producer
            .consumers
            .retain(|id| subs.get(id).is_some_and(|sub| sub.scope == *scope));
        if producer.consumers.is_empty() {
            unused.push(producer);
            continue;
        }
        producer.claim_seq = CLAIM_SEQ.fetch_add(1, Ordering::Relaxed);
        producer.created.send_replace(true);
        c.producer_subs.insert(scope_key(&producer.scope), producer);
    }
    log::info!(
        "[DCCF] restored {} subscription(s) and {} at producers",
        c.subscriptions.len(),
        c.producer_subs.len()
    );
    Held {
        subscriptions: Vec::new(),
        producers: unused,
    }
}

/// Remove everything and return it.
pub fn dccf_context_take_all() -> Held {
    let mut c = ctx().lock().unwrap();
    c.subscriptions.clear();
    Held {
        subscriptions: c.subscription_map.drain().map(|(_, sub)| sub).collect(),
        producers: c.producer_subs.drain().map(|(_, sub)| sub).collect(),
    }
}

/// Returns true if the subscription exists.
pub fn dccf_context_has_subscription(sub_id: &str) -> bool {
    ctx().lock().unwrap().subscriptions.contains(sub_id)
}

/// Every active subscription id.
///
/// Exists so a test can clear the process-global registry between cases: the
/// context is a `OnceLock`, so one instance is shared across the whole test
/// binary and a stale subscription from a sibling test changes another test's
/// fan-out count.
pub fn dccf_context_subscription_ids() -> Vec<String> {
    ctx()
        .lock()
        .unwrap()
        .subscriptions
        .iter()
        .cloned()
        .collect()
}

/// Returns the number of active subscriptions.
pub fn dccf_context_subscription_count() -> usize {
    ctx().lock().unwrap().subscriptions.len()
}

// ---------------------------------------------------------------------------
// Fan-out (Ndccf_DataManagement_Notify)
// ---------------------------------------------------------------------------

// The notify path fans out with [`dccf_context_fanout_for_token`], below.

/// Pre-#112 unkeyed fan-out, retained only for the tests that
/// predate scoping. Returns every subscriber with a callback URI.
///
/// Not used by the `Ndccf_DataManagement` notify path any more — that is
/// [`dccf_context_fanout_for_token`]. Left as `cfg(test)` so it cannot be
/// reintroduced into production by accident.
#[cfg(test)]
pub fn dccf_context_fanout_notify(body: &str) -> Vec<(String, String)> {
    let mut c = ctx().lock().unwrap();
    let targets: Vec<(String, String)> = c
        .subscription_map
        .values()
        .filter(|s| !s.resource.notif_uri.is_empty())
        .map(|s| (s.id.clone(), s.resource.notif_uri.clone()))
        .collect();
    c.fanout_count += targets.len() as u64;
    log::debug!(
        "[DCCF] fanout: {} subscribers ({} with callback URI), body_len={}, total_fanout={}",
        c.subscriptions.len(),
        targets.len(),
        body.len(),
        c.fanout_count,
    );
    targets
}

// ---------------------------------------------------------------------------
// #112: producer-subscription coordination (TS 23.288 §5A.2)
// ---------------------------------------------------------------------------

/// The key of a producer subscription: the target and the whole data
/// specification (#2898). Keyed on the events and the target alone, a consumer got
/// the data of the UE another one had asked for. It names UEs: never log it.
fn scope_key(scope: &SubscriptionScope) -> String {
    let own = scope.own.as_deref().unwrap_or("");
    let target = scope.target.as_deref().unwrap_or("");
    format!("{own}|{target}|{}", scope.spec)
}

/// Outcome of claiming a producer subscription for a consumer.
#[derive(Debug)]
pub enum ProducerClaim {
    /// An existing producer subscription covers this scope (created, or being
    /// created); it was reused and no producer signalling is needed. This is the
    /// de-duplication.
    Reused {
        /// The producer NF instance already subscribed to.
        producer_id: String,
        /// `true` once the producer has created it; closed when the create fails.
        created: watch::Receiver<bool>,
    },
    /// No producer subscription covered this scope. One is now held in flight for
    /// it, with this token (#1518), so a concurrent claim for the same scope reuses
    /// it rather than creating a second, and the producer's first notification is
    /// admitted even before its 201 arrives. The caller creates it and then calls
    /// [`dccf_context_record_producer_sub`], or [`dccf_context_abandon_producer_sub`]
    /// on failure.
    NeedsCreate {
        /// The token for the subscription's `notificationURI`.
        notify_token: CallbackToken,
        /// This claim, for [`dccf_context_record_producer_sub`] and
        /// [`dccf_context_abandon_producer_sub`].
        claim_seq: u64,
    },
    /// No producer subscription covers this scope and the consumer named no
    /// producer, so none can be created without guessing one.
    NoProducer,
}

/// Claim a producer subscription for `consumer_id` at `scope`, to be created on
/// `producer_id` when none covers the scope yet.
pub fn dccf_context_claim_producer_sub(
    consumer_id: &str,
    scope: &SubscriptionScope,
    producer_id: Option<&str>,
) -> ProducerClaim {
    let key = scope_key(scope);
    let mut c = ctx().lock().unwrap();
    match c.producer_subs.get_mut(&key) {
        Some(existing) => {
            existing.consumers.insert(consumer_id.to_string());
            log::info!(
                "[DCCF] reusing producer subscription on {} for {:?} ({} consumers)",
                existing.producer_id,
                existing.scope.events,
                existing.consumers.len()
            );
            let reused = ProducerClaim::Reused {
                producer_id: existing.producer_id.clone(),
                created: existing.created.subscribe(),
            };
            drop(c);
            crate::state::changed();
            reused
        }
        None => {
            let Some(producer_id) = producer_id else {
                return ProducerClaim::NoProducer;
            };
            let notify_token = CallbackToken::mint();
            let claim_seq = CLAIM_SEQ.fetch_add(1, Ordering::Relaxed);
            c.producer_subs.insert(
                key,
                ProducerSubscription {
                    scope: scope.clone(),
                    producer_id: producer_id.to_string(),
                    resource_uri: None,
                    notify_token: notify_token.clone(),
                    claim_seq,
                    created: Arc::new(watch::Sender::new(false)),
                    consumers: HashSet::from([consumer_id.to_string()]),
                },
            );
            ProducerClaim::NeedsCreate {
                notify_token,
                claim_seq,
            }
        }
    }
}

/// Record that the producer created the subscription claim `claim_seq` made for
/// `scope`. `false` when that claim is no longer held (its every consumer left
/// while the create was in flight, or a later claim of the scope replaced it): the
/// caller then deletes it at the producer.
pub fn dccf_context_record_producer_sub(
    scope: &SubscriptionScope,
    claim_seq: u64,
    resource_uri: String,
) -> bool {
    let key = scope_key(scope);
    let mut c = ctx().lock().unwrap();
    match c.producer_subs.get_mut(&key) {
        Some(entry) if entry.claim_seq == claim_seq && entry.resource_uri.is_none() => {
            log::info!(
                "[DCCF] created producer subscription on {} for {:?}",
                entry.producer_id,
                entry.scope.events
            );
            entry.resource_uri = Some(resource_uri);
            // Written before a consumer that waits for it gets its answer.
            let created = entry.created.clone();
            drop(c);
            crate::state::changed();
            created.send_replace(true);
            true
        }
        _ => false,
    }
}

/// The create of claim `claim_seq` for `scope` failed or was cancelled: forget the
/// entry, its token with it, if it is still that claim's and still in flight. The
/// consumers that wait for it are refused (#2899). Returns the consumer ids that
/// relied on it.
pub fn dccf_context_abandon_producer_sub(scope: &SubscriptionScope, claim_seq: u64) -> Vec<String> {
    let key = scope_key(scope);
    let mut c = ctx().lock().unwrap();
    let ours = c
        .producer_subs
        .get(&key)
        .is_some_and(|e| e.claim_seq == claim_seq && e.resource_uri.is_none());
    if !ours {
        return Vec::new();
    }
    c.producer_subs
        .remove(&key)
        .map(|e| e.consumers.into_iter().collect())
        .unwrap_or_default()
}

/// Whether a producer subscription, created or in flight, covers `scope`.
pub fn dccf_context_holds_producer_sub(scope: &SubscriptionScope) -> bool {
    ctx()
        .lock()
        .unwrap()
        .producer_subs
        .contains_key(&scope_key(scope))
}

/// Claim sequence numbers (#1747 review).
static CLAIM_SEQ: AtomicU64 = AtomicU64::new(1);

/// The consumer subscriptions a producer notification presented on `token` is
/// for (#1518): those of the producer subscription holding it, created or in
/// flight, that the notification's scope matches. `None` when no producer
/// subscription holds `token`. The caller performs the POSTs, because the context
/// lock must not be held across network I/O.
///
/// Matching is on `(events, target)` (#112); see [`SubscriptionScope::matches`]
/// for the rules, including why an indeterminate scope matches nothing. Before
/// #1518 any notification on the one token-less URI reached every consumer whose
/// scope it matched, whoever sent it.
pub fn dccf_context_fanout_for_token(
    token: &str,
    notif_scope: &SubscriptionScope,
    now: i64,
) -> Option<Vec<DccfSubscription>> {
    let mut c = ctx().lock().unwrap();
    // Every entry is compared, in constant time.
    let mut consumers = None;
    for p in c.producer_subs.values() {
        if p.notify_token.matches(token) {
            consumers = Some(p.consumers.clone());
        }
    }
    let consumers = consumers?;
    let targets: Vec<DccfSubscription> = c
        .subscription_map
        .values()
        .filter(|s| {
            consumers.contains(&s.id)
                && !s.resource.notif_uri.is_empty()
                && s.scope.matches(notif_scope)
                && s.resource.wants_data_of(now)
        })
        .cloned()
        .collect();
    c.fanout_count += targets.len() as u64;
    Some(targets)
}

/// The kind of source of the producer subscription holding `token`.
pub fn dccf_context_source_for_token(token: &str) -> Option<DataSource> {
    let c = ctx().lock().unwrap();
    let mut found = None;
    for p in c.producer_subs.values() {
        if p.notify_token.matches(token) {
            found = p.scope.source;
        }
    }
    found
}

/// The producer NF instance of the producer subscription holding `token` (#1518).
pub fn dccf_context_producer_for_token(token: &str) -> Option<String> {
    let c = ctx().lock().unwrap();
    let mut found = None;
    for p in c.producer_subs.values() {
        if p.notify_token.matches(token) {
            found = Some(p.producer_id.clone());
        }
    }
    found
}

/// Release every claim of a consumer whose subscription ended. Returns the producer
/// subscriptions to DELETE, those it was the last consumer of: refcounted, so one
/// consumer's unsubscribe cannot cut off another's data. More than one while a
/// `PUT` moves the consumer to another.
pub fn dccf_context_release_producer_subs(consumer_id: &str) -> Vec<ProducerSubscription> {
    let mut c = ctx().lock().unwrap();
    let keys: Vec<String> = c.producer_subs.keys().cloned().collect();
    let released: Vec<_> = keys
        .iter()
        .filter_map(|key| c.release(key, consumer_id))
        .collect();
    drop(c);
    if !released.is_empty() {
        crate::state::changed();
    }
    released
}

/// Release a consumer's claim of `scope`, unless its subscription has that scope
/// (#2902). Returns the producer subscription to DELETE, as
/// [`dccf_context_release_producer_subs`] does.
pub fn dccf_context_release_unused_claim(
    consumer_id: &str,
    scope: &SubscriptionScope,
) -> Option<ProducerSubscription> {
    let mut c = ctx().lock().unwrap();
    if c.subscription_map
        .get(consumer_id)
        .is_some_and(|sub| sub.scope == *scope)
    {
        return None;
    }
    let released = c.release(&scope_key(scope), consumer_id);
    drop(c);
    if released.is_some() {
        crate::state::changed();
    }
    released
}

impl DccfContext {
    fn release(&mut self, key: &str, consumer_id: &str) -> Option<ProducerSubscription> {
        let entry = self.producer_subs.get_mut(key)?;
        if !entry.consumers.remove(consumer_id) || !entry.consumers.is_empty() {
            return None;
        }
        let removed = self.producer_subs.remove(key)?;
        log::info!(
            "[DCCF] last consumer for {:?} on {} released",
            removed.scope.events,
            removed.producer_id
        );
        Some(removed)
    }
}

/// Test-only (#1755): the producer resource URI recorded for `scope`, once the
/// create has been committed.
#[cfg(test)]
pub fn dccf_context_producer_resource(scope: &SubscriptionScope) -> Option<String> {
    let c = ctx().lock().unwrap();
    c.producer_subs
        .values()
        .find(|p| &p.scope == scope)
        .and_then(|p| p.resource_uri.clone())
}

/// How many producer subscriptions the DCCF currently holds. The de-duplication
/// assertion: two overlapping consumers must leave this at 1.
pub fn dccf_context_producer_sub_count() -> usize {
    ctx().lock().unwrap().producer_subs.len()
}

/// Returns the total number of notification fan-outs performed.
pub fn dccf_context_fanout_count() -> u64 {
    ctx().lock().unwrap().fanout_count
}

/// Finalize the DCCF context (logs summary stats at shutdown).
pub fn dccf_context_final() {
    if let Some(ctx) = CONTEXT.get() {
        let c = ctx.lock().unwrap();
        log::info!(
            "[DCCF] final stats: subscriptions={} fanout_count={}",
            c.subscriptions.len(),
            c.fanout_count,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialises tests that touch the global DCCF context. Without this they
    /// race on subscriptions / fanout_count under cargo test's default parallel
    /// runner.
    ///
    /// #112: this is now the CRATE-WIDE lock, shared with `main.rs`'s
    /// `data_management_tests`, which also mutates the same singleton. A guard
    /// private to this module did not cover that.
    use super::GLOBAL_TEST_LOCK as TEST_GUARD;

    fn init() {
        let _ = CONTEXT.get_or_init(|| {
            Mutex::new(DccfContext {
                subscriptions: HashSet::new(),
                subscription_map: HashMap::new(),
                producer_subs: HashMap::new(),
                max_subscriptions: 16,
                fanout_count: 0,
            })
        });
    }

    #[test]
    fn test_subscription_lifecycle() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|p| p.into_inner());
        init();
        dccf_context_add_subscription("sub-1".into());
        assert!(dccf_context_has_subscription("sub-1"));
        assert!(dccf_context_remove_subscription("sub-1"));
        assert!(!dccf_context_has_subscription("sub-1"));
        assert!(!dccf_context_remove_subscription("sub-1")); // already gone
    }

    #[test]
    fn test_fanout_increments_by_subscriber_count() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|p| p.into_inner());
        init();
        // Clean up any subs left by other tests that may have a URI
        dccf_context_remove_subscription("sub-uri-1");
        dccf_context_remove_subscription("sub-a");
        dccf_context_remove_subscription("sub-b");
        let before = dccf_context_fanout_count();
        dccf_context_add_subscription("sub-a".into());
        dccf_context_add_subscription("sub-b".into());
        let targets = dccf_context_fanout_notify("{}");
        let after = dccf_context_fanout_count();
        // Both subs have no notify URI so no actual notifications are sent
        assert!(targets.is_empty());
        // Counter only counts actual notifications sent, so it stays the same
        assert_eq!(after, before);
        // Cleanup
        dccf_context_remove_subscription("sub-a");
        dccf_context_remove_subscription("sub-b");
    }

    #[test]
    fn test_fanout_with_callback_uris() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|p| p.into_inner());
        init();
        dccf_context_add_subscription_with_uri(
            "sub-uri-1".into(),
            "http://nwdaf:8080/notify".into(),
        );
        let targets = dccf_context_fanout_notify("{}");
        assert!(targets.iter().any(|(id, _)| id == "sub-uri-1"));
        // Cleanup so we don't pollute other tests
        dccf_context_remove_subscription("sub-uri-1");
    }
}
