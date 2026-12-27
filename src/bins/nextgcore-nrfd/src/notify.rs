//! Status notifications (TS 29.510 §5.2.2.6): who is told of a change to an NF
//! profile, and the queue each subscription is served from.

use crate::access::Access;
use crate::metrics::observe_dropped_notifications;
use crate::nnrf_build::{
    context_of, ConditionEvent, Notification, NotificationEventType, StatusEvent,
};
use crate::nnrf_handler::{
    nf_manager, visible_to, with_services_as, without_authorization_attributes, NfProfile,
    SubscriptionData,
};
use crate::sbi_path::{
    send_status_notification, subscription_accepts_event, subscription_accepts_profile_changes,
    subscription_matches, NotifySendResult,
};
use serde_json::{json, Value};
use std::cell::OnceCell;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Semaphore;

/// How many events wait for one subscription. Over it the oldest is dropped: the
/// later ones carry whole profiles. Our value.
const MAX_WAITING: usize = 64;

/// How many subscriptions have a queue at a time. A queue exists only while events wait
/// or are sent. One change gives each subscription it concerns a queue at once, so this
/// is far above the subscriptions of one core. Our value.
const MAX_QUEUES: usize = 16_384;

/// The bytes all notifications may take together. Subscribers share the text of one, so
/// it counts once. Over it the oldest go, for every subscriber that still waits for
/// them: the counts above alone would allow a profile of 1 MiB in each place. Our value.
const MAX_HELD: usize = 32 * 1024 * 1024;

/// The bytes, in KiB, of the notifications that are being sent at one time. Each request
/// has its own copy of the text, so here every subscriber counts. Our value, below
/// [`MAX_HELD`], as what is being sent cannot be dropped.
const MAX_SENDING_KIB: usize = 8 * 1024;

/// The waits before the second and the third try of one notification.
const WAITS: [Duration; 2] = [Duration::from_millis(500), Duration::from_secs(1)];

/// Tell each subscriber concerned that the profile of an NF changed from `before` to
/// `after` (`None`: not registered). Only queues, so it can be called while the
/// registry is held for the change, which keeps the events in order.
pub fn status_changed(before: Option<&NfProfile>, after: Option<&NfProfile>, server_uri: &str) {
    let change = ProfileChange::new(before, after);
    // The subscribers told of the same event in the same form get the same text.
    let mut written: Vec<((NotificationEventType, Option<ConditionEvent>, bool), _)> = Vec::new();
    for subscription in nf_manager().list_subscriptions() {
        let Some(event) = change.event_for(&subscription) else {
            continue;
        };
        let kind = (event.event, event.condition_event, subscription.service_map);
        let notification = match written.iter().find(|(k, _)| *k == kind) {
            Some((_, notification)) => Arc::clone(notification),
            None => {
                let new = Arc::new(Notification::new(&event, server_uri, &HELD));
                written.push((kind, Arc::clone(&new)));
                new
            }
        };
        enqueue(&subscription.id, notification);
    }
    drop(written);
    let dropped = trim(&mut queues(), &HELD, MAX_HELD);
    if dropped > 0 {
        observe_dropped_notifications(dropped);
        log::warn!(
            "{dropped} notifications are dropped, the oldest first: those that wait take \
             more than {MAX_HELD} bytes"
        );
    }
}

/// One change of one NF profile.
struct ProfileChange<'a> {
    before: Option<Side<'a>>,
    after: Option<Side<'a>>,
    /// The locations that differ, of the profiles as consumers read them: with the
    /// services as an array, and as a map.
    changed: [OnceCell<Vec<String>>; 2],
}

/// The profile on one side of a change.
struct Side<'a> {
    profile: &'a NfProfile,
    document: Value,
    /// Without the authorization attributes: with the services as an array, and as a
    /// map (TS 29.510 Table 6.1.6.2.16-1 NOTE 6).
    readable: [OnceCell<Arc<Value>>; 2],
}

impl<'a> Side<'a> {
    fn new(profile: &'a NfProfile) -> Self {
        Self {
            profile,
            document: profile.to_json(),
            readable: Default::default(),
        }
    }

    /// The profile as a subscriber gets it, its services as a map if `as_map`.
    fn readable(&self, as_map: bool) -> &Arc<Value> {
        self.readable[usize::from(as_map)].get_or_init(|| {
            let document = with_services_as(&self.document, as_map);
            Arc::new(without_authorization_attributes(&document))
        })
    }

    /// Whether the subscription covers the NF and its subscriber may see it. The rule
    /// is that of discovery (TS 29.510 §5.2.2.5.2). A subscriber that did not say its
    /// NF type is seen as none of the types a profile allows.
    fn seen_by(&self, subscription: &SubscriptionData) -> bool {
        subscription_matches(subscription, self.profile)
            && subscriber_may_see(subscription, &self.document)
    }

    /// What a subscriber that hears no more of the NF still gets: only what names it.
    fn identity(&self) -> Arc<Value> {
        let mut identity = json!({});
        for name in [
            "nfInstanceId",
            "nfType",
            "nfStatus",
            "fqdn",
            "ipv4Addresses",
            "ipv6Addresses",
        ] {
            if let Some(value) = self.document.get(name) {
                identity[name] = value.clone();
            }
        }
        Arc::new(identity)
    }
}

/// Whether the `allowedXXX` lists of the profile allow the subscriber, for the services its
/// condition names if it names any.
pub fn subscriber_may_see(subscription: &SubscriptionData, profile: &Value) -> bool {
    let services = match subscription.subscr_cond {
        Some(ref cond) => match cond.str_at("serviceName") {
            Some(name) => vec![name],
            None => cond.str_list_at("serviceNameList").unwrap_or_default(),
        },
        None => Vec::new(),
    };
    let nf_type = subscription.req_nf_type.as_deref().unwrap_or_default();
    let access = Access::new(profile, nf_type, &subscription.consumer);
    visible_to(profile, &services, &access)
}

impl<'a> ProfileChange<'a> {
    fn new(before: Option<&'a NfProfile>, after: Option<&'a NfProfile>) -> Self {
        Self {
            before: before.map(Side::new),
            after: after.map(Side::new),
            changed: Default::default(),
        }
    }

    /// The locations that differ, with the services as a map if `as_map`.
    fn changed(&self, as_map: bool) -> &[String] {
        self.changed[usize::from(as_map)].get_or_init(|| {
            let mut changed = Vec::new();
            if let (Some(b), Some(a)) = (&self.before, &self.after) {
                let (b, a) = (b.readable(as_map), a.readable(as_map));
                changed_locations(b, a, String::new(), &mut changed);
            }
            changed
        })
    }

    /// What `subscription` is told, if anything.
    fn event_for(&self, subscription: &SubscriptionData) -> Option<StatusEvent> {
        let seen = |side: &Option<Side<'_>>| side.as_ref().is_some_and(|s| s.seen_by(subscription));
        let as_map = subscription.service_map;
        let (event, condition_event, nf_profile) = match (&self.before, &self.after) {
            (None, Some(after)) if seen(&self.after) => (
                NotificationEventType::NfRegistered,
                None,
                Some(Arc::clone(after.readable(as_map))),
            ),
            (Some(_), None) if seen(&self.before) => {
                (NotificationEventType::NfDeregistered, None, None)
            }
            (Some(before), Some(after)) => {
                let (condition_event, profile) = match (seen(&self.before), seen(&self.after)) {
                    (true, true)
                        if !self.changed(as_map).is_empty()
                            && subscription_accepts_profile_changes(
                                subscription,
                                self.changed(as_map),
                            ) =>
                    {
                        (None, Arc::clone(after.readable(as_map)))
                    }
                    (false, true) => (
                        Some(ConditionEvent::NfAdded),
                        Arc::clone(after.readable(as_map)),
                    ),
                    (true, false) => (Some(ConditionEvent::NfRemoved), before.identity()),
                    _ => return None,
                };
                (
                    NotificationEventType::NfProfileChanged,
                    condition_event,
                    Some(profile),
                )
            }
            _ => return None,
        };
        if !subscription_accepts_event(subscription, event) {
            return None;
        }
        let nf = self.after.as_ref().or(self.before.as_ref())?;
        Some(StatusEvent {
            event,
            condition_event,
            nf_instance_id: nf.profile.nf_instance_id.clone(),
            nf_profile,
        })
    }
}

/// The JSON Pointers at which `b` differs from `a`: the members added, removed or
/// changed. An array of another length differs as a whole.
fn changed_locations(a: &Value, b: &Value, at: String, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let below = |name: &str| format!("{at}/{}", name.replace('~', "~0").replace('/', "~1"));
            for (name, old) in x {
                match y.get(name) {
                    Some(new) => changed_locations(old, new, below(name), out),
                    None => out.push(below(name)),
                }
            }
            out.extend(y.keys().filter(|n| !x.contains_key(*n)).map(|n| below(n)));
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (old, new)) in x.iter().zip(y).enumerate() {
                changed_locations(old, new, format!("{at}/{i}"), out);
            }
        }
        _ if a != b => out.push(at),
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------------

/// The notifications that wait or are being sent, by subscription ID. An entry is there
/// while a task works the queue off. The lock is never held over an await.
static QUEUES: LazyLock<Mutex<Waiting>> = LazyLock::new(Mutex::default);

type Waiting = HashMap<String, VecDeque<Arc<Notification>>>;

/// The bytes of the notifications that exist ([`MAX_HELD`]).
static HELD: AtomicUsize = AtomicUsize::new(0);

/// What may still be sent at once, in KiB ([`MAX_SENDING_KIB`]).
static SENDING: Semaphore = Semaphore::const_new(MAX_SENDING_KIB);

fn queues() -> MutexGuard<'static, Waiting> {
    QUEUES.lock().unwrap_or_else(|e| e.into_inner())
}

/// What became of an event that was to be queued.
#[derive(Debug, PartialEq, Eq)]
enum Queued {
    /// In a new queue, which needs a task.
    First,
    /// Behind others.
    Behind,
    /// Behind others, and the oldest of them was dropped for it.
    OldestDropped,
    /// Not queued: [`MAX_QUEUES`].
    Dropped,
}

fn put(queues: &mut Waiting, subscription_id: &str, event: Arc<Notification>) -> Queued {
    if let Some(waiting) = queues.get_mut(subscription_id) {
        let full = waiting.len() >= MAX_WAITING;
        if full {
            waiting.pop_front();
        }
        waiting.push_back(event);
        return if full {
            Queued::OldestDropped
        } else {
            Queued::Behind
        };
    }
    if queues.len() >= MAX_QUEUES {
        return Queued::Dropped;
    }
    queues.insert(subscription_id.to_string(), VecDeque::from([event]));
    Queued::First
}

/// Drop the oldest notifications until those that exist take at most `limit` bytes.
/// Each goes from every queue it waits in, as only then its text goes. Numbers rise
/// within a queue, so the oldest one of all is at the front wherever it is. Returns how
/// many places in queues were given up.
fn trim(queues: &mut Waiting, held: &AtomicUsize, limit: usize) -> u64 {
    let mut dropped = 0;
    while held.load(Ordering::Relaxed) > limit {
        let fronts = queues.values().filter_map(VecDeque::front);
        let Some(oldest) = fronts.map(|n| n.number).min() else {
            break;
        };
        for waiting in queues.values_mut() {
            if waiting.front().is_some_and(|n| n.number == oldest) {
                waiting.pop_front();
                dropped += 1;
            }
        }
    }
    dropped
}

fn enqueue(subscription_id: &str, event: Arc<Notification>) {
    enqueue_under(subscription_id, event, &SENDING);
}

/// [`enqueue`] with the limit of what is sent at once, so a test can set a small one.
fn enqueue_under(subscription_id: &str, event: Arc<Notification>, sending: &'static Semaphore) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        log::error!("subscription {subscription_id} is not notified: no async runtime");
        return;
    };
    let queued = put(&mut queues(), subscription_id, event);
    match queued {
        Queued::First => {
            let queue = Queue {
                subscription_id: subscription_id.to_string(),
                sending,
                ended: false,
            };
            runtime.spawn(queue.work_off());
        }
        Queued::Behind => {}
        Queued::OldestDropped => {
            observe_dropped_notifications(1);
            log::warn!(
                "subscription {subscription_id}: {MAX_WAITING} notifications wait; the oldest \
                 is dropped"
            );
        }
        Queued::Dropped => {
            observe_dropped_notifications(1);
            log::warn!(
                "subscription {subscription_id}: a notification is dropped, as {MAX_QUEUES} \
                 other subscriptions have some that wait"
            );
        }
    }
}

/// The task's hold on the queue of one subscription.
struct Queue {
    subscription_id: String,
    sending: &'static Semaphore,
    ended: bool,
}

impl Queue {
    /// The next notification, or `None` and the queue is gone. It stays in the queue
    /// until [`Self::done`], where [`trim`] can take it.
    fn next(&mut self) -> Option<Arc<Notification>> {
        let mut queues = queues();
        let next = queues.get(&self.subscription_id).and_then(|q| q.front());
        let next = next.cloned();
        if next.is_none() {
            queues.remove(&self.subscription_id);
            self.ended = true;
        }
        next
    }

    /// Take the notification `number` out. `false` when it was dropped meanwhile.
    fn done(&self, number: u64) -> bool {
        let mut queues = queues();
        let Some(waiting) = queues.get_mut(&self.subscription_id) else {
            return false;
        };
        let there = waiting.front().is_some_and(|n| n.number == number);
        if there {
            waiting.pop_front();
        }
        there
    }

    /// Send the notifications one after the other, until none waits or the subscription
    /// is gone.
    async fn work_off(mut self) {
        // It does not change while the subscription is there.
        let Some(context) = nf_manager()
            .find_subscription(&self.subscription_id)
            .map(|subscription| context_of(&subscription).len())
        else {
            return;
        };
        // The notification last tried, and how often.
        let mut tried = (None, 0);
        // Only the size is kept while this waits for its turn, not the notification.
        while let Some(size) = self.next().map(|n| sending_kib(&n, context)) {
            let Ok(turn) = self.sending.acquire_many(size).await else {
                return;
            };
            let Some(notification) = self.next() else {
                return;
            };
            if sending_kib(&notification, context) > size {
                continue; // Another one by now, which needs more.
            }
            // Read anew each time: the subscription may have ended meanwhile.
            let Some(subscription) = nf_manager().find_subscription(&self.subscription_id) else {
                return;
            };
            let number = notification.number;
            if tried.0 != Some(number) {
                tried = (Some(number), 0);
            }
            let result = send_status_notification(&subscription, &notification).await;
            drop(turn);
            let NotifySendResult::Unreachable(reason) = result else {
                self.done(number);
                continue;
            };
            if let Some(wait) = WAITS.get(tried.1) {
                tried.1 += 1;
                drop(notification);
                tokio::time::sleep(*wait).await;
            } else if self.done(number) {
                observe_dropped_notifications(1);
                log::error!(
                    "subscription {}: {} of NF instance {} not delivered: {reason}",
                    self.subscription_id,
                    notification.event.as_str(),
                    notification.nf_instance_id
                );
            }
        }
    }
}

/// What sending the notification takes of [`SENDING`], with a subscription context of
/// `context` bytes.
fn sending_kib(notification: &Notification, context: usize) -> u32 {
    let kib = (notification.text.len() + context) / 1024 + 1;
    u32::try_from(kib.min(MAX_SENDING_KIB)).unwrap_or(u32::MAX)
}

impl Drop for Queue {
    /// With the subscription gone, or the task ended early, what waits goes too; else
    /// no task would ever serve this subscription again.
    fn drop(&mut self) {
        if !self.ended {
            queues().remove(&self.subscription_id);
        }
    }
}

#[cfg(test)]
#[path = "notify_tests.rs"]
mod tests;
