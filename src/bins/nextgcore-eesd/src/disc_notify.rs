//! The location of the UE in the notifications of a discovery subscription (#3709; TS 24.558
//! §5.3.2.4.2): an EAS whose service area the UE is outside is not notified.
//!
//! The location comes from the NEF ([`ue_location::locate`]), beside the request that changed
//! the EAS. So a change waits in a queue of its subscription, and what comes behind it waits
//! too: the notifications of one subscription stay in order, and other ones are not held up.
//! A lookup is asked twice at most and ends after [`ue_location::LOCATE_LIMIT`]. What was
//! queued before its end goes out with its result.
//!
//! When the NEF gives no location the notification is not sent, as the clause says. That is
//! about finding an EAS for the UE. So a notification that an EAS is gone is sent all the
//! same: an EEC that keeps a dead EAS is worse than one that hears of an EAS it never had.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use crate::context::ees_self;
use crate::types::{EasChange, EasDiscoverySubscription, EasProfile, ServiceArea};
use crate::ue_location;
use crate::ue_position::UePosition;

/// The most changes that wait for one subscription.
const MAX_WAITING: usize = 32;

/// An [`EasChange`] that is kept: the profile before and after it.
#[derive(Debug, Clone)]
pub struct Change {
    before: Option<Arc<EasProfile>>,
    after: Option<Arc<EasProfile>>,
}

impl Change {
    pub fn of(change: &EasChange<'_>) -> Self {
        let keep = |p: &EasProfile| Some(Arc::new(p.clone()));
        let (before, after) = match *change {
            EasChange::Registered(p) => (None, keep(p)),
            EasChange::Updated { old, new } => (keep(old), keep(new)),
            EasChange::Removed(p) => (keep(p), None),
        };
        Self { before, after }
    }

    /// `None` for an EAS that came and went.
    fn as_eas_change(&self) -> Option<EasChange<'_>> {
        match (self.before.as_deref(), self.after.as_deref()) {
            (None, Some(p)) => Some(EasChange::Registered(p)),
            (Some(old), Some(new)) => Some(EasChange::Updated { old, new }),
            (Some(p), None) => Some(EasChange::Removed(p)),
            (None, None) => None,
        }
    }

    fn eas_id(&self) -> &str {
        let profile = self.after.as_ref().or(self.before.as_ref());
        profile.map_or("", |p| &p.eas_id)
    }

    /// Whether `later` is the next change of the same registration.
    fn goes_on_in(&self, later: &Self) -> bool {
        self.eas_id() == later.eas_id() && self.after == later.before
    }
}

/// A UE whose location a notification depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub ue: String,
    /// Whether the cell is needed.
    pub cell: bool,
}

/// Whether the location of the UE can decide on the notification of `change` to `sub`, and
/// what is needed of it.
pub fn location_needed(sub: &EasDiscoverySubscription, change: &EasChange<'_>) -> Option<Ask> {
    let ue = sub.ue_id.clone()?;
    let filter = sub.eas_discovery_filter.as_ref();
    if filter.is_some_and(|f| f.names_an_area()) {
        return None;
    }
    let profiles = match *change {
        EasChange::Registered(p) | EasChange::Removed(p) => [Some(p), None],
        EasChange::Updated { old, new } => [Some(old), Some(new)],
    };
    // A geographical area cannot be compared, so such an EAS is never left out.
    let areas = profiles.into_iter().flatten();
    let areas = areas.filter_map(|p| p.svc_area.as_ref());
    let cell = ServiceArea::cell_needed(areas.filter(|a| a.geo_serv_ar.is_none()))?;
    let moved = match *change {
        EasChange::Updated { old, new } => old.svc_area != new.svc_area && sub.concerns(old, new),
        _ => false,
    };
    let told = moved
        || sub
            .notification_profile(change, &UePosition::default())
            .is_some();
    told.then_some(Ask { ue, cell })
}

struct Waiting {
    change: Change,
    ask: Option<Ask>,
}

/// By subscription. A queue is there while its task runs.
static QUEUES: LazyLock<Mutex<HashMap<String, VecDeque<Waiting>>>> = LazyLock::new(Mutex::default);

fn queues() -> MutexGuard<'static, HashMap<String, VecDeque<Waiting>>> {
    QUEUES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Let `change` wait for the location in `ask`, or for what the subscription has waiting.
/// `false` if there is nothing to wait for: it can be notified now.
pub fn wait(subscription: &str, change: &EasChange<'_>, ask: Option<Ask>) -> bool {
    let mut held = queues();
    let known = held.contains_key(subscription);
    if !known && ask.is_none() {
        return false;
    }
    let queue = held.entry(subscription.to_string()).or_default();
    queue.push_back(Waiting {
        change: Change::of(change),
        ask,
    });
    if queue.len() > MAX_WAITING {
        make_room(queue);
    }
    if !known {
        tokio::spawn(run(subscription.to_string()));
    }
    true
}

/// Remove an older state of an EAS that has a newer one in the queue. The newer change then
/// starts where the older one did, so the EEC still hears of an EAS that is gone.
fn make_room(queue: &mut VecDeque<Waiting>) {
    let pair = (0..queue.len()).find_map(|i| {
        let later = (i + 1..queue.len()).find(|j| queue[i].change.goes_on_in(&queue[*j].change));
        later.map(|j| (i, j))
    });
    let Some((older, newer)) = pair else {
        log::warn!("EAS discovery notifications: too many wait for the location of a UE");
        queue.pop_front();
        return;
    };
    let Some(gone) = queue.remove(older) else {
        return;
    };
    let newer = &mut queue[newer - 1];
    newer.change.before = gone.change.before;
    newer.ask = match (newer.ask.take(), gone.ask) {
        (Some(new), Some(old)) => Some(Ask {
            cell: new.cell || old.cell,
            ue: new.ue,
        }),
        (new, old) => new.or(old),
    };
}

enum Step {
    Locate(Ask),
    Notify(Waiting),
}

/// Send what waits for one subscription, one after the other, until there is nothing.
async fn run(subscription: String) {
    // The last lookup and what it found. All that is queued by its end goes out with it.
    let mut last: Option<(Ask, Option<UePosition>)> = None;
    loop {
        let step = {
            let mut held = queues();
            let Some(queue) = held.get_mut(&subscription) else {
                return;
            };
            let answered = |ask: &Ask| {
                let last = last.as_ref();
                last.is_some_and(|(of, _)| of.ue == ask.ue && of.cell >= ask.cell)
            };
            let to_locate = queue.front().and_then(|first| first.ask.clone());
            let to_locate = to_locate.filter(|ask| !answered(ask));
            match to_locate {
                Some(ask) => Step::Locate(ask),
                None => match queue.pop_front() {
                    Some(first) => Step::Notify(first),
                    None => {
                        held.remove(&subscription);
                        return;
                    }
                },
            }
        };
        match step {
            Step::Locate(ask) => {
                let location = ue_location::locate(&ask.ue, ask.cell).await;
                let position = location.as_ref().map(UePosition::of_location_info);
                last = Some((ask, position));
            }
            Step::Notify(waiting) => {
                let position = last.as_ref().and_then(|(_, position)| position.as_ref());
                notify(&subscription, &waiting, position);
            }
        }
    }
}

/// `position` is the one located for `waiting`, if it needs one and the NEF gave it.
fn notify(subscription: &str, waiting: &Waiting, position: Option<&UePosition>) {
    let Some(change) = waiting.change.as_eas_change() else {
        return;
    };
    let ue = waiting.ask.as_ref().map(|ask| ask.ue.as_str());
    let anywhere = UePosition::default();
    let at = if ue.is_some() {
        position
    } else {
        Some(&anywhere)
    };
    if let Ok(context) = ees_self().read() {
        context.notify_waiting(subscription, &change, ue, at);
    }
}

/// Tests: the subscriptions that something waits for.
#[cfg(test)]
pub(crate) fn waiting_for_test() -> usize {
    queues().len()
}

/// Tests: nothing waits, whatever a test before left.
#[cfg(test)]
pub(crate) fn clear_for_test() {
    queues().clear();
}

/// Tests: all changes that wait.
#[cfg(test)]
pub(crate) fn changes_for_test() -> usize {
    queues().values().map(VecDeque::len).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eas(id: &str, at: u32) -> EasProfile {
        EasProfile {
            eas_id: id.into(),
            eas_feats: Some(vec![at.to_string()]),
            ..EasProfile::default()
        }
    }

    fn waiting(change: EasChange<'_>, cell: bool) -> Waiting {
        Waiting {
            change: Change::of(&change),
            ask: Some(Ask {
                ue: "ue".into(),
                cell,
            }),
        }
    }

    /// The newest state of an EAS stays, and starts where the oldest did.
    #[test]
    fn a_full_queue_loses_an_older_state_3709() {
        let (a1, a2, b1) = (eas("a", 1), eas("a", 2), eas("b", 1));
        let updated = EasChange::Updated { old: &a1, new: &a2 };
        let mut queue = VecDeque::from([
            waiting(EasChange::Removed(&b1), false),
            waiting(updated, true),
            waiting(EasChange::Removed(&a2), false),
        ]);
        make_room(&mut queue);
        assert_eq!(queue.len(), 2);
        assert_eq!(queue[0].change.eas_id(), "b");
        let last = &queue[1];
        assert!(matches!(last.change.as_eas_change(), Some(EasChange::Removed(p)) if *p == a1));
        assert!(last.ask.as_ref().unwrap().cell, "as the older one needs it");

        // Nothing newer of either EAS: the oldest goes.
        make_room(&mut queue);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].change.eas_id(), "a");

        // One that came and went says nothing.
        let mut queue = VecDeque::from([
            waiting(EasChange::Registered(&a1), false),
            waiting(EasChange::Removed(&a1), false),
        ]);
        make_room(&mut queue);
        assert!(queue.len() == 1 && queue[0].change.as_eas_change().is_none());
    }
}
