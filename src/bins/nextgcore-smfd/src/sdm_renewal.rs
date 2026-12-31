//! The UDM ends a subscription to the session management data at the expiry it confirmed (TS
//! 29.503 Table 6.1.6.2.3-1, #2733). The SMF asks for a later one before that. The expiry is
//! with the session, so this goes on after a restart.
//!
//! When the UDM does not know the subscription any more, or it is over, the SMF subscribes
//! again, and reads the data: a change that was made in between was not notified.

use std::time::Duration;

use nextgcore_sbi::sweep::{sweep, SweepLimits, Verdict};

use crate::context::{smf_self, PolicyBinding};
use crate::reconcile::{park, Cleanup};
use crate::udm::{self, SdmExpiry, SdmSubscription};
use crate::udm_restoration::{change_session, is_same, now};

const PERIOD: Duration = Duration::from_secs(10);

const LIMITS: SweepLimits = SweepLimits {
    per_peer: 4,
    global: 16,
    budget: Duration::from_secs(20),
};

/// The time to the next attempt for a subscription that is over, in seconds.
pub(crate) const SUBSCRIBE_AGAIN: i64 = 300;

/// Run [`renew_due`] every [`PERIOD`] for the life of the process.
pub(crate) fn spawn() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        let mut timer = tokio::time::interval(PERIOD);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            renew_due(now()).await;
        }
    })
}

/// The sessions whose subscription is to be renewed at `now`.
fn due(now: i64) -> Vec<(String, PolicyBinding)> {
    let smf = smf_self();
    let smf = smf
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sessions = smf.policy_bindings.read();
    let sessions = sessions.unwrap_or_else(std::sync::PoisonError::into_inner);
    let is_due = |b: &PolicyBinding| {
        let expiry = b.sdm_subscription_expiry;
        b.sdm_subscription_id.is_some() && expiry.is_some_and(|e| e.renew_at <= now)
    };
    let due = sessions.iter().filter(|(_, b)| is_due(b));
    due.map(|(of, b)| (of.clone(), b.clone())).collect()
}

/// Renew what is due at `now`. How many subscriptions have a new expiry.
pub(crate) async fn renew_due(now: i64) -> usize {
    if !udm::enabled() {
        return 0;
    }
    let due = due(now).into_iter();
    let items = due.map(|(of, b)| (b.sdm_subscription_udm.clone(), (of, b)));
    let work = move |_udm, (of, b): (String, PolicyBinding), _now| async move {
        let renewed = renew(&of, &b, now).await;
        let verdict = match renewed {
            Some(_) => Verdict::Answered,
            None => Verdict::PeerDown,
        };
        (verdict, renewed == Some(true))
    };
    let report = sweep(LIMITS, items, || (), work).await;
    let renewed = report.done.iter().filter(|(_, renewed)| *renewed).count();
    let failed = report.done.len() - renewed;
    if failed > 0 {
        log::warn!(
            "{failed} subscriptions to session management data could not be renewed at the UDM, \
             and {} were not tried. They are tried again; one that expires before that is made \
             anew",
            report.skipped.len()
        );
    }
    renewed
}

/// Renew the subscription of the session `b` at `of`: whether that was done, `None` when the
/// UDM did not answer.
async fn renew(of: &str, b: &PolicyBinding, now: i64) -> Option<bool> {
    let subscription = b.sdm_subscription()?;
    let expiry = subscription.expiry?;
    // It can have been released, or have another subscription, by the time of an answer.
    let is_it = |now: &PolicyBinding| {
        is_same(&now.dereg_notify_token, &b.dereg_notify_token)
            && now.sdm_subscription_id == b.sdm_subscription_id
    };
    let mut answered = true;
    if expiry.at > now {
        match udm::renew_subscription(&b.supi, &subscription).await {
            Some(Ok(answer)) if answer.is_success() => {
                let expiry = udm::renewed_expiry(&answer);
                return Some(change_session(of, is_it, |b| {
                    b.sdm_subscription_expiry = expiry
                }));
            }
            Some(Ok(answer)) if answer.status == 404 => {
                if let Some(made) = subscribe_again(of, b).await {
                    return Some(replace(of, b, is_it, made).await);
                }
            }
            Some(Ok(answer)) => answered = answer.status < 500,
            Some(Err(_)) | None => answered = false,
        }
    } else {
        match subscribe_again(of, b).await {
            Some(made) => return Some(replace(of, b, is_it, made).await),
            None => answered = false,
        }
    }
    let left = expiry.at - now;
    let wait = match left > 0 {
        true => (left / 4).max(PERIOD.as_secs() as i64),
        false => SUBSCRIBE_AGAIN,
    };
    let again = SdmExpiry {
        renew_at: now + wait,
        ..expiry
    };
    change_session(of, is_it, |b| b.sdm_subscription_expiry = Some(again));
    answered.then_some(false)
}

/// A new subscription for the session, with the callback that it has.
async fn subscribe_again(of: &str, b: &PolicyBinding) -> Option<SdmSubscription> {
    let uri = crate::sdm_notify_uri(of, b.sdm_notify_token.as_ref()?);
    let registered = b.udm_registration.is_some();
    let (sst, sd) = b.subscribed_slice();
    udm::subscribe_sm_data(&b.supi, &uri, &b.dnn, sst, sd, registered).await
}

/// The session has the subscription `made` now, and follows the data. One that is not there
/// any more ends it.
async fn replace(
    of: &str,
    b: &PolicyBinding,
    is_it: impl Fn(&PolicyBinding) -> bool,
    made: SdmSubscription,
) -> bool {
    let is_there = change_session(of, is_it, |b| b.has_sdm_subscription(Some(made.clone())));
    if !is_there {
        park(Cleanup::SdmUnsubscribe {
            supi: b.supi.clone(),
            subscription_id: made.id,
            udm: made.udm,
        });
    } else if let Some(b) = crate::lookup_policy_binding(of) {
        crate::follow_sm_data(of, b).await;
    }
    is_there
}

#[cfg(test)]
#[path = "tests/sdm_renewal.rs"]
mod tests;
