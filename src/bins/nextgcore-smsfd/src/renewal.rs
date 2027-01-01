//! A UDM may confirm an expiry for the subscription to the SMS management data, and ends it
//! then (TS 29.503 table 6.1.6.2.3-1). The SMSF asks for a later one before that. The expiry
//! is with the context, so this goes on after a restart.
//!
//! When the UDM does not know the subscription any more, or it is over, the SMSF subscribes
//! again and reads the data: a change that was made in between was not notified.

use crate::callback::About;
use crate::operations::Smsf;
use crate::store::{Expiry, Subscription, UeContext};
use crate::udm::{now, Renewed};
use nextgcore_sbi::callback_auth::CallbackToken;
use nextgcore_sbi::owner_binding::unguessable_id;
use nextgcore_sbi::sweep::{sweep, SweepLimits, Verdict};
use std::sync::Arc;
use std::time::Duration;

const PERIOD: Duration = Duration::from_secs(10);

const LIMITS: SweepLimits = SweepLimits {
    per_peer: 4,
    global: 16,
    budget: Duration::from_secs(20),
};

/// The time for the requests of one renewal. An activation of the UE waits for it.
const ONE: Duration = Duration::from_secs(2);

/// The time to the next attempt for a subscription that is over, in seconds.
const AGAIN: i64 = 300;

impl Expiry {
    /// `at`, as confirmed at `now`. One in the past, of a UDM with another time, is not renewed
    /// at once: the next one would be over, too.
    pub fn confirmed(at: i64, now: i64) -> Self {
        let wait = match at.saturating_sub(now) {
            left @ 1.. => left - left / 4,
            _ => AGAIN,
        };
        Self {
            at,
            renew_at: now.saturating_add(wait),
        }
    }

    /// It was not renewed at `now`.
    fn later(self, now: i64) -> Self {
        let wait = match self.at - now {
            left @ 1.. => (left / 4).max(PERIOD.as_secs() as i64),
            _ => AGAIN,
        };
        Self {
            renew_at: now + wait,
            ..self
        }
    }
}

/// Renew what is due, every [`PERIOD`].
pub fn spawn(smsf: Arc<Smsf>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(PERIOD);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            smsf.renew_due(now()).await;
        }
    })
}

impl Smsf {
    /// Renew what is due at `now`.
    pub async fn renew_due(self: &Arc<Self>, now: i64) {
        let smsf = self.clone();
        let work = move |_udm, supi: String, ()| {
            let smsf = smsf.clone();
            async move {
                let renewed = smsf.renew(&supi, now).await;
                let verdict = match renewed {
                    true => Verdict::Answered,
                    false => Verdict::PeerDown,
                };
                (verdict, renewed)
            }
        };
        let report = sweep(LIMITS, self.store.due(now), || (), work).await;
        let failed = report.done.iter().filter(|(_, renewed)| !renewed).count();
        if failed > 0 {
            log::warn!(
                "{failed} subscriptions to SMS management data could not be renewed at the UDM, \
                 and {} were not tried. They are tried again",
                report.skipped.len()
            );
        }
    }

    /// `false` when it is to be tried again.
    async fn renew(&self, supi: &str, now: i64) -> bool {
        let _turn = self.turn_of(supi).await;
        // The context can have ended, or have another subscription, since it was due.
        let Some(mut ue) = self.store.get(supi) else {
            return true;
        };
        let Some(held) = ue.subscription.clone() else {
            return true;
        };
        let Some(expiry) = held.expiry.filter(|e| e.renew_at <= now) else {
            return true;
        };
        let renewed = match expiry.at > now {
            true => tokio::time::timeout(ONE, self.udm.renew(supi, &held)).await,
            false => Ok(Ok(None)),
        };
        let done = match renewed {
            Ok(Ok(Some(Renewed(expiry)))) => {
                ue.subscription = Some(Subscription { expiry, ..held });
                true
            }
            Ok(Ok(None)) => return self.subscribe_again(supi, ue, expiry.later(now)).await,
            Ok(Err(_)) | Err(_) => {
                let expiry = Some(expiry.later(now));
                ue.subscription = Some(Subscription { expiry, ..held });
                false
            }
        };
        self.store.put(supi, ue).await.is_ok() && done
    }

    /// A new subscription for `ue`, and its data. Without them it is tried again at `later`.
    async fn subscribe_again(&self, supi: &str, mut ue: UeContext, later: Expiry) -> bool {
        let (reference, token) = (unguessable_id(), CallbackToken::mint());
        let _joins = self.joins(About::Data, &reference, supi, token.as_str());
        let mut made = None;
        let asked = tokio::time::timeout(ONE, async {
            let token = token.as_str().to_string();
            made = Some(self.udm.subscribe(supi, reference, token).await?);
            self.udm.management(supi).await
        });
        let management = asked.await;
        let done = match management {
            Ok(Ok(management)) => {
                ue.management = management;
                ue.subscription = made.take();
                true
            }
            _ => {
                if let Some(held) = &mut ue.subscription {
                    held.expiry = Some(later);
                }
                false
            }
        };
        // What no context names is ended.
        let unnamed = match self.store.put(supi, ue.clone()).await {
            Ok(()) => made,
            Err(_) => made.or(ue.subscription.filter(|_| done)),
        };
        let all = unnamed.is_none();
        self.unsubscribe(supi, unnamed).await;
        done && all
    }
}

#[cfg(test)]
#[path = "renewal_tests.rs"]
mod tests;
