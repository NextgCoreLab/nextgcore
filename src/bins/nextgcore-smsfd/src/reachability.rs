//! The order to be told when a UE can be reached: the event `UE_REACHABILITY_FOR_SMS` of the
//! UDM (TS 23.502 §4.15.3.1), which orders it at the AMF of the UE in turn.
//!
//! It is made when a UE does not answer, and lasts until no message waits for the UE. It does
//! not end with the first report: an AMF sends one at once when the time has not come yet in
//! which it takes a silent UE for unreachable (TS 29.518 §5.3.1). Ended and made again after
//! the next attempt, it would page the UE without a pause.
//!
//! A report only makes the next attempt earlier. The attempts by time go on, so a UDM or an
//! AMF without the event does no harm.

use crate::callback::About;
use crate::operations::{Smsf, UDM_BUDGET};
use crate::store::Subscription;
use crate::udm::now;
use nextgcore_sbi::callback_auth::CallbackToken;
use nextgcore_sbi::owner_binding::unguessable_id;
use std::sync::Arc;

impl Smsf {
    /// Order it for `supi`, which does not answer, unless there is an order. With `renew` one
    /// that ends soon is replaced. That is only for the attempts that had their time: each
    /// order can bring a report at once, and so an attempt before its time.
    pub async fn order_reachability(&self, supi: &str, renew: bool) {
        let is_good = |held: &Subscription| {
            let ends_soon = held.expiry.is_some_and(|e| e.renew_at <= now());
            !(renew && ends_soon)
        };
        let Some(ue) = self.store.get(supi) else {
            return;
        };
        if self.store.messages.count_for(supi) == 0 || ue.reachability.is_some_and(|o| is_good(&o))
        {
            return;
        }
        let (reference, token) = (unguessable_id(), CallbackToken::mint());
        let token = token.as_str().to_string();
        // A report can come before the order is in the context.
        let joins = self.joins(About::Reachability, &reference, supi, &token);
        let order = self.udm.order(supi, reference, token);
        let made = match tokio::time::timeout(UDM_BUDGET, order).await {
            Ok(Ok(made)) => made,
            refused => {
                log::info!(
                    "The UDM does not tell when a UE can be reached. Its messages are tried by \
                     time only: {:?}",
                    refused.map(|r| r.err())
                );
                return;
            }
        };
        let replaced = {
            let _turn = self.turn_of(supi).await;
            match self.store.get(supi) {
                Some(mut ue) => {
                    let old = ue.reachability.replace(made.clone());
                    match self.store.put(supi, ue).await {
                        Ok(()) => old,
                        Err(_) => Some(made),
                    }
                }
                None => Some(made),
            }
        };
        drop(joins);
        self.end_order(supi, replaced).await;
    }

    /// End the order for `supi` if no message waits for it. This does not wait for it.
    pub fn end_order_if_idle(self: &Arc<Self>, supi: &str) {
        let is_ordered = self
            .store
            .get(supi)
            .is_some_and(|ue| ue.reachability.is_some());
        if !is_ordered || self.store.messages.count_for(supi) > 0 {
            return;
        }
        let (smsf, supi) = (self.clone(), supi.to_string());
        tokio::spawn(async move {
            let order = {
                let _turn = smsf.turn_of(&supi).await;
                let Some(mut ue) = smsf.store.get(&supi) else {
                    return;
                };
                // One that has come meanwhile needs it.
                if smsf.store.messages.count_for(&supi) > 0 {
                    return;
                }
                let order = ue.reachability.take();
                if order.is_none() || smsf.store.put(&supi, ue).await.is_err() {
                    return;
                }
                order
            };
            smsf.end_order(&supi, order).await;
        });
    }

    pub async fn end_order(&self, supi: &str, order: Option<Subscription>) {
        let Some(order) = order else {
            return;
        };
        let ended = tokio::time::timeout(UDM_BUDGET, self.udm.end_order(supi, &order)).await;
        if !matches!(ended, Ok(Ok(()))) {
            log::warn!("An order at the UDM is not ended, and lasts a day at most: {ended:?}");
        }
    }
}

#[cfg(test)]
#[path = "reachability_tests.rs"]
mod tests;
