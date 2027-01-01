//! Activate and Deactivate (TS 29.540 §5.2.2.2, §5.2.2.3; TS 23.502 §4.13.3.1, §4.13.3.2),
//! and the changes of the SMS management data.
//!
//! The requests for one UE go one after the other. Each of them runs to its end also when the
//! AMF does not wait for the answer, so no half of a context is left behind.
//!
//! An AMF that got no answer in time sends a Deactivate, which can come before the Activate
//! that it ends, or after a newer one. `3gpp-Sbi-Sender-Timestamp` (TS 29.500 §6.11.2) says
//! which was sent first. It is compared only between requests of one AMF.

use crate::amf::Amfs;
use crate::callback::About;
use crate::metrics::ACTIVATIONS;
use crate::service::Activation;
use crate::store::{Management, NotKept, Store, Subscription, UeContext};
use crate::talk::{Talks, Timers};
use crate::udm::{Refusal, Udm, CONNECT_TIMEOUT};
use nextgcore_sbi::callback_auth::{token_eq, CallbackToken};
use nextgcore_sbi::owner_binding::{same_nf_instance_id, unguessable_id};
use nextgcore_sbi::types::NfType;
use nextgcore_sms::address::Address;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedMutexGuard, Semaphore};

/// The time for all requests to the UDM of one activation. The AMF waits 3 s.
pub const UDM_BUDGET: Duration = Duration::from_secs(2);
/// The longest that a change of the data waits for the other requests for its UE.
const TURN_WAIT: Duration = Duration::from_secs(10);
/// How long a Deactivate is known that came before the Activate that it ends.
const REMEMBERED: Duration = Duration::from_secs(60);
/// The most of them.
const REMEMBERED_MAX: usize = 10_000;

type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;

/// One request at a time for each UE.
#[derive(Default)]
struct Turns(Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>);

impl Turns {
    async fn of(&self, supi: &str) -> OwnedMutexGuard<()> {
        let turn = {
            let mut turns = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if turns.len() >= 1024 {
                turns.retain(|_, turn| Arc::strong_count(turn) > 1);
            }
            turns.entry(supi.to_string()).or_default().clone()
        };
        turn.lock_owned().await
    }
}

/// The subscriptions that are not in a context yet, by their reference: what they are about,
/// the UE and the token.
/// A notification can come before the context is there.
#[derive(Default)]
pub struct Joining(Mutex<HashMap<String, (About, String, String)>>);

/// It is in [`Joining`] as long as this is there.
pub struct Joins<'a> {
    joining: &'a Joining,
    reference: String,
}

impl Joining {
    fn note(&self, about: About, reference: &str, supi: &str, token: &str) -> Joins<'_> {
        let of = (about, supi.to_string(), token.to_string());
        let mut joining = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        joining.insert(reference.to_string(), of);
        Joins {
            joining: self,
            reference: reference.to_string(),
        }
    }

    fn subscriber_of(&self, about: About, reference: &str, token: &str) -> Option<String> {
        let joining = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (of, supi, held) = joining.get(reference)?;
        (*of == about && token_eq(held, token)).then(|| supi.clone())
    }
}

impl Drop for Joins<'_> {
    fn drop(&mut self) {
        let mut joining = self.joining.0.lock();
        let joining = joining.as_mut().map_err(|e| e.get_mut());
        joining
            .unwrap_or_else(|joining| joining)
            .remove(&self.reference);
    }
}

/// A Deactivate for a UE without a context.
struct Ended {
    /// Nobody, when its sender has no verified identity.
    amf_id: Option<String>,
    sent: i64,
    at: Instant,
}

pub enum Activated {
    Created { etag: String },
    Updated { etag: String },
}

#[derive(Debug, PartialEq, Eq)]
pub enum NotActivated {
    /// The AMF has ended this activation already.
    TimedOut,
    UnknownUser,
    NotAllowed,
    Unavailable,
}

impl From<NotKept> for NotActivated {
    fn from(_: NotKept) -> Self {
        Self::Unavailable
    }
}

impl From<Refusal> for NotActivated {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::UnknownUser => Self::UnknownUser,
            Refusal::NotAllowed => Self::NotAllowed,
            Refusal::Unavailable(why) => {
                log::warn!("SMS is not activated for a UE: {why}");
                Self::Unavailable
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum NotDeactivated {
    NoContext,
    /// `If-Match` has another entity tag.
    Changed,
    /// The state file cannot be written. The context stays.
    NotKept,
}

/// A Deactivate. `amf_id` is the verified identity of the sender, if it has one.
pub struct Deactivation {
    pub supi: String,
    pub amf_id: Option<String>,
    pub sent: Option<i64>,
    pub if_match: Option<String>,
}

pub struct Smsf {
    pub udm: Udm,
    pub store: Store,
    pub amfs: Amfs,
    /// The number that a UE gets with each message (RP-OA).
    pub service_centre: Address,
    pub talks: Talks,
    pub timers: Timers,
    /// For each UE that is tried now.
    pub attempts: Semaphore,
    joining: Joining,
    turns: Turns,
    /// The results of the changes that wait for their turn, by the SUPI.
    changes: Mutex<HashMap<String, tokio::sync::watch::Receiver<Option<bool>>>>,
    ended: Mutex<HashMap<String, Ended>>,
}

impl Smsf {
    pub fn new(udm: Udm, store: Store, service_centre: Address) -> Self {
        udm.sbi.set_connect_timeout(CONNECT_TIMEOUT);
        let amfs = Amfs {
            sbi: udm.sbi.clone(),
            oauth2: udm.oauth2.clone(),
        };
        Self {
            amfs,
            service_centre,
            talks: Talks::default(),
            timers: Timers::default(),
            attempts: Semaphore::new(crate::delivery::AT_ONCE),
            udm,
            store,
            joining: Joining::default(),
            turns: Turns::default(),
            changes: Mutex::default(),
            ended: Mutex::default(),
        }
    }

    /// Who the subscription with this reference and this token is for.
    pub fn subscriber_of(&self, about: About, reference: &str, token: &str) -> Option<String> {
        let joining = self.joining.subscriber_of(about, reference, token);
        joining.or_else(|| self.store.subscriber_of(about, reference, token))
    }

    /// A notification for the subscription is taken from now on, until the result is dropped.
    /// It waits for its turn.
    pub fn joins(&self, about: About, reference: &str, supi: &str, token: &str) -> Joins<'_> {
        self.joining.note(about, reference, supi, token)
    }

    pub async fn turn_of(&self, supi: &str) -> OwnedMutexGuard<()> {
        self.turns.of(supi).await
    }

    /// The client asks the NRF again when the UDM that it knows is not there any more.
    pub fn follow_the_udm(self: &Arc<Self>) {
        let smsf = self.clone();
        let hook = move |nf_type, _service| -> BoxFuture<bool> {
            let smsf = smsf.clone();
            Box::pin(async move { nf_type != NfType::Udm || smsf.udm.search().await })
        };
        self.udm.sbi.set_rediscovery_hook(Arc::new(hook));
    }

    /// Runs `work` to its end, whether or not the caller waits.
    async fn to_the_end<T: Send + 'static>(
        work: impl std::future::Future<Output = T> + Send + 'static,
    ) -> Option<T> {
        tokio::spawn(work).await.ok()
    }

    pub async fn activate(self: &Arc<Self>, wanted: Activation) -> Result<Activated, NotActivated> {
        let (smsf, supi) = (self.clone(), wanted.supi.clone());
        let done = Self::to_the_end(async move { smsf.activate_in_turn(wanted).await }).await;
        if matches!(done, Some(Ok(_))) {
            // The UE has come back. What waits for it is tried at once.
            self.deliver(&supi, true);
        }
        let done = done.unwrap_or(Err(NotActivated::Unavailable));
        ACTIVATIONS.inc(&[match &done {
            Ok(Activated::Created { .. }) => "created",
            Ok(Activated::Updated { .. }) => "updated",
            Err(NotActivated::TimedOut) => "timed_out",
            Err(NotActivated::UnknownUser | NotActivated::NotAllowed) => "refused",
            Err(NotActivated::Unavailable) => "failed",
        }]);
        done
    }

    async fn activate_in_turn(
        self: Arc<Self>,
        wanted: Activation,
    ) -> Result<Activated, NotActivated> {
        let turn = self.turns.of(&wanted.supi).await;
        let old = self.store.get(&wanted.supi);
        if self.is_ended(&wanted) || old.as_ref().is_some_and(|ue| is_newer(ue, &wanted)) {
            return Err(NotActivated::TimedOut);
        }
        let etag = format!("\"{}\"", unguessable_id());
        let Activation { supi, gpsi, .. } = wanted;
        let mut ue = UeContext {
            gpsi: gpsi.or_else(|| old.as_ref().and_then(|ue| ue.gpsi.clone())),
            amf_id: wanted.amf_id,
            sent: wanted.sent,
            etag: etag.clone(),
            management: Management::default(),
            subscription: None,
            reachability: None,
        };
        // TS 23.502 §4.13.3.1 step 7a: the AMF is replaced, and the UDM is not asked.
        if let Some(old) = old.as_ref().filter(|ue| ue.management.is_subscribed()) {
            ue.management = old.management;
            ue.subscription = old.subscription.clone();
            ue.reachability = old.reachability.clone();
            self.store.put(&supi, ue).await?;
            return Ok(Activated::Updated { etag });
        }
        let (reference, token) = (unguessable_id(), CallbackToken::mint());
        let joins = self.joins(About::Data, &reference, &supi, token.as_str());
        let mut made = None;
        let joined = self.join_udm(&supi, &reference, token.as_str(), &mut made);
        let joined = match tokio::time::timeout(UDM_BUDGET, joined).await {
            Ok(joined) => joined.map_err(NotActivated::from),
            Err(_) => {
                let why = format!("no answer of the UDM in {UDM_BUDGET:?}");
                Err(Refusal::Unavailable(why).into())
            }
        };
        let refused = match joined {
            Ok(management) => {
                ue.management = management;
                ue.subscription = made.clone();
                match self.store.put(&supi, ue).await {
                    Ok(()) => {
                        drop(joins);
                        self.after(turn, supi, move |smsf, supi| async move {
                            smsf.end_all_of(&supi, old).await;
                        });
                        return Ok(Activated::Created { etag });
                    }
                    Err(e) => e.into(),
                }
            }
            Err(refused) => refused,
        };
        drop(joins);
        if old.is_some() && self.store.remove(&supi).await.is_err() {
            log::error!("The context of a UE without SMS stays in the SMSF");
        }
        self.after(turn, supi, move |smsf, supi| async move {
            smsf.end_all_of(&supi, old).await;
            smsf.leave_udm(&supi, made).await;
        });
        Err(refused)
    }

    /// Not waited for by the AMF, but before the next request for this UE.
    fn after<F: std::future::Future<Output = ()> + Send + 'static>(
        self: Arc<Self>,
        turn: OwnedMutexGuard<()>,
        supi: String,
        work: impl FnOnce(Arc<Self>, String) -> F,
    ) {
        let work = work(self, supi);
        tokio::spawn(async move {
            work.await;
            drop(turn);
        });
    }

    /// The requests to the UDM for a new context (TS 23.502 §4.13.3.1 steps 4 to 6). `made` is
    /// the subscription, also when a later request fails.
    ///
    /// It comes before the data are read: a change before that is in the data, and one after
    /// it is notified.
    async fn join_udm(
        &self,
        supi: &str,
        reference: &str,
        token: &str,
        made: &mut Option<Subscription>,
    ) -> Result<Management, Refusal> {
        self.udm.register(supi).await?;
        let (reference, token) = (reference.to_string(), token.to_string());
        *made = Some(self.udm.subscribe(supi, reference, token).await?);
        let management = self.udm.management(supi).await?;
        match management.is_subscribed() {
            true => Ok(management),
            false => Err(Refusal::NotAllowed),
        }
    }

    /// Whether the AMF ended `wanted` before it came.
    fn is_ended(&self, wanted: &Activation) -> bool {
        let ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        ended.get(&wanted.supi).is_some_and(|ended| {
            ended.at.elapsed() < REMEMBERED
                && is_or_unknown(ended.amf_id.as_deref(), &wanted.amf_id)
                && wanted.sent.is_some_and(|sent| sent < ended.sent)
        })
    }

    fn note_ended(&self, asked: Deactivation) {
        let Some(sent) = asked.sent else {
            return;
        };
        let amf_id = asked.amf_id;
        let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        if ended.len() >= REMEMBERED_MAX {
            ended.retain(|_, e| e.at.elapsed() < REMEMBERED);
        }
        if ended.len() < REMEMBERED_MAX {
            let at = Instant::now();
            ended.insert(asked.supi, Ended { amf_id, sent, at });
        }
    }

    pub async fn deactivate(self: &Arc<Self>, asked: Deactivation) -> Result<(), NotDeactivated> {
        let smsf = self.clone();
        let done = Self::to_the_end(async move { smsf.deactivate_in_turn(asked).await }).await;
        done.unwrap_or(Err(NotDeactivated::NotKept))
    }

    async fn deactivate_in_turn(
        self: Arc<Self>,
        asked: Deactivation,
    ) -> Result<(), NotDeactivated> {
        let turn = self.turns.of(&asked.supi).await;
        let Some(ue) = self.store.get(&asked.supi) else {
            self.note_ended(asked);
            return Err(NotDeactivated::NoContext);
        };
        let of_another = !is_or_unknown(asked.amf_id.as_deref(), &ue.amf_id);
        let is_old = matches!((asked.sent, ue.sent), (Some(now), Some(then)) if now < then);
        if of_another || is_old {
            return Err(NotDeactivated::NoContext);
        }
        if asked
            .if_match
            .as_deref()
            .is_some_and(|tags| !names(tags, &ue.etag))
        {
            return Err(NotDeactivated::Changed);
        }
        let supi = asked.supi.clone();
        let removed = self.store.remove(&supi).await;
        removed.map_err(|NotKept| NotDeactivated::NotKept)?;
        // An Activate that was sent before can still be on its way.
        self.note_ended(asked);
        self.after(turn, supi, move |smsf, supi| async move {
            smsf.end_order(&supi, ue.reachability).await;
            smsf.leave_udm(&supi, ue.subscription).await;
        });
        Ok(())
    }

    pub async fn unsubscribe(&self, supi: &str, made: Option<Subscription>) {
        let Some(made) = made else {
            return;
        };
        let ended = tokio::time::timeout(UDM_BUDGET, self.udm.unsubscribe(supi, &made)).await;
        if !matches!(ended, Ok(Ok(()))) {
            log::warn!("A subscription at the UDM is not ended: {ended:?}");
        }
    }

    /// End the subscriptions of a context that is no more.
    async fn end_all_of(&self, supi: &str, old: Option<UeContext>) {
        if let Some(old) = old {
            self.end_order(supi, old.reachability).await;
            self.unsubscribe(supi, old.subscription).await;
        }
    }

    /// End at the UDM what an activation made there. A registration that stays says that SMS
    /// goes to this SMSF, which has no context then.
    async fn leave_udm(&self, supi: &str, made: Option<Subscription>) {
        self.unsubscribe(supi, made).await;
        let left = tokio::time::timeout(UDM_BUDGET, self.udm.deregister(supi)).await;
        if !matches!(left, Ok(Ok(()))) {
            log::warn!("A registration at the UDM is not ended: {left:?}");
        }
    }

    /// The SMS management data of `supi` have changed: read them again. `false` when the UDM
    /// does not give them. No more than one change of a UE waits for its turn. Those that come
    /// meanwhile have its result, as it reads the data after all of them.
    pub async fn follow_change(self: &Arc<Self>, supi: String) -> bool {
        let mut result = {
            let mut waiting = self.changes.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(result) = waiting.get(&supi) {
                result.clone()
            } else {
                let (done, result) = tokio::sync::watch::channel(None);
                waiting.insert(supi.clone(), result.clone());
                let smsf = self.clone();
                tokio::spawn(async move {
                    let followed = smsf.follow_in_turn(&supi).await;
                    let _ = done.send(Some(followed));
                });
                result
            }
        };
        let followed = result.wait_for(Option::is_some).await;
        followed.is_ok_and(|followed| *followed == Some(true))
    }

    async fn follow_in_turn(&self, supi: &str) -> bool {
        let turn = tokio::time::timeout(TURN_WAIT, self.turns.of(supi)).await;
        {
            let mut waiting = self.changes.lock().unwrap_or_else(PoisonError::into_inner);
            waiting.remove(supi);
        }
        let Ok(_turn) = turn else {
            log::warn!("A change of SMS management data is not read: the UE is busy");
            return false;
        };
        let Some(mut ue) = self.store.get(supi) else {
            return true;
        };
        let asked = tokio::time::timeout(UDM_BUDGET, self.udm.management(supi)).await;
        ue.management = match asked {
            Ok(Ok(management)) => management,
            Ok(Err(Refusal::UnknownUser | Refusal::NotAllowed)) => Default::default(),
            Ok(Err(Refusal::Unavailable(_))) | Err(_) => return false,
        };
        self.store.put(supi, ue).await.is_ok()
    }
}

/// Whether `ue` is from a later request of the AMF that sent `wanted`.
fn is_newer(ue: &UeContext, wanted: &Activation) -> bool {
    same_nf_instance_id(&ue.amf_id, &wanted.amf_id)
        && matches!((ue.sent, wanted.sent), (Some(then), Some(now)) if now < then)
}

fn is_or_unknown(sender: Option<&str>, amf_id: &str) -> bool {
    sender.is_none_or(|sender| same_nf_instance_id(sender, amf_id))
}

/// Whether the `If-Match` value `tags` has `etag` (RFC 9110 §13.1.1).
fn names(tags: &str, etag: &str) -> bool {
    tags.split(',')
        .map(str::trim)
        .any(|t| t == "*" || t == etag)
}

#[cfg(test)]
#[path = "operations_tests.rs"]
mod tests;
