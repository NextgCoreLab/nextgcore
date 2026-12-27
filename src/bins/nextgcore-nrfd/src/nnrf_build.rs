//! The body of a status notification (TS 29.510 §6.1.6.2.17 `NotificationData`).

use crate::nnrf_handler::SubscriptionData;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

/// Notification event type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationEventType {
    /// NF registered
    NfRegistered,
    /// NF deregistered
    NfDeregistered,
    /// NF profile changed
    NfProfileChanged,
}

impl NotificationEventType {
    /// Convert to string representation
    pub fn as_str(&self) -> &'static str {
        match self {
            NotificationEventType::NfRegistered => "NF_REGISTERED",
            NotificationEventType::NfDeregistered => "NF_DEREGISTERED",
            NotificationEventType::NfProfileChanged => "NF_PROFILE_CHANGED",
        }
    }
}

/// TS 29.510 `ConditionEventType`: a profile change took the NF into or out of what
/// the subscription is for, or what its subscriber may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionEvent {
    /// The NF is new to the subscriber.
    NfAdded,
    /// The subscriber hears no more of the NF.
    NfRemoved,
}

impl ConditionEvent {
    /// The value on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            ConditionEvent::NfAdded => "NF_ADDED",
            ConditionEvent::NfRemoved => "NF_REMOVED",
        }
    }
}

/// One event of one NF, as one subscriber is told of it.
#[derive(Debug, Clone)]
pub struct StatusEvent {
    /// Event type
    pub event: NotificationEventType,
    /// Set when the change starts or ends what the subscriber sees of the NF.
    pub condition_event: Option<ConditionEvent>,
    /// The NF the event is about.
    pub nf_instance_id: String,
    /// The profile to send, without its authorization attributes; `None` for a
    /// deregistration. Shared by the subscribers of one event.
    pub nf_profile: Option<Arc<Value>>,
}

impl StatusEvent {
    /// The `NotificationData`. A change always carries the whole profile and never
    /// `profileChanges`: only one of the two may be present (NOTE 1), and a whole
    /// profile is right also for a subscriber that missed an earlier notification.
    pub fn body(&self, server_uri: &str) -> Value {
        let mut data = json!({
            "event": self.event.as_str(),
            "nfInstanceUri":
                format!("{server_uri}/nnrf-nfm/v1/nf-instances/{}", self.nf_instance_id),
        });
        if let Some(ref profile) = self.nf_profile {
            data["nfProfile"] = (**profile).clone();
        }
        if let Some(condition_event) = self.condition_event {
            data["conditionEvent"] = json!(condition_event.as_str());
        }
        data
    }
}

/// A notification as it is sent, written out once for all subscribers that get it.
#[derive(Debug)]
pub struct Notification {
    /// Event type
    pub event: NotificationEventType,
    /// The NF the event is about.
    pub nf_instance_id: String,
    /// The JSON of the `NotificationData`, all but its `subscriptionContext`.
    pub text: String,
    /// Later notifications have higher numbers.
    pub number: u64,
    /// The bytes of all texts that exist, this one included.
    held: &'static AtomicUsize,
}

/// The `subscriptionContext` of the notifications of `subscription` as JSON (TS 29.510
/// §6.1.6.2.107). A subscriber tells its subscriptions apart by it.
pub fn context_of(subscription: &SubscriptionData) -> String {
    let mut context = json!({ "subscriptionId": subscription.id });
    if let Some(condition) = &subscription.subscr_cond {
        context["subscrCond"] = condition.raw.clone();
    }
    context.to_string()
}

impl Notification {
    /// The text for the subscription with `context`, its [`context_of`].
    pub fn text_with(&self, context: &str) -> String {
        // `text` is an object with members, so its last byte is the closing brace.
        let members = &self.text[..self.text.len() - 1];
        format!("{members},\"subscriptionContext\":{context}}}")
    }

    /// Write out `event`; `held` counts the text for as long as it exists.
    pub fn new(event: &StatusEvent, server_uri: &str, held: &'static AtomicUsize) -> Self {
        static NUMBER: AtomicU64 = AtomicU64::new(0);
        let text = event.body(server_uri).to_string();
        held.fetch_add(text.len(), Ordering::Relaxed);
        Self {
            event: event.event,
            nf_instance_id: event.nf_instance_id.clone(),
            text,
            number: NUMBER.fetch_add(1, Ordering::Relaxed),
            held,
        }
    }
}

impl Drop for Notification {
    fn drop(&mut self) {
        self.held.fetch_sub(self.text.len(), Ordering::Relaxed);
    }
}
