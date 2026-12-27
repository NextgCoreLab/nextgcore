//! MBS subscription management: StatusSubscribe / ContextStatusSubscribe / Notify
//! (TS 29.532 §5.3.2.6–11, §6.2.6.2.14). [mbsmfd-05]
//!
//! Two subscription families share this module:
//!   - **Status** subscriptions (NEF/MBSF/AF-facing): resource path
//!     `/mbs-sessions/subscriptions`.
//!   - **ContextStatus** subscriptions (SMF-facing): resource path
//!     `/mbs-sessions/contexts/subscriptions`.
//!
//! Both are stored as bare subscription documents (serde_json::Value) with the
//! fields derived from them (see [`SubEntry::from_document`]). A PATCH changes the
//! document and derives them again. A subscription ends at its expiry time, with
//! its session, or when the subscriber deletes it.

use crate::context::{unix_to_rfc3339, MbsSession, SecurityContext};
use crate::service_info::{self, Refusal};
use crate::types::{MbsSessionId, Ssm, TunnelAddress};
use nextgcore_pfcp::mbs::MulticastTransport;
use nextgcore_sbi::callback::CallbackUri;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Spec-conformant data models (TS 29.532 MBSSession.yaml + CommonData.yaml)
// ---------------------------------------------------------------------------

/// Individual MBS session event in a Status subscription's eventList.
/// (TS 29.532 MbsSessionEvent; eventType is anyOf[enum, string])
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MbsSessionEvent {
    pub event_type: String,
}

/// Individual context-status event in a ContextStatus subscription's eventList.
/// (TS 29.532 ContextStatusEvent)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextStatusEvent {
    pub event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immediate_report_ind: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reporting_mode: Option<String>,
}

/// MbsSessionSubscription document (TS 29.532 MBSSession.yaml).
/// Required: eventList (minItems 1) + notifyUri.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MbsSessionSubscription {
    pub event_list: Vec<MbsSessionEvent>,
    pub notify_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbs_session_id: Option<MbsSessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nfc_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_time: Option<String>,
}

/// ContextStatusSubscription document (TS 29.532 MBSSession.yaml).
/// Required: nfcInstanceId + mbsSessionId + eventList (minItems 1) + notifyUri.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextStatusSubscription {
    pub nfc_instance_id: String,
    pub mbs_session_id: MbsSessionId,
    pub event_list: Vec<ContextStatusEvent>,
    pub notify_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_time: Option<String>,
}

// ---------------------------------------------------------------------------
// Subscribe request / response wrappers
// ---------------------------------------------------------------------------

/// POST /mbs-sessions/subscriptions body (TS 29.532 §5.3.2.6).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusSubscribeReqData {
    pub subscription: MbsSessionSubscription,
}

/// 201 response body for POST /mbs-sessions/subscriptions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusSubscribeRspData {
    pub subscription: serde_json::Value,
}

/// POST /mbs-sessions/contexts/subscriptions body (TS 29.532 §5.3.2.9).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextStatusSubscribeReqData {
    pub subscription: ContextStatusSubscription,
}

/// 201 response body for POST /mbs-sessions/contexts/subscriptions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextStatusSubscribeRspData {
    pub subscription: serde_json::Value,
    /// The immediate reports the consumer asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub report_list: Vec<ContextStatusEventReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbs_context_info: Option<MbsContextInfo>,
}

/// TS 29.532 `MbsContextInfo`, the members this MB-SMF knows.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MbsContextInfo {
    pub mbs_service_area: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Notify callback bodies (POSTed to notifyUri)
// ---------------------------------------------------------------------------

/// Individual event report in a Status notification.
/// (TS 29.532 MBSSession.yaml MbsSessionEventReport)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MbsSessionEventReport {
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_stamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broadcast_del_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_tun_addr_info: Option<IngressTunAddrInfo>,
}

/// TS 29.571 `IngressTunAddrInfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressTunAddrInfo {
    pub ingress_tun_addr: Vec<TunnelAddress>,
}

impl MbsSessionEventReport {
    /// The delivery of a broadcast session has ended.
    pub fn terminated(now: u64) -> Self {
        Self {
            event_type: "BROADCAST_DELIVERY_STATUS".to_string(),
            time_stamp: Some(unix_to_rfc3339(now)),
            broadcast_del_status: Some("TERMINATED".to_string()),
            ingress_tun_addr_info: None,
        }
    }

    /// The media of the session is to be sent to `ingress` from now on.
    pub fn new_ingress(ingress: (IpAddr, u16), now: u64) -> Self {
        Self {
            event_type: "INGRESS_TUNNEL_ADD_CHANGE".to_string(),
            time_stamp: Some(unix_to_rfc3339(now)),
            broadcast_del_status: None,
            ingress_tun_addr_info: Some(IngressTunAddrInfo {
                ingress_tun_addr: vec![ingress.into()],
            }),
        }
    }
}

/// List of event reports + optional correlation Id.
/// (TS 29.532 MbsSessionEventReportList)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MbsSessionEventReportList {
    pub event_report_list: Vec<MbsSessionEventReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notify_correlation_id: Option<String>,
}

/// Body POSTed to the subscriber's notifyUri for a Status event
/// (TS 29.532 §5.3.2.8).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusNotifyReqData {
    pub event_list: MbsSessionEventReportList,
}

/// Individual context-status event report.
/// (TS 29.532 ContextStatusEventReport — required: eventType + timeStamp)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextStatusEventReport {
    pub event_type: String,
    pub time_stamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos_info: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_info: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbs_service_area: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast_trans_add_info: Option<MulticastTransportAddressChangeInfo>,
    /// Holds the MBS keys: not logged, and sent to the subscribed SMFs only.
    #[serde(default, skip_serializing_if = "SecurityContext::is_none")]
    pub mbs_security_context: SecurityContext,
}

/// TS 29.532 `MulticastTransportAddressChangeInfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MulticastTransportAddressChangeInfo {
    pub ll_ssm: Ssm,
    pub c_teid: u32,
}

impl ContextStatusEventReport {
    /// A report of `event_type` at `now` (Unix seconds), without its details.
    pub fn new(event_type: &str, now: u64) -> Self {
        Self {
            event_type: event_type.to_string(),
            time_stamp: unix_to_rfc3339(now),
            qos_info: None,
            status_info: None,
            mbs_service_area: None,
            multicast_trans_add_info: None,
            mbs_security_context: SecurityContext::default(),
        }
    }

    /// The session is sent by the low layer SSM of `transport` from now on.
    pub fn new_transport(transport: &MulticastTransport, now: u64) -> Self {
        let mut report = Self::new("MULT_TRANS_ADD_CHANGE", now);
        report.multicast_trans_add_info = Some(MulticastTransportAddressChangeInfo {
            ll_ssm: transport.ssm.into(),
            c_teid: transport.c_teid,
        });
        report
    }

    /// What `session` has to say on `event_type`: its current status, or with
    /// `before`, what changed since. `None` when that is nothing.
    pub fn of(
        event_type: &str,
        session: &MbsSession,
        before: Option<&MbsSession>,
        now: u64,
    ) -> Option<Self> {
        let mut report = Self::new(event_type, now);
        match event_type {
            "QOS_INFO" => {
                let old = before.map_or(&[][..], |b| &b.qos_flows[..]);
                report.qos_info = Some(service_info::qos_info(old, &session.qos_flows)?);
            }
            "STATUS_INFO" => {
                let status = |s: &MbsSession| service_info::activity_status(s.state);
                if before.is_some_and(|b| status(b) == status(session)) {
                    return None;
                }
                report.status_info = Some(status(session).to_string());
            }
            "SERVICE_AREA_INFO" => {
                if before.is_some_and(|b| b.service_area == session.service_area) {
                    return None;
                }
                report.mbs_service_area = Some(session.service_area.clone()?);
            }
            "SECURITY_INFO" => {
                if before.is_some_and(|b| b.security_context == session.security_context) {
                    return None;
                }
                session.security_context.0.as_ref()?;
                report.mbs_security_context = session.security_context.clone();
            }
            _ => return None,
        }
        Some(report)
    }
}

/// Body POSTed to the subscriber's notifyUri for a ContextStatus event
/// (TS 29.532 §5.3.2.11).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextStatusNotifyReqData {
    pub report_list: Vec<ContextStatusEventReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notify_correlation_id: Option<String>,
}

// ---------------------------------------------------------------------------
// In-memory subscription store
// ---------------------------------------------------------------------------

/// The two subscription families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// `MbsSessionSubscription`, for the NEF, MBSF or AF.
    Status,
    /// `ContextStatusSubscription`, for the SMF.
    ContextStatus,
}

/// The event that is reported to an SMF only.
pub const SECURITY_INFO: &str = "SECURITY_INFO";

/// The ContextStatus events that report a change of the session.
pub const CHANGE_EVENTS: [&str; 4] = [
    "QOS_INFO",
    "STATUS_INFO",
    "SERVICE_AREA_INFO",
    SECURITY_INFO,
];

impl Family {
    /// Whether this MB-SMF ever reports `event` to such a subscriber. Another one is left
    /// out of the accepted list (TS 29.532 §5.3.2.9.2).
    fn reports(self, event: &str, to_smf: bool) -> bool {
        match self {
            Self::Status => {
                matches!(
                    event,
                    "BROADCAST_DELIVERY_STATUS" | "INGRESS_TUNNEL_ADD_CHANGE"
                )
            }
            Self::ContextStatus => {
                let known = matches!(event, "SESSION_RELEASE" | "MULT_TRANS_ADD_CHANGE")
                    || CHANGE_EVENTS.contains(&event);
                known && (to_smf || event != SECURITY_INFO)
            }
        }
    }
}

/// How long a subscription lives at most when the operator sets nothing: a day.
pub const DEFAULT_MAX_SUBSCRIPTION_SECS: u64 = 86_400;

/// One event a subscription still waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingEvent {
    pub event_type: String,
    /// `reportingMode` `ONE_TIME`: reported once, then no more.
    pub one_time: bool,
    /// `immediateReportInd`: its current status goes in the response.
    pub immediate: bool,
}

/// A single subscription document held in the store.
#[derive(Debug, Clone)]
pub struct SubEntry {
    pub family: Family,
    pub notify_uri: String,
    pub notify_correlation_id: Option<String>,
    /// The events still to be reported; an event not listed is not.
    pub events: Vec<WaitingEvent>,
    /// When the subscription ends (Unix seconds).
    pub expires_at: u64,
    /// The MBS session subscribed to. `None` (a document that names none)
    /// matches no session.
    pub mbs_session_id: Option<MbsSessionId>,
    /// Bare subscription document (MbsSessionSubscription or ContextStatusSubscription
    /// serialized to JSON), as accepted: only the events this MB-SMF reports, and
    /// the expiry time it grants.
    pub document: serde_json::Value,
    /// #1865: the verified NF Instance ID of the consumer that subscribed, the
    /// only one that may modify or unsubscribe (TS 33.501 §13.4.1). `None`
    /// when it subscribed with no verified identity (`dev` profile).
    pub owner: Option<String>,
    /// Whether the consumer is an SMF, by its verified NF type.
    pub to_smf: bool,
}

/// Who subscribes.
#[derive(Debug, Clone, Default)]
pub struct Subscriber {
    /// See [`SubEntry::owner`].
    pub owner: Option<String>,
    /// See [`SubEntry::to_smf`].
    pub is_smf: bool,
}

fn refuse(cause: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal {
        detail: detail.into(),
        cause,
    }
}

impl SubEntry {
    /// The subscription `document` describes, as this MB-SMF accepts it at `now`:
    /// the events it reports, for at most `max_secs`.
    pub fn from_document(
        family: Family,
        document: &serde_json::Value,
        from: Subscriber,
        now: u64,
        max_secs: u64,
    ) -> Result<Self, Refusal> {
        fn typed<T: Serialize + serde::de::DeserializeOwned>(
            document: &serde_json::Value,
        ) -> Result<serde_json::Value, Refusal> {
            serde_json::from_value::<T>(document.clone())
                .and_then(serde_json::to_value)
                .map_err(|e| refuse("INVALID_MSG_FORMAT", format!("subscription: {e}")))
        }
        let mut document = match family {
            Family::Status => typed::<MbsSessionSubscription>(document)?,
            Family::ContextStatus => typed::<ContextStatusSubscription>(document)?,
        };
        let text = |name: &str| {
            document
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        };
        let notify_uri = text("notifyUri")
            .filter(|u| !u.is_empty())
            .ok_or_else(|| refuse("MANDATORY_IE_MISSING", "subscription needs a notifyUri"))?;
        CallbackUri::new(&notify_uri)
            .map_err(|why| refuse("MANDATORY_IE_INCORRECT", format!("notifyUri is {why}")))?;
        let notify_correlation_id = text("notifyCorrelationId");
        let limit = now.saturating_add(max_secs);
        let expires_at = match text("expiryTime") {
            None => limit,
            Some(t) => nextgcore_sbi::datetime::rfc3339_to_epoch(&t)
                .filter(|at| *at > now)
                .ok_or_else(|| {
                    refuse(
                        "OPTIONAL_IE_INCORRECT",
                        "expiryTime is not a date-time in the future",
                    )
                })?
                .min(limit),
        };
        document["expiryTime"] = unix_to_rfc3339(expires_at).into();

        let mut events = Vec::new();
        if let Some(list) = document["eventList"].as_array_mut() {
            if list.is_empty() {
                return Err(refuse(
                    "MANDATORY_IE_MISSING",
                    "subscription needs an eventList",
                ));
            }
            list.retain(|e| {
                let event = e["eventType"].as_str();
                event.is_some_and(|t| family.reports(t, from.is_smf))
            });
            events.extend(list.iter().map(|e| WaitingEvent {
                event_type: e["eventType"].as_str().unwrap_or_default().to_string(),
                one_time: e["reportingMode"] == "ONE_TIME",
                immediate: e["immediateReportInd"] == true,
            }));
        }
        if events.is_empty() {
            return Err(refuse(
                "MANDATORY_IE_INCORRECT",
                "none of the events in eventList is reported by this MB-SMF",
            ));
        }
        let mbs_session_id = document
            .get("mbsSessionId")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        Ok(Self {
            family,
            notify_uri,
            notify_correlation_id,
            events,
            expires_at,
            mbs_session_id,
            document,
            owner: from.owner,
            to_smf: from.is_smf,
        })
    }

    /// Make this the subscription of `session`: one in a session create does not
    /// name it (TS 29.571 Table 5.9.4.7-1).
    pub fn for_session(mut self, session: MbsSessionId) -> Self {
        self.document["mbsSessionId"] = serde_json::to_value(&session).unwrap_or_default();
        self.mbs_session_id = Some(session);
        self
    }

    /// The immediate reports asked for, from the present state of `session`. An
    /// event reported here whose mode is one-time is done (TS 29.532 §5.3.2.9.2).
    pub fn immediate_reports(
        &mut self,
        session: &MbsSession,
        now: u64,
    ) -> Vec<ContextStatusEventReport> {
        let mut reports = Vec::new();
        self.events.retain(|e| {
            let report = e
                .immediate
                .then(|| ContextStatusEventReport::of(&e.event_type, session, None, now))
                .flatten();
            let done = e.one_time && report.is_some();
            reports.extend(report);
            !done
        });
        reports
    }

    /// Whether `event_type` is still to be reported.
    pub fn matches(&self, event_type: &str) -> bool {
        self.events.iter().any(|e| e.event_type == event_type)
    }

    /// Whether this subscription is for `session` (#3111). The session is not
    /// optional: an event always belongs to one.
    pub fn matches_session(&self, session: &MbsSessionId) -> bool {
        self.mbs_session_id
            .as_ref()
            .is_some_and(|named| named.same_session(session))
    }
}

/// In-memory subscription store keyed by UUID subscription ID.
///
/// Wrapping in a [`std::sync::Mutex`] at the [`crate::context::MbSmfContext`]
/// level gives interior mutability consistent with the `TmgiPool` pattern.
#[derive(Debug, Default)]
pub struct SubscriptionStore {
    entries: HashMap<String, SubEntry>,
}

impl SubscriptionStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a new subscription; returns the generated subscription ID.
    pub fn add(&mut self, entry: SubEntry) -> String {
        let id = Uuid::new_v4().to_string();
        self.entries.insert(id.clone(), entry);
        id
    }

    /// Remove a subscription (DELETE). Returns false if not found.
    pub fn remove(&mut self, id: &str) -> bool {
        self.entries.remove(id).is_some()
    }

    /// #1865: the owner of subscription `id`: `None` if there is no such
    /// subscription, `Some(None)` if it is ownerless.
    pub fn owner_of(&self, id: &str) -> Option<Option<String>> {
        self.entries.get(id).map(|e| e.owner.clone())
    }

    /// Retrieve a subscription by ID.
    pub fn get(&self, id: &str) -> Option<&SubEntry> {
        self.entries.get(id)
    }

    /// Apply the RFC 6902 `patch` to subscription `id`, all of it or nothing, and
    /// return the document as accepted. `None`: no such subscription.
    ///
    /// The MBS session is not one of the attributes a consumer may change
    /// (TS 29.532 §5.3.2.6.3, §5.3.2.9.3). `from_smf`: whether the request is shown to come
    /// from an SMF. The subscriber stays one once it was.
    pub fn patch(
        &mut self,
        id: &str,
        patch: &serde_json::Value,
        from_smf: bool,
        now: u64,
        max_secs: u64,
    ) -> Option<Result<serde_json::Value, Refusal>> {
        self.purge_expired(now);
        let entry = self.entries.get_mut(id)?;
        let mut document = entry.document.clone();
        if let Err(e) = nextgcore_sbi::json_patch::apply_patch(&mut document, patch) {
            return Some(Err(refuse(
                "OPTIONAL_IE_INCORRECT",
                format!("PatchData: {e}"),
            )));
        }
        if document.get("mbsSessionId") != entry.document.get("mbsSessionId") {
            return Some(Err(refuse(
                "OPTIONAL_IE_INCORRECT",
                "mbsSessionId of a subscription cannot be changed",
            )));
        }
        let same_events = document.get("eventList") == entry.document.get("eventList");
        let from = Subscriber {
            owner: entry.owner.clone(),
            is_smf: entry.to_smf || from_smf,
        };
        Some(
            SubEntry::from_document(entry.family, &document, from, now, max_secs).map(|mut new| {
                // What was reported once stays so, unless the events are set anew.
                if same_events {
                    new.events = std::mem::take(&mut entry.events);
                }
                *entry = new;
                entry.document.clone()
            }),
        )
    }

    /// The subscriptions `event_type` of `session` is to be reported to. A
    /// one-time event is reported with this, so it is not returned again.
    pub fn take_matching(
        &mut self,
        event_type: &str,
        session: &MbsSessionId,
        now: u64,
    ) -> Vec<SubEntry> {
        self.purge_expired(now);
        let mut matching = Vec::new();
        for entry in self.entries.values_mut() {
            if entry.matches(event_type) && entry.matches_session(session) {
                matching.push(entry.clone());
                entry
                    .events
                    .retain(|e| !(e.one_time && e.event_type == event_type));
            }
        }
        matching
    }

    /// `session` is gone, and its subscriptions with it: a later session with the
    /// same TMGI is another one.
    pub fn end_session(&mut self, session: &MbsSessionId) {
        self.entries.retain(|_, e| !e.matches_session(session));
    }

    /// Drop the subscriptions whose expiry time has come.
    pub fn purge_expired(&mut self, now: u64) {
        self.entries.retain(|_, e| e.expires_at > now);
    }

    /// Number of active subscriptions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Outbound notification (fire-and-forget)
// ---------------------------------------------------------------------------

/// POST a serializable `body` to `notify_uri` via the shared SBI client pool.
///
/// Failures are logged as warnings; the caller must not depend on delivery
/// confirmation (spec allows best-effort for outbound notify). [mbsmfd-05]
pub async fn send_notify_post(
    callback: nextgcore_sbi::callback::Callback,
    notify_uri: &str,
    body: &impl Serialize,
) {
    let body_val = match serde_json::to_value(body) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("[sub] serialize notification failed: {e}");
            return;
        }
    };

    let to = match CallbackUri::new(notify_uri) {
        Ok(to) => to,
        Err(why) => {
            log::warn!(
                "[sub] notifyUri {notify_uri} is {why}",
                notify_uri = nextgcore_sbi::log_redact::redact_last_segment(notify_uri)
            );
            return;
        }
    };

    let client = nextgcore_sbi::context::global_context().callback_client(&to);
    match client.notify_json(callback, to.path(), &body_val).await {
        Ok(rsp) if rsp.status / 100 == 2 => {
            log::debug!(
                "[sub] notification delivered to {notify_uri} ({})",
                rsp.status,
                notify_uri = nextgcore_sbi::log_redact::redact_last_segment(notify_uri)
            );
        }
        Ok(rsp) => {
            log::warn!(
                "[sub] notification to {notify_uri} returned {}",
                rsp.status,
                notify_uri = nextgcore_sbi::log_redact::redact_last_segment(notify_uri)
            );
        }
        Err(e) => {
            log::warn!(
                "[sub] notification to {notify_uri} failed: {e}",
                notify_uri = nextgcore_sbi::log_redact::redact_last_segment(notify_uri)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types;

    const NOW: u64 = 1_900_000_000;

    fn session(service: &str) -> serde_json::Value {
        serde_json::json!({ "tmgi": { "mbsServiceId": service,
                                      "plmnId": { "mcc": "001", "mnc": "01" } } })
    }

    fn id_of(service: &str) -> MbsSessionId {
        serde_json::from_value(session(service)).unwrap()
    }

    /// A ContextStatus subscription of `service` to `events`, known by `corr`.
    fn document(service: &str, corr: &str, events: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "nfcInstanceId": "smf-1", "mbsSessionId": session(service),
                            "eventList": events, "notifyUri": "https://a/cb",
                            "notifyCorrelationId": corr })
    }

    fn entry_of(document: &serde_json::Value) -> Result<SubEntry, Refusal> {
        SubEntry::from_document(
            Family::ContextStatus,
            document,
            Subscriber::default(),
            NOW,
            3600,
        )
    }

    fn entry(service: &str, corr: &str) -> SubEntry {
        let events = serde_json::json!([{ "eventType": "SESSION_RELEASE" }]);
        entry_of(&document(service, corr, events)).unwrap()
    }

    fn reported_to(
        store: &mut SubscriptionStore,
        event: &str,
        service: &str,
        now: u64,
    ) -> Vec<String> {
        store
            .take_matching(event, &id_of(service), now)
            .into_iter()
            .filter_map(|e| e.notify_correlation_id)
            .collect()
    }

    // ---- SubscriptionStore CRUD ----

    #[test]
    fn test_store_add_remove() {
        let mut store = SubscriptionStore::new();
        let id = store.add(entry("010203", "c1"));
        assert_eq!(store.len(), 1);
        assert!(store.get(&id).is_some());

        assert!(store.remove(&id));
        assert_eq!(store.len(), 0);
        // Removing a non-existent id returns false.
        assert!(!store.remove(&id));
    }

    /// #3112: a PATCH is applied as RFC 6902 has it, or refused and nothing is.
    #[test]
    fn a_patched_subscription_is_checked_like_a_new_one_3112() {
        let mut store = SubscriptionStore::new();
        let id = store.add(entry("010203", "c1"));
        let set = |path: &str, value: serde_json::Value| serde_json::json!([{ "op": "add", "path": path, "value": value }]);
        let doc = store
            .patch(
                &id,
                &set("/notifyCorrelationId", "c2".into()),
                false,
                NOW,
                3600,
            )
            .unwrap()
            .unwrap();
        assert_eq!(doc["notifyCorrelationId"], "c2");
        assert_eq!(
            reported_to(&mut store, "SESSION_RELEASE", "010203", NOW),
            ["c2"]
        );

        for (bad, why) in [
            (set("/mbsSessionId", session("ffffff")), "another session"),
            (
                serde_json::json!([{ "op": "remove", "path": "/mbsSessionId" }]),
                "no session",
            ),
            (
                serde_json::json!([{ "op": "remove", "path": "/notifyUri" }]),
                "no notifyUri",
            ),
            (set("/eventList", serde_json::json!([])), "no event"),
            (
                set("/expiryTime", unix_to_rfc3339(NOW - 1).into()),
                "expired",
            ),
            (
                serde_json::json!([{ "op": "replace", "path": "/nothing", "value": 1 }]),
                "no target",
            ),
        ] {
            assert!(
                store.patch(&id, &bad, false, NOW, 3600).unwrap().is_err(),
                "{why}"
            );
            assert_eq!(store.get(&id).unwrap().document, doc, "{why}");
        }
        assert!(store
            .patch(
                "nonexistent",
                &set("/notifyCorrelationId", "c".into()),
                false,
                NOW,
                3600
            )
            .is_none());
    }

    #[test]
    fn test_store_matching_event_filter() {
        let mut store = SubscriptionStore::new();
        store.add(entry("010203", "release"));
        let both =
            serde_json::json!([{ "eventType": "SESSION_RELEASE" }, { "eventType": "QOS_INFO" }]);
        store.add(entry_of(&document("010203", "both", both)).unwrap());

        let mut release = reported_to(&mut store, "SESSION_RELEASE", "010203", NOW);
        release.sort();
        assert_eq!(release, ["both", "release"]);
        assert_eq!(reported_to(&mut store, "QOS_INFO", "010203", NOW), ["both"]);
    }

    /// #3111: an event of a session reaches the subscriptions that name this
    /// session, and one that names none gets nothing.
    #[test]
    fn a_subscription_gets_the_events_of_its_own_session_only_3111() {
        let mut store = SubscriptionStore::new();
        store.add(entry("010203", "a"));
        store.add(entry("0a0b0c", "b"));
        store.add(SubEntry {
            mbs_session_id: None,
            ..entry("010203", "none")
        });
        for (service, expected) in [
            ("010203", vec!["a"]),
            ("0A0B0C", vec!["b"]),
            ("ffffff", vec![]),
        ] {
            let got = reported_to(&mut store, "SESSION_RELEASE", service, NOW);
            assert_eq!(got, expected, "{service}");
        }
        store.end_session(&id_of("010203"));
        assert_eq!(store.len(), 2, "only the subscription of that session ends");
    }

    /// #3112: a subscription ends at its expiry time, which is the operator's
    /// limit unless the consumer asks for less.
    #[test]
    fn a_subscription_ends_at_its_expiry_time_3112() {
        let mut store = SubscriptionStore::new();
        for (corr, asked, granted) in [
            ("none", None, NOW + 3600),
            ("less", Some(NOW + 60), NOW + 60),
            ("more", Some(NOW + 9999), NOW + 3600),
        ] {
            let mut doc = entry("010203", corr).document;
            doc.as_object_mut().unwrap().remove("expiryTime");
            if let Some(at) = asked {
                doc["expiryTime"] = unix_to_rfc3339(at).into();
            }
            let entry = entry_of(&doc).unwrap();
            assert_eq!(entry.expires_at, granted, "{corr}");
            assert_eq!(
                entry.document["expiryTime"],
                unix_to_rfc3339(granted),
                "{corr}"
            );
            store.add(entry);
        }
        for bad in ["yesterday", "2001-01-01T00:00:00Z"] {
            let mut doc = entry("010203", "bad").document;
            doc["expiryTime"] = bad.into();
            assert_eq!(
                entry_of(&doc).unwrap_err().cause,
                "OPTIONAL_IE_INCORRECT",
                "{bad}"
            );
        }

        assert_eq!(
            reported_to(&mut store, "SESSION_RELEASE", "010203", NOW + 59).len(),
            3
        );
        let mut left = reported_to(&mut store, "SESSION_RELEASE", "010203", NOW + 60);
        left.sort();
        assert_eq!(left, ["more", "none"]);
        assert_eq!(store.len(), 2, "gone, not only silent");
        assert!(reported_to(&mut store, "SESSION_RELEASE", "010203", NOW + 3600).is_empty());
        assert!(store.is_empty());
    }

    /// #3112: a one-time event is reported once; another PATCH does not renew it,
    /// setting the events does.
    #[test]
    fn a_one_time_event_is_reported_once_3112() {
        nextgcore_sbi::test_support::use_dev_profile();
        let mut store = SubscriptionStore::new();
        let events = serde_json::json!([
            { "eventType": "QOS_INFO", "reportingMode": "ONE_TIME" },
            { "eventType": "SESSION_RELEASE", "reportingMode": "CONTINUOUS" },
        ]);
        let id = store.add(entry_of(&document("010203", "c", events.clone())).unwrap());
        let reports = |store: &mut SubscriptionStore, event: &str| {
            reported_to(store, event, "010203", NOW).len()
        };
        assert_eq!(reports(&mut store, "QOS_INFO"), 1);
        assert_eq!(reports(&mut store, "QOS_INFO"), 0);
        assert_eq!(reports(&mut store, "SESSION_RELEASE"), 1);
        assert_eq!(reports(&mut store, "SESSION_RELEASE"), 1);

        let mut patch = |path: &str, value: serde_json::Value| {
            let ops = serde_json::json!([{ "op": "add", "path": path, "value": value }]);
            store.patch(&id, &ops, false, NOW, 3600).unwrap().unwrap();
            reports(&mut store, "QOS_INFO")
        };
        assert_eq!(patch("/notifyUri", "http://b/cb".into()), 0);
        let mut renewed = events;
        renewed.as_array_mut().unwrap().reverse();
        assert_eq!(patch("/eventList", renewed), 1);
    }

    /// #3112: an event this MB-SMF never reports is left out of the accepted list.
    #[test]
    fn an_event_that_is_never_reported_is_not_accepted_3112() {
        let events = serde_json::json!([
            { "eventType": "NOT_AN_EVENT" },
            { "eventType": "STATUS_INFO" },
        ]);
        let entry = entry_of(&document("010203", "c", events)).unwrap();
        assert_eq!(
            entry.document["eventList"],
            serde_json::json!([{ "eventType": "STATUS_INFO" }])
        );
        assert!(!entry.matches("NOT_AN_EVENT"));
        let none = serde_json::json!([{ "eventType": "NOT_AN_EVENT" }]);
        assert!(entry_of(&document("010203", "c", none)).is_err());
    }

    /// #3265: under the production profile a subscription with an `http` URI is refused.
    #[test]
    fn a_callback_uri_in_clear_is_refused_in_production_3265() {
        nextgcore_sbi::test_support::run_in_production("subscription::tests::in_production_3265");
    }

    #[test]
    #[ignore = "a_callback_uri_in_clear_is_refused_in_production_3265 runs it"]
    fn in_production_3265() {
        let events = serde_json::json!([{ "eventType": "SESSION_RELEASE" }]);
        let mut document = document("010203", "c", events);
        document["notifyUri"] = "https://a/cb".into();
        assert!(entry_of(&document).is_ok());
        document["notifyUri"] = "http://a/cb".into();
        let refused = entry_of(&document).unwrap_err();
        assert_eq!(refused.cause, "MANDATORY_IE_INCORRECT");
        assert!(refused.detail.contains("https"), "{}", refused.detail);
    }

    #[tokio::test]
    async fn the_scheme_of_the_callback_uri_decides_on_tls_3265() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        for (scheme, tls) in [("https", true), ("http", false)] {
            let consumer = nextgcore_sbi::test_support::FirstOctet::listen().await;
            let kind = nextgcore_sbi::callback::Callback::NMBSMF_MBS_SESSION_STATUS;
            let body = serde_json::json!({});
            send_notify_post(kind, &consumer.uri(scheme), &body).await;
            assert_eq!(consumer.was_tls().await, tls, "{scheme}");
        }
    }

    // ---- StatusSubscribeReqData serde ----

    #[test]
    fn test_status_subscribe_req_roundtrip() {
        let json = r#"{"subscription":{"eventList":[{"eventType":"BROADCAST_DELIVERY_STATUS"}],"notifyUri":"http://smf:8080/notify","notifyCorrelationId":"corr-001"}}"#;
        let req: StatusSubscribeReqData = serde_json::from_str(json).unwrap();
        assert_eq!(
            req.subscription.event_list[0].event_type,
            "BROADCAST_DELIVERY_STATUS"
        );
        assert_eq!(req.subscription.notify_uri, "http://smf:8080/notify");
        // Round-trip.
        let back: StatusSubscribeReqData =
            serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(back.subscription.notify_uri, "http://smf:8080/notify");
    }

    // ---- ContextStatusSubscribeReqData serde ----

    #[test]
    fn test_context_status_subscribe_req_roundtrip() {
        let req = ContextStatusSubscribeReqData {
            subscription: ContextStatusSubscription {
                nfc_instance_id: "smf-1".to_string(),
                mbs_session_id: types::MbsSessionId {
                    tmgi: Some(types::Tmgi {
                        mbs_service_id: "010203".to_string(),
                        plmn_id: types::PlmnId {
                            mcc: "001".to_string(),
                            mnc: "01".to_string(),
                        },
                    }),
                    ssm: None,
                },
                event_list: vec![ContextStatusEvent {
                    event_type: "SESSION_RELEASE".to_string(),
                    immediate_report_ind: None,
                    reporting_mode: None,
                }],
                notify_uri: "http://smf:9000/ctx-notify".to_string(),
                notify_correlation_id: None,
                expiry_time: None,
            },
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"nfcInstanceId\""));
        assert!(json.contains("\"SESSION_RELEASE\""));
        let back: ContextStatusSubscribeReqData = serde_json::from_str(&json).unwrap();
        assert_eq!(back.subscription.nfc_instance_id, "smf-1");
    }

    // ---- StatusNotifyReqData serde ----

    #[test]
    fn test_status_notify_req_roundtrip() {
        let n = StatusNotifyReqData {
            event_list: MbsSessionEventReportList {
                event_report_list: vec![MbsSessionEventReport::terminated(NOW)],
                notify_correlation_id: Some("corr-001".to_string()),
            },
        };
        let json = serde_json::to_string(&n).unwrap();
        assert!(json.contains("\"eventList\""));
        assert!(json.contains("\"eventReportList\""));
        assert!(json.contains("\"BROADCAST_DELIVERY_STATUS\""));
        assert!(
            !json.contains("mbsEvent"),
            "old bespoke field must be absent"
        );
        let back: StatusNotifyReqData = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.event_list.event_report_list[0].event_type,
            "BROADCAST_DELIVERY_STATUS"
        );
    }

    // ---- ContextStatusNotifyReqData serde ----

    #[test]
    fn test_context_status_notify_req_roundtrip() {
        let n = ContextStatusNotifyReqData {
            report_list: vec![ContextStatusEventReport::new("SESSION_RELEASE", NOW)],
            notify_correlation_id: None,
        };
        let json = serde_json::to_string(&n).unwrap();
        assert!(json.contains("\"reportList\""));
        assert!(json.contains("\"SESSION_RELEASE\""));
        assert!(json.contains("\"timeStamp\""));
        assert!(
            !json.contains("\"mbsEvent\""),
            "old bespoke field must be absent"
        );
        let back: ContextStatusNotifyReqData = serde_json::from_str(&json).unwrap();
        assert_eq!(back.report_list[0].event_type, "SESSION_RELEASE");
    }
}
