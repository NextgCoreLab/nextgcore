//! Nudm_SDM Data Change Notification and Nudm_EE Event Occurrence producers
//! (TS 29.503 §5.2.2.5.2, §5.5.2.5).
//!
//! Before this module the UDM's event-exposure surfaces were facades: a consumer
//! could `POST` an `SdmSubscription` or an `EeSubscription`, receive `201`, and
//! then hear nothing ever again, because no code path in the crate produced a
//! notification. `lib.rs` and `context.rs` both carried comments admitting it.
//!
//! # What triggers a notification
//!
//! The UDM is mostly a read-through to the UDR, so it observes few writes of its
//! own. The ones it does observe are the UECM lifecycle transitions — an AMF or
//! SMF registering, updating or deregistering a UE — and those *are* changes to a
//! monitored SDM resource (the UE's context data set) as well as EE-reportable
//! events. Both producers therefore hook the same sites in `uecm.rs`, which is
//! coherent rather than coincidental: one transition, two audiences.
//!
//! [`notify_ue_context_change`] is the entry point, and is deliberately shaped so
//! any future data-set write can call it without knowing about subscriptions.

use crate::notify_queue::{Notification, Wanted};
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::moved_consumer::Consumer;
use serde_json::{json, Value};

/// Env switch to silence both producers.
///
/// Default **on**. An off-by-default producer would leave the gap open for every
/// deployment that did not know to flip it, and the usual argument for gating new
/// outbound traffic does not apply here: a notification is only ever sent to a
/// `callbackReference` a consumer explicitly subscribed with, so a deployment that
/// subscribes to nothing sees no new traffic at all. The switch exists for the
/// case where a consumer subscribes and then cannot cope with being notified.
const NOTIFY_DISABLE_ENV: &str = "UDM_NOTIFY_DISABLE";

/// Are the notification producers enabled?
pub fn notifications_enabled() -> bool {
    !matches!(
        std::env::var(NOTIFY_DISABLE_ENV).as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE")
    )
}

/// The events a Nudm_EE subscription can have here: those that [`UeContextEvent`]
/// reports as, and the location, which only the AMF reports. A request for another one is
/// refused (#2792).
pub const EE_EVENT_TYPES: [&str; 5] = [REACHABLE, REACHABLE_FOR_SMS, LOSS, PDN_STATUS, LOCATION];
/// Reported by the serving AMF only (`ee_amf`).
pub(crate) const LOCATION: &str = "LOCATION_REPORTING";
pub(crate) const REACHABLE: &str = "UE_REACHABILITY_FOR_DATA";
/// For SMS over NAS (#3865).
pub(crate) const REACHABLE_FOR_SMS: &str = "UE_REACHABILITY_FOR_SMS";
const LOSS: &str = "LOSS_OF_CONNECTIVITY";
const PDN_STATUS: &str = "PDN_CONNECTIVITY_STATUS";

/// The UECM transition that occurred, as both an SDM changed-resource and an EE
/// event type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UeContextEvent {
    /// An AMF registered for 3GPP access (TS 29.503 §5.3.2.2.2).
    AmfRegistered,
    /// A registered AMF context was updated.
    AmfContextUpdated,
    /// The AMF deregistered (§5.3.2.3.2).
    AmfDeregistered,
    /// An SMF registered a PDU session (§5.3.2.2.4).
    SmfRegistered,
    /// An SMF deregistered its PDU session(s).
    SmfDeregistered,
    /// An SMSF registered for an access (§5.3.2.2.6).
    SmsfRegistered(crate::uecm::UecmAccess),
}

impl UeContextEvent {
    /// The SDM data set this transition changes, as the resource-URI suffix a
    /// subscriber's `monitoredResourceUris` would name.
    ///
    /// AMF transitions change the UE's AMF context data set; SMF transitions
    /// change the SMF one. Reporting a single catch-all resource instead would
    /// wake every subscriber on every transition.
    pub fn changed_data_set(&self) -> &'static str {
        match self {
            Self::AmfRegistered | Self::AmfContextUpdated | Self::AmfDeregistered => {
                "ue-context-in-amf-data"
            }
            Self::SmfRegistered | Self::SmfDeregistered => "ue-context-in-smf-data",
            Self::SmsfRegistered(_) => "ue-context-in-smsf-data",
        }
    }

    /// The Nudm_EE event type (TS 29.503 `EventType`) this transition reports as.
    pub fn ee_event_type(&self) -> &'static str {
        match self {
            // A UE whose AMF context appears or is refreshed is reachable; one
            // whose AMF context is gone is not (TS 29.503 EventType
            // UE_REACHABILITY_FOR_DATA / LOSS_OF_CONNECTIVITY).
            Self::AmfRegistered | Self::AmfContextUpdated => REACHABLE,
            Self::AmfDeregistered => LOSS,
            Self::SmfRegistered | Self::SmfDeregistered => PDN_STATUS,
            // Table 6.4.6.3.3-1: "reported when an SMSF is being registered in UDM".
            Self::SmsfRegistered(_) => REACHABLE_FOR_SMS,
        }
    }

    /// Is this transition a deregistration? Used only for the report's own
    /// human-readable framing, never for routing.
    fn is_removal(&self) -> bool {
        matches!(self, Self::AmfDeregistered | Self::SmfDeregistered)
    }
}

/// Build the `ModificationNotification` body (TS 29.503 §6.1.6.2.x).
///
/// `notifyItems` carries one `NotifyItem` per changed resource, each with the
/// resource's identifier and a `changes` list of RFC 7396-shaped `ChangeItem`s.
pub fn build_modification_notification(supi: &str, event: UeContextEvent) -> Value {
    let resource_id = format!("/nudm-sdm/v2/{supi}/{}", event.changed_data_set());
    json!({
        "notifyItems": [{
            "resourceId": resource_id,
            "changes": [{
                // RFC 7396 op names, as ChangeItem uses (TS 29.571).
                "op": if event.is_removal() { "REMOVE" } else { "REPLACE" },
                "path": format!("/{}", event.changed_data_set()),
            }],
        }],
    })
}

/// The `LossOfConnectivityReason` (TS 29.518 §6.2.6.3.12) of a loss of
/// connectivity the UDM itself detects: the serving AMF deregistered the UE.
pub const UDM_DETECTED_LOSS_REASON: &str = "DEREGISTERED";

/// Whether `ue` is a GPSI (TS 29.571 `Gpsi`: an MSISDN or an external identifier).
pub(crate) fn is_gpsi(ue: &str) -> bool {
    ue.starts_with("msisdn-") || ue.starts_with("extid-")
}

/// The body of an Event Occurrence Notification: a bare list of `MonitoringReport` (TS 29.503
/// Table 6.4.5.2-2, §6.4.6.2.4), one for each of `reference_ids`, which are the keys of the
/// configurations that monitor this event (#1438).
///
/// `subscribed` is the `ueIdentity` of the subscription. A report for a GPSI names that and
/// not the SUPI (#2789), and one for a SUPI needs no name. For `anyUE` the SUPI is in
/// `report`, as the UDM has no GPSI for it here.
pub fn build_monitoring_report(
    subscribed: &str,
    supi: &str,
    reference_ids: &[&str],
    event: UeContextEvent,
    timestamp: &str,
) -> Value {
    let reports = reference_ids.iter().map(|reference_id| {
        // A `Uint64` here, although it is a string as the key of a map (Table 6.4.6.3.2-1).
        let reference_id = reference_id
            .parse::<u64>()
            .map_or_else(|_| json!(reference_id), |id| json!(id));
        let mut item = json!({
            "referenceId": reference_id,
            "eventType": event.ee_event_type(),
            "timeStamp": timestamp,
        });
        if is_gpsi(subscribed) {
            item["gpsi"] = json!(subscribed);
        }
        match event {
            UeContextEvent::AmfDeregistered => {
                item["report"] = json!({ "lossOfConnectReason": UDM_DETECTED_LOSS_REASON });
            }
            UeContextEvent::SmfRegistered => {
                item["report"] = json!({ "pdnConnStat": "ESTABLISHED" });
            }
            UeContextEvent::SmfDeregistered => {
                item["report"] = json!({ "pdnConnStat": "RELEASED" });
            }
            UeContextEvent::SmsfRegistered(access) => {
                item["reachabilityForSmsReport"] =
                    json!({ "smsfAccessType": access.access_type() });
            }
            UeContextEvent::AmfRegistered | UeContextEvent::AmfContextUpdated => {}
        }
        if subscribed == "anyUE" {
            item["report"]["supi"] = json!(supi);
        }
        item
    });
    reports.collect()
}

// The RFC 3339 migration: udmd's own `epoch_to_rfc3339` used to live here. It is
// now re-exported from `nextgcore_sbi::datetime` below, so a leap-year or offset fix
// reaches every producer at once instead of one of six copies. The two bodies were
// BYTE-IDENTICAL -- the shared module was derived from this one -- so nothing about
// the emitted timestamp changed.
pub use nextgcore_sbi::datetime::epoch_to_rfc3339;

/// The notifications that were queued for a transition.
#[derive(Default)]
pub struct Told {
    sdm: Vec<tokio::sync::oneshot::Receiver<bool>>,
    ee: Vec<tokio::sync::oneshot::Receiver<bool>>,
}

impl Told {
    /// Wait until each was answered or given up: how many SDM and how many EE
    /// notifications were answered.
    pub async fn delivered(self) -> (usize, usize) {
        let (mut sdm, mut ee) = (0, 0);
        for answered in self.sdm {
            sdm += usize::from(answered.await.unwrap_or(false));
        }
        for answered in self.ee {
            ee += usize::from(answered.await.unwrap_or(false));
        }
        (sdm, ee)
    }
}

/// Queue the SDM and EE notifications for a UECM transition (`notify_queue`).
///
/// Called after the UDR took the write, so a consumer that reads the data set on a
/// notification finds what it is about. It does not wait for the consumers (#2776): one
/// that is down delays neither the UECM operation nor another consumer.
pub async fn notify_ue_context_change(supi: &str, event: UeContextEvent) -> Told {
    notify_ue_context(supi, event, true).await
}

/// The change of the AMF context of `supi` by the registration `body`. An AMF that says that
/// the UE is not reachable reports itself when it is (TS 29.503 §5.3.2.2.2 step 2a). For
/// `UNKNOWN` the operator decides, and this UDM reports nothing either.
pub async fn notify_amf_registration(supi: &str, event: UeContextEvent, body: &Value) -> Told {
    let indicated = body.get("ueReachableInd").and_then(Value::as_str);
    let reachable = !matches!(indicated, Some("NOT_REACHABLE" | "UNKNOWN"));
    notify_ue_context(supi, event, reachable).await
}

/// [`notify_ue_context_change`], to the subscribers of events only with `to_ee`.
async fn notify_ue_context(supi: &str, event: UeContextEvent, to_ee: bool) -> Told {
    if !notifications_enabled() {
        log::debug!("{NOTIFY_DISABLE_ENV} is set; not notifying for {supi} ({event:?})");
        return Told::default();
    }

    let ctx = crate::context::udm_self();
    let (sdm_subs, ee_subs, serving_amf) = match ctx.read() {
        Ok(context) => (
            context.sdm_subscriptions_for_supi(supi),
            if to_ee {
                context.ee_subscriptions_for_supi(supi)
            } else {
                Vec::new()
            },
            context
                .ue_find_by_supi(supi)
                .and_then(|ue| ue.amf_instance_id),
        ),
        Err(_) => {
            log::error!(
                "UDM context lock poisoned; cannot notify for {ue}",
                ue = log_ue(supi)
            );
            return Told::default();
        }
    };
    // The guard is dropped here, before any `.await`: holding the context lock
    // across an outbound HTTP call would deadlock the subscribe path.
    drop(ctx);

    // #2769: the context may have gone while the UE is registered; the UDR then
    // says which AMF serves it. After a deregistration none does.
    let serving_amf = if serving_amf.is_none()
        && !matches!(event, UeContextEvent::AmfDeregistered)
        && ee_subs.iter().any(|sub| sub.amf_leg.is_some())
    {
        crate::uecm::serving_amf(supi).await.unwrap_or_default()
    } else {
        serving_amf
    };

    let mut told = Told::default();
    let changed = event.changed_data_set();
    for sub in &sdm_subs {
        // TS 29.503 §5.2.2.5.2: notify only the resources the subscriber asked
        // to monitor. An empty list is treated as "everything for this UE" —
        // subscribing to a UE with no resource list is a whole-UE subscription,
        // not a subscription to nothing.
        if !sub.monitored_resource_uris.is_empty()
            && !sub
                .monitored_resource_uris
                .iter()
                .any(|uri| uri.contains(changed))
        {
            log::debug!(
                "SDM subscription {} does not monitor {changed}; not notified",
                sub.id
            );
            continue;
        }
        let Some(callback) = sub.callback_reference.as_deref() else {
            log::warn!("SDM subscription {} has no callbackReference", sub.id);
            continue;
        };
        let body = build_modification_notification(supi, event);
        told.sdm.push(crate::notify_queue::send(Notification {
            kind: nextgcore_sbi::callback::Callback::NUDM_SDM,
            supi: supi.to_string(),
            callback: callback.to_string(),
            consumer: sub.consumer(),
            body,
            what: format!("SDM ModificationNotification ({changed})"),
            // #2770: it may end before its turn comes.
            wanted: Wanted::SdmSubscription(sub.id.clone()),
        }));
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let timestamp = epoch_to_rfc3339(now);
    for sub in &ee_subs {
        // #1438 (TS 29.503 §5.5.2.2): a subscriber is sent only the events it
        // configured. This loop used to post every event to every subscription,
        // so a LOSS_OF_CONNECTIVITY subscriber heard about every registration.
        let configurations = sub.configurations_for(event.ee_event_type());
        // #1440: while the UDM's subscription at the serving AMF is confirmed for
        // this subscriber as it is now, the AMF reports the event itself, with its
        // own reason; raising it here too would report one loss twice.
        if !configurations.is_empty()
            && !matches!(event, UeContextEvent::SmsfRegistered(_))
            && crate::ee_amf::amf_reports(sub, event.ee_event_type(), serving_amf.as_deref())
        {
            log::debug!(
                "EE subscription {}: {} is reported by the serving AMF; not raised here",
                sub.id,
                event.ee_event_type()
            );
            continue;
        }
        if configurations.is_empty() {
            log::debug!(
                "EE subscription {} does not monitor {}; not notified",
                sub.id,
                event.ee_event_type()
            );
            continue;
        }
        let reference_ids: Vec<&str> = configurations
            .iter()
            .map(|c| c.reference_id.as_str())
            .collect();
        let body =
            build_monitoring_report(&sub.ue_identity, supi, &reference_ids, event, &timestamp);
        told.ee.push(crate::notify_queue::send(Notification {
            kind: nextgcore_sbi::callback::Callback::NUDM_EE,
            supi: supi.to_string(),
            callback: sub.callback_reference.clone(),
            consumer: Consumer::verified(sub.owner.as_deref()),
            body,
            what: format!("EE MonitoringReport ({})", event.ee_event_type()),
            wanted: Wanted::EeSubscription(sub.id.clone()),
        }));
    }

    told
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{udm_context_init, udm_self, UdmEeSubscription, UdmSdmSubscription};
    use nextgcore_sbi::message::{SbiRequest, SbiResponse};
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use std::sync::{Arc, Mutex};

    /// The crate-wide serializer, not a lock of our own.
    ///
    /// Three separate pieces of process-global state are in play: the UDM context
    /// these tests insert subscriptions into, the `UDM_NOTIFY_DISABLE` env var, and
    /// the SBI profile override — which `app.rs`'s
    /// `test_http_generate_auth_data_flows` also sets. A private lock only
    /// serialized these tests against EACH OTHER, so that sibling could still flip
    /// the profile to production between our stub starting and our POST going out;
    /// the failure showed up roughly one run in four as an "HTTP/2 connection
    /// error" that reads as the producer sending nothing. `CONTEXT_GUARD` is the
    /// lock that sibling already takes.
    fn notify_env_lock() -> &'static Mutex<()> {
        &crate::test_support::CONTEXT_GUARD
    }

    /// A real `EeSubscription` body monitoring `(referenceId, eventType)` pairs.
    fn ee_body(configs: &[(&str, &str)]) -> String {
        let monitoring: serde_json::Map<String, serde_json::Value> = configs
            .iter()
            .map(|(r, e)| (r.to_string(), serde_json::json!({ "eventType": e })))
            .collect();
        serde_json::json!({
            "callbackReference": "http://consumer.example.com/ee",
            "monitoringConfigurations": monitoring,
        })
        .to_string()
    }

    /// A stub consumer that records every notification body it is POSTed.
    ///
    /// The returned `SbiServer` must be held: dropping it closes the listener and
    /// every delivery then fails with connection-refused, which looks exactly
    /// like the producer not sending anything.
    async fn stub_callback() -> (SbiServer, String, Arc<Mutex<Vec<serde_json::Value>>>) {
        // Declared, not inherited: these tests drive the production peer-call path
        // against a loopback PLAINTEXT stub, i.e. a dev-profile deployment (issue
        // #63). The override is process-global and `test_http_generate_auth_data_flows`
        // in app.rs sets it without resetting, so before declaring it here these
        // tests passed or failed on TEST ORDER — inheriting TLS when they ran
        // first and plaintext when they ran after it. The symptom was an
        // "HTTP/2 connection error" that reads as the producer sending nothing.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let (addr_listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), addr_listener);
        server
            .start(move |req: SbiRequest| {
                let sink = Arc::clone(&sink);
                async move {
                    if let Some(body) = req.http.content.as_deref() {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                            let kind = if v.get("notifyItems").is_some() {
                                "Nudm_SDM_Notification; apiversion=2"
                            } else {
                                "Nudm_EE_eventOccurrenceNotification"
                            };
                            nextgcore_sbi::test_support::assert_callback(&req, Some(kind));
                            sink.lock().expect("sink").push(v);
                        }
                    }
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("stub callback starts");
        // `start` spawns the accept loop, so wait for the port to accept before
        // returning: otherwise the first POST races the listener and the test
        // reads as "nothing was sent".
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let uri = format!("http://127.0.0.1:{}/callback", addr.port());
        (server, uri, seen)
    }

    /// Drop every subscription that could reach `supi`, so each test starts from
    /// a known state.
    ///
    /// `udm_context_init` does not reset the process-global context, and these
    /// tests share it. Without this the `anyUE` EE subscription one of them
    /// inserts would leak into the others' delivery counts — they would pass or
    /// fail on test ORDER, which is the recorded process-global hazard in this
    /// repo. Cleaning up front rather than at the end also survives a test that
    /// panics part-way.
    fn clear_subscriptions_for(supi: &str) {
        let ctx = udm_self();
        let Ok(guard) = ctx.read() else { return };
        for sub in guard.sdm_subscriptions_for_supi(supi) {
            guard.sdm_subscription_remove(&sub.id);
        }
        for sub in guard.ee_subscriptions_for_supi(supi) {
            guard.ee_subscription_remove(&sub.id);
        }
    }

    async fn wait_for(
        seen: &Arc<Mutex<Vec<serde_json::Value>>>,
        want: usize,
    ) -> Vec<serde_json::Value> {
        for _ in 0..100 {
            {
                let got = seen.lock().expect("sink");
                if got.len() >= want {
                    return got.clone();
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        seen.lock().expect("sink").clone()
    }

    #[test]
    fn ue_context_events_map_to_their_data_set_and_ee_event_type() {
        // AMF transitions change the AMF context data set, SMF ones the SMF data
        // set. A single catch-all resource would wake every subscriber on every
        // transition.
        assert_eq!(
            UeContextEvent::AmfRegistered.changed_data_set(),
            "ue-context-in-amf-data"
        );
        assert_eq!(
            UeContextEvent::AmfDeregistered.changed_data_set(),
            "ue-context-in-amf-data"
        );
        assert_eq!(
            UeContextEvent::SmfRegistered.changed_data_set(),
            "ue-context-in-smf-data"
        );
        assert_ne!(
            UeContextEvent::AmfRegistered.changed_data_set(),
            UeContextEvent::SmfRegistered.changed_data_set()
        );

        // Reachability appearing and being lost are different EE events; the same
        // value for both would make the report useless.
        assert_eq!(
            UeContextEvent::AmfRegistered.ee_event_type(),
            "UE_REACHABILITY_FOR_DATA"
        );
        assert_eq!(
            UeContextEvent::AmfDeregistered.ee_event_type(),
            "LOSS_OF_CONNECTIVITY"
        );
        assert_ne!(
            UeContextEvent::AmfRegistered.ee_event_type(),
            UeContextEvent::AmfDeregistered.ee_event_type()
        );
    }

    #[test]
    fn notification_bodies_carry_the_spec_shapes() {
        let m =
            build_modification_notification("imsi-001010000000001", UeContextEvent::AmfRegistered);
        let item = &m["notifyItems"][0];
        assert_eq!(
            item["resourceId"], "/nudm-sdm/v2/imsi-001010000000001/ue-context-in-amf-data",
            "the resourceId must be the v2 SDM path the subscriber monitors: {m}"
        );
        assert_eq!(item["changes"][0]["op"], "REPLACE");
        // A deregistration is a removal, not a replacement.
        let d = build_modification_notification("imsi-1", UeContextEvent::AmfDeregistered);
        assert_eq!(d["notifyItems"][0]["changes"][0]["op"], "REMOVE");

        let r = build_monitoring_report(
            "imsi-001010000000001",
            "imsi-001010000000001",
            &["loc-1"],
            UeContextEvent::AmfDeregistered,
            "2026-09-07T12:00:00Z",
        );
        let report = &r[0];
        // #1438: the configuration key, as the consumer gave it.
        assert_eq!(report["referenceId"], "loc-1");
        assert_eq!(report["eventType"], "LOSS_OF_CONNECTIVITY");
        // #1444: timeStamp is a MonitoringReport member (§6.4.6.2.4, M), and a LoC
        // report's `report` is exactly a LossConnectivityReport (§6.4.6.2.17).
        assert_eq!(report["timeStamp"], "2026-09-07T12:00:00Z");
        assert_eq!(
            report["report"],
            json!({ "lossOfConnectReason": "DEREGISTERED" })
        );

        // There is no report for this event, and a number is a number (Uint64).
        let r = build_monitoring_report(
            "imsi-001010000000001",
            "imsi-001010000000001",
            &["18446744073709551615"],
            UeContextEvent::AmfRegistered,
            "2026-09-07T12:00:00Z",
        );
        let report = &r[0];
        assert_eq!(report["eventType"], "UE_REACHABILITY_FOR_DATA");
        assert_eq!(report["timeStamp"], "2026-09-07T12:00:00Z");
        assert_eq!(report["referenceId"], u64::MAX);
        assert_eq!(report.get("report"), None);
    }

    #[test]
    fn epoch_to_rfc3339_formats_utc() {
        assert_eq!(epoch_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(epoch_to_rfc3339(1_000_000_000), "2001-09-09T01:46:40Z");
        // A leap day, which an off-by-one in the civil-date conversion gets wrong.
        assert_eq!(epoch_to_rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    /// Criteria 2 and 5 together: a real monitored-resource change delivers a
    /// ModificationNotification to an SDM subscriber and a MonitoringReport to an
    /// EE subscriber, at their actual callback URIs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize process-global UDM state (context, UDM_NOTIFY_DISABLE, SBI profile)
    async fn a_ue_context_change_notifies_sdm_and_ee_subscribers() {
        let _serial = notify_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        udm_context_init(64, 64);
        let supi = "imsi-001010000000083";
        clear_subscriptions_for(supi);

        let (_sdm_server, sdm_uri, sdm_seen) = stub_callback().await;
        let (_ee_server, ee_uri, ee_seen) = stub_callback().await;

        {
            let ctx = udm_self();
            let guard = ctx.read().expect("context");
            guard.sdm_subscription_insert(UdmSdmSubscription::for_supi(
                supi,
                Some("nf-1".to_string()),
                Some(sdm_uri.clone()),
                vec![format!("/nudm-sdm/v2/{supi}/ue-context-in-amf-data")],
            ));
            guard.ee_subscription_insert(UdmEeSubscription::for_ue(
                supi,
                ee_uri.clone(),
                ee_body(&[("r1", "UE_REACHABILITY_FOR_DATA")]),
            ));
        }

        let (sdm, ee) = notify_ue_context_change(supi, UeContextEvent::AmfRegistered)
            .await
            .delivered()
            .await;
        assert_eq!(sdm, 1, "the SDM subscriber must be notified");
        assert_eq!(ee, 1, "the EE subscriber must be notified");

        let sdm_bodies = wait_for(&sdm_seen, 1).await;
        assert_eq!(sdm_bodies.len(), 1, "got {sdm_bodies:?}");
        assert_eq!(
            sdm_bodies[0]["notifyItems"][0]["resourceId"],
            format!("/nudm-sdm/v2/{supi}/ue-context-in-amf-data")
        );

        let ee_bodies = wait_for(&ee_seen, 1).await;
        assert_eq!(ee_bodies.len(), 1, "got {ee_bodies:?}");
        assert_eq!(ee_bodies[0][0]["eventType"], "UE_REACHABILITY_FOR_DATA");
        assert_eq!(ee_bodies[0].as_array().map(Vec::len), Some(1));
    }

    /// A subscription monitoring a DIFFERENT data set is not notified — otherwise
    /// `monitoredResourceUris` would be decoration.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize process-global UDM state (context, UDM_NOTIFY_DISABLE, SBI profile)
    async fn monitored_resource_uris_narrow_the_sdm_notification() {
        let _serial = notify_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        udm_context_init(64, 64);
        let supi = "imsi-001010000000084";
        clear_subscriptions_for(supi);
        let (_server, uri, seen) = stub_callback().await;

        {
            let ctx = udm_self();
            let guard = ctx.read().expect("context");
            guard.sdm_subscription_insert(UdmSdmSubscription::for_supi(
                supi,
                Some("nf-1".to_string()),
                Some(uri.clone()),
                // Monitors the SMF data set only.
                vec![format!("/nudm-sdm/v2/{supi}/ue-context-in-smf-data")],
            ));
        }

        // An AMF transition must not reach it...
        let (sdm, _) = notify_ue_context_change(supi, UeContextEvent::AmfRegistered)
            .await
            .delivered()
            .await;
        assert_eq!(
            sdm, 0,
            "a subscriber monitoring smf-data must not be woken by an AMF change"
        );
        assert!(seen.lock().expect("sink").is_empty());

        // ...but an SMF transition must.
        let (sdm, _) = notify_ue_context_change(supi, UeContextEvent::SmfRegistered)
            .await
            .delivered()
            .await;
        assert_eq!(sdm, 1);
        assert_eq!(wait_for(&seen, 1).await.len(), 1);
    }

    /// A subscription for a different SUPI is never notified, and `anyUE` EE
    /// subscriptions are.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize process-global UDM state (context, UDM_NOTIFY_DISABLE, SBI profile)
    async fn notifications_are_scoped_to_the_right_subscriber() {
        let _serial = notify_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        udm_context_init(64, 64);
        clear_subscriptions_for("imsi-001010000000085");
        clear_subscriptions_for("imsi-001010000000086");
        clear_subscriptions_for("imsi-001010000000999");
        let (_server, uri, seen) = stub_callback().await;

        {
            let ctx = udm_self();
            let guard = ctx.read().expect("context");
            // SDM subscription for a DIFFERENT UE.
            guard.sdm_subscription_insert(UdmSdmSubscription::for_supi(
                "imsi-001010000000999",
                Some("nf-1".to_string()),
                Some(uri.clone()),
                Vec::new(),
            ));
            // EE subscription scoped to every UE.
            guard.ee_subscription_insert(UdmEeSubscription::for_ue(
                "anyUE",
                uri.clone(),
                ee_body(&[("r1", "UE_REACHABILITY_FOR_DATA")]),
            ));
        }

        let (sdm, ee) =
            notify_ue_context_change("imsi-001010000000085", UeContextEvent::AmfRegistered)
                .await
                .delivered()
                .await;
        assert_eq!(sdm, 0, "another UE's SDM subscription must not be notified");
        assert_eq!(ee, 1, "an anyUE EE subscription covers every UE");
        // #1357: an `anyUE` subscription covers EVERY SUPI, so a UECM operation any
        // concurrently running test makes for its own SUPI is (correctly) reported to
        // this stub too. Count only the reports for this test's SUPI.
        let ours = |seen: &[serde_json::Value]| {
            seen.iter()
                .filter(|b| b[0]["report"]["supi"] == "imsi-001010000000085")
                .count()
        };
        // What a concurrent test does: a UECM event for ANOTHER SUPI. The anyUE
        // subscription is reported it too, which is right, and must not change the
        // count for this UE.
        let (_, other_ee) =
            notify_ue_context_change("imsi-001010000000086", UeContextEvent::AmfRegistered)
                .await
                .delivered()
                .await;
        assert_eq!(other_ee, 1, "anyUE covers the other UE as well");
        let all = wait_for(&seen, 2).await;
        assert_eq!(
            all.len(),
            2,
            "both reports reached the anyUE subscriber: {all:?}"
        );
        assert_eq!(ours(&all), 1, "one report for this UE");

        // An anyUE subscription reaches every SUPI, so it must not outlive this
        // test regardless of what runs next.
        clear_subscriptions_for("imsi-001010000000085");
        clear_subscriptions_for("imsi-001010000000999");
    }

    /// An SDM subscription with an EMPTY monitoredResourceUris is a whole-UE
    /// subscription, not a subscription to nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize process-global UDM state (context, UDM_NOTIFY_DISABLE, SBI profile)
    async fn an_empty_monitored_list_is_a_whole_ue_subscription() {
        let _serial = notify_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        udm_context_init(64, 64);
        let supi = "imsi-001010000000086";
        clear_subscriptions_for(supi);
        let (_server, uri, seen) = stub_callback().await;
        {
            let ctx = udm_self();
            let guard = ctx.read().expect("context");
            guard.sdm_subscription_insert(UdmSdmSubscription::for_supi(
                supi,
                Some("nf-1".to_string()),
                Some(uri.clone()),
                Vec::new(),
            ));
        }
        let (sdm, _) = notify_ue_context_change(supi, UeContextEvent::SmfRegistered)
            .await
            .delivered()
            .await;
        assert_eq!(sdm, 1);
        assert_eq!(wait_for(&seen, 1).await.len(), 1);
    }

    /// The off switch silences both producers, and is off-by-default.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize process-global UDM state (context, UDM_NOTIFY_DISABLE, SBI profile)
    async fn the_disable_switch_silences_both_producers() {
        let _serial = notify_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-001010000000087";
        clear_subscriptions_for(supi);
        let (_server, uri, seen) = stub_callback().await;
        {
            let ctx = udm_self();
            let guard = ctx.read().expect("context");
            guard.sdm_subscription_insert(UdmSdmSubscription::for_supi(
                supi,
                Some("nf-1".to_string()),
                Some(uri.clone()),
                Vec::new(),
            ));
            guard.ee_subscription_insert(UdmEeSubscription::for_ue(
                supi,
                uri.clone(),
                ee_body(&[("r1", "UE_REACHABILITY_FOR_DATA")]),
            ));
        }

        std::env::remove_var("UDM_NOTIFY_DISABLE");
        assert!(
            notifications_enabled(),
            "the producers are on by default: an off-by-default producer leaves \
             the gap open for anyone who does not know to flip it"
        );

        std::env::set_var("UDM_NOTIFY_DISABLE", "1");
        assert!(!notifications_enabled());
        let (sdm, ee) = notify_ue_context_change(supi, UeContextEvent::AmfRegistered)
            .await
            .delivered()
            .await;
        assert_eq!((sdm, ee), (0, 0));
        assert!(
            seen.lock().expect("sink").is_empty(),
            "nothing may go out while the switch is set"
        );
        std::env::remove_var("UDM_NOTIFY_DISABLE");
    }

    /// #2770: a subscription that ended is not told of what waited for it.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_subscription_that_ended_meanwhile_is_not_told_2770() {
        let _guard = notify_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var(NOTIFY_DISABLE_ENV);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        udm_context_init(64, 64);
        let supi = "imsi-001010000027720";
        clear_subscriptions_for(supi);
        // The subscription ends when it is told of the first change.
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |_req: SbiRequest| async move {
                clear_subscriptions_for(supi);
                SbiResponse::with_status(204)
            })
            .await
            .expect("consumer starts");
        let callback = format!("http://127.0.0.1:{}/cb", addr.port());
        let sub = UdmSdmSubscription::for_supi(supi, None, Some(callback), Vec::new());
        assert!(udm_self().read().expect("ctx").sdm_subscription_insert(sub));
        let first = notify_ue_context_change(supi, UeContextEvent::AmfRegistered).await;
        let second = notify_ue_context_change(supi, UeContextEvent::SmfRegistered).await;
        assert_eq!(first.delivered().await, (1, 0));
        assert_eq!(second.delivered().await, (0, 0));
    }

    /// TS 29.503 Table 6.4.5.2-2 and §6.4.6.2.4: a bare list, with the members that the event
    /// has. Only a report for `anyUE` has the SUPI, a GPSI subscription gets its GPSI (#2789).
    #[test]
    fn the_notification_is_a_list_of_monitoring_reports() {
        use UeContextEvent::*;
        let status = |s: &str| json!({ "report": { "pdnConnStat": s } });
        for (event, has) in [
            (AmfRegistered, json!({})),
            (AmfContextUpdated, json!({})),
            (
                AmfDeregistered,
                json!({ "report": { "lossOfConnectReason": "DEREGISTERED" } }),
            ),
            (SmfRegistered, status("ESTABLISHED")),
            (SmfDeregistered, status("RELEASED")),
            (
                SmsfRegistered(crate::uecm::UecmAccess::Non3Gpp),
                json!({ "reachabilityForSmsReport": { "smsfAccessType": "NON_3GPP_ACCESS" } }),
            ),
        ] {
            assert!(EE_EVENT_TYPES.contains(&event.ee_event_type()));
            let of =
                |subscribed| build_monitoring_report(subscribed, "imsi-1", &["1", "2"], event, "t");
            let expected = |more: Value| -> Value {
                let report = |id: u64| {
                    let mut report = json!({
                        "referenceId": id, "eventType": event.ee_event_type(), "timeStamp": "t",
                    });
                    for members in [&has, &more] {
                        let members = members.as_object().expect("members").clone();
                        report.as_object_mut().expect("a report").extend(members);
                    }
                    report
                };
                json!([report(1), report(2)])
            };
            assert_eq!(of("imsi-1"), expected(json!({})));
            assert_eq!(of("msisdn-49"), expected(json!({ "gpsi": "msisdn-49" })));
            let mut report = has["report"].clone();
            report["supi"] = json!("imsi-1");
            assert_eq!(of("anyUE"), expected(json!({ "report": report })));
        }
        for (event, _) in crate::ee_amf::AMF_ASSISTED_EVENTS {
            assert!(EE_EVENT_TYPES.contains(event));
        }
    }
}
