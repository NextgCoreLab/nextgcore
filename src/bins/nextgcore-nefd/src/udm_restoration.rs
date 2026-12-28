//! The NEF subscribes to its events at the UDM again after a data loss at the UDR (TS 23.527
//! §6.7.2, #3628).
//!
//! The UDM names the UEs with a `DataRestorationNotification` ([`nextgcore_sbi::data_loss`]).
//! The subscriptions of these UEs are worked off in a paced run
//! ([`nextgcore_sbi::restoration_run`]). Each one names the subscription that it replaces, and
//! has the callback URI of before. It is kept while it waits, also past its expiry at the UDM.
//!
//! A UDR sends its own notification to the same URI, as it tells each of its consumers. The
//! UDM knows when it is the turn of the events, so the one of the UDR is about the UE ID
//! mappings only ([`mapping_restoration`]). A subscription at an AMF is not in a UDR.

use std::fmt::Write as _;
use std::sync::{Arc, LazyLock, OnceLock};

use nextgcore_sbi::callback_auth::{CallbackToken, VerifiedPeer};
use nextgcore_sbi::data_loss::{mark_as_restoration, Affected, Data, DataLoss};
use nextgcore_sbi::data_restoration::default_subscription;
use nextgcore_sbi::delegated::delegates;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::restoration_run::{Counts, Outcome, Pace, Place, Restore, Run};
use nextgcore_sbi::server::{send_bad_request, send_not_found, OAuth2CallbackExemption};
use nextgcore_sbi::types::NfType;
use serde_json::Value;

use crate::context::{
    nef_self, now_unix_secs, NefMonitoringSubscription, SouthboundProducer, SouthboundRef,
};
use crate::producer::{self, ue_of};
use crate::{mapping_restoration, SouthboundSubscribe, SouthboundTarget};

/// The path segment before the token of the callback URI, one of
/// `nextgcore_sbi::log_redact::CALLBACK_TOKEN_SEGMENTS`.
pub(crate) const CALLBACK_SEGMENT: &str = "data-restoration-notify";

/// The token of the callback URI. A new one for each process: the NRF gets the profile again.
static TOKEN: LazyLock<CallbackToken> = LazyLock::new(CallbackToken::mint);

static PACE: OnceLock<Pace> = OnceLock::new();

/// The subscriptions to restore, by ID.
static RUN: LazyLock<Arc<Run<String>>> = LazyLock::new(|| Run::new(pace()));

/// That of the configuration.
pub(crate) fn pace() -> Pace {
    PACE.get().copied().unwrap_or_default()
}

/// Apply `nef.udm_restoration` of the configuration, before the first use.
pub(crate) fn configure(config: &serde_yaml::Value) -> Result<(), String> {
    let section = config.get("nef").and_then(|nef| nef.get("udm_restoration"));
    let pace = match section {
        None | Some(serde_yaml::Value::Null) => Pace::default(),
        Some(section) => serde_yaml::from_value(section.clone())
            .map_err(|e| e.to_string())
            .and_then(|pace: Pace| pace.check().map(|()| pace))
            .map_err(|e| format!("nef.udm_restoration: {e}"))?,
    };
    let _ = PACE.set(pace);
    Ok(())
}

/// No random start in a test.
#[cfg(test)]
pub(crate) fn start_at_once_for_test() {
    let _ = PACE.set(Pace {
        starts_within: std::time::Duration::ZERO,
        ..Pace::default()
    });
}

/// `profile` with the default subscription, once the base of the callback URIs is known.
pub(crate) fn subscribed(mut profile: Value) -> Value {
    if let Some(base) = nef_self().read().ok().and_then(|c| c.notify_base()) {
        let token = TOKEN.as_str();
        let uri = format!("{base}/nnef-eventexposure/v1/notify/{CALLBACK_SEGMENT}/{token}");
        profile["defaultNotificationSubscriptions"] = vec![default_subscription(&uri)].into();
    }
    profile
}

/// The notification has no access token (TS 33.501 §13.4.1): it needs the token of the URI and
/// the certificate of a UDM or UDR.
pub(crate) fn oauth2_callback_exemption() -> OAuth2CallbackExemption {
    OAuth2CallbackExemption::for_verified_peer(
        "POST",
        format!("/nnef-eventexposure/v1/notify/{CALLBACK_SEGMENT}/{{token}}"),
        |cb, peer: VerifiedPeer| async move {
            let is_sender = peer.has_nf_type("UDM") || peer.has_nf_type("UDR");
            TOKEN.matches(&cb.token) && is_sender
        },
    )
}

/// `POST …/notify/data-restoration-notify/{token}`: `DataRestorationNotification` (TS 29.503
/// §5.3.2.12). The subscriptions are restored after the answer.
pub(crate) fn handle_notification(token: &str, request: &SbiRequest) -> SbiResponse {
    if !TOKEN.matches(token) {
        return send_not_found("no such callback", None);
    }
    let body = request.http.content.as_deref().unwrap_or_default();
    let Ok(body) = serde_json::from_str(body) else {
        return send_bad_request(
            "a DataRestorationNotification is required",
            Some("INVALID_MSG_FORMAT"),
        );
    };
    let callback = request.http.get_header("3gpp-sbi-callback");
    let begun = if callback.is_some_and(|name| name.starts_with("Nudr_")) {
        log::info!("A data loss at the UDR: the UDM says when the events are to be restored");
        mapping_restoration::Loss::of(body)
            .map(|loss| drop(crate::spawn_detached(mapping_restoration::begin(loss))))
    } else {
        DataLoss::of(body).map(|loss| drop(crate::spawn_detached(begin(loss))))
    };
    match begun {
        Ok(()) => SbiResponse::no_content(),
        Err(why) => send_bad_request(&why, Some("OPTIONAL_IE_INCORRECT")),
    }
}

async fn begin(loss: DataLoss) {
    if loss.moves_udm() {
        log::info!("The UDM group of UEs changed: the UDMs are discovered again");
        producer::search(NfType::Udm).await;
    }
    if !loss.wants(Data::EeSubscribe) {
        log::info!("A data loss at the UDR: nothing of this NEF is to be restored");
        return;
    }
    let not_compared = loss.not_compared();
    if !not_compared.is_empty() {
        log::info!(
            "Not known of a subscription, so each one matches: {}",
            not_compared.join(", ")
        );
    }
    let affected = match nef_self().read() {
        Ok(c) => c.subscriptions_where(|sub| is_affected(&loss, sub)),
        Err(_) => return,
    };
    log::warn!(
        "A data loss at the UDR: {} subscriptions of this NEF are to be restored at the UDM",
        affected.len()
    );
    let within = loss.within(i64::try_from(now_unix_secs()).unwrap_or(i64::MAX));
    RUN.add(affected.into_iter().map(|sub| sub.id), within, Work);
}

/// The subscription at a UDM, if `sub` has one.
fn leg_at_a_udm(sub: &NefMonitoringSubscription) -> Option<&SouthboundRef> {
    let leg = sub.southbound.as_ref();
    leg.filter(|leg| leg.producer == SouthboundProducer::Udm)
}

/// Whether the subscription at the UDM may be lost.
fn is_affected(loss: &DataLoss, sub: &NefMonitoringSubscription) -> bool {
    let Some(leg) = leg_at_a_udm(sub) else {
        return false;
    };
    let gpsi = sub.af_target.as_ref().map(|target| target.gpsi());
    loss.affects(&Affected {
        supi: ue_of(&leg.delete_path),
        gpsis: gpsi.as_deref().into_iter().collect(),
        synchronized: sub.synchronized_at,
        ..Default::default()
    })
}

/// Whether the subscription `id` is to be restored: what the UDM says of it until then is not
/// its end.
pub(crate) fn is_waiting(id: &String) -> bool {
    RUN.is_waiting(id)
}

/// The subscription `id` as it is now, with its leg at a UDM.
fn current(id: &str) -> Option<(NefMonitoringSubscription, SouthboundRef)> {
    let sub = nef_self().read().ok()?.subscription_find(id)?;
    let leg = leg_at_a_udm(&sub)?.clone();
    (!sub.has_expired(now_unix_secs())).then_some((sub, leg))
}

/// The request that makes the subscription `sub` again, in the place of `leg`.
fn request_for(
    sub: &NefMonitoringSubscription,
    leg: &SouthboundRef,
) -> Option<SouthboundSubscribe> {
    let (base, nf_instance_id) = {
        let nef = nef_self();
        let nef = nef.read().ok()?;
        (nef.notify_base()?, nef.nf_instance_id().unwrap_or_default())
    };
    let request = crate::build_southbound_subscribe(
        &sub.monitoring_type,
        &SouthboundTarget::Supi(ue_of(&leg.delete_path).to_string()),
        &crate::nef_notify_uri(&base, sub),
        &sub.id,
        &nf_instance_id,
        sub.cell_location.then_some(&["TAI", "CELL_ID"][..]),
        false,
    )?;
    let is_limited_there = sub.nnef.as_ref().is_none_or(|leg| leg.limited_there);
    let left = sub.reports_left.filter(|_| is_limited_there);
    let mut request = crate::with_report_limit(request, &sub.monitoring_type, left);
    request.body["subscriptionId"] = leg.subscription_id.as_str().into();
    mark_as_restoration(&mut request.body, sub.synchronized_at);
    Some(request)
}

struct Work;

impl Restore<String> for Work {
    /// The UDM that has the subscription first: another one does not know it.
    async fn places(&self, id: &String) -> Vec<Place> {
        let Some((_, leg)) = current(id) else {
            return Vec::new();
        };
        if crate::producer_uri(SouthboundProducer::Udm).is_some() {
            return vec![Place::Configured];
        }
        if delegates() {
            return vec![Place::Scp];
        }
        let mut udms = producer::udms_with_events_of(ue_of(&leg.delete_path)).await;
        let made_at = leg.producer_base.unwrap_or_default();
        udms.sort_by_key(|(_, authority)| !made_at.ends_with(&format!("//{authority}")));
        udms.into_iter().map(|(id, _)| Place::Nf(id)).collect()
    }

    async fn send(&self, id: String, at: Place) -> Outcome {
        restore(&id, &at).await
    }
}

async fn restore(id: &str, at: &Place) -> Outcome {
    let Some((sub, old)) = current(id) else {
        return Outcome::Nothing;
    };
    let ue = ue_of(&old.delete_path);
    let peer = match at {
        Place::Nf(udm) => producer::udm_with_events(udm, ue).await,
        Place::Configured | Place::Scp => {
            producer::of_new_leg(old.producer, &old.delete_path).await
        }
    };
    let client = peer.ok().and_then(|peer| {
        let client = peer.client(NfType::Udm).ok()?;
        Some((peer, client))
    });
    let Some((peer, client)) = client else {
        return Outcome::NoUdm;
    };
    let Some(request) = request_for(&sub, &old) else {
        return Outcome::Nothing;
    };
    let expiry = crate::southbound_expiry_at(now_unix_secs(), sub.expires_at);
    let body = crate::with_requested_expiry(old.producer, &request.body, expiry);
    let answer = client.post_json(&request.path, &body).await;
    let outcome = Outcome::of_answer(&answer);
    let Some(answer) = answer.ok().filter(|_| outcome == Outcome::Done) else {
        return outcome;
    };
    let Some(made) = crate::extract_southbound_ref(old.producer, &request.path, &answer) else {
        // It has no ID, so it can neither be kept nor ended. It ends with its expiry.
        return Outcome::Failed;
    };
    let made = SouthboundRef {
        producer_base: peer.base_of(&client, &answer),
        ..made
    };
    let expiry = crate::confirmed_expiry(old.producer, &answer).unwrap_or(expiry);
    let is_kept = nef_self()
        .read()
        .is_ok_and(|c| c.subscription_replace_leg(id, &old, made.clone(), expiry));
    if !is_kept {
        // It ended meanwhile.
        crate::southbound_unsubscribe(made).await;
    } else if made.subscription_id != old.subscription_id {
        // The old one may not be lost. A UDM that does not have it answers 404.
        crate::southbound_unsubscribe(old).await;
    }
    Outcome::Done
}

pub(crate) fn render(out: &mut String) {
    render_counts(out, &RUN.counts());
}

fn render_counts(out: &mut String, counts: &Counts) {
    nextgcore_metrics::nf::write_metric(
        out,
        "nef_udm_restoration_waiting_subscriptions",
        "gauge",
        "Event subscriptions that are not yet restored at the UDM after a data loss (TS 23.527 §6.7)",
        counts.waiting,
    );
    let total = "nef_udm_restoration_subscriptions_total";
    let help = "Event subscriptions that left the restoration at the UDM, by result";
    nextgcore_metrics::nf::write_header(out, total, "counter", help);
    for (result, n) in [("restored", counts.restored), ("given_up", counts.given_up)] {
        let _ = writeln!(out, "{total}{{result=\"{result}\"}} {n}");
    }
}

#[cfg(test)]
#[path = "udm_restoration_tests.rs"]
mod tests;
