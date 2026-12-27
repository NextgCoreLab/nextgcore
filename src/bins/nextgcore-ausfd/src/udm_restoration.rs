//! The AUSF gives a UDM the results of its authentications again after a data loss at the UDR
//! (TS 23.527 §6.7.2, #3628).
//!
//! The UDM names the UEs with a `DataRestorationNotification` ([`nextgcore_sbi::data_loss`]).
//! What the AUSF has of a UE is its latest successful authentication, as long as its KAUSF is
//! kept and the AMF has not deleted it. The UEs are worked off in a paced run
//! ([`nextgcore_sbi::restoration_run`]).

use std::fmt::Write as _;
use std::sync::{Arc, LazyLock, OnceLock};

use nextgcore_sbi::callback_auth::{CallbackToken, VerifiedPeer};
use nextgcore_sbi::context::{global_context, NfInstance};
use nextgcore_sbi::data_loss::{Affected, Data, DataLoss};
use nextgcore_sbi::data_restoration::default_subscription;
use nextgcore_sbi::delegated::{delegates, Producer};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::restoration_run::{Counts, Outcome, Pace, Place, Restore, Run};
use nextgcore_sbi::server::{
    send_bad_request, send_method_not_allowed, send_not_found, OAuth2CallbackExemption,
};
use nextgcore_sbi::types::SbiServiceType;
use serde_json::Value;

use crate::app::{choose_udm, configured_udm, known_udms, search_udms};
use crate::udm_report::{self, AuthReport};

/// Where the UDMs notify a data loss, before the token.
const CALLBACK_PATH: &str = "/nausf-callback/v1/data-restoration-notify";

/// The token of the callback URI. A new one for each process: the NRF gets the profile again.
static TOKEN: LazyLock<CallbackToken> = LazyLock::new(CallbackToken::mint);

static PACE: OnceLock<Pace> = OnceLock::new();

/// The UEs to restore, by SUPI.
static RUN: LazyLock<Arc<Run<String>>> =
    LazyLock::new(|| Run::new(PACE.get().copied().unwrap_or_default()));

/// The `ausf.udm_restoration` of the configuration, before the first use.
pub(crate) fn configure(pace: Pace) -> Result<(), String> {
    pace.check()?;
    let _ = PACE.set(pace);
    Ok(())
}

/// `profile` of the AUSF at the URI `base`, with the default subscription.
pub(crate) fn subscribed(mut profile: Value, base: &str) -> Value {
    let uri = format!("{base}{CALLBACK_PATH}/{}", TOKEN.as_str());
    profile["defaultNotificationSubscriptions"] = vec![default_subscription(&uri)].into();
    profile
}

/// The notification has no access token (TS 33.501 §13.4.1): it needs the token of the URI and
/// the certificate of a UDM.
pub(crate) fn oauth2_callback_exemption() -> OAuth2CallbackExemption {
    OAuth2CallbackExemption::for_verified_peer(
        "POST",
        format!("{CALLBACK_PATH}/{{token}}"),
        |cb, peer: VerifiedPeer| async move { TOKEN.matches(&cb.token) && peer.has_nf_type("UDM") },
    )
}

/// `Nudm_UECM` `DataRestorationNotification` (TS 29.503 §5.3.2.12), at a path below
/// `/nausf-callback/v1`. The results are sent after the answer.
pub(crate) fn route(method: &str, path: &[&str], request: &SbiRequest) -> SbiResponse {
    let ["data-restoration-notify", token] = path else {
        return send_not_found("Unknown endpoint", None);
    };
    if method != "POST" {
        return send_method_not_allowed(method, "data-restoration-notify");
    }
    if !TOKEN.matches(token) {
        return send_not_found("Unknown callback", None);
    }
    let body = request.http.content.as_deref().unwrap_or_default();
    let Ok(body) = serde_json::from_str::<Value>(body) else {
        return send_bad_request(
            "A DataRestorationNotification is required",
            Some("INVALID_MSG_FORMAT"),
        );
    };
    // The data that can be named is of other NFs (TS 29.503 Table 6.2.6.3.8-1).
    let is_of_others = body.get("dataToResync").is_some();
    match DataLoss::of(body) {
        Ok(loss) => {
            tokio::spawn(begin(loss, is_of_others));
            SbiResponse::with_status(204)
        }
        Err(why) => send_bad_request(&why, Some("OPTIONAL_IE_INCORRECT")),
    }
}

async fn begin(loss: DataLoss, is_of_others: bool) {
    if loss.moves_udm() {
        log::info!("The UDM group of UEs changed: the UDMs are discovered again");
        search_udms().await;
    }
    // Every data, as none is named: `wants` is about the resynchronization as such then.
    if is_of_others || !loss.wants(Data::UecmRegistration) {
        log::info!("A data loss at the UDR: nothing of this AUSF is to be restored");
        return;
    }
    let not_compared = loss.not_compared();
    if !not_compared.is_empty() {
        log::info!(
            "Not known of an authentication, so each one matches: {}",
            not_compared.join(", ")
        );
    }
    let mut supis = Vec::new();
    if let Ok(ausf) = crate::ausf_self().read() {
        ausf.each_kept_report(|report| {
            if is_affected(&loss, report) {
                supis.push(report.supi().to_string());
            }
        });
    }
    let n = supis.len();
    log::warn!("A data loss at the UDR: the results of {n} UEs are to be restored at the UDM");
    RUN.add(supis, loss.within(now()), Work);
}

fn now() -> i64 {
    i64::try_from(nextgcore_sbi::datetime::now_epoch_secs()).unwrap_or(i64::MAX)
}

/// Whether the result that the UDM has may be lost.
fn is_affected(loss: &DataLoss, report: &AuthReport) -> bool {
    loss.affects(&Affected {
        supi: report.supi(),
        synchronized: report.told_at(),
        ..Default::default()
    })
}

fn kept_report(supi: &str) -> Option<Arc<AuthReport>> {
    let ausf = crate::ausf_self();
    let ausf = ausf.read().ok()?;
    ausf.kept_report(supi)
}

struct Work;

impl Restore<String> for Work {
    async fn places(&self, supi: &String) -> Vec<Place> {
        let Some(report) = kept_report(supi) else {
            return Vec::new();
        };
        if delegates() {
            return vec![Place::Scp];
        }
        let udms = known_udms(report.subscriber()).await;
        if udms.is_empty() && configured_udm().is_ok() {
            return vec![Place::Configured];
        }
        let subscriber = report.subscriber().at_a_udm();
        let serves = |udm: &&NfInstance| {
            subscriber.is_served_at(udm) && udm.endpoint_for(SbiServiceType::NudmUeau).is_some()
        };
        let serving = udms.iter().filter(serves);
        serving.map(|udm| Place::Nf(udm.id.clone())).collect()
    }

    async fn send(&self, supi: String, at: Place) -> Outcome {
        // The AMF deleted it, or it was evicted.
        let Some(report) = kept_report(&supi) else {
            return Outcome::Nothing;
        };
        let udm = match at {
            Place::Configured => configured_udm().ok(),
            Place::Scp => choose_udm(report.subscriber()).await.ok(),
            Place::Nf(id) => {
                let udm = global_context().get_nf_instance(&id).await;
                let at = udm.and_then(|udm| udm.endpoint_for(SbiServiceType::NudmUeau));
                at.map(|(host, port)| Producer::At(host, port))
            }
        };
        match udm {
            Some(udm) => udm_report::restore(report, udm).await,
            None => Outcome::NoUdm,
        }
    }
}

pub(crate) fn render(out: &mut String) {
    render_counts(out, &RUN.counts());
}

fn render_counts(out: &mut String, counts: &Counts) {
    nextgcore_metrics::nf::write_metric(
        out,
        "ausf_udm_restoration_waiting_ues",
        "gauge",
        "UEs whose authentication result is not yet restored at the UDM after a data loss (TS 23.527 §6.7)",
        counts.waiting,
    );
    let total = "ausf_udm_restoration_ues_total";
    let help = "UEs that left the restoration at the UDM, by result";
    nextgcore_metrics::nf::write_header(out, total, "counter", help);
    for (result, n) in [
        ("restored", counts.restored),
        ("authenticated_elsewhere", counts.outdated),
        ("given_up", counts.given_up),
    ] {
        let _ = writeln!(out, "{total}{{result=\"{result}\"}} {n}");
    }
}

#[cfg(test)]
#[path = "udm_restoration_tests.rs"]
mod tests;
