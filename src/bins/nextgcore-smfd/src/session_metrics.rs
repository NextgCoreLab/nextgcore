//! PDU session establishment counters (#1368), modelled on TS 28.552 §5.3.1
//! (SM.PduSessionCreationReq / Succ / Fail.cause).
//!
//! Counted at one choke point, the Nsmf_PDUSession_CreateSMContext handler
//! (TS 29.502 §5.2.2.2), on what it answers:
//!
//! - every establishment request received is counted (an EPS→5GS handover create,
//!   TS 29.502 §5.2.2.2.3, is a session moving in, not an establishment, and is not);
//! - a 201 SmContextCreatedData, which carries the PDU SESSION ESTABLISHMENT ACCEPT, is
//!   a success. This is the SMF's view: a failure on the RAN side after it (the gNB
//!   failing the PDU session resource setup) is still a success here. Those show in the
//!   AMF's NGAP counters (`amf_ngap_messages_total{procedure="PDUSessionResourceSetup"}`
//!   by outcome, `amf_ngap_failures_total`);
//! - anything else is a failure, by the 5GSM cause of the PDU SESSION ESTABLISHMENT
//!   REJECT it carries (TS 24.501 §8.3.3, §9.11.4.2), or `none` when the answer carries
//!   no N1 reject (a malformed request, an SMF that is shutting down).
//!
//! `smf_session_success_total` and `smf_session_failure_total` are unlabelled, so the
//! shipped failure-rate rule divides series with equal label sets; the cause breakdown is
//! `smf_session_failure_cause_total{cause}`, the cause a number 0..=255 or `none`.

use crate::session_types::Shortage;
use nextgcore_metrics::nf::{write_header, write_metric};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

static REQUESTS: AtomicU64 = AtomicU64::new(0);
static SUCCESSES: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);
/// #1874: establishments whose caller went away before they were answered.
static ABANDONED: AtomicU64 = AtomicU64::new(0);
/// #1874: of those, the ones that had established a session, released for it.
static ABANDONED_RELEASED: AtomicU64 = AtomicU64::new(0);
/// Failures by 5GSM cause; slot 256 is "no N1 reject".
static FAILURE_CAUSES: [AtomicU64; 257] = [const { AtomicU64::new(0) }; 257];

/// 5GSM message type of PDU SESSION ESTABLISHMENT REJECT (TS 24.501 §9.7).
const ESTABLISHMENT_REJECT: u8 = 0xC3;

/// Whether `request` is a PDU session establishment, not an EPS→5GS handover create.
pub fn is_establishment(request: &SbiRequest) -> bool {
    request
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .is_none_or(|body| !crate::eps_to_5gs::is_handover_create(&body))
}

/// The 5GSM cause of the PDU SESSION ESTABLISHMENT REJECT `response` carries, if any:
/// EPD, PSI, PTI, message type, 5GSM cause (TS 24.501 §8.3.3.1).
fn reject_cause(response: &SbiResponse) -> Option<u8> {
    response.http.parts.iter().find_map(|part| {
        let n1 = part.data.as_ref();
        (n1.len() >= 5 && n1[0] == 0x2E && n1[3] == ESTABLISHMENT_REJECT).then(|| n1[4])
    })
}

/// Whether `response` accepts a create whose UE gets its accept or reject later (#2670).
pub fn is_early(response: &SbiResponse) -> bool {
    response.status == 201 && response.http.parts.is_empty()
}

/// Count one establishment request and how it was answered.
pub fn observe_establishment(response: &SbiResponse) {
    REQUESTS.fetch_add(1, Ordering::Relaxed);
    if response.status == 201 {
        SUCCESSES.fetch_add(1, Ordering::Relaxed);
        return;
    }
    FAILURES.fetch_add(1, Ordering::Relaxed);
    let slot = reject_cause(response).map_or(256, usize::from);
    FAILURE_CAUSES[slot].fetch_add(1, Ordering::Relaxed);
}

/// What a full table holds (#3258).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Ue,
    Session,
}

impl Limit {
    const ALL: [Self; 2] = [Self::Ue, Self::Session];

    pub fn name(self) -> &'static str {
        match self {
            Self::Ue => "ue",
            Self::Session => "session",
        }
    }
}

static AT_LIMIT: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// A UE or session was refused because the SMF holds as many as it may.
pub fn observe_limit(kind: Limit) {
    AT_LIMIT[kind as usize].fetch_add(1, Ordering::Relaxed);
}

static SHORTAGES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// #2668: a session goes without an IP version, or a type, that it may have.
pub fn observe_shortage(why: Shortage) {
    SHORTAGES[why as usize].fetch_add(1, Ordering::Relaxed);
}

/// #1874: an establishment dropped by its caller before it was answered.
pub fn observe_abandoned() {
    ABANDONED.fetch_add(1, Ordering::Relaxed);
}

/// #1874: an abandoned establishment that had established its session, released.
pub fn observe_abandoned_release() {
    ABANDONED_RELEASED.fetch_add(1, Ordering::Relaxed);
}

/// Render the session establishment families.
pub fn render(out: &mut String) {
    let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
    write_metric(
        out,
        "smf_session_requests_total",
        "counter",
        "PDU session establishment requests received (Nsmf_PDUSession_CreateSMContext, TS 28.552 SM.PduSessionCreationReq)",
        get(&REQUESTS),
    );
    write_metric(
        out,
        "smf_session_success_total",
        "counter",
        "PDU session establishments accepted (201 with PDU SESSION ESTABLISHMENT ACCEPT, SM.PduSessionCreationSucc)",
        get(&SUCCESSES),
    );
    write_metric(
        out,
        "smf_session_failure_total",
        "counter",
        "PDU session establishments refused (SM.PduSessionCreationFail)",
        get(&FAILURES),
    );
    write_metric(
        out,
        "smf_session_abandoned_total",
        "counter",
        "PDU session establishments whose caller went away before they were answered (#1874); each still runs to completion or to its rollback",
        get(&ABANDONED),
    );
    write_metric(
        out,
        "smf_session_abandoned_released_total",
        "counter",
        "Abandoned establishments that had established their session, released because the AMF never received its smContextRef (#1874)",
        get(&ABANDONED_RELEASED),
    );
    write_header(
        out,
        "smf_limit_refusals_total",
        "counter",
        "Sessions refused because the SMF holds as many UEs or sessions as global.max.ue allows",
    );
    for kind in Limit::ALL {
        let _ = writeln!(
            out,
            "smf_limit_refusals_total{{limit=\"{}\"}} {}",
            kind.name(),
            get(&AT_LIMIT[kind as usize])
        );
    }
    write_header(
        out,
        "smf_session_ip_shortages_total",
        "counter",
        "Sessions that went without IPv4 or IPv6, or were refused, though their DNN and subscription allow the type",
    );
    for why in Shortage::ALL {
        let _ = writeln!(
            out,
            "smf_session_ip_shortages_total{{reason=\"{}\"}} {}",
            why.name(),
            get(&SHORTAGES[why as usize])
        );
    }
    write_header(
        out,
        "smf_session_failure_cause_total",
        "counter",
        "PDU session establishments refused, by the 5GSM cause of the PDU SESSION ESTABLISHMENT REJECT (TS 24.501 §9.11.4.2), or none",
    );
    for (slot, counter) in FAILURE_CAUSES.iter().enumerate() {
        let n = get(counter);
        if n == 0 {
            continue;
        }
        let cause = if slot == 256 {
            "none".to_string()
        } else {
            slot.to_string()
        };
        let _ = writeln!(
            out,
            "smf_session_failure_cause_total{{cause=\"{cause}\"}} {n}"
        );
    }
}

/// The value of `series` in this module's exposition (for tests).
#[cfg(test)]
pub fn value(series: &str) -> f64 {
    let mut out = String::new();
    render(&mut out);
    nextgcore_metrics::nf::sample_value(&out, series).unwrap_or(0.0)
}
