//! Clean-up of stale bindings of PDU sessions (#3009), UEs and MBS sessions (#3210):
//! TS 29.521 §4.2.8.2, feature "StaleRegistration" of Table 5.8-1.
//!
//! A binding lives as long as its PDU session, UE context or MBS session, and only the PCF
//! knows how long that is. So the BSF never removes one by age alone. From time to time it asks the PCF,
//! at the `cleanUpCallbackUri` of the registration, whether its bindings are still
//! valid, and removes those the PCF calls invalid. No answer, an error, and an answer
//! that says nothing usable (204 included: the clause leaves it for further study)
//! all keep the binding, and the BSF asks again after [`RETRY_SECS`].
//!
//! A binding without a `cleanUpCallbackUri` stays until it is deregistered, or until
//! the `expiry` its PCF gave.
//!
//! # Load
//!
//! Each binding is asked about at a random time in the second half of the interval
//! ([`next_check`]), so bindings registered together are not all due together. One
//! request carries up to [`MAX_IDS`] ids of one kind and one callback URI, at most
//! [`MAX_IN_FLIGHT`] requests run at once, and one URI has one request per kind and pass.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use tokio::sync::Semaphore;

use crate::context::{bsf_self, now_epoch};

/// How long a binding goes unasked about, unless configured.
pub const DEFAULT_INTERVAL_SECS: i64 = 3600;
/// The shortest interval accepted from the configuration.
pub const MIN_INTERVAL_SECS: i64 = 60;
/// How long the BSF waits after a question that was not answered.
pub const RETRY_SECS: i64 = 300;
/// The most binding ids in one request.
pub const MAX_IDS: usize = 100;
/// The most requests waiting for an answer at one time.
pub const MAX_IN_FLIGHT: usize = 8;

/// A binding whose PCF has not confirmed it this long after the first question
/// counts in `bsf_pcf_bindings_unanswered`: at least 12 questions brought no answer.
pub const UNANSWERED_SECS: i64 = 3600;

static INTERVAL_SECS: AtomicI64 = AtomicI64::new(DEFAULT_INTERVAL_SECS);
static IN_FLIGHT: Semaphore = Semaphore::const_new(MAX_IN_FLIGHT);

/// Set the interval (`bsf.stale_registration.check_interval`, seconds); 0 turns the
/// questions off.
pub fn set_interval(secs: u32) -> Result<(), String> {
    let secs = i64::from(secs);
    if secs != 0 && secs < MIN_INTERVAL_SECS {
        return Err(format!(
            "bsf.stale_registration.check_interval is {secs} s; it must be 0 (off) or at least \
             {MIN_INTERVAL_SECS} s"
        ));
    }
    INTERVAL_SECS.store(secs, Ordering::Relaxed);
    Ok(())
}

/// A random time in the second half of `span` seconds from `now`.
fn spread(now: i64, span: i64) -> i64 {
    let half = span / 2;
    let random = uuid::Uuid::new_v4().as_u128() % (half as u128 + 1);
    now + span - half + random as i64
}

/// When the PCF is asked about a binding registered or confirmed at `now`; `None`
/// when the questions are off.
pub fn next_check(now: i64) -> Option<i64> {
    match INTERVAL_SECS.load(Ordering::Relaxed) {
        0 => None,
        interval => Some(spread(now, interval)),
    }
}

/// When a question sent at `now` is asked again if it brings no answer.
pub fn next_retry(now: i64) -> i64 {
    spread(now, RETRY_SECS)
}

/// A `cleanUpCallbackUri`. It may hold a token of the PCF, so `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct CleanUpCallback(pub String);

impl std::fmt::Debug for CleanUpCallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CleanUpCallback(..)")
    }
}

/// Where and when the PCF of a binding is asked whether it is still valid.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanUp {
    /// `cleanUpCallbackUri`. Held only when the PCF supports "StaleRegistration".
    pub callback: Option<CleanUpCallback>,
    /// When the BSF asks next (Unix epoch seconds); `None`: never.
    pub check_at: Option<i64>,
    /// When the first question was asked that the PCF has not answered for this
    /// binding (Unix epoch seconds).
    pub unanswered_since: Option<i64>,
}

impl CleanUp {
    /// Ask at `uri`, the first time after the interval; without one, never.
    pub fn at(uri: Option<&str>) -> Self {
        let mut clean_up = Self {
            callback: uri.map(|uri| CleanUpCallback(uri.to_string())),
            ..Self::default()
        };
        clean_up.confirm(now_epoch());
        clean_up
    }

    /// Registered or confirmed at `now`.
    pub fn confirm(&mut self, now: i64) {
        self.check_at = self.callback.as_ref().and_then(|_| next_check(now));
        self.unanswered_since = None;
    }

    /// Where to ask, when it is time for it at `now`.
    pub fn is_due(&self, now: i64) -> Option<&CleanUpCallback> {
        let due = self.check_at.is_some_and(|at| at <= now);
        self.callback.as_ref().filter(|_| due)
    }

    /// A question goes out at `now`.
    pub fn is_asked(&mut self, now: i64) {
        self.check_at = Some(next_retry(now));
        self.unanswered_since.get_or_insert(now);
    }

    /// Whether the questions bring no answer since [`UNANSWERED_SECS`].
    pub fn is_unanswered(&self, now: i64) -> bool {
        self.unanswered_since
            .is_some_and(|since| now - since >= UNANSWERED_SECS)
    }
}

/// The kinds of bindings, each with its own resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `pcfBindings`
    PduSession,
    /// `pcf-ue-bindings`
    Ue,
    /// `pcf-mbs-bindings`
    MbsSession,
}

impl Kind {
    pub const ALL: [Self; 3] = [Self::PduSession, Self::Ue, Self::MbsSession];
}

/// Bindings to ask one callback URI about.
#[derive(Clone, PartialEq, Eq)]
pub struct Batch {
    /// The kind of all of them.
    pub kind: Kind,
    /// The `cleanUpCallbackUri`.
    pub uri: String,
    /// The `bindingIds`, 1 to [`MAX_IDS`].
    pub ids: Vec<String>,
}

/// What a PCF answered (`BsfNotificationRsp`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    /// `allRegsValid`
    All(bool),
    /// `invalidBindingIds`: these go, the others asked about stay valid.
    Invalid(Vec<String>),
    /// `validBindingIds`: these stay valid. Nothing is known about the others.
    Valid(Vec<String>),
}

/// The verdict in an answer: exactly one of the three members, as the schema's
/// `oneOf` asks. Anything else is no verdict, and removes nothing.
fn verdict(status: u16, body: Option<&str>) -> Option<Verdict> {
    if status != 200 {
        return None;
    }
    let body: serde_json::Value = serde_json::from_str(body?).ok()?;
    let ids = |v: &serde_json::Value| -> Option<Vec<String>> {
        v.as_array()?
            .iter()
            .map(|id| id.as_str().map(String::from))
            .collect()
    };
    match (
        body.get("allRegsValid"),
        body.get("invalidBindingIds"),
        body.get("validBindingIds"),
    ) {
        (Some(all), None, None) => all.as_bool().map(Verdict::All),
        (None, Some(invalid), None) => ids(invalid).map(Verdict::Invalid),
        (None, None, Some(valid)) => ids(valid).map(Verdict::Valid),
        _ => None,
    }
}

/// Of the ids `asked` about, those to remove and those to confirm. An id the PCF
/// was not asked about is ignored.
fn split(asked: &[String], verdict: &Verdict) -> (Vec<String>, Vec<String>) {
    match verdict {
        Verdict::All(true) => (Vec::new(), asked.to_vec()),
        Verdict::All(false) => (asked.to_vec(), Vec::new()),
        Verdict::Invalid(ids) => asked.iter().cloned().partition(|id| ids.contains(id)),
        Verdict::Valid(ids) => (
            Vec::new(),
            asked
                .iter()
                .filter(|id| ids.contains(id))
                .cloned()
                .collect(),
        ),
    }
}

/// Ask about the bindings that are due at `now`, as far as there is room.
pub fn ask_about_due(now: i64) {
    let room = IN_FLIGHT.available_permits();
    if room == 0 {
        return;
    }
    let batches = bsf_self()
        .read()
        .map(|ctx| ctx.take_stale_batches(now, room))
        .unwrap_or_default();
    for batch in batches {
        tokio::spawn(async move {
            if let Ok(_room) = IN_FLIGHT.acquire().await {
                ask(batch).await;
            }
        });
    }
}

/// Send one question and act on the answer.
pub(crate) async fn ask(batch: Batch) {
    let shown = nextgcore_sbi::log_redact::redact_last_segment(&batch.uri);
    let to = match nextgcore_sbi::callback::CallbackUri::new(&batch.uri) {
        Ok(to) => to,
        Err(why) => {
            log::warn!("no stale binding check at {shown}: {why}");
            return;
        }
    };
    let client = nextgcore_sbi::client::SbiClient::new(
        to.client_config()
            .with_connect_timeout(Duration::from_secs(2))
            .with_request_timeout(Duration::from_secs(3)),
    );
    let body = serde_json::json!({ "bindingIds": batch.ids });
    let answer = match client
        .notify_json(
            nextgcore_sbi::callback::Callback::NBSF_MANAGEMENT_STALE_REGISTRATION,
            to.path(),
            &body,
        )
        .await
    {
        Ok(resp) => match verdict(resp.status, resp.http.content.as_deref()) {
            Some(answer) => answer,
            None => {
                log::warn!(
                    "stale binding check of {} binding(s) at {shown}: status {} without a usable \
                     answer; they are kept",
                    batch.ids.len(),
                    resp.status
                );
                return;
            }
        },
        Err(e) => {
            log::warn!(
                "stale binding check of {} binding(s) at {shown} failed: {e}; they are kept",
                batch.ids.len()
            );
            return;
        }
    };
    let (stale, valid) = split(&batch.ids, &answer);
    if let Ok(ctx) = bsf_self().read() {
        ctx.confirm_bindings(batch.kind, &valid, now_epoch());
    }
    let mut removed = 0;
    for id in stale {
        removed += usize::from(remove(batch.kind, id).await);
    }
    if removed > 0 {
        log::info!(
            "{removed} stale PCF binding(s) ({:?}) removed: the PCF at {shown} says they are not \
             valid",
            batch.kind
        );
    }
}

/// Remove a binding that is not valid, as if its PCF had deregistered it: the subscribers of
/// the BSF are told. `false`: it was gone already.
async fn remove(kind: Kind, id: String) -> bool {
    let ctx = bsf_self();
    match kind {
        Kind::PduSession => {
            // The main loop sends the event of a session.
            let removed = ctx.read().ok().and_then(|ctx| {
                let sess = ctx.sess_find_by_binding_id(&id)?;
                ctx.sess_remove(sess.id)
            });
            if removed.is_none() {
                return false;
            }
            crate::context::unpersist_binding_async(id).await;
            true
        }
        Kind::Ue => {
            let removed = ctx.read().ok().and_then(|ctx| ctx.ue_binding_remove(&id));
            if let Some(binding) = &removed {
                crate::send_ue_event(crate::notify::UE_DEREGISTERED, binding);
            }
            removed.is_some()
        }
        Kind::MbsSession => {
            let removed = ctx.read().ok().and_then(|ctx| ctx.mbs_binding_remove(&id));
            removed.is_some()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn an_answer_is_read_only_in_the_form_of_the_schema_3009() {
        let read = |body: &str| verdict(200, Some(body));
        assert_eq!(read(r#"{"allRegsValid":true}"#), Some(Verdict::All(true)));
        assert_eq!(read(r#"{"allRegsValid":false}"#), Some(Verdict::All(false)));
        assert_eq!(
            read(r#"{"invalidBindingIds":["a"]}"#),
            Some(Verdict::Invalid(ids(&["a"])))
        );
        assert_eq!(
            read(r#"{"validBindingIds":["a"]}"#),
            Some(Verdict::Valid(ids(&["a"])))
        );
        for nothing in [
            r#"{}"#,
            r#"{"allRegsValid":"false"}"#,
            r#"{"allRegsValid":false,"validBindingIds":["a"]}"#,
            r#"{"invalidBindingIds":[1]}"#,
            "not json",
        ] {
            assert_eq!(read(nothing), None, "{nothing}");
        }
        let no = r#"{"allRegsValid":false}"#;
        assert_eq!(verdict(204, None), None, "204 is for further study");
        assert_eq!(verdict(404, Some(no)), None);
        assert_eq!(verdict(500, Some(no)), None);
    }

    #[test]
    fn only_the_bindings_asked_about_are_touched_3009() {
        let asked = ids(&["a", "b", "c"]);
        assert_eq!(
            split(&asked, &Verdict::All(true)),
            (vec![], ids(&["a", "b", "c"]))
        );
        assert_eq!(
            split(&asked, &Verdict::All(false)),
            (ids(&["a", "b", "c"]), vec![])
        );
        assert_eq!(
            split(&asked, &Verdict::Invalid(ids(&["b", "x"]))),
            (ids(&["b"]), ids(&["a", "c"]))
        );
        assert_eq!(
            split(&asked, &Verdict::Valid(ids(&["b", "x"]))),
            (vec![], ids(&["b"]))
        );
    }

    #[test]
    fn checks_are_spread_over_the_second_half_of_the_interval_3009() {
        let times: Vec<i64> = (0..200).map(|_| spread(1000, 3600)).collect();
        assert!(times.iter().all(|t| (2800..=4600).contains(t)), "{times:?}");
        let first = times.iter().min().unwrap();
        let last = times.iter().max().unwrap();
        assert!(last - first > 900, "200 checks within {} s", last - first);
        assert!(set_interval(1).is_err());
        assert!(set_interval(MIN_INTERVAL_SECS as u32 - 1).is_err());
    }
}
