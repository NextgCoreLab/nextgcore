//! Nsenf_SensingService (TS 23.137 §7.3.2): the subscription resource.
//!
//! | Operation (§7.3.2) | Request |
//! |---|---|
//! | Subscribe (§7.3.2.2) | `POST /nsenf-sensing/v1/subscriptions` → 201, `Location` |
//! | Subscribe, modifying (§7.3.2.2; §6.2.2) | `PUT /nsenf-sensing/v1/subscriptions/{id}` → 200 |
//! | Unsubscribe (§7.3.2.3) | `DELETE /nsenf-sensing/v1/subscriptions/{id}` → 204 |
//!
//! **Non-normative resource layout.** No Stage 3 defines Nsenf; the URIs follow
//! the TS 29.501 subscription pattern. The `{id}` is the TS's "Subscription
//! Correlation ID": 64 random bits, as 16 hex digits.
//!
//! Each Subscribe or Modify is validated ([`crate::subscription`]) and
//! authorised ([`crate::authz`]). A subscription belongs to the AF that made it:
//! its `afId`, and the verified token subject that made the request (none in a
//! deployment without tokens). Only the same subject may modify or delete it,
//! and a modification may not change the `afId`. senfd holds at most
//! [`MAX_SUBSCRIPTIONS`].
//!
//! Notify (§7.3.2.4) is not sent yet (C3b2 of the nextgsim#469 plan). A
//! subscription whose sensing time window has ended is dropped at the next
//! Subscribe, so it no longer counts against the bound.

use crate::authz::{Authorizer, Denied};
use crate::subscription::{self, Subscription};
use nextgcore_sbi::message::{InvalidParam, ProblemDetails, SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_error, send_method_not_allowed};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The subscriptions collection.
pub const COLLECTION: &str = "/nsenf-sensing/v1/subscriptions";
/// The most subscriptions senfd holds (nextgsim#469 plan §7.10).
pub const MAX_SUBSCRIPTIONS: usize = 16;
/// One INFO summary per refusal cause per this interval; the rest at DEBUG.
const REJECT_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Every cause a request can be refused with, for the rejection counter's
/// stable series.
const CAUSES: [&str; 12] = [
    "INVALID_MSG_FORMAT",
    "MANDATORY_IE_MISSING",
    "MANDATORY_IE_INCORRECT",
    "OPTIONAL_IE_INCORRECT",
    "AF_NOT_ALLOWED",
    "NOTIFICATION_TARGET_NOT_ALLOWED",
    "SENSING_TYPE_NOT_ALLOWED",
    "AREA_NOT_ALLOWED",
    "TIME_NOT_ALLOWED",
    "NOT_SUBSCRIPTION_OWNER",
    "MODIFICATION_NOT_ALLOWED",
    "INSUFFICIENT_RESOURCES",
];

/// A held subscription.
#[derive(Debug, Clone)]
pub struct Stored {
    pub sub: Subscription,
    /// The verified token subject of the request that created it.
    pub subject: Option<String>,
    /// The body as the AF sent it, returned on Subscribe and Modify.
    pub body: Value,
}

/// The clock, in epoch seconds; a test sets its own.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| nextgcore_sbi::datetime::now_epoch_secs() as i64)
}

/// The Nsenf service state.
pub struct Nsenf {
    authz: Authorizer,
    clock: Clock,
    subs: Mutex<HashMap<String, Stored>>,
    rejected: Mutex<BTreeMap<&'static str, Rejections>>,
}

#[derive(Default)]
struct Rejections {
    total: u64,
    since_info: u64,
    last_info: Option<Instant>,
}

/// A refusal: status, cause, detail, and the offending member if any.
struct Refusal {
    status: u16,
    cause: &'static str,
    detail: String,
    param: Option<(String, String)>,
}

impl Refusal {
    fn new(status: u16, cause: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            cause,
            detail: detail.into(),
            param: None,
        }
    }
}

impl From<subscription::Invalid> for Refusal {
    fn from(e: subscription::Invalid) -> Self {
        Self {
            status: 400,
            cause: e.cause,
            detail: format!("{} {}", display_pointer(&e.pointer), e.reason),
            param: Some((e.pointer, e.reason)),
        }
    }
}

impl From<Denied> for Refusal {
    fn from(d: Denied) -> Self {
        Self::new(403, d.cause(), "the AF is not authorised for this request")
    }
}

fn display_pointer(p: &str) -> &str {
    if p.is_empty() {
        "the body"
    } else {
        p
    }
}

fn title(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    }
}

impl Nsenf {
    pub fn new(authz: Authorizer, clock: Clock) -> Self {
        let rejected = CAUSES.iter().map(|c| (*c, Rejections::default())).collect();
        Self {
            authz,
            clock,
            subs: Mutex::new(HashMap::new()),
            rejected: Mutex::new(rejected),
        }
    }

    fn subs(&self) -> std::sync::MutexGuard<'_, HashMap<String, Stored>> {
        self.subs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The number of subscriptions held.
    pub fn len(&self) -> usize {
        self.subs().len()
    }

    /// Answer `req` if it is an Nsenf request; `None` for any other path.
    pub fn handle(&self, req: &SbiRequest) -> Option<SbiResponse> {
        let path = req.header.uri.split('?').next().unwrap_or_default();
        let method = req.header.method.as_str();
        let rest = path.strip_prefix(COLLECTION)?;
        let resp = if rest.is_empty() {
            match method {
                "POST" => self.subscribe(req),
                _ => send_method_not_allowed(method, "subscriptions"),
            }
        } else {
            let id = rest.strip_prefix('/')?;
            if id.is_empty() || id.contains('/') {
                return None;
            }
            match method {
                "PUT" => self.modify(id, req),
                "DELETE" => self.unsubscribe(id, req),
                _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
            }
        };
        Some(resp)
    }

    fn refuse(&self, r: Refusal) -> SbiResponse {
        {
            let mut map = self.rejected.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = map.get_mut(r.cause) {
                n.total += 1;
                n.since_info += 1;
                let due = n
                    .last_info
                    .is_none_or(|t| t.elapsed() >= REJECT_LOG_INTERVAL);
                if due {
                    log::info!(
                        "Nsenf refused {} request(s) with {} since the last summary (latest: {})",
                        n.since_info,
                        r.cause,
                        r.detail
                    );
                    n.since_info = 0;
                    n.last_info = Some(Instant::now());
                } else {
                    log::debug!("Nsenf refused a request: {} ({})", r.cause, r.detail);
                }
            }
        }
        let mut problem = ProblemDetails::with_status(i32::from(r.status))
            .with_title(title(r.status))
            .with_detail(r.detail)
            .with_cause(r.cause);
        if let Some((param, reason)) = r.param {
            problem.invalid_params = Some(vec![InvalidParam {
                param,
                reason: Some(reason),
            }]);
        }
        SbiResponse::with_status(r.status).with_problem(&problem)
    }

    fn body(req: &SbiRequest) -> Result<Value, Refusal> {
        req.http
            .content
            .as_deref()
            .and_then(|b| serde_json::from_str::<Value>(b).ok())
            .ok_or_else(|| Refusal::new(400, "INVALID_MSG_FORMAT", "the body is not JSON"))
    }

    /// Validate a Subscribe or Modify body.
    fn validate(&self, req: &SbiRequest) -> Result<(Subscription, Value), Refusal> {
        let body = Self::body(req)?;
        let sub = subscription::parse(&body, (self.clock)())?;
        Ok((sub, body))
    }

    fn authorize(&self, sub: &Subscription, req: &SbiRequest) -> Result<(), Refusal> {
        Ok(self.authz.authorize(sub, req.oauth2_subject.as_deref())?)
    }

    /// The owner check for Modify and Unsubscribe: the request's verified
    /// token subject must be the one that created the subscription.
    fn owned<'a>(&self, stored: &'a Stored, req: &SbiRequest) -> Result<&'a Stored, Refusal> {
        if stored.subject.as_deref() == req.oauth2_subject.as_deref() {
            Ok(stored)
        } else {
            Err(Refusal::new(
                403,
                "NOT_SUBSCRIPTION_OWNER",
                "the subscription belongs to another consumer",
            ))
        }
    }

    fn subscribe(&self, req: &SbiRequest) -> SbiResponse {
        let (sub, body) = match self
            .validate(req)
            .and_then(|(sub, body)| self.authorize(&sub, req).map(|()| (sub, body)))
        {
            Ok(v) => v,
            Err(r) => return self.refuse(r),
        };
        let now = (self.clock)();
        let id = {
            let mut subs = self.subs();
            subs.retain(|id, s| {
                let live = s.sub.window_s.1 > now;
                if !live {
                    log::info!("Nsenf subscription {id} ended: its sensing time window is over");
                }
                live
            });
            if subs.len() >= MAX_SUBSCRIPTIONS {
                drop(subs);
                return self.refuse(Refusal::new(
                    500,
                    "INSUFFICIENT_RESOURCES",
                    format!("senfd holds the maximum of {MAX_SUBSCRIPTIONS} subscriptions"),
                ));
            }
            let id = loop {
                let id = format!("{:016x}", rand::random::<u64>());
                if !subs.contains_key(&id) {
                    break id;
                }
            };
            log::info!(
                "Nsenf subscription {id} created: afId={} type={} mode={}",
                sub.af_id,
                sub.sensing_type.as_str(),
                sub.mode.label()
            );
            subs.insert(
                id.clone(),
                Stored {
                    sub,
                    subject: req.oauth2_subject.clone(),
                    body: body.clone(),
                },
            );
            id
        };
        SbiResponse::with_status(201)
            .with_header("Location", format!("{COLLECTION}/{id}"))
            .with_json_body(&body)
            .unwrap_or_else(|_| SbiResponse::with_status(201))
    }

    fn not_found(&self) -> SbiResponse {
        // Not a refusal of a well-formed request: no counter, as for any 404.
        send_error(
            404,
            "Not Found",
            "no such subscription",
            Some("SUBSCRIPTION_NOT_FOUND"),
        )
    }

    fn modify(&self, id: &str, req: &SbiRequest) -> SbiResponse {
        let Some(stored) = self.subs().get(id).cloned() else {
            return self.not_found();
        };
        if let Err(r) = self.owned(&stored, req) {
            return self.refuse(r);
        }
        let (sub, body) = match self.validate(req) {
            Ok(v) => v,
            Err(r) => return self.refuse(r),
        };
        // The afId names the owner, so it is checked before authorising the
        // modified request: a change is refused even toward an authorised AF.
        if sub.af_id != stored.sub.af_id {
            return self.refuse(Refusal {
                status: 403,
                cause: "MODIFICATION_NOT_ALLOWED",
                detail: "afId cannot change".into(),
                param: Some(("/afId".into(), "differs from the subscription's".into())),
            });
        }
        if let Err(r) = self.authorize(&sub, req) {
            return self.refuse(r);
        }
        {
            let mut subs = self.subs();
            let Some(slot) = subs.get_mut(id) else {
                drop(subs);
                return self.not_found(); // unsubscribed meanwhile
            };
            log::info!(
                "Nsenf subscription {id} modified: type={} mode={}",
                sub.sensing_type.as_str(),
                sub.mode.label()
            );
            slot.sub = sub;
            slot.body = body.clone();
        }
        SbiResponse::with_status(200)
            .with_json_body(&body)
            .unwrap_or_else(|_| SbiResponse::with_status(200))
    }

    fn unsubscribe(&self, id: &str, req: &SbiRequest) -> SbiResponse {
        let mut subs = self.subs();
        let Some(stored) = subs.get(id) else {
            drop(subs);
            return self.not_found();
        };
        if let Err(r) = self.owned(stored, req) {
            drop(subs);
            return self.refuse(r);
        }
        subs.remove(id);
        log::info!("Nsenf subscription {id} deleted");
        SbiResponse::with_status(204)
    }

    /// The Nsenf metric families.
    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "# HELP senf_nsenf_subscriptions Nsenf subscriptions senfd holds.\n\
             # TYPE senf_nsenf_subscriptions gauge\n\
             senf_nsenf_subscriptions {}",
            self.len()
        );
        out.push_str(
            "# HELP senf_nsenf_rejected_total Nsenf requests refused, by cause.\n\
             # TYPE senf_nsenf_rejected_total counter\n",
        );
        let map = self.rejected.lock().unwrap_or_else(|e| e.into_inner());
        for (cause, n) in map.iter() {
            let _ = writeln!(
                out,
                "senf_nsenf_rejected_total{{cause=\"{cause}\"}} {}",
                n.total
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::tests::authorizer;
    use crate::subscription::tests::{s_e, s_p, square, NOW_S};
    use serde_json::json;
    use std::sync::atomic::{AtomicI64, Ordering};

    fn nsenf_at(now: Arc<AtomicI64>) -> Nsenf {
        Nsenf::new(authorizer(), Arc::new(move || now.load(Ordering::SeqCst)))
    }

    fn nsenf() -> Nsenf {
        nsenf_at(Arc::new(AtomicI64::new(NOW_S)))
    }

    fn req(method: &str, path: &str, body: Option<&Value>, subject: Option<&str>) -> SbiRequest {
        let mut r = match method {
            "POST" => SbiRequest::post(path),
            "PUT" => SbiRequest::put(path),
            "DELETE" => SbiRequest::delete(path),
            _ => SbiRequest::get(path),
        };
        if let Some(b) = body {
            r = r.with_body(b.to_string(), "application/json");
        }
        r.oauth2_subject = subject.map(str::to_string);
        r
    }

    fn call(
        n: &Nsenf,
        method: &str,
        path: &str,
        body: Option<&Value>,
        sub: Option<&str>,
    ) -> SbiResponse {
        n.handle(&req(method, path, body, sub))
            .expect("an Nsenf path")
    }

    fn problem(r: &SbiResponse) -> Value {
        serde_json::from_str(r.http.content.as_deref().unwrap_or("null")).unwrap()
    }

    fn create(n: &Nsenf, body: &Value, subject: Option<&str>) -> String {
        let r = call(n, "POST", COLLECTION, Some(body), subject);
        assert_eq!(r.status, 201, "{:?}", r.http.content);
        r.http.get_header("Location").expect("Location").clone()
    }

    #[test]
    fn subscribe_answers_201_with_a_random_64_bit_id_and_echoes_the_body() {
        let n = nsenf();
        let r = call(&n, "POST", COLLECTION, Some(&s_p()), None);
        assert_eq!(r.status, 201);
        let loc = r.http.get_header("Location").unwrap();
        let id = loc
            .strip_prefix("/nsenf-sensing/v1/subscriptions/")
            .unwrap();
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(problem(&r), s_p(), "the body is echoed");
        let other = create(&n, &s_e(), None);
        assert_ne!(&other, loc, "ids differ");
        assert_eq!(n.len(), 2);
    }

    #[test]
    fn refusals_carry_status_cause_and_pointer_and_hold_nothing() {
        let n = nsenf();
        let r = n
            .handle(&SbiRequest::post(COLLECTION).with_body("{", "application/json"))
            .unwrap();
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (400, json!("INVALID_MSG_FORMAT"))
        );
        let mut v = s_p();
        v.as_object_mut().unwrap().remove("sensingType");
        let r = call(&n, "POST", COLLECTION, Some(&v), None);
        assert_eq!(r.status, 400);
        assert_eq!(problem(&r)["cause"], "MANDATORY_IE_MISSING");
        assert_eq!(problem(&r)["invalidParams"][0]["param"], "/sensingType");
        let mut v = s_p();
        v["targetSensingArea"] = square(10.04, 50.04, 0.02);
        let r = call(&n, "POST", COLLECTION, Some(&v), None);
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (403, json!("AREA_NOT_ALLOWED"))
        );
        assert_eq!(n.len(), 0);
        let mut m = String::new();
        n.render_metrics(&mut m);
        assert!(
            m.contains("senf_nsenf_rejected_total{cause=\"AREA_NOT_ALLOWED\"} 1"),
            "{m}"
        );
        assert!(m.contains("senf_nsenf_rejected_total{cause=\"MANDATORY_IE_MISSING\"} 1"));
        assert!(m.contains("senf_nsenf_rejected_total{cause=\"INVALID_MSG_FORMAT\"} 1"));
        assert!(
            m.contains("senf_nsenf_rejected_total{cause=\"TIME_NOT_ALLOWED\"} 0"),
            "stable series"
        );
        assert!(m.contains("senf_nsenf_subscriptions 0"));
    }

    #[test]
    fn at_most_16_subscriptions_then_500_insufficient_resources() {
        let n = nsenf();
        for _ in 0..MAX_SUBSCRIPTIONS {
            create(&n, &s_p(), None);
        }
        let r = call(&n, "POST", COLLECTION, Some(&s_p()), None);
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (500, json!("INSUFFICIENT_RESOURCES"))
        );
        assert_eq!(n.len(), MAX_SUBSCRIPTIONS);
    }

    #[test]
    fn an_ended_window_frees_its_slot_at_the_next_subscribe() {
        let now = Arc::new(AtomicI64::new(NOW_S));
        let n = nsenf_at(now.clone());
        for _ in 0..MAX_SUBSCRIPTIONS {
            create(&n, &s_p(), None);
        }
        // The S-P window ends at NOW_S + 3600.
        now.store(NOW_S + 3600, Ordering::SeqCst);
        let mut v = s_p();
        v["sensingTimeWindow"] =
            json!({"start": "2026-12-18T13:00:00Z", "end": "2026-12-18T14:00:00Z"});
        create(&n, &v, None);
        assert_eq!(n.len(), 1, "the 16 ended subscriptions are gone");
    }

    #[test]
    fn modify_replaces_the_subscription_and_cannot_change_the_af() {
        let n = nsenf();
        let loc = create(&n, &s_p(), None);
        let mut v = s_p();
        v["reportingMode"] = json!({"type": "PERIODIC", "periodMs": 500});
        let r = call(&n, "PUT", &loc, Some(&v), None);
        assert_eq!(r.status, 200);
        assert_eq!(problem(&r), v);
        let id = loc.rsplit('/').next().unwrap();
        assert_eq!(n.subs().get(id).unwrap().body, v);
        // A modification is authorised again.
        let mut bad = s_p();
        bad["targetSensingArea"] = square(11.0, 50.0, 0.01);
        let r = call(&n, "PUT", &loc, Some(&bad), None);
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (403, json!("AREA_NOT_ALLOWED"))
        );
        // The afId is the owner's: changing it is refused even for a listed AF.
        let mut other = s_p();
        other["afId"] = json!("af-detect-only");
        other["sensingType"] = json!("OBJECT_DETECTION");
        other["notificationTargetAddress"] = json!("http://af.local/n");
        let r = call(&n, "PUT", &loc, Some(&other), None);
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (403, json!("MODIFICATION_NOT_ALLOWED"))
        );
        assert_eq!(problem(&r)["invalidParams"][0]["param"], "/afId");
        assert_eq!(n.subs().get(id).unwrap().body, v, "unchanged");
    }

    #[test]
    fn only_the_creating_subject_may_modify_or_delete() {
        let n = nsenf();
        let loc = create(&n, &s_p(), Some("af-instance-a"));
        for (method, body) in [("PUT", Some(s_p())), ("DELETE", None)] {
            for who in [Some("af-instance-b"), None] {
                let r = call(&n, method, &loc, body.as_ref(), who);
                assert_eq!(
                    (r.status, problem(&r)["cause"].clone()),
                    (403, json!("NOT_SUBSCRIPTION_OWNER")),
                    "{method} by {who:?}"
                );
            }
        }
        assert_eq!(n.len(), 1);
        assert_eq!(
            call(&n, "DELETE", &loc, None, Some("af-instance-a")).status,
            204
        );
        assert_eq!(n.len(), 0);
        // And a tokenless subscription is not the token holder's either.
        let loc = create(&n, &s_p(), None);
        assert_eq!(
            call(&n, "DELETE", &loc, None, Some("af-instance-a")).status,
            403
        );
        assert_eq!(call(&n, "DELETE", &loc, None, None).status, 204);
    }

    #[test]
    fn unknown_ids_are_404_and_other_methods_405_and_other_paths_not_ours() {
        let n = nsenf();
        let gone = format!("{COLLECTION}/0123456789abcdef");
        for (m, body) in [("PUT", Some(s_p())), ("DELETE", None)] {
            let r = call(&n, m, &gone, body.as_ref(), None);
            assert_eq!(
                (r.status, problem(&r)["cause"].clone()),
                (404, json!("SUBSCRIPTION_NOT_FOUND")),
                "{m}"
            );
        }
        assert_eq!(call(&n, "GET", COLLECTION, None, None).status, 405);
        assert_eq!(call(&n, "DELETE", COLLECTION, None, None).status, 405);
        assert_eq!(call(&n, "GET", &gone, None, None).status, 405);
        assert_eq!(call(&n, "POST", &gone, Some(&s_p()), None).status, 405);
        for other in [
            "/nsenf-sensing/v1/subscriptionsX",
            "/nsenf-sensing/v1/subscriptions/",
            "/nsenf-sensing/v1/subscriptions/a/b",
            "/nsenf-sensing/v1/other",
            "/sen2/v0/setup",
        ] {
            assert!(
                n.handle(&req("POST", other, Some(&s_p()), None)).is_none(),
                "{other}"
            );
        }
        // A query string does not change the route.
        let r = call(&n, "POST", &format!("{COLLECTION}?x=1"), Some(&s_p()), None);
        assert_eq!(r.status, 201);
    }

    #[test]
    fn the_rejection_summary_is_rate_limited_per_cause() {
        let n = nsenf();
        let mut v = s_p();
        v["afId"] = json!("nobody");
        for _ in 0..5 {
            call(&n, "POST", COLLECTION, Some(&v), None);
        }
        let map = n.rejected.lock().unwrap();
        let af = &map["AF_NOT_ALLOWED"];
        assert_eq!(af.total, 5);
        assert_eq!(
            af.since_info, 4,
            "one INFO summary, four suppressed to DEBUG"
        );
        assert!(af.last_info.is_some());
    }
}
