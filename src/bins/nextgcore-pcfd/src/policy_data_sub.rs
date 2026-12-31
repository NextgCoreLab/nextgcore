//! #1458: the PCF's UDR policy-data subscriptions (TS 29.519 §5.2.10, §5.2.11),
//! created and then kept alive by one maintainer task.
//!
//! Before #1458 the PCF subscribed once, at startup, and gave up on any failure. On
//! the devtest1 EKS run for nextgsim #477 the UDR registered with the NRF 367 ms
//! after the PCF's discovery, and the PCF lost that race in 4 of 6 deploys. When it
//! loses, no policy-data change reaches a live SM policy association (#299).
//!
//! # One for each part of the subscribers (#3529)
//!
//! A UDR group has the data of a specific set of SUPIs (TS 23.501 §3.1), and a UDR tells only of
//! what it has. So there is one subscription in each UDR group that the NRF lists, and the UDRs
//! of a group share it. UDRs that name no group are taken together when they have the same
//! ranges of subscribers, or none ([`pcf_discover_udrs`]). A UDR whose data sets do not have the
//! policy data of UEs gets none.
//!
//! Two parts can have the same subscribers: two groups with the same ranges, or a group next to
//! a UDR for everybody. Both UDRs may then tell of a change. The second notification does no
//! harm: for each the PCF reads the policy data again, and tells the SMF, AMF or UE only of what
//! is new to it. At worst, with both at the same time, they get the same decision twice.
//!
//! # What the maintainer does
//!
//! - **A look** ([`look`]), every [`audit_interval`]: it discovers the UDRs. A group without a
//!   subscription gets one. A subscription is kept while its UDR is listed anywhere in the
//!   result (the NRF's order is not stable); when the NRF lists other UDRs and not this one, it
//!   is DELETEd there, best effort, and its group, if it is still listed, gets a new one. Each
//!   subscription that is kept is read with a GET (§5.2.11.3.3): a 404 means the UDR restarted
//!   and lost it, as udrd does without a state file, so it subscribes again.
//!   A failure to reach the NRF or the UDR leaves the subscription in place, because a
//!   transient error is not evidence that it is gone.
//! - **After a failure**, or when there is no UDR yet, the next look comes after a pause that
//!   doubles from [`BACKOFF_INITIAL`] to [`BACKOFF_MAX`]. A UDR that is late, or an NRF that is
//!   late, is picked up then. A group that fails does not hold up the others.
//! - **Expiry** (TS 29.519 §5.4.2.10 `expiry`): when the UDR confirms an expiry time,
//!   the subscription is renewed with a PUT on the individual resource (§5.2.11.3.1)
//!   before it lapses. See [`renew_at`]. A 404 on that PUT means the UDR no longer
//!   holds it, and a new one is created.
//!
//! - **After a new subscription** (#4002) the policy data of every UE with a policy
//!   association is read once (`read_again`). A change from before the subscription was
//!   notified to nobody: from the time without one after a loss, or before the first.
//!
//! # When the SCP does the discovery (#2931)
//!
//! The SCP finds the UDR for the POST, and the answer names it: renewal, audit and DELETE
//! go there. When the SCP does not reach it, the SCP finds another UDR for the same request.
//! That one has the subscription too, or says with a 404 that a new one is needed. A UDR that got
//! the request and gave no answer is not gone.
//!
//! How the subscribers are divided the PCF asks the NRF itself. With several groups, or when some
//! UDRs have no policy data, the request names a UDR of the group to the SCP. If the NRF does not
//! answer the PCF, or lists one group and nothing else, the SCP chooses. A subscription follows
//! this: when one group is left, any UDR may answer for it again.
//!
//! # Off every request path
//!
//! The maintainer is its own task, spawned after the SBI server is listening. Each
//! request is bounded at 3 s: the UDR ones by `udr_send`, the NRF discovery by
//! [`DISCOVERY_TIMEOUT`]. Startup does not wait for it, it checks the shutdown flags
//! at least every [`STOP_POLL`], and it starts no POST once shutdown is requested.
//!
//! # The notification URI's token (#1518)
//!
//! Each subscription gets its own [`CallbackToken`], minted for its POST
//! and carried in its `notificationUri`
//! (`{apiRoot}/npcf-callback/v1/policy-data-change-notify/{token}`). A renewal PUTs
//! the same URI, so the token lives as long as the subscription; a new subscription
//! (after a loss, an expiry or a UDR switch) gets a new one. The router acts on a
//! notification only when [`admits_notification`] accepts its token: that of a held
//! subscription, or of one being created, whose POST may be answered after the
//! UDR's first notification is sent. Neither survives the subscription, so a
//! previous subscription the UDR still holds (a failed DELETE) notifies into a 404.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nextgcore_sbi::callback_auth::CallbackToken;
use nextgcore_sbi::datetime::{now_epoch_secs, rfc3339_to_epoch};
use nextgcore_sbi::delegated::{delegates, Factor, Producer, Wanted};
use nextgcore_sbi::error::{SbiError, SbiResult};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::sbi_path::{
    a_udr_with_policies, pcf_discover_udrs, policy_data_notify_uri, policy_data_subscription_body,
    udr_send, uri_path_only, without_policies, ListedUdr, ListedUdrs,
};

/// The first pause after a failed subscribe attempt.
pub const BACKOFF_INITIAL: Duration = Duration::from_secs(1);

/// The longest pause between two subscribe attempts.
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The default pause between two audits of a held subscription.
pub const AUDIT_DEFAULT: Duration = Duration::from_secs(30);

/// Overrides [`AUDIT_DEFAULT`], in whole seconds (at least 1).
pub const AUDIT_ENV: &str = "PCF_POLICY_DATA_AUDIT_SECS";

/// How often a waiting maintainer checks the shutdown flags.
pub const STOP_POLL: Duration = Duration::from_millis(100);

/// The bound on one UDR discovery at the NRF (#1458 review): the shared NRF client
/// waits 30 s, which would hold an audit past a due renewal, and a shutdown past
/// its join.
pub const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3);

/// The most a renewal is moved ahead of the confirmed expiry, in seconds.
const RENEW_LEAD_MAX_SECS: u64 = 60;

/// Whom a subscription is made at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    udr: Producer,
    /// The NF instance ID of the UDR, if it is a certain one.
    nf_instance_id: Option<String>,
}

impl Target {
    /// Any UDR that the SCP finds.
    fn any() -> Self {
        Self {
            udr: Producer::Delegated(a_udr_with_policies()),
            nf_instance_id: None,
        }
    }

    /// The UDR with this NF instance ID, for which the SCP is asked.
    fn named(id: String) -> Self {
        let wanted = Wanted::new(NfType::Udr, SbiServiceType::NudrDr);
        Self {
            udr: Producer::Delegated(wanted.with(Factor::TargetNfInstanceId, id.clone())),
            nf_instance_id: Some(id),
        }
    }

    /// `udr`, for which the SCP is asked if it does the discovery.
    fn at(udr: &ListedUdr, delegated: bool) -> Self {
        match &udr.nf_instance_id {
            Some(id) if delegated => Self::named(id.clone()),
            None if delegated => Self::any(),
            id => Self {
                udr: udr.ep.clone().into(),
                nf_instance_id: id.clone(),
            },
        }
    }
}

/// A subscription the UDR has confirmed.
#[derive(Debug, Clone)]
pub struct Subscription {
    /// The UDR the subscription was created at. Renewal, audit and DELETE go here,
    /// never to whichever UDR discovery happens to return at that moment.
    pub udr: Producer,
    /// What was asked for to find it, and the NF instance ID of the UDR if it is known.
    target: Target,
    /// The `Location` the UDR answered, or `None` if it gave none. Without a
    /// Location the subscription cannot be renewed or audited, only replaced when
    /// the UDR changes.
    pub resource: Option<String>,
    /// The confirmed expiry (epoch seconds), `None` when unlimited.
    pub expiry: Option<u64>,
    /// When it was confirmed or last renewed (epoch seconds).
    pub granted_at: u64,
    /// The token in its `notificationUri` (#1518), kept across renewals.
    pub notify_token: CallbackToken,
    /// The last renewal failed. The next look tries again.
    renewal_failed: bool,
}

impl Subscription {
    /// Its UDR among `group`. An SCP can name the UDR in another way than its
    /// profile does, so there the NF instance ID decides too.
    fn udr_in<'g>(&self, group: &'g [ListedUdr], delegated: bool) -> Option<&'g ListedUdr> {
        group.iter().find(|listed| {
            let ids = (&self.target.nf_instance_id, &listed.nf_instance_id);
            let same_id = matches!(ids, (Some(ours), Some(its)) if same_nf_instance_id(ours, its));
            (delegated && same_id)
                || matches!(&self.udr, Producer::At(host, port)
                    if *host == listed.ep.host && *port == listed.ep.port)
        })
    }

    fn is_due(&self) -> bool {
        let due = |expiry| now_epoch_secs() >= renew_at(self.granted_at, expiry);
        self.expiry.is_some_and(due)
    }

    fn is_over(&self) -> bool {
        self.expiry.is_some_and(|expiry| now_epoch_secs() >= expiry)
    }
}

/// The subscriptions of this PCF.
struct Subscriptions {
    held: Vec<Subscription>,
    /// The tokens of those being created (#1518): from before the POST to the end of the
    /// attempt. The UDR may notify before it answers the POST, and that notification must not
    /// be lost.
    creating: Vec<CallbackToken>,
}

static SUBSCRIPTIONS: Mutex<Subscriptions> = Mutex::new(Subscriptions {
    held: Vec::new(),
    creating: Vec::new(),
});

fn subscriptions() -> MutexGuard<'static, Subscriptions> {
    SUBSCRIPTIONS.lock().unwrap_or_else(|p| p.into_inner())
}

/// The subscriptions this PCF holds now.
pub fn held() -> Vec<Subscription> {
    subscriptions().held.clone()
}

fn is_of<'a>(sub: &'a Subscription) -> impl Fn(&Subscription) -> bool + 'a {
    |other| other.notify_token.matches(sub.notify_token.as_str())
}

/// Record what became of `sub`, if it is still held.
fn update(sub: &Subscription) {
    let mut all = subscriptions();
    if let Some(held) = all.held.iter_mut().find(|held| is_of(sub)(held)) {
        *held = sub.clone();
    }
}

fn forget(sub: &Subscription) {
    subscriptions().held.retain(|held| !is_of(sub)(held));
}

/// The token of a subscription while it is created.
struct Creating(CallbackToken);

impl Creating {
    fn begin(token: CallbackToken) -> Self {
        subscriptions().creating.push(token.clone());
        Self(token)
    }
}

impl Drop for Creating {
    fn drop(&mut self) {
        let mut all = subscriptions();
        all.creating.retain(|token| !token.matches(self.0.as_str()));
    }
}

/// Whether `presented` is the token of a subscription this PCF holds or is
/// creating (#1518). Every policy-data notification is checked here, whatever
/// admitted the request.
pub fn admits_notification(presented: &str) -> bool {
    let all = subscriptions();
    let held = all.held.iter().map(|sub| &sub.notify_token);
    held.chain(&all.creating)
        .any(|token| token.matches(presented))
}

/// The notification path of a token admitted for the life of the unit-test process,
/// for the unit tests that drive the router. No unit test creates, holds or drops a
/// subscription (the maintainer is tested on the real binary, in
/// `tests/policy_data_subscription.rs`), so nothing replaces it.
#[cfg(test)]
pub(crate) fn test_notify_path() -> String {
    let creating = &mut subscriptions().creating;
    if creating.is_empty() {
        creating.push(CallbackToken::mint());
    }
    let token = &creating[0];
    format!(
        "{}/{}",
        crate::sbi_path::POLICY_DATA_NOTIFY_PATH,
        token.as_str()
    )
}

/// The pause between two audits: [`AUDIT_ENV`] when it parses to at least 1 s,
/// otherwise [`AUDIT_DEFAULT`].
pub fn audit_interval() -> Duration {
    std::env::var(AUDIT_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|s| *s >= 1)
        .map(Duration::from_secs)
        .unwrap_or(AUDIT_DEFAULT)
}

/// The pause after `prev`: doubled, never above [`BACKOFF_MAX`].
pub fn next_backoff(prev: Duration) -> Duration {
    (prev * 2).min(BACKOFF_MAX)
}

/// When a subscription confirmed at `granted_at` and expiring at `expiry` is
/// renewed: half its lifetime early, but never more than 60 s early, so a long
/// lifetime is not renewed long before it needs to be, and a short one still has
/// time for a retry before it lapses.
pub fn renew_at(granted_at: u64, expiry: u64) -> u64 {
    let lifetime = expiry.saturating_sub(granted_at);
    expiry.saturating_sub((lifetime / 2).min(RENEW_LEAD_MAX_SECS))
}

/// The `expiry` a UDR confirmed in a `PolicyDataSubscription` body, as epoch seconds.
pub fn confirmed_expiry(body: Option<&str>) -> Option<u64> {
    let json: serde_json::Value = serde_json::from_str(body?).ok()?;
    rfc3339_to_epoch(json.get("expiry")?.as_str()?)
}

const NO_UDR: &str = "no UDR discoverable";

/// POST the policy-data subscription (TS 29.519 §5.2.10.3.1) at `target`, and hold it. An error
/// says why there is none.
///
/// `stopping` is checked before the POST, so a shutdown that
/// arrives during a slow discovery never creates a subscription at the UDR that the
/// PCF would then have no time to record and delete.
async fn subscribe(target: Target, stopping: &Stopping) -> Result<(), String> {
    let notify_token = CallbackToken::mint();
    let Some(notification_uri) = policy_data_notify_uri(&notify_token) else {
        return Err("no advertised SBI address for the notification URI".to_string());
    };
    if stopping() {
        return Err("shutting down".to_string());
    }
    let request = with_subscription(
        SbiRequest::post("/nudr-dr/v2/policy-data/subs-to-notify"),
        &notification_uri,
    );
    let _creating = Creating::begin(notify_token.clone());
    let resp = match udr_send(&target.udr, request).await {
        Ok(resp) => resp,
        Err(SbiError::NoProducer(_)) => return Err(NO_UDR.to_string()),
        Err(e) => return Err(format!("POST subs-to-notify failed: {e}")),
    };
    if resp.status != 201 {
        return Err(format!("the UDR answered {} to the subscribe", resp.status));
    }
    let resource = resp
        .http
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.clone());
    let expiry = confirmed_expiry(resp.http.content.as_deref());
    log::info!(
        "Subscribed to UDR policy-data changes; notifications arrive at {} (subscription {}, \
         expiry {})",
        nextgcore_sbi::log_redact::redact_callback_tokens(&notification_uri),
        resource.as_deref().unwrap_or("<no Location>"),
        expiry.map_or("none".to_string(), |e| e.to_string()),
    );
    let nf_instance_id = target.nf_instance_id;
    subscriptions().held.push(Subscription {
        udr: target.udr.of_answer(&resp),
        target: Target {
            udr: target.udr,
            nf_instance_id: nf_instance_id.or_else(|| resp.http.producer_nf_instance_id()),
        },
        resource,
        expiry,
        granted_at: now_epoch_secs(),
        notify_token,
        renewal_failed: false,
    });
    TO_READ_AGAIN.store(true, Ordering::Release);
    Ok(())
}

/// There is a new subscription, and the policy data was not read since.
static TO_READ_AGAIN: AtomicBool = AtomicBool::new(false);

/// Read the policy data of the open policy associations if there is a new subscription. In a
/// task of its own, so that it holds up no renewal; one at a time. What cannot be read now, as
/// the UDRs are not known, is tried again with the next look.
fn read_again(running: &mut Option<tokio::task::JoinHandle<()>>) {
    if running.as_ref().is_some_and(|task| !task.is_finished()) {
        return;
    }
    if TO_READ_AGAIN.swap(false, Ordering::AcqRel) {
        *running = Some(tokio::spawn(async {
            if !crate::app::reevaluate_every_ue().await {
                TO_READ_AGAIN.store(true, Ordering::Release);
            }
        }));
    }
}

fn with_subscription(request: SbiRequest, notification_uri: &str) -> SbiRequest {
    let body = policy_data_subscription_body(notification_uri);
    request.with_body(body.to_string(), "application/json")
}

/// Send `request` for `sub` to its UDR. When the SCP does the discovery and does not
/// reach this UDR, it finds one anew.
async fn send(sub: &Subscription, request: SbiRequest) -> SbiResult<SbiResponse> {
    match udr_send(&sub.udr, request.clone()).await {
        Err(SbiError::TargetNotReached(_)) if delegates() => {
            udr_send(&sub.target.udr, request).await
        }
        answer => answer,
    }
}

/// What a renewal or an audit found.
#[derive(Debug, PartialEq, Eq)]
pub enum Check {
    /// Still held; the expiry the UDR now confirms (renewal) or the one we had (audit).
    Held(Option<u64>),
    /// Gone: subscribe again.
    Lost(String),
    /// The check itself failed; keep the subscription and look again later.
    Unknown(String),
}

/// Renew `sub` with a PUT on its individual resource (TS 29.519 §5.2.11.3.1).
pub async fn renew(sub: &Subscription) -> Check {
    let Some(resource) = sub.resource.as_deref() else {
        return Check::Held(sub.expiry);
    };
    // The same URI, token included: the subscription the UDR renews is the one
    // whose notifications this PCF admits.
    let Some(notification_uri) = policy_data_notify_uri(&sub.notify_token) else {
        return Check::Unknown("no advertised SBI address".into());
    };
    let request = with_subscription(SbiRequest::put(uri_path_only(resource)), &notification_uri);
    match send(sub, request).await {
        Ok(resp) if resp.status == 200 => {
            Check::Held(confirmed_expiry(resp.http.content.as_deref()))
        }
        // 204 confirms the update and nothing else (no body, so no expiry). The
        // lifetime the UDR confirmed before still applies, from now; reading it as
        // "unlimited" would stop the renewals and let the subscription lapse.
        Ok(resp) if resp.status == 204 => Check::Held(
            sub.expiry
                .map(|expiry| now_epoch_secs() + expiry.saturating_sub(sub.granted_at)),
        ),
        Ok(resp) if resp.status == 404 => Check::Lost("the UDR no longer holds it".into()),
        Ok(resp) => Check::Unknown(format!("the UDR answered {} to the renewal", resp.status)),
        Err(e) => Check::Unknown(format!("renewal failed: {e}")),
    }
}

/// Check that the UDR still holds `sub` (TS 29.519 §5.2.11.3.3).
pub async fn audit(sub: &Subscription) -> Check {
    let Some(resource) = sub.resource.as_deref() else {
        return Check::Held(sub.expiry);
    };
    match send(sub, SbiRequest::get(uri_path_only(resource))).await {
        Ok(resp) if resp.status == 200 => Check::Held(sub.expiry),
        Ok(resp) if resp.status == 404 => Check::Lost("the UDR no longer holds it".into()),
        Ok(resp) => Check::Unknown(format!("the UDR answered {} to the audit", resp.status)),
        Err(e) => Check::Unknown(format!("audit failed: {e}")),
    }
}

/// Whether the PCF is shutting down.
pub type Stopping = Arc<dyn Fn() -> bool + Send + Sync>;

/// Run all of `work` at once, and give the reasons of those that failed.
async fn all_of(work: impl IntoIterator<Item = BoxedWork>) -> Result<(), String> {
    let mut running: JoinSet<Result<(), String>> = work.into_iter().collect();
    let mut failed = Vec::new();
    while let Some(done) = running.join_next().await {
        if let Err(why) = done.unwrap_or_else(|e| Err(e.to_string())) {
            failed.push(why);
        }
    }
    failed.sort();
    match failed.is_empty() {
        true => Ok(()),
        false => Err(failed.join("; ")),
    }
}

type BoxedWork = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>;

/// `sub` was checked and the check failed for the reason `why`. Past its expiry with no
/// confirmed renewal, the subscription is gone whatever the reason.
fn not_checked(sub: &Subscription, why: String) -> Result<(), String> {
    if sub.is_over() {
        log::warn!("UDR policy-data subscription expired unrenewed ({why})");
        forget(sub);
    }
    Err(why)
}

/// Renew each subscription that is due. An error when it is not known whether one is renewed.
/// One that is lost is not held any more.
async fn renew_those_due() -> Result<(), String> {
    let due = held().into_iter().filter(Subscription::is_due);
    all_of(due.map(|mut sub| -> BoxedWork {
        Box::pin(async move {
            match renew(&sub).await {
                Check::Held(expiry) => {
                    log::debug!("UDR policy-data subscription renewed (expiry {expiry:?})");
                    sub.expiry = expiry;
                    sub.granted_at = now_epoch_secs();
                    sub.renewal_failed = false;
                    update(&sub);
                    Ok(())
                }
                Check::Lost(why) => {
                    log::warn!("UDR policy-data subscription lost ({why}); subscribing again");
                    forget(&sub);
                    Ok(())
                }
                Check::Unknown(why) => {
                    sub.renewal_failed = true;
                    update(&sub);
                    not_checked(&sub, why)
                }
            }
        })
    }))
    .await
}

/// Keep `kept`, the subscription in one part of the subscribers, or make one at `target`. An
/// error when there is none in the end, or the check failed.
async fn keep_one(
    kept: Option<Subscription>,
    target: Option<Target>,
    stopping: Stopping,
) -> Result<(), String> {
    if let Some(sub) = kept {
        match audit(&sub).await {
            Check::Held(_) => return Ok(()),
            Check::Unknown(why) => return not_checked(&sub, why),
            Check::Lost(why) => {
                log::warn!("UDR policy-data subscription lost ({why}); subscribing again");
                forget(&sub);
            }
        }
    }
    match target {
        Some(target) => subscribe(target, &stopping).await,
        None => Err(NO_UDR.to_string()),
    }
}

/// Discover the UDRs, make the subscriptions that are missing, end those whose UDR is not
/// registered any more, and check the others. An error says what could not be done now.
pub async fn look(stopping: &Stopping) -> Result<(), String> {
    let delegated = delegates();
    let ListedUdrs { groups, others } = match pcf_discover_udrs(DISCOVERY_TIMEOUT).await {
        Ok(listed) => listed,
        // The SCP can find a UDR without this answer.
        Err(why) if delegated => {
            log::debug!("policy-data subscription: UDR discovery failed: {why}");
            ListedUdrs::default()
        }
        Err(why) => return Err(format!("UDR discovery failed: {why}")),
    };
    if stopping() {
        return Err("shutting down".to_string());
    }
    let mut unmatched = held();
    let mut work: Vec<BoxedWork> = Vec::new();
    // With one group and nothing else, the SCP may choose the UDR.
    let any = delegated && groups.len() <= 1 && others == 0;
    if groups.is_empty() {
        // Nothing says that a UDR is gone.
        let target = || any.then(Target::any);
        if unmatched.is_empty() {
            work.push(Box::pin(keep_one(None, target(), stopping.clone())));
        }
        for sub in unmatched {
            work.push(Box::pin(keep_one(Some(sub), target(), stopping.clone())));
        }
        return all_of(work).await.map_err(|why| match others {
            1.. if why == NO_UDR => without_policies(others),
            _ => why,
        });
    }
    for group in &groups {
        let target = match any {
            true => Some(Target::any()),
            false => group.first().map(|udr| Target::at(udr, delegated)),
        };
        let found = unmatched
            .iter()
            .enumerate()
            .find_map(|(at, sub)| Some((at, Some(sub.udr_in(group, delegated)?))));
        // The SCP did not say which UDR it found. With one group it is one of that.
        let not_said = |sub: &Subscription| any && sub.target.nf_instance_id.is_none();
        let found = found.or_else(|| Some((unmatched.iter().position(not_said)?, None)));
        let kept = found.map(|(at, udr)| {
            let mut sub = unmatched.swap_remove(at);
            // What the SCP looks for when it does not reach the UDR.
            let id = sub.target.nf_instance_id.take();
            sub.target = match udr {
                Some(udr) if !any => Target::at(udr, delegated),
                _ => Target {
                    nf_instance_id: udr.and_then(|udr| udr.nf_instance_id.clone()).or(id),
                    ..Target::any()
                },
            };
            update(&sub);
            sub
        });
        work.push(Box::pin(keep_one(kept, target, stopping.clone())));
    }
    // First the ends: a UDR that is still up sends no second copy of a notification.
    let ends = unmatched.into_iter().map(|mut sub| -> BoxedWork {
        // The same resource at a UDR of another group is not this subscription.
        if let (true, Some(id)) = (delegated, sub.target.nf_instance_id.clone()) {
            sub.target = Target::named(id);
        }
        Box::pin(async move {
            log::warn!(
                "the UDR of a policy-data subscription is no longer registered for it; the \
                 subscription is ended"
            );
            delete_at(&sub).await;
            forget(&sub);
            Ok(())
        })
    });
    all_of(ends).await?;
    all_of(work).await
}

/// Sleep for `pause`, returning early once `stopping()` holds.
async fn wait_or_stop(pause: Duration, stopping: &Stopping) {
    let until = Instant::now() + pause;
    while !stopping() {
        let now = Instant::now();
        if now >= until {
            return;
        }
        tokio::time::sleep((until - now).min(STOP_POLL)).await;
    }
}

/// The time to the next renewal. One that failed is tried again with the next look.
fn until_a_renewal() -> Option<Duration> {
    let all = subscriptions();
    let waiting = all.held.iter().filter(|sub| !sub.renewal_failed);
    let due = waiting.filter_map(|sub| Some(renew_at(sub.granted_at, sub.expiry?)));
    let secs = due.min()?.saturating_sub(now_epoch_secs());
    Some(Duration::from_secs(secs).max(STOP_POLL))
}

/// Subscribe, then keep the subscriptions alive, until `stopping()` holds.
pub async fn maintain(stopping: Stopping) {
    let audit_every = audit_interval();
    let mut backoff = BACKOFF_INITIAL;
    let mut failures: u32 = 0;
    let mut look_at = Instant::now();
    let mut reading = None;
    while !stopping() {
        let before = held().len();
        let mut outcome = renew_those_due().await;
        let lost_one = held().len() < before;
        let looking = (lost_one || Instant::now() >= look_at) && !stopping();
        if looking {
            outcome = look(&stopping).await.and(outcome);
        }
        if stopping() {
            return;
        }
        read_again(&mut reading);
        match outcome {
            Ok(()) if looking => {
                if failures > 0 {
                    log::info!(
                        "UDR policy-data subscriptions in place after {failures} failed attempt(s)"
                    );
                }
                failures = 0;
                backoff = BACKOFF_INITIAL;
                look_at = Instant::now() + audit_every;
            }
            Ok(()) => {}
            // Loud once, then quiet: a UDR that takes minutes to appear would otherwise fill
            // the log.
            Err(why) => {
                failures += 1;
                if failures == 1 {
                    log::warn!(
                        "UDR policy-data subscriptions not complete ({why}); retrying with \
                         backoff up to {}s. Until they are, an operator's policy-data edit may \
                         reach no live SM policy association (#299).",
                        BACKOFF_MAX.as_secs()
                    );
                } else {
                    log::debug!("UDR policy-data subscriptions, attempt {failures}: {why}");
                }
                let pause = match held().is_empty() {
                    true => backoff,
                    false => backoff.min(audit_every),
                };
                look_at = Instant::now() + pause;
                backoff = next_backoff(backoff);
            }
        }
        let to_look = look_at.saturating_duration_since(Instant::now());
        let pause = until_a_renewal().map_or(to_look, |renewal| renewal.min(to_look));
        wait_or_stop(pause, &stopping).await;
    }
}

/// Spawn [`maintain`] on the current runtime.
pub fn spawn(stopping: impl Fn() -> bool + Send + Sync + 'static) -> tokio::task::JoinHandle<()> {
    tokio::spawn(maintain(Arc::new(stopping)))
}

/// Delete the held subscriptions at the UDRs they were made at (#299), at shutdown.
pub async fn unsubscribe() {
    let ending = std::mem::take(&mut subscriptions().held);
    let ends = ending.into_iter().map(|sub| -> BoxedWork {
        Box::pin(async move {
            delete_at(&sub).await;
            Ok(())
        })
    });
    let _ = all_of(ends).await;
}

/// DELETE `sub` at its own UDR (TS 29.519 §5.2.11.3.2), bounded as every UDR request.
///
/// Best effort and logged: a UDR that keeps the subscription only logs a delivery
/// failure per notification, so failing loudly here would be noise, but staying
/// silent would hide a leak that outlives the process.
async fn delete_at(sub: &Subscription) {
    let Some(resource) = sub.resource.as_deref() else {
        log::warn!("Policy-data subscription has no Location: it cannot be deleted and leaks");
        return;
    };
    let path = uri_path_only(resource);
    match send(sub, SbiRequest::delete(path.clone())).await {
        // 404: the UDR does not have it, which is what is wanted.
        Ok(resp) if (200..300).contains(&resp.status) || resp.status == 404 => {
            log::info!("Policy-data subscription {resource} deleted");
        }
        Ok(resp) => log::warn!(
            "UDR answered {} to DELETE {path}: the policy-data subscription may linger",
            resp.status
        ),
        Err(e) => log::warn!("DELETE {path} failed: {e}; the policy-data subscription may linger"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_and_stops_at_its_bound() {
        let mut b = BACKOFF_INITIAL;
        let mut seen = vec![b.as_secs()];
        for _ in 0..8 {
            b = next_backoff(b);
            seen.push(b.as_secs());
        }
        assert_eq!(seen, vec![1, 2, 4, 8, 16, 30, 30, 30, 30]);
    }

    #[test]
    fn a_renewal_lands_before_the_expiry_with_room_for_a_retry() {
        // Short lifetime: half of it early.
        assert_eq!(renew_at(1000, 1004), 1002);
        // Long lifetime: at most a minute early.
        assert_eq!(renew_at(1000, 1000 + 86_400), 1000 + 86_400 - 60);
        // Already past: due now.
        assert_eq!(renew_at(1000, 900), 900);
    }

    #[test]
    fn the_confirmed_expiry_is_read_from_the_body() {
        assert_eq!(
            confirmed_expiry(Some(r#"{"expiry":"1970-01-01T00:16:40Z"}"#)),
            Some(1000)
        );
        assert_eq!(confirmed_expiry(Some(r#"{"notificationUri":"x"}"#)), None);
        assert_eq!(confirmed_expiry(None), None);
    }
}
