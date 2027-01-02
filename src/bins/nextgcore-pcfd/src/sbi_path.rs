//! PCF SBI Path Management
//!
//! Port of src/pcf/sbi-path.c - SBI server and client path handling

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::delegated::{Factor, Producer, Wanted};
use nextgcore_sbi::error::{SbiError, SbiResult};
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::moved_consumer::{notify_consumer, Consumer};
use nextgcore_sbi::subscriber::{Subscriber, UE_POLICY_DATA};
use nextgcore_sbi::types::{NfType, SbiServiceType, UriScheme};

// #92: the serving-AMF GUAMI (`AmfGuami`) and the association store the three Namf
// UE-policy legs read to target it.
use crate::context::pcf_self;
use crate::no_udr;
use crate::sm_notify::{self, SmNotify};
use crate::ue_policy;

/// SBI server configuration
#[derive(Debug, Clone)]
pub struct SbiServerConfig {
    pub addr: String,
    pub port: u16,
    pub tls_enabled: bool,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub nrf_uri: Option<String>,
}

impl Default for SbiServerConfig {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1".to_string(),
            port: 7777,
            tls_enabled: false,
            tls_cert: None,
            tls_key: None,
            nrf_uri: None,
        }
    }
}

/// SBI server state
static SBI_SERVER_RUNNING: AtomicBool = AtomicBool::new(false);

/// Every service this PCF serves, with the NF types allowed to consume it
/// (TS 29.510 §6.1.6.2.3 `NFService.allowedNfTypes`).
///
/// ONE table, used both to build the [`NfInstance`] and to serialise the
/// NFProfile PUT to the NRF. Before #90 there were TWO profile builders — this
/// one, and a divergent JSON literal in `app.rs` — and they disagreed in
/// complementary ways: the literal omitted `npcf-policyauthorization` entirely
/// while this builder omitted `allowedNfTypes` and `ipEndPoints`. Both ran, so
/// pcfd registered TWICE under two different `nfInstanceId`s on every startup
/// and only one of the two was heartbeaten. A single table is what makes the
/// registered profile and the builder unable to drift again, which is what the
/// issue asked for.
///
/// `allowedNfTypes` lives here rather than on the shared `NfService` (which has
/// no such field) because adding it there would touch the profile serialiser of
/// every other NF in the workspace — a blast radius #90 does not need. The
/// shape is deliberately local to pcfd.
const PCF_SERVICES: &[(SbiServiceType, &[&str])] = &[
    // TS 29.507 — consumed by the AMF.
    (SbiServiceType::NpcfAmPolicyControl, &["AMF"]),
    // TS 29.512 — consumed by the SMF.
    (SbiServiceType::NpcfSmpolicycontrol, &["SMF"]),
    // TS 29.525 — consumed by the AMF.
    (SbiServiceType::NpcfUePolicyControl, &["AMF"]),
    // TS 29.514 §4.1.3.2 — consumed by the AF directly, by the NEF on an AF's
    // behalf, by the TSCTSF and by the PCF for a UE (#2871).
    // The NEF is the reason the omission mattered in practice: without it here
    // the NRF issues no token scoped to this service, so northbound QoS-on-demand
    // cannot be onboarded at all.
    (
        SbiServiceType::NpcfPolicyauthorization,
        &["AF", "NEF", "TSCTSF", "PCF"],
    ),
    // TS 29.523 — policy-control event feed; the NEF and AF subscribe on behalf
    // of northbound consumers, and the NWDAF consumes it for analytics.
    (SbiServiceType::NpcfEventexposure, &["NEF", "AF", "NWDAF"]),
];

/// Build the PCF NF instance with service information
fn build_pcf_nf_instance(config: &SbiServerConfig) -> NfInstance {
    // Issue #187: the self NF instance must carry the SAME nfInstanceId the PCF's
    // OAuth2 client asserts in a CCA, or the NRF holds a trusted key for one
    // identity and a registration for another. PR #237 fixed the two-profile half
    // of this for pcfd; this is the identity half.
    let nf_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Pcf).to_string();
    let mut nf_instance = NfInstance::new(&nf_id, NfType::Pcf);

    // #1312: no address at all rather than an empty or wildcard one.
    let addrs: Vec<String> = Some(config.addr.clone())
        .filter(|a| !a.is_empty())
        .into_iter()
        .collect();
    // #1324: each in the address of its type (IPv4, IPv6 or FQDN), the lists set
    // once from all of them.
    nextgcore_sbi::nf_addressing::set_instance_hosts(
        &mut nf_instance,
        addrs.iter().map(String::as_str),
    );
    nf_instance.heartbeat_interval = 10;

    let scheme = if config.tls_enabled {
        UriScheme::Https
    } else {
        UriScheme::Http
    };

    for (service_type, _allowed) in PCF_SERVICES {
        let mut svc = NfService::new(service_type.to_name(), *service_type);
        svc.scheme = scheme;
        nextgcore_sbi::nf_addressing::set_service_hosts(&mut svc, addrs.iter().map(String::as_str));
        svc.port = config.port;
        nf_instance.add_service(svc);
    }

    nf_instance
}

/// The NF types allowed to consume `service_name`, or an empty slice for a
/// service this PCF does not serve.
fn allowed_nf_types_for(service_name: &str) -> &'static [&'static str] {
    PCF_SERVICES
        .iter()
        .find(|(t, _)| t.to_name() == service_name)
        .map(|(_, allowed)| *allowed)
        .unwrap_or(&[])
}

/// Serialise `nf_instance` as the TS 29.510 NFProfile PUT to the NRF.
///
/// The single authoritative profile shape. Each service carries `ipEndPoints`
/// (without which a consumer that discovers the service has no port to dial,
/// only the NF-level `ipv4Addresses`) and its own `allowedNfTypes`; the NF-level
/// `allowedNfTypes` is the UNION over the services, since a consumer type barred
/// at NF level can never reach any service.
pub fn pcf_nf_profile_json(nf_instance: &NfInstance) -> serde_json::Value {
    let services: Vec<serde_json::Value> = nf_instance
        .services
        .iter()
        .map(|s| {
            serde_json::json!({
                "serviceInstanceId": format!("{}-{}", nf_instance.id, s.name),
                "serviceName": s.name,
                "versions": s.versions.iter().map(|v| {
                    serde_json::json!({"apiVersionInUri": v, "apiFullVersion": format!("{v}.0.0")})
                }).collect::<Vec<_>>(),
                "scheme": s.scheme.as_str(),
                "nfServiceStatus": "REGISTERED",
                // #1324: by address type; an FQDN service gives a port-only endpoint.
                "ipEndPoints": if s.ip_addresses.is_empty() && s.fqdn.is_some() {
                    vec![serde_json::json!({"port": s.port})]
                } else {
                    s.ip_addresses
                        .iter()
                        .map(|a| nextgcore_sbi::nf_addressing::ip_end_point(a, s.port))
                        .collect::<Vec<_>>()
                },
                "allowedNfTypes": allowed_nf_types_for(&s.name),
            })
        })
        .collect();

    // Union, order-stable: first appearance in PCF_SERVICES wins, so the emitted
    // list is deterministic and a test can assert it exactly.
    let mut allowed: Vec<&str> = Vec::new();
    for (_, types) in PCF_SERVICES {
        for t in *types {
            if !allowed.contains(t) {
                allowed.push(t);
            }
        }
    }

    let mut profile = serde_json::json!({
        "nfInstanceId": nf_instance.id,
        "nfType": "PCF",
        "nfStatus": "REGISTERED",
        "heartBeatTimer": nf_instance.heartbeat_interval,
        "ipv4Addresses": nf_instance.ipv4_addresses,
        "nfServices": services,
        "allowedNfTypes": allowed,
    });
    // #1324: each address list only when it has one (TS 29.510 minItems 1), and
    // an FQDN host as the profile fqdn.
    if nf_instance.ipv4_addresses.is_empty() {
        profile.as_object_mut().map(|o| o.remove("ipv4Addresses"));
    }
    if !nf_instance.ipv6_addresses.is_empty() {
        profile["ipv6Addresses"] = serde_json::json!(nf_instance.ipv6_addresses);
    }
    if let Some(fqdn) = &nf_instance.fqdn {
        profile["fqdn"] = serde_json::json!(fqdn);
    }
    profile
}

/// Parse host and port from a URI string (e.g., "http://127.0.0.1:7777")
fn parse_uri_host_port(uri_str: &str) -> Result<(String, u16), String> {
    let stripped = uri_str
        .strip_prefix("https://")
        .or_else(|| uri_str.strip_prefix("http://"))
        .unwrap_or(uri_str);
    let (host, port_str) = if let Some(idx) = stripped.rfind(':') {
        (&stripped[..idx], &stripped[idx + 1..])
    } else {
        (
            stripped,
            if uri_str.starts_with("https") {
                "443"
            } else {
                "80"
            },
        )
    };
    let port: u16 = port_str
        .split('/')
        .next()
        .unwrap_or(port_str)
        .parse()
        .map_err(|e| format!("Invalid port in URI: {e}"))?;
    Ok((host.to_string(), port))
}

/// Register PCF NF instance with NRF
async fn register_with_nrf(nrf_uri: &str, nf_instance: &NfInstance) -> Result<(), String> {
    let (host, port) = parse_uri_host_port(nrf_uri)?;

    let ctx = global_context();
    let client = ctx.get_client(&host, port).await;

    let register_path = format!("/nnrf-nfm/v1/nf-instances/{}", nf_instance.id);

    let body = pcf_nf_profile_json(nf_instance);

    match client.put_json(&register_path, &body).await {
        Ok(response) => {
            let status = response.status;
            if status == 200 || status == 201 {
                log::info!(
                    "PCF registered with NRF (id={}, status={})",
                    nf_instance.id,
                    status
                );
                // #434: what a 404 heartbeat re-registers if the NRF loses us.
                nextgcore_sbi::heartbeat::set_registered_profile(&body);
                Ok(())
            } else {
                // #1482: a failure, not a success. This returned Ok(()), so the
                // caller started a heartbeat for a profile the NRF never held,
                // with nothing recorded for a 404 to re-register, and never
                // tried again. The caller now retries (register_or_retry).
                Err(format!(
                    "NRF registration returned status {}: {:?}",
                    status, response.http.content
                ))
            }
        }
        Err(e) => Err(format!("NRF registration failed: {e}")),
    }
}

/// Open the SBI context: publish the self NF instance and the NRF URI.
/// Port of pcf_sbi_open() from sbi-path.c
///
/// #1479: both are published BEFORE this returns. They used to be set from a
/// spawned task, and `app.rs` reads the self instance straight after: when the
/// task had not yet been scheduled (1 start in 7 on a cold EKS pod), the read
/// saw `None` and the PCF ran its whole life without an NRF registration, so
/// every `Npcf_AMPolicyControl_Create` failed and no UE could register.
/// Awaiting the two writes here is what makes the read deterministic.
pub async fn pcf_sbi_open(config: Option<SbiServerConfig>) -> Result<(), String> {
    let config = config.unwrap_or_default();

    if SBI_SERVER_RUNNING.load(Ordering::SeqCst) {
        return Err("SBI server already running".to_string());
    }

    log::info!("Opening PCF SBI server on {}:{}", config.addr, config.port);

    // Build the PCF NF instance
    let nf_instance = build_pcf_nf_instance(&config);
    let nf_id = nf_instance.id.clone();

    // Publish the instance and the NRF URI, but do NOT register here.
    //
    // #90: this used to PUT its own NFProfile while `app.rs` PUT a second,
    // different one under a second `nfInstanceId`, so the NRF held two PCF
    // records per startup and only app.rs's was heartbeaten. Registration now
    // happens ONCE, from `pcf_register_with_nrf`, called after the SBI listener
    // is actually up — registering before the port accepts advertises an
    // endpoint that would refuse the first consumer to dial it.
    let sbi_ctx = global_context();
    sbi_ctx.set_self_instance(nf_instance).await;
    if let Some(ref nrf_uri) = config.nrf_uri {
        sbi_ctx.set_nrf_uri(nrf_uri).await;
    } else if sbi_ctx.get_nrf_uri().await.is_none() {
        // A `None` here only means no --nrf-uri: the YAML `pcf.sbi.client.nrf`
        // seeds the context directly, so "standalone" is only true when that is
        // absent too. (Before #1479 this line was printed on every YAML-only
        // deployment, including ones that then registered.)
        log::info!("No NRF URI configured, PCF running in standalone mode");
    }

    log::info!("PCF NF instance built (id={nf_id})");

    SBI_SERVER_RUNNING.store(true, Ordering::SeqCst);

    log::debug!("PCF SBI server opened successfully");
    Ok(())
}

/// Report a policy-control event to every Npcf_EventExposure subscription that
/// asked for it (TS 29.523 §4.2.4.2).
///
/// `extra` has the event-specific `PcEventNotification` members the caller holds;
/// nothing is invented for members it does not. `subject` is matched against the filters
/// of each subscription.
///
/// Returns for how many subscriptions there is a report. It is only queued here: the policy
/// operation that produced the event does not wait for a consumer (#2868).
pub fn pcf_report_pc_event(
    event: &str,
    subject: &crate::context::EventSubject,
    extra: serde_json::Value,
) -> usize {
    let subs = match crate::context::pcf_self().read() {
        Ok(context) => context.event_subs_wanting(event, subject),
        Err(_) => return 0,
    };
    let notif = crate::npcf_eventexposure::event_notification(event, extra);
    let queued = subs
        .iter()
        .filter(|sub| crate::event_queue::report(sub, vec![notif.clone()]))
        .count();
    log::debug!("PcEvent {event}: a report for {queued} subscription(s)");
    queued
}

/// Register this PCF with the NRF, once, using the single profile builder.
///
/// Returns the registered `nfInstanceId` on success, or `Ok(None)` when no NRF
/// is configured (standalone mode is not an error). The id returned is the SAME
/// one held as the SBI context's self-instance, so `pcfId` published to the BSF,
/// the id the heartbeat worker refreshes, and the id `pcf_sbi_close`
/// deregisters are all one value — before #90 they were two different UUIDs.
pub async fn pcf_register_with_nrf() -> Result<Option<String>, String> {
    let ctx = global_context();
    let Some(nf_instance) = ctx.get_self_instance().await else {
        return Err("PCF self instance not published; call pcf_sbi_open first".to_string());
    };
    let Some(nrf_uri) = ctx.get_nrf_uri().await else {
        log::debug!("No NRF URI configured, skipping NRF registration");
        return Ok(None);
    };
    register_with_nrf(&nrf_uri, &nf_instance).await?;
    Ok(Some(nf_instance.id))
}

/// Close the SBI context.
/// Port of pcf_sbi_close() from sbi-path.c
///
/// #1482: this no longer sends NFDeregister. It sent a DELETE from a spawned
/// task that the process could exit before running, and it duplicated the
/// awaited, bounded `nextgcore_sbi::heartbeat::deregister_self()` that
/// `app::run` already calls before it stops the listener. Now that every
/// successful registration records its instance ID (the heartbeat starts only
/// after one), that call covers every registered PCF. What is left is awaited.
pub async fn pcf_sbi_close() {
    if !SBI_SERVER_RUNNING.load(Ordering::SeqCst) {
        log::warn!("SBI server not running");
        return;
    }

    log::info!("Closing PCF SBI server");
    global_context().clear_clients().await;

    SBI_SERVER_RUNNING.store(false, Ordering::SeqCst);

    log::debug!("PCF SBI server closed");
}

/// Check if SBI server is running
pub fn pcf_sbi_is_running() -> bool {
    SBI_SERVER_RUNNING.load(Ordering::SeqCst)
}

// ---------------------------------------------------------------------------
// Outbound notification delivery (real HTTP POST — TS 29.507/29.512/29.514)
// ---------------------------------------------------------------------------

/// POST a notification body to `{notification_uri}{suffix}` with bounded
/// connect/request timeouts. Returns the HTTP status on success.
pub async fn send_notification_post(
    callback: nextgcore_sbi::callback::Callback,
    notification_uri: &str,
    suffix: &str,
    body: &serde_json::Value,
) -> Result<u16, String> {
    send_notification_post_answer(
        callback,
        notification_uri,
        None,
        suffix,
        body,
        NOTIFY_ANSWER_TIMEOUT,
    )
    .await
    .map(|(status, _)| status)
}

/// #2315: a TS 29.512 `RuleReport` (§5.6.2.15) as the SMF sends it: the PCC rules,
/// their status (`ACTIVE` or `INACTIVE`) and why (`failureCode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleReport {
    pub pcc_rule_ids: Vec<String>,
    pub rule_status: String,
    pub failure_code: Option<String>,
}

/// #2315: the `RuleReport`s of `reports` (`ruleReports`: an array of them, in a
/// `SmPolicyUpdateContextData` or a `PartialSuccessReport`). An entry that is not
/// one (no `pccRuleIds`, or no `ruleStatus`) is skipped with a WARN.
pub fn parse_rule_reports(reports: &serde_json::Value) -> Vec<RuleReport> {
    let Some(list) = reports.as_array() else {
        log::warn!("ruleReports is not an array: {reports}");
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in list {
        let ids: Vec<String> = r
            .get("pccRuleIds")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|id| id.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        match r.get("ruleStatus").and_then(|v| v.as_str()) {
            Some(status) if !ids.is_empty() => out.push(RuleReport {
                pcc_rule_ids: ids,
                rule_status: status.to_string(),
                failure_code: r
                    .get("failureCode")
                    .and_then(|c| c.as_str())
                    .map(str::to_string),
            }),
            _ => log::warn!("not a RuleReport, skipped: {r}"),
        }
    }
    out
}

/// #2315: log the SMF's `reports` for `sm_policy_id`, received in `what`: a rule the
/// SMF does not enforce (`INACTIVE`, or `ACTIVE` with a failure: a modification not
/// taken) at WARN, with why (TS 29.512 §4.2.3.16, §4.2.4.15). What this PCF does
/// with them is [`record_rule_reports`]'s ([`crate::rule_status`]).
pub(crate) fn log_rule_reports(sm_policy_id: &str, reports: &[RuleReport], what: &str) {
    for r in reports {
        let code = r.failure_code.as_deref().unwrap_or("no failureCode");
        if r.rule_status == "INACTIVE" || r.failure_code.is_some() {
            log::warn!(
                "[sm_policy_id={sm_policy_id}] {what}: the SMF reports PCC rule(s) {:?} {} \
                 ({code})",
                r.pcc_rule_ids,
                r.rule_status
            );
        } else {
            log::info!(
                "[sm_policy_id={sm_policy_id}] {what}: the SMF reports PCC rule(s) {:?} {}",
                r.pcc_rule_ids,
                r.rule_status
            );
        }
    }
}

/// #2315: [`log_rule_reports`], and record them on the SM policy `sm_policy_id`
/// ([`crate::rule_status::RuleStatus::record`]), so a rule the SMF failed is not
/// sent to it again unchanged.
pub(crate) fn record_rule_reports(sm_policy_id: &str, reports: &[RuleReport], what: &str) {
    log_rule_reports(sm_policy_id, reports, what);
    if reports.is_empty() {
        return;
    }
    let pcf = crate::context::pcf_self();
    let Ok(ctx) = pcf.read() else {
        return;
    };
    let Some(id) = ctx.sess_find_by_sm_policy_id(sm_policy_id).map(|s| s.id) else {
        log::warn!("[sm_policy_id={sm_policy_id}] {what}: rule reports for no session");
        return;
    };
    let failed = ctx.sess_modify(id, |sess| {
        let failed = crate::af_events::newly_failed(&sess.rule_status, reports);
        sess.rule_status.record(reports);
        // #2848: the UE did not get what it asked for.
        let inactive = reports.iter().filter(|r| r.rule_status == "INACTIVE");
        let inactive = inactive
            .flat_map(|r| r.pcc_rule_ids.clone())
            .collect::<Vec<_>>();
        let of_ue = sess.ue_rules.forget(&inactive);
        sess.rule_status.forget(&of_ue);
        failed
    });
    drop(ctx);
    // #2845: the AFs they were made for learn of it.
    crate::af_events::allocation_failed(id, &failed.unwrap_or_default());
}

/// #2315: take the PCC rules the SMF failed, and that are unchanged since, out of
/// the `smPolicyDecision` of `body` about to be sent for `sess`, put back those that
/// have changed, and record what is sent ([`crate::rule_status::RuleStatus::hold`]).
pub(crate) fn hold_reported_rules(
    sess: &mut crate::context::PcfSess,
    body: &mut serde_json::Value,
) {
    let Some(decision) = body.get_mut("smPolicyDecision") else {
        return;
    };
    let (held, put_back) = sess.rule_status.hold(decision);
    if !held.is_empty() {
        log::info!(
            "[sm_policy_id={}] PCC rule(s) {held:?} not sent again: the SMF reported them \
             not enforced and they are unchanged (TS 29.512 §4.2.4.15)",
            sess.sm_policy_id
        );
    }
    if !put_back.is_empty() {
        log::info!(
            "[sm_policy_id={}] PCC rule(s) {put_back:?}, which the SMF reported not \
             enforced, sent again: what it enforces them by has changed (TS 29.512 \
             §4.2.4.15)",
            sess.sm_policy_id
        );
    }
}

/// #2315: the `ruleReports` of the `PartialSuccessReport`s in `answer`, a 200 OK
/// answer to an UpdateNotify (TS 29.512 §4.2.3.2: an array of them, minItems 1).
/// None for any other answer.
pub fn partial_success_rule_reports(answer: &str) -> Vec<RuleReport> {
    let Ok(serde_json::Value::Array(reports)) = serde_json::from_str(answer) else {
        return Vec::new();
    };
    reports
        .iter()
        .filter_map(|r| r.get("ruleReports"))
        .flat_map(parse_rule_reports)
        .collect()
}

/// The `ruleReports` of the `ErrorReport` in `answer`, a 4xx to an UpdateNotify (TS
/// 29.512 §4.2.3.2). A plain ProblemDetails has none.
pub(crate) fn error_report_rule_reports(answer: Option<&str>) -> Vec<RuleReport> {
    answer
        .and_then(|a| serde_json::from_str::<serde_json::Value>(a).ok())
        .and_then(|a| a.get("ruleReports").map(parse_rule_reports))
        .unwrap_or_default()
}

/// Record the rule reports in the 2xx `answer` to an UpdateNotify of `sm_policy_id`:
/// a 200 OK with PartialSuccessReports (TS 29.512 §4.2.3.2) carries the rules the SMF
/// does not enforce (#2315 review R2).
pub(crate) fn record_notify_answer(sm_policy_id: &str, answer: Option<&str>, what: &str) {
    let reports = answer.map(partial_success_rule_reports).unwrap_or_default();
    record_rule_reports(sm_policy_id, &reports, what);
}

/// How long the receiver of a notification has to answer.
const NOTIFY_ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// [`send_notification_post`], with the answer's body, waiting `timeout` for it. When nobody
/// is at the address, it goes to where `consumer` is now (#4016).
pub(crate) async fn send_notification_post_answer(
    callback: nextgcore_sbi::callback::Callback,
    notification_uri: &str,
    consumer: Option<&Consumer>,
    suffix: &str,
    body: &serde_json::Value,
    timeout: std::time::Duration,
) -> Result<(u16, Option<String>), String> {
    use nextgcore_sbi::client::SbiClient;
    use std::time::Duration;

    let to = CallbackUri::new(&format!("{notification_uri}{suffix}")).map_err(|why| {
        let shown = nextgcore_sbi::log_redact::redact_callback_uri(notification_uri);
        format!("no notification to {shown}: {why}")
    })?;
    let client = |to: &CallbackUri| {
        SbiClient::new(
            to.client_config()
                .with_connect_timeout(Duration::from_secs(2))
                .with_request_timeout(timeout),
        )
    };
    let resp = notify_consumer(&to, consumer, callback, body, client)
        .await
        .map_err(|e| {
            // #2575: `path` is the consumer's callback path, token included
            // (smfd's `sm-policy-notify/{token}`, amfd's `am-policy-notify/
            // {token}`), and the caller logs this Err. So the URI is named
            // redacted and the client's error by its kind: an invalid-URI
            // error quotes the whole URI.
            format!(
                "notification POST to {}{suffix} failed: {}",
                nextgcore_sbi::log_redact::redact_callback_uri(notification_uri),
                nextgcore_sbi::log_redact::SendFailure::of(&e)
            )
        })?;
    Ok((resp.status, resp.http.content))
}

/// How many times one notification endpoint is attempted before the delivery
/// moves on to an alternate (TS 29.500 §6.10 requires retransmission; it does not
/// fix a count, and an unbounded retry would pin a task on a dead consumer).
pub(crate) const NOTIFY_ATTEMPTS_PER_ENDPOINT: u32 = 3;

/// Backoff before attempt N (0-indexed): 0ms, 100ms, 400ms. Short because a
/// policy notification is only useful while the association still exists.
pub(crate) fn notify_backoff(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_millis(match attempt {
        0 => 0,
        1 => 100,
        _ => 400,
    })
}

/// Deliver a notification to `uri`, retrying, then to each alternate endpoint in
/// turn. Returns true once some endpoint accepts it.
///
/// A 4xx is NOT retried: the consumer understood the request and rejected it, so
/// resending the same bytes cannot help — only transport failures and 5xx are
/// worth another attempt (TS 29.500 §6.10).
pub(crate) async fn deliver_notification(
    callback: nextgcore_sbi::callback::Callback,
    notification_uri: &str,
    alternates: &[String],
    suffix: &str,
    body: &serde_json::Value,
    what: &str,
) -> bool {
    let known = crate::policy_create::PolicyCreate::default();
    let to = NotifyTarget {
        callback_uri: notification_uri,
        alternates,
        consumer: None,
    };
    deliver_after_create(callback, to, suffix, body, what, &known).await
}

/// Where the notifications of an association go.
struct NotifyTarget<'a> {
    callback_uri: &'a str,
    /// Tried in turn after `callback_uri`.
    alternates: &'a [String],
    /// The NF that `callback_uri` leads to.
    consumer: Option<&'a Consumer>,
}

/// [`deliver_notification`] of an association that `create` made: a 404 is tried again while
/// the answer to the create can be on its way (#3921).
async fn deliver_after_create(
    callback: nextgcore_sbi::callback::Callback,
    to: NotifyTarget<'_>,
    suffix: &str,
    body: &serde_json::Value,
    what: &str,
    create: &crate::policy_create::PolicyCreate,
) -> bool {
    let mut early_wait = crate::policy_create::FIRST_EARLY_WAIT;
    let alternates = to.alternates.iter().map(|uri| (uri.as_str(), None));
    for (endpoint_idx, (notify_uri, consumer)) in std::iter::once((to.callback_uri, to.consumer))
        .chain(alternates)
        .enumerate()
    {
        for attempt in 0..NOTIFY_ATTEMPTS_PER_ENDPOINT {
            let backoff = notify_backoff(attempt);
            if !backoff.is_zero() {
                tokio::time::sleep(backoff).await;
            }
            let send = || {
                send_notification_post_answer(
                    callback,
                    notify_uri,
                    consumer,
                    suffix,
                    body,
                    NOTIFY_ANSWER_TIMEOUT,
                )
            };
            let mut answer = send().await;
            while matches!(answer, Ok((404, _))) && create.answer_on_its_way() {
                log::info!(
                    "{what} notification: the association is not known yet (404); sent again"
                );
                tokio::time::sleep(early_wait).await;
                early_wait *= 2;
                answer = send().await;
            }
            match answer {
                Ok((status, _)) if (200..300).contains(&status) => {
                    log::info!(
                        "{what} notification delivered ({status}) to {notify_uri}{suffix} \
                         (notify_uri {endpoint_idx}, attempt {attempt})", notify_uri = nextgcore_sbi::log_redact::redact_last_segment(notify_uri)
                    );
                    create.settle();
                    return true;
                }
                Ok((status, _)) if (400..500).contains(&status) => {
                    log::warn!(
                        "{what} notification rejected ({status}) by {notify_uri}{suffix}; not retrying", notify_uri = nextgcore_sbi::log_redact::redact_last_segment(notify_uri)
                    );
                    break;
                }
                Ok((status, _)) => log::warn!(
                    "{what} notification got {status} from {notify_uri}{suffix} (attempt {attempt})", notify_uri = nextgcore_sbi::log_redact::redact_last_segment(notify_uri)
                ),
                Err(e) => {
                    log::warn!(
                        "{what} notification to {notify_uri}{suffix} failed: {e} (attempt {attempt})", notify_uri = nextgcore_sbi::log_redact::redact_last_segment(notify_uri)
                    )
                }
            }
        }
    }
    log::warn!("{what} notification undelivered after every notify_uri and retry");
    false
}

/// Spawn an async notification POST that is tried again (fire-and-forget for sync call sites).
fn spawn_notification(
    callback: nextgcore_sbi::callback::Callback,
    uri: String,
    consumer: Option<Consumer>,
    suffix: &'static str,
    body: serde_json::Value,
    what: &'static str,
) -> bool {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        log::warn!("{what} notification skipped: no async runtime");
        return false;
    };
    runtime.spawn(async move {
        let to = NotifyTarget {
            callback_uri: &uri,
            alternates: &[],
            consumer: consumer.as_ref(),
        };
        let known = crate::policy_create::PolicyCreate::default();
        deliver_after_create(callback, to, suffix, &body, what, &known).await;
    });
    true
}

/// Await a notification delivery instead of spawning it, so a caller that needs
/// to know the outcome (or a test that needs determinism) can have it.
pub async fn send_notification_reliably(
    callback: nextgcore_sbi::callback::Callback,
    uri: &str,
    alternates: &[String],
    suffix: &str,
    body: &serde_json::Value,
    what: &str,
) -> bool {
    deliver_notification(callback, uri, alternates, suffix, body, what).await
}

/// Send a PCF-initiated Npcf_AMPolicyControl_UpdateNotify to the AMF (TS 29.507
/// §4.2.4.2: `POST {notificationUri}/update` with a PolicyUpdate), carrying
/// `changes`: only the members the PCF's re-evaluation changed (§4.2.3.3.1 bullet
/// 6), plus `resourceUri` (#1261). The triggers are among them when they changed,
/// and only then (§4.2.3.3.2).
///
/// Only a PCF decision calls this. The AMF's own Update is answered in its 200
/// (§4.2.3), which is why #1257 removed the call that was there.
pub fn pcf_sbi_send_am_policy_control_notify(
    pcf_ue_am_id: u64,
    changes: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    // Copy out what we need, then drop the guards (lock-order rule).
    let ue_am = crate::context::pcf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.ue_am_find_by_id(pcf_ue_am_id));
    let Some((ue_am, uri)) = ue_am.and_then(|ue| Some((ue.clone(), ue.notification_uri?))) else {
        log::warn!("[ue_am_id={pcf_ue_am_id}] AM policy notify: no notification URI stored");
        return false;
    };
    let changes = serde_json::Value::Object(changes.clone());
    let body = build_am_policy_update(&ue_am.association_id, &[], Some(&changes));
    // Reliable: retried, then to the consumer's alternate endpoints (TS 29.500
    // §6.10).
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        log::warn!("AM policy notification skipped: no async runtime");
        return false;
    };
    runtime.spawn(async move {
        let _turn = ue_am.notify_order.lock().await;
        let callback = nextgcore_sbi::callback::Callback::NPCF_AM_POLICY_UPDATE;
        let consumer = Consumer::verified(ue_am.owner.as_deref());
        let to = NotifyTarget {
            callback_uri: &uri,
            alternates: &ue_am.alt_notif_uris,
            consumer: consumer.as_ref(),
        };
        deliver_after_create(callback, to, "/update", &body, "AM policy", &ue_am.create).await;
    });
    true
}

/// Build a TS 29.507 `PolicyUpdate` for an AM policy association.
///
/// `resourceUri` names the association the update applies to, which is what lets
/// a consumer that holds several correlate the notification. `triggers` is
/// `nullable` with `minItems: 1` in the schema, so an EMPTY list is omitted
/// rather than sent as `[]` — an empty array is not a valid value there, and
/// sending one is how the old notify body claimed "no triggers" while meaning
/// "we never populated this". The provisioned policy members are merged in as
/// they are, so an absent one stays absent instead of becoming null.
pub fn build_am_policy_update(
    association_id: &str,
    triggers: &[String],
    am_policy: Option<&serde_json::Value>,
) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    body.insert(
        "resourceUri".to_string(),
        serde_json::json!(pcf_resource_uri(&format!(
            "/npcf-am-policy-control/v1/policies/{association_id}"
        ))),
    );
    if !triggers.is_empty() {
        body.insert("triggers".to_string(), serde_json::json!(triggers));
    }
    if let Some(policy) = am_policy.and_then(|p| p.as_object()) {
        for (k, v) in policy {
            body.insert(k.clone(), v.clone());
        }
    }
    serde_json::Value::Object(body)
}

// --- #92: the Npcf_UEPolicyControl update/terminate notification leg ---------

/// Ask the consumer of a UE-policy association to end it (TS 29.525 §4.2.4.3):
/// `POST {notificationUri}/terminate` with a TerminationNotification, whose
/// `resourceUri` and `cause` (a PolicyAssociationReleaseCause) are mandatory
/// (Table 5.6.2.6-1). The consumer then deletes the association.
///
/// Only for an end the PCF wants. A consumer's own Update or Delete is answered in its
/// response and sends nothing here (#2859).
pub fn pcf_send_ue_policy_terminate_notify(
    pol_asso_id: &str,
    notification_uri: &str,
    consumer: Option<Consumer>,
    cause: &str,
) -> bool {
    if notification_uri.is_empty() {
        log::warn!("[{pol_asso_id}] UE policy terminate notify: no notification URI stored");
        return false;
    }
    let body = serde_json::json!({
        "resourceUri": pcf_resource_uri(&format!(
            "/npcf-ue-policy-control/v1/policies/{pol_asso_id}"
        )),
        "cause": cause,
    });
    spawn_notification(
        nextgcore_sbi::callback::Callback::NPCF_UE_POLICY,
        notification_uri.to_string(),
        consumer,
        "/terminate",
        body,
        "UE policy terminate",
    )
}

pub fn pcf_sbi_send_smpolicycontrol_create_response(sess_id: u64, stream_id: u64) -> bool {
    log::debug!(
        "[sess_id={sess_id}, stream_id={stream_id}] Sending SM policy control create response"
    );
    // Response building and sending is handled by the HTTP handler in main.rs
    true
}

/// The SUPI of the UE a PDU session's SM policy belongs to.
///
/// `PcfSess` carries no SUPI of its own: it is on the parent `PcfUeSm`, reached
/// through `pcf_ue_sm_id` (the #310 resolution). `None` for a session whose UE-SM
/// is gone, or that resolves an empty SUPI -- neither names a subscriber, and the
/// DB read for one (`nextgcore_dbi_session_data("")`) fails `InvalidSupi` and falls
/// back to a decision belonging to nobody (#1383).
pub(crate) fn session_supi(sess: &crate::context::PcfSess) -> Option<String> {
    crate::context::pcf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.ue_sm_find_by_id(sess.pcf_ue_sm_id))
        .map(|ue| ue.supi)
        .filter(|supi| !supi.is_empty())
}

/// The session data a re-evaluation of a LIVE session (UpdateNotify, GET) builds its
/// decision from (#1383).
///
/// A fresh DB read when it succeeds. When it fails (DB down, subscriber or DNN no
/// longer provisioned), the session data the decision the SMF holds was built from
/// (`PcfSess.authorised_session_data`). Never the local default: TS 29.512 §4.2.6.1
/// makes a notify a change to the last decision, and the default is a reset of it.
/// `None` when the read fails and nothing was stored, so the caller sends nothing.
pub(crate) fn session_data_for_reevaluation(
    sess: &crate::context::PcfSess,
    supi: &str,
    what: &str,
) -> Option<crate::nudr_handler::SessionData> {
    let dnn = sess.dnn.as_deref().unwrap_or("internet");
    match crate::nudr_handler::pcf_read_session_data(supi, &sess.s_nssai, dnn) {
        Ok(sd) => Some(sd),
        Err(e) => {
            let stored = sess.authorised_session_data.clone();
            log::warn!(
                "[{ue}] {what} for sm_policy_id={}: session data unreadable ({e}); \
                 {}",
                sess.sm_policy_id,
                if stored.is_some() {
                    "using the session data the current decision was built from"
                } else {
                    "nothing stored to fall back to"
                },
                ue = log_ue(supi)
            );
            stored
        }
    }
}

/// Build the `SmPolicyNotification` (TS 29.512 §5.6.2.5) a §4.2.3.2 UpdateNotify
/// carries for a session, its `smPolicyDecision` re-derived from the subscriber's
/// session data ([`session_data_for_reevaluation`]), with the session data it was
/// built from.
///
/// #2384 review m8: and the session's AF rules re-derived against the decision's
/// authorized default ARP ([`crate::npcf_handler::af_rules_with_default_arp`]): those
/// whose ARP it changes go in `qosDecs`. The ARP is returned too: the caller
/// re-derives the rules the session holds when it stores the session data (not
/// the copy read here, which an AF may have changed since), so a later AF
/// notification sends them as the SMF holds them.
///
/// `None` when there is no decision to send: the session's SUPI cannot be resolved,
/// or its session data can neither be read nor was stored. Before #1383 this read
/// the session data for an EMPTY SUPI, which fails `InvalidSupi`, and the read's
/// default (5QI 9, 100 Mbps) went out, which the SMF installed over the live
/// session's Session-AMBR and 5QI. Sending nothing leaves the SMF enforcing what it
/// has, which is the only answer that is not wrong.
pub(crate) fn build_sm_policy_notification(
    sess: &crate::context::PcfSess,
) -> Option<(
    serde_json::Value,
    crate::nudr_handler::SessionData,
    crate::npcf_handler::QosArp,
)> {
    let Some(supi) = session_supi(sess) else {
        log::warn!(
            "[sm_policy_id={}] SM policy update notify: the session's UE-SM (id={}) is \
             gone, so its SUPI cannot be resolved -- no notify is sent and the SMF keeps \
             the policy it has",
            sess.sm_policy_id,
            sess.pcf_ue_sm_id
        );
        return None;
    };
    let Some(sd) = session_data_for_reevaluation(sess, &supi, "SM policy update notify") else {
        log::warn!(
            "[{ue}] SM policy update notify for sm_policy_id={}: no session data, so \
             no notify is sent and the SMF keeps the policy it has",
            sess.sm_policy_id,
            ue = log_ue(&supi)
        );
        return None;
    };
    // #1402: the decision's Session-AMBR is capped by the session's subscribed one
    // per `pcf.policy.session_ambr_cap`, exactly as the create's and SE_AMBR_CH's
    // are; nextgsim#465: then by any active demo cap. The returned session data
    // stays the subscription-derived one, so a later fallback re-evaluation
    // re-applies whatever caps are then in force.
    let effective = decision_session_data(sess, &sd);
    let parts = crate::sm_policy_build::build_sm_policy_decision(&sess.sm_policy_id, &effective);
    let mut chg_decs = parts.chg_decs;
    // #299: overlay the UDR's SmPolicyDnnData charging flags, exactly as the
    // create path does. Without this a re-authorisation rebuilt `chgDecs` from
    // the local default and silently reverted a subscriber whose policy data
    // says otherwise -- so the notify LOOKED like a decision and undid one.
    apply_policy_dnn_charging(&mut chg_decs, sess.policy_dnn_data.as_ref());
    // #2384 review m8: the AF rules' QosData follow the default ARP they bind by.
    let arp = crate::npcf_handler::qos_arp_of(&effective);
    let (_, af_qos_decs) = crate::npcf_handler::af_rules_with_default_arp(&sess.af_pcc_rules, arp);
    let mut qos_decs = parts.qos_decs;
    if let Some(map) = qos_decs.as_object_mut() {
        map.extend(af_qos_decs);
    }
    let mut body = serde_json::json!({
        "resourceUri": pcf_resource_uri(&format!("/npcf-smpolicycontrol/v1/sm-policies/{}", sess.sm_policy_id)),
        "smPolicyDecision": {
            "sessRules": parts.sess_rules,
            "pccRules": parts.pcc_rules,
            "qosDecs": qos_decs,
            "chgDecs": chg_decs,
            "traffContDecs": parts.traff_cont_decs,
        },
    });
    let decision = &mut body["smPolicyDecision"];
    let notify = crate::usage_mon::Statement::Notify;
    sess.usage.state_in(decision, sess, notify);
    Some((body, sd, arp))
}

/// The session data the decision for `sess` is built from (#1402): `sd` with its
/// Session-AMBR capped by the session's subscribed Session-AMBR per
/// `pcf.policy.session_ambr_cap` ([`crate::session_ambr_cap::apply`]), then bounded by
/// the VPLMN's QoS constraints ([`crate::vplmn_qos::apply`], #1541), then lowered
/// to any active override cap ([`effective_session_data`]). The create, the
/// UpdateNotify and the GET build from it, so they answer the same Session-AMBR;
/// the `SE_AMBR_CH` arm applies the same two steps around the bound it was just
/// told.
pub(crate) fn decision_session_data(
    sess: &crate::context::PcfSess,
    sd: &crate::nudr_handler::SessionData,
) -> crate::nudr_handler::SessionData {
    effective_session_data(&sess.sm_policy_id, &without_override(sess, sd))
}

/// [`decision_session_data`] before any override cap.
fn without_override(
    sess: &crate::context::PcfSess,
    sd: &crate::nudr_handler::SessionData,
) -> crate::nudr_handler::SessionData {
    let capped = crate::session_ambr_cap::apply(sd, sess.subscribed_sess_ambr.as_ref());
    // #1541: the VPLMN's constraints (home-routed roaming), whatever the
    // operator cap above says (TS 29.512 §4.2.2.5, TS 23.503 §6.1.3.6).
    crate::vplmn_qos::apply(&capped, sess.vplmn_qos.as_ref())
}

/// The Session-AMBR (uplink, downlink, bps) a decision for `sess` would carry
/// without any override cap, and with the caps now in force (nextgsim#798). `None`
/// when there is no session data to decide from.
#[cfg(feature = "demo-d442f-geofence-policy")]
pub(crate) fn session_ambr_with_and_without_cap(
    sess: &crate::context::PcfSess,
) -> Option<((u64, u64), (u64, u64))> {
    let supi = session_supi(sess)?;
    let sd = session_data_for_reevaluation(sess, &supi, "geofence policy")?;
    let without = without_override(sess, &sd);
    let with = effective_session_data(&sess.sm_policy_id, &without);
    Some((
        (without.ambr_uplink, without.ambr_downlink),
        (with.ambr_uplink, with.ambr_downlink),
    ))
}

/// The session data a decision for `sm_policy_id` is built from: `sd` with its
/// Session-AMBR lowered to any active override cap (nextgsim#465,
/// [`crate::ambr_override`]).
#[cfg(feature = "ambr-override")]
pub(crate) fn effective_session_data(
    sm_policy_id: &str,
    sd: &crate::nudr_handler::SessionData,
) -> crate::nudr_handler::SessionData {
    crate::ambr_override::apply(sm_policy_id, sd)
}

/// The session data a decision for `sm_policy_id` is built from: without the
/// nextgsim#465 demo feature there is no override layer, so `sd` unchanged.
#[cfg(not(feature = "ambr-override"))]
#[inline]
pub(crate) fn effective_session_data(
    _sm_policy_id: &str,
    sd: &crate::nudr_handler::SessionData,
) -> crate::nudr_handler::SessionData {
    sd.clone()
}

/// Map a `SmPolicyDnnData`'s `online`/`offline` flags (TS 29.519 §5.6.2.x) onto every
/// ChargingData decision (TS 29.512 §5.6.2.11).
///
/// The two members are the ONLY ones this PCF derives from that resource — the create
/// path says so at its call site, because `SmPolicyDnnData` carries no session-AMBR, no
/// 5QI and no ARP. Shared by the create path and the update-notify builder so the two
/// cannot drift: they drifting is the #299 defect.
pub(crate) fn apply_policy_dnn_charging(
    chg_decs: &mut serde_json::Value,
    dnn_data: Option<&serde_json::Value>,
) -> bool {
    let Some(map) = chg_decs.as_object_mut() else {
        return false;
    };
    let mut any = false;
    for chg in map.values_mut() {
        any |= charge_as_the_dnn(chg, dnn_data);
    }
    any
}

/// The same for one `ChargingData`.
pub(crate) fn charge_as_the_dnn(
    chg: &mut serde_json::Value,
    dnn_data: Option<&serde_json::Value>,
) -> bool {
    let mut any = false;
    for flag in ["online", "offline"] {
        if let Some(charged) = dnn_data.and_then(|d| d[flag].as_bool()) {
            chg[flag] = charged.into();
            any = true;
        }
    }
    any
}

/// The decision in force for `sess` (#2849): what its creation and the notifies since then gave
/// the SMF, less the rules that the SMF reported as not enforced. `sd` is the session data that
/// it is built from.
pub(crate) fn decision_in_force(
    sess: &crate::context::PcfSess,
    sd: &crate::nudr_handler::SessionData,
) -> serde_json::Value {
    let effective = decision_session_data(sess, sd);
    let parts = crate::sm_policy_build::build_sm_policy_decision(&sess.sm_policy_id, &effective);
    let mut chg_decs = parts.chg_decs;
    apply_policy_dnn_charging(&mut chg_decs, sess.policy_dnn_data.as_ref());
    let mut policy = serde_json::json!({
        "sessRules": parts.sess_rules,
        "pccRules": parts.pcc_rules,
        "qosDecs": parts.qos_decs,
        "chgDecs": chg_decs,
        "traffContDecs": parts.traff_cont_decs,
    });
    sess.usage
        .state_in(&mut policy, sess, crate::usage_mon::Statement::Whole);
    let mut of_the_afs = crate::npcf_handler::build_af_sm_policy_notification(sess);
    if let Some(policy) = policy.as_object_mut() {
        crate::usage_mon::merge(of_the_afs["smPolicyDecision"].take(), policy);
    }
    sess.ue_rules.state_in(&mut policy);
    // What a notify withdraws by name is not there.
    without_nulls(&mut policy);
    sess.rule_status.leave_out_failed(&mut policy);
    let triggers = crate::npcf_handler::with_af_triggers(parts.triggers, sess);
    policy["policyCtrlReqTriggers"] = triggers.into();
    policy
}

fn without_nulls(value: &mut serde_json::Value) {
    if let Some(members) = value.as_object_mut() {
        members.retain(|_, v| !v.is_null());
        members.values_mut().for_each(without_nulls);
    }
}

/// Send SM policy control update notify to the SMF over HTTP
/// (TS 29.512 §4.2.3.2: POST {notificationUri}/update with
/// SmPolicyNotification).
///
/// Delivered in its turn, built when it is sent ([`crate::sm_notify`], #2854).
pub fn pcf_sbi_send_smpolicycontrol_update_notify(sess_id: u64) -> bool {
    sm_notify::spawn(sess_id, SmNotify::Decision, "SM policy update")
}

/// The `SmPolicyNotification` for a P-CSCF restoration (#1398, TS 29.512
/// §4.2.3.18): `smPolicyDecision.pcscfRestIndication` set to true and nothing else.
/// A notify's decision is a delta over the one the SMF holds (§4.2.6.1), and the
/// restoration changes no policy, so no rule is re-sent with it.
pub(crate) fn build_pcscf_restoration_notification(
    sess: &crate::context::PcfSess,
) -> serde_json::Value {
    serde_json::json!({
        "resourceUri": pcf_resource_uri(&format!("/npcf-smpolicycontrol/v1/sm-policies/{}", sess.sm_policy_id)),
        "smPolicyDecision": { "pcscfRestIndication": true },
    })
}

/// Ask the SMF to restore the P-CSCF for a session: POST `{notificationUri}/update`
/// with `build_pcscf_restoration_notification` (#1398, TS 29.512 §4.2.3.18).
pub fn pcf_sbi_send_pcscf_restoration_notify(sess_id: u64) -> bool {
    sm_notify::spawn(sess_id, SmNotify::PcscfRestoration, "P-CSCF restoration")
}

/// Send an SM policy control update notify to the SMF carrying the AF-derived
/// PCC rules stored on the session (TS 29.514 PolicyAuthorization → TS 29.512
/// §4.2.3.2). Unlike `pcf_sbi_send_smpolicycontrol_update_notify` (which
/// re-derives the subscription decision), this pushes the
/// media-component-installed PccRule/QosData decisions.
///
/// It also removes at the SMF what app sessions no longer have (TS 29.514 §4.2.4.2;
/// TS 29.512 §4.2.6.1, a `null` entry): what is on [`PcfSess::sm_removals`]
/// (#2854), in the same decision as the rules that replace it.
///
/// [`PcfSess::sm_removals`]: crate::context::PcfSess::sm_removals
pub fn pcf_sbi_send_af_smpolicycontrol_update_notify(sess_id: u64) -> bool {
    sm_notify::spawn(sess_id, SmNotify::AfRules, "AF SM policy update")
}

/// Tell the SMF that SM policy associations this boot could not restore are
/// terminated (issue #193, TS 29.512 §4.2.4).
///
/// # Why at boot, and why this message
///
/// A `sessions` record that failed typed deserialisation leaves the SMF holding
/// an `Npcf_SMPolicyControl` association the PCF has no record of. Every later
/// update or delete on it gets 404, with nothing saying why, and the SMF has no
/// way to distinguish that from a request it got wrong. TS 29.512 §4.2.4 defines
/// exactly the signal for this -- `POST {notificationUri}/terminate` carrying a
/// `TerminationNotification` -- so the association can be closed rather than left
/// to rot.
///
/// This needs no evidence from any peer: the PCF knows at restore time that it
/// cannot serve the association. That is what makes it a boot-time signal, unlike
/// the SMF's session-level restoration, which has to wait for the UPF to say which
/// incarnation answered.
///
/// Drains the pending list, so a second call is a no-op: re-notifying on a later
/// boot would terminate an association the SMF released long ago.
///
/// Returns `(notified, unnotifiable)`.
/// How [`restore_demo_cap`] retries an undelivered restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreRetry {
    /// Rounds of delivery, each one a full [`send_notification_post`].
    pub rounds: u32,
    /// The wait before the second round; doubled each round up to `max`.
    pub first: std::time::Duration,
    pub max: std::time::Duration,
}

impl RestoreRetry {
    /// Production: 40 rounds, 2 s doubling to 60 s (about 35 minutes), then the
    /// record is left for the next start-up.
    pub const DEFAULT: RestoreRetry = RestoreRetry {
        rounds: 40,
        first: std::time::Duration::from_secs(2),
        max: std::time::Duration::from_secs(60),
    };
}

/// What [`restore_demo_cap`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// The SMF answered 2xx: it holds the subscribed value; the record is cleared.
    Delivered,
    /// The SMF answered 404 (it has no such association any more), or the PCF
    /// session is gone: there is no cap left to undo; the record is cleared.
    Gone,
    /// A demo capped the session again meanwhile; the controller owns it now.
    Superseded,
    /// Undelivered after every round: the record is KEPT, so the next start-up
    /// tries again.
    Failed,
}

/// The SMF's answer to [`post_current_decision`].
pub(crate) enum PostedDecision {
    /// 2xx: it holds the decision, built from `sd` with the default ARP `arp`, whose
    /// Session-AMBR is `ambr` (uplink, downlink, bps).
    Delivered {
        sd: crate::nudr_handler::SessionData,
        arp: crate::npcf_handler::QosArp,
        #[cfg_attr(not(feature = "demo-d442f-geofence-policy"), allow(dead_code))]
        ambr: (u64, u64),
    },
    /// 404: it has no such association (any more).
    Gone,
}

/// Send the SMF the decision now in force for `sess`, once, and wait for its
/// answer. `Err` says why it is not confirmed; the caller retries. `what` names the
/// caller in the log.
pub(crate) async fn post_current_decision(
    sess: &crate::context::PcfSess,
    what: &str,
) -> Result<PostedDecision, String> {
    // #2854: in its turn, and of the session as it is then.
    let _turn = sess.sm_notify_order.lock().await;
    let find = || pcf_self().read().ok()?.sess_find_by_id(sess.id);
    let Some(sess) = find() else {
        return Ok(PostedDecision::Gone);
    };
    let Some(uri) = sess.notification_uri.as_deref() else {
        return Err("no notification URI".to_string());
    };
    let Some((body, sd, arp)) = build_sm_policy_notification(&sess) else {
        return Err("no decision could be built".to_string());
    };
    let ambr = sent_session_ambr(&body);
    let change = |f: &mut dyn FnMut(&mut crate::context::PcfSess)| {
        if let Ok(ctx) = pcf_self().read() {
            ctx.sess_modify(sess.id, |stored| f(stored));
        }
    };
    let mut prepared = None;
    change(&mut |stored| prepared = Some(sm_notify::finish(stored, body.clone())));
    let Some(prepared) = prepared else {
        return Ok(PostedDecision::Gone);
    };
    let answer = send_notification_post_answer(
        nextgcore_sbi::callback::Callback::NPCF_SM_POLICY_UPDATE,
        uri,
        sess.consumer().as_ref(),
        "/update",
        &prepared.body,
        sm_notify::ANSWER_TIMEOUT,
    )
    .await;
    if let Ok((200..=299, answer)) = &answer {
        sess.create.settle();
        change(&mut |stored| sm_notify::confirm(stored, &prepared));
        record_notify_answer(&sess.sm_policy_id, answer.as_deref(), what);
        return Ok(PostedDecision::Delivered { sd, arp, ambr });
    }
    // #3921: right after the create, a 404 is one more try of the caller.
    let unknown = matches!(answer, Ok((404, _))) && !sess.create.answer_on_its_way();
    let mut prepared = Some(prepared);
    change(&mut |stored| {
        if let Some(prepared) = prepared.take() {
            if unknown {
                sm_notify::forget_removals(stored);
            }
            sm_notify::not_taken(stored, prepared);
        }
    });
    match answer? {
        (404, _) if unknown => Ok(PostedDecision::Gone),
        (s, _) => Err(format!("the SMF answered {s}")),
    }
}

/// The Session-AMBR (uplink, downlink, bps) of the session rule in an
/// `SmPolicyNotification`; 0 for a direction it does not state.
fn sent_session_ambr(body: &serde_json::Value) -> (u64, u64) {
    let rate = |direction: &str| {
        body["smPolicyDecision"]["sessRules"]
            .as_object()
            .and_then(|rules| rules.values().next())
            .and_then(|rule| rule["authSessAmbr"][direction].as_str())
            .and_then(crate::sm_policy_build::parse_bitrate)
            .unwrap_or(0)
    };
    (rate("uplink"), rate("downlink"))
}

/// nextgsim#465: tell the SMF the subscribed Session-AMBR again for a restored
/// session that a demo had capped ([`crate::context::PcfSess::demo_ambr_cap`]),
/// and clear the record **only once the SMF confirmed it** (2xx, or a 404 for an
/// association it no longer has). Until then the record stays, in memory and in
/// the durable state, so neither a failed send nor a crash in between loses the
/// only trace of a cap the SMF and the UPF QER still enforce.
pub async fn restore_demo_cap(sess_id: u64, retry: RestoreRetry) -> RestoreOutcome {
    let mut wait = retry.first;
    for round in 0..retry.rounds.max(1) {
        if round > 0 {
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(retry.max);
        }
        let Some(sess) = crate::context::pcf_self()
            .read()
            .ok()
            .and_then(|ctx| ctx.sess_find_by_id(sess_id))
        else {
            return RestoreOutcome::Gone;
        };
        let Some(recorded) = sess.demo_ambr_cap.clone() else {
            return RestoreOutcome::Gone;
        };
        #[cfg(feature = "ambr-override")]
        if crate::ambr_override::get(&sess.sm_policy_id).is_some() {
            return RestoreOutcome::Superseded;
        }
        if sess.notification_uri.is_none() {
            log::warn!(
                "[sm_policy_id={}] demo cap restore: no notification URI; keeping the record",
                sess.sm_policy_id
            );
            return RestoreOutcome::Failed;
        }
        let (outcome, delivered) = match post_current_decision(&sess, "demo cap restore").await {
            Ok(PostedDecision::Delivered { sd, arp, .. }) => {
                (RestoreOutcome::Delivered, Some((sd, arp)))
            }
            Ok(PostedDecision::Gone) => (RestoreOutcome::Gone, None),
            Err(e) => {
                log::warn!(
                    "[sm_policy_id={}] demo cap restore: {e} (round {round})",
                    sess.sm_policy_id
                );
                continue;
            }
        };
        // #1453: a demo capped the session again while this restore was in flight.
        // Its notify may have reached the SMF BEFORE this one, which the SMF then
        // applied last, leaving it at the subscribed rate while pcfd holds a cap.
        // The decision in force (the cap) is sent again, after this one, so the
        // SMF ends where pcfd is. The new record is the new throttle's, and stays.
        #[cfg(feature = "ambr-override")]
        if outcome == RestoreOutcome::Delivered
            && crate::ambr_override::get(&sess.sm_policy_id).is_some()
        {
            log::warn!(
                "[sm_policy_id={}] demo cap restore delivered while the session was capped \
                 again; re-sending the capped decision so the SMF ends at it (nextgsim#465)",
                sess.sm_policy_id
            );
            pcf_sbi_send_smpolicycontrol_update_notify(sess_id);
            return RestoreOutcome::Superseded;
        }
        // Confirmed: clear the record, unless a demo wrote a new one meanwhile. The
        // generation tells a new throttle with the same cap from the one undone
        // (#1453), and the compare-and-clear is one in-place change, so a throttle's
        // write cannot land between the compare and the clear.
        if let Ok(ctx) = crate::context::pcf_self().read() {
            ctx.sess_modify(sess_id, |stored| {
                if stored.demo_ambr_cap.as_ref() == Some(&recorded) {
                    stored.demo_ambr_cap = None;
                }
                if let Some((sd, arp)) = delivered {
                    stored.authorised_session_data = Some(sd);
                    // #2384 review m8: as the UpdateNotify path stores them.
                    stored.af_pcc_rules =
                        crate::npcf_handler::af_rules_with_default_arp(&stored.af_pcc_rules, arp).0;
                }
            });
        }
        log::warn!(
            "[sm_policy_id={}] demo cap {recorded:?} undone: the SMF {} (nextgsim#465)",
            sess.sm_policy_id,
            if outcome == RestoreOutcome::Delivered {
                "holds the subscribed Session-AMBR again"
            } else {
                "no longer has the association"
            }
        );
        return outcome;
    }
    log::error!(
        "[sess_id={sess_id}] demo cap restore undelivered after {} rounds; the record is kept \
         and the next start-up tries again (nextgsim#465)",
        retry.rounds
    );
    RestoreOutcome::Failed
}

/// nextgsim#465: at start-up, start [`restore_demo_cap`] for every restored
/// session a demo had capped.
///
/// The cap itself lived in memory and died with the previous process, and so did
/// the controller that would have restored it; the SMF and the UPF QER still
/// police at it. Restarting is how a demo is switched off (or its mode changed),
/// so without this a throttle would outlive the demo. Every capped session is
/// restored, whatever the new configuration: if its demo is still active and the
/// cell still congested, the controller throttles it again on its own evidence.
///
/// Runs in every build that restores durable state: a default build never
/// writes the field, but it may restore a snapshot a demo build wrote. Returns
/// how many restores were started; each logs its own confirmed outcome.
pub fn pcf_restore_demo_capped_sessions() -> usize {
    let capped: Vec<u64> = match crate::context::pcf_self().read() {
        Ok(ctx) => ctx
            .sess_all()
            .into_iter()
            .filter(|s| s.demo_ambr_cap.is_some())
            // nextgsim#798: not one whose demo has just capped it again.
            .filter(|s| !override_in_force(&s.sm_policy_id))
            .map(|s| s.id)
            .collect(),
        Err(_) => return 0,
    };
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return 0;
    };
    for id in &capped {
        handle.spawn(restore_demo_cap(*id, RestoreRetry::DEFAULT));
    }
    capped.len()
}

/// Whether an override cap is in force on `sm_policy_id`; never in a build without
/// the layer.
fn override_in_force(sm_policy_id: &str) -> bool {
    #[cfg(feature = "ambr-override")]
    return crate::ambr_override::get(sm_policy_id).is_some();
    #[cfg(not(feature = "ambr-override"))]
    {
        let _ = sm_policy_id;
        false
    }
}

pub fn pcf_notify_unrestorable_associations() -> (usize, usize) {
    let pending = match crate::context::pcf_self().read() {
        Ok(ctx) => ctx.take_unrestorable_associations(),
        Err(_) => Vec::new(),
    };
    notify_unrestorable_associations(pending)
}

/// The notification decision for one drained batch, split out of
/// [`pcf_notify_unrestorable_associations`] so it can be driven without the
/// process-global queue (#368).
///
/// The queue lives on `pcf_self()` and `PcfContext::take_unrestorable_associations`
/// drains it with `std::mem::take`, so two tests that each queue an entry and then
/// call the wrapper see *each other's* entry: whoever drains first reports both, and
/// the loser drains nothing. That is what made
/// `boot_terminates_an_unrestorable_association_toward_the_smf` and
/// `boot_counts_an_association_with_no_callback_as_unreachable` fail in the *same*
/// run about 1 workspace run in 8 -- the window between one test's queue and its own
/// drain is short, which is why ten isolation runs never showed it and a loaded
/// runner does.
///
/// Taking the batch as an argument removes the shared mutation rather than locking
/// around it, so the behavioural tests are deterministic and order-independent.
/// `pcf_notify_unrestorable_associations` keeps its own test, because a batch
/// function proves nothing about whether the wrapper drains the global.
fn notify_unrestorable_associations(
    pending: Vec<crate::context::UnrestorableAssociation>,
) -> (usize, usize) {
    if pending.is_empty() {
        return (0, 0);
    }
    let mut notified = 0usize;
    let mut unnotifiable = 0usize;
    for entry in &pending {
        match (
            entry.notification_uri.as_deref(),
            entry.sm_policy_id.as_deref(),
        ) {
            (Some(notification_uri), Some(id)) => {
                log::warn!(
                    "boot restoration: SM policy association {id} cannot be served ({}); \
                     terminating it toward {notification_uri}",
                    entry.reason,
                    notification_uri =
                        nextgcore_sbi::log_redact::redact_last_segment(notification_uri)
                );
                // TS 29.512 TerminationNotification: the resource the consumer
                // holds, plus a cause. UNSPECIFIED because none of the enumerated
                // causes describes "the producer lost its own record" -- inventing a
                // closer-sounding one would misreport what happened.
                let body = serde_json::json!({
                    "resourceUri": pcf_resource_uri(&format!("/npcf-smpolicycontrol/v1/sm-policies/{id}")),
                    "cause": "UNSPECIFIED",
                });
                if spawn_notification(
                    nextgcore_sbi::callback::Callback::NPCF_SM_POLICY_TERMINATION,
                    notification_uri.to_string(),
                    entry.consumer.clone(),
                    "/terminate",
                    body,
                    "SM policy terminate",
                ) {
                    notified += 1;
                } else {
                    unnotifiable += 1;
                }
            }
            _ => {
                log::error!(
                    "boot restoration: an SM policy association cannot be served ({}) and its \
                     record yielded no notificationUri/smPolicyId pair, so the SMF will not learn \
                     of this from us -- it will see a 404 on its next update",
                    entry.reason
                );
                unnotifiable += 1;
            }
        }
    }
    log::warn!(
        "boot restoration: {} unrestorable SM policy association(s); {notified} terminated \
         toward the SMF, {unnotifiable} with no reachable consumer",
        pending.len()
    );
    (notified, unnotifiable)
}

/// Send policy authorization terminate notify to the AF over HTTP
/// (TS 29.514 §4.2.5.3: POST {notifUri}/terminate with TerminationInfo).
///
/// Its only caller was the dead C-port SM policy delete handler, deleted by
/// #655. The live `app::handle_sm_policy_delete` calls it for every app
/// session bound to the deleted SM policy (#767).
pub fn pcf_sbi_send_policyauthorization_terminate_notify(app_id: u64) -> bool {
    let app = crate::context::pcf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.app_find_by_id(app_id));
    match app {
        Some(app) => pcf_sbi_send_policyauthorization_terminate_notify_for(&app),
        None => {
            log::warn!("[app_id={app_id}] AF terminate notify: no such app session");
            false
        }
    }
}

/// [`pcf_sbi_send_policyauthorization_terminate_notify`] for an app session the
/// caller already holds, typically one just removed from the context, so the
/// notification needs no lookup and cannot race the removal (#767 review).
pub fn pcf_sbi_send_policyauthorization_terminate_notify_for(app: &crate::context::PcfApp) -> bool {
    #[cfg(test)]
    record_terminate_for_test(app);
    let Some(uri) = app.notif_uri.clone() else {
        log::warn!(
            "[app_id={}] AF terminate notify: no notification URI stored",
            app.id
        );
        return false;
    };
    let app_session_id = &app.app_session_id;
    let body = serde_json::json!({
        "resUri": pcf_resource_uri(&format!(
            "/npcf-policyauthorization/v1/app-sessions/{app_session_id}"
        )),
        "termCause": "PDU_SESSION_TERMINATION",
    });
    spawn_notification(
        nextgcore_sbi::callback::Callback::NPCF_POLICY_AUTHORIZATION_TERMINATION,
        uri,
        Consumer::verified(app.owner.as_deref()),
        "/terminate",
        body,
        "AF terminate",
    )
}

/// Every AF terminate notification sent in tests, with whether its app session
/// was still in the PCF context at the moment of sending (#878 review). The
/// SM-policy delete must remove first and notify after, so an AF Delete racing
/// the notification never finds a live app; this records the ordering
/// deterministically, with no race to win. Beside the sender it observes.
/// Every BSF binding deregistration started in tests (#980 review), so a test
/// can see that a path deregisters without a BSF to receive it. Beside the
/// sender it observes.
#[cfg(test)]
pub(crate) static BSF_DEREGISTRATIONS_FOR_TEST: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) static TERMINATES_SENT_FOR_TEST: std::sync::Mutex<Vec<(String, bool)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn record_terminate_for_test(app: &crate::context::PcfApp) {
    let still_present = crate::context::pcf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.app_find_by_app_session_id(&app.app_session_id))
        .is_some();
    TERMINATES_SENT_FOR_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((app.app_session_id.clone(), still_present));
}

/// #2221: send an AF `EventsNotification` already built (`body`, TS 29.514
/// §4.2.5) to `uri` + `/notify`, as [`crate::af_events`]
/// sends the ones that carry only events.
///
/// `app` is the app session, or one of those of the same AF, that the report is for.
pub fn pcf_sbi_send_af_events_notification(
    uri: String,
    app: &crate::context::PcfApp,
    body: serde_json::Value,
) -> bool {
    spawn_notification(
        nextgcore_sbi::callback::Callback::NPCF_POLICY_AUTHORIZATION_EVENT,
        uri,
        Consumer::verified(app.owner.as_deref()),
        "/notify",
        body,
        "AF QoS monitoring",
    )
}

// ---------------------------------------------------------------------------
// Real NRF NF-discovery + nudr-dr GET / nbsf-management binding wiring (pcfd-09)
//
// These helpers implement the real discover-and-send mechanism the PCF needs to
// retrieve UDR PolicyData (TS 29.519 nudr-dr) and register/deregister a BSF
// binding (TS 29.521 Nbsf_Management) over the shared nextgcore-sbi client.
//
// FLAGGED (deferred E2E): invoking these from the live SM-policy create/delete
// path against real udrd/bsfd is the deferred, E2E-gated pcfd-04 work. The
// mechanism here is unit-tested against mock NRF/UDR/BSF servers (see tests).
// The live SM/AM policy create path is intentionally unchanged so nothing that
// currently passes can newly fail.
// ---------------------------------------------------------------------------

/// A discovered NF service endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredEndpoint {
    pub host: String,
    pub port: u16,
    pub scheme: String,
}

impl From<DiscoveredEndpoint> for Producer {
    fn from(ep: DiscoveredEndpoint) -> Self {
        Self::At(ep.host, ep.port)
    }
}

/// RFC 3986 percent-encoding for a query-string value.
///
/// Issue #101: was a local copy. It now delegates to nextgcore-sbi's shared
/// encoder, which is byte-identical in behaviour (same unreserved set, space ->
/// `%20`). These call sites build the URI **string** by hand rather than through
/// `SbiRequest::with_param`, so the client's central encoding does not reach them
/// and they must still encode here -- see `with_param`'s contract note.
fn percent_encode(s: &str) -> String {
    nextgcore_sbi::uri_encode::encode_query_value(s)
}

/// Parse ONE NFProfile's endpoint for `service_name`, or `None` when that
/// instance does not expose the service with any dialable address.
///
/// Extracted from [`parse_first_endpoint`]'s inner loop for #92, so the
/// GUAMI-aware AMF selection can evaluate candidates one profile at a time
/// without re-deriving the endpoint rules. Behaviour is byte-identical to the
/// pre-#92 inner loop, including the subtle part: a matching service with no
/// usable address does NOT end the search, it falls through to the instance's
/// next service.
fn parse_instance_endpoint(
    nf: &serde_json::Value,
    service_name: &str,
) -> Option<DiscoveredEndpoint> {
    let services = nf.get("nfServices").and_then(|v| v.as_array())?;
    for svc in services {
        if svc.get("serviceName").and_then(|v| v.as_str()) != Some(service_name) {
            continue;
        }
        let scheme = svc
            .get("scheme")
            .and_then(|v| v.as_str())
            .unwrap_or("http")
            .to_string();
        // #1324: the service's endpoint address (IPv4 or IPv6), else the service's
        // or the NF's (IPv4, IPv6, FQDN), on the endpoint port.
        if let Some(host) = nextgcore_sbi::nf_addressing::service_host(nf, Some(svc)) {
            let port = nextgcore_sbi::nf_addressing::service_port(Some(svc)).unwrap_or(80);
            return Some(DiscoveredEndpoint { host, port, scheme });
        }
    }
    None
}

/// The service endpoint to take from an NRF SearchResult body: a fixed order (#2919),
/// as the PCF finds what it keeps at a BSF or UDR again by discovering anew.
fn parse_first_endpoint(
    json: &serde_json::Value,
    service_name: &str,
) -> Option<DiscoveredEndpoint> {
    nextgcore_sbi::selection::order_profiles(
        json.get("nfInstances")?.as_array()?,
        service_name,
        nextgcore_sbi::selection::Among::Fixed,
    )
    .into_iter()
    .find_map(|nf| parse_instance_endpoint(nf, service_name))
}

/// Which rule picked the AMF endpoint a UE-policy leg is about to dial (#92).
///
/// Returned alongside the endpoint so the CALLER logs it. The distinction is the
/// point of the enum: "the association named an AMF and we found it" and "we used
/// whatever the NRF listed first" produce the same HTTP request, and before #92
/// the only way to tell which had happened was to read the source. A deployment
/// that silently slid from `ByGuami` to `NoGuamiStored` after an upgrade is a real
/// regression, and it must be visible in an operator's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmfSelection {
    /// A candidate's `amfInfo.guamiList` contained the association's GUAMI — this
    /// is the serving AMF (TS 29.525 §4.2.2.2).
    ByGuami,
    /// A candidate's `nfInstanceId` equalled the association's `servingNfId`.
    /// Preferred over the GUAMI match when both are available: an instance id
    /// names one profile exactly.
    ByServingNfId,
    /// The association holds no GUAMI and no `servingNfId` (created before #92, or
    /// by an AMF that sent neither) — first endpoint, i.e. the pre-#92 behaviour.
    NoGuamiStored,
    /// A GUAMI (and/or `servingNfId`) WAS stored, but no discovered candidate
    /// claimed it — first endpoint. This is the case worth alarming on: either the
    /// serving AMF is not registered, or it registered no `amfInfo.guamiList` for
    /// the PCF to match against.
    GuamiUnmatched,
}

impl AmfSelection {
    /// Human-readable reason for the log line at the call site.
    fn reason(&self) -> &'static str {
        match self {
            Self::ByGuami => "GUAMI match against the candidate's amfInfo.guamiList",
            Self::ByServingNfId => "servingNfId match against the candidate's nfInstanceId",
            Self::NoGuamiStored => {
                "no serving-AMF GUAMI/servingNfId stored on the association; using the FIRST \
                 discovered endpoint (pre-#92 behaviour)"
            }
            Self::GuamiUnmatched => {
                "a serving-AMF GUAMI/servingNfId IS stored but no discovered AMF claimed it \
                 (unregistered serving AMF, or one that registers no amfInfo.guamiList); \
                 using the FIRST discovered endpoint"
            }
        }
    }

    /// Whether this selection actually identified the serving AMF, as opposed to
    /// falling back to the first endpoint.
    pub fn is_targeted(&self) -> bool {
        matches!(self, Self::ByGuami | Self::ByServingNfId)
    }
}

/// Whether an NFProfile's `amfInfo.guamiList` claims `guami` (#92, TS 29.510
/// §6.1.6.2.4 `AmfInfo`).
///
/// This is the client-side half of spec Decision 1. The query parameter alone is
/// not enough: this tree's own `nrfd` does not parse `guami`
/// (`nnrf_handler.rs`'s `DiscoveryQuery` has no such member), and an NRF that
/// ignores an unknown query parameter answers with EVERY AMF — so a PCF that
/// trusted the filter would pick the first one again, which is the bug. Reading
/// the profile is something the PCF can actually verify; "the NRF said so" is not.
fn instance_serves_guami(nf: &serde_json::Value, guami: &ue_policy::AmfGuami) -> bool {
    nf.pointer("/amfInfo/guamiList")
        .and_then(|l| l.as_array())
        .is_some_and(|list| {
            list.iter()
                .filter_map(ue_policy::AmfGuami::from_json)
                .any(|candidate| candidate.same_amf(guami))
        })
}

/// Select the AMF endpoint that serves this UE from an NRF SearchResult (#92).
///
/// Pure over the SearchResult so the selection rule is unit-testable without an
/// NRF: `servingNfId` first (an exact instance id), then a GUAMI match against
/// `amfInfo.guamiList`, then the first endpoint with the reason recorded. Returns
/// `None` only when the answer contains no dialable `service_name` endpoint at
/// all, which is the same condition the pre-#92 code reported as "no AMF
/// reachable".
fn select_amf_endpoint(
    json: &serde_json::Value,
    service_name: &str,
    guami: Option<&ue_policy::AmfGuami>,
    serving_nf_id: Option<&str>,
) -> Option<(DiscoveredEndpoint, AmfSelection)> {
    let instances = json.get("nfInstances").and_then(|v| v.as_array())?;

    if let Some(nf_id) = serving_nf_id {
        if let Some(ep) = instances
            .iter()
            .filter(|nf| nf.get("nfInstanceId").and_then(|v| v.as_str()) == Some(nf_id))
            .find_map(|nf| parse_instance_endpoint(nf, service_name))
        {
            return Some((ep, AmfSelection::ByServingNfId));
        }
    }

    if let Some(g) = guami {
        if let Some(ep) = instances
            .iter()
            .filter(|nf| instance_serves_guami(nf, g))
            .find_map(|nf| parse_instance_endpoint(nf, service_name))
        {
            return Some((ep, AmfSelection::ByGuami));
        }
    }

    // Fallback. Which fallback it is matters to the operator, so the two are
    // distinguished rather than collapsed into one "not targeted".
    let why = if guami.is_some() || serving_nf_id.is_some() {
        AmfSelection::GuamiUnmatched
    } else {
        AmfSelection::NoGuamiStored
    };
    instances
        .iter()
        .find_map(|nf| parse_instance_endpoint(nf, service_name))
        .map(|ep| (ep, why))
}

/// Discover the AMF that SERVES this UE (#92, TS 29.525 §4.2.2.2), rather than
/// whichever AMF the NRF happens to list first.
///
/// Deliberately a separate function from [`pcf_discover_endpoint`]: that one is
/// type-and-service discovery and has five other callers (UDR, BSF, NWDAF) for
/// which a GUAMI is meaningless. Widening it would put an always-`None` argument
/// at every one of those call sites.
///
/// Sends the TS 29.510 §6.2.3.2.3.1 `guami` query parameter — URL-encoded JSON —
/// so a conformant NRF filters server-side and the PCF does not download every AMF
/// profile to discard most of them. It then VERIFIES the answer client-side
/// (`select_amf_endpoint`), because this tree's NRF ignores the parameter and
/// TS 29.510 in any case permits an NRF to return instances it could not fully
/// constrain. Both halves, per spec Decision 1.
///
/// The [`AmfSelection`] is returned so the caller can log WHICH rule chose the
/// endpoint; `Ok(None)` when no NRF is configured or the answer has no dialable
/// endpoint.
pub async fn pcf_discover_amf_endpoint(
    service_name: &str,
    guami: Option<&ue_policy::AmfGuami>,
    serving_nf_id: Option<&str>,
) -> Result<Option<(DiscoveredEndpoint, AmfSelection)>, String> {
    let ctx = global_context();
    let Some(nrf_uri) = ctx.get_nrf_uri().await else {
        log::debug!("No NRF URI configured; cannot discover the serving AMF");
        return Ok(None);
    };
    let (nrf_host, nrf_port) = parse_uri_host_port(&nrf_uri)?;
    let client = ctx.get_client(&nrf_host, nrf_port).await;
    let mut path = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=PCF&service-names={service_name}"
    );
    if let Some(nf_id) = serving_nf_id {
        // TS 29.510 §6.2.3.2.3.1 `target-nf-instance-id`, which THIS tree's nrfd does
        // parse — so when amfd starts sending `servingNfId` the filter is server-side
        // for real, not only advisory.
        path.push_str(&format!("&target-nf-instance-id={}", percent_encode(nf_id)));
    }
    if let Some(g) = guami {
        // The `guami` parameter is a JSON-serialized Guami, percent-encoded as a
        // query value (§6.2.3.2.3.1). Sent for conformance with a third-party NRF;
        // this tree's nrfd ignores it, which is why the client-side check below is
        // load-bearing rather than belt-and-braces.
        path.push_str(&format!("&guami={}", percent_encode(&g.to_query_json())));
    }
    let response = client
        .get(&path)
        .await
        .map_err(|e| format!("NRF discovery failed: {e}"))?;
    if response.status != 200 {
        return Err(format!("NRF discovery returned status {}", response.status));
    }
    let body = response
        .http
        .content
        .ok_or("Empty NRF discovery response")?;
    let json: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("Invalid NRF discovery response: {e}"))?;
    Ok(select_amf_endpoint(
        &json,
        service_name,
        guami,
        serving_nf_id,
    ))
}

/// #2035: the discovery page size [`amf_serves_guami`] asks for, and the pages it
/// reads before refusing a result that does not end.
const AMF_DISCOVERY_PAGE_SIZE: usize = 100;
const AMF_DISCOVERY_MAX_PAGES: usize = 50;

/// #1992 (R30 on #2013): whether the NRF holds an AMF profile for
/// `nf_instance_id` whose `amfInfo.guamiList` includes `guami`. The profile is
/// the AMF's own declaration: nrfd binds NF-profile writes to the registrant's
/// verified identity (#1611), and (#2035) refuses a GUAMI another AMF Set
/// already lists. Matched here, because this tree's nrfd ignores the `guami`
/// query parameter.
///
/// #2035 (defence in depth): every AMF the NRF returns is looked at, and the
/// GUAMI must be listed only within one AMF Set (TS 23.003 §2.10.1: a GUAMI
/// identifies one AMF; TS 23.501 §5.21.2: an AMF Set shares them). Listed by
/// AMFs of two sets, or by two AMFs naming no set, it is `false`: one of them
/// is not who it claims, and the PCF cannot tell which.
///
/// Fails closed: no NRF, an error, no profile, a profile that is not an AMF's,
/// no matching GUAMI, or a GUAMI listed outside one set is `false`.
pub async fn amf_serves_guami(nf_instance_id: &str, guami: &ue_policy::AmfGuami) -> bool {
    let ctx = global_context();
    let Some(nrf_uri) = ctx.get_nrf_uri().await else {
        log::debug!("No NRF URI configured; cannot check an AMF's GUAMI");
        return false;
    };
    let Ok((nrf_host, nrf_port)) = parse_uri_host_port(&nrf_uri) else {
        return false;
    };
    let client = ctx.get_client(&nrf_host, nrf_port).await;
    // #2035 (R30 on #2044): every page. A SearchResult that is cut short says so
    // with `nfInstanceListUri` (TS 29.510 Table 6.2.6.2.2); a holder of the GUAMI
    // past the first page must be seen, or the one-set check fails open. Past
    // `AMF_DISCOVERY_MAX_PAGES` pages, the answer is refused (fail closed).
    let mut list: Vec<serde_json::Value> = Vec::new();
    let mut complete = false;
    for page in 1..=AMF_DISCOVERY_MAX_PAGES {
        let path = format!(
            "/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=PCF\
             &limit={AMF_DISCOVERY_PAGE_SIZE}&page={page}"
        );
        let Ok(response) = client.get(&path).await else {
            return false;
        };
        if response.status != 200 {
            return false;
        }
        let Some(json) = response
            .http
            .content
            .as_deref()
            .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
        else {
            return false;
        };
        let Some(instances) = json.get("nfInstances").and_then(|v| v.as_array()) else {
            return false;
        };
        list.extend(instances.iter().cloned());
        if json.get("nfInstanceListUri").is_none() {
            complete = true;
            break;
        }
    }
    if !complete {
        log::warn!(
            "AMF discovery did not end within {AMF_DISCOVERY_MAX_PAGES} pages; not believing a \
             GUAMI claim"
        );
        return false;
    }
    let holders: Vec<&serde_json::Value> = list
        .iter()
        .filter(|nf| {
            nf.get("nfType")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case("AMF"))
                && instance_serves_guami(nf, guami)
        })
        .collect();
    let caller_holds = holders.iter().any(|nf| {
        nf.get("nfInstanceId")
            .and_then(|v| v.as_str())
            .is_some_and(|id| nextgcore_sbi::owner_binding::same_nf_instance_id(id, nf_instance_id))
    });
    if !caller_holds {
        return false;
    }
    let set_of = |nf: &serde_json::Value| {
        let member = |k: &str| {
            nf.pointer(&format!("/amfInfo/{k}"))
                .and_then(|v| v.as_str())
                .map(|v| v.trim().to_ascii_lowercase())
                .filter(|v| !v.is_empty())
        };
        Some((member("amfRegionId")?, member("amfSetId")?))
    };
    let one_set = match holders.as_slice() {
        [_] => true,
        [first, rest @ ..] => {
            let set = set_of(first);
            set.is_some() && rest.iter().all(|nf| set_of(nf) == set)
        }
        [] => false,
    };
    if !one_set {
        log::warn!(
            "the NRF lists GUAMI {guami:?} for {} AMFs outside one AMF Set; not believing any",
            holders.len()
        );
    }
    one_set
}

/// Resolve the serving AMF's `namf-comm` endpoint for `pol_asso_id` and log which
/// rule chose it (#92).
///
/// The shared front end for all three UE-policy AMF legs (deliver / subscribe /
/// unsubscribe), so they cannot drift into targeting different AMFs for the same
/// association — which would leave the delivery on one AMF and its result
/// subscription on another, and present as a delivery that is never confirmed.
async fn resolve_serving_amf(
    pol_asso_id: &str,
    leg: &str,
) -> Result<Option<DiscoveredEndpoint>, String> {
    let (guami, serving_nf_id) = ue_policy::ue_policy_serving_amf(pol_asso_id);
    let Some((ep, selection)) =
        pcf_discover_amf_endpoint("namf-comm", guami.as_ref(), serving_nf_id.as_deref()).await?
    else {
        return Ok(None);
    };
    // Logged at INFO for a real target and WARN for a fallback: a fallback in a
    // multi-AMF deployment means this leg may be addressing an AMF that does not
    // serve the UE, which is exactly the #92 defect and should not be buried at
    // debug level.
    if selection.is_targeted() {
        log::info!(
            "[{pol_asso_id}] UE policy {leg}: serving AMF {}:{} selected by {}",
            ep.host,
            ep.port,
            selection.reason()
        );
    } else {
        log::warn!(
            "[{pol_asso_id}] UE policy {leg}: falling back to AMF {}:{} — {}",
            ep.host,
            ep.port,
            selection.reason()
        );
    }
    Ok(Some(ep))
}

/// Discover the first NF instance of `target_nf_type` exposing `service_name`
/// via the NRF (`GET /nnrf-disc/v1/nf-instances`) and return its endpoint.
/// `Ok(None)` when no NRF is configured or no matching instance is found.
pub async fn pcf_discover_endpoint(
    target_nf_type: &str,
    service_name: &str,
) -> Result<Option<DiscoveredEndpoint>, String> {
    Ok(nrf_search(target_nf_type, service_name)
        .await?
        .and_then(|json| parse_first_endpoint(&json, service_name)))
}

/// A producer of `service`: the one that the SCP finds, when it does the discovery (#2931),
/// else as [`pcf_discover_endpoint`].
pub(crate) async fn pcf_producer(
    nf_type: NfType,
    service: SbiServiceType,
) -> Result<Option<Producer>, String> {
    if nextgcore_sbi::delegated::delegates() {
        return Ok(Some(Producer::Delegated(Wanted::new(nf_type, service))));
    }
    let found = pcf_discover_endpoint(nf_type.to_str(), service.to_name()).await?;
    Ok(found.map(Producer::from))
}

/// The UDRs to choose from, found once for several subscribers.
#[derive(Clone)]
pub(crate) enum Udrs {
    /// Those the NRF listed. None without an NRF.
    Listed(Vec<FoundUdr>),
    /// The SCP finds one for each request (#2931).
    Delegated,
}

pub(crate) async fn pcf_udrs() -> Result<Udrs, String> {
    if nextgcore_sbi::delegated::delegates() {
        return Ok(Udrs::Delegated);
    }
    let json = nrf_search("UDR", "nudr-dr").await?;
    let (udrs, others) = json.as_ref().map(udrs_with_policies).unwrap_or_default();
    if udrs.is_empty() && others > 0 {
        log::warn!("{}", without_policies(others));
    }
    Ok(Udrs::Listed(udrs))
}

impl Udrs {
    pub(crate) fn is_none(&self) -> bool {
        matches!(self, Self::Listed(listed) if listed.is_empty())
    }

    /// The UDR for `supi`. `Ok(None)` when there is no UDR.
    pub(crate) fn of(&self, supi: &str) -> Result<Option<Producer>, UdrError> {
        match self {
            Self::Listed(listed) => {
                let udr = udr_that_serves(listed, supi)?;
                Ok(udr.map(|udr| udr.ep.into()))
            }
            Self::Delegated => Ok(Some(udr_of_the_scp(supi))),
        }
    }
}

/// The UDR that the SCP finds for the policy data of `supi`.
fn udr_of_the_scp(supi: &str) -> Producer {
    let subscriber = Subscriber::named(supi);
    Producer::Delegated(subscriber.add_to(a_udr_with_policies()))
}

/// What the SCP is asked for when any UDR with the policy data of UEs will do (#3599).
pub(crate) fn a_udr_with_policies() -> Wanted {
    let wanted = Wanted::new(NfType::Udr, SbiServiceType::NudrDr);
    wanted.with(Factor::DataSet, UE_POLICY_DATA)
}

/// A UDR and whom it serves.
#[derive(Debug, Clone)]
pub(crate) struct FoundUdr {
    ep: DiscoveredEndpoint,
    /// For the NFProfile retrieval that tells "deregistered" from "down".
    nf_instance_id: Option<String>,
    serves: Serves,
}

#[derive(Debug, Clone)]
enum Serves {
    /// What its profile says ([`nextgcore_sbi::subscriber::of_profile`]).
    Profile(Option<serde_json::Value>),
    /// The SCP found it, and its answer does not say.
    Unknown,
}

impl FoundUdr {
    fn may_serve(&self, subscriber: &Subscriber<'_>) -> bool {
        match &self.serves {
            Serves::Profile(Some(profile)) => subscriber.is_served_by(profile),
            Serves::Profile(None) | Serves::Unknown => true,
        }
    }

    /// Whose policy data the UDR has: its UDR groups (TS 29.510 `UdrInfo`), or its ranges where
    /// it names no group. Empty for one that serves everybody. `None` when it has other data
    /// only: "If not provided, the UDR supports all data sets."
    fn whose_policy_data(&self) -> Option<BTreeSet<String>> {
        use nextgcore_sbi::subscriber::{
            has_data_set, list, subscriber_infos, GPSI_RANGES, SUPI_RANGES,
        };
        let Serves::Profile(Some(profile)) = &self.serves else {
            return Some(BTreeSet::new());
        };
        let has_policies = |info: &&serde_json::Value| has_data_set(info, UE_POLICY_DATA);
        let of_entry = |info: &serde_json::Value| {
            if let Some(group) = info.get("groupId").and_then(|v| v.as_str()) {
                return vec![format!("group {group}")];
            }
            let lists = SUPI_RANGES.iter().chain(&GPSI_RANGES);
            lists
                .filter_map(|name| Some((name, list(info, name)?)))
                .flat_map(|(name, ranges)| {
                    ranges.iter().map(move |range| {
                        let of = |member: &str| range.get(member).and_then(|v| v.as_str());
                        format!("{name} {:?}", ["start", "end", "pattern"].map(of))
                    })
                })
                .collect()
        };
        let all = subscriber_infos(profile);
        let with: Vec<_> = all.iter().copied().filter(has_policies).collect();
        (all.is_empty() || !with.is_empty()).then(|| with.into_iter().flat_map(of_entry).collect())
    }
}

/// The UDRs of a SearchResult, in the order of [`parse_first_endpoint`].
fn listed_udrs(json: &serde_json::Value) -> Vec<FoundUdr> {
    let profiles = json.get("nfInstances").and_then(|v| v.as_array());
    nextgcore_sbi::selection::order_profiles(
        profiles.map(Vec::as_slice).unwrap_or_default(),
        "nudr-dr",
        nextgcore_sbi::selection::Among::Fixed,
    )
    .into_iter()
    .filter_map(|nf| {
        Some(FoundUdr {
            ep: parse_instance_endpoint(nf, "nudr-dr")?,
            nf_instance_id: nf["nfInstanceId"].as_str().map(str::to_string),
            serves: Serves::Profile(nextgcore_sbi::subscriber::of_profile(nf)),
        })
    })
    .collect()
}

/// Of [`listed_udrs`] those with the policy data of UEs, and how many others there are. For
/// this PCF the others are as if not listed (#3599).
fn udrs_with_policies(json: &serde_json::Value) -> (Vec<FoundUdr>, usize) {
    let mut udrs = listed_udrs(json);
    let all = udrs.len();
    udrs.retain(|udr| udr.whose_policy_data().is_some());
    let others = all - udrs.len();
    (udrs, others)
}

/// Why there is no UDR when the NRF lists only the `others` of [`udrs_with_policies`].
pub(crate) fn without_policies(others: usize) -> String {
    format!(
        "none of the {others} UDRs that the NRF lists has the policy data of UEs (data set \
         {UE_POLICY_DATA})"
    )
}

/// The first of `udrs` that serves `supi` (#3511). An error when all serve others: the policy
/// of the subscriber is then not known, which is not the same as no UDR.
fn udr_that_serves(udrs: &[FoundUdr], supi: &str) -> Result<Option<FoundUdr>, UdrError> {
    let subscriber = Subscriber {
        data_set: Some(UE_POLICY_DATA),
        ..Subscriber::named(supi)
    };
    let udr = udrs.iter().find(|udr| udr.may_serve(&subscriber));
    if udr.is_none() && !udrs.is_empty() {
        let why = format!(
            "none of the {} known UDRs serves the subscriber",
            udrs.len()
        );
        log::warn!("{why}");
        return Err(UdrError::Unavailable(why));
    }
    Ok(udr.cloned())
}

/// The NRF's SearchResult for `target_nf_type` / `service_name` (TS 29.510
/// §6.2.6.2.2), or `Ok(None)` when no NRF is configured.
async fn nrf_search(
    target_nf_type: &str,
    service_name: &str,
) -> Result<Option<serde_json::Value>, String> {
    let ctx = global_context();
    let Some(nrf_uri) = ctx.get_nrf_uri().await else {
        log::debug!("No NRF URI configured; cannot discover {target_nf_type}");
        return Ok(None);
    };
    let (nrf_host, nrf_port) = parse_uri_host_port(&nrf_uri)?;
    let client = ctx.get_client(&nrf_host, nrf_port).await;
    let path = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type={target_nf_type}&requester-nf-type=PCF&service-names={service_name}"
    );
    let response = client
        .get(&path)
        .await
        .map_err(|e| format!("NRF discovery failed: {e}"))?;
    if response.status != 200 {
        return Err(format!("NRF discovery returned status {}", response.status));
    }
    let body = response
        .http
        .content
        .ok_or("Empty NRF discovery response")?;
    let json: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("Invalid NRF discovery response: {e}"))?;
    Ok(Some(json))
}

/// A UDR that the NRF listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedUdr {
    pub nf_instance_id: Option<String>,
    pub ep: DiscoveredEndpoint,
}

/// The UDRs that the NRF listed, by what they have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListedUdrs {
    /// Those with the policy data of UEs, the ones for the same subscribers together (#3529).
    pub groups: Vec<Vec<ListedUdr>>,
    /// How many others there are, without policy data of UEs.
    pub others: usize,
}

/// The UDRs with `nudr-dr` that the NRF lists, in an order that does not depend on that of the
/// NRF. They are remembered for the create path (#1621 review M1 and round 2).
///
/// The discovery is bounded by `within`: the shared NRF client waits 30 s for an answer, longer
/// than the caller can afford (#1458 review).
pub async fn pcf_discover_udrs(within: std::time::Duration) -> Result<ListedUdrs, String> {
    let nrf_uri = global_context().get_nrf_uri().await;
    let json = tokio::time::timeout(within, nrf_search("UDR", "nudr-dr"))
        .await
        .map_err(|_| format!("NRF discovery did not answer within {within:?}"))??;
    let (Some(nrf_uri), Some(json)) = (nrf_uri, json) else {
        return Ok(ListedUdrs::default());
    };
    let mut groups: Vec<(BTreeSet<String>, Vec<ListedUdr>)> = Vec::new();
    let (udrs, others) = note_udr_search(&nrf_uri, &json);
    for udr in udrs {
        let data = udr.whose_policy_data().unwrap_or_default();
        let udr = ListedUdr {
            nf_instance_id: udr.nf_instance_id,
            ep: udr.ep,
        };
        match groups.iter_mut().find(|(of, _)| *of == data) {
            Some((_, udrs)) => udrs.push(udr),
            None => groups.push((data, vec![udr])),
        }
    }
    let groups = groups.into_iter().map(|(_, udrs)| udrs).collect();
    Ok(ListedUdrs { groups, others })
}

/// Build a bounded-timeout SBI client for a discovered endpoint. Attaches an
/// NRF-issued Bearer token scoped to `target` when OAuth2 enforcement is on
/// (Wave-6 H8 Phase A, TS 33.501 §13.4.1); a no-op otherwise so the matched-sim
/// default path is byte-unchanged. `pub(crate)`: also used by the feature-gated
/// intent-loop controller (issue #24) for its PCF→NWDAF analytics poll.
pub(crate) fn client_for(
    ep: &DiscoveredEndpoint,
    target: NfType,
) -> nextgcore_sbi::client::SbiClient {
    producer_client(&ep.clone().into(), target)
}

/// [`client_for`] for a `producer`, which may be one that the SCP finds.
pub(crate) fn producer_client(
    producer: &Producer,
    target: NfType,
) -> nextgcore_sbi::client::SbiClient {
    use nextgcore_sbi::client::SbiClient;
    use std::time::Duration;
    let config = |host: &str, port| {
        nextgcore_sbi::security::sbi_peer_client_config(host, port)
            .with_connect_timeout(Duration::from_secs(2))
            .with_request_timeout(Duration::from_secs(3))
    };
    let client = match producer {
        Producer::At(host, port) => SbiClient::new(config(host, *port)),
        // The host is not used.
        Producer::Delegated(wanted) => {
            SbiClient::delegated_with(config("producer.invalid", 0), wanted.clone())
        }
    };
    crate::app::attach_oauth2(client, target)
}

/// Send `request` to `udr`. One that the SCP found is remembered from its answer, as one
/// that the NRF listed is.
pub(crate) async fn udr_send(udr: &Producer, request: SbiRequest) -> SbiResult<SbiResponse> {
    let client = producer_client(udr, NfType::Udr);
    let answer = client.send_request(request).await?;
    if let (Producer::Delegated(_), Producer::At(host, port)) = (udr, udr.of_answer(&answer)) {
        let config = nextgcore_sbi::security::sbi_peer_client_config(&host, port);
        let ep = DiscoveredEndpoint {
            scheme: config.scheme.as_str().to_string(),
            host,
            port,
        };
        let nrf_uri = global_context().get_nrf_uri().await.unwrap_or_default();
        let id = answer.http.producer_nf_instance_id();
        remember_udr(&nrf_uri, id.as_deref(), &ep, None);
        *NRF_SAID_NO_UDR.lock().unwrap_or_else(|e| e.into_inner()) = None;
        no_udr::is_over();
    }
    Ok(answer)
}

/// The path this PCF serves its `Nudr_DM_Notification` (PolicyDataChangeNotification)
/// sink under, and the path its subscription advertises, followed by the
/// subscription's token (#1518). One constant, so the two cannot disagree — a
/// subscription naming a URI nothing serves is the exact failure #293 hit and is
/// invisible until an operator edits a subscriber.
pub const POLICY_DATA_NOTIFY_PATH: &str = "/npcf-callback/v1/policy-data-change-notify";

/// Whether the SBI listener this PCF started is TLS-protected (#92 criterion 5,
/// mirroring amfd's `set_sbi_tls_active` for issue #63).
///
/// Set once from the resolved transport security before any callback URI is built.
/// Defaults to `false` so a unit test that never starts a listener keeps describing
/// a cleartext one.
static SBI_TLS_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Record whether this PCF's SBI listener is TLS-protected. Called by `run()` from
/// the same `SbiServerConfig.tls_enabled` that decides the NFProfile service
/// `scheme` (`build_pcf_nf_instance`), so the advertised scheme and the callback
/// URIs cannot disagree.
pub fn set_sbi_tls_active(active: bool) {
    SBI_TLS_ACTIVE.store(active, std::sync::atomic::Ordering::Relaxed);
}

/// The URI scheme this PCF advertises for its own SBI endpoint (#92 criterion 5).
///
/// Every callback URI the PCF registers with a peer MUST use it. The two callback
/// URIs this daemon builds — the policy-data notify sink and the UE-policy
/// delivery-result/failure callbacks — used to hardcode `http://`, so under TLS the
/// PCF published a cleartext URL for an `https` listener and every peer that POSTed
/// to it failed to connect. That failure presents as a peer-side connection error
/// with nothing naming the PCF's own registration as the cause (TS 29.500 §6.1).
pub fn advertised_sbi_scheme() -> &'static str {
    if SBI_TLS_ACTIVE.load(std::sync::atomic::Ordering::Relaxed) {
        "https"
    } else {
        "http"
    }
}

/// This PCF's policy-data notification URI for the subscription holding `token`
/// (#1518: `{POLICY_DATA_NOTIFY_PATH}/{token}`), or `None` when the self identity was
/// never published (no config) — the caller then skips the subscribe rather than
/// subscribing with an address no one can reach.
pub fn policy_data_notify_uri(
    token: &nextgcore_sbi::callback_auth::CallbackToken,
) -> Option<String> {
    let info = pcf_self_info()?;
    Some(format!(
        "{}://{}{POLICY_DATA_NOTIFY_PATH}/{}",
        advertised_sbi_scheme(),
        nextgcore_sbi::uri_encode::uri_authority(&info.sbi_addr, info.sbi_port),
        token.as_str()
    ))
}

/// The `PolicyDataSubscription` body this PCF subscribes with (TS 29.519 §5.2.x,
/// `POST /nudr-dr/v2/policy-data/subs-to-notify`).
///
/// `monitoredResourceUris` names the per-UE policy-data collection rather than one
/// subscriber: the PCF cannot enumerate the UEs it will serve in advance, and udrd's
/// `uri_covers` treats a prefix as covering everything under it.
pub fn policy_data_subscription_body(notification_uri: &str) -> serde_json::Value {
    serde_json::json!({
        "notificationUri": notification_uri,
        "monitoredResourceUris": ["/nudr-dr/v2/policy-data/ues"],
    })
}

// #1458: subscribing, keeping the subscription alive and deleting it at shutdown
// live in `crate::policy_data_sub`.

/// The path part of a possibly-absolute resource URI, so a `Location` given either way
/// can be used as a request target.
pub(crate) fn uri_path_only(uri: &str) -> String {
    match uri.find("://") {
        Some(i) => match uri[i + 3..].find('/') {
            Some(j) => uri[i + 3 + j..].to_string(),
            None => "/".to_string(),
        },
        None => uri.to_string(),
    }
}

/// #1597: why a Nudr_DataRepository read failed. Display is the message the
/// callers log; [`UdrError::Status`] keeps the status the UDR answered, so a 5xx
/// (TS 29.504 SYSTEM_FAILURE, #1534) is told apart from a request that never got
/// an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdrError {
    /// The UDR answered this status (not 200, not 404).
    Status(u16),
    /// #1613: a UDR was discovered, but the request to it got no answer (a
    /// transport error, or the read's bound expired).
    NoAnswer(String),
    /// #1621 review round 2: the NRF reports the remembered UDR SUSPENDED or
    /// UNDISCOVERABLE.
    Unavailable(String),
    /// #1639: the NRF did not answer, no UDR is known, and
    /// `pcf.policy.udr_required` is true.
    Unknown(String),
    /// The SCP answered that the NRF lists no UDR (#2931).
    NoneListed(String),
    /// The SCP did not come to know from the NRF whether there is a UDR.
    NotDiscovered(String),
    /// Anything else: the NRF discovery failed, or the UDR's answer could not be
    /// read.
    Other(String),
}

impl UdrError {
    /// `what` got no answer from a UDR. With the kind of the error only: its text can have
    /// the URI, which has the SUPI.
    fn unanswered(what: &str, error: &SbiError) -> Self {
        match error {
            SbiError::NoProducer(_) => Self::NoneListed("the NRF lists no UDR".to_string()),
            SbiError::DiscoveryFailed(_) => {
                Self::NotDiscovered("UDR discovery by the SCP failed".to_string())
            }
            _ => {
                let why = nextgcore_sbi::log_redact::SendFailure::of(error);
                Self::NoAnswer(format!("{what} failed: {why}"))
            }
        }
    }
}

impl std::fmt::Display for UdrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UdrError::Status(s) => write!(f, "nudr-dr GET returned status {s}"),
            UdrError::NoAnswer(e)
            | UdrError::Unavailable(e)
            | UdrError::Unknown(e)
            | UdrError::NoneListed(e)
            | UdrError::NotDiscovered(e)
            | UdrError::Other(e) => f.write_str(e),
        }
    }
}

impl From<String> for UdrError {
    fn from(e: String) -> Self {
        UdrError::Other(e)
    }
}

impl From<&str> for UdrError {
    fn from(e: &str) -> Self {
        UdrError::Other(e.to_string())
    }
}

/// #1597: the bound every live-path create read gets, so a stuck UDR cannot hold
/// the consumer's request.
const UDR_CREATE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// #1621 review m1: the most of [`UDR_CREATE_READ_TIMEOUT`] the NRF discovery may
/// take, so the GET always keeps at least the remaining second: an NRF answering
/// late must not leave the UDR too little time and get the UDR blamed.
const UDR_DISCOVERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// #1621 review M1: how long a discovered UDR is remembered when the NRF's
/// SearchResult carries no `validityPeriod` (TS 29.510 Table 6.2.6.2.2-1: "the
/// time in seconds during which the discovery result is considered valid and can
/// be cached by the NF Service Consumer").
const UDR_CACHE_DEFAULT_VALIDITY: std::time::Duration = std::time::Duration::from_secs(3600);

/// #1621 review round 2, M-1: the longest a discovered UDR is remembered, whatever
/// `validityPeriod` the NRF states: a huge value (`u64::MAX`) must neither
/// overflow the deadline nor pin a UDR for ever.
pub(crate) const UDR_CACHE_MAX_VALIDITY: std::time::Duration =
    std::time::Duration::from_secs(24 * 3600);

/// A UDR the NRF listed, with the NRF it was learned from, and until when it may be used
/// (#1621 review M1).
#[derive(Debug, Clone)]
struct CachedUdr {
    nrf_uri: String,
    udr: FoundUdr,
    until: std::time::Instant,
}

/// The UDRs the create path or the policy-data subscription task last discovered
/// (#1621 review M1), one per endpoint. An NRF that fails says nothing about whether the network
/// has a UDR; this remembers that it has one, and where. An NRF that lists none is
/// checked against the cached instance's NFProfile ([`discover_create_udr`]).
/// Cleared by [`forget_udr`] (`pcf_context_init`, and the tests' NRF guard). It is
/// keyed to the process-global NRF URI, so the tests that touch it hold
/// `test_support::CONTEXT_GUARD`, the guard that serialises that URI.
static UDR_CACHE: std::sync::Mutex<Vec<CachedUdr>> = std::sync::Mutex::new(Vec::new());

fn udr_cache() -> std::sync::MutexGuard<'static, Vec<CachedUdr>> {
    UDR_CACHE.lock().unwrap_or_else(|e| e.into_inner())
}

/// How long a stated `validityPeriod` keeps a UDR remembered: as stated, at most
/// [`UDR_CACHE_MAX_VALIDITY`], [`UDR_CACHE_DEFAULT_VALIDITY`] when absent.
pub(crate) fn udr_cache_validity(validity: Option<u64>) -> std::time::Duration {
    validity
        .map(std::time::Duration::from_secs)
        .unwrap_or(UDR_CACHE_DEFAULT_VALIDITY)
        .min(UDR_CACHE_MAX_VALIDITY)
}

/// Remember `ep` (NF instance `nf_instance_id`), which the SCP found with `nrf_uri`, for
/// [`udr_cache_validity`]`(validity)`. Whom it serves stays as known.
pub(crate) fn remember_udr(
    nrf_uri: &str,
    nf_instance_id: Option<&str>,
    ep: &DiscoveredEndpoint,
    validity: Option<u64>,
) {
    let now = std::time::Instant::now();
    let Some(until) = now.checked_add(udr_cache_validity(validity)) else {
        return;
    };
    let mut cache = udr_cache();
    cache.retain(|c| c.nrf_uri == nrf_uri && now < c.until);
    let nf_instance_id = nf_instance_id.map(str::to_string);
    let known = cache
        .iter()
        .position(|c| c.udr.ep == *ep && c.udr.nf_instance_id == nf_instance_id)
        .map(|at| cache.remove(at).udr.serves);
    cache.retain(|c| c.udr.ep != *ep);
    // The one used last is the first to be used again.
    let udr = FoundUdr {
        ep: ep.clone(),
        nf_instance_id,
        serves: known.unwrap_or(Serves::Unknown),
    };
    let nrf_uri = nrf_uri.to_string();
    cache.insert(
        0,
        CachedUdr {
            nrf_uri,
            udr,
            until,
        },
    );
}

/// The NRF whose last answer was that no UDR is deployed (#1639), and until when
/// that answer may be used: it listed none while nothing was remembered, or the
/// remembered UDR's NFProfile is gone (#1653). While in force, it is a basis for the
/// local default when the NRF later fails, whatever `pcf.policy.udr_required` says.
///
/// #1718 review M1: it expires like a remembered UDR, after the SearchResult's
/// `validityPeriod` (TS 29.510 Table 6.2.6.2.2-1), at most a day
/// ([`udr_cache_validity`]). A "none" from before a UDR re-registered must not keep
/// a fail-closed PCF failing open for a whole NRF outage.
///
/// Set and cleared with [`UDR_CACHE`] (one of the two holds at a time), cleared by
/// [`forget_udr`]; serialised in tests by `test_support::CONTEXT_GUARD`, as
/// [`UDR_CACHE`] is.
static NRF_SAID_NO_UDR: std::sync::Mutex<Option<(String, std::time::Instant)>> =
    std::sync::Mutex::new(None);

/// Record that `nrf_uri` answered that no UDR is deployed (#1639), for
/// [`udr_cache_validity`]`(validity)`.
fn note_no_udr(nrf_uri: &str, validity: Option<u64>) {
    let Some(until) = std::time::Instant::now().checked_add(udr_cache_validity(validity)) else {
        return;
    };
    *NRF_SAID_NO_UDR.lock().unwrap_or_else(|e| e.into_inner()) = Some((nrf_uri.to_string(), until));
}

/// Whether `nrf_uri`'s last answer was that no UDR is deployed, and that answer is
/// still valid (#1639, #1718 review M1).
fn nrf_said_no_udr(nrf_uri: &str) -> bool {
    NRF_SAID_NO_UDR
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|(uri, until)| uri == nrf_uri && std::time::Instant::now() < *until)
}

/// A SearchResult's `validityPeriod` in seconds (TS 29.510 Table 6.2.6.2.2-1).
fn search_validity(json: &serde_json::Value) -> Option<u64> {
    json.get("validityPeriod").and_then(|v| v.as_u64())
}

/// Record what a UDR SearchResult `json` from `nrf_uri` says, and return the UDRs
/// it lists ([`udrs_with_policies`]; #1621 review M1, #1639):
/// - some listed: remembered instead of the former ones, which clears what [`note_no_udr`]
///   recorded;
/// - none listed, nothing remembered: the NRF says no UDR is deployed
///   ([`note_no_udr`]);
/// - none listed while a UDR is remembered: nothing recorded. That UDR may be
///   SUSPENDED rather than gone; the create path's NFProfile check decides.
fn note_udr_search(nrf_uri: &str, json: &serde_json::Value) -> (Vec<FoundUdr>, usize) {
    let (listed, others) = udrs_with_policies(json);
    let validity = search_validity(json);
    if listed.is_empty() {
        if cached_udrs(nrf_uri).is_empty() {
            note_no_udr(nrf_uri, validity);
        }
        return (listed, others);
    }
    let until = std::time::Instant::now().checked_add(udr_cache_validity(validity));
    if let Some(until) = until {
        let cached = |udr: &FoundUdr| CachedUdr {
            nrf_uri: nrf_uri.to_string(),
            udr: udr.clone(),
            until,
        };
        *udr_cache() = listed.iter().map(cached).collect();
    }
    *NRF_SAID_NO_UDR.lock().unwrap_or_else(|e| e.into_inner()) = None;
    no_udr::is_over();
    (listed, others)
}

/// The remembered UDRs that `nrf_uri` is the NRF of, and whose validity has not run out.
fn cached_udrs(nrf_uri: &str) -> Vec<FoundUdr> {
    let now = std::time::Instant::now();
    udr_cache()
        .iter()
        .filter(|c| c.nrf_uri == nrf_uri && now < c.until)
        .map(|c| c.udr.clone())
        .collect()
}

/// Until when the remembered UDR may be used, if one is remembered (tests).
#[cfg(test)]
pub(crate) fn cached_udr_until() -> Option<std::time::Instant> {
    udr_cache().first().map(|c| c.until)
}

/// Forget the remembered UDRs (#1621 review M1), and any "no UDR deployed" answer
/// (#1639): a fresh context has discovered nothing.
pub fn forget_udr() {
    udr_cache().clear();
    *NRF_SAID_NO_UDR.lock().unwrap_or_else(|e| e.into_inner()) = None;
    no_udr::forget();
}

/// What the NRF says of a remembered UDR instance it no longer lists (#1621
/// review round 2, m-2), from an NFProfile retrieval (TS 29.510 §5.2.2.9, `GET
/// /nnrf-nfm/v1/nf-instances/{nfInstanceId}`).
#[derive(Debug, PartialEq, Eq)]
enum UdrProfile {
    /// 404: the UDR deregistered. It is gone, not down.
    Deregistered,
    /// The profile's `nfStatus` (TS 29.510 Table 6.1.6.3.7-1).
    Status(String),
    /// No usable answer: the NRF is failing too.
    Unknown(String),
}

/// Retrieve `nf_instance_id`'s NFProfile from the NRF at `nrf_uri`.
async fn udr_profile(nrf_uri: &str, nf_instance_id: &str) -> UdrProfile {
    let Ok((host, port)) = parse_uri_host_port(nrf_uri) else {
        return UdrProfile::Unknown(format!("NRF URI {nrf_uri} does not parse"));
    };
    let client = global_context().get_client(&host, port).await;
    let path = format!(
        "/nnrf-nfm/v1/nf-instances/{}",
        percent_encode(nf_instance_id)
    );
    match client.get(&path).await {
        Ok(resp) if resp.status == 404 => profile_not_found(resp.http.content.as_deref()),
        Ok(resp) if resp.status == 200 => resp
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
            .and_then(|v| {
                v.get("nfStatus")
                    .and_then(|s| s.as_str())
                    .map(str::to_string)
            })
            .map(UdrProfile::Status)
            .unwrap_or_else(|| UdrProfile::Unknown("NFProfile without nfStatus".to_string())),
        Ok(resp) => UdrProfile::Unknown(format!("NFProfile retrieval returned {}", resp.status)),
        Err(e) => UdrProfile::Unknown(format!("NFProfile retrieval failed: {e}")),
    }
}

/// What a 404 to an NFProfile retrieval says (#1653).
///
/// TS 29.500 §5.2.7.2 answers a target resource that does not exist 404, and
/// §5.2.7.1 has a 4xx carry a ProblemDetails; TS 29.510 §5.2.2.9 names no cause
/// of its own for an NF instance the NRF does not hold (nrfd sends one). Two
/// 404s do not say that, so the remembered UDR is kept rather than evicted on
/// them:
/// - one with no ProblemDetails: Table 5.2.7.2-1 NOTE 5 allows that bare form
///   for an error in the URI before its first variable part, i.e. a path that
///   did not reach the NF instance resource at all (a wrong apiRoot, an SCP
///   route);
/// - cause `RESOURCE_URI_STRUCTURE_NOT_FOUND` (Table 5.2.7.2-1): a path segment
///   was not understood, again not "no such instance".
///
/// Evicting a live UDR on either would decide every create from the local
/// default while the subscriber's policy is still provisioned.
fn profile_not_found(body: Option<&str>) -> UdrProfile {
    let problem = body
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .filter(serde_json::Value::is_object);
    let Some(problem) = problem else {
        return UdrProfile::Unknown(
            "NFProfile retrieval returned 404 without ProblemDetails".into(),
        );
    };
    match problem.get("cause").and_then(|c| c.as_str()) {
        Some(cause @ "RESOURCE_URI_STRUCTURE_NOT_FOUND") => {
            UdrProfile::Unknown(format!("NFProfile retrieval returned 404 {cause}"))
        }
        _ => UdrProfile::Deregistered,
    }
}

/// The UDR a create-path read goes to (#1621 review M1).
///
/// - No NRF configured: `Ok(None)`, no UDR deployed.
/// - The NRF lists some: the first that serves `supi` ([`udr_that_serves`]). All are
///   remembered for the SearchResult's `validityPeriod` (TS 29.510 Table 6.2.6.2.2-1), at
///   most a day.
/// - The NRF lists none, and a UDR is remembered (#1621 review round 2, m-2): its
///   NFProfile is retrieved (TS 29.510 §5.2.2.9). A 404 with a ProblemDetails
///   ([`profile_not_found`], #1653): it deregistered, so it is forgotten and the local default applies (`Ok(None)`). `nfStatus` SUSPENDED
///   (it missed its heartbeats, §5.2.2.3.2) or UNDISCOVERABLE: an outage, `Err`.
///   Any other status, or no usable answer: the remembered UDR is read.
/// - The NRF fails or does not answer within [`UDR_DISCOVERY_TIMEOUT`]: the
///   remembered UDR, without the profile check.
/// - Nothing remembered (#1639): when the NRF listed none, or its last answer was
///   that no UDR is deployed, `Ok(None)`. When the NRF failed with no such answer
///   (never discovered a UDR since start-up, or what was learned expired), per
///   `pcf.policy.udr_required`: `true` an `Err` (the create is refused, 500),
///   `false` `Ok(None)`, the local default. A refusal is logged each time, the local
///   default once until a UDR is found ([`no_udr`]).
async fn discover_create_udr(
    supi: &str,
    deadline: tokio::time::Instant,
) -> Result<Option<FoundUdr>, UdrError> {
    let Some(nrf_uri) = global_context().get_nrf_uri().await else {
        return Ok(None);
    };
    let search = tokio::time::timeout_at(deadline, Box::pin(nrf_search("UDR", "nudr-dr"))).await;
    // `listing`: the NRF answered and listed no UDR, with that SearchResult's
    // `validityPeriod`.
    let (why, listing) = match search {
        Ok(Ok(Some(json))) => {
            let (listed, others) = note_udr_search(&nrf_uri, &json);
            if !listed.is_empty() {
                return udr_that_serves(&listed, supi);
            }
            let why = match others {
                0 => "the NRF lists no UDR".to_string(),
                _ => without_policies(others),
            };
            (why, Some(search_validity(&json)))
        }
        Ok(Ok(None)) => return Ok(None),
        Ok(Err(e)) => (format!("UDR discovery failed ({e})"), None),
        Err(_) => (
            format!("UDR discovery timed out after {UDR_DISCOVERY_TIMEOUT:?}"),
            None,
        ),
    };
    udr_when_none_is_found(supi, &nrf_uri, why, listing, deadline).await
}

/// [`discover_create_udr`] after a discovery that found no UDR, for the reason `why`.
/// `listing` is as there: `None` when the NRF did not say that there is none.
async fn udr_when_none_is_found(
    supi: &str,
    nrf_uri: &str,
    why: String,
    listing: Option<Option<u64>>,
    deadline: tokio::time::Instant,
) -> Result<Option<FoundUdr>, UdrError> {
    let listed_none = listing.is_some();
    let Some(cached) = udr_that_serves(&cached_udrs(nrf_uri), supi)? else {
        // The NRF answers now that none is deployed, or said so in an answer that
        // is still valid.
        if listed_none || nrf_said_no_udr(nrf_uri) {
            let before = match listed_none {
                true => "",
                false => ", and the NRF said before that there is none",
            };
            no_udr::default_is_used(no_udr::Why::NoneListed, &format!("{why}{before}"));
            return Ok(None);
        }
        if crate::udr_required::get() {
            return Err(UdrError::Unknown(format!(
                "{why}, and no UDR is known (pcf.policy.udr_required: true)"
            )));
        }
        let details = format!("{why}, and no UDR is known");
        no_udr::default_is_used(no_udr::Why::NrfSilent, &details);
        return Ok(None);
    };
    let (host, port) = (cached.ep.host.clone(), cached.ep.port);
    if let (true, Some(id)) = (listed_none, cached.nf_instance_id.as_deref()) {
        let profile = tokio::time::timeout_at(deadline, Box::pin(udr_profile(nrf_uri, id)))
            .await
            .unwrap_or_else(|_| UdrProfile::Unknown("NFProfile retrieval timed out".to_string()));
        match profile {
            UdrProfile::Deregistered => {
                log::warn!(
                    "{why}, and the NRF no longer knows UDR {id} ({host}:{port}): it \
                     deregistered; forgotten"
                );
                udr_cache().retain(|c| c.udr.ep != cached.ep);
                if cached_udrs(nrf_uri).is_empty() {
                    note_no_udr(nrf_uri, listing.flatten());
                }
                // The others that are remembered are not listed either.
                let next = udr_when_none_is_found(supi, nrf_uri, why, listing, deadline);
                return Box::pin(next).await;
            }
            UdrProfile::Status(status)
                if status.eq_ignore_ascii_case("SUSPENDED")
                    || status.eq_ignore_ascii_case("UNDISCOVERABLE") =>
            {
                return Err(UdrError::Unavailable(format!(
                    "the NRF reports UDR {id} ({host}:{port}) {status}"
                )));
            }
            UdrProfile::Status(status) => log::warn!(
                "{why}, though the NRF reports UDR {id} {status}; reading it at {host}:{port}"
            ),
            UdrProfile::Unknown(e) => log::warn!(
                "{why}, and UDR {id}'s NFProfile is unknown ({e}); reading it at {host}:{port}"
            ),
        }
    } else {
        log::warn!("{why}; reading the UDR last discovered at {host}:{port}");
    }
    Ok(Some(cached))
}

/// #1597 / #1613: a bounded create-path read: find the UDR
/// ([`discover_create_udr`]), then run `get` against it, all within
/// [`UDR_CREATE_READ_TIMEOUT`], the GET keeping at least the time discovery
/// could not use.
///
/// - `Ok(None)` when the PCF knows of no UDR ([`discover_create_udr`]) or the UDR
///   answered 404: nothing provisioned, the documented local-default fallback.
/// - `Err` for anything else the GET ends in (#1621 review M2): a 5xx (TS 29.504
///   / TS 29.500 SYSTEM_FAILURE, #1534), any other 4xx (a 403 from a token scope
///   misconfiguration would otherwise grant every subscriber the default), a 3xx,
///   a 200 whose body is empty or unreadable, a transport error, or no answer
///   before the bound (#1613). Deciding from any of them would authorise the
///   unrestricted default in place of the subscriber's policy.
async fn bounded_udr_read<G, F>(supi: &str, get: G) -> Result<Option<serde_json::Value>, UdrError>
where
    G: Fn(Producer) -> F,
    F: std::future::Future<Output = Result<Option<serde_json::Value>, UdrError>>,
{
    let read = read_at_a_udr(supi, get).await?;
    Ok(read.and_then(|(_, document)| document))
}

/// [`bounded_udr_read`], with the UDR that was read: `None` when there is none.
///
/// When the SCP does the discovery (#2931) it is asked first. If the NRF fails there, a
/// remembered UDR is read ([`udr_when_none_is_found`]). If the NRF lists no UDR for `supi`, it
/// may have some for others (#3511), and only this PCF can find that out.
async fn read_at_a_udr<G, F>(
    supi: &str,
    get: G,
) -> Result<Option<(Producer, Option<serde_json::Value>)>, UdrError>
where
    G: Fn(Producer) -> F,
    F: std::future::Future<Output = Result<Option<serde_json::Value>, UdrError>>,
{
    let start = tokio::time::Instant::now();
    let deadline = start + UDR_CREATE_READ_TIMEOUT;
    let read = |udr: Producer| {
        let answer = Box::pin(get(udr.clone()));
        async move {
            match tokio::time::timeout_at(deadline, answer).await {
                Ok(document) => document.map(|document| Some((udr, document))),
                Err(_) => Err(UdrError::NoAnswer(format!(
                    "the nudr-dr GET to {} got no answer within the {UDR_CREATE_READ_TIMEOUT:?} \
                     bound",
                    udr_name(&udr)
                ))),
            }
        }
    };
    if nextgcore_sbi::delegated::delegates() {
        let by = start + UDR_DISCOVERY_TIMEOUT;
        let mut undiscovered = String::new();
        let known = match read(udr_of_the_scp(supi)).await {
            Err(UdrError::NoneListed(_)) => Box::pin(discover_create_udr(supi, by)).await?,
            Err(UdrError::NotDiscovered(why)) => {
                let nrf_uri = global_context().get_nrf_uri().await.unwrap_or_default();
                undiscovered.clone_from(&why);
                let known = udr_when_none_is_found(supi, &nrf_uri, why, None, by);
                Box::pin(known).await?
            }
            done => return done,
        };
        let Some(udr) = known else {
            return Ok(None);
        };
        let done = read(udr.ep.into()).await?;
        let nothing = done.as_ref().is_none_or(|(_, document)| document.is_none());
        if nothing && matches!(udr.serves, Serves::Unknown) && crate::udr_required::get() {
            return Err(UdrError::Unknown(format!(
                "{undiscovered}, and the UDR last used has no policy of the subscriber and may \
                 not serve it (pcf.policy.udr_required: true)"
            )));
        }
        return Ok(done);
    }
    // #1607 review: boxed, so the read's state machine lives on the heap. Inline,
    // it roughly doubled the SM create future (20 -> 36 KB) and the router's, and
    // the pcfd suite overflowed a test thread's stack.
    let by = start + UDR_DISCOVERY_TIMEOUT;
    match Box::pin(discover_create_udr(supi, by)).await? {
        Some(udr) => read(udr.ep.into()).await,
        None => Ok(None),
    }
}

/// `udr` for a log line.
fn udr_name(udr: &Producer) -> String {
    match udr {
        Producer::At(host, port) => format!("{host}:{port}"),
        Producer::Delegated(_) => "the UDR that the SCP finds".to_string(),
    }
}

/// Discover a UDR and GET the SM PolicyData for `(supi, snssai, dnn)`
/// (TS 29.519 nudr-dr: `GET /nudr-dr/v2/policy-data/ues/{ueId}/sm-data`).
/// Returns the decoded body on 200, `Ok(None)` on 404 or when no UDR is
/// reachable (caller then falls back to config defaults, as today).
pub async fn pcf_udr_get_sm_policy_data(
    supi: &str,
    snssai_sst: u8,
    snssai_sd: Option<u32>,
    dnn: &str,
) -> Result<Option<serde_json::Value>, UdrError> {
    let Some(udr) = pcf_udrs().await?.of(supi)? else {
        return Ok(None);
    };
    let snssai = match snssai_sd {
        Some(sd) => format!("{{\"sst\":{snssai_sst},\"sd\":\"{sd:06x}\"}}"),
        None => format!("{{\"sst\":{snssai_sst}}}"),
    };
    let path = format!(
        "/nudr-dr/v2/policy-data/ues/{}/sm-data?snssai={}&dnn={}",
        percent_encode(supi),
        percent_encode(&snssai),
        percent_encode(dnn),
    );
    let resp = udr_send(&udr, SbiRequest::get(&path))
        .await
        .map_err(|e| UdrError::unanswered("nudr-dr GET", &e))?;
    match resp.status {
        200 => {
            let body = resp.http.content.ok_or("empty nudr-dr body")?;
            let json =
                serde_json::from_str(&body).map_err(|e| format!("invalid nudr-dr body: {e}"))?;
            Ok(Some(json))
        }
        404 => {
            log::warn!(
                "nudr-dr returned 404 for {ue}; using config defaults",
                ue = log_ue(supi)
            );
            Ok(None)
        }
        other => Err(UdrError::Status(other)),
    }
}

/// GET the `SmPolicyData` for `(supi, snssai, dnn)` from an ALREADY DISCOVERED UDR.
///
/// Separate from [`pcf_udr_sm_policy`] on two counts that matter to #299:
///
/// - it does not re-discover per call, so re-authorising a UE with several PDU sessions
///   is one NRF round trip rather than one per session;
/// - it distinguishes **"the UDR says nothing is provisioned"** (`Ok(None)`, a 404) from
///   **"the read failed"** (`Err`). Collapsing those is what made the first draft of the
///   notification handler erase a session's stored policy data whenever the UDR was
///   briefly unreachable, and send a re-authorisation carrying the local default.
pub async fn pcf_udr_sm_policy_from(
    udr: &Producer,
    supi: &str,
    sst: u8,
    sd: Option<u32>,
    dnn: &str,
) -> Result<Option<serde_json::Value>, UdrError> {
    let snssai = match sd {
        Some(sd) => format!("{{\"sst\":{sst},\"sd\":\"{sd:06x}\"}}"),
        None => format!("{{\"sst\":{sst}}}"),
    };
    let query = format!(
        "?snssai={}&dnn={}",
        percent_encode(&snssai),
        percent_encode(dnn)
    );
    udr_get_sm_data(udr, supi, &query).await
}

/// GET `sm-data` of `supi`, or with `below` what is under it or its query. `Ok(None)` is a 404.
async fn udr_get_sm_data(
    udr: &Producer,
    supi: &str,
    below: &str,
) -> Result<Option<serde_json::Value>, UdrError> {
    udr_get(udr, &(sm_data_path(supi) + below)).await
}

async fn udr_get(udr: &Producer, path: &str) -> Result<Option<serde_json::Value>, UdrError> {
    let resp = udr_send(udr, SbiRequest::get(path)).await;
    let resp = resp.map_err(|e| UdrError::unanswered("nudr-dr read", &e))?;
    match resp.status {
        200 => {
            let body = resp.http.content.ok_or("empty nudr-dr body")?;
            let json =
                serde_json::from_str(&body).map_err(|e| format!("invalid nudr-dr body: {e}"))?;
            Ok(Some(json))
        }
        404 => Ok(None),
        other => Err(UdrError::Status(other)),
    }
}

fn sm_data_path(supi: &str) -> String {
    let ue = percent_encode(supi);
    format!("/nudr-dr/v2/policy-data/ues/{ue}/sm-data")
}

/// GET the `BdtData` of `reference` (#2874, TS 29.519 §5.2.9) at the UDR of `supi`. `Ok(None)`
/// when it is not there, or there is no UDR.
pub async fn pcf_udr_get_bdt_data(
    supi: &str,
    reference: &str,
) -> Result<Option<serde_json::Value>, UdrError> {
    let reference = percent_encode(reference);
    let path = format!("/nudr-dr/v2/policy-data/bdt-data/{reference}");
    let read = |udr: Producer| {
        let path = path.clone();
        async move { udr_get(&udr, &path).await }
    };
    Box::pin(bounded_udr_read(supi, read)).await
}

/// GET the UsageMonData of the limit `id` (#2873, TS 29.519 §5.2.6).
pub async fn pcf_udr_get_usage_mon(
    udr: &Producer,
    supi: &str,
    id: &str,
) -> Result<Option<serde_json::Value>, UdrError> {
    let below = format!("/{}", percent_encode(id));
    let read = udr_get_sm_data(udr, supi, &below);
    let answer = tokio::time::timeout(UDR_CREATE_READ_TIMEOUT, read).await;
    answer.map_err(|_| UdrError::NoAnswer("the UDR gave no answer in time".to_string()))?
}

/// PUT the UsageMonData of the limit `id`.
pub async fn pcf_udr_put_usage_mon(
    udr: &Producer,
    supi: &str,
    id: &str,
    doc: &serde_json::Value,
) -> Result<(), UdrError> {
    let path = format!("{}/{}", sm_data_path(supi), percent_encode(id));
    let request = SbiRequest::put(&path).with_body(doc.to_string(), "application/json");
    let answer = tokio::time::timeout(UDR_CREATE_READ_TIMEOUT, udr_send(udr, request))
        .await
        .map_err(|_| UdrError::NoAnswer("the UDR gave no answer in time".to_string()))?
        .map_err(|e| UdrError::unanswered("nudr-dr write", &e))?;
    match answer.status {
        200..=299 => Ok(()),
        other => Err(UdrError::Status(other)),
    }
}

/// Navigate a TS 29.519 SmPolicyData body to the SmPolicyDnnData object for
/// `dnn` (smPolicySnssaiData{*}.smPolicyDnnData{dnn}). Pure/sync for unit tests.
pub fn extract_sm_policy_dnn_data(
    data: &serde_json::Value,
    dnn: &str,
) -> Option<serde_json::Value> {
    let snssai_map = data.get("smPolicySnssaiData")?.as_object()?;
    for (_k, entry) in snssai_map {
        if let Some(dnn_map) = entry.get("smPolicyDnnData").and_then(|v| v.as_object()) {
            if let Some(d) = dnn_map.get(dnn) {
                return Some(d.clone());
            }
        }
    }
    None
}

/// Live-path bounded Nudr_DataRepository GET of the UE's SM PolicyData (TS 29.519), as far as it
/// is for `dnn`. `Ok(None)`
/// when nothing is provisioned or no UDR is deployed (the caller falls back to
/// local defaults); `Err` when the discovered UDR answered a 5xx (#1597) or gave
/// no answer (#1613) (`bounded_udr_read`).
pub async fn pcf_udr_sm_policy(
    supi: &str,
    sst: u8,
    sd: Option<u32>,
    dnn: &str,
) -> Result<Option<serde_json::Value>, UdrError> {
    bounded_udr_read(supi, |udr| async move {
        pcf_udr_sm_policy_from(&udr, supi, sst, sd, dnn).await
    })
    .await
}

/// Discover a UDR and GET the UE PolicySet for `supi`
/// (TS 29.519 §5.4: `GET /nudr-dr/v2/policy-data/ues/{ueId}/ue-policy-set`;
/// the ue-policy-set resource is served at v1 by udrd, TS29519_Policy_Data.yaml
/// / udrd `handle_policy_data`). Returns the decoded UePolicySet body on 200,
/// `Ok(None)` on 404 or when no UDR is reachable — the caller (E3 rule source)
/// then falls back to the static default rule set, fail-closed.
pub async fn pcf_udr_get_ue_policy_set(supi: &str) -> Result<Option<serde_json::Value>, UdrError> {
    let Some(udr) = pcf_udrs().await?.of(supi)? else {
        return Ok(None);
    };
    pcf_udr_get_ue_policy_set_from(&udr, supi).await
}

/// [`pcf_udr_get_ue_policy_set`] against an already discovered UDR (#1261), so a
/// re-evaluation tells "not provisioned" (`Ok(None)`, a 404) from "the read failed"
/// (`Err`), as [`pcf_udr_sm_policy_from`] does.
pub async fn pcf_udr_get_ue_policy_set_from(
    udr: &Producer,
    supi: &str,
) -> Result<Option<serde_json::Value>, UdrError> {
    let path = format!(
        "/nudr-dr/v2/policy-data/ues/{}/ue-policy-set",
        percent_encode(supi),
    );
    let resp = udr_send(udr, SbiRequest::get(&path))
        .await
        .map_err(|e| UdrError::unanswered("nudr-dr ue-policy-set GET", &e))?;
    match resp.status {
        200 => {
            let body = resp.http.content.ok_or("empty ue-policy-set body")?;
            let json = serde_json::from_str(&body)
                .map_err(|e| format!("invalid ue-policy-set body: {e}"))?;
            Ok(Some(json))
        }
        404 => {
            log::info!("nudr-dr has no ue-policy-set for this UE");
            Ok(None)
        }
        other => Err(UdrError::Status(other)),
    }
}

/// How [`pcf_udr_change_ue_policy_set`] changes a document.
#[derive(Debug, Clone, PartialEq)]
pub enum DocumentChange {
    /// The document is to be this one.
    Put(serde_json::Value),
    /// A merge patch of it (RFC 7396).
    Patch(serde_json::Value),
}

/// Change the UePolicySet of `supi` in the UDR (#2862, TS 29.519 §5.2.4.3): `change` is
/// given the document, `None` when there is none, and answers what to do, `None` for
/// nothing. `Ok` without a UDR too: there is nothing to keep then.
pub async fn pcf_udr_change_ue_policy_set(
    supi: &str,
    change: impl FnOnce(Option<&serde_json::Value>) -> Option<DocumentChange>,
) -> Result<(), UdrError> {
    let read = read_at_a_udr(supi, |udr| async move {
        pcf_udr_get_ue_policy_set_from(&udr, supi).await
    });
    let Some((udr, document)) = Box::pin(read).await? else {
        return Ok(());
    };
    let path = format!(
        "/nudr-dr/v2/policy-data/ues/{}/ue-policy-set",
        percent_encode(supi),
    );
    let request = match change(document.as_ref()) {
        None => return Ok(()),
        Some(DocumentChange::Put(document)) => {
            SbiRequest::put(&path).with_body(document.to_string(), "application/json")
        }
        Some(DocumentChange::Patch(patch)) => {
            SbiRequest::patch(&path).with_body(patch.to_string(), "application/merge-patch+json")
        }
    };
    let answer = tokio::time::timeout(UDR_CREATE_READ_TIMEOUT, udr_send(&udr, request))
        .await
        .map_err(|_| UdrError::NoAnswer("the UDR gave no answer in time".to_string()))?
        .map_err(|e| UdrError::unanswered("nudr-dr ue-policy-set change", &e))?;
    match answer.status {
        200..=299 => Ok(()),
        other => Err(UdrError::Other(format!(
            "the UDR answered the change of the ue-policy-set {other}"
        ))),
    }
}

/// Live-path bounded Nudr_DataRepository GET of the UE's provisioned UePolicySet
/// (TS 29.519 §5.4), returning the doc when provisioned. `Ok(None)` when nothing
/// is provisioned or no UDR is deployed (the E3 rule source then uses the static
/// default set); `Err` when the discovered UDR answered a 5xx (#1597) or gave no
/// answer (#1613).
pub async fn pcf_udr_ue_policy_set(supi: &str) -> Result<Option<serde_json::Value>, UdrError> {
    bounded_udr_read(supi, |udr| async move {
        pcf_udr_get_ue_policy_set_from(&udr, supi).await
    })
    .await
}

/// GET the UE's AmPolicyData (TS 29.519 §5.2.4, `policy-data/ues/{ueId}/am-data`) from an
/// already discovered UDR (#1261, #2864): `Ok(None)` only for a 404, `Err` for a failed
/// read. The errors do not carry the request URI, which names the subscriber.
pub async fn pcf_udr_get_am_policy_data_from(
    udr: &Producer,
    supi: &str,
) -> Result<Option<serde_json::Value>, UdrError> {
    let path = format!(
        "/nudr-dr/v2/policy-data/ues/{}/am-data",
        percent_encode(supi)
    );
    let resp = udr_send(udr, SbiRequest::get(&path))
        .await
        .map_err(|e| UdrError::unanswered("nudr-dr AM policy data GET", &e))?;
    match resp.status {
        200 => {
            let body = resp.http.content.ok_or("empty AM policy data body")?;
            serde_json::from_str(&body)
                .ok()
                .filter(serde_json::Value::is_object)
                .map(Some)
                .ok_or_else(|| "the AM policy data is not a JSON object".into())
        }
        404 => Ok(None),
        other => Err(UdrError::Status(other)),
    }
}

/// Bounded live-path read of the UE's AmPolicyData. `Ok(None)` when nothing is
/// provisioned or no UDR is deployed; `Err` when the discovered UDR answered a 5xx
/// (#1597) or gave no answer (#1613), so the caller does not decide from an outage.
pub async fn pcf_udr_am_policy_data(supi: &str) -> Result<Option<serde_json::Value>, UdrError> {
    bounded_udr_read(supi, |udr| async move {
        pcf_udr_get_am_policy_data_from(&udr, supi).await
    })
    .await
}

/// How a BSF binding deregistration ended (#1877).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BsfDeregistration {
    /// 2xx, or 404: the BSF does not hold it, the state wanted.
    Delivered,
    /// A 4xx a retry cannot change (R27 on #1976): not retried.
    Refused(u16),
    /// No BSF discovered, no answer, a 5xx or a refused token: worth retrying.
    Failed(String),
}

/// Nbsf_Management_Deregister (TS 29.521 §5.2.2.3) of `binding_id`.
///
/// This PCF names the BSF also when the SCP does the discovery (#2931): a binding, and a
/// query for it, are to come to the same BSF each time.
pub async fn pcf_deregister_bsf_binding(binding_id: &str) -> BsfDeregistration {
    let ep = match pcf_discover_endpoint("BSF", "nbsf-management").await {
        Ok(Some(ep)) => ep,
        Ok(None) => return BsfDeregistration::Failed("no BSF discovered".to_string()),
        Err(e) => return BsfDeregistration::Failed(e),
    };
    let client = client_for(&ep, NfType::Bsf);
    let path = format!("/nbsf-management/v1/pcfBindings/{binding_id}");
    match client.delete(&path).await {
        Ok(resp) if resp.is_success() || resp.status == 404 => BsfDeregistration::Delivered,
        Ok(resp) if (resp.status == 401 || resp.status == 403) && resp.is_bearer_refusal() => {
            BsfDeregistration::Failed(format!("token refused ({})", resp.status))
        }
        Ok(resp) if (400..500).contains(&resp.status) => BsfDeregistration::Refused(resp.status),
        Ok(resp) => BsfDeregistration::Failed(format!("status {}", resp.status)),
        Err(e) => BsfDeregistration::Failed(format!("nbsf-management delete failed: {e}")),
    }
}

// --- Wave-6 E4: UE-policy (URSP) delivery via Namf_Communication N1N2 ---

/// contentId of the binary UPDP part inside the multipart/related N1N2
/// request. Referenced by `n1MessageContent.contentId` (TS 29.500 §6.1.2.3).
const UPDP_CONTENT_ID: &str = "updp-pdu";

/// The path every UE-policy callback this PCF hands out sits under (TS 29.518
/// §6.1.6.2.8 and the N1N2 / event-exposure callbacks), followed by
/// `/{polAssoId}/{segment}/{token}` ([`ue_policy_callback_uri`], #1518). One constant
/// shared by the URI builder and the router arm, so the URI the AMF is told about is
/// one this PCF actually serves — a subscription naming a path nothing serves is
/// invisible until it fires.
pub const UE_POLICY_N1N2_FAILURE_PATH_PREFIX: &str = "/npcf-ue-policy-control/v1/notify";

/// Build pcfd's production `Namf_Communication_N1N2MessageTransfer` request
/// carrying a UE policy container (TS 29.518 §5.2.2.3.1; TS 29.525 §4.2.2.2:
/// the PCF delivers UE policies via N1N2MessageTransfer). Root JSON =
/// `n1MessageContainer{n1MessageClass:"UPDP", n1MessageContent{contentId}}`;
/// the MANAGE UE POLICY COMMAND (`updp_pdu`) is the binary part. Kept as a
/// standalone builder so both the delivery task and the strict-peer test
/// (against amfd's REAL handler) use identical bytes.
///
/// `failure_uri` becomes `n1n2FailureTxfNotifURI` (TS 29.518 §5.2.2.3.1): the AMF
/// reports the delivery outcome there ASYNCHRONOUSLY instead of the transfer just
/// failing. #92: omitting it meant a CM-IDLE UE produced a synchronous 504 and
/// nothing else — the PCF learned the UE was unreachable but never learned it had
/// become reachable. The member is OMITTED rather than sent empty when the PCF has
/// no self-identity to advertise: an empty URI is not a URI, and amfd would POST
/// the failure notification into it.
pub fn build_ue_policy_n1n2_request(
    supi: &str,
    updp_pdu: &[u8],
    failure_uri: Option<&str>,
) -> nextgcore_sbi::message::SbiRequest {
    use nextgcore_sbi::message::SbiPart;
    let mut body = serde_json::json!({
        "n1MessageContainer": {
            "n1MessageClass": "UPDP",
            "n1MessageContent": { "contentId": UPDP_CONTENT_ID }
        }
    });
    if let Some(uri) = failure_uri {
        if let Some(obj) = body.as_object_mut() {
            obj.insert(
                "n1n2FailureTxfNotifURI".to_string(),
                serde_json::Value::String(uri.to_string()),
            );
        }
    }
    SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"))
        .with_json_body(&body)
        .expect("n1n2 UPDP root JSON serializes")
        .with_part(SbiPart::with_content(
            UPDP_CONTENT_ID,
            // 5GS NAS message media type (TS 29.500 Table 6.1.2.3-1).
            "application/vnd.3gpp.5gnas",
            bytes::Bytes::copy_from_slice(updp_pdu),
        ))
}

/// Discover the SERVING AMF and POST the UE policy container over
/// `Namf_Communication_N1N2MessageTransfer` (multipart/related, class UPDP).
/// `Ok(())` when the AMF accepts the transfer (200/202 — delivery still awaits
/// the UE's MANAGE UE POLICY COMPLETE, item E6); `Err` on no reachable AMF or
/// a non-2xx (e.g. 504 UE_NOT_REACHABLE), which the caller records as
/// `DeliveryState::Failed` (fail-closed — never a fake `Delivered`).
///
/// #92: AMF discovery is by the association's stored `guami`/`servingNfId`
/// (TS 29.525 §4.2.2.2), not by NF type alone. The E4 risk note this doc used to
/// carry — "for multi-AMF, the PolicyAssociationRequest `guami`/`servingNfId` must
/// be honoured … that is flagged, not solved here" — is now solved; see
/// `resolve_serving_amf` for the selection rule and the logged fallback.
pub async fn pcf_deliver_ue_policy(
    pol_asso_id: &str,
    supi: &str,
    updp_pdu: &[u8],
) -> Result<(), String> {
    let Some(ep) = resolve_serving_amf(pol_asso_id, "deliver").await? else {
        return Err("no AMF reachable (NRF discovery found no namf-comm endpoint)".into());
    };
    let client = client_for(&ep, NfType::Amf);
    let req = build_ue_policy_n1n2_request(
        supi,
        updp_pdu,
        ue_policy_n1n2_failure_uri(pol_asso_id).as_deref(),
    );
    let resp = client
        .send_request(req)
        .await
        .map_err(|e| format!("namf-comm N1N2MessageTransfer failed: {e}"))?;
    match resp.status {
        200 | 202 => Ok(()),
        other => Err(format!(
            "namf-comm N1N2MessageTransfer returned status {other}"
        )),
    }
}

/// This PCF's `n1n2FailureTxfNotifURI` for an association (#92, TS 29.518
/// §6.1.6.2.8). `None` when the PCF self-identity was never published (no
/// config) — the member is then omitted rather than advertising an address the
/// AMF cannot reach.
///
/// Scheme-derived like every other callback URI this daemon advertises (#92
/// criterion 5): a hardcoded `http://` under a TLS listener is a URI no peer can
/// connect to, and the failure presents on the AMF side with nothing pointing back
/// at the PCF's own request.
pub fn ue_policy_n1n2_failure_uri(pol_asso_id: &str) -> Option<String> {
    ue_policy_callback_uri(pol_asso_id, crate::ue_policy::UePolicyCallback::N1n2Failure)
}

/// The URI of `callback` for association `pol_asso_id` (#1518):
/// `{apiRoot}{UE_POLICY_N1N2_FAILURE_PATH_PREFIX}/{polAssoId}/{segment}/{token}`, with
/// the association's token for that callback. `None` when the PCF self-identity was
/// never published, or the association is gone (it was deleted while its delivery
/// ran): no URI is handed out that this PCF would answer 404.
pub fn ue_policy_callback_uri(
    pol_asso_id: &str,
    callback: crate::ue_policy::UePolicyCallback,
) -> Option<String> {
    let info = pcf_self_info()?;
    let path = ue_policy_callback_path(pol_asso_id, callback)?;
    Some(format!(
        "{}://{}{path}",
        advertised_sbi_scheme(),
        nextgcore_sbi::uri_encode::uri_authority(&info.sbi_addr, info.sbi_port),
    ))
}

/// The path of [`ue_policy_callback_uri`]: `None` when the association is gone.
pub fn ue_policy_callback_path(
    pol_asso_id: &str,
    callback: crate::ue_policy::UePolicyCallback,
) -> Option<String> {
    let assoc = crate::ue_policy::ue_policy_find(pol_asso_id)?;
    Some(format!(
        "{UE_POLICY_N1N2_FAILURE_PATH_PREFIX}/{pol_asso_id}/{}/{}",
        callback.segment(),
        assoc.callback_tokens.get(callback).as_str(),
    ))
}

// --- Wave-6 E6: N1N2MessageSubscribe for the UE-policy delivery-result loop --

/// Subscribe to the AMF's uplink UE-policy (`n1MessageClass == "UPDP"`)
/// notifications for `supi` (TS 29.518 §5.2.2.6 N1N2MessageSubscribe; TS 29.525
/// §4.2.2.2 subscribe-BEFORE-transfer order): the AMF will POST an
/// `N1MessageNotify` to `callback_uri` when the UE returns a MANAGE UE POLICY
/// COMPLETE/REJECT. Returns the AMF-minted `n1n2NotifySubscriptionId` (from the
/// response body or the Location header) on 201; `Ok(None)` when no AMF is
/// reachable; `Err` on a non-2xx. The subscription is per-UE and bound to the
/// UE context lifetime at the AMF.
///
/// #92: the subscription goes to the SERVING AMF, selected from the association's
/// stored `guami`/`servingNfId`. It must be the same AMF the transfer goes to: a
/// subscription on AMF A and a delivery on AMF B is a delivery whose COMPLETE has
/// nowhere to arrive, so the association falls to `Failed` on T3501 with no
/// indication that the two legs disagreed.
pub async fn pcf_subscribe_ue_policy_notify(
    pol_asso_id: &str,
    supi: &str,
    callback_uri: &str,
) -> Result<Option<String>, String> {
    let Some(ep) = resolve_serving_amf(pol_asso_id, "subscribe").await? else {
        return Ok(None);
    };
    let client = client_for(&ep, NfType::Amf);
    // UeN1N2InfoSubscriptionCreateData (TS29518_Namf_Communication.yaml): the
    // (n1MessageClass, n1NotifyCallbackUri) pair — the AMF fail-closed-rejects a
    // half-pair (Wave-6 A3).
    let body = serde_json::json!({
        "n1MessageClass": "UPDP",
        "n1NotifyCallbackUri": callback_uri,
    });
    let path = format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages/subscriptions");
    let resp = client
        .post_json(&path, &body)
        .await
        .map_err(|e| format!("N1N2MessageSubscribe failed: {e}"))?;
    match resp.status {
        200 | 201 => {
            let id = resp
                .http
                .content
                .as_deref()
                .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
                .and_then(|v| {
                    v.get("n1n2NotifySubscriptionId")
                        .and_then(|b| b.as_str())
                        .map(str::to_string)
                })
                .or_else(|| {
                    resp.http
                        .get_header("location")
                        .and_then(|loc| loc.rsplit('/').next())
                        .map(str::to_string)
                });
            Ok(id)
        }
        other => Err(format!("N1N2MessageSubscribe returned status {other}")),
    }
}

/// Unsubscribe a previously created UE-policy N1N2 notification
/// (`DELETE .../n1-n2-messages/subscriptions/{subscriptionId}`, TS 29.518
/// §5.2.2.7), called on association delete. `Ok(true)` on 204/200.
///
/// #92: targets the serving AMF like the other two legs, and takes the
/// association's GUAMI as an argument rather than reading the store — the delete
/// path has already REMOVED the association by the time it unsubscribes (it
/// captures the subscription id first, precisely because of that), so a store read
/// here would always miss and every unsubscribe would fall back to the first
/// endpoint. Deleting a subscription at the wrong AMF gets a 404 and leaves the
/// real one to be reaped by UE-context expiry.
pub async fn pcf_unsubscribe_ue_policy_notify(
    supi: &str,
    subscription_id: &str,
    guami: Option<&ue_policy::AmfGuami>,
    serving_nf_id: Option<&str>,
) -> Result<bool, String> {
    let Some((ep, selection)) =
        pcf_discover_amf_endpoint("namf-comm", guami, serving_nf_id).await?
    else {
        return Ok(false);
    };
    if selection.is_targeted() {
        log::info!(
            "[{ue}] UE policy unsubscribe: serving AMF {}:{} selected by {}",
            ep.host,
            ep.port,
            selection.reason(),
            ue = log_ue(supi)
        );
    } else {
        log::warn!(
            "[{ue}] UE policy unsubscribe: falling back to AMF {}:{} — {}",
            ep.host,
            ep.port,
            selection.reason(),
            ue = log_ue(supi)
        );
    }
    let client = client_for(&ep, NfType::Amf);
    let path =
        format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages/subscriptions/{subscription_id}");
    let resp = client
        .delete(&path)
        .await
        .map_err(|e| format!("N1N2MessageUnSubscribe failed: {e}"))?;
    Ok(resp.status == 204 || resp.status == 200)
}

// --- #92: Namf_EventExposure CONNECTIVITY_STATE_REPORT for the reachability retry -

/// Subscribe to the serving AMF's `CONNECTIVITY_STATE_REPORT` for `supi` (#92,
/// TS 29.518 §5.3.2.2.2 `Namf_EventExposure_Subscribe`), so the AMF pushes the UE's
/// CM-state transitions to this PCF and a UE-policy delivery parked on a CM-IDLE
/// failure can be retried when the UE returns to CM-CONNECTED (TS 23.502 §4.2.4.3).
///
/// This is the missing wake-up source #92 names: before it, the AMF's synchronous
/// 504 UE_NOT_REACHABLE was the last thing the PCF ever heard about that UE, and
/// only the blind T3501 timer would re-try — on a fixed schedule unrelated to
/// whether the UE had actually come back.
///
/// Returns the AMF-minted `subscriptionId` on 201; `Ok(None)` when no AMF is
/// reachable; `Err` on a non-2xx. `immediateFlag` is deliberately NOT set: the PCF
/// already knows the UE is idle (that is why it is here), so asking for the current
/// state would only race the transition it is waiting for.
pub async fn pcf_subscribe_amf_connectivity_state(
    pol_asso_id: &str,
    supi: &str,
    callback_uri: &str,
) -> Result<Option<String>, String> {
    let Some(ep) = resolve_serving_amf(pol_asso_id, "connectivity-subscribe").await? else {
        return Ok(None);
    };
    let client = client_for(&ep, NfType::Amf);
    // AmfEventSubscription (TS 29.518 Table 6.2.6.2.3-1): eventNotifyUri,
    // notifyCorrelationId, nfId and a non-empty eventList are all mandatory — amfd's
    // handler fail-closed-rejects a body missing any of them. The correlation id is
    // the association, so a notification can be tied back to the parked delivery even
    // if the path were ever to lose it.
    let nf_id = pcf_self_info()
        .map(|i| i.nf_instance_id.clone())
        .unwrap_or_default();
    let body = serde_json::json!({
        "subscription": {
            "eventList": [{ "type": "CONNECTIVITY_STATE_REPORT" }],
            "eventNotifyUri": callback_uri,
            "notifyCorrelationId": pol_asso_id,
            "nfId": nf_id,
            "supi": supi,
        }
    });
    let resp = client
        .post_json("/namf-evts/v1/subscriptions", &body)
        .await
        .map_err(|e| format!("Namf_EventExposure_Subscribe failed: {e}"))?;
    match resp.status {
        200 | 201 => Ok(resp
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
            .and_then(|v| {
                v.get("subscriptionId")
                    .and_then(|s| s.as_str())
                    .map(str::to_string)
            })
            .or_else(|| {
                resp.http
                    .get_header("location")
                    .and_then(|loc| loc.rsplit('/').next())
                    .map(str::to_string)
            })),
        other => Err(format!(
            "Namf_EventExposure_Subscribe returned status {other}"
        )),
    }
}

/// Delete a `CONNECTIVITY_STATE_REPORT` subscription at the serving AMF (#92,
/// TS 29.518 §5.3.2.4.2), called from the association delete leg. `Ok(true)` on
/// 204/200.
///
/// Takes the GUAMI explicitly for the same reason
/// [`pcf_unsubscribe_ue_policy_notify`] does: the association is already removed by
/// the time the delete leg unsubscribes.
pub async fn pcf_unsubscribe_amf_connectivity_state(
    supi: &str,
    subscription_id: &str,
    guami: Option<&ue_policy::AmfGuami>,
    serving_nf_id: Option<&str>,
) -> Result<bool, String> {
    let Some((ep, _)) = pcf_discover_amf_endpoint("namf-comm", guami, serving_nf_id).await? else {
        return Ok(false);
    };
    let client = client_for(&ep, NfType::Amf);
    let resp = client
        .delete(&format!("/namf-evts/v1/subscriptions/{subscription_id}"))
        .await
        .map_err(|e| format!("Namf_EventExposure unsubscribe failed: {e}"))?;
    log::debug!(
        "[{supi}] UE policy: CONNECTIVITY_STATE_REPORT unsubscribe -> {}",
        resp.status
    );
    Ok(resp.status == 204 || resp.status == 200)
}

/// This PCF's advertised identity for Nbsf_Management PcfBinding bodies
/// (WSB-1/H2): SBI address information (TS 29.521 `pcfIpEndPoints`, shaped as
/// TS 29.510 IpEndPoint), the optional configured FQDN (`pcfFqdn` — never
/// invented when absent), and the NRF NF instance id (`pcfId`).
#[derive(Debug, Clone)]
pub struct PcfSelfInfo {
    /// Advertised (routable) SBI IPv4 address, same value the NRF NFProfile
    /// advertises in `ipv4Addresses`.
    pub sbi_addr: String,
    /// Advertised SBI port.
    pub sbi_port: u16,
    /// Optional configured FQDN (`pcf.sbi.server[0].fqdn` in pcf.yaml).
    pub fqdn: Option<String>,
    /// NF instance id (UUID) registered with the NRF; emitted as `pcfId`.
    pub nf_instance_id: String,
}

/// Process-global PCF self identity, set once in `main` after config parse
/// (before any PDU session can register a binding).
static PCF_SELF_INFO: std::sync::OnceLock<PcfSelfInfo> = std::sync::OnceLock::new();

/// Publish the PCF's advertised identity (set-once; later calls are ignored
/// and return `false`).
pub fn pcf_self_info_set(info: PcfSelfInfo) -> bool {
    PCF_SELF_INFO.set(info).is_ok()
}

/// The self identity for `sbi`: its advertised host, never the bind (#1312). `None`
/// when the bind is a wildcard with nothing to advertise, so no URI is ever built
/// on `0.0.0.0` / `::`.
pub fn pcf_self_info_for(
    sbi: &nextgcore_core::sockaddr::SbiEndpoint,
    fqdn: Option<String>,
    nf_instance_id: String,
) -> Option<PcfSelfInfo> {
    Some(PcfSelfInfo {
        sbi_addr: sbi.advertise.clone()?,
        sbi_port: sbi.port,
        fqdn,
        nf_instance_id,
    })
}

/// #2157: the `resourceUri` a test should expect the PCF to emit for `path`:
/// the complete URI (`{apiRoot}{path}`, TS 29.501 §4.4.1) once an identity is
/// published, else the bare path.
///
/// [`PCF_SELF_INFO`] is set-once, and
/// `a_binding_that_lands_after_its_policy_went_is_deregistered_1877` publishes
/// it (the BSF binding needs it), so it cannot be cleared again. Tests that
/// pinned the bare path failed whenever they ran after that one: 2 under
/// shuffle seed 7, 7 under 42. The expectation follows the global instead. It
/// is checked against an independent spelling: with no identity it is exactly
/// `path`; with one it is `http://` + host + `:` + port + `path`.
///
/// #2214: the scheme is pinned, not "http or https". It is the one this PCF
/// advertises (`advertised_sbi_scheme`, #92), and in the unit-test binary
/// that is `http`: only `run` turns TLS on (`set_sbi_tls_active`). The helper
/// asserts that premise too, so a test that ever turns TLS on fails here,
/// naming the reason, instead of being matched by the wrong scheme.
#[cfg(test)]
pub(crate) fn expected_resource_uri_for_test(path: &str) -> String {
    expected_resource_uri_with(pcf_self_info(), &pcf_resource_uri(path), path)
}

/// [`expected_resource_uri_for_test`]'s checks of `uri` against `info`, apart
/// from the set-once global (#2237): the plaintext premise is asserted on every
/// call, and both branches are tested in every order
/// (`the_resource_uri_expectation_checks_both_branches_2237`), not only when a
/// sibling test has happened to publish an identity first.
#[cfg(test)]
fn expected_resource_uri_with(info: Option<&PcfSelfInfo>, uri: &str, path: &str) -> String {
    assert!(
        !SBI_TLS_ACTIVE.load(std::sync::atomic::Ordering::Relaxed),
        "the unit tests advertise plaintext SBI; a test turned TLS on"
    );
    match info {
        None => assert_eq!(uri, path),
        Some(info) => {
            let host = info.fqdn.as_deref().unwrap_or(&info.sbi_addr);
            assert_eq!(
                uri,
                format!("http://{host}:{}{path}", info.sbi_port),
                "the apiRoot of {info:?} followed by {path}"
            );
        }
    }
    uri.to_string()
}

/// The path in `location`, a `Location` of this PCF: a request of these tests goes to the
/// router, which is given paths. Fails when it is not the whole URI of that path.
#[cfg(test)]
pub(crate) fn path_of_location_for_test(location: &str) -> String {
    let path = &location[location.find("/npcf-").expect("a path of a PCF")..];
    assert_eq!(location, expected_resource_uri_for_test(path));
    path.to_string()
}

/// The published PCF identity, if `main` (or a test) has set it.
pub fn pcf_self_info() -> Option<&'static PcfSelfInfo> {
    PCF_SELF_INFO.get()
}

/// This PCF's `{apiRoot}` (TS 29.501 §4.4.1): scheme, "://", and the authority,
/// whose host "should be represented by the operator specific FQDN". So it is the
/// configured FQDN when there is one, else the advertised address, with the
/// port.
pub fn pcf_api_root_for(info: &PcfSelfInfo) -> String {
    let host = info.fqdn.as_deref().unwrap_or(&info.sbi_addr);
    // An IPv6 address is bracketed (RFC 3986 §3.2.2).
    format!(
        "{}://{}",
        advertised_sbi_scheme(),
        nextgcore_sbi::uri_encode::uri_authority(host, info.sbi_port)
    )
}

/// The resource URI of a resource this PCF serves at `path`
/// (`/<apiName>/<apiVersion>/...`), as the `resourceUri` of a notification or a
/// PolicyUpdate carries it (#1277).
///
/// TS 29.501 §4.4.1 makes an absolute resource URI `{apiRoot}/<apiName>/...`, and
/// the TS 29.507 / TS 29.512 / TS 29.525 notes say a consumer may use "either the
/// complete resource URI included in the resourceUri attribute or the
/// apiSpecificResourceUriPart component" of it, so the attribute is the complete
/// URI. Before, it was the bare path. Without a published identity (a unit test
/// that never ran `main`) there is no apiRoot to give, and the path is returned.
pub fn pcf_resource_uri(path: &str) -> String {
    match pcf_self_info() {
        Some(info) => format!("{}{path}", pcf_api_root_for(info)),
        None => path.to_string(),
    }
}

/// The `Location` of a resource that this PCF created at `path` (#4145): its whole URI, as
/// [`pcf_resource_uri`] gives it, or `path` where that would be https with an IP address
/// ([`nextgcore_sbi::uri_encode::created_location`]).
pub fn pcf_location(path: &str) -> String {
    use nextgcore_sbi::types::UriScheme::{Http, Https};
    let Some(info) = pcf_self_info() else {
        return path.to_string();
    };
    let scheme = match SBI_TLS_ACTIVE.load(std::sync::atomic::Ordering::Relaxed) {
        true => Https,
        false => Http,
    };
    let host = info.fqdn.as_deref().unwrap_or(&info.sbi_addr);
    nextgcore_sbi::uri_encode::created_location((scheme, host, info.sbi_port), path)
}

/// Deregister a session's BSF binding (best-effort, spawned).
pub fn pcf_sess_deregister_bsf_binding(binding_id: String) {
    if binding_id.is_empty() {
        return;
    }
    #[cfg(test)]
    BSF_DEREGISTRATIONS_FOR_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(binding_id.clone());
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        crate::bsf_reconcile::park(&binding_id);
        return;
    };
    handle.spawn(end_bsf_binding(binding_id));
}

/// Deregister `binding_id` at the BSF; what fails is retried by [`crate::bsf_reconcile`].
pub(crate) async fn end_bsf_binding(binding_id: String) {
    match pcf_deregister_bsf_binding(&binding_id).await {
        BsfDeregistration::Delivered => {
            log::info!("PCF binding {binding_id} deregistered from BSF")
        }
        BsfDeregistration::Refused(status) => log::warn!(
            "BSF refused the deregistration of binding {binding_id} ({status}); not retried"
        ),
        // #1877: retried until the BSF takes it, rather than left there.
        BsfDeregistration::Failed(why) => {
            log::warn!("BSF binding {binding_id} deregistration failed ({why}); parked");
            crate::bsf_reconcile::park(&binding_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #2919: what the PCF keeps at a BSF is found again there: of equal BSFs the same
    /// one is taken, in whatever order the NRF lists them, and priority goes first.
    #[test]
    fn the_same_bsf_is_taken_each_time_2919() {
        let bsf = |id: &str, port: u16, priority: u16| {
            serde_json::json!({
                "nfInstanceId": id, "ipv4Addresses": ["192.0.2.1"], "priority": priority,
                "nfServices": [{ "serviceName": "nbsf-management",
                                 "ipEndPoints": [{ "port": port }] }]
            })
        };
        let taken = |listed: [serde_json::Value; 2]| {
            parse_first_endpoint(
                &serde_json::json!({ "nfInstances": listed }),
                "nbsf-management",
            )
            .map(|ep| ep.port)
        };
        assert_eq!(taken([bsf("a", 1, 1), bsf("b", 2, 1)]), Some(1));
        assert_eq!(taken([bsf("b", 2, 1), bsf("a", 1, 1)]), Some(1));
        assert_eq!(taken([bsf("a", 1, 3), bsf("b", 2, 1)]), Some(2));
    }

    /// #3529: UDRs with the data of the same subscribers have one subscription.
    #[test]
    fn whose_data_a_udr_has_is_its_group_or_its_ranges_3529() {
        use serde_json::json;
        let of = |info: serde_json::Value| {
            let mut udr = json!({"nfInstanceId": "a", "nfType": "UDR", "ipv4Addresses": ["192.0.2.1"],
                "nfServices": [{"serviceName": "nudr-dr", "ipEndPoints": [{"port": 80}]}]});
            for (name, value) in info.as_object().expect("an object") {
                udr[name] = value.clone();
            }
            listed_udrs(&json!({ "nfInstances": [udr] }))[0].whose_policy_data()
        };
        let range = |start: &str, end: &str| json!({"start": start, "end": end});
        let supis = |ranges: serde_json::Value| of(json!({"udrInfo": {"supiRanges": ranges}}));
        let (low, high) = (range("1", "4"), range("5", "8"));

        let everybody = of(json!({}));
        assert_eq!(everybody, Some(BTreeSet::new()));
        // Only what it has policies of counts.
        let sets = |sets: &[&str]| json!({"groupId": "g1", "supportedDataSets": sets});
        for other in [&["SUBSCRIPTION"][..], &["APPLICATION", "P_BDT"]] {
            assert_eq!(of(json!({"udrInfo": sets(other)})), None, "{other:?}");
            let two = json!({"udrInfo": sets(other), "udrInfoList": {"1": {"groupId": "g2"}}});
            assert_eq!(of(two), of(json!({"udrInfo": {"groupId": "g2"}})));
        }
        for policy in [&[][..], &["POLICY"], &["SUBSCRIPTION", "P_UE"]] {
            let g1 = of(json!({"udrInfo": {"groupId": "g1"}}));
            assert_eq!(of(json!({"udrInfo": sets(policy)})), g1, "{policy:?}");
        }
        for info in [
            json!({}),
            json!({"supiRanges": []}),
            json!({"supportedDataSets": ["POLICY"]}),
        ] {
            assert_eq!(of(json!({ "udrInfo": info })), everybody);
        }
        let g1 = of(json!({"udrInfo": {"groupId": "g1"}}));
        assert_eq!(
            g1,
            of(json!({"udrInfo": {"groupId": "g1", "supiRanges": [low]}}))
        );
        assert_eq!(g1, of(json!({"udrInfoList": {"1": {"groupId": "g1"}}})));
        let g2 = of(json!({"udrInfo": {"groupId": "g2"}}));
        let both = of(json!({"udrInfoList": {"1": {"groupId": "g1"}, "2": {"groupId": "g2"}}}));
        let first = supis(json!([low]));
        assert_eq!(supis(json!([low, high])), supis(json!([high, low])));
        let pattern = supis(json!([{"pattern": "^imsi-1$"}]));
        let gpsis = of(json!({"udrInfo": {"gpsiRanges": [low]}}));
        let all = [
            everybody,
            g1,
            g2,
            both,
            first,
            supis(json!([low, high])),
            pattern,
            gpsis,
        ];
        let different: BTreeSet<_> = all.iter().collect();
        assert_eq!(different.len(), all.len(), "{all:?}");
    }

    /// #2862: the reason of a failed read or write is logged, and its URI names the UE.
    #[test]
    fn a_ue_policy_read_or_write_that_fails_does_not_name_the_ue_2862() {
        let uri = "/nudr-dr/v2/policy-data/ues/imsi-001010000002862/ue-policy-set";
        let error = nextgcore_sbi::error::SbiError::ClientError(uri.to_string());
        let why = UdrError::unanswered("change", &error).to_string();
        assert!(why.contains("transport") && !why.contains("imsi"), "{why}");
    }

    /// #2237 (R45 on #2233): the resource-URI expectation's checks run in every
    /// order, not only after a sibling published the PCF identity: with none,
    /// the bare path; with one, `http://` + host + port + path, the FQDN when
    /// there is one; and a TLS listener (an `https` apiRoot) is refused.
    ///
    /// REVERT-VERIFIED: with the helper's scheme check accepting `https`
    /// ("the apiRoot of .."), the https case does not panic and this fails.
    #[test]
    fn the_resource_uri_expectation_checks_both_branches_2237() {
        let path = "/npcf-smpolicycontrol/v1/sm-policies/7";
        let info = PcfSelfInfo {
            sbi_addr: "10.0.0.7".to_string(),
            sbi_port: 7777,
            fqdn: None,
            nf_instance_id: "pcf-2237".to_string(),
        };
        let named = PcfSelfInfo {
            fqdn: Some("pcf.example.org".to_string()),
            ..info.clone()
        };
        assert_eq!(expected_resource_uri_with(None, path, path), path);
        let plain = format!("http://10.0.0.7:7777{path}");
        assert_eq!(expected_resource_uri_with(Some(&info), &plain, path), plain);
        let fqdn = format!("http://pcf.example.org:7777{path}");
        assert_eq!(expected_resource_uri_with(Some(&named), &fqdn, path), fqdn);
        let tls = format!("https://10.0.0.7:7777{path}");
        let refused =
            std::panic::catch_unwind(|| expected_resource_uri_with(Some(&info), &tls, path));
        assert!(
            refused.is_err(),
            "an https apiRoot is not the plaintext one"
        );
    }

    // ── #193: the boot-time SM policy termination reaches the SMF ──

    /// The wire assertion for #193's PCF half: a salvaged association produces a
    /// real `POST {notificationUri}/terminate` carrying a `TerminationNotification`
    /// (TS 29.512 §4.2.4), not a log line.
    ///
    /// `spawn_notification` is fire-and-forget, so the stub SMF counts arrivals and
    /// the test waits for one with a bounded poll rather than sleeping a fixed
    /// interval.
    ///
    /// Drives `notify_unrestorable_associations` with its own batch rather than the
    /// process-global queue: see that function's doc for the race this and its
    /// sibling used to lose (#368).
    #[tokio::test]
    async fn boot_terminates_an_unrestorable_association_toward_the_smf() {
        use nextgcore_sbi::message::{SbiRequest as Req, SbiResponse as Resp};
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        // Plaintext loopback SMF: declare the dev profile rather than inherit it.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let hits = Arc::new(AtomicUsize::new(0));
        let bodies: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_hits = Arc::clone(&hits);
        let sink_bodies = Arc::clone(&bodies);
        let (smf, smf_addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: Req| {
                let hits = Arc::clone(&sink_hits);
                let bodies = Arc::clone(&sink_bodies);
                async move {
                    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                    if req.header.method == "POST" && path.ends_with("/terminate") {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(c) = req.http.content.as_deref() {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(c) {
                                if let Ok(mut b) = bodies.lock() {
                                    b.push(v);
                                }
                            }
                        }
                        return Resp::with_status(204);
                    }
                    Resp::with_status(404)
                }
            })
            .await;
        let notif_uri = format!(
            "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/193",
            smf_addr.port()
        );

        // The shape `restore_from` produces from a record it could not type.
        let (notified, unnotifiable) =
            notify_unrestorable_associations(vec![crate::context::UnrestorableAssociation {
                sm_policy_id: Some("pol-193-wire".to_string()),
                notification_uri: Some(notif_uri.clone()),
                consumer: None,
                reason: "policy association could not be restored: test".to_string(),
            }]);
        assert_eq!((notified, unnotifiable), (1, 0));

        // Bounded wait for the spawned POST rather than a fixed sleep.
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while hits.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let seen = hits.load(Ordering::SeqCst);
        let seen_bodies = bodies.lock().expect("bodies").clone();
        smf.stop().await.expect("stop stub SMF");

        assert_eq!(
            seen, 1,
            "the SMF must receive a terminate for an association the PCF cannot serve"
        );
        assert_eq!(
            seen_bodies[0]["resourceUri"],
            expected_resource_uri_for_test("/npcf-smpolicycontrol/v1/sm-policies/pol-193-wire"),
            "TS 29.512 TerminationNotification names the resource the SMF holds, body was {:?}",
            seen_bodies[0]
        );
        assert_eq!(
            seen_bodies[0]["cause"], "UNSPECIFIED",
            "no enumerated cause describes 'the producer lost its own record'"
        );
    }

    /// A queued association with no salvageable pair sends nothing and is counted
    /// as unreachable, rather than appearing to have been terminated.
    #[tokio::test]
    async fn boot_counts_an_association_with_no_callback_as_unreachable() {
        let (notified, unnotifiable) =
            notify_unrestorable_associations(vec![crate::context::UnrestorableAssociation {
                sm_policy_id: Some("pol-193-mute".to_string()),
                notification_uri: None,
                consumer: None,
                reason: "policy association could not be restored: test".to_string(),
            }]);
        assert_eq!((notified, unnotifiable), (0, 1));
    }

    /// A batch carrying both shapes is counted per entry, not per batch.
    ///
    /// This is also the deterministic demonstration of the #368 flake: `(1, 1)` is
    /// exactly what the drain returned when the two tests above raced, because each
    /// had queued one entry into the same process-global `Vec` and whichever drained
    /// first got both. The one expecting `(1, 0)` then saw this value and the one
    /// expecting `(0, 1)` drained an empty queue and saw `(0, 0)` -- which is why
    /// both failed in the same run rather than in different ones.
    #[tokio::test]
    async fn a_mixed_batch_is_counted_per_entry() {
        let (notified, unnotifiable) = notify_unrestorable_associations(vec![
            crate::context::UnrestorableAssociation {
                sm_policy_id: Some("pol-368-a".to_string()),
                notification_uri: Some("http://127.0.0.1:1/nsmf-callback/v1/x".to_string()),
                consumer: None,
                reason: "policy association could not be restored: test".to_string(),
            },
            crate::context::UnrestorableAssociation {
                sm_policy_id: Some("pol-368-b".to_string()),
                notification_uri: None,
                consumer: None,
                reason: "policy association could not be restored: test".to_string(),
            },
        ]);
        assert_eq!(
            (notified, unnotifiable),
            (1, 1),
            "one salvageable pair is terminated and one unsalvageable entry is counted"
        );
    }

    /// The wrapper's own wiring: `pcf_notify_unrestorable_associations` drains the
    /// process-global queue and a second call is a no-op.
    ///
    /// This is the ONLY test that touches that queue, and it must stay the only one:
    /// `take_unrestorable_associations` drains the whole `Vec`, so a sibling that
    /// queues concurrently is reported by whichever test drains first (#368). Assert
    /// behaviour through `notify_unrestorable_associations` instead, which takes its
    /// batch as an argument.
    ///
    /// Kept because a batch-function test cannot show that the wrapper reads the
    /// global at all -- delete this and the drain could be removed with every other
    /// test still green.
    #[tokio::test]
    async fn the_boot_notifier_drains_the_process_global_queue_once() {
        if let Ok(ctx) = crate::context::pcf_self().read() {
            ctx.queue_unrestorable_association_for_test(
                Some("pol-368-drain".to_string()),
                None,
                "policy association could not be restored: test".to_string(),
            );
        }
        assert_eq!(
            pcf_notify_unrestorable_associations(),
            (0, 1),
            "the wrapper must read the queue the restore path writes"
        );
        assert_eq!(
            pcf_notify_unrestorable_associations(),
            (0, 0),
            "the queue is drained, so a later boot does not re-terminate"
        );
    }

    #[test]
    fn test_sbi_server_config_default() {
        let config = SbiServerConfig::default();
        assert_eq!(config.addr, "127.0.0.1");
        assert_eq!(config.port, 7777);
        assert!(!config.tls_enabled);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn test_sbi_open_close_and_config() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Reset state
        SBI_SERVER_RUNNING.store(false, Ordering::SeqCst);

        // Open with default config
        let result = pcf_sbi_open(None).await;
        assert!(result.is_ok());
        assert!(pcf_sbi_is_running());

        // Try to open again - should fail
        let result = pcf_sbi_open(None).await;
        assert!(result.is_err());

        pcf_sbi_close().await;
        assert!(!pcf_sbi_is_running());

        // Open with custom config
        let config = SbiServerConfig {
            addr: "0.0.0.0".to_string(),
            port: 8080,
            tls_enabled: true,
            tls_cert: Some("/path/to/cert.pem".to_string()),
            tls_key: Some("/path/to/key.pem".to_string()),
            nrf_uri: None,
        };

        let result = pcf_sbi_open(Some(config)).await;
        assert!(result.is_ok());

        pcf_sbi_close().await;
    }

    /// #1479: the self instance and the NRF URI are readable the moment
    /// `pcf_sbi_open` returns, which is when `app.rs` reads them to register.
    ///
    /// On the current-thread runtime nothing else runs until this task yields, so
    /// this is the losing order of the EKS race made deterministic: publication
    /// from a spawned task has not happened yet at the read, and the PCF then ran
    /// unregistered for its whole life. The address and the NRF URI are unique to
    /// this test, so an instance or URI another test left in the process-global
    /// context cannot pass for this one.
    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)]
    async fn self_instance_and_nrf_uri_are_published_before_pcf_sbi_open_returns() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ctx = global_context();
        ctx.clear_nrf_uri().await;
        SBI_SERVER_RUNNING.store(false, Ordering::SeqCst);

        let nrf_uri = "http://nrf-1479.invalid:7777";
        let config = SbiServerConfig {
            addr: "192.0.2.147".to_string(),
            port: 7777,
            nrf_uri: Some(nrf_uri.to_string()),
            ..SbiServerConfig::default()
        };
        pcf_sbi_open(Some(config)).await.expect("pcf_sbi_open");

        // No yield between the open and these reads, as in app.rs.
        let published = ctx.get_self_instance().await;
        let published_nrf = ctx.get_nrf_uri().await;
        SBI_SERVER_RUNNING.store(false, Ordering::SeqCst);
        ctx.clear_nrf_uri().await;

        let instance = published.expect(
            "the self instance must be published before pcf_sbi_open returns; app.rs reads \
             it next and, without it, the PCF never registers with the NRF",
        );
        assert_eq!(
            instance.ipv4_addresses,
            vec!["192.0.2.147".to_string()],
            "the instance read must be the one this open built, not a leftover"
        );
        assert_eq!(
            published_nrf.as_deref(),
            Some(nrf_uri),
            "the --nrf-uri must be published before pcf_sbi_open returns, or \
             pcf_register_with_nrf finds none and skips registration"
        );
    }

    /// #1479: with no --nrf-uri, the open leaves a YAML-seeded NRF URI in place
    /// (that is how most deployments configure it), so the registration that
    /// follows still finds it. A guard on the fix's shape, not a reproduction:
    /// the spawned publication never cleared the URI either.
    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)]
    async fn pcf_sbi_open_without_a_cli_nrf_uri_keeps_the_yaml_one() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ctx = global_context();
        let yaml_uri = "http://nrf-yaml-1479.invalid:7777";
        ctx.set_nrf_uri(yaml_uri).await;
        SBI_SERVER_RUNNING.store(false, Ordering::SeqCst);

        pcf_sbi_open(Some(SbiServerConfig {
            nrf_uri: None,
            ..SbiServerConfig::default()
        }))
        .await
        .expect("pcf_sbi_open");
        let after = ctx.get_nrf_uri().await;
        SBI_SERVER_RUNNING.store(false, Ordering::SeqCst);
        ctx.clear_nrf_uri().await;

        assert_eq!(after.as_deref(), Some(yaml_uri));
    }

    #[test]
    fn test_parse_uri_host_port() {
        let (host, port) = parse_uri_host_port("http://127.0.0.1:7777").unwrap();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 7777);

        let (host, port) = parse_uri_host_port("https://nrf.example.com:443").unwrap();
        assert_eq!(host, "nrf.example.com");
        assert_eq!(port, 443);
    }

    /// #2315 review R2: the SMF's `ruleReports` (TS 29.512 `RuleReport`) as smfd
    /// sends them: in an Update, an array; in an UpdateNotify's 200 OK, an array of
    /// PartialSuccessReports each with one. An entry that is not a RuleReport is
    /// skipped; any other answer has none.
    #[test]
    fn the_smf_s_rule_reports_are_read_as_ts_29512_gives_them_2315() {
        let reports = serde_json::json!([
            { "pccRuleIds": ["A", "B"], "ruleStatus": "INACTIVE", "failureCode": "NO_QOS_FLOW_BOUND" },
            { "pccRuleIds": ["C"], "ruleStatus": "ACTIVE" },
            { "pccRuleIds": [], "ruleStatus": "INACTIVE" },
            { "ruleStatus": "INACTIVE" },
        ]);
        let want = vec![
            RuleReport {
                pcc_rule_ids: vec!["A".into(), "B".into()],
                rule_status: "INACTIVE".into(),
                failure_code: Some("NO_QOS_FLOW_BOUND".into()),
            },
            RuleReport {
                pcc_rule_ids: vec!["C".into()],
                rule_status: "ACTIVE".into(),
                failure_code: None,
            },
        ];
        assert_eq!(parse_rule_reports(&reports), want);
        assert!(parse_rule_reports(&serde_json::json!({ "A": {} })).is_empty());
        let answer = serde_json::json!([
            { "failureCause": "PCC_RULE_EVENT", "ruleReports": reports },
            { "failureCause": "POL_DEC_ERROR", "policyDecFailureReports": ["QOS_DECISION_ERROR"] },
        ]);
        assert_eq!(partial_success_rule_reports(&answer.to_string()), want);
        assert!(partial_success_rule_reports("").is_empty());
        assert!(partial_success_rule_reports("{}").is_empty());
    }

    /// #2315 review R2: an UpdateNotify the SMF answers 200 OK with a
    /// PartialSuccessReport (a rule it does not enforce) is delivered, and the report
    /// is logged at WARN with the rule, its status and why.
    ///
    /// REVERT-VERIFIED: with `record_notify_answer` a no-op, the WARN is not logged.
    #[tokio::test]
    async fn an_update_notify_s_partial_success_report_is_logged_2315() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        use nextgcore_sbi::message::{SbiRequest as Req, SbiResponse as Resp};
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        nextgcore_core::test_log::init();
        let watch = nextgcore_core::test_log::watch(
            "[sm_policy_id=pol-2315-r] SM policy update: the SMF reports PCC rule(s) [\"AF-1\"] \
             INACTIVE (NO_QOS_FLOW_BOUND)",
        );
        async fn stub_smf(_req: Req) -> Resp {
            Resp::with_status(200)
                .with_json_body(&serde_json::json!([{
                    "failureCause": "PCC_RULE_EVENT",
                    "ruleReports": [{
                        "pccRuleIds": ["AF-1"],
                        "ruleStatus": "INACTIVE",
                        "failureCode": "NO_QOS_FLOW_BOUND",
                    }],
                }]))
                .unwrap()
        }
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(
            SbiServerConfig::new(std::net::SocketAddr::from(([127, 0, 0, 1], addr.port()))),
            listener,
        );
        server.start(stub_smf).await.expect("start stub SMF");
        let uri = format!(
            "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/7",
            addr.port()
        );
        let body = serde_json::json!({
            "resourceUri": "http://pcf/npcf-smpolicycontrol/v1/sm-policies/pol-2315-r",
            "smPolicyDecision": {},
        });
        let (status, answer) = send_notification_post_answer(
            nextgcore_sbi::callback::Callback::NPCF_SM_POLICY_UPDATE,
            &uri,
            None,
            "/update",
            &body,
            NOTIFY_ANSWER_TIMEOUT,
        )
        .await
        .expect("answered");
        assert_eq!(status, 200);
        record_notify_answer("pol-2315-r", answer.as_deref(), "SM policy update");
        server.stop().await.ok();
        assert_eq!(watch.records().len(), 1, "{:?}", watch.records());
    }

    /// The notify callbacks are real HTTP POSTs: a stub "SMF" server on an
    /// ephemeral port receives POST {notificationUri}/update with the
    /// SmPolicyNotification body (bounded timeouts both directions).
    /// #2575: a failed policy notification never logs the consumer's callback
    /// token (smfd's `sm-policy-notify/{token}`). Each failure kind goes through
    /// `deliver_notification`, whose WARN lines are what is checked: no
    /// 8-character piece of the planted token appears in any captured record.
    ///
    /// REVERT-VERIFIED: with `{path}` or the client's `{e}` back in
    /// `send_notification_post_answer`'s error, the closed-port, timeout and
    /// invalid-URI arms fail here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_notification_never_logs_the_callback_token_2575() {
        use nextgcore_sbi::message::{SbiRequest as Req, SbiResponse as Resp};
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        nextgcore_core::test_log::init();
        const TOKEN: &str = "c0ffee5ecret7a1b2c3d4e";

        async fn answer_500(_req: Req) -> Resp {
            Resp::with_status(500)
        }
        async fn never_answer(_req: Req) -> Resp {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            Resp::with_status(204)
        }
        let (l500, a500) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let s500 = SbiServer::on_listener(
            SbiServerConfig::new(std::net::SocketAddr::from(([127, 0, 0, 1], a500.port()))),
            l500,
        );
        s500.start(answer_500).await.expect("500 sink");
        let (lslow, aslow) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let slow = SbiServer::on_listener(
            SbiServerConfig::new(std::net::SocketAddr::from(([127, 0, 0, 1], aslow.port()))),
            lslow,
        );
        slow.start(never_answer).await.expect("silent sink");
        let closed = nextgcore_sbi::test_support::refused_port();
        let cb = |port: u16| {
            format!("http://127.0.0.1:{port}/nsmf-callback/v1/sm-policy-notify/{TOKEN}")
        };
        let body = serde_json::json!({ "resourceUri": "x", "smPolicyDecision": {} });

        // (what, notificationUri, what its lines must say)
        let arms = [
            ("leak-2575-closed", cb(closed), "failed: connect"),
            ("leak-2575-500", cb(a500.port()), "got 500"),
            ("leak-2575-timeout", cb(aslow.port()), "failed: timeout"),
            // The client refuses a space; its error quotes the whole URI.
            (
                "leak-2575-invalid",
                format!("{} x", cb(a500.port())),
                "failed: invalid-uri",
            ),
        ];
        let watches: Vec<_> = arms
            .iter()
            .map(|(what, _, _)| nextgcore_core::test_log::watch(*what))
            .collect();
        let send = |i: usize| {
            deliver_notification(
                nextgcore_sbi::callback::Callback::NPCF_SM_POLICY_UPDATE,
                &arms[i].1,
                &[],
                "/update",
                &body,
                arms[i].0,
            )
        };
        let delivered = tokio::join!(send(0), send(1), send(2), send(3));
        assert_eq!(delivered, (false, false, false, false));
        for ((what, _, says), watch) in arms.iter().zip(&watches) {
            let records = watch.records();
            assert!(
                records.iter().any(|r| r.contains(says)),
                "{what}: {records:?}"
            );
            for record in &records {
                for i in 0..=TOKEN.len() - 8 {
                    assert!(
                        !record.contains(&TOKEN[i..i + 8]),
                        "{what}: token piece in {record}"
                    );
                }
            }
        }
        s500.stop().await.ok();
        slow.stop().await.ok();
    }

    /// #3445: the notifications to an AMF and an SMF name their type.
    #[tokio::test]
    async fn the_policy_notifications_name_their_type_3445() {
        let mut nf = nextgcore_sbi::test_support::CallbackSink::start().await;
        assert!(pcf_send_ue_policy_terminate_notify(
            "ue-3445",
            &nf.uri(),
            None,
            "UNSPECIFIED"
        ));
        assert_eq!(nf.next().await, "Npcf_UEPolicyControl_UpdateNotify");
        let lost = crate::context::UnrestorableAssociation {
            sm_policy_id: Some("sm-3445".to_string()),
            notification_uri: Some(nf.uri()),
            consumer: None,
            reason: "test".to_string(),
        };
        assert_eq!(notify_unrestorable_associations(vec![lost]), (1, 0));
        assert_eq!(
            nf.next().await,
            "Npcf_SMPolicyControl_SmPolicyControlTerminationRequestNotification"
        );
    }

    #[tokio::test]
    async fn notification_post_round_trip() {
        // #2157: the stub SMF is a loopback peer in clear, and an `http` callback URI is
        // for a dev deployment only (#3666). Declared rather than inherited: alone, under
        // the default production profile, nothing is sent to the stub.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        use nextgcore_sbi::message::{SbiRequest as Req, SbiResponse as Resp};
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::time::Duration;

        async fn stub_smf(req: Req) -> Resp {
            let path = req.header.uri.split('?').next().unwrap_or("").to_string();
            if req.header.method == "POST" && path == "/nsmf-callback/v1/sm-policy-notify/42/update"
            {
                // Body must be an SmPolicyNotification with resourceUri
                let ok = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
                    .map(|v| v.get("resourceUri").is_some())
                    .unwrap_or(false);
                return if ok {
                    Resp::with_status(204)
                } else {
                    Resp::with_status(400)
                };
            }
            if req.header.method == "POST" && path.ends_with("/terminate") {
                return Resp::with_status(204);
            }
            Resp::with_status(404)
        }

        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
        server.start(stub_smf).await.expect("start stub SMF");

        let uri = format!("http://127.0.0.1:{port}/nsmf-callback/v1/sm-policy-notify/42");
        let body = serde_json::json!({
            "resourceUri": "/npcf-smpolicycontrol/v1/sm-policies/42",
            "smPolicyDecision": {}
        });

        let status = tokio::time::timeout(
            Duration::from_secs(8),
            send_notification_post(
                nextgcore_sbi::callback::Callback::NPCF_SM_POLICY_UPDATE,
                &uri,
                "/update",
                &body,
            ),
        )
        .await
        .expect("bounded")
        .expect("notification delivered");
        assert_eq!(status, 204);

        // Terminate suffix path
        let status = tokio::time::timeout(
            Duration::from_secs(8),
            send_notification_post(
                nextgcore_sbi::callback::Callback::NPCF_SM_POLICY_TERMINATION,
                &uri,
                "/terminate",
                &body,
            ),
        )
        .await
        .expect("bounded")
        .expect("terminate delivered");
        assert_eq!(status, 204);

        // Unreachable receiver → bounded error, not a hang
        // Intentionally NOT served: the test needs a port with nothing listening.
        // The shared helper still guarantees no other test is handed this port,
        // which is what makes "unreachable" reliable rather than accidental.
        // `refused_port`, not `free_port`: a free port can be handed to a sibling test's
        // `bind(:0)`, and then the "dead" peer answers. See `refused_port`.
        let dead_port = nextgcore_sbi::test_support::refused_port();
        let dead_uri = format!("http://127.0.0.1:{dead_port}/cb");
        let res = tokio::time::timeout(
            Duration::from_secs(8),
            send_notification_post(
                nextgcore_sbi::callback::Callback::NPCF_SM_POLICY_UPDATE,
                &dead_uri,
                "/update",
                &body,
            ),
        )
        .await
        .expect("bounded");
        assert!(res.is_err());

        server.stop().await.ok();
    }

    /// pcfd-09: real NRF NF-discovery + nudr-dr GET against a mock server
    /// that plays NRF and UDR (routed by path). Proves the discover-and-send
    /// wiring without a live peer; live-interop invocation from the SM-policy
    /// path remains E2E-gated.
    ///
    /// Wave-6 H2: the former BSF leg of this test (a lenient mock that
    /// 201-accepted a PcfBinding our real bsfd 400-rejects) was converted to
    /// a strict-peer test against bsfd's REAL `bsf_sbi_request_handler` —
    /// see `tests/strict_peer_bsfd.rs`. Only the NRF-discovery bootstrap may
    /// stay mocked (H1 policy).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI (current-thread test)
    async fn discover_and_send_udr_mock() {
        // The NRF URI is PROCESS-GLOBAL, so a test that sets it races any other
        // test that does -- serialize on the crate-wide guard rather than adding
        // a private lock the other side would not know about (#89).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // pcfd resolves peers through the shared client cache, which now honours the
        // SBI security profile (issue #63). This test uses a loopback PLAINTEXT NRF
        // stub, i.e. a dev-profile deployment; declared rather than inherited.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        use nextgcore_sbi::message::SbiRequest as Req;
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::time::Duration;

        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);

        // Mock NRF/UDR: the closure captures its own port so the NRF
        // SearchResult advertises a UDR endpoint that points back at itself.
        let handler = move |req: Req| {
            let resp = build_mock_response(&req, port);
            async move { resp }
        };
        server.start(handler).await.expect("start mock NRF/UDR");

        // Point the PCF's SBI context at the mock NRF.
        crate::test_support::point_nrf_at(format!("http://127.0.0.1:{port}")).await;

        let run = async {
            // Discovery returns the UDR's nudr-dr endpoint (pointing at the mock).
            let ep = pcf_discover_endpoint("UDR", "nudr-dr")
                .await
                .expect("discover ok")
                .expect("udr found");
            assert_eq!(ep.host, "127.0.0.1");
            assert_eq!(ep.port, port);

            // nudr-dr GET SmPolicyData → decoded body.
            let data =
                pcf_udr_get_sm_policy_data("imsi-001010000000777", 1, Some(0x010203), "internet")
                    .await
                    .expect("udr GET ok")
                    .expect("policy data present");
            assert!(data.get("smPolicySnssaiData").is_some());

            // E3: nudr-dr GET UePolicySet (v1) → decoded body carrying our
            // structured `urspRules` provisioning extension.
            let ue = pcf_udr_get_ue_policy_set("imsi-001010000000777")
                .await
                .expect("udr ue-policy-set GET ok")
                .expect("ue-policy-set present");
            assert!(ue.get("urspRules").is_some());
        };
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .expect("discover-and-send timed out");

        server.stop().await.ok();
    }

    /// Mock NRF/UDR response router used by the pcfd-09 test.
    ///
    /// Wave-6 H2: this mock deliberately serves ONLY the NRF-discovery
    /// bootstrap and the UDR leg. It must NOT grow BSF (nbsf-management)
    /// arms again — the lenient 201-accepting BSF mock masked the missing
    /// pcfIpEndPoints defect for months; the BSF leg is strict-peer tested
    /// against the real bsfd handler in `tests/strict_peer_bsfd.rs`.
    fn build_mock_response(
        req: &nextgcore_sbi::message::SbiRequest,
        port: u16,
    ) -> nextgcore_sbi::message::SbiResponse {
        let path = req.header.uri.split('?').next().unwrap_or("").to_string();
        if path == "/nnrf-disc/v1/nf-instances" {
            let body = serde_json::json!({
                "nfInstances": [
                    {
                        "nfInstanceId": "udr-mock",
                        "nfType": "UDR",
                        "ipv4Addresses": ["127.0.0.1"],
                        "nfServices": [{
                            "serviceName": "nudr-dr",
                            "scheme": "http",
                            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }]
                        }]
                    }
                ]
            });
            return nextgcore_sbi::message::SbiResponse::with_status(200)
                .with_json_body(&body)
                .unwrap_or_else(|_| nextgcore_sbi::message::SbiResponse::with_status(500));
        }
        if path.starts_with("/nudr-dr/v2/policy-data/") && path.ends_with("/sm-data") {
            let body = serde_json::json!({
                "smPolicySnssaiData": {
                    "01010203": {
                        "snssai": { "sst": 1, "sd": "010203" },
                        "smPolicyDnnData": { "internet": { "dnn": "internet" } }
                    }
                }
            });
            return nextgcore_sbi::message::SbiResponse::with_status(200)
                .with_json_body(&body)
                .unwrap_or_else(|_| nextgcore_sbi::message::SbiResponse::with_status(500));
        }
        // E3: ue-policy-set is served at v1 by udrd. The body carries the
        // 3GPP subscPolicySections alongside our structured `urspRules`
        // provisioning extension (compiled to wire by the E2 codec).
        if path.starts_with("/nudr-dr/v2/policy-data/") && path.ends_with("/ue-policy-set") {
            let body = serde_json::json!({
                "subscPolicySections": {},
                "urspRules": [{
                    "precedence": 10,
                    "trafficDescriptor": { "dnn": "ims" },
                    "routeSelectionDescriptors": [{
                        "precedence": 10, "sscMode": 1, "snssai": {"sst": 1},
                        "dnn": "ims", "pduSessionType": "ipv4v6", "preferredAccess": "3gpp"
                    }]
                }]
            });
            return nextgcore_sbi::message::SbiResponse::with_status(200)
                .with_json_body(&body)
                .unwrap_or_else(|_| nextgcore_sbi::message::SbiResponse::with_status(500));
        }
        nextgcore_sbi::message::SbiResponse::with_status(404)
    }

    /// pcfd#2: TS 29.519 SmPolicyData navigation extracts the DNN data object.
    #[test]
    fn extract_sm_policy_dnn_data_navigates_udr_body() {
        let body = serde_json::json!({
            "smPolicySnssaiData": { "01010203": {
                "snssai": { "sst": 1, "sd": "010203" },
                "smPolicyDnnData": { "internet": { "dnn": "internet", "online": true, "offline": false } }
            }}
        });
        let d = extract_sm_policy_dnn_data(&body, "internet").expect("dnn data");
        assert_eq!(d["online"], true);
        assert_eq!(d["offline"], false);
        assert_eq!(d["dnn"], "internet");
        assert!(extract_sm_policy_dnn_data(&body, "ims").is_none());
    }
}

/// #1277: the apiRoot of TS 29.501 §4.4.1.
#[cfg(test)]
mod tests_api_root {
    use super::pcf_sess_deregister_bsf_binding;
    use super::{pcf_api_root_for, pcf_self_info_for, pcf_self_info_set, PcfSelfInfo};
    use crate::bsf_bindings::{build_pcf_binding_body, UeAddresses};

    type Seen1877 = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;

    /// A port the NRF stand-in names for the BSF instead of its own (0: itself).
    /// Set only by tests that hold `CONTEXT_GUARD`, before the stand-in starts.
    static BSF_PORT_1877: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

    /// One SBI peer playing the NRF (it answers BSF discovery with itself) and the
    /// BSF: a binding POST answered 201 after `post_delay`, a DELETE with `delete`.
    async fn nrf_and_bsf_1877(
        post_delay: std::time::Duration,
        delete: std::sync::Arc<std::sync::atomic::AtomicU16>,
    ) -> (nextgcore_sbi::server::SbiServer, u16, Seen1877) {
        use std::sync::atomic::Ordering;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: Seen1877 = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let port = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(0));
        let own = port.clone();
        let bsf_override = BSF_PORT_1877.load(Ordering::SeqCst);
        let (srv, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(
            move |req: nextgcore_sbi::message::SbiRequest| {
                let sink = sink.clone();
                let port = match bsf_override {
                    0 => own.load(Ordering::SeqCst),
                    dead => dead,
                };
                let delete = delete.load(Ordering::SeqCst);
                async move {
                    use nextgcore_sbi::message::SbiResponse;
                    let (method, uri) = (req.header.method.clone(), req.header.uri.clone());
                    sink.lock().unwrap().push((method.clone(), uri.clone()));
                    if uri.contains("/nnrf-disc/") {
                        return SbiResponse::with_status(200)
                            .with_json_body(&serde_json::json!({
                                "validityPeriod": 3600,
                                "nfInstances": [{
                                    "nfInstanceId": "bsf-1877",
                                    "nfType": "BSF",
                                    "nfStatus": "REGISTERED",
                                    "ipv4Addresses": ["127.0.0.1"],
                                    "nfServices": [{
                                        "serviceInstanceId": "s1",
                                        "serviceName": "nbsf-management",
                                        "scheme": "http",
                                        "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }]
                                    }]
                                }]
                            }))
                            .unwrap();
                    }
                    if method == "DELETE" {
                        // A binding the BSF fails every time (#1954's starvation shape).
                        if uri.ends_with("/b-poison") {
                            return SbiResponse::with_status(500);
                        }
                        // A binding the BSF refuses outright (not a token refusal).
                        if uri.ends_with("/b-refused") {
                            return SbiResponse::with_status(400);
                        }
                        return SbiResponse::with_status(delete);
                    }
                    tokio::time::sleep(post_delay).await;
                    SbiResponse::with_status(201)
                        .with_header("Location", "/nbsf-management/v1/pcfBindings/b-1877")
                        .with_json_body(&serde_json::json!({ "supi": "imsi-1" }))
                        .unwrap()
                }
            },
        )
        .await;
        port.store(addr.port(), Ordering::SeqCst);
        (srv, addr.port(), seen)
    }

    fn binding_deletes_1877(seen: &Seen1877) -> usize {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(m, u)| m == "DELETE" && u.ends_with("/pcfBindings/b-1877"))
            .count()
    }

    /// #1877: a BSF binding whose 201 lands after its SM policy was deleted is
    /// deregistered, not left at the BSF pointing at a session that is gone (the
    /// delete found no binding id to deregister, because none was stored yet).
    ///
    /// REVERT-VERIFIED: with the late 201 discarded as before, this fails: the BSF
    /// never sees the DELETE.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the PCF context guard, held across the test
    async fn a_binding_that_lands_after_its_policy_went_is_deregistered_1877() {
        let _ctx = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let (srv, port, seen) = nrf_and_bsf_1877(
            std::time::Duration::from_millis(300),
            std::sync::Arc::new(std::sync::atomic::AtomicU16::new(204)),
        )
        .await;
        let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
        let _ = pcf_self_info_set(PcfSelfInfo {
            sbi_addr: "127.0.0.1".into(),
            sbi_port: 7777,
            fqdn: None,
            nf_instance_id: "pcf-1877".into(),
        });
        let sess_id = {
            let ctx = crate::context::pcf_self();
            let guard = ctx.read().unwrap();
            let ue = guard.ue_sm_add("imsi-001010000018773").expect("ue");
            let id = guard.sess_add(ue.id, 5).expect("sess").id;
            guard.sess_modify(id, |s| s.set_ipv4addr("10.45.18.77"));
            id
        };

        crate::bsf_bindings::request(sess_id);
        // The policy is deleted while the BSF is still answering the binding POST.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !seen
            .lock()
            .unwrap()
            .iter()
            .any(|(m, u)| m == "POST" && u.contains("pcfBindings"))
        {
            assert!(tokio::time::Instant::now() < deadline, "never registered");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let removed = crate::context::pcf_self()
            .read()
            .unwrap()
            .sess_remove_with_apps(sess_id);
        assert!(
            removed.is_some_and(|(s, _)| s.binding.id.is_none()),
            "no id to deregister yet"
        );
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while binding_deletes_1877(&seen) == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let deleted = binding_deletes_1877(&seen);
        srv.stop().await.ok();

        assert_eq!(deleted, 1, "the late binding is deregistered at the BSF");
    }

    /// #1877: a BSF deregistration that fails is parked and retried until the BSF
    /// takes it.
    ///
    /// REVERT-VERIFIED: with a failed deregistration not parked, this fails:
    /// nothing is parked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the PCF context guard, held across the test
    async fn a_failed_bsf_deregistration_is_reconciled_1877() {
        use std::sync::atomic::Ordering;
        let _ctx = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::bsf_reconcile::clear_for_test();
        let status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(503));
        let (srv, port, seen) = nrf_and_bsf_1877(std::time::Duration::ZERO, status.clone()).await;
        let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;

        pcf_sess_deregister_bsf_binding("b-1877".to_string());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !crate::bsf_reconcile::is_parked("b-1877") && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let parked = crate::bsf_reconcile::is_parked("b-1877");
        status.store(204, Ordering::SeqCst);
        crate::bsf_reconcile::reconcile_once().await;
        let parked_after = crate::bsf_reconcile::is_parked("b-1877");
        let tries = binding_deletes_1877(&seen);
        crate::bsf_reconcile::clear_for_test();
        srv.stop().await.ok();

        assert!(parked, "the failed deregistration is parked");
        assert!(!parked_after, "and delivered once the BSF answers");
        assert_eq!(tries, 2, "failed once, then delivered");
    }

    /// #1877 (R30 #1954): a parked deregistration the BSF fails every time does
    /// not keep the others from their turn. A pass ends at the first failure, and the
    /// one that failed goes to the back, so the next pass tries the others first.
    ///
    /// REVERT-VERIFIED: with the failed one re-parked at the front, this fails: the
    /// second binding is never sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the PCF context guard, held across the test
    async fn a_failing_deregistration_does_not_starve_the_others_1877() {
        let _ctx = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::bsf_reconcile::clear_for_test();
        let (srv, port, seen) = nrf_and_bsf_1877(
            std::time::Duration::ZERO,
            std::sync::Arc::new(std::sync::atomic::AtomicU16::new(204)),
        )
        .await;
        let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
        crate::bsf_reconcile::park("b-poison");
        crate::bsf_reconcile::park("b-1877");

        crate::bsf_reconcile::reconcile_once().await;
        crate::bsf_reconcile::reconcile_once().await;
        let delivered = binding_deletes_1877(&seen);
        let poison_parked = crate::bsf_reconcile::is_parked("b-poison");
        crate::bsf_reconcile::clear_for_test();
        srv.stop().await.ok();

        assert_eq!(delivered, 1, "the other binding is deregistered");
        assert!(poison_parked, "the failing one stays parked");
    }

    /// #1877 (R27 on #1976): a deregistration that gets no answer at all (the BSF is
    /// discovered but nothing listens) is parked, as a 5xx is.
    ///
    /// REVERT-VERIFIED: with the transport-error arm not parking, this fails: not
    /// parked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the PCF context guard, held across the test
    async fn an_unreachable_bsf_deregistration_is_parked_1877() {
        use std::sync::atomic::Ordering;
        let _ctx = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::bsf_reconcile::clear_for_test();
        let closed = nextgcore_sbi::test_support::refused_port();
        BSF_PORT_1877.store(closed, Ordering::SeqCst);
        let (srv, port, _seen) = nrf_and_bsf_1877(
            std::time::Duration::ZERO,
            std::sync::Arc::new(std::sync::atomic::AtomicU16::new(204)),
        )
        .await;
        BSF_PORT_1877.store(0, Ordering::SeqCst);
        let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;

        pcf_sess_deregister_bsf_binding("b-unreachable".to_string());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !crate::bsf_reconcile::is_parked("b-unreachable")
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let parked = crate::bsf_reconcile::is_parked("b-unreachable");
        crate::bsf_reconcile::clear_for_test();
        srv.stop().await.ok();

        assert!(parked, "the unanswered deregistration is parked");
    }

    /// #1877 (R27 on #1976): a deregistration the BSF refuses with a 4xx is not
    /// retried for ever: the reconciler ends it as `refused`.
    ///
    /// REVERT-VERIFIED: with a refusal treated as a failure, this fails: it stays
    /// parked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the PCF context guard, held across the test
    async fn a_refused_deregistration_is_not_retried_1877() {
        let _ctx = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::bsf_reconcile::clear_for_test();
        let (srv, port, _seen) = nrf_and_bsf_1877(
            std::time::Duration::ZERO,
            std::sync::Arc::new(std::sync::atomic::AtomicU16::new(204)),
        )
        .await;
        let _nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
        crate::bsf_reconcile::park("b-refused");
        let refused = || crate::bsf_reconcile::RECONCILED.get(&["refused"]);
        let before = refused();

        crate::bsf_reconcile::reconcile_once().await;
        let parked = crate::bsf_reconcile::is_parked("b-refused");
        let after = refused();
        crate::bsf_reconcile::clear_for_test();
        srv.stop().await.ok();

        assert!(!parked, "a refused deregistration is not parked again");
        assert_eq!(after - before, 1, "counted refused");
    }

    /// #1312 review: a wildcard bind with nothing to advertise publishes no self
    /// identity, so no URI or PcfBinding is built on it; with an advertised host,
    /// every URI and the binding carry that host and never the wildcard.
    #[test]
    fn no_wildcard_reaches_a_uri_or_the_pcf_binding() {
        use nextgcore_core::sockaddr::SbiEndpoint;
        for wildcard in ["0.0.0.0", "::"] {
            let sbi = SbiEndpoint {
                host: wildcard.into(),
                port: 7777,
                advertise: None,
            };
            assert!(sbi.registration_host().is_err());
            assert!(
                pcf_self_info_for(&sbi, None, "id".into()).is_none(),
                "{wildcard}: no self info, so every URI builder returns None"
            );
        }
        let sbi = SbiEndpoint {
            host: "0.0.0.0".into(),
            port: 7777,
            advertise: Some("10.1.2.3".into()),
        };
        let info = pcf_self_info_for(&sbi, None, "id".into()).unwrap();
        let root = pcf_api_root_for(&info);
        let body = build_pcf_binding_body(
            Some(&info),
            "imsi-1",
            "internet",
            1,
            None,
            &UeAddresses::default(),
        )
        .to_string();
        for text in [&root, &body] {
            assert!(text.contains("10.1.2.3"), "{text}");
            assert!(!text.contains("0.0.0.0"), "{text}");
        }
    }

    #[test]
    fn the_api_root_prefers_the_fqdn_and_carries_the_port() {
        let mut info = PcfSelfInfo {
            sbi_addr: "10.0.0.7".into(),
            sbi_port: 7777,
            fqdn: Some("pcf.example.org".into()),
            nf_instance_id: "x".into(),
        };
        // The scheme is the advertised one; no listener has set TLS in a unit test.
        assert_eq!(pcf_api_root_for(&info), "http://pcf.example.org:7777");
        info.fqdn = None;
        assert_eq!(pcf_api_root_for(&info), "http://10.0.0.7:7777");
        // RFC 3986 §3.2.2: an IPv6 address is an IP-literal, in brackets.
        info.sbi_addr = "fd00::7".into();
        assert_eq!(pcf_api_root_for(&info), "http://[fd00::7]:7777");
    }
}

/// #1324: the NFProfile carries its host where its type belongs (TS 29.510
/// §6.1.6.2.2): IPv4 in ipv4Addresses, IPv6 in ipv6Addresses, an FQDN as fqdn, and
/// the service ipEndPoints likewise.
#[cfg(test)]
mod tests_nf_profile_host_kind_1324 {
    use super::*;

    #[test]
    fn the_nf_profile_carries_its_host_by_type() {
        for host in nextgcore_sbi::nf_addressing::SAMPLE_HOSTS {
            let profile = pcf_nf_profile_json(&build_pcf_nf_instance(&SbiServerConfig {
                addr: host.to_string(),
                ..SbiServerConfig::default()
            }));
            let problems =
                nextgcore_sbi::nf_addressing::profile_addressing_problems(&profile, host);
            assert!(problems.is_empty(), "{host}: {problems:?}\n{profile}");
        }
    }
}

/// #1324 review: producer to consumer. A peer profile built with an IPv4, IPv6 or
/// FQDN host (as this codebase's producers build them) resolves to that host.
#[cfg(test)]
mod tests_peer_host_kind_1324 {
    use super::*;
    use nextgcore_sbi::nf_addressing::{dialled_host, sample_search_result, SAMPLE_HOSTS};

    #[test]
    fn a_peer_at_any_host_type_is_resolved() {
        for host in SAMPLE_HOSTS {
            let r = sample_search_result("AMF", "namf-comm", host, 7798);
            let ep = parse_instance_endpoint(&r["nfInstances"][0], "namf-comm").expect("an AMF");
            assert_eq!((ep.host, ep.port), (dialled_host(host), 7798));
        }
    }
}
