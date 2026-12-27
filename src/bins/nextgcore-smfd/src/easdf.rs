//! EASDF selection and DNS-context lifecycle (issue #114).
//!
//! TS 23.501 §5.6.7 / TS 23.548: for an edge-enabled PDU session the SMF
//! **selects an EASDF** and drives its DNS handling — creating a DNS context at
//! session establishment and deleting it at release.
//!
//! # Why this module exists
//!
//! Before it, nothing in the workspace selected an EASDF or created a DNS
//! context: a `grep` for `neasdf` across `src/bins/` found only easdfd itself and
//! two enum entries in `nextgcore-sbi`. So the EASDF's whole northbound surface
//! had **no driver** — it could be exercised by hand with `curl` and by nothing
//! else. That is the sub-item #114 itself names as highest value.
//!
//! # Off by default
//!
//! Gated on `--easdf` / `SMF_EASDF` (default off). Edge DNS steering is not part
//! of a plain PDU session, the EASDF is off by default in this stack, and an
//! unreachable EASDF must not be able to slow or fail session establishment for
//! deployments that do not use it.
//!
//! The issue suggests a *cargo feature*. A runtime switch is used instead, for
//! the same reason as dccfd's coordination switch (#112): CI builds default
//! features, so a cargo feature would leave this path **uncompiled** in CI, where
//! it would rot. A runtime switch is compiled always and exercised in both states
//! by one `cargo test` run.
//!
//! # Failure posture
//!
//! Every failure here is **non-fatal to the session**. A session that cannot get
//! edge DNS steering is still a working session; refusing it would turn an
//! EASDF outage into a total service outage for edge-enabled DNNs. Failures are
//! logged with the consequence named.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

use crate::session_address::SessionAddress;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::SbiRequest;
use serde::Deserialize;
use serde_json::{json, Value};

/// Is the EASDF leg enabled for this process?
static EASDF_ENABLED: AtomicBool = AtomicBool::new(false);

/// The NRF used to discover an EASDF, and the SMF's own callback root.
///
/// A `RwLock<Option<_>>` and not a `OnceLock`: production sets it once at
/// startup either way, but a `OnceLock` cannot be re-set, so two tests
/// installing two configs would silently share whichever won — and the second
/// test would then dial the first one's (stopped) loopback NRF. That is exactly
/// how `releasing_a_session_deletes_its_easdf_dns_context` failed on its first
/// run.
static EASDF_CONFIG: RwLock<Option<EasdfConfig>> = RwLock::new(None);

/// What the EASDF leg needs to discover an EASDF and to be reported to.
#[derive(Debug, Clone)]
pub struct EasdfConfig {
    /// NRF root, e.g. `http://127.0.0.1:7777`.
    pub nrf_uri: String,
    /// FQDN patterns this deployment treats as edge-served, all in one DNS
    /// message handling rule. Supplied by the operator alongside the switch
    /// (`--easdf-edge-fqdn`), because there is no other source of truth for it in
    /// this tree: guessing which FQDNs are edge-served would install rules for
    /// traffic the operator never designated as edge.
    ///
    /// Empty means no session gets a DNS context, which is why enabling the
    /// switch without naming a pattern is logged as a no-op at startup.
    pub edge_fqdn_patterns: Vec<String>,
}

/// Enable the EASDF leg (called once at startup when `SMF_EASDF` is set).
pub fn enable(config: EasdfConfig) {
    if let Ok(mut slot) = EASDF_CONFIG.write() {
        *slot = Some(config);
    }
    EASDF_ENABLED.store(true, Ordering::SeqCst);
    log::info!("[SMF] EASDF DNS-context leg ENABLED (TS 23.501 §5.6.7)");
}

/// Whether the EASDF leg is enabled.
pub fn enabled() -> bool {
    EASDF_ENABLED.load(Ordering::SeqCst)
}

/// Test-only: enable/disable without going through startup.
///
/// `EASDF_ENABLED` is a static and `EASDF_CONFIG` a `RwLock`, so a test that toggles
/// either while a sibling is mid-flight changes the sibling's answer — which is
/// exactly how the two tests in this module failed on their first run (#114).
///
/// The caller must therefore hold [`crate::context::PROCESS_STATE_TEST_LOCK`]. This
/// module kept a switch lock of its own until #308, which showed that one lock per
/// switch cannot order a test that names no switch at all.
#[cfg(test)]
pub fn set_for_test(config: Option<EasdfConfig>) {
    let enabled = config.is_some();
    if let Ok(mut slot) = EASDF_CONFIG.write() {
        *slot = config;
    }
    EASDF_ENABLED.store(enabled, Ordering::SeqCst);
}

/// #2270: the switch and config together, as [`set_for_test`] takes them, for
/// `context::AmbientRestore`'s snapshot.
#[cfg(test)]
pub(crate) fn config_for_test() -> Option<EasdfConfig> {
    config()
}

/// A snapshot of the config, cloned so no lock is held across an `await`.
fn config() -> Option<EasdfConfig> {
    if !enabled() {
        return None;
    }
    EASDF_CONFIG.read().ok()?.clone()
}

/// Should a DNS context be created at all?
///
/// A **pure** function over the config so the decision is testable without the
/// process-global switch. `EASDF_CONFIG` is a `OnceLock`: it can be set once per
/// process, so two tests cannot install two different configs, and a test that
/// tried would silently assert against whichever one won the race.
fn should_create(cfg: Option<&EasdfConfig>) -> bool {
    matches!(cfg, Some(c) if !c.edge_fqdn_patterns.is_empty())
}

/// An EASDF, at its `neasdf-dnscontext` service.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Easdf {
    pub host: String,
    pub port: u16,
    pub nf_instance_id: Option<String>,
}

/// A DNS context that an EASDF holds for a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsContext {
    /// The EASDF that has it, for the delete at release (#3050).
    pub easdf: Easdf,
    /// The last segment of its URI, for the delete at release.
    pub id: String,
    /// The address at which the UE reaches the EASDF (`easdfIpv4Addr`), its first DNS server
    /// (TS 23.501 §6.2.2, #3059).
    pub dns_server: Option<Ipv4Addr>,
    /// And `easdfIpv6Addr`, for a session with IPv6 (#3052).
    pub dns_server_v6: Option<Ipv6Addr>,
    /// What a UE needs to ask it over TLS (`dnsSecurityInfo`, #3423). Empty when the UE has no
    /// address for it.
    pub dns_security: Vec<String>,
}

/// The `DnsContextCreateData` (TS 29.556 §6.1.6.2.2) of a session: every DNS response for a
/// name of `edge_fqdn_patterns` is reported, and goes on to the UE.
fn create_data(
    dnn: &str,
    (sst, sd): (u8, Option<&str>),
    ue: SessionAddress,
    notify_uri: &str,
    edge_fqdn_patterns: &[String],
) -> Value {
    let mut s_nssai = json!({ "sst": sst });
    if let Some(sd) = sd {
        s_nssai["sd"] = json!(sd);
    }
    let patterns: Vec<Value> = edge_fqdn_patterns.iter().map(|p| fqdn_pattern(p)).collect();
    let mut body = json!({
        "dnn": dnn,
        "sNssai": s_nssai,
        "notifyUri": notify_uri,
        "dnsRules": { "1": {
            "dnsRuleId": "1",
            "precedence": 1,
            "dnsRspMdtList": { "1": { "mdtId": "1", "fqdnPatternList": patterns } },
            "actionList": { "1": { "applyAction": "REPORT" } },
        } },
    });
    // #276: a DNS query names no context, so the EASDF finds it by the UE address; over IPv6
    // by the /64, as the UE chooses the rest (#3052).
    if let Some(ip) = ue.v4 {
        body["ueIpv4Addr"] = json!(ip);
    }
    if let Some(prefix) = ue.v6 {
        body["ueIpv6Prefix"] = format!("{prefix}/64").into();
    }
    body
}

/// The `FqdnPatternMatchingRule` (TS 29.571) of a configured pattern: `*.example.com` takes
/// the names below `example.com`, any other pattern takes itself.
fn fqdn_pattern(pattern: &str) -> Value {
    let (operator, text) = match pattern.strip_prefix('*') {
        Some(below) if below.starts_with('.') => ("ENDS_WITH", below),
        _ => ("FULL_MATCH", pattern),
    };
    json!({ "stringMatchingRule": { "stringMatchingConditions": [
        { "matchingString": text.trim_end_matches('.'), "matchingOperator": operator }
    ] } })
}

/// The context of a 201: its ID from `Location`, and the address of a `DnsContextCreatedData`.
/// An EASDF of an earlier release has the ID in its body, too, and no address.
fn created_context(easdf: Easdf, resp: &nextgcore_sbi::message::SbiResponse) -> Option<DnsContext> {
    let body = resp.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    let location = resp.http.get_header("location");
    let id = location
        .and_then(|l| l.trim_end_matches('/').rsplit('/').next())
        .filter(|id| !id.is_empty())
        .or_else(|| body["dnsContextId"].as_str().filter(|id| !id.is_empty()))?;
    // No UE can ask an address that is none of a host.
    let of_a_host = |a: &Ipv4Addr| {
        !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
    };
    Some(DnsContext {
        easdf,
        id: id.to_string(),
        dns_security: crate::dns_security::of_easdf(&body),
        dns_server: body["easdfIpv4Addr"]
            .as_str()
            .and_then(|a| a.parse().ok())
            .filter(of_a_host),
        dns_server_v6: body["easdfIpv6Addr"]
            .as_str()
            .and_then(|a| a.parse().ok())
            .filter(|a: &Ipv6Addr| {
                !(a.is_unspecified() || a.is_loopback() || a.is_multicast())
                    && a.to_ipv4_mapped().is_none()
                    && !a.is_unicast_link_local()
            }),
    })
}

/// What an EASDF reports of the DNS messages of a session.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DnsReport {
    /// The DNS context, which only the report of an earlier release names. The standard one
    /// is told by its URI alone.
    pub context_id: Option<String>,
    /// The names that were asked for.
    pub names: Vec<String>,
    /// The EAS addresses in the DNS responses, IPv4 and IPv6.
    pub addresses: Vec<String>,
}

/// `DnsContextEventReport` (TS 29.556 §6.1.6.2.12), as far as the SMF uses it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventReport {
    #[serde(rename = "timestamp")]
    _timestamp: String,
    dns_query_report: Option<MessageReport>,
    dns_rsp_report: Option<MessageReport>,
}

/// `DnsQueryReport` and `DnsRspReport`; only the second has addresses.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageReport {
    fqdn: Option<String>,
    #[serde(default)]
    eas_ipv4_addresses: Vec<Ipv4Addr>,
    #[serde(default)]
    eas_ipv6_addresses: Vec<Ipv6Addr>,
}

impl DnsReport {
    /// Read a `DnsContextNotification`, or the report of an EASDF of an earlier release for
    /// a DNS context that this SMF created with the body of then. The error has the cause
    /// and the detail for a 400.
    pub fn read(body: &Value) -> Result<Self, (&'static str, String)> {
        let Some(events) = body.get("eventreportList") else {
            return Self::read_earlier(body)
                .ok_or_else(|| ("MANDATORY_IE_MISSING", "eventreportList is missing".into()));
        };
        let events = Vec::<EventReport>::deserialize(events)
            .map_err(|e| ("MANDATORY_IE_INCORRECT", format!("eventreportList: {e}")))?;
        if events.is_empty() {
            return Err(("MANDATORY_IE_INCORRECT", "eventreportList is empty".into()));
        }
        let mut report = Self::default();
        for event in events {
            report
                .names
                .extend(event.dns_query_report.and_then(|r| r.fqdn));
            if let Some(response) = event.dns_rsp_report {
                report.names.extend(response.fqdn);
                let v4 = response.eas_ipv4_addresses.iter().map(ToString::to_string);
                let v6 = response.eas_ipv6_addresses.iter().map(ToString::to_string);
                report.addresses.extend(v4.chain(v6));
            }
        }
        Ok(report)
    }

    fn read_earlier(body: &Value) -> Option<Self> {
        let id = body["dnsContextId"].as_str().filter(|id| !id.is_empty())?;
        let addresses = body["easIpAddresses"].as_array().into_iter().flatten();
        Some(Self {
            context_id: Some(id.to_string()),
            names: body["fqdn"]
                .as_str()
                .map(str::to_string)
                .into_iter()
                .collect(),
            addresses: addresses
                .filter_map(|a| a.as_str().map(str::to_string))
                .collect(),
        })
    }
}

/// Create a DNS context on an EASDF for a newly established session (#114).
///
/// `None` means no context exists — the leg is disabled, no EASDF is registered, or the EASDF
/// refused — and the session proceeds without edge DNS steering.
///
/// The context has the EASDF report the DNS responses for the edge FQDN patterns, so that
/// this SMF learns the EAS addresses and can drive UL-CL / PSA re-selection.
///
/// `notify_uri` is the session's own report URI (#1518):
/// `{ref}/easdf-dns-report/{token}`, with a token minted for it.
pub async fn create_dns_context(
    supi: &str,
    pdu_session_id: u8,
    dnn: &str,
    s_nssai: (u8, Option<&str>),
    ue: SessionAddress,
    notify_uri: &str,
) -> Option<DnsContext> {
    let cfg = config()?;
    if crate::context::is_pei(supi) {
        return None;
    }
    if !should_create(Some(&cfg)) {
        // Not an edge-enabled deployment: TS 23.501 §5.6.7 applies to sessions
        // that need edge DNS handling, and creating a context with no rules would
        // ask the EASDF to store something inert.
        log::debug!("[{supi}] DNN {dnn} has no edge FQDN patterns; no DNS context created");
        return None;
    }

    let found = tokio::time::timeout(TIME_FOR_ONE, discover(Which::For(dnn, s_nssai))).await;
    let found = found.unwrap_or_default();
    let body = create_data(dnn, s_nssai, ue, notify_uri, &cfg.edge_fqdn_patterns);
    let ue_has = ue;
    let ue = crate::context::log_ue(supi);
    for easdf in found.into_iter().take(MOST_TRIED) {
        let at = easdf.nf_instance_id.clone().unwrap_or_default();
        let resp = match ask_for_context(&easdf, &body).await {
            Ok(resp) => resp,
            Err(why) => {
                log::warn!("[{ue}] EASDF {at} gave no DNS context: {why}");
                continue;
            }
        };
        let Some(context) = created_context(easdf, &resp) else {
            log::warn!(
                "[{ue}] EASDF {at} answered 201 without a usable Location: the context cannot be \
                 deleted at release, so it is not recorded"
            );
            return None;
        };
        log::info!(
            "[{ue}] EASDF DNS context created: id={} psi={pdu_session_id} dnn={dnn}",
            context.id
        );
        if !(ue_has.v4.is_some() && context.dns_server.is_some()
            || ue_has.v6.is_some() && context.dns_server_v6.is_some())
        {
            log::warn!(
                "[{ue}] EASDF gave no address that the UE can reach: its DNS servers are those of \
                 smf.dns, so the DNS context may never be used"
            );
        }
        return Some(context);
    }
    log::warn!(
        "[{ue}] no EASDF for DNN {dnn} gave a DNS context: the session proceeds without edge DNS \
         steering"
    );
    None
}

/// How many EASDFs are asked for the context of a session, and the time for each: the UE waits
/// 16 s for the answer to its request (T3580, TS 24.501 Table 10.3.1).
const MOST_TRIED: usize = 3;
const TIME_FOR_ONE: std::time::Duration = std::time::Duration::from_secs(2);

/// The 201 of `easdf` to a create with `body`, or what it did in its place.
async fn ask_for_context(
    easdf: &Easdf,
    body: &Value,
) -> Result<nextgcore_sbi::message::SbiResponse, String> {
    let client = easdf_client(&easdf.host, easdf.port);
    let asking = client.post_json("/neasdf-dnscontext/v1/dns-contexts", body);
    match tokio::time::timeout(TIME_FOR_ONE, asking).await {
        Ok(Ok(resp)) if resp.status == 201 => Ok(resp),
        Ok(Ok(resp)) => Err(format!("status {}", resp.status)),
        Ok(Err(e)) => Err(nextgcore_sbi::log_redact::SendFailure::of(&e).to_string()),
        Err(_) => Err("no answer in time".to_string()),
    }
}

/// #1648: a client for a Neasdf_DNSContext service operation (TS 29.556 §5.2.2) at
/// `host:port`. It honours the SBI security profile (`https` with this SMF's client
/// certificate under `production`; before #1648 this was a cleartext
/// `with_host_port` client in every profile), and carries an NRF-issued token when
/// OAuth2 enforcement is on (TS 33.501 §13.4.1.1.2, TS 29.500 §6.7.3).
///
/// With enforcement on it is the per-peer cached tokened client (review M1);
/// off, a fresh client per call, as before.
fn easdf_client(host: &str, port: u16) -> std::sync::Arc<SbiClient> {
    crate::tokened_peer_client(
        nextgcore_sbi::security::sbi_peer_client_config(host, port),
        nextgcore_sbi::types::NfType::Easdf,
    )
    .unwrap_or_else(|| std::sync::Arc::new(SbiClient::for_peer(host, port)))
}

/// What became of the delete of a DNS context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deletion {
    Deleted,
    /// The EASDF does not have it (404).
    NotThere,
    /// Another answer that a repetition does not change.
    Refused(u16),
    /// No answer, a 429 or a 5xx: to be tried again.
    Failed(String),
    /// The session has no EASDF on record (a state file of an earlier release), and the leg is
    /// off or the NRF knows none.
    NoEasdf,
}

/// Delete the DNS context `id` at the EASDF that has it (#3050), whether or not the leg is still
/// on. For a session whose EASDF is not on record it is the first one of a discovery.
///
/// `again`: the EASDF did not take an earlier delete, so the NRF is asked for its present
/// address first.
pub async fn delete_dns_context(easdf: Option<&Easdf>, id: &str, again: bool) -> Deletion {
    let deleting = async {
        let found = match easdf {
            Some(held) if again => held.present_address().await,
            Some(_) => None,
            None => discover(Which::Any).await.into_iter().next(),
        };
        let Some(easdf) = found.as_ref().or(easdf) else {
            return Deletion::NoEasdf;
        };
        let path = format!("/neasdf-dnscontext/v1/dns-contexts/{id}");
        match easdf_client(&easdf.host, easdf.port).delete(&path).await {
            Ok(resp) => match resp.status {
                200..=299 => Deletion::Deleted,
                404 => Deletion::NotThere,
                status @ (429 | 500..) => Deletion::Failed(format!("status {status}")),
                status => Deletion::Refused(status),
            },
            Err(e) => Deletion::Failed(nextgcore_sbi::log_redact::SendFailure::of(&e).to_string()),
        }
    };
    let done = tokio::time::timeout(crate::UDM_RELEASE_TIMEOUT, deleting).await;
    let done = done.unwrap_or_else(|_| Deletion::Failed("no answer in time".into()));
    match &done {
        Deletion::Deleted => log::info!("EASDF DNS context {id} deleted"),
        Deletion::NotThere => log::warn!("EASDF DNS context {id}: the EASDF does not have it"),
        Deletion::Refused(status) => {
            log::warn!("EASDF DNS context {id}: the EASDF refused the delete (status {status})")
        }
        Deletion::Failed(why) => log::warn!("EASDF DNS context {id}: delete failed ({why})"),
        Deletion::NoEasdf => {
            log::warn!("EASDF DNS context {id} not deleted: its EASDF is not known")
        }
    }
    done
}

impl Easdf {
    /// Where the NRF says that this instance is now.
    async fn present_address(&self) -> Option<Easdf> {
        let id = self.nf_instance_id.as_deref()?;
        let same = |e: &Easdf| {
            let found = e.nf_instance_id.as_deref();
            found.is_some_and(|found| found.eq_ignore_ascii_case(id))
        };
        discover(Which::Instance(id)).await.into_iter().find(same)
    }
}

/// The EASDFs that are looked for.
#[derive(Debug, Clone, Copy)]
enum Which<'a> {
    Any,
    /// The NF instance with this ID.
    Instance(&'a str),
    /// Those for a session with this DNN and S-NSSAI.
    For(&'a str, (u8, Option<&'a str>)),
}

/// Whether the EASDF of `profile` is for sessions with `dnn` on the slice (TS 29.510
/// §6.1.6.2.77 to §6.1.6.2.79, #3060). Without an EasdfInfo it is for every DNN, and the
/// S-NSSAIs of an EasdfInfo prevail over those of the profile.
fn serves(profile: &Value, dnn: &str, (sst, sd): (u8, Option<&str>)) -> bool {
    let of_slice = |of: &Value| crate::policy::profile_serves_snssai(of, None, sst, sd);
    let has_dnn = |item: &Value| {
        let dnns = item["dnnEasdfInfoList"].as_array().into_iter().flatten();
        let mut dnns = dnns.filter_map(|d| d["dnn"].as_str());
        dnns.any(|d| d == "*" || crate::event_exposure::same_dnn(d, dnn))
    };
    let has_both = |info: &Value| match info["sNssaiEasdfInfoList"].as_array() {
        Some(items) => items
            .iter()
            .any(|item| of_slice(&json!({ "sNssais": [item["sNssai"]] })) && has_dnn(item)),
        None => of_slice(profile),
    };
    match profile["easdfInfoList"]
        .as_object()
        .filter(|l| !l.is_empty())
    {
        Some(list) => list.values().any(has_both),
        None => of_slice(profile),
    }
}

/// The EASDFs with a `neasdf-dnscontext` service that the NRF knows (TS 29.510 NF discovery), in
/// the order to take them; of these `which`.
///
/// Empty when the leg is off, and when no EASDF is registered, which is the normal state in a
/// deployment that does not run one: logged at debug, not warn, for exactly that reason.
async fn discover(which: Which<'_>) -> Vec<Easdf> {
    let Some(cfg) = config() else {
        return Vec::new();
    };
    let mut found = ask_nrf(&cfg.nrf_uri, which).await.unwrap_or_default();
    if let Which::For(dnn, s_nssai) = which {
        // An NRF may not compare the EasdfInfo.
        found.retain(|profile| serves(profile, dnn, s_nssai));
    }
    // #3050: each session keeps its EASDF, so the sessions can be shared by capacity.
    let found = nextgcore_sbi::selection::order_profiles(
        &found,
        "neasdf-dnscontext",
        nextgcore_sbi::selection::Among::ByCapacity,
    );
    let easdfs: Vec<Easdf> = found.into_iter().filter_map(easdf_of).collect();
    if easdfs.is_empty() {
        log::debug!("no registered EASDF advertises a neasdf-dnscontext endpoint");
    }
    easdfs
}

/// The NFProfiles of the discovery answer.
async fn ask_nrf(nrf_uri: &str, which: Which<'_>) -> Option<Vec<Value>> {
    // #1617: the NRF is dialled with the NRF client TLS (https + this NF's
    // certificate) whenever the URI is https or the profile is production.
    let client = SbiClient::for_nrf_uri(nrf_uri)?;
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    request.http.set_param("target-nf-type", "EASDF");
    request.http.set_param("requester-nf-type", "SMF");
    match which {
        Which::Any => {}
        Which::Instance(id) => request.http.set_param("target-nf-instance-id", id),
        Which::For(dnn, (sst, sd)) => {
            let mut s_nssai = json!({ "sst": sst });
            if let Some(sd) = sd {
                s_nssai["sd"] = json!(sd);
            }
            request
                .http
                .set_param("snssais", json!([s_nssai]).to_string());
            request.http.set_param("dnn", dnn);
        }
    }
    let resp = client.send_request(request).await.ok()?;
    if resp.status != 200 {
        log::debug!("NRF answered {} for an EASDF discovery", resp.status);
        return None;
    }
    let mut result: Value = serde_json::from_str(resp.http.content.as_deref()?).ok()?;
    serde_json::from_value(result["nfInstances"].take()).ok()
}

/// The EASDF of an NF profile, at its `neasdf-dnscontext` endpoint.
fn easdf_of(profile: &Value) -> Option<Easdf> {
    let (host, port) = dnscontext_endpoint(profile)?;
    let id = profile["nfInstanceId"].as_str();
    Some(Easdf {
        host,
        port,
        nf_instance_id: id.map(str::to_string),
    })
}

/// Pick the `neasdf-dnscontext` endpoint out of an EASDF's NF profile.
///
/// Matches on the SERVICE NAME rather than taking `nfServices[0]`: easdfd now
/// advertises two services (#114 added `neasdf-baselinednspattern`), so indexing
/// the first entry would silently start dialling whichever one the NRF happened
/// to return first. That is the same defect scpd's #207 fixed on the proxy path.
fn dnscontext_endpoint(instance: &serde_json::Value) -> Option<(String, u16)> {
    let services = instance.get("nfServices")?.as_array()?;
    let service = services.iter().find(|s| {
        s.get("serviceName")
            .and_then(|n| n.as_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("neasdf-dnscontext"))
    })?;
    // #1324: the endpoint's IPv4 or IPv6 address, else the service's or the
    // EASDF's (IPv4, IPv6, FQDN), on the endpoint port.
    let host = nextgcore_sbi::nf_addressing::service_host(instance, Some(service))?;
    let port = nextgcore_sbi::nf_addressing::service_port(Some(service)).unwrap_or(80);
    Some((host, port))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The endpoint is chosen by SERVICE NAME, not by position — easdfd advertises
    /// two services, and `nfServices[0]` would dial whichever came first.
    #[test]
    fn the_dnscontext_service_is_chosen_by_name() {
        let profile = serde_json::json!({
            "nfInstanceId": "easdf-1",
            "nfType": "EASDF",
            "nfServices": [
                {"serviceName": "neasdf-baselinednspattern",
                 "ipEndPoints": [{"ipv4Address": "10.0.0.5", "port": 9999}]},
                {"serviceName": "neasdf-dnscontext",
                 "ipEndPoints": [{"ipv4Address": "10.0.0.5", "port": 7777}]}
            ]
        });
        assert_eq!(
            dnscontext_endpoint(&profile),
            Some(("10.0.0.5".to_string(), 7777)),
            "the baseline-pattern service must not be dialled for a DNS context"
        );

        // No dnscontext service at all: nothing is dialled rather than guessing.
        let profile = serde_json::json!({
            "nfServices": [{"serviceName": "neasdf-baselinednspattern"}]
        });
        assert_eq!(dnscontext_endpoint(&profile), None);
    }

    /// The create decision, as a pure function: no config, or a config naming no
    /// edge pattern, means no DNS context.
    ///
    /// Pure on purpose. The `OnceLock` config cannot be re-set per test, so
    /// asserting "an empty pattern list creates nothing" through the global would
    /// require installing a second config and could only ever test whichever one
    /// won.
    #[test]
    fn no_config_or_no_edge_pattern_means_no_context() {
        assert!(!should_create(None), "no config: nothing to do");
        assert!(
            !should_create(Some(&EasdfConfig {
                nrf_uri: "http://nrf".into(),
                edge_fqdn_patterns: Vec::new(),
            })),
            "enabled with no edge pattern must not create an inert context"
        );
        assert!(
            should_create(Some(&EasdfConfig {
                nrf_uri: "http://nrf".into(),
                edge_fqdn_patterns: vec!["*.edge.example.com".into()],
            })),
            "a named pattern is what makes a context worth creating"
        );
    }

    /// With the leg off (the default), nothing is dialled and no context id is
    /// produced — the guard on the default posture.
    #[tokio::test]
    async fn the_leg_is_off_by_default() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        set_for_test(None);
        assert!(!enabled());
        assert_eq!(
            create_dns_context(
                "imsi-1",
                5,
                "internet",
                (1, None),
                Ipv4Addr::new(10, 45, 0, 2).into(),
                "http://127.0.0.1:9/nsmf-callback/v1/1/easdf-dns-report/0123456789abcdef"
            )
            .await,
            None
        );
    }

    /// A loopback NRF answering EASDF discovery, plus a loopback EASDF recording
    /// the requests it receives.
    /// The recorded requests: `(method, path, body)`.
    ///
    /// #276 widened this from `(method, path)`. The create body is the only place
    /// the UE address appears, and a test that records just the path cannot tell a
    /// create carrying it from one that does not.
    pub(crate) type SeenRequests = std::sync::Arc<std::sync::Mutex<Vec<(String, String, String)>>>;

    /// The `easdfIpv4Addr` of [`spawn_nrf_and_easdf`].
    pub(crate) const EASDF_ADDRESS: &str = "10.60.0.53";
    /// And its `easdfIpv6Addr`.
    pub(crate) const EASDF_ADDRESS_V6: &str = "2001:db8:60::53";

    pub(crate) async fn spawn_nrf_and_easdf() -> (
        nextgcore_sbi::server::SbiServer,
        nextgcore_sbi::server::SbiServer,
        SeenRequests,
    ) {
        use nextgcore_sbi::message::SbiResponse;
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::net::SocketAddr;

        // #1648: the EASDF and NRF clients honour the SBI profile, and these are
        // loopback plaintext peers (a dev deployment). Set and left set, as every
        // other loopback-plaintext test in this crate does.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: SeenRequests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

        // EASDF: 201 with Location and a DnsContextCreatedData on create, 204 on delete.
        let sink = seen.clone();
        let (easdf_listener, easdf_addr) =
            nextgcore_sbi::test_support::bound_listener().into_parts();
        let easdf_port = easdf_addr.port();
        let easdf = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], easdf_port))),
            easdf_listener,
        );
        easdf
            .start(move |req: SbiRequest| {
                let sink = sink.clone();
                async move {
                    sink.lock().unwrap_or_else(|e| e.into_inner()).push((
                        req.header.method.clone(),
                        req.header.uri.clone(),
                        req.http.content.clone().unwrap_or_default(),
                    ));
                    if req.header.method == "POST" {
                        return SbiResponse::with_status(201)
                            .with_header("Location", "/neasdf-dnscontext/v1/dns-contexts/ctx-abc")
                            .with_json_body(&json!({
                                "easdfIpv4Addr": EASDF_ADDRESS,
                                "easdfIpv6Addr": EASDF_ADDRESS_V6,
                            }))
                            .unwrap_or_else(|_| SbiResponse::with_status(201));
                    }
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("easdf start");

        // NRF: one EASDF advertising BOTH services, the dnscontext one pointing at
        // the EASDF above and the other at a dead port — so selecting the wrong
        // service fails loudly rather than silently working.
        let (nrf_listener, nrf_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let nrf_port = nrf_addr.port();
        let nrf = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], nrf_port))),
            nrf_listener,
        );
        nrf.start(move |_req: SbiRequest| async move {
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({
                    "validityPeriod": 3600,
                    "nfInstances": [{
                        "nfInstanceId": "easdf-1",
                        "nfType": "EASDF",
                        "nfStatus": "REGISTERED",
                        "ipv4Addresses": ["127.0.0.1"],
                        "nfServices": [
                            {"serviceName": "neasdf-baselinednspattern",
                             "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": 1}]},
                            {"serviceName": "neasdf-dnscontext",
                             "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": easdf_port}]}
                        ]
                    }]
                }))
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        })
        .await
        .expect("nrf start");

        set_for_test(Some(EasdfConfig {
            nrf_uri: format!("http://127.0.0.1:{nrf_port}"),
            edge_fqdn_patterns: vec!["*.edge.example.com".to_string()],
        }));
        (nrf, easdf, seen)
    }

    /// Which names a configured pattern takes, as before with `domainNames`; and no `sd` for
    /// a slice without one.
    #[test]
    fn a_configured_pattern_becomes_a_matching_rule_3326() {
        let condition = |pattern: &str| {
            let rule = fqdn_pattern(pattern);
            let condition = &rule["stringMatchingRule"]["stringMatchingConditions"][0];
            (
                condition["matchingOperator"].as_str().unwrap().to_string(),
                condition["matchingString"].as_str().unwrap().to_string(),
            )
        };
        let of = |operator: &str, text: &str| (operator.to_string(), text.to_string());
        assert_eq!(condition("*.edge.a"), of("ENDS_WITH", ".edge.a"));
        assert_eq!(condition("*.edge.a."), of("ENDS_WITH", ".edge.a"));
        assert_eq!(condition("vr.edge.a"), of("FULL_MATCH", "vr.edge.a"));
        assert_eq!(condition("vr.edge.a."), of("FULL_MATCH", "vr.edge.a"));
        let ue = Ipv4Addr::new(10, 45, 0, 2);
        let body = create_data(
            "ims",
            (2, None),
            ue.into(),
            "http://smf/1",
            &["a".into(), "b".into()],
        );
        assert_eq!(body["sNssai"], json!({ "sst": 2 }));
        let templates = &body["dnsRules"]["1"]["dnsRspMdtList"]["1"];
        assert_eq!(templates["fqdnPatternList"].as_array().unwrap().len(), 2);
    }

    /// The answers to a create: the standard one, one without a body, one of an earlier
    /// release, addresses that are none of a host, and one without an ID.
    #[test]
    fn the_answer_to_a_create_is_read_3326_3059() {
        use nextgcore_sbi::message::SbiResponse;
        let read = |location: Option<&str>, body: Value| {
            let mut resp = SbiResponse::with_status(201);
            if let Some(location) = location {
                resp = resp.with_header("Location", location);
            }
            if !body.is_null() {
                resp = resp.with_json_body(&body).unwrap();
            }
            let easdf = Easdf {
                host: "192.0.2.1".into(),
                port: 80,
                nf_instance_id: None,
            };
            let context = created_context(easdf, &resp)?;
            let (v4, v6) = (context.dns_server, context.dns_server_v6);
            let address = v4.map(|a| a.to_string()).or(v6.map(|a| a.to_string()));
            Some((context.id, address))
        };
        let uri = Some("https://easdf.example.com/neasdf-dnscontext/v1/dns-contexts/7");
        let found = |address: Option<&str>| Some(("7".to_string(), address.map(str::to_string)));
        let v4 = json!({ "easdfIpv4Addr": "10.60.0.53", "supportedFeatures": "0" });
        assert_eq!(read(uri, v4), found(Some("10.60.0.53")));
        assert_eq!(read(uri, Value::Null), found(None));
        assert_eq!(
            read(uri, json!({ "easdfIpv6Addr": "2001:db8::1" })),
            found(Some("2001:db8::1"))
        );
        for unusable in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.251",
            "255.255.255.255",
            "x",
            "",
        ] {
            assert_eq!(read(uri, json!({ "easdfIpv4Addr": unusable })), found(None));
        }
        for unusable in ["::", "::1", "ff02::fb", "fe80::1", "::ffff:10.60.0.53", "x"] {
            assert_eq!(read(uri, json!({ "easdfIpv6Addr": unusable })), found(None));
        }
        assert_eq!(
            read(None, json!({ "dnsContextId": "7", "supi": "x" })),
            found(None)
        );
        assert_eq!(read(None, json!({ "easdfIpv4Addr": "10.60.0.53" })), None);
        assert_eq!(read(Some("/"), Value::Null), None);
    }

    /// A `DnsContextNotification` with bodies written from the API file, the report of an
    /// earlier release, and what is refused.
    #[test]
    fn a_report_is_read_3326() {
        let at = "2026-01-01T00:00:00Z";
        let report = DnsReport::read(&json!({ "eventreportList": [
            { "timestamp": at, "dnsRuleId": 1, "dnsQueryReport": { "fqdn": "q.edge.a" } },
            { "timestamp": at, "dnsRspReport": { "fqdn": "r.edge.a",
                "easIpv4Addresses": ["10.80.0.8", "10.80.0.9"],
                "easIpv6Addresses": ["2001:db8::8"],
                "ecsOption": { "sourcePrefixLength": 24, "ipAddr": { "ipv4Addr": "10.45.0.0" } } } },
            { "timestamp": at, "dnsMsgId": "4", "dnsRspReport": {} },
            { "timestamp": at }
        ] }))
        .expect("read");
        assert_eq!(report.context_id, None);
        assert_eq!(report.names, ["q.edge.a", "r.edge.a"]);
        assert_eq!(report.addresses, ["10.80.0.8", "10.80.0.9", "2001:db8::8"]);

        let earlier =
            json!({ "dnsContextId": "7", "fqdn": "r.edge.a", "easIpAddresses": ["10.80.0.8"] });
        let earlier = DnsReport::read(&earlier).expect("read");
        assert_eq!(earlier.context_id.as_deref(), Some("7"));
        assert_eq!(earlier.addresses, ["10.80.0.8"]);

        let cause = |body: Value| DnsReport::read(&body).expect_err("refused").0;
        for missing in [
            json!({}),
            json!([]),
            json!("x"),
            json!({ "dnsContextId": "" }),
        ] {
            assert_eq!(cause(missing), "MANDATORY_IE_MISSING");
        }
        for wrong in [
            json!([]),
            json!(null),
            json!({ "timestamp": at }),
            json!([{ "dnsRspReport": { "fqdn": "a" } }]),
            json!([{ "timestamp": at, "dnsRspReport": { "easIpv4Addresses": ["10.80.0"] } }]),
            json!([{ "timestamp": at, "dnsRspReport": { "easIpv6Addresses": ["10.80.0.8"] } }]),
        ] {
            assert_eq!(
                cause(json!({ "eventreportList": wrong })),
                "MANDATORY_IE_INCORRECT"
            );
        }
    }

    /// #114 acceptance: with the leg enabled, the SMF discovers an EASDF, POSTs a
    /// DNS context, returns the assigned id, and DELETEs it on release.
    ///
    /// Over real HTTP against loopback NRF and EASDF servers, so the discovery
    /// query, the create body and the delete path are all on the wire rather than
    /// stubbed. The recorded `(method, path)` list is the assertion: a test that
    /// only checked the returned id would pass against a create that never
    /// happened.
    #[tokio::test]
    async fn the_dns_context_is_created_and_deleted_over_the_wire() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let (nrf, easdf, seen) = spawn_nrf_and_easdf().await;

        let context = create_dns_context(
            "imsi-001010000000001",
            5,
            "internet",
            (1, Some("00000a")),
            Ipv4Addr::new(10, 45, 0, 2).into(),
            "http://127.0.0.1:9/nsmf-callback/v1/1/easdf-dns-report/0123456789abcdef",
        )
        .await
        .expect("a context");
        assert_eq!(context.id, "ctx-abc", "the ID is the end of Location");
        assert_eq!(context.dns_server, EASDF_ADDRESS.parse().ok());

        let deleted = delete_dns_context(Some(&context.easdf), &context.id, false).await;
        assert_eq!(deleted, Deletion::Deleted);

        let requests = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            requests
                .iter()
                .filter(|(m, p, _)| m == "POST" && p == "/neasdf-dnscontext/v1/dns-contexts")
                .count(),
            1,
            "exactly one DNS context create, got {requests:?}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(
                    |(m, p, _)| m == "DELETE" && p == "/neasdf-dnscontext/v1/dns-contexts/ctx-abc"
                )
                .count(),
            1,
            "the matching delete must be issued, got {requests:?}"
        );

        // #3326: a DnsContextCreateData, and no member that it does not have.
        let create = requests
            .iter()
            .find(|(m, p, _)| m == "POST" && p == "/neasdf-dnscontext/v1/dns-contexts")
            .expect("the create request");
        let body: serde_json::Value =
            serde_json::from_str(&create.2).expect("the create body is JSON");
        assert_eq!(
            body,
            json!({
                "dnn": "internet",
                "sNssai": { "sst": 1, "sd": "00000a" },
                "ueIpv4Addr": "10.45.0.2",
                "notifyUri": "http://127.0.0.1:9/nsmf-callback/v1/1/easdf-dns-report/0123456789abcdef",
                "dnsRules": { "1": {
                    "dnsRuleId": "1",
                    "precedence": 1,
                    "dnsRspMdtList": { "1": { "mdtId": "1", "fqdnPatternList": [
                        { "stringMatchingRule": { "stringMatchingConditions": [
                            { "matchingString": ".edge.example.com", "matchingOperator": "ENDS_WITH" }
                        ] } }
                    ] } },
                    "actionList": { "1": { "applyAction": "REPORT" } }
                } }
            })
        );

        set_for_test(None);
        easdf.stop().await.expect("stop");
        nrf.stop().await.expect("stop");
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
            let r = sample_search_result("EASDF", "neasdf-dnscontext", host, 7794);
            assert_eq!(
                dnscontext_endpoint(&r["nfInstances"][0]),
                Some((dialled_host(host), 7794))
            );
        }
    }
}
