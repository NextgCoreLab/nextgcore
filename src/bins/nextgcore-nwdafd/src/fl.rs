//! Horizontal federated learning among NWDAFs (TS 23.288 §6.2C, demo
//! d445e-nwdaf-hfl, nextgsim#482): the `nwdaf.fl` config, its start-up checks
//! and the NF profile additions.
//!
//! The whole protocol is demo-gated: it needs the `hfl` cargo feature, the
//! `demo:` block with `d445e-nwdaf-hfl` enabled, and `nwdaf.fl`. Without the
//! block, `nwdaf.fl` is not even parsed and nwdafd behaves as without the
//! feature.
//!
//! An FL capability belongs to the MTLF: TS 29.510 Table 6.1.6.3.19-1 defines
//! `FlCapabilityType` as "NWDAF containing MTLF as Horizontal Federated
//! Learning server" or "client" (`29510-k00.txt:18731-18748`). So `nwdaf.fl`
//! with `nwdaf.role: anlf` fails start-up.
//!
//! The live registration carries the profile additions only for what this NWDAF
//! serves ([`live_advert`](crate::fl::live_advert), issue #109): an FL client
//! with a trainer ([`client`](crate::fl::client)), and an FL server that runs
//! ([`server`](crate::fl::server)), which needs a global model.
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub mod client;
#[cfg(feature = "demo-d445e-nwdaf-hfl")]
pub mod demo;
pub mod server;

use nextgcore_sbi::owner_binding;
use serde_json::{json, Value};

use crate::context::AnalyticsId;
use crate::role::Role;

/// The demo key (nextgsim#458 convention).
pub const DEMO_KEY: &str = "d445e-nwdaf-hfl";
/// `federated` (the main arm) and `local-only` (the baseline: no FL run).
pub const MODES: &[&str] = &["federated", "local-only"];

/// What this binary registers under the `hfl` feature.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: MODES,
    requires: &[],
};

/// TS 29.520 §4.6: `Nnwdaf_MLModelTraining` is consumed by an "NWDAF containing
/// MTLF" (`29520-k00.txt:7178`), so the service admits only the NWDAF.
pub const MLMODELTRAINING_ALLOWED_NF_TYPES: &[&str] = &["NWDAF"];

/// The FL role this NWDAF takes (`nwdaf.fl.capability`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    Server,
    Client,
}

impl Capability {
    /// The TS 29.510 `FlCapabilityType` value (Table 6.1.6.3.19-1).
    pub fn fl_capability_type(self) -> &'static str {
        match self {
            Capability::Server => "FL_SERVER",
            Capability::Client => "FL_CLIENT",
        }
    }
}

/// What the server does when a client misses the maximum response time (TS
/// 23.288 §6.2C.2.2 step 5, "based on local configuration").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnTimeout {
    /// Aggregate the updates received so far.
    AggregateReceived,
    /// Keep waiting for the missing clients.
    Wait,
}

/// `nwdaf.fl.time_interval`: advertised as `flTimeInterval` (TS 29.510 Table
/// 6.1.6.2.84-1, a TS 29.571 `TimeWindow`). Kept as configured: an expired
/// window is still advertised, because TS 29.510 gives no rule for one and the
/// NRF does not filter on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeInterval {
    pub start_time: String,
    pub stop_time: String,
}

/// `nwdaf.fl`, validated.
#[derive(Debug, Clone, PartialEq)]
pub struct FlConfig {
    pub capability: Capability,
    pub analytics_ids: Vec<AnalyticsId>,
    pub time_interval: Option<TimeInterval>,
    /// Server only: the most rounds one run takes.
    pub rounds_max: u32,
    /// Server only: the maximum response time sent to the clients, in seconds.
    pub max_response_time_s: u32,
    /// Server only.
    pub on_timeout: OnTimeout,
    /// Server only: the fewest clients a run starts or continues with.
    pub min_clients: u32,
    /// Server only: the per-client sample count cap of the weighted mean
    /// ([`crate::federation::aggregate_weighted`]).
    pub sample_cap: u64,
    /// Server only: a pause between rounds, in milliseconds (demo pacing; it
    /// does not change the result).
    pub round_interval_ms: u32,
    /// Server only: the training stops once the global model reaches this
    /// accuracy, in percent (TS 23.288 §6.2C.2.2 NOTE 4, a server-local
    /// termination condition; non-normative). Unset: the run goes to
    /// `rounds_max`.
    pub target_accuracy: Option<f64>,
}

impl FlConfig {
    /// The defaults, for `capability`.
    pub fn new(capability: Capability) -> Self {
        FlConfig {
            capability,
            analytics_ids: vec![AnalyticsId::NfLoad],
            time_interval: None,
            rounds_max: 10,
            max_response_time_s: 10,
            on_timeout: OnTimeout::AggregateReceived,
            min_clients: 2,
            sample_cap: 100_000,
            round_interval_ms: 0,
            target_accuracy: None,
        }
    }
}

/// Why `nwdaf.fl` was refused. Every one fails start-up.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum FlConfigError {
    #[error("nwdaf.fl must be a mapping")]
    NotAMapping,
    #[error("unknown key nwdaf.fl.{key}")]
    UnknownKey { key: String },
    #[error("nwdaf.fl.capability is required (server or client)")]
    MissingCapability,
    #[error("nwdaf.fl.{key}: {reason}")]
    InvalidValue { key: &'static str, reason: String },
    #[error("nwdaf.fl.capability server_and_client is not supported; use server or client")]
    UnsupportedCapability,
    #[error("nwdaf.fl.{key} applies only to capability server")]
    ServerOnlyKey { key: &'static str },
    #[error("nwdaf.fl needs an MTLF (TS 29.510 FlCapabilityType); nwdaf.role is anlf")]
    RequiresMtlf,
    #[error(
        "nwdaf.fl needs OAuth2 enforced on this listener (NEXTGCORE_SBI_OAUTH2_REQUIRE or \
         sbi.oauth2.require): training subscriptions are bound to the verified caller"
    )]
    RequiresOauth2,
}

/// The keys only an FL server uses.
const SERVER_KEYS: &[&str] = &[
    "rounds_max",
    "max_response_time_s",
    "on_timeout",
    "min_clients",
    "sample_cap",
    "round_interval_ms",
    "target_accuracy",
];

fn invalid(key: &'static str, reason: impl Into<String>) -> FlConfigError {
    FlConfigError::InvalidValue {
        key,
        reason: reason.into(),
    }
}

fn int_in(
    v: &serde_yaml::Value,
    key: &'static str,
    min: u64,
    max: u64,
) -> Result<u64, FlConfigError> {
    v.as_u64()
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| invalid(key, format!("must be an integer {min}..={max}")))
}

fn rfc3339(
    v: Option<&serde_yaml::Value>,
    key: &'static str,
) -> Result<(String, i64), FlConfigError> {
    let s = v
        .and_then(|v| v.as_str())
        .ok_or_else(|| invalid(key, "needs start_time and stop_time as RFC 3339 strings"))?;
    let t = chrono::DateTime::parse_from_rfc3339(s)
        .map_err(|e| invalid(key, format!("{s:?} is not RFC 3339: {e}")))?;
    Ok((s.to_string(), t.timestamp_millis()))
}

/// Parse and check `block` (the value of `nwdaf.fl`).
pub fn parse(block: &serde_yaml::Value) -> Result<FlConfig, FlConfigError> {
    let map = block.as_mapping().ok_or(FlConfigError::NotAMapping)?;
    let mut keys = Vec::new();
    for k in map.keys() {
        let key = k.as_str().ok_or_else(|| FlConfigError::UnknownKey {
            key: format!("{k:?}"),
        })?;
        if key != "capability"
            && key != "analytics_ids"
            && key != "time_interval"
            && !SERVER_KEYS.contains(&key)
        {
            return Err(FlConfigError::UnknownKey {
                key: key.to_string(),
            });
        }
        keys.push(key);
    }
    let capability = match block.get("capability").map(|v| v.as_str()) {
        None => return Err(FlConfigError::MissingCapability),
        Some(Some("server")) => Capability::Server,
        Some(Some("client")) => Capability::Client,
        Some(Some("server_and_client")) => return Err(FlConfigError::UnsupportedCapability),
        Some(_) => return Err(invalid("capability", "must be server or client")),
    };
    if capability == Capability::Client {
        if let Some(key) = SERVER_KEYS.iter().find(|k| keys.contains(k)) {
            return Err(FlConfigError::ServerOnlyKey { key });
        }
    }
    let mut cfg = FlConfig::new(capability);
    if let Some(v) = block.get("analytics_ids") {
        let list = v
            .as_sequence()
            .filter(|l| (1..=8).contains(&l.len()))
            .ok_or_else(|| invalid("analytics_ids", "must be a list of 1..=8 Analytics IDs"))?;
        let mut ids = Vec::new();
        for item in list {
            let name = item.as_str().unwrap_or_default();
            let id = AnalyticsId::from_str(name)
                .filter(|id| crate::ml_service::provisions_ml_event(*id))
                .ok_or_else(|| {
                    invalid(
                        "analytics_ids",
                        format!("{item:?} is not an Analytics ID this MTLF trains"),
                    )
                })?;
            if ids.contains(&id) {
                return Err(invalid("analytics_ids", format!("{name} is listed twice")));
            }
            ids.push(id);
        }
        cfg.analytics_ids = ids;
    }
    if let Some(v) = block.get("time_interval") {
        if v.as_mapping().is_none_or(|m| m.len() != 2) {
            return Err(invalid(
                "time_interval",
                "needs exactly start_time and stop_time",
            ));
        }
        let (start_time, start) = rfc3339(v.get("start_time"), "time_interval")?;
        let (stop_time, stop) = rfc3339(v.get("stop_time"), "time_interval")?;
        if start >= stop {
            return Err(invalid(
                "time_interval",
                "start_time must be before stop_time",
            ));
        }
        cfg.time_interval = Some(TimeInterval {
            start_time,
            stop_time,
        });
    }
    if let Some(v) = block.get("rounds_max") {
        cfg.rounds_max = int_in(v, "rounds_max", 1, 1000)? as u32;
    }
    if let Some(v) = block.get("max_response_time_s") {
        cfg.max_response_time_s = int_in(v, "max_response_time_s", 1, 300)? as u32;
    }
    if let Some(v) = block.get("on_timeout") {
        cfg.on_timeout = match v.as_str() {
            Some("aggregate-received") => OnTimeout::AggregateReceived,
            Some("wait") => OnTimeout::Wait,
            _ => return Err(invalid("on_timeout", "must be aggregate-received or wait")),
        };
    }
    if let Some(v) = block.get("min_clients") {
        cfg.min_clients = int_in(v, "min_clients", 1, 16)? as u32;
    }
    if let Some(v) = block.get("sample_cap") {
        cfg.sample_cap = int_in(v, "sample_cap", 1, 1_000_000_000)?;
    }
    if let Some(v) = block.get("round_interval_ms") {
        cfg.round_interval_ms = int_in(v, "round_interval_ms", 0, 60_000)? as u32;
    }
    if let Some(v) = block.get("target_accuracy") {
        let t = v
            .as_f64()
            .filter(|t| t.is_finite() && (0.0..=100.0).contains(t))
            .ok_or_else(|| invalid("target_accuracy", "must be a number 0..=100 (percent)"))?;
        cfg.target_accuracy = Some(t);
    }
    Ok(cfg)
}

/// What start-up decided for FL.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Plan {
    /// No `nwdaf.fl`, or the demo is off with no `nwdaf.fl`.
    #[default]
    Off,
    /// `nwdaf.fl` is present but the demo is off: not parsed, not used.
    Ignored,
    /// The demo is on and `nwdaf.fl` is valid.
    Configured(FlConfig),
}

/// Decide FL from the demo's mode, the config root, the role and whether this
/// listener enforces OAuth2. With the demo off nothing is parsed, so nwdafd
/// behaves as without the feature.
pub fn resolve(
    mode: Option<&str>,
    root: &serde_yaml::Value,
    role: Role,
    oauth2_required: bool,
) -> Result<Plan, FlConfigError> {
    let block = root.get("nwdaf").and_then(|n| n.get("fl"));
    let (Some(_), Some(block)) = (mode, block) else {
        return Ok(if block.is_some() {
            Plan::Ignored
        } else {
            Plan::Off
        });
    };
    let cfg = parse(block)?;
    if !role.serves_mtlf() {
        return Err(FlConfigError::RequiresMtlf);
    }
    if !oauth2_required {
        return Err(FlConfigError::RequiresOauth2);
    }
    Ok(Plan::Configured(cfg))
}

/// Log the decision (start-up).
pub fn announce(plan: &Plan) {
    match plan {
        Plan::Off => {}
        Plan::Ignored => log::info!("nwdaf.fl ignored: demo {DEMO_KEY} is not enabled"),
        Plan::Configured(cfg) => nextgcore_demo::demo_log!(
            info,
            DEMO_KEY,
            "fl configured capability={} analytics={}",
            cfg.capability.fl_capability_type(),
            analytics_list(cfg)
        ),
    }
}

fn analytics_list(cfg: &FlConfig) -> String {
    cfg.analytics_ids
        .iter()
        .map(|id| id.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

static PLAN: OnceLock<Plan> = OnceLock::new();

/// Keep the start-up decision for the rest of the process.
pub fn install(plan: Plan) {
    let _ = PLAN.set(plan);
}

/// The start-up decision ([`Plan::Off`] before [`install`]).
pub fn installed() -> &'static Plan {
    static OFF: Plan = Plan::Off;
    PLAN.get().unwrap_or(&OFF)
}

/// The FL config the live NF profile advertises. A profile advertises only
/// what is served (issue #109):
///
/// - an FL client, only with a trainer installed (`trainer_installed`): without
///   local training data every Subscribe is refused ([`client`]);
/// - an FL server, only while its engine runs (`server_runs`): without a global
///   model no run ever starts ([`server`]).
pub fn live_advert(plan: &Plan, trainer_installed: bool, server_runs: bool) -> Option<&FlConfig> {
    let Plan::Configured(cfg) = plan else {
        return None;
    };
    let served = match cfg.capability {
        Capability::Client => trainer_installed,
        Capability::Server => server_runs,
    };
    served.then_some(cfg)
}

/// The `MlAnalyticsInfo` item (TS 29.510 Table 6.1.6.2.84-1) this NWDAF's FL
/// role adds to `nwdafInfo.mlAnalyticsList`: its Analytics IDs, its
/// `flCapabilityType` and, if configured, `flTimeInterval`. A separate item,
/// never merged into the provisioning item, so FL is not claimed for an event
/// only provisioned, nor provisioning for an event only trained.
pub fn ml_analytics_item(cfg: &FlConfig) -> Value {
    let ids: Vec<&str> = cfg.analytics_ids.iter().map(|id| id.as_str()).collect();
    let mut item = json!({
        "mlAnalyticsIds": ids,
        "flCapabilityType": cfg.capability.fl_capability_type(),
    });
    if let Some(t) = &cfg.time_interval {
        item["flTimeInterval"] = json!({ "startTime": t.start_time, "stopTime": t.stop_time });
    }
    item
}

/// The `nnwdaf-mlmodeltraining` service an FL client offers; `None` for a
/// server, which consumes the service.
pub fn training_service(
    cfg: &FlConfig,
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: nextgcore_sbi::types::UriScheme,
) -> Option<Value> {
    (cfg.capability == Capability::Client).then(|| {
        json!({
            "serviceInstanceId": format!("{nf_instance_id}-nnwdaf-mlmodeltraining"),
            "serviceName": "nnwdaf-mlmodeltraining",
            "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
            "scheme": scheme.as_str(),
            "nfServiceStatus": "REGISTERED",
            "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
            "allowedNfTypes": MLMODELTRAINING_ALLOWED_NF_TYPES
        })
    })
}

/// The Nnrf_NFDiscovery query for NWDAFs that offer `service` and take the FL
/// role `capability` for `event` (TS 23.288 §6.2C.2.1 steps 4-6).
pub fn discovery_query(service: &str, event: AnalyticsId, capability: Capability) -> String {
    let want = json!([{
        "mlAnalyticsIds": [event.as_str()],
        "flCapabilityType": capability.fl_capability_type(),
    }]);
    format!(
        "service-names={service}&ml-analytics-info-list={}",
        nextgcore_sbi::uri_encode::encode_query_value(&want.to_string())
    )
}

/// The NWDAFs in a `SearchResult` that [`discovery_query`] asks for, other than
/// this one, as `(nfInstanceId, host, port)` in id order. The capability is
/// checked again here: an NRF ignores a query parameter it does not support.
pub fn peers_in(
    result: &Value,
    service: &str,
    event: AnalyticsId,
    capability: Capability,
    own_id: &str,
) -> Vec<(String, String, u16)> {
    let mut found: BTreeMap<String, (String, u16)> = BTreeMap::new();
    let list = result.get("nfInstances").and_then(Value::as_array);
    for inst in list.into_iter().flatten() {
        let id = inst
            .get("nfInstanceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        if !(1..=64).contains(&id.len())
            || !id.bytes().all(plain)
            || owner_binding::same_nf_instance_id(id, own_id)
            || inst.get("nfType").and_then(Value::as_str) != Some("NWDAF")
            || !takes_role(inst, event, capability)
        {
            continue;
        }
        if let Some(at) = crate::nrf_discovery::service_endpoint(inst, service) {
            found.insert(id.to_ascii_lowercase(), at);
        }
    }
    found
        .into_iter()
        .map(|(id, (host, port))| (id, host, port))
        .collect()
}

fn takes_role(inst: &Value, event: AnalyticsId, capability: Capability) -> bool {
    let list = inst
        .get("nwdafInfo")
        .and_then(|i| i.get("mlAnalyticsList"))
        .and_then(Value::as_array);
    list.into_iter().flatten().any(|item| {
        let ids = item.get("mlAnalyticsIds").and_then(Value::as_array);
        let offered = item.get("flCapabilityType").and_then(Value::as_str);
        let takes = offered == Some(capability.fl_capability_type())
            || offered == Some("FL_SERVER_AND_CLIENT");
        takes
            && ids
                .into_iter()
                .flatten()
                .any(|i| i.as_str() == Some(event.as_str()))
    })
}

/// Add `cfg`'s FL item and service to an NF profile built by
/// `build_nf_profile_for`. A server's `nnwdaf-mlmodelprovision` also names
/// FederatedLearning, which it then negotiates.
pub fn advertise(
    profile: &mut Value,
    cfg: &FlConfig,
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: nextgcore_sbi::types::UriScheme,
) {
    if let Some(info) = profile.get_mut("nwdafInfo").and_then(|i| i.as_object_mut()) {
        let list = info
            .entry("mlAnalyticsList")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(list) = list.as_array_mut() {
            list.push(ml_analytics_item(cfg));
        }
    }
    if cfg.capability == Capability::Server {
        let services = profile.get_mut("nfServices").and_then(|s| s.as_array_mut());
        for service in services.into_iter().flatten() {
            if service["serviceName"] == "nnwdaf-mlmodelprovision" {
                service["supportedFeatures"] =
                    json!(crate::ml_service::MLMODELPROVISION_FL_FEATURES);
            }
        }
    }
    if let Some(service) = training_service(cfg, nf_instance_id, sbi_addr, sbi_port, scheme) {
        if let Some(services) = profile.get_mut("nfServices").and_then(|s| s.as_array_mut()) {
            services.push(service);
        }
    }
}

#[cfg(test)]
mod tests;
