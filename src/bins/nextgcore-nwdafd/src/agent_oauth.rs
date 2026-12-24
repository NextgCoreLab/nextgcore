//! Deny by default for application functions, for the demo d446c-agent-oauth
//! (nextgsim#485, cargo feature `demo-d446c-agent-oauth`).
//!
//! TS 29.520 §4.3.1.3.2 lets an AF consume Nnwdaf services, so by default the NRF
//! gives every registered and authenticated AF a token for them. `allowedNfTypes`
//! cannot tell one AF from another. While this demo is active, each NF service that
//! admits AFs is registered with the TS 29.510 Table 6.1.6.2.3-1 maps instead:
//!
//! - `allowedOperationsPerNfType` lists every type the service admits except AF;
//! - in mode `granted`, `allowedOperationsPerNfInstance` of
//!   `nnwdaf-analyticsinfo` lists the instances in
//!   `nwdaf.demo_d446c.granted_instances`.
//!
//! NOTE 11 of that table: an NF type or instance not listed "is disallowed to
//! access the NF service instance". The NRF decides; this module only registers the
//! maps, which narrow what the default grants.
//!
//! The NRF grants a service-level scope when any registered NWDAF permits it, and
//! every NWDAF accepts that token (TS 29.510 §6.3.5.2.4: the audience is the NF
//! type). So the denial holds only when every NWDAF of the NRF registers the maps.

use std::sync::OnceLock;

use nextgcore_demo::demo_log;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

/// The demo key (nextgsim#458 convention).
pub const DEMO_KEY: &str = "d446c-agent-oauth";

/// What this binary registers under the `demo-d446c-agent-oauth` feature. `granted`
/// is the main arm; `deny-default` registers no instance at all.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: &["granted", "deny-default"],
    requires: &[],
};

/// The one service an instance can be granted.
const GRANTED_SERVICE: &str = "nnwdaf-analyticsinfo";

/// Why the demo cannot start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum D446cConfigError {
    #[error(
        "demo {DEMO_KEY} needs an nwdafd that requires access tokens \
         (NEXTGCORE_SBI_OAUTH2_REQUIRE=1 or nwdaf.sbi.oauth2.require: true)"
    )]
    RequiresOauth2,
    #[error(
        "demo {DEMO_KEY} mode granted needs nwdaf.demo_d446c.granted_instances, a list of the NF \
         instance IDs to grant"
    )]
    NoGrantedInstance,
    #[error("nwdaf.demo_d446c.granted_instances: {entry} is not an NF instance ID (a UUID)")]
    BadInstanceId { entry: String },
    #[error("nwdaf.demo_d446c: unknown key {key}; the only key is granted_instances")]
    UnknownKey { key: String },
    #[error(
        "demo {DEMO_KEY} mode granted: nwdaf.sbi.nrf_profile.allowed_nf_types does not admit AF, \
         so no instance grant could take effect"
    )]
    AfNotAllowed,
}

/// The active demo: the instances granted `nnwdaf-analyticsinfo`, none in mode
/// `deny-default`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grants {
    instances: Vec<String>,
}

/// Decide the grants from the demo's mode and the config. `None` while the demo is
/// off, when `nwdaf.demo_d446c` is not read. In `deny-default` it is not read
/// either, so the two modes can share one config.
pub fn resolve(
    mode: Option<&str>,
    root: &serde_yaml::Value,
    oauth2_required: bool,
    allowed_nf_types: &[String],
) -> Result<Option<Grants>, D446cConfigError> {
    let Some(mode) = mode else {
        return Ok(None);
    };
    if !oauth2_required {
        return Err(D446cConfigError::RequiresOauth2);
    }
    if mode != "granted" {
        return Ok(Some(Grants { instances: vec![] }));
    }
    let block = root.get("nwdaf").and_then(|n| n.get("demo_d446c"));
    if let Some(map) = block.and_then(|b| b.as_mapping()) {
        if let Some(key) = map.keys().find(|k| k.as_str() != Some("granted_instances")) {
            return Err(D446cConfigError::UnknownKey {
                key: format!("{key:?}"),
            });
        }
    }
    let entries = block
        .and_then(|b| b.get("granted_instances"))
        .and_then(|l| l.as_sequence())
        .filter(|l| !l.is_empty())
        .ok_or(D446cConfigError::NoGrantedInstance)?;
    let mut instances: Vec<String> = Vec::new();
    for entry in entries {
        // The NRF compares the map's keys with the lower-case ID it keeps.
        let id = entry
            .as_str()
            .map(str::to_ascii_lowercase)
            .filter(|id| uuid::Uuid::parse_str(id).is_ok_and(|u| u.to_string() == *id))
            .ok_or_else(|| D446cConfigError::BadInstanceId {
                entry: format!("{entry:?}"),
            })?;
        if !instances.contains(&id) {
            instances.push(id);
        }
    }
    if !allowed_nf_types.iter().any(|t| is_af(t)) {
        return Err(D446cConfigError::AfNotAllowed);
    }
    Ok(Some(Grants { instances }))
}

fn is_af(nf_type: &str) -> bool {
    nf_type.eq_ignore_ascii_case("AF")
}

impl Grants {
    /// Register the maps on every NF service of `profile` that admits AFs, selected
    /// by that and not by name, so a service added later is covered. Returns the log
    /// line of each.
    pub fn apply(&self, profile: &mut Value) -> Vec<String> {
        let types = |v: &Value| -> Vec<String> {
            let list = v.get("allowedNfTypes").and_then(Value::as_array);
            let names = list.into_iter().flatten().filter_map(Value::as_str);
            names.map(str::to_string).collect()
        };
        let of_profile = types(profile);
        let mut lines = Vec::new();
        let services = profile.get_mut("nfServices").and_then(Value::as_array_mut);
        for service in services.into_iter().flatten() {
            // NOTE 5: the service's own list prevails over the profile's.
            let mut admitted = types(service);
            if admitted.is_empty() {
                admitted = of_profile.clone();
            }
            if !admitted.iter().any(|t| is_af(t)) {
                continue;
            }
            admitted.retain(|t| !is_af(t));
            let name = service["serviceName"].as_str().unwrap_or("").to_string();
            let per_type: serde_json::Map<String, Value> = admitted
                .iter()
                .map(|t| (t.clone(), json!([name])))
                .collect();
            service["allowedOperationsPerNfType"] = Value::Object(per_type);
            let granted: &[String] = if name == GRANTED_SERVICE {
                &self.instances
            } else {
                &[]
            };
            if !granted.is_empty() {
                let per_instance: serde_json::Map<String, Value> = granted
                    .iter()
                    .map(|id| (id.clone(), json!([name])))
                    .collect();
                service["allowedOperationsPerNfInstance"] = Value::Object(per_instance);
            }
            lines.push(format!(
                "{name} grants: types=[{}] (AF withheld) instances=[{}]",
                admitted.join(","),
                granted.join(",")
            ));
        }
        lines
    }
}

static GRANTS: OnceLock<Option<Grants>> = OnceLock::new();

/// Keep the start-up decision for the rest of the process.
pub fn install(grants: Option<Grants>) {
    let _ = GRANTS.set(grants);
}

fn installed() -> Option<&'static Grants> {
    GRANTS.get().and_then(Option::as_ref)
}

/// Register the installed grants in `profile`; nothing while the demo is off. The
/// lines are logged once, not for every registration attempt.
pub fn advertise(profile: &mut Value) {
    static LOGGED: std::sync::Once = std::sync::Once::new();
    if let Some(grants) = installed() {
        let lines = grants.apply(profile);
        LOGGED.call_once(|| {
            for line in &lines {
                demo_log!(info, DEMO_KEY, "{line}");
            }
        });
    }
}

/// Log which consumer an Nnwdaf_AnalyticsInfo answer went to: the subject of the
/// access token the listener verified. `event` is already safe to log.
pub fn log_answer(event: &str, request: &SbiRequest, response: &SbiResponse) {
    if installed().is_some() {
        demo_log!(
            info,
            DEMO_KEY,
            "{}",
            answer_line(event, request.oauth2_subject.as_deref(), response.status)
        );
    }
}

fn answer_line(event: &str, subject: Option<&str>, status: u16) -> String {
    let subject = subject.map_or_else(
        || "<no subject>".to_string(),
        crate::sbi_handler::loggable_token,
    );
    format!("AnalyticsInfo {event} answered {status} to {subject}")
}

#[cfg(test)]
mod tests;
