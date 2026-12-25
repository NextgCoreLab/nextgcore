//! The Edge Configuration Server role (issue #107, TS 23.558 §8.3, TS 29.558 §5.2).
//!
//! # What was missing
//!
//! The ECS is the entry point through which an EEC bootstraps the edge enabler
//! layer: service provisioning over EDGE-4, EES registration over EDGE-6, and
//! target-EES discovery. **None of the eight ECS-side APIs had a server anywhere
//! in this workspace.** The only ECS-facing code was the EES's own EDGE-6
//! registration *client*, so an EEC had no bootstrap path at all and an EES could
//! not be brought into a deployment through an ECS.
//!
//! # Why a role inside eesd rather than a new binary
//!
//! #107 offers either. This is the role, for three reasons:
//!
//! - **An ECS is not a 5GC NF.** It has no `nfType` in TS 29.510 — the same fact
//!   that made `ecs_registration` replace eesd's old (incorrect) NRF
//!   self-registration. So a separate binary would gain none of the NF machinery
//!   (NRF profile, heartbeat, discovery) that justifies one for nefd/easdfd/tsctsf,
//!   the precedents #107 cites.
//! - **The registry an ECS needs is the registry this process already keeps.** The
//!   EES's own EAS pool is what `Eecs_TargetEESDiscovery` matches against, and
//!   crossing a process boundary to read it would mean inventing a protocol that
//!   TS 29.558 does not define.
//! - **It costs one runtime switch instead of a Dockerfile, a compose service, a
//!   config file and a health probe**, none of which #107 asks for.
//!
//! Gated on `ECS_ROLE=1` and **off by default**, so a deployment that does not
//! want an ECS serves exactly the routes it served before. A **runtime** switch
//! rather than the cargo feature #107 suggests, because this project has a recorded
//! convention for that: a feature-gated path is left uncompiled by CI and rots.
//! With the switch off the routes answer 404 exactly as they did before, which is
//! what makes the default safe.
//!
//! # Scope: three of the eight APIs
//!
//! #107's own suggested approach scopes the initial surface to three, "to stay
//! implementable": `Eecs_ServiceProvisioning`, `Eecs_EESRegistration` and
//! `Eecs_TargetEESDiscovery`. The other five are named in the spec's ceilings
//! rather than stubbed, because a route answering a fabricated 2xx is worse than a
//! 404: the 404 is honest about not being implemented.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, RwLock};

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::server::{
    send_bad_request, send_error, send_method_not_allowed, send_not_found,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::ecs_registration::{EesProfile, EesRegistration};
use crate::types::{
    apply_merge_patch, epoch_to_rfc3339, is_expired, now_epoch, parse_rfc3339_to_epoch,
    LocationArea5G, NetworkAreaInfo, ServiceArea,
};

/// Is the ECS role enabled for this process?
static ECS_ROLE_ENABLED: AtomicBool = AtomicBool::new(false);

/// Enable the ECS role (called once at startup when `ECS_ROLE=1`).
pub fn enable() {
    ECS_ROLE_ENABLED.store(true, Ordering::SeqCst);
    log::info!(
        "[EES] ECS role ENABLED: serving eecs-serviceprovisioning/v1, \
         eecs-eesregistration/v1 and eecs-targeteesdiscovery/v1 (TS 29.558 §5.2)"
    );
}

/// Whether the ECS role is enabled.
pub fn enabled() -> bool {
    ECS_ROLE_ENABLED.load(Ordering::SeqCst)
}

/// Read `ECS_ROLE` and enable accordingly. Called once from `main`.
pub fn init_from_env() {
    match std::env::var("ECS_ROLE").as_deref() {
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes") | Ok("on") => enable(),
        _ => log::info!(
            "[EES] ECS role DISABLED (set ECS_ROLE=1 to enable): the eecs-* paths answer 404, \
             exactly as before #107"
        ),
    }
}

/// Test-only: set the switch without going through startup.
///
/// The caller must hold the crate's process-state test lock: this switch and the
/// registry below are process-global.
#[cfg(test)]
pub fn set_for_test(on: bool) {
    ECS_ROLE_ENABLED.store(on, Ordering::SeqCst);
}

// ============================================================================
// The configuration, `ees.ecs`
// ============================================================================

/// The block `ees.<key>` of the config root. Absent or null: `None`.
pub fn ees_block<T: DeserializeOwned>(
    root: &serde_yaml::Value,
    key: &str,
) -> Result<Option<T>, String> {
    match root.get("ees").and_then(|ees| ees.get(key)) {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(block) => serde_yaml::from_value(block.clone())
            .map(Some)
            .map_err(|e| format!("ees.{key}: {e}")),
    }
}

/// The config key, under the `ees:` block.
pub const ECS_KEY: &str = "ecs";

/// A `Snssai` (TS 29.571).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snssai {
    sst: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    sd: Option<String>,
}

/// The connection of an edge data network, for the `EDNConInfo` of an EEC.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct DataNetwork {
    dnn: String,
    snssai: Option<Snssai>,
    /// The EESs in it. Absent: every EES that no other entry names.
    ees_ids: Option<Vec<String>>,
}

/// `ees.ecs`: what the ECS role needs beyond the registrations.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct EcsConfig {
    data_networks: Vec<DataNetwork>,
    max_registrations: usize,
}

impl Default for EcsConfig {
    fn default() -> Self {
        Self {
            data_networks: Vec::new(),
            max_registrations: 1024,
        }
    }
}

impl EcsConfig {
    /// From the config root. Absent or null: the default. Anything malformed fails start-up.
    pub fn from_root(root: &serde_yaml::Value) -> Result<Self, String> {
        let config: Self = ees_block(root, ECS_KEY)?.unwrap_or_default();
        let open = |n: &&DataNetwork| n.ees_ids.is_none();
        if config.data_networks.iter().filter(open).count() > 1 {
            return Err(format!(
                "ees.{ECS_KEY}.data_networks: only one entry can be without ees_ids"
            ));
        }
        for network in &config.data_networks {
            let sd = network.snssai.as_ref().and_then(|s| s.sd.as_deref());
            let hex = |sd: &str| sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit());
            if network.dnn.trim().is_empty() || !sd.is_none_or(hex) {
                return Err(format!(
                    "ees.{ECS_KEY}.data_networks: an entry needs a dnn, and an sd is 6 hex digits"
                ));
            }
        }
        Ok(config)
    }

    /// The `EDNConInfo` for the EES of `profile`: the operator's entry, else the DNN that
    /// the EES registered.
    fn connection(&self, profile: &EesProfile) -> Value {
        let names = |n: &&DataNetwork| {
            let ids = n.ees_ids.as_ref();
            ids.is_some_and(|ids| ids.contains(&profile.ees_id))
        };
        let networks = &self.data_networks;
        let network = networks
            .iter()
            .find(names)
            .or_else(|| networks.iter().find(|n| n.ees_ids.is_none()));
        let mut info = json!({});
        if let Some(network) = network {
            info["dnn"] = json!(network.dnn);
            if let Some(snssai) = &network.snssai {
                info["snssai"] = json!(snssai);
            }
        } else if let Some(dnn) = profile.other.get("ednInfoSets").and_then(|e| e.get("dnn")) {
            info["dnn"] = dnn.clone();
        }
        info
    }
}

static CONFIG: RwLock<Option<EcsConfig>> = RwLock::new(None);

/// Publish `ees.ecs`. Called once at start-up.
pub fn set_config(config: EcsConfig) {
    *CONFIG.write().unwrap_or_else(|e| e.into_inner()) = Some(config);
}

fn config() -> EcsConfig {
    let set = CONFIG.read().unwrap_or_else(|e| e.into_inner());
    set.clone().unwrap_or_default()
}

// ============================================================================
// The registry
// ============================================================================

/// The life of a registration whose EES proposed none.
pub const DEFAULT_LIFETIME_SECS: i64 = 600;

/// One EES registration held by this ECS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StoredEesRegistration {
    /// Server-minted resource id. Never taken from the request: a
    /// consumer-supplied id would let one EES address another's resource.
    pub registration_id: String,
    /// The registration as received, members that this build does not read included. Its
    /// `expTime` is always set.
    #[serde(flatten)]
    pub registration: EesRegistration,
    /// #1937: the verified identity of the EES that registered
    /// (`nextgcore_sbi::owner_binding`); only it may refresh, read or remove
    /// the registration. Never on the wire.
    #[serde(skip)]
    pub owner: Option<String>,
}

/// The registrations by `registrationId`, without the expired ones: an EES that did not
/// update in time is deregistered (TS 29.558 §6.2.2.2.2), whenever the sweep runs.
fn registry() -> MutexGuard<'static, HashMap<String, StoredEesRegistration>> {
    static REG: OnceLock<Mutex<HashMap<String, StoredEesRegistration>>> = OnceLock::new();
    let mut registry = REG
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = now_epoch();
    registry.retain(|id, stored| {
        let expired = is_expired(stored.registration.exp_time.as_deref(), now);
        if expired {
            log::info!("ECS: EES registration {id} expired");
        }
        !expired
    });
    registry
}

/// Remove the expired registrations.
pub fn sweep() {
    drop(registry());
}

/// Every registration currently held, ordered by `eesId`.
pub fn registered_eess() -> Vec<StoredEesRegistration> {
    let mut all: Vec<_> = registry().values().cloned().collect();
    let key = |s: &StoredEesRegistration| {
        let ees_id = s.registration.ees_prof.ees_id.clone();
        (ees_id, s.registration_id.clone())
    };
    all.sort_by_key(key);
    all
}

#[cfg(test)]
pub fn clear_registry_for_test() {
    registry().clear();
}

/// API prefixes, so criterion 1's grep finds them in one place and the router and
/// the docs cannot drift from each other.
pub const API_SERVICE_PROVISIONING: &str = "eecs-serviceprovisioning/v1";
pub const API_EES_REGISTRATION: &str = "eecs-eesregistration/v1";
pub const API_TARGET_EES_DISCOVERY: &str = "eecs-targeteesdiscovery/v1";

// ============================================================================
// Eecs_EESRegistration (EDGE-6, TS 29.558 §9)
// ============================================================================

/// The `EESRegistration` in `value`, with an `expTime`. `Err` is the 400.
fn registration_from(value: Value) -> Result<EesRegistration, Box<SbiResponse>> {
    let bad = |detail: &str, cause: &str| Box::new(send_bad_request(detail, Some(cause)));
    for member in ["eesId", "endPt", "eecRegConf"] {
        if value.get("eesProf").and_then(|p| p.get(member)).is_none() {
            return Err(bad(
                &format!("eesProf.{member} is mandatory"),
                "MANDATORY_IE_MISSING",
            ));
        }
    }
    let mut registration: EesRegistration = serde_json::from_value(value).map_err(|e| {
        bad(
            &format!("Invalid EESRegistration: {e}"),
            "INVALID_MSG_FORMAT",
        )
    })?;
    let profile = &registration.ees_prof;
    if profile.ees_id.trim().is_empty() || profile.end_pt.is_empty() {
        return Err(bad(
            "eesProf.eesId and eesProf.endPt must not be empty",
            "MANDATORY_IE_INCORRECT",
        ));
    }
    let lists = [&profile.eas_ids, &profile.app_locs, &profile.svc_cont_supp];
    if lists.into_iter().flatten().any(Vec::is_empty) {
        return Err(bad(
            "easIds, appLocs and svcContSupp have at least one entry when present",
            "OPTIONAL_IE_INCORRECT",
        ));
    }
    let now = now_epoch();
    match registration.exp_time.as_deref() {
        None => registration.exp_time = Some(epoch_to_rfc3339(now + DEFAULT_LIFETIME_SECS)),
        Some(t) if parse_rfc3339_to_epoch(t).is_none_or(|t| t <= now) => {
            return Err(bad(
                "expTime is not a date-time in the future",
                "OPTIONAL_IE_INCORRECT",
            ))
        }
        Some(_) => {}
    }
    Ok(registration)
}

/// The JSON body of `request`. `Err` is the 400.
fn json_body<T: DeserializeOwned>(request: &SbiRequest) -> Result<T, Box<SbiResponse>> {
    let Some(body) = &request.http.content else {
        return Err(Box::new(send_bad_request(
            "Missing request body",
            Some("MANDATORY_IE_MISSING"),
        )));
    };
    serde_json::from_str(body).map_err(|e| {
        Box::new(send_bad_request(
            &format!("Invalid body: {e}"),
            Some("INVALID_MSG_FORMAT"),
        ))
    })
}

/// `POST /eecs-eesregistration/v1/registrations` — CreateEESRegistration.
///
/// 201 with a `Location` header, which is what the EES-side client reads the
/// `registrationId` from. A new registration replaces the one that the same consumer has
/// for the same `eesId`: an EES that registers again has lost the old one. At the limit
/// of `ees.ecs.max_registrations`, of which one consumer gets at most half: 507.
pub fn handle_registration_create(request: &SbiRequest) -> SbiResponse {
    handle_registration_create_with(request, nextgcore_sbi::owner_binding::identity_required())
}

/// [`handle_registration_create`] under the profile `production` says, read once per request by
/// [`route`] (#2162).
fn handle_registration_create_with(request: &SbiRequest, production: bool) -> SbiResponse {
    // #1937: the EES this registration is bound to, before anything is stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource_with(
        request,
        "CreateEESRegistration",
        production,
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let registration = match json_body(request).and_then(registration_from) {
        Ok(registration) => registration,
        Err(refused) => return *refused,
    };

    let registration_id = uuid::Uuid::new_v4().to_string();
    let stored = StoredEesRegistration {
        registration_id: registration_id.clone(),
        registration,
        owner,
    };
    let location = format!("/{API_EES_REGISTRATION}/registrations/{registration_id}");
    {
        let same_owner = |s: &StoredEesRegistration| match (&s.owner, &stored.owner) {
            (Some(a), Some(b)) => same_nf_instance_id(a, b),
            (a, b) => a == b,
        };
        let mut registry = registry();
        let ees_id = &stored.registration.ees_prof.ees_id;
        registry.retain(|_, s| !(s.registration.ees_prof.ees_id == *ees_id && same_owner(s)));
        let max = config().max_registrations;
        let own = registry.values().filter(|s| same_owner(s)).count();
        if registry.len() >= max || own >= max.div_ceil(2) {
            return send_error(
                507,
                "Insufficient Storage",
                "the ECS holds as many EES registrations as it can",
                Some("INSUFFICIENT_RESOURCES"),
            );
        }
        registry.insert(registration_id.clone(), stored.clone());
    }
    log::info!(
        "ECS: EES {} registered (registrationId={registration_id}, easIds={:?})",
        stored.registration.ees_prof.ees_id,
        stored.registration.ees_prof.eas_ids
    );
    SbiResponse::with_status(201)
        .with_header("Location", location)
        .with_json_body(&stored)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// `PUT` and `PATCH` of `/eecs-eesregistration/v1/registrations/{registrationId}`
/// (TS 29.558 §6.2.2.3): 200 with the stored registration. PATCH is an RFC 7396 merge.
///
/// **404 for an id this ECS does not hold**, which is what a restart leaves behind and
/// what makes the EES register again. Neither may change the `eesId`: 403. A PUT without
/// `expTime` starts a new default life; after a PATCH the `expTime` stays unless named.
fn handle_registration_update_with(
    registration_id: &str,
    request: &SbiRequest,
    production: bool,
    patch: bool,
) -> SbiResponse {
    let body: Value = match json_body(request) {
        Ok(body) => body,
        Err(refused) => return *refused,
    };
    let mut registry = registry();
    let Some(existing) = registry.get_mut(registration_id) else {
        return send_not_found(
            &format!("EES registration {registration_id} not found"),
            Some("REGISTRATION_NOT_FOUND"),
        );
    };
    // #1937: only the EES that registered, under the same lock.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner_with(
        existing.owner.as_deref(),
        request,
        "UpdateEESRegistration",
        production,
    ) {
        return refused;
    }
    let wanted = if patch {
        let mut merged = json!(existing.registration);
        apply_merge_patch(&mut merged, &body);
        merged
    } else {
        body
    };
    let registration = match registration_from(wanted) {
        Ok(registration) => registration,
        Err(refused) => return *refused,
    };
    if registration.ees_prof.ees_id != existing.registration.ees_prof.ees_id {
        return send_error(
            403,
            "Forbidden",
            "an update does not replace the eesId",
            Some("MODIFICATION_NOT_ALLOWED"),
        );
    }
    existing.registration = registration;
    SbiResponse::with_status(200)
        .with_json_body(existing)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// `GET`/`DELETE /eecs-eesregistration/v1/registrations/{registrationId}`.
pub fn handle_registration_get(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    handle_registration_get_with(
        registration_id,
        request,
        nextgcore_sbi::owner_binding::identity_required(),
    )
}

/// [`handle_registration_get`] under the profile `production` says, read once per request by
/// [`route`] (#2162).
fn handle_registration_get_with(
    registration_id: &str,
    request: &SbiRequest,
    production: bool,
) -> SbiResponse {
    let stored = registry().get(registration_id).cloned();
    match stored {
        // #1937: only the EES that registered.
        Some(stored) => {
            if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner_with(
                stored.owner.as_deref(),
                request,
                "GetEESRegistration",
                production,
            ) {
                return refused;
            }
            SbiResponse::with_status(200)
                .with_json_body(&stored)
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        None => send_not_found(
            &format!("EES registration {registration_id} not found"),
            Some("REGISTRATION_NOT_FOUND"),
        ),
    }
}

/// `DELETE` — 204, or 404 for an unknown id.
pub fn handle_registration_delete(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    handle_registration_delete_with(
        registration_id,
        request,
        nextgcore_sbi::owner_binding::identity_required(),
    )
}

/// [`handle_registration_delete`] under the profile `production` says, read once per request by
/// [`route`] (#2162).
fn handle_registration_delete_with(
    registration_id: &str,
    request: &SbiRequest,
    production: bool,
) -> SbiResponse {
    // #1937: only the EES that registered, checked and removed under one lock.
    let mut r = registry();
    let removed = match r.get(registration_id) {
        Some(existing) => {
            if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner_with(
                existing.owner.as_deref(),
                request,
                "DeleteEESRegistration",
                production,
            ) {
                return refused;
            }
            r.remove(registration_id).is_some()
        }
        None => false,
    };
    if removed {
        log::info!("ECS: EES registration {registration_id} removed");
        SbiResponse::with_status(204)
    } else {
        send_not_found(
            &format!("EES registration {registration_id} not found"),
            Some("REGISTRATION_NOT_FOUND"),
        )
    }
}

// ============================================================================
// Eecs_ServiceProvisioning (EDGE-4, TS 24.558 §7.2)
// ============================================================================

/// The members of `ECSServProvReq` that this ECS reads (TS 24.558 §8.1.5.2.2).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServProvReq {
    ac_profs: Option<Vec<AcProfile>>,
    conn_info: Option<Vec<ConnectivityInfo>>,
    loc_inf: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcProfile {
    #[serde(rename = "acId")]
    _ac_id: String,
    ac_svc_cont_supp: Option<Vec<String>>,
    eass: Option<Vec<EasDetail>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EasDetail {
    eas_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectivityInfo {
    plmn_id: Option<Value>,
}

impl AcProfile {
    /// Whether the EES has an EAS that the AC names, and an ACR scenario in common with
    /// it (TS 24.558 §7.2.2.2.2 c) 3)). What the AC does not name does not count.
    fn matches(&self, ees: &EesProfile) -> bool {
        let eas_ids: Vec<&String> = self.eass.iter().flatten().map(|e| &e.eas_id).collect();
        let scenarios: Vec<&String> = self.ac_svc_cont_supp.iter().flatten().collect();
        has_one_of(&ees.eas_ids, &eas_ids) && has_one_of(&ees.svc_cont_supp, &scenarios)
    }
}

/// Whether `have` has one of `wanted`. Nothing wanted: true.
fn has_one_of(have: &Option<Vec<String>>, wanted: &[&String]) -> bool {
    wanted.is_empty() || have.iter().flatten().any(|h| wanted.contains(&h))
}

/// Where a UE is, as far as a request says.
#[derive(Debug, Default)]
struct UePosition {
    plmns: Vec<Value>,
    tais: Vec<Value>,
    ncgis: Vec<Value>,
    ecgis: Vec<Value>,
}

impl UePosition {
    /// `connInfo`, and `userLocation` of the `LocationInfo` in `locInf`.
    fn of_eec(request: &ServProvReq) -> Self {
        let mut ue = Self::default();
        let networks = request.conn_info.iter().flatten();
        ue.plmns.extend(networks.filter_map(|c| c.plmn_id.clone()));
        let location = request.loc_inf.as_ref().and_then(|l| l.get("userLocation"));
        for access in ["nrLocation", "eutraLocation"] {
            let Some(at) = location.and_then(|l| l.get(access)) else {
                continue;
            };
            ue.plmns.extend(at.pointer("/tai/plmnId").cloned());
            ue.tais.extend(at.get("tai").cloned());
            ue.ncgis.extend(at.get("ncgi").cloned());
            ue.ecgis.extend(at.get("ecgi").cloned());
        }
        ue
    }

    /// The `LocationArea5G` of a target EES discovery.
    fn of_area(area: LocationArea5G) -> Self {
        let area = area.nw_area_info.unwrap_or_default();
        let tais = area.tais.unwrap_or_default();
        Self {
            plmns: tais
                .iter()
                .filter_map(|t| t.get("plmnId").cloned())
                .collect(),
            tais,
            ncgis: area.ncgis.unwrap_or_default(),
            ecgis: area.ecgis.unwrap_or_default(),
        }
    }

    /// Whether the UE is outside the service area of the EES, which then shall not serve
    /// it (TS 29.558 §9.1.5.2.3). An area and a position that cannot be compared, such as
    /// a geographical one, do not exclude the EES.
    fn is_outside(&self, area: Option<&ServiceArea>) -> bool {
        let Some(area) = area else { return false };
        let Some(top) = &area.top_serv_ar else {
            return false;
        };
        let mut comparable = area.geo_serv_ar.is_none();
        let mut compared = false;
        for (served, ue) in [
            (&top.plmn_ids, &self.plmns),
            (&top.tais, &self.tais),
            (&top.ncgis, &self.ncgis),
            (&top.ecgis, &self.ecgis),
        ] {
            let Some(served) = served else { continue };
            if ue.iter().any(|at| served.contains(at)) {
                return false;
            }
            comparable &= !ue.is_empty();
            compared = true;
        }
        comparable && compared
    }
}

/// The `EESInfo` of a registration (TS 24.558 §8.1.5.2.9).
fn ees_info(profile: &EesProfile) -> Value {
    let mut info = json!({
        "eesId": profile.ees_id,
        "endPt": profile.end_pt,
        "eecRegConf": profile.eec_reg_conf,
    });
    let mut set = |name: &str, value: Option<Value>| {
        if let Some(value) = value {
            info[name] = value;
        }
    };
    set("easIds", profile.eas_ids.as_ref().map(|v| json!(v)));
    set("ecspInfo", profile.prov_id.as_ref().map(|v| json!(v)));
    set("dnais", profile.app_locs.as_ref().map(|v| json!(v)));
    set(
        "eesSvcContSupp",
        profile.svc_cont_supp.as_ref().map(|v| json!(v)),
    );
    let area = profile.svc_area.clone().map(location_area);
    set("svcArea", area.filter(|a| *a != json!({})));
    info
}

/// A `ServiceArea` as the `LocationArea5G` of an `EESInfo`, which has no place for PLMNs.
fn location_area(area: ServiceArea) -> Value {
    let geo = area.geo_serv_ar.unwrap_or_default();
    let top = area.top_serv_ar.unwrap_or_default();
    let network = NetworkAreaInfo {
        ecgis: top.ecgis,
        ncgis: top.ncgis,
        g_ran_node_ids: None,
        tais: top.tais,
    };
    json!(LocationArea5G {
        geographic_areas: geo.geo_ars,
        civic_addresses: geo.civic_addrs,
        nw_area_info: Some(network).filter(|n| *n != NetworkAreaInfo::default()),
    })
}

/// The `ECSServProvResp` for `eess`, one `EDNConfigInfo` for each edge data network.
/// `None` without an EES: the array has at least one entry.
fn serv_prov_resp(eess: &[EesRegistration]) -> Option<Value> {
    let config = config();
    let mut networks: BTreeMap<String, (Value, Vec<&EesRegistration>)> = BTreeMap::new();
    for ees in eess {
        let connection = config.connection(&ees.ees_prof);
        let network = networks.entry(connection.to_string());
        let (_, members) = network.or_insert_with(|| (connection, Vec::new()));
        members.push(ees);
    }
    let networks: Vec<Value> = networks
        .into_values()
        .map(|(connection, members)| {
            let eess: Vec<Value> = members.iter().map(|e| ees_info(&e.ees_prof)).collect();
            let expiry = |e: &&EesRegistration| {
                let t = e.exp_time.as_deref();
                t.and_then(parse_rfc3339_to_epoch)
            };
            let mut network = json!({ "ednConInfo": connection, "eess": eess });
            // The EEC keeps it no longer than the first of these registrations lives.
            if let Some(end) = members.iter().filter_map(expiry).min() {
                network["lifeTime"] = json!(epoch_to_rfc3339(end));
            }
            network
        })
        .collect();
    (!networks.is_empty()).then(|| json!({ "ednCnfgInfo": networks }))
}

/// `POST /eecs-serviceprovisioning/v1/request` (TS 24.558 §7.2.2.2.2): the EESs for an
/// EEC, by its AC profiles and by where its UE is. 204 when there is none.
///
/// Of an AC profile, the EASs and the ACR scenarios decide. An EES that fits one of the
/// profiles is returned: the EEC may use several EESs. The attributes of the optional
/// features (`appInfo`, `ecspIds`, `satelliteId`, `tunnel_Info`) are not read.
pub fn handle_service_provisioning(request: &SbiRequest) -> SbiResponse {
    let body: Value = match json_body(request) {
        Ok(body) => body,
        Err(refused) => return *refused,
    };
    let eec_id = body.get("eecId").and_then(Value::as_str);
    if eec_id.is_none_or(|id| id.trim().is_empty()) {
        return send_bad_request("eecId is mandatory", Some("MANDATORY_IE_MISSING"));
    }
    let wanted: ServProvReq = match serde_json::from_value(body) {
        Ok(wanted) => wanted,
        Err(e) => {
            return send_bad_request(
                &format!("Invalid ECSServProvReq: {e}"),
                Some("INVALID_MSG_FORMAT"),
            )
        }
    };
    let ue = UePosition::of_eec(&wanted);
    let profiles = wanted.ac_profs.unwrap_or_default();
    let eess: Vec<EesRegistration> = registered_eess()
        .into_iter()
        .map(|s| s.registration)
        .filter(|r| profiles.is_empty() || profiles.iter().any(|ac| ac.matches(&r.ees_prof)))
        .filter(|r| !ue.is_outside(r.ees_prof.svc_area.as_ref()))
        .collect();
    log::info!("ECS: service provisioning: {} EES(s)", eess.len());
    match serv_prov_resp(&eess) {
        Some(found) => SbiResponse::with_status(200)
            .with_json_body(&found)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => SbiResponse::with_status(204),
    }
}

// ============================================================================
// Eecs_TargetEESDiscovery (TS 29.558 §6.3 and §9.2)
// ============================================================================

/// `GET /eecs-targeteesdiscovery/v1/ees-profiles` (GetEESProfiles): the EESs that can
/// take over from the source EES `ees-id` for the EAS `eas-id`. 404 when there is none:
/// the API has no 204, and an `ECSServProvResp` is never empty.
///
/// `target-dnai`, `ue-location` and `ac-svc-cont-supp` narrow the answer. The other
/// parameters belong to optional features, or tell the ECS what it does not use.
pub fn handle_target_ees_discovery(request: &SbiRequest) -> SbiResponse {
    let param = |name: &str| {
        request
            .http
            .get_param(name)
            .filter(|v| !v.trim().is_empty())
    };
    let (Some(source), Some(eas_id)) = (param("ees-id"), param("eas-id")) else {
        return send_bad_request(
            "the query parameters ees-id and eas-id are mandatory",
            Some("MANDATORY_QUERY_PARAM_MISSING"),
        );
    };
    let ue = match param("ue-location").map(|l| serde_json::from_str::<LocationArea5G>(l)) {
        None => UePosition::default(),
        Some(Ok(area)) => UePosition::of_area(area),
        Some(Err(e)) => {
            return send_bad_request(
                &format!("ue-location is not a LocationArea5G: {e}"),
                Some("OPTIONAL_QUERY_PARAM_INCORRECT"),
            )
        }
    };
    let scenarios = query_list(request, "ac-svc-cont-supp");
    let scenarios: Vec<&String> = scenarios.iter().collect();
    let dnai: Vec<&String> = param("target-dnai").into_iter().collect();
    let eess: Vec<EesRegistration> = registered_eess()
        .into_iter()
        .map(|s| s.registration)
        .filter(|r| {
            let ees = &r.ees_prof;
            ees.ees_id != *source
                && has_one_of(&ees.eas_ids, &[eas_id])
                && has_one_of(&ees.app_locs, &dnai)
                && has_one_of(&ees.svc_cont_supp, &scenarios)
                && !ue.is_outside(ees.svc_area.as_ref())
        })
        .collect();
    log::info!("ECS: target EES discovery: {} EES(s)", eess.len());
    match serv_prov_resp(&eess) {
        Some(found) => SbiResponse::with_status(200)
            .with_json_body(&found)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found("no other EES has this EAS", None),
    }
}

/// The values of the array parameter `name`: repeated, as OpenAPI's default is, or
/// separated by commas. The decoded map keeps one value of a repeated name only.
fn query_list(request: &SbiRequest, name: &str) -> Vec<String> {
    let split = |v: &str| -> Vec<String> {
        let v = v.replace("%2C", ",").replace("%2c", ",");
        v.split(',')
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect()
    };
    match &request.header.query {
        Some(query) => query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .filter(|(key, _)| *key == name)
            .flat_map(|(_, value)| split(value))
            .collect(),
        None => request
            .http
            .get_param(name)
            .map_or_else(Vec::new, |v| split(v)),
    }
}

// ============================================================================
// Routing
// ============================================================================

/// Dispatch an `eecs-*` path, or `None` when this is not an ECS route or the role
/// is off.
///
/// Returning `None` rather than a 404 keeps the caller's own fallback in charge, so
/// with the role disabled these paths answer exactly what they answered before
/// #107 — which is what makes the default safe rather than merely quiet.
/// The OAuth2 scope of each ECS API: its API name (TS 29.558 §8, TS 29.500
/// §6.7.3, the service-name scope every API carries).
pub const SCOPE_EES_REGISTRATION: &str = "eecs-eesregistration";
pub const SCOPE_SERVICE_PROVISIONING: &str = "eecs-serviceprovisioning";
pub const SCOPE_TARGET_EES_DISCOVERY: &str = "eecs-targeteesdiscovery";

/// #2050: an ECS route needs a verified caller identity (TS 33.558 §6.2,
/// TS 33.501 §13.1), either:
/// - a client certificate this EES verified (mTLS: under the production
///   profile the listener verifies one when presented, and the EES-side ECS
///   client presents its own through the shared profile-following client), or
/// - an access token valid for the route's API `scope`, through the same
///   per-operation gate every `eees-*` route runs, whose `sub` is recorded.
///
/// A token that is presented is always verified, even with a certificate, so
/// a bad token is never ignored. `Some` is the refusal to send (401 for no or
/// a bad credential, 403 for a token without the scope); nothing has run yet.
fn require_verified_caller(
    request: &mut SbiRequest,
    scope: &str,
    production: bool,
) -> Option<SbiResponse> {
    let unauthorized = |why: &str| {
        Some(nextgcore_sbi::server::send_unauthorized(
            &format!(
                "the ECS {scope} API needs a verified caller (a client certificate naming its NF \
                 type, or an access token for {scope}): {why}"
            ),
            Some("UNAUTHORIZED"),
        ))
    };
    if request.http.get_header("authorization").is_some() {
        if let Some(refused) = crate::auth::authorize(request, scope) {
            return Some(refused);
        }
    }
    // R30 on #2053: the shared identity rule (`owner_binding`). A relay's
    // certificate (SCP, SEPP) is not the caller's, so it counts only through
    // the token `sub` it carries; a certificate and a token must agree.
    match nextgcore_sbi::owner_binding::verified_consumer_id_with(request, production) {
        Err(why) => Some(nextgcore_sbi::server::send_forbidden(&why, None)),
        Ok(None) => unauthorized("no verified identity"),
        Ok(Some(_)) => {
            let has_token = request
                .oauth2_subject
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            // A certificate alone must say what it is (RFC 9310 NFTypes): a
            // typeless one names no role this ECS could admit.
            if !has_token && request.peer_cert_nf_types.is_empty() {
                return unauthorized("a client certificate without NF types");
            }
            None
        }
    }
}

/// R30 on #2053, #2210: EES registration is for EESs.
///
/// - The consumer's own typed certificate decides, by the shared rule
///   (`owner_binding::certificate_nf_type_refusal`, the certificate half of
///   `verified_nf_type`): its NFTypes, relay types set aside (#2113), must be
///   exactly `[EES]`. An AMF's certificate is refused, and so is a mixed
///   `[EES, AMF]` one (TS 33.310 §6.1.3c.3: one NF type per instance), even
///   with a token: the typed certificate is the caller's own word.
/// - Otherwise (a token alone, or through a relay's certificate) the token's
///   `eecs-eesregistration` scope, which `require_verified_caller` has already
///   verified, is the authorization. The shared `verified_nf_type` token half
///   cannot apply here: it asks the NRF whether the subject is listed as that
///   NF type, and the EES is not an NRF `NFType` (TS 29.510 `NFType`
///   enumerates EASDF but no EES), so every token EES would be refused.
/// - Anything else (no token and no typed certificate) is refused. In practice
///   `require_verified_caller` has refused it already; this does not rely on that.
///
/// #2226: `EES` as a certificate NFTypes value (RFC 9310) is a nextgcore
/// convention, not a 3GPP one. TS 29.510 `NFType` has no EES (the EES is an
/// Edge Enabler Layer entity, TS 23.558, and registers at an NRF as an AF), so
/// no 3GPP profile tells a PKI to issue `[EES]`. An EES certificate for this
/// ECS must name exactly `EES`, and an `[AF]` one is refused: the ECS cannot
/// tell an EES's AF certificate from any other AF's.
fn require_ees_type(request: &SbiRequest) -> Option<SbiResponse> {
    let refuse = |why: String| {
        Some(nextgcore_sbi::server::send_forbidden(
            &format!("EES registration is for an EES: {why}"),
            None,
        ))
    };
    let types = &request.peer_cert_nf_types;
    let own_certificate = request
        .peer_cert_nf_instance_id
        .as_deref()
        .is_some_and(|c| !c.trim().is_empty())
        && !types.is_empty()
        && !nextgcore_sbi::owner_binding::is_relay_certificate(types);
    if own_certificate {
        return match nextgcore_sbi::owner_binding::certificate_nf_type_refusal(types, "EES") {
            Ok(()) => None,
            Err(why) => refuse(why),
        };
    }
    let has_token = request
        .oauth2_subject
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if has_token {
        return None;
    }
    refuse(format!(
        "the requester presents neither its own typed certificate nor an access token \
         (certificate NF types {types:?})"
    ))
}

pub fn route(parts: &[&str], request: &SbiRequest) -> Option<SbiResponse> {
    if !enabled() {
        return None;
    }
    let method = request.header.method.as_str();
    let scope = match parts.first() {
        Some(&"eecs-eesregistration") => SCOPE_EES_REGISTRATION,
        Some(&"eecs-serviceprovisioning") => SCOPE_SERVICE_PROVISIONING,
        Some(&"eecs-targeteesdiscovery") => SCOPE_TARGET_EES_DISCOVERY,
        _ => return None,
    };
    // #2162: the SBI profile is read once, before anything runs, and every
    // identity decision of this request (the caller check, the owner binding)
    // applies that one value: a profile change mid-request cannot split them.
    let production = nextgcore_sbi::owner_binding::identity_required();
    let mut verified = request.clone();
    if let Some(refused) = require_verified_caller(&mut verified, scope, production) {
        return Some(refused);
    }
    let request = &verified;
    if scope == SCOPE_EES_REGISTRATION {
        if let Some(refused) = require_ees_type(request) {
            return Some(refused);
        }
    }
    match parts {
        ["eecs-eesregistration", "v1", "registrations"] => Some(match method {
            "POST" => handle_registration_create_with(request, production),
            _ => send_method_not_allowed(method, "registrations"),
        }),
        ["eecs-eesregistration", "v1", "registrations", registration_id] => Some(match method {
            "PUT" => handle_registration_update_with(registration_id, request, production, false),
            "PATCH" => handle_registration_update_with(registration_id, request, production, true),
            "GET" => handle_registration_get_with(registration_id, request, production),
            "DELETE" => handle_registration_delete_with(registration_id, request, production),
            _ => send_method_not_allowed(method, "registrations/{registrationId}"),
        }),
        ["eecs-serviceprovisioning", "v1", "request"] => Some(match method {
            "POST" => handle_service_provisioning(request),
            _ => send_method_not_allowed(method, "request"),
        }),
        ["eecs-targeteesdiscovery", "v1", "ees-profiles"] => Some(match method {
            "GET" => handle_target_ees_discovery(request),
            _ => send_method_not_allowed(method, "ees-profiles"),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::EndPoint;

    /// #2050: the verified EES the route-level tests act as.
    const TEST_EES_2050: &str = "20500000-0000-4000-8000-0000000000e5";

    /// #1937: the verified EES these tests act as, since an EES registration is
    /// bound to the EES that made it.
    const TEST_EES_1937: &str = "19370000-0000-4000-8000-0000000000e5";

    fn as_test_ees(mut r: SbiRequest) -> SbiRequest {
        r.oauth2_subject = Some(TEST_EES_1937.to_string());
        r
    }

    fn post(path: &str, body: serde_json::Value) -> SbiRequest {
        as_test_ees(
            SbiRequest::post(path)
                .with_json_body(&body)
                .expect("serialize test body"),
        )
    }

    fn registration_body(ees_id: &str, eas_ids: Option<Vec<&str>>) -> serde_json::Value {
        let mut body = serde_json::json!({
            "eesProf": {
                "eesId": ees_id,
                "endPt": { "uri": "http://10.0.0.9:7814" },
                "eecRegConf": true,
            },
            "expTime": "2099-12-31T23:59:59Z",
        });
        if let Some(eas_ids) = eas_ids {
            body["eesProf"]["easIds"] = json!(eas_ids);
        }
        body
    }

    fn handle_registration_update(id: &str, request: &SbiRequest) -> SbiResponse {
        let production = nextgcore_sbi::owner_binding::identity_required();
        handle_registration_update_with(id, request, production, false)
    }

    /// Register `body` and return the registrationId.
    fn register(body: Value) -> String {
        let created =
            handle_registration_create(&post("/eecs-eesregistration/v1/registrations", body));
        assert_eq!(created.status, 201, "{:?}", created.http.content);
        let location = created.http.get_header("location").expect("Location");
        location.rsplit('/').next().expect("id").to_string()
    }

    fn json_of(response: &SbiResponse) -> Value {
        serde_json::from_str(response.http.content.as_deref().expect("body")).expect("json")
    }

    fn provision(body: Value) -> SbiResponse {
        handle_service_provisioning(&post("/eecs-serviceprovisioning/v1/request", body))
    }

    fn discover(params: &[(&str, &str)]) -> SbiResponse {
        let mut request = SbiRequest::get("/eecs-targeteesdiscovery/v1/ees-profiles");
        for (name, value) in params {
            request = request.with_param(*name, *value);
        }
        handle_target_ees_discovery(&as_test_ees(request))
    }

    /// The eesIds of a 200 with an `ECSServProvResp`; empty for a 204 or a 404.
    fn ees_ids(response: &SbiResponse) -> Vec<String> {
        if matches!(response.status, 204 | 404) {
            return Vec::new();
        }
        assert_eq!(response.status, 200, "{:?}", response.http.content);
        let body = json_of(response);
        let networks = body["ednCnfgInfo"].as_array().expect("ednCnfgInfo");
        networks
            .iter()
            .flat_map(|n| n["eess"].as_array().expect("eess"))
            .map(|e| e["eesId"].as_str().expect("eesId").to_string())
            .collect()
    }

    /// The registry and the configuration, empty, for one test.
    fn fresh() -> MutexGuard<'static, ()> {
        let guard = crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_registry_for_test();
        set_config(EcsConfig::default());
        guard
    }

    /// #107 criterion 2: a create returns 201 with a Location, and a subsequent
    /// PUT refresh returns 2xx.
    #[test]
    fn a_registration_is_created_with_a_location_and_can_be_refreshed() {
        let _g = crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_registry_for_test();
        set_for_test(true);

        let created = handle_registration_create(&post(
            "/eecs-eesregistration/v1/registrations",
            registration_body("ees1.example.com", Some(vec!["eas1.example.com"])),
        ));
        assert_eq!(created.status, 201);
        let location = created
            .http
            .get_header("location")
            .expect("201 must carry a Location, which is where the client reads the id from")
            .clone();
        let registration_id = location.rsplit('/').next().expect("id segment").to_string();
        assert!(
            location.starts_with("/eecs-eesregistration/v1/registrations/"),
            "Location was {location}"
        );
        assert!(!registration_id.is_empty());

        let refreshed = handle_registration_update(
            &registration_id,
            &post(
                &location,
                registration_body("ees1.example.com", Some(vec!["eas1.example.com"])),
            ),
        );
        assert!(
            (200..300).contains(&refreshed.status),
            "the refresh must be 2xx, got {}",
            refreshed.status
        );
        set_for_test(false);
    }

    /// The 404 the hardened client re-POSTs on. Asserted here because the client's
    /// recovery is only correct if the ECS actually produces this for an id it does
    /// not hold — an ECS that answered 200 would make the recovery unreachable.
    #[test]
    fn refreshing_an_unknown_registration_is_404() {
        let _g = crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_registry_for_test();
        let resp = handle_registration_update(
            "no-such-id",
            &post(
                "/eecs-eesregistration/v1/registrations/no-such-id",
                registration_body("ees1.example.com", None),
            ),
        );
        assert_eq!(
            resp.status, 404,
            "an ECS that lost its registry must say so, or the EES cannot recover"
        );
    }

    #[test]
    fn a_registration_without_an_ees_id_is_refused() {
        let _g = crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_registry_for_test();
        let resp = handle_registration_create(&post(
            "/eecs-eesregistration/v1/registrations",
            serde_json::json!({ "eesProf": { "eesId": "", "endPt": {}, "eecRegConf": true } }),
        ));
        assert_eq!(
            resp.status, 400,
            "an EES with no id could never be returned by discovery"
        );
    }

    /// #3027: GET /ees-profiles returns the other EESs that have the EAS, as an
    /// `ECSServProvResp`, and never the source.
    #[test]
    fn target_ees_discovery_returns_the_other_ees_with_the_eas() {
        let _g = fresh();
        register(registration_body("ees-a", Some(vec!["eas-1", "eas-2"])));
        register(registration_body("ees-b", Some(vec!["eas-2"])));
        register(registration_body("ees-c", Some(vec!["eas-3"])));
        register(registration_body("ees-silent", None));

        let found = discover(&[("ees-id", "ees-a"), ("eas-id", "eas-2")]);
        assert_eq!(ees_ids(&found), ["ees-b"], "neither the source nor ees-c");
        let ees = &json_of(&found)["ednCnfgInfo"][0]["eess"][0];
        assert_eq!(ees["endPt"], json!({ "uri": "http://10.0.0.9:7814" }));
        assert_eq!(ees["eecRegConf"], true);

        let only_source = discover(&[("ees-id", "ees-b"), ("eas-id", "eas-3")]);
        assert_eq!(ees_ids(&only_source), ["ees-c"]);
        let nobody = discover(&[("ees-id", "ees-c"), ("eas-id", "eas-3")]);
        assert_eq!(nobody.status, 404, "only the source has it");
        for missing in [&[("ees-id", "ees-a")][..], &[("eas-id", "eas-2")], &[]] {
            assert_eq!(discover(missing).status, 400, "{missing:?}");
        }
        let empty = discover(&[("ees-id", " "), ("eas-id", "eas-2")]);
        assert_eq!(empty.status, 400);
    }

    /// #3027: the DNAI, the location of the UE and the ACR scenarios narrow the answer.
    #[test]
    fn target_ees_discovery_uses_the_optional_filters() {
        let _g = fresh();
        let tai = |tac: &str| json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac });
        for (id, dnai, tac, scenario) in [
            ("near", "dnai-1", "000001", "EEC_INITIATED"),
            ("far", "dnai-2", "000002", "SOURCE_EAS_DECIDED"),
        ] {
            let mut body = registration_body(id, Some(vec!["eas"]));
            body["eesProf"]["appLocs"] = json!([dnai]);
            body["eesProf"]["svcArea"] = json!({ "topServAr": { "tais": [tai(tac)] } });
            body["eesProf"]["svcContSupp"] = json!([scenario]);
            register(body);
        }
        register(registration_body("plain", Some(vec!["eas"])));
        let with = |name: &str, value: &str| {
            ees_ids(&discover(&[
                ("ees-id", "source"),
                ("eas-id", "eas"),
                (name, value),
            ]))
        };
        assert_eq!(with("target-dnai", "dnai-2"), ["far"]);
        assert!(with("target-dnai", "dnai-9").is_empty());
        let at = json!({ "nwAreaInfo": { "tais": [tai("000001")] } }).to_string();
        assert_eq!(with("ue-location", &at), ["near", "plain"]);
        let bad = discover(&[("ees-id", "s"), ("eas-id", "eas"), ("ue-location", "[1")]);
        assert_eq!(bad.status, 400);
        assert_eq!(with("ac-svc-cont-supp", "EEC_INITIATED"), ["near"]);
        // Repeated on the wire: the decoded map holds the last one only.
        let mut request = SbiRequest::get("/eecs-targeteesdiscovery/v1/ees-profiles")
            .with_param("ees-id", "source")
            .with_param("eas-id", "eas")
            .with_param("ac-svc-cont-supp", "SOURCE_EAS_DECIDED");
        request.header.query = Some(
            "ees-id=source&eas-id=eas&ac-svc-cont-supp=EEC_INITIATED&\
             ac-svc-cont-supp=SOURCE_EAS_DECIDED"
                .into(),
        );
        let both = handle_target_ees_discovery(&request);
        assert_eq!(ees_ids(&both), ["far", "near"]);
    }

    /// #3026: /request answers an `ECSServProvResp` with the EESs of each network, and
    /// 204 when there is none.
    #[test]
    fn service_provisioning_answers_the_specified_type() {
        let _g = fresh();
        let none = provision(json!({ "eecId": "eec-1" }));
        assert_eq!(none.status, 204);
        assert!(none.http.content.is_none());

        let config = "ees: {ecs: {data_networks: [{dnn: edge, snssai: {sst: 1, sd: '00000a'}, \
                      ees_ids: [ees-1]}]}}";
        let root = serde_yaml::from_str(config).unwrap();
        set_config(EcsConfig::from_root(&root).unwrap());
        let mut full = registration_body("ees-1", Some(vec!["eas-1"]));
        let tai = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" });
        full["expTime"] = json!("2098-01-01T00:00:00Z");
        full["eesProf"]["provId"] = json!("ecsp");
        full["eesProf"]["appLocs"] = json!(["dnai-1"]);
        full["eesProf"]["svcContSupp"] = json!(["EEC_INITIATED"]);
        full["eesProf"]["svcArea"] = json!({ "topServAr": { "tais": [tai] } });
        full["eesProf"]["eecRegConf"] = json!(false);
        register(full);
        let mut registered_dnn = registration_body("ees-2", None);
        registered_dnn["eesProf"]["ednInfoSets"] = json!({ "dnn": "other" });
        register(registered_dnn);
        register(registration_body("ees-3", None));

        let found = provision(json!({ "eecId": "eec-1" }));
        assert_eq!(found.status, 200);
        let end_pt = json!({ "uri": "http://10.0.0.9:7814" });
        let plain = |id: &str| json!({ "eesId": id, "endPt": end_pt, "eecRegConf": true });
        let end = "2099-12-31T23:59:59Z";
        assert_eq!(
            json_of(&found),
            json!({ "ednCnfgInfo": [
                { "ednConInfo": { "dnn": "edge", "snssai": { "sst": 1, "sd": "00000a" } },
                  "lifeTime": "2098-01-01T00:00:00Z",
                  "eess": [{ "eesId": "ees-1", "endPt": end_pt, "eecRegConf": false,
                             "easIds": ["eas-1"], "ecspInfo": "ecsp", "dnais": ["dnai-1"],
                             "eesSvcContSupp": ["EEC_INITIATED"],
                             "svcArea": { "nwAreaInfo": { "tais": [tai] } } }] },
                { "ednConInfo": { "dnn": "other" }, "lifeTime": end, "eess": [plain("ees-2")] },
                { "ednConInfo": {}, "lifeTime": end, "eess": [plain("ees-3")] },
            ] })
        );
        set_config(EcsConfig::default());
    }

    /// #3026: the EASs and the ACR scenarios of the AC profiles choose the EESs.
    #[test]
    fn service_provisioning_follows_the_ac_profiles() {
        let _g = fresh();
        let mut a = registration_body("ees-a", Some(vec!["eas-1"]));
        a["eesProf"]["svcContSupp"] = json!(["EEC_INITIATED"]);
        register(a);
        register(registration_body("ees-b", Some(vec!["eas-2"])));
        let with =
            |profiles: Value| ees_ids(&provision(json!({ "eecId": "eec", "acProfs": profiles })));
        let eas = |id: &str| json!({ "acId": "ac", "eass": [{ "easId": id }] });
        assert_eq!(with(json!([eas("eas-1")])), ["ees-a"]);
        assert_eq!(
            with(json!([eas("eas-1"), eas("eas-2")])),
            ["ees-a", "ees-b"]
        );
        assert!(with(json!([eas("eas-9")])).is_empty(), "204");
        assert_eq!(with(json!([{ "acId": "ac" }])), ["ees-a", "ees-b"]);
        assert_eq!(with(json!([])), ["ees-a", "ees-b"]);
        let acr = |scenario: &str| json!([{ "acId": "ac", "acSvcContSupp": [scenario] }]);
        assert_eq!(with(acr("EEC_INITIATED")), ["ees-a"]);
        assert!(with(acr("SOURCE_EAS_DECIDED")).is_empty());

        for (what, body) in [
            ("no eecId", json!({})),
            ("empty eecId", json!({ "eecId": " " })),
            ("no acId", json!({ "eecId": "e", "acProfs": [{}] })),
            ("acProfs no array", json!({ "eecId": "e", "acProfs": {} })),
        ] {
            assert_eq!(provision(body).status, 400, "{what}");
        }
    }

    /// #3026: an EES does not serve a UE that is outside its service area. What cannot be
    /// compared does not exclude it.
    #[test]
    fn service_provisioning_follows_the_position_of_the_ue() {
        let _g = fresh();
        let plmn = |mnc: &str| json!({ "mcc": "001", "mnc": mnc });
        let tai = |tac: &str| json!({ "plmnId": plmn("01"), "tac": tac });
        for (id, area) in [
            (
                "a-plmn",
                json!({ "topServAr": { "plmnIds": [plmn("01")] } }),
            ),
            ("b-tai", json!({ "topServAr": { "tais": [tai("000001")] } })),
            (
                "c-geo",
                json!({ "geoServAr": { "civicAddrs": [{ "country": "DE" }] } }),
            ),
        ] {
            let mut body = registration_body(id, None);
            body["eesProf"]["svcArea"] = area;
            register(body);
        }
        let with = |mut body: Value| {
            body["eecId"] = json!("eec");
            ees_ids(&provision(body))
        };
        let at = |tac: &str| {
            json!({ "locInf": { "userLocation": { "nrLocation": {
                "tai": tai(tac), "ncgi": { "plmnId": plmn("01"), "nrCellId": "000000001" }
            } } } })
        };
        assert_eq!(with(at("000001")), ["a-plmn", "b-tai", "c-geo"]);
        assert_eq!(with(at("000002")), ["a-plmn", "c-geo"]);
        let on = |mnc: &str| json!({ "connInfo": [{ "plmnId": plmn(mnc) }] });
        assert_eq!(with(on("02")), ["b-tai", "c-geo"], "the TAI is not known");
        assert_eq!(with(on("01")), ["a-plmn", "b-tai", "c-geo"]);
        assert_eq!(with(json!({})), ["a-plmn", "b-tai", "c-geo"]);
    }

    /// #3028: a full `EESProfile` comes back unchanged, also after a PATCH of one member.
    #[test]
    fn a_full_profile_comes_back_unchanged() {
        let _g = fresh();
        let mut body = json!({
            "eesProf": {
                "eesId": "ees-full",
                "endPt": { "fqdn": "ees.example.com" },
                "easIds": ["eas-1"],
                "easBdlInfos": { "eas-1": [{ "bdlType": "DIRECT", "bdlId": "b" }] },
                "allowedMNOsInfo": { "eas-1": [{ "mcc": "001", "mnc": "01" }] },
                "ednInfoSets": { "dnn": "edge", "dnais": ["dnai-1"] },
                "easInstInfo": { "eas-1": { "easId": "eas-1", "status": "INSTANTIATED" } },
                "provId": "ecsp",
                "svcArea": { "topServAr": { "plmnIds": [{ "mcc": "001", "mnc": "01" }] } },
                "appLocs": ["dnai-1"],
                "svcContSupp": ["EEC_INITIATED"],
                "svcContSuppExt1": [{ "bdlType": "PROXY", "easIdsList": ["eas-1"] }],
                "eecRegConf": false,
                "ueServingSat": { "satId": "sat" },
                "easLoadInfoList": { "eas-1": { "loadLevel": 3 } },
            },
            "expTime": "2099-01-01T00:00:00Z",
            "suppFeat": "3",
        });
        let id = register(body.clone());
        body["registrationId"] = json!(id);
        let got = handle_registration_get(&id, &as_test_ees(SbiRequest::default()));
        assert_eq!(json_of(&got), body);

        let patch = |patch: Value| {
            let request = post("/eecs-eesregistration/v1/registrations/x", patch);
            handle_registration_update_with(&id, &request, false, true)
        };
        let patched = patch(json!({ "eesProf": { "easIds": ["eas-2"], "provId": null } }));
        assert_eq!(patched.status, 200);
        body["eesProf"]["easIds"] = json!(["eas-2"]);
        body["eesProf"].as_object_mut().unwrap().remove("provId");
        assert_eq!(json_of(&patched), body);

        assert_eq!(patch(json!({ "eesProf": { "eesId": "x" } })).status, 403);
        assert_eq!(
            patch(json!({ "eesProf": { "eecRegConf": null } })).status,
            400
        );
        let got = handle_registration_get(&id, &as_test_ees(SbiRequest::default()));
        assert_eq!(json_of(&got), body, "a refused PATCH changes nothing");
        // A null expTime (`DateTimeRm`) asks for the default life.
        let end = json_of(&patch(json!({ "expTime": null })))["expTime"].clone();
        let end = parse_rfc3339_to_epoch(end.as_str().unwrap()).unwrap();
        assert!((end - now_epoch() - DEFAULT_LIFETIME_SECS).abs() <= 2);
    }

    /// #3028: what the schema requires is required.
    #[test]
    fn an_incomplete_registration_is_refused() {
        let _g = fresh();
        let refused = |change: &dyn Fn(&mut Value)| {
            let mut body = registration_body("ees", Some(vec!["eas"]));
            change(&mut body);
            let request = post("/eecs-eesregistration/v1/registrations", body);
            handle_registration_create(&request).status
        };
        assert_eq!(refused(&|_| {}), 201, "the control");
        for member in ["eesId", "endPt", "eecRegConf"] {
            let without = |b: &mut Value| {
                b["eesProf"].as_object_mut().unwrap().remove(member);
            };
            assert_eq!(refused(&without), 400, "{member}");
        }
        assert_eq!(refused(&|b| b["eesProf"]["eecRegConf"] = json!("yes")), 400);
        assert_eq!(refused(&|b| b["eesProf"]["endPt"] = json!({})), 400);
        assert_eq!(refused(&|b| b["eesProf"]["easIds"] = json!([])), 400);
        assert_eq!(refused(&|b| b["expTime"] = json!("tomorrow")), 400);
        assert_eq!(
            refused(&|b| b["expTime"] = json!("2020-01-01T00:00:00Z")),
            400
        );
        assert_eq!(registered_eess().len(), 1);
    }

    /// #3029: a registration ends at its `expTime`, without a sweep, and gets one when the
    /// EES proposes none.
    #[test]
    fn an_expired_registration_is_gone() {
        let _g = fresh();
        let mut body = registration_body("ees", Some(vec!["eas"]));
        body.as_object_mut().unwrap().remove("expTime");
        let id = register(body);
        let get = || handle_registration_get(&id, &as_test_ees(SbiRequest::default()));
        let end = json_of(&get())["expTime"].as_str().unwrap().to_string();
        let end = parse_rfc3339_to_epoch(&end).unwrap();
        assert!((end - now_epoch() - DEFAULT_LIFETIME_SECS).abs() <= 2);
        assert_eq!(ees_ids(&provision(json!({ "eecId": "eec" }))), ["ees"]);

        let past = epoch_to_rfc3339(now_epoch());
        registry().get_mut(&id).unwrap().registration.exp_time = Some(past);
        assert_eq!(provision(json!({ "eecId": "eec" })).status, 204);
        assert_eq!(discover(&[("ees-id", "s"), ("eas-id", "eas")]).status, 404);
        assert_eq!(get().status, 404);
        let update = post("/x", registration_body("ees", None));
        assert_eq!(handle_registration_update(&id, &update).status, 404);
    }

    /// #3029: the limit is 507, one consumer gets half of it, and an EES that registers
    /// again replaces its old registration also at the limit.
    #[test]
    fn the_registrations_have_a_limit() {
        let _g = fresh();
        let root = serde_yaml::from_str("ees: {ecs: {max_registrations: 3}}").unwrap();
        set_config(EcsConfig::from_root(&root).unwrap());
        let create = |ees: &str, owner: &str| {
            let mut request = post("/x", registration_body(ees, None));
            request.oauth2_subject = Some(owner.to_string());
            handle_registration_create(&request).status
        };
        assert_eq!(create("a", "one"), 201);
        assert_eq!(create("b", "one"), 201);
        assert_eq!(create("c", "one"), 507, "half of the limit");
        assert_eq!(create("c", "two"), 201);
        assert_eq!(create("d", "three"), 507, "the limit");
        assert_eq!(create("b", "one"), 201, "its own again");
        assert_eq!(registered_eess().len(), 3);
        set_config(EcsConfig::default());
    }

    /// `ees.ecs` fails start-up when it is malformed.
    #[test]
    fn a_bad_ecs_block_is_refused() {
        let parse = |yaml: &str| EcsConfig::from_root(&serde_yaml::from_str(yaml).unwrap());
        assert_eq!(parse("ees: {}"), Ok(EcsConfig::default()));
        assert_eq!(parse("ees: {ecs: null}"), Ok(EcsConfig::default()));
        for bad in [
            "ees: {ecs: {data_network: []}}",
            "ees: {ecs: {max_registrations: -1}}",
            "ees: {ecs: {data_networks: [{snssai: {sst: 1}}]}}",
            "ees: {ecs: {data_networks: [{dnn: ''}]}}",
            "ees: {ecs: {data_networks: [{dnn: e, snssai: {sst: 1, sd: '1'}}]}}",
            "ees: {ecs: {data_networks: [{dnn: a}, {dnn: b}]}}",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// With the role OFF every ECS route is unrouted, so the caller's own fallback
    /// answers — the behaviour a deployment that does not want an ECS had before.
    #[test]
    fn the_role_off_routes_nothing() {
        let _g = crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_for_test(false);
        for path in [
            ["eecs-eesregistration", "v1", "registrations"],
            ["eecs-serviceprovisioning", "v1", "request"],
            ["eecs-targeteesdiscovery", "v1", "ees-profiles"],
        ] {
            assert!(
                route(&path, &post(&path.join("/"), serde_json::json!({}))).is_none(),
                "{path:?} must not be routed with the role off"
            );
        }
    }

    /// With the role ON they are all routed, and a wrong method is a 405 rather
    /// than a 404 — a consumer must be able to tell "not implemented here" from
    /// "wrong verb".
    #[test]
    fn the_role_on_routes_all_three_apis() {
        let _g = crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_registry_for_test();
        set_for_test(true);
        let paths = [
            ["eecs-eesregistration", "v1", "registrations"],
            ["eecs-serviceprovisioning", "v1", "request"],
            ["eecs-targeteesdiscovery", "v1", "ees-profiles"],
        ];
        for (path, wrong) in paths.into_iter().zip(["GET", "GET", "POST"]) {
            assert!(
                route(&path, &post(&path.join("/"), serde_json::json!({}))).is_some(),
                "{path:?} must be routed with the role on"
            );
            let mut get = SbiRequest::get(path.join("/"));
            get.header.method = wrong.into();
            // #2050: a verified caller, so the method check is what answers.
            get.peer_cert_nf_instance_id = Some(TEST_EES_2050.into());
            get.peer_cert_nf_types = vec!["EES".into()];
            let resp = route(&path, &get).expect("routed");
            assert_eq!(
                resp.status, 405,
                "{path:?} with {wrong} must be 405, not 404: the route exists"
            );
        }
        set_for_test(false);
    }

    /// An unmodelled member survives the round trip, so an EES sending a
    /// `supportedFeatures` or vendor extension this build does not type gets it
    /// back on a GET rather than having it silently dropped.
    #[test]
    fn a_registration_is_returned_as_stored() {
        let _g = crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_registry_for_test();
        let created = handle_registration_create(&post(
            "/eecs-eesregistration/v1/registrations",
            registration_body("ees1.example.com", Some(vec!["eas1"])),
        ));
        let id = created
            .http
            .get_header("location")
            .and_then(|l| l.rsplit('/').next().map(str::to_string))
            .expect("id");
        let got = handle_registration_get(&id, &as_test_ees(SbiRequest::default()));
        assert_eq!(got.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(got.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["registrationId"], id);
        assert_eq!(body["eesProf"]["eesId"], "ees1.example.com");
        assert_eq!(
            body["expTime"], "2099-12-31T23:59:59Z",
            "expTime must survive: an ECS that forgot it could not expire the registration"
        );

        assert_eq!(
            handle_registration_delete(&id, &as_test_ees(SbiRequest::default())).status,
            204
        );
        assert_eq!(
            handle_registration_get(&id, &as_test_ees(SbiRequest::default())).status,
            404
        );
    }

    /// #1937: an EES registration is refreshed, read and removed only by the
    /// EES that registered it. Every stranger gets 403 with the registration
    /// kept; the owner then succeeds.
    ///
    /// REVERT-VERIFIED: with the DELETE check removed, a stranger's DELETE is
    /// 204 and the first DELETE assertion fails; with `owner` not stored at
    /// create, the strangers pass.
    #[test]
    fn an_ees_registration_is_managed_only_by_its_ees_1937() {
        let _g = crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_registry_for_test();
        let created = handle_registration_create(&post(
            "/eecs-eesregistration/v1/registrations",
            registration_body("ees-1937.example.com", Some(vec!["eas1"])),
        ));
        assert_eq!(created.status, 201);
        let id = created
            .http
            .get_header("location")
            .and_then(|l| l.rsplit('/').next().map(str::to_string))
            .expect("id");
        const OTHER: &str = "19370000-0000-4000-8000-0000000000ee";
        let stranger = |mut r: SbiRequest, which: u8| {
            match which {
                0 => r.peer_cert_nf_instance_id = Some(OTHER.into()),
                1 => r.oauth2_subject = Some(OTHER.into()),
                2 => {
                    r.peer_cert_nf_instance_id = Some(TEST_EES_1937.into());
                    // #2065: typed, as a consumer's certificate is (RFC 9310).
                    r.peer_cert_nf_types = vec!["AF".into()];
                    r.oauth2_subject = Some(OTHER.into());
                }
                _ => {}
            }
            r
        };
        let update_body = registration_body("ees-1937.example.com", Some(vec!["hijacked"]));
        for which in 0..4u8 {
            let r = handle_registration_get(&id, &stranger(SbiRequest::default(), which));
            assert_eq!(r.status, 403, "GET by stranger {which}");
            let r = handle_registration_update(
                &id,
                &stranger(
                    SbiRequest::put("/eecs-eesregistration/v1/registrations/x")
                        .with_json_body(&update_body)
                        .unwrap(),
                    which,
                ),
            );
            assert_eq!(r.status, 403, "PUT by stranger {which}");
            let r = handle_registration_delete(&id, &stranger(SbiRequest::default(), which));
            assert_eq!(r.status, 403, "DELETE by stranger {which}");
        }
        let got = handle_registration_get(&id, &as_test_ees(SbiRequest::default()));
        assert_eq!(got.status, 200, "still there, unchanged");
        assert!(!got.http.content.unwrap_or_default().contains("hijacked"));
        assert_eq!(
            handle_registration_delete(&id, &as_test_ees(SbiRequest::default())).status,
            204
        );
    }

    /// The registry is keyed by a server-minted id. #3029: a second registration of the
    /// same EES replaces the first; the same `eesId` of another consumer does not.
    #[test]
    fn a_second_registration_of_an_ees_replaces_the_first() {
        let _g = fresh();
        let body = || registration_body("ees-same.example.com", Some(vec!["eas1"]));
        let first = register(body());
        let second = register(body());
        assert_ne!(first, second);
        let held = || -> Vec<String> {
            let all = registered_eess().into_iter();
            all.map(|s| s.registration_id).collect()
        };
        assert_eq!(held(), std::slice::from_ref(&second));
        let mut other = post("/x", body());
        other.oauth2_subject = Some("another-ees".into());
        assert_eq!(handle_registration_create(&other).status, 201);
        assert_eq!(held().len(), 2);
        assert!(held().contains(&second));
    }

    /// The endpoint type round-trips through the registry, so the profile a
    /// discovery hands back is the one the EES registered.
    #[test]
    fn the_stored_profile_keeps_the_endpoint_the_ees_registered() {
        let _g = crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_registry_for_test();
        handle_registration_create(&post(
            "/eecs-eesregistration/v1/registrations",
            registration_body("ees1.example.com", Some(vec!["eas1"])),
        ));
        let stored = registered_eess();
        assert_eq!(
            stored[0].registration.ees_prof.end_pt,
            EndPoint {
                uri: Some("http://10.0.0.9:7814".to_string()),
                ..Default::default()
            }
        );
    }

    /// #2162 (R40 on #2089): the caller check applies the profile it is given,
    /// read once per request by `route`, not one it reads again itself. The
    /// same typeless certificate alone is 403 (no identity, #2065) when the
    /// request was read as production and 401 (the ECS's own typeless check)
    /// when read as dev, whatever the process-wide profile is meanwhile.
    ///
    /// REVERT-VERIFIED: with `require_verified_caller` back on
    /// `verified_consumer_id` (it reads the profile itself), one of the two
    /// cases follows the process-wide profile instead and its assertion fails.
    #[test]
    fn the_caller_check_applies_the_profile_read_for_the_request_2162() {
        let typeless = || {
            let mut r = SbiRequest::post("/eecs-serviceprovisioning/v1/request");
            r.peer_cert_nf_instance_id = Some("21620000-0000-4000-8000-0000000000c1".into());
            r
        };
        let status = |production: bool| {
            require_verified_caller(&mut typeless(), SCOPE_SERVICE_PROVISIONING, production)
                .map(|r| r.status)
        };
        assert_eq!(status(true), Some(403), "read as production: no identity");
        assert_eq!(
            status(false),
            Some(401),
            "read as dev: the ECS's typeless check"
        );
    }
}
