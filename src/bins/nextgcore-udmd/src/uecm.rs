//! Nudm UE Context Management (UECM) request processing — TS 29.503 §5.3.
//!
//! These are the conformance pieces for the LIVE UECM handlers:
//! - **udmd-03**: mandatory-IE validation of AMF/SMF registrations.
//! - **udmd-01**: persistence of the registration to UDR (Nudr_DataRepository
//!   `context-data`), keeping the local UE context only as a cache.
//! - **udmd-02**: Deregistration Notification to the old AMF on re-registration
//!   with a different serving AMF.
//!
//! The UDR interaction is funnelled through [`UdrClient`] so the live handlers
//! can be unit-gated with a mock instead of a running udrd.

use crate::consumer_gate;
use crate::context::udm_self;
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::moved_consumer::Consumer;
use nextgcore_sbi::types::NfType;
use serde_json::{json, Value};

mod restored;
pub(crate) use restored::{Reason, REQUEST_ONLY};
#[cfg(test)]
mod restored_tests;

// ---------------------------------------------------------------------------
// ProblemDetails (RFC 7807 / TS 29.500)
// ---------------------------------------------------------------------------

/// Minimal ProblemDetails carried by a validation failure.
#[derive(Debug, Clone)]
pub struct ProblemDetails {
    /// HTTP status code.
    pub status: u16,
    /// Machine-readable cause (TS 29.500).
    pub cause: String,
    /// Human-readable detail.
    pub detail: String,
}

impl ProblemDetails {
    /// A `400 MANDATORY_IE_MISSING` problem (TS 29.500).
    fn mandatory_ie_missing(detail: impl Into<String>) -> Self {
        Self {
            status: 400,
            cause: "MANDATORY_IE_MISSING".to_string(),
            detail: detail.into(),
        }
    }

    /// A `400` problem of a member that is there but not usable (TS 29.500).
    fn incorrect_ie(cause: &str, detail: impl Into<String>) -> Self {
        Self {
            status: 400,
            cause: cause.to_string(),
            detail: detail.into(),
        }
    }

    /// Render the problem as an SBI response body.
    pub fn into_response(self) -> SbiResponse {
        SbiResponse::with_status(self.status)
            .with_json_body(&json!({
                "status": self.status,
                "cause": self.cause,
                "detail": self.detail,
            }))
            .unwrap_or_else(|_| SbiResponse::with_status(self.status))
    }
}

// ---------------------------------------------------------------------------
// udmd-03: mandatory-IE validation
// ---------------------------------------------------------------------------

fn require_str<'a>(v: &'a Value, key: &str, label: &str) -> Result<&'a str, ProblemDetails> {
    match v.get(key).and_then(|x| x.as_str()) {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(ProblemDetails::mandatory_ie_missing(format!(
            "{label} is missing"
        ))),
    }
}

fn require_obj<'a>(v: &'a Value, key: &str, label: &str) -> Result<&'a Value, ProblemDetails> {
    match v.get(key) {
        Some(o) if o.is_object() => Ok(o),
        _ => Err(ProblemDetails::mandatory_ie_missing(format!(
            "{label} is missing"
        ))),
    }
}

/// Which AMF access-registration resource a UECM request addresses.
///
/// `amf-3gpp-access` and `amf-non-3gpp-access` are **distinct** resources with
/// distinct operations (TS 29.503 §6.2.3, §5.3.2.4.2), and a UE may be
/// registered over both at once. The access is therefore threaded through every
/// step that names a resource — the UDR `context-data` path, the local cache
/// slot, the `Location` header and the `DeregistrationData.accessType` — as an
/// explicit parameter rather than defaulted, because the defect this type fixes
/// (#84) was a non-3GPP registration silently reusing the 3GPP helper and
/// tearing the UE's 3GPP registration down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UecmAccess {
    /// 3GPP access (`amf-3gpp-access`, `smsf-3gpp-access`).
    ThreeGpp,
    /// Non-3GPP access (`amf-non-3gpp-access`, `smsf-non-3gpp-access`) — the
    /// N3IWF / TNGF / W-AGF cases of TS 23.501 §4.2.8.
    Non3Gpp,
}

impl UecmAccess {
    /// The AMF-registration resource name, both as the UECM sub-resource and as
    /// the UDR `context-data` resource (TS 29.505 §5.2.2).
    pub fn amf_resource(self) -> &'static str {
        match self {
            Self::ThreeGpp => "amf-3gpp-access",
            Self::Non3Gpp => "amf-non-3gpp-access",
        }
    }

    /// The SMSF-registration resource name for this access.
    pub fn smsf_resource(self) -> &'static str {
        match self {
            Self::ThreeGpp => "smsf-3gpp-access",
            Self::Non3Gpp => "smsf-non-3gpp-access",
        }
    }

    /// The TS 29.571 `AccessType` enum value for this access. Carried on the
    /// `DeregistrationData` the old AMF keys its network-initiated
    /// deregistration on, so it must name the access that actually changed.
    pub fn access_type(self) -> &'static str {
        match self {
            Self::ThreeGpp => "3GPP_ACCESS",
            Self::Non3Gpp => "NON_3GPP_ACCESS",
        }
    }

    /// The `Location` URI of the AMF-registration resource for `supi`.
    pub fn amf_location(self, supi: &str) -> String {
        format!("/nudm-uecm/v1/{supi}/registrations/{}", self.amf_resource())
    }

    /// Resolve a UECM path segment to its access, or `None` when the segment
    /// names neither AMF-registration resource.
    pub fn from_amf_resource(segment: &str) -> Option<Self> {
        match segment {
            "amf-3gpp-access" => Some(Self::ThreeGpp),
            "amf-non-3gpp-access" => Some(Self::Non3Gpp),
            _ => None,
        }
    }

    /// Resolve a UECM path segment to its access for the SMSF resources.
    pub fn from_smsf_resource(segment: &str) -> Option<Self> {
        match segment {
            "smsf-3gpp-access" => Some(Self::ThreeGpp),
            "smsf-non-3gpp-access" => Some(Self::Non3Gpp),
            _ => None,
        }
    }
}

/// Validate the mandatory IEs of an `Amf3GppAccessRegistration`
/// (TS 29.503 §6.2.6): `amfInstanceId`, `deregCallbackUri`,
/// `guami{amfId, plmnId{mcc, mnc}}`, `ratType`.
pub fn validate_amf_3gpp_registration(body: &Value) -> Result<(), ProblemDetails> {
    require_str(
        body,
        "amfInstanceId",
        "Amf3GppAccessRegistration.amfInstanceId",
    )?;
    require_str(
        body,
        "deregCallbackUri",
        "Amf3GppAccessRegistration.deregCallbackUri",
    )?;
    let guami = require_obj(body, "guami", "Amf3GppAccessRegistration.guami")?;
    require_str(guami, "amfId", "Amf3GppAccessRegistration.guami.amfId")?;
    let plmn = require_obj(guami, "plmnId", "Amf3GppAccessRegistration.guami.plmnId")?;
    require_str(plmn, "mcc", "Amf3GppAccessRegistration.guami.plmnId.mcc")?;
    require_str(plmn, "mnc", "Amf3GppAccessRegistration.guami.plmnId.mnc")?;
    require_str(body, "ratType", "Amf3GppAccessRegistration.ratType")?;
    Ok(())
}

/// Validate the mandatory IEs of an `AmfNon3GppAccessRegistration`
/// (TS 29.503 §6.2.6.2.x): the `Amf3GppAccessRegistration` set **plus**
/// `imsVoPs`, which the non-3GPP schema additionally marks required.
pub fn validate_amf_non_3gpp_registration(body: &Value) -> Result<(), ProblemDetails> {
    require_str(
        body,
        "amfInstanceId",
        "AmfNon3GppAccessRegistration.amfInstanceId",
    )?;
    require_str(
        body,
        "deregCallbackUri",
        "AmfNon3GppAccessRegistration.deregCallbackUri",
    )?;
    let guami = require_obj(body, "guami", "AmfNon3GppAccessRegistration.guami")?;
    require_str(guami, "amfId", "AmfNon3GppAccessRegistration.guami.amfId")?;
    let plmn = require_obj(guami, "plmnId", "AmfNon3GppAccessRegistration.guami.plmnId")?;
    require_str(plmn, "mcc", "AmfNon3GppAccessRegistration.guami.plmnId.mcc")?;
    require_str(plmn, "mnc", "AmfNon3GppAccessRegistration.guami.plmnId.mnc")?;
    require_str(body, "ratType", "AmfNon3GppAccessRegistration.ratType")?;
    require_str(body, "imsVoPs", "AmfNon3GppAccessRegistration.imsVoPs")?;
    Ok(())
}

/// Validate an AMF access registration for `access`.
pub fn validate_amf_registration(body: &Value, access: UecmAccess) -> Result<(), ProblemDetails> {
    match access {
        UecmAccess::ThreeGpp => validate_amf_3gpp_registration(body)?,
        UecmAccess::Non3Gpp => validate_amf_non_3gpp_registration(body)?,
    }
    for ind in REQUEST_ONLY_INDS {
        if body.get(ind).is_some_and(|v| !v.is_boolean()) {
            return Err(ProblemDetails {
                status: 400,
                cause: "OPTIONAL_IE_INCORRECT".to_string(),
                detail: format!("{ind} is not a boolean"),
            });
        }
    }
    Ok(())
}

/// What an AMF registration says of the UE's registration only: "Not applicable for Nudr
/// and Nudm_UECM GET operation" (TS 29.503 §6.2.6.2.2), so it is not stored.
const REQUEST_ONLY_INDS: [&str; 3] = [
    "initialRegistrationInd",
    "emergencyRegistrationInd",
    "drFlag",
];

/// Validate the mandatory `guami` of an `Amf3GppAccessRegistrationModification` or
/// `AmfNon3GppAccessRegistrationModification` (TS 29.503 §6.2.6.2.7, §6.2.6.2.8).
fn validate_amf_modification(body: &Value) -> Result<(), ProblemDetails> {
    let guami = require_obj(body, "guami", "guami")?;
    require_str(guami, "amfId", "guami.amfId")?;
    let plmn = require_obj(guami, "plmnId", "guami.plmnId")?;
    require_str(plmn, "mcc", "guami.plmnId.mcc")?;
    require_str(plmn, "mnc", "guami.plmnId.mnc")?;
    Ok(())
}

/// Validate the mandatory IEs of an `SmsfRegistration` (TS 29.503 §6.2.6.2.9):
/// `smsfInstanceId` and `plmnId{mcc, mnc}`.
pub fn validate_smsf_registration(body: &Value) -> Result<(), ProblemDetails> {
    require_str(body, "smsfInstanceId", "SmsfRegistration.smsfInstanceId")?;
    let plmn = require_obj(body, "plmnId", "SmsfRegistration.plmnId")?;
    require_str(plmn, "mcc", "SmsfRegistration.plmnId.mcc")?;
    require_str(plmn, "mnc", "SmsfRegistration.plmnId.mnc")?;
    Ok(())
}

/// The `IpSmGwRegistration` address members (TS 29.503 §6.2.6.2.16). The schema
/// is an `anyOf` over "at least one of these is present", so the check is
/// presence-of-any rather than a fixed required list.
const IP_SM_GW_ADDRESS_IES: [&str; 5] = [
    "ipSmGwMapAddress",
    "ipSmGwDiameterAddress",
    "ipsmgwIpv4",
    "ipsmgwIpv6",
    "ipsmgwFqdn",
];

/// Validate an `IpSmGwRegistration`: at least one address member must be
/// present, else the registration names no IP-SM-GW to route to.
pub fn validate_ip_sm_gw_registration(body: &Value) -> Result<(), ProblemDetails> {
    if !body.is_object() {
        return Err(ProblemDetails::mandatory_ie_missing(
            "IpSmGwRegistration must be a JSON object",
        ));
    }
    let has_address = IP_SM_GW_ADDRESS_IES.iter().any(|ie| match body.get(*ie) {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    });
    if !has_address {
        return Err(ProblemDetails::mandatory_ie_missing(format!(
            "IpSmGwRegistration requires one of: {}",
            IP_SM_GW_ADDRESS_IES.join(", ")
        )));
    }
    Ok(())
}

/// Validate an `SmfRegistration` for the PDU session `pdu_session_id` of the path (TS 29.503
/// §6.2.6.2.4, #2780). An emergency session, for one, has no `dnn`.
pub fn validate_smf_registration(pdu_session_id: &str, body: &Value) -> Result<(), ProblemDetails> {
    require_str(body, "smfInstanceId", "SmfRegistration.smfInstanceId")?;
    let id = match body.get("pduSessionId") {
        None | Some(Value::Null) => {
            return Err(ProblemDetails::mandatory_ie_missing(
                "SmfRegistration.pduSessionId is missing",
            ))
        }
        Some(id) => id.as_u64().filter(|id| *id <= 255),
    };
    if id.map(|id| id.to_string()).as_deref() != Some(pdu_session_id) {
        return Err(ProblemDetails::incorrect_ie(
            "MANDATORY_IE_INCORRECT",
            "SmfRegistration.pduSessionId is not the PDU session ID of the path",
        ));
    }
    require_obj(body, "singleNssai", "SmfRegistration.singleNssai")?;
    let plmn = require_obj(body, "plmnId", "SmfRegistration.plmnId")?;
    require_str(plmn, "mcc", "SmfRegistration.plmnId.mcc")?;
    require_str(plmn, "mnc", "SmfRegistration.plmnId.mnc")?;
    match body.get("dnn") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(dnn)) if !dnn.is_empty() => Ok(()),
        Some(_) => Err(ProblemDetails::incorrect_ie(
            "OPTIONAL_IE_INCORRECT",
            "SmfRegistration.dnn is not a DNN",
        )),
    }
}

// ---------------------------------------------------------------------------
// UDR client abstraction (udmd-01/02) — Live talks to udrd; Mock is test-only
// ---------------------------------------------------------------------------

/// Client over the Nudr_DataRepository operations the live UECM handlers need.
///
/// `Live` discovers UDR and sends real requests; `Mock` (test-only) records the
/// outgoing operations so the handlers can be unit-gated without a running udrd.
pub enum UdrClient {
    /// Discovers and sends to the live UDR (Nudr_DataRepository).
    Live,
    /// Test double that records calls and replays canned responses.
    #[cfg(test)]
    Mock(std::sync::Arc<MockUdr>),
}

impl UdrClient {
    /// GET a `context-data` resource. `resource` is the path under
    /// `context-data/`, e.g. `amf-non-3gpp-access` or `smf-registrations/5`.
    ///
    /// One generic accessor per verb rather than one pair per resource: the #84
    /// overwrite existed because `amf_context_put` hardcoded
    /// `amf-3gpp-access`, and a hardcoded resource cannot be got wrong twice if
    /// there is nowhere left to hardcode it.
    async fn context_get(&self, supi: &str, resource: &str) -> Result<SbiResponse, String> {
        match self {
            UdrClient::Live => crate::sbi_path::udm_nudr_dr_send_context_get(supi, resource).await,
            #[cfg(test)]
            UdrClient::Mock(m) if m.get_status == Some(0) => Err("no answer".to_string()),
            #[cfg(test)]
            UdrClient::Mock(m) => {
                let answer = m.context_get(supi, resource);
                if !m.get_delay.is_zero() {
                    tokio::time::sleep(m.get_delay).await;
                }
                Ok(answer)
            }
        }
    }

    /// PUT a `context-data` resource.
    async fn context_put(
        &self,
        supi: &str,
        resource: &str,
        body: &Value,
    ) -> Result<SbiResponse, String> {
        match self {
            UdrClient::Live => {
                crate::sbi_path::udm_nudr_dr_send_context_put(supi, resource, body).await
            }
            #[cfg(test)]
            UdrClient::Mock(m) => Ok(m.context_put(supi, resource, body)),
        }
    }

    /// PATCH a `context-data` resource.
    async fn context_patch(
        &self,
        supi: &str,
        resource: &str,
        body: &Value,
    ) -> Result<SbiResponse, String> {
        match self {
            UdrClient::Live => {
                crate::sbi_path::udm_nudr_dr_send_context_patch(supi, resource, body).await
            }
            #[cfg(test)]
            UdrClient::Mock(m) => Ok(m.context_patch(supi, resource, body)),
        }
    }

    /// DELETE a `context-data` resource.
    async fn context_delete(&self, supi: &str, resource: &str) -> Result<SbiResponse, String> {
        match self {
            UdrClient::Live => {
                crate::sbi_path::udm_nudr_dr_send_context_delete(supi, resource).await
            }
            #[cfg(test)]
            UdrClient::Mock(m) => Ok(m.context_delete(supi, resource)),
        }
    }

    /// Tell the AMF `amf_id` that it does not serve `supi` over `access` any more. `body`
    /// is a `DeregistrationData`.
    fn tell_old_amf(
        &self,
        supi: &str,
        access: UecmAccess,
        body: Value,
        amf_id: &str,
        callback_uri: &str,
    ) {
        match self {
            UdrClient::Live => {
                crate::notify_queue::send(crate::notify_queue::Notification {
                    kind: nextgcore_sbi::callback::Callback::NUDM_UECM_DEREGISTRATION,
                    supi: supi.to_string(),
                    callback: callback_uri.to_string(),
                    consumer: Consumer::stated(Some(amf_id), &[NfType::Amf]),
                    body,
                    what: "Deregistration notification".to_string(),
                    wanted: crate::notify_queue::Wanted::NotServedBy(amf_id.to_string(), access),
                });
            }
            #[cfg(test)]
            UdrClient::Mock(m) => {
                m.send_dereg_notification(callback_uri, &body);
            }
        }
    }

    /// The same for the SMF that had the PDU session (#2777).
    fn tell_old_smf(
        &self,
        supi: &str,
        pdu_session_id: &str,
        body: Value,
        smf_id: &str,
        callback_uri: &str,
    ) {
        match self {
            UdrClient::Live => {
                let wanted = pdu_session_id.to_string();
                crate::notify_queue::send(crate::notify_queue::Notification {
                    kind: nextgcore_sbi::callback::Callback::NUDM_UECM_DEREGISTRATION,
                    supi: supi.to_string(),
                    callback: callback_uri.to_string(),
                    consumer: Consumer::stated(Some(smf_id), &[NfType::Smf]),
                    body,
                    what: "Deregistration notification to the SMF".to_string(),
                    wanted: crate::notify_queue::Wanted::SessionNotRegisteredHere(wanted),
                });
            }
            #[cfg(test)]
            UdrClient::Mock(m) => {
                m.send_dereg_notification(callback_uri, &body);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Live UECM handlers (validate -> persist -> notify)
// ---------------------------------------------------------------------------

/// Whether the AMF registration `doc` is over: the HSS ended it, and it is only kept with
/// its `purgeFlag` (#2779, TS 29.503 §5.3.2.9.2).
fn is_purged(doc: &Value) -> bool {
    doc["purgeFlag"] == true
}

/// The registration of the AMF that serves `supi` over `access`, as the UDR has it. A purged
/// one is none.
async fn read_amf_registration(
    supi: &str,
    client: &UdrClient,
    access: UecmAccess,
) -> Result<Option<Value>, SbiResponse> {
    let stored = read_context_resource(supi, client, access.amf_resource()).await?;
    Ok(stored.filter(|doc| !is_purged(doc)))
}

/// Read the prior AMF registration for `access`: UDR first (udmd-02), then the
/// local cache when the UDR has none. `Err`: the UDR could not answer, and
/// nothing may be written. The cache cannot stand in for it (#2769): the UE's
/// context may have made room for another one, and the old AMF would not be told.
async fn read_prior_amf_registration(
    supi: &str,
    client: &UdrClient,
    access: UecmAccess,
) -> Result<Option<Value>, SbiResponse> {
    Ok(read_amf_registration(supi, client, access)
        .await?
        .or_else(|| cached_prior_amf_registration(supi, access)))
}

/// The `UeContextInAmfData` of `supi` (TS 29.503 §6.1.6.2, `amfInfo` and
/// `epsInterworkingInfo`), from both access registrations; `None` without one. Of a
/// registration nothing else leaves the UDM here, its callback URIs least of all
/// (#2784). `Err`: the UDR could not answer, so it is not known (#3163).
pub(crate) async fn ue_context_in_amf_data(
    supi: &str,
    client: &UdrClient,
) -> Result<Option<Value>, SbiResponse> {
    let mut data = json!({});
    let mut amfs = Vec::new();
    for access in [UecmAccess::ThreeGpp, UecmAccess::Non3Gpp] {
        let Some(stored) = read_amf_registration(supi, client, access).await? else {
            continue;
        };
        amfs.push(json!({
            "amfInstanceId": stored["amfInstanceId"],
            "guami": stored["guami"],
            "accessType": access.access_type(),
        }));
        if let Some(info) = stored.get("epsInterworkingInfo") {
            data["epsInterworkingInfo"] = info.clone();
        }
    }
    if amfs.is_empty() {
        return Ok(None);
    }
    data["amfInfo"] = json!(amfs);
    Ok(Some(data))
}

/// The AMF registered for `supi` over 3GPP access: from its context, else from
/// the UDR, since the context may have gone (#2769). `Err`: the UDR could not
/// answer, so it is not known whether there is one.
pub(crate) async fn serving_amf(supi: &str) -> Result<Option<String>, SbiResponse> {
    let cached = udm_self()
        .read()
        .ok()
        .and_then(|context| context.ue_find_by_supi(supi))
        .and_then(|ue| ue.amf_instance_id);
    if cached.is_some() {
        return Ok(cached);
    }
    let stored = read_amf_registration(supi, &UdrClient::Live, UecmAccess::ThreeGpp).await?;
    Ok(stored.and_then(|doc| Some(doc.get("amfInstanceId")?.as_str()?.to_string())))
}

/// The AMF registered for `supi` over `access`, `None` when there is none. With
/// `ask_udr` the UDR says so, else this UDM's own record. `Err`: the UDR could not
/// answer.
pub(crate) async fn registered_amf(
    supi: &str,
    access: UecmAccess,
    ask_udr: bool,
) -> Result<Option<String>, SbiResponse> {
    let registration = if ask_udr {
        read_prior_amf_registration(supi, &UdrClient::Live, access).await?
    } else {
        cached_prior_amf_registration(supi, access)
    };
    Ok(registration.and_then(|doc| nf_of(&doc, "amfInstanceId")))
}

/// Local-cache fallback for the prior AMF registration (amfInstanceId +
/// deregCallbackUri), used when UDR has no stored context-data.
///
/// Reads the cache slot for `access`: a UE registered over both accesses has two
/// serving AMFs, and answering the non-3GPP question with the 3GPP AMF would
/// send that AMF a deregistration for a registration it never lost.
fn cached_prior_amf_registration(supi: &str, access: UecmAccess) -> Option<Value> {
    let ctx = udm_self();
    let context = ctx.read().ok()?;
    let ue = context.ue_find_by_supi(supi)?;
    let (amf_id, callback, registered) = match access {
        UecmAccess::ThreeGpp => (
            ue.amf_instance_id.clone()?,
            ue.dereg_callback_uri,
            ue.amf_registered,
        ),
        UecmAccess::Non3Gpp => (
            ue.non_3gpp_amf_instance_id.clone()?,
            ue.non_3gpp_dereg_callback_uri,
            ue.non_3gpp_amf_registered,
        ),
    };
    Some(json!({
        "amfInstanceId": amf_id,
        "deregCallbackUri": callback,
        "registrationTime": registered,
    }))
}

/// Cache the serving-AMF identity locally so udmd-02 still works when UDR does
/// not persist context-data. `None` clears the slot (deregistration).
fn cache_amf_registration(supi: &str, body: Option<&Value>, access: UecmAccess) {
    let ctx = udm_self();
    let context = match ctx.read() {
        Ok(c) => c,
        Err(_) => return,
    };
    // A clear (`body == None`) never creates a UE: it would be created only to
    // be removed again by the deregistration that asked for the clear.
    let ue = context
        .ue_find_by_supi(supi)
        .or_else(|| body.and_then(|_| context.ue_add(supi)));
    if let Some(mut ue) = ue {
        let field = |key: &str| {
            body.and_then(|b| b.get(key))
                .and_then(|v| v.as_str())
                .map(String::from)
        };
        let amf_instance_id = field("amfInstanceId");
        let dereg_callback_uri = field("deregCallbackUri");
        let registered = field("registrationTime");
        match access {
            UecmAccess::ThreeGpp => {
                ue.amf_instance_id = amf_instance_id;
                ue.dereg_callback_uri = dereg_callback_uri;
                ue.amf_registered = registered;
            }
            UecmAccess::Non3Gpp => {
                ue.non_3gpp_amf_instance_id = amf_instance_id;
                ue.non_3gpp_dereg_callback_uri = dereg_callback_uri;
                ue.non_3gpp_amf_registered = registered;
            }
        }
        context.ue_update(&ue);
    }
}

/// Whether an NF is registered for a UE, as `nf_registration` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfRegistration {
    Registered,
    NotRegistered,
    /// The UDR could not answer.
    Unknown,
}

/// Whether NF `nf_instance_id` is registered for `supi` as its AMF, as the SMF of a
/// PDU session or as its SMSF, over either access (#2770, TS 29.503 Table
/// 6.1.6.2.3-1). The UDR is asked, except for the AMF this UDM has just seen.
pub(crate) async fn nf_registration(
    supi: &str,
    nf_instance_id: &str,
    client: &UdrClient,
) -> NfRegistration {
    let cached = udm_self()
        .read()
        .ok()
        .and_then(|context| context.ue_find_by_supi(supi));
    let names = |id: &Option<String>| {
        id.as_deref()
            .is_some_and(|id| id.eq_ignore_ascii_case(nf_instance_id))
    };
    if cached.is_some_and(|ue| names(&ue.amf_instance_id) || names(&ue.non_3gpp_amf_instance_id)) {
        return NfRegistration::Registered;
    }
    let (three_gpp, non_3gpp) = (UecmAccess::ThreeGpp, UecmAccess::Non3Gpp);
    for (resource, member) in [
        ("smf-registrations", "smfInstanceId"),
        (three_gpp.amf_resource(), "amfInstanceId"),
        (non_3gpp.amf_resource(), "amfInstanceId"),
        (three_gpp.smsf_resource(), "smsfInstanceId"),
        (non_3gpp.smsf_resource(), "smsfInstanceId"),
    ] {
        let docs = match read_context_resource(supi, client, resource).await {
            Ok(Some(Value::Array(docs))) => docs,
            Ok(doc) => doc.into_iter().collect(),
            Err(_) => return NfRegistration::Unknown,
        };
        if docs.iter().any(|doc| {
            !is_purged(doc) && names(&doc.get(member).and_then(|v| v.as_str()).map(String::from))
        }) {
            return NfRegistration::Registered;
        }
    }
    NfRegistration::NotRegistered
}

/// An AMF that is registered for a UE.
#[derive(Debug, Clone)]
pub(crate) struct RegisteredAmf {
    pub(crate) id: String,
    /// The device that the UE uses there, when the AMF said it.
    pub(crate) pei: Option<String>,
}

/// The AMFs that are registered for `supi`, the one over 3GPP access first. `None` when the
/// UDR could not answer.
pub(crate) async fn registered_amfs(supi: &str, client: &UdrClient) -> Option<Vec<RegisteredAmf>> {
    let mut amfs = Vec::new();
    for access in [UecmAccess::ThreeGpp, UecmAccess::Non3Gpp] {
        let doc = read_amf_registration(supi, client, access).await;
        let Some(doc) = doc.ok()? else {
            continue;
        };
        let member = |name: &str| doc.get(name).and_then(Value::as_str).map(String::from);
        amfs.extend(member("amfInstanceId").map(|id| RegisteredAmf {
            id,
            pei: member("pei"),
        }));
    }
    Some(amfs)
}

/// Build the Nudm_UECM `DeregistrationData` notification body (TS 29.503
/// §5.3.2.3.2): `deregReason` + `accessType`. Both members are mandatory — the
/// old AMF's dereg-notify handler keys its network-initiated deregistration on
/// `accessType` (WSB-4), so it must be present on the wire, and it must name the
/// access whose registration was actually superseded: a 3GPP-access value on a
/// non-3GPP re-registration makes the old AMF tear down a 3GPP registration
/// that is still live (#84). Exposed so peer NF crates (amfd) can drive the exact
/// wire body through their real handler in strict-peer tests.
///
/// `initial`: the UE made an initial registration at the new AMF
/// (`initialRegistrationInd`), so the old one releases the PDU sessions (TS 23.502
/// §4.2.2.2.2 step 14d). After a mobility registration it must not end those that the new
/// AMF goes on with (#2771).
///
/// A registration over non-3GPP access has no such indication (TS 29.503 §6.2.6.2.3). The
/// reason is then always `UE_INITIAL_REGISTRATION`, on purpose: without it nothing tells the
/// old AMF to release its sessions of this access.
pub fn build_dereg_notification_body(access: UecmAccess, initial: bool) -> Value {
    let reason = if initial || access == UecmAccess::Non3Gpp {
        "UE_INITIAL_REGISTRATION"
    } else {
        "UE_REGISTRATION_AREA_CHANGE"
    };
    json!({ "deregReason": reason, "accessType": access.access_type() })
}

/// udmd-02: notify the old AMF if the serving AMF changed; suppress when the new
/// amfInstanceId equals the old one.
fn notify_old_amf_if_changed(
    supi: &str,
    prior: &Value,
    new: &Value,
    client: &UdrClient,
    access: UecmAccess,
) {
    let old_id = prior.get("amfInstanceId").and_then(|v| v.as_str());
    let new_id = new.get("amfInstanceId").and_then(|v| v.as_str());
    let old_uri = prior.get("deregCallbackUri").and_then(|v| v.as_str());
    let (old_id, new_id, old_uri) = match (old_id, new_id, old_uri) {
        (Some(o), Some(n), Some(u)) if !u.is_empty() => (o, n, u),
        _ => return,
    };
    if old_id == new_id {
        // Suppression rule (TS 29.503 §5.3.2.2.2): same serving AMF, no notify.
        return;
    }
    let initial = new["initialRegistrationInd"] == true;
    let body = build_dereg_notification_body(access, initial);
    client.tell_old_amf(supi, access, body, old_id, old_uri);
}

/// Map a UDR write response: `None` when the UDR stored it (2xx), else the
/// error the handler returns at once (TS 29.503 §6.2.7 / TS 29.500 §5.2.7),
/// before anything local changes.
///
/// #2100: a write the UDR did not take is a registration that does not exist,
/// so it is never answered 2xx. It used to degrade to success on any non-5xx
/// status (a UDR refusing the write with 403) and on a transport error, and the
/// AMF or SMF then believed itself registered with no record behind it.
/// - UDR 404 (no such subscriber): 404 `USER_NOT_FOUND`.
/// - Another 4xx (the UDR refused the UDM's write, e.g. 403 on its scope): 500
///   `SYSTEM_FAILURE`, the UDM's own data path failing, not the consumer's
///   request.
/// - 5xx: 502, and 504 without an answer ([`crate::upstream::failed`]).
///
/// #2109: a deregistration's UDR DELETE is a write too and maps the same way.
/// A DELETE the UDR did not take leaves the registration stored, so the AMF or
/// SMF must not be told it is gone: it would never retry, and the stale record
/// would keep resolving the UE to it.
fn udr_write_outcome(
    supi: &str,
    op: &str,
    result: Result<SbiResponse, String>,
) -> Option<SbiResponse> {
    match result {
        Ok(resp) if resp.is_success() => None,
        Ok(resp) if resp.status >= 500 => {
            log::error!(
                "[{ue}] UDR {op} returned {}",
                resp.status,
                ue = log_ue(supi)
            );
            Some(crate::upstream::failed("UDR", Some(resp.status)))
        }
        Ok(resp) if resp.status == 404 => {
            log::warn!(
                "[{ue}] UDR {op} returned 404: no such subscriber",
                ue = log_ue(supi)
            );
            Some(
                ProblemDetails {
                    status: 404,
                    cause: "USER_NOT_FOUND".to_string(),
                    detail: format!("the UDR holds no subscriber {supi}"),
                }
                .into_response(),
            )
        }
        Ok(resp) => {
            log::error!(
                "[{ue}] UDR {op} refused with {}",
                resp.status,
                ue = log_ue(supi)
            );
            Some(
                ProblemDetails {
                    status: 500,
                    cause: "SYSTEM_FAILURE".to_string(),
                    detail: format!("the UDR refused the write ({})", resp.status),
                }
                .into_response(),
            )
        }
        Err(e) => {
            log::error!("[{ue}] UDR {op} failed: {e}", ue = log_ue(supi));
            Some(crate::upstream::failed("UDR", None))
        }
    }
}

/// Whether the GUAMI `sent` in a modification is the `stored` one. What is missing or
/// malformed never matches.
///
/// With `pointer` the whole GUAMI, as for a purge (TS 29.503 §5.3.2.4.2 step 2a): another
/// AMF of the same set may serve the UE now. Otherwise up to the AMF Set ID (§6.2.6.2.7).
fn guami_matches(stored: &Value, sent: &Value, pointer: bool) -> bool {
    let of = |guami: &Value| {
        let plmn = &guami["plmnId"];
        // AMF Region ID (8 bits), AMF Set ID (10), AMF Pointer (6): TS 23.003 §2.10.1.
        let amf_id = u32::from_str_radix(guami["amfId"].as_str()?, 16).ok()?;
        Some((
            plmn["mcc"].as_str()?.to_string(),
            plmn["mnc"].as_str()?.to_string(),
            if pointer { amf_id } else { amf_id >> 6 },
        ))
    };
    of(stored).is_some_and(|stored| of(sent) == Some(stored))
}

/// One operation at a time on the AMF registrations of a UE, so that a purge cannot delete a
/// registration that arrives between its look at the GUAMI and its delete (#2774), and of
/// two registrations each sees the other.
///
/// It holds within this UDM: Nudr has no conditional delete of the resource.
async fn amf_registration_lock(supi: &str) -> tokio::sync::MutexGuard<'static, ()> {
    static LOCKS: UeLocks = UeLocks::new();
    LOCKS.lock(supi).await
}

/// Locks for one operation at a time on a UE. UEs share one now and then.
pub(crate) struct UeLocks(
    std::sync::LazyLock<(std::hash::RandomState, Vec<tokio::sync::Mutex<()>>)>,
);

impl UeLocks {
    pub(crate) const fn new() -> Self {
        Self(std::sync::LazyLock::new(|| {
            let locks = (0..256).map(|_| tokio::sync::Mutex::new(()));
            (std::hash::RandomState::new(), locks.collect())
        }))
    }

    pub(crate) async fn lock(&self, supi: &str) -> tokio::sync::MutexGuard<'_, ()> {
        use std::hash::BuildHasher;
        let (hasher, locks) = &*self.0;
        locks[hasher.hash_one(supi) as usize % locks.len()]
            .lock()
            .await
    }
}

/// Process an AMF access registration PUT for `access`
/// (udmd-03/01/02/06; TS 29.503 §5.3.2.2.2 `3GppRegistration` /
/// §5.3.2.4.2 `Non3GppRegistration`).
///
/// `access` selects the resource end to end — validation schema, UDR
/// `context-data` resource, cache slot, `Location` and the
/// `DeregistrationData.accessType` — so a non-3GPP registration cannot touch the
/// 3GPP one (#84).
pub async fn process_amf_registration(
    supi: &str,
    body: &Value,
    client: &UdrClient,
    access: UecmAccess,
) -> SbiResponse {
    // udmd-03: reject payloads missing any mandatory IE.
    if let Err(problem) = validate_amf_registration(body, access) {
        log::warn!(
            "[{ue}] AMF {} registration rejected: {}",
            access.amf_resource(),
            problem.detail,
            ue = log_ue(supi)
        );
        return problem.into_response();
    }

    let reason = match restored::Reason::of(body) {
        Ok(reason) => reason,
        Err(problem) => return problem.into_response(),
    };
    let resource = access.amf_resource();

    let _one_at_a_time = amf_registration_lock(supi).await;
    // udmd-02: read the prior registration before overwriting.
    let prior = match read_amf_registration(supi, client, access).await {
        Ok(Some(stored)) => Some(stored),
        // As `read_prior_amf_registration`. But an AMF that restores its registration may be
        // the outdated one: an AMF that the cache names without a time is not told to release
        // the UE then.
        Ok(None) => cached_prior_amf_registration(supi, access).filter(|cached| {
            let restored = matches!(reason, restored::Reason::Synchronized(_));
            !(restored && cached["registrationTime"].is_null())
        }),
        Err(unavailable) => return unavailable,
    };
    if reason.is_outdated(supi, resource, prior.as_ref(), body, "amfInstanceId") {
        log::debug!("[{supi}] {resource} not restored: another AMF registered later");
        return restored::refused_amf();
    }
    // udmd-06: remember whether a prior registration existed for status-code choice.
    let is_update = prior.is_some();

    // udmd-01: persist the validated registration to UDR.
    let mut stored = restored::to_store(body);
    if let Some(stored) = stored.as_object_mut() {
        stored.retain(|member, _| !REQUEST_ONLY_INDS.contains(&member.as_str()));
    }
    if let Some(resp) = udr_write_outcome(
        supi,
        "AMF context PUT",
        client.context_put(supi, resource, &stored).await,
    ) {
        return resp;
    }
    reason.note(supi, resource, &stored, "amfInstanceId");

    // Local cache (UDR is the system of record).
    cache_amf_registration(supi, Some(&stored), access);

    // udmd-02: notify the old AMF if the serving AMF changed. After the cache names the
    // new one: a notification to the AMF that serves the UE is not sent (#2776).
    let replaced = replaced_nf(prior.as_ref(), body, "amfInstanceId");
    if let Some(prior) = prior {
        notify_old_amf_if_changed(supi, &prior, body, client, access);
    }

    // #2770: the old AMF's subscriptions end with its registration.
    note_registered(supi, body, "amfInstanceId").await;
    if replaced.is_some() {
        crate::sdm_udr::end_unregistered(supi, replaced.as_deref(), client).await;
    }

    // #1440 (TS 23.502 §4.15.3.2.3 step 3a): the serving AMF is now known, or
    // has changed, so AMF-detected EE events are subscribed there. Only the 3GPP
    // registration is the cached serving AMF `ee_amf` reads.
    if access == UecmAccess::ThreeGpp {
        crate::ee_amf::on_amf_registered(supi);
        let restored = reason != restored::Reason::New;
        crate::data_restoration::event_exposure::amf_registered(supi, restored);
    }

    // #83: the UE's AMF context data set just changed, so SDM subscribers
    // monitoring it get a ModificationNotification and EE subscribers get a
    // MonitoringReport. Queued here, after the UDR write it reports; the
    // operation does not wait for the consumers (#2776). What is only restored is no change.
    if reason == restored::Reason::New || replaced.is_some() {
        crate::notify::notify_amf_registration(
            supi,
            if is_update {
                crate::notify::UeContextEvent::AmfContextUpdated
            } else {
                crate::notify::UeContextEvent::AmfRegistered
            },
            body,
        )
        .await;
    }

    // udmd-06: 201 on create, 200 on update.
    let status = if is_update { 200 } else { 201 };
    let mut resp = SbiResponse::with_status(status)
        .with_json_body(&json!({
            "amfInstanceId": body.get("amfInstanceId"),
            "deregCallbackUri": body.get("deregCallbackUri"),
            "guami": body.get("guami"),
            "ratType": body.get("ratType"),
        }))
        .unwrap_or_else(|_| SbiResponse::with_status(status));
    if status == 201 {
        resp = resp.with_header("Location", access.amf_location(supi));
    }
    resp
}

/// Read a `context-data` resource and parse it, mapping the UDR outcome to the
/// UECM read semantics: `Ok(Some(doc))` when stored, `Ok(None)` when UDR says
/// 404, `Err(response)` when UDR could not answer.
///
/// Shared by every UECM GET so a UDR fault is never reported to the consumer as
/// "not registered" — the distinction the read handlers below depend on.
pub(crate) async fn read_context_resource(
    supi: &str,
    client: &UdrClient,
    resource: &str,
) -> Result<Option<Value>, SbiResponse> {
    match client.context_get(supi, resource).await {
        Ok(resp) if resp.is_success() => match resp
            .http
            .content
            .as_deref()
            .and_then(|b| serde_json::from_str::<Value>(b).ok())
        {
            Some(v) => Ok(Some(v)),
            None => {
                log::error!(
                    "[{ue}] UDR {resource} GET returned unparseable body",
                    ue = log_ue(supi)
                );
                Err(crate::upstream::failed("UDR", Some(resp.status)))
            }
        },
        Ok(resp) if resp.status == 404 => Ok(None),
        Ok(resp) => {
            log::error!(
                "[{ue}] UDR {resource} GET returned {}",
                resp.status,
                ue = log_ue(supi)
            );
            Err(crate::upstream::failed("UDR", Some(resp.status)))
        }
        Err(e) => {
            log::warn!("[{ue}] UDR {resource} GET failed: {e}", ue = log_ue(supi));
            Err(crate::upstream::failed("UDR", None))
        }
    }
}

/// A `404 CONTEXT_NOT_FOUND` for an addressed-but-unregistered UECM resource.
fn context_not_found(resource: &str) -> SbiResponse {
    ProblemDetails {
        status: 404,
        cause: "CONTEXT_NOT_FOUND".to_string(),
        detail: format!("No {resource} registration stored for this UE"),
    }
    .into_response()
}

/// Process a GET of an AMF access registration (TS 29.503 §5.3.2.5
/// `Get3GppRegistration` / `GetNon3GppRegistration`): read-through to the UDR
/// `context-data` resource for `access`.
pub async fn process_amf_registration_get(
    supi: &str,
    client: &UdrClient,
    access: UecmAccess,
) -> SbiResponse {
    match read_context_resource(supi, client, access.amf_resource()).await {
        Ok(Some(doc)) => SbiResponse::with_status(200)
            .with_json_body(&doc)
            .unwrap_or_else(|_| nextgcore_sbi::server::send_internal_error("serialize failed")),
        Ok(None) => context_not_found(access.amf_resource()),
        Err(resp) => resp,
    }
}

/// Process a PATCH to an AMF access registration (udmd-05; TS 29.503
/// §5.3.2.4.2 `UpdateAmfRegistration` / `UpdateNon3GppRegistration`).
///
/// Validates that the GUAMI in the PATCH body matches the stored registration
/// (ownership check, TS 29.503 §5.3.2.4); applies the update to UDR on match. Without a
/// GUAMI it is refused: the sender may not be the serving AMF any more (#2774).
/// A `purgeFlag` of `true` is a **deregistration**, not a field update: TS 29.503
/// §5.3.2.4.2 defines it as the AMF telling the UDM the UE's context is gone, so
/// leaving the registration in place after acknowledging it (as this handler did
/// before #84) makes the UDM keep answering with a serving AMF that has already
/// released the UE.
pub async fn process_amf_registration_update(
    supi: &str,
    body: &Value,
    request: &SbiRequest,
    client: &UdrClient,
    access: UecmAccess,
) -> SbiResponse {
    if let Err(problem) = validate_amf_modification(body) {
        log::warn!(
            "[{ue}] {} modification rejected: {}",
            access.amf_resource(),
            problem.detail,
            ue = log_ue(supi)
        );
        return problem.into_response();
    }
    let _one_at_a_time = amf_registration_lock(supi).await;
    let purge = body.get("purgeFlag").and_then(|v| v.as_bool()) == Some(true);
    // Read the stored registration. After the HSS ended it (#2779) the AMF, which releases
    // the UE then, can only purge it.
    let stored = match read_context_resource(supi, client, access.amf_resource()).await {
        Ok(Some(v)) if purge || !is_purged(&v) => v,
        Ok(_) => {
            return ProblemDetails {
                status: 404,
                cause: "CONTEXT_NOT_FOUND".to_string(),
                detail: "No AMF registration found for this SUPI".to_string(),
            }
            .into_response();
        }
        Err(resp) => return resp,
    };

    // Another AMF has registered since (TS 29.503 §5.3.2.4.2 step 2b).
    if !guami_matches(&stored["guami"], &body["guami"], purge) {
        log::warn!("[{ue}] PATCH rejected: GUAMI mismatch", ue = log_ue(supi));
        return ProblemDetails {
            status: 403,
            cause: "INVALID_GUAMI".to_string(),
            detail: "GUAMI in PATCH body does not match stored registration".to_string(),
        }
        .into_response();
    }

    let refused = consumer_gate::not_its_registration(request, &stored, NfType::Amf, "AMF update");
    if let Some(refused) = refused.await {
        return refused;
    }

    // purgeFlag == true is a deregistration (TS 29.503 §5.3.2.4.2), so the
    // resource is removed rather than patched.
    if purge && is_purged(&stored) {
        return SbiResponse::with_status(204);
    }
    if purge {
        log::info!(
            "[{ue}] UECM PATCH carries purgeFlag -> deregistering {}",
            access.amf_resource(),
            ue = log_ue(supi)
        );
        return deregister_amf(supi, client, access, After::Removed).await;
    }

    // Apply the PATCH to UDR, without the GUAMI, which says who asks.
    let mut patch = body.clone();
    if let Some(patch) = patch.as_object_mut() {
        patch.remove("guami");
    }
    if let Some(err_resp) = udr_write_outcome(
        supi,
        "AMF context PATCH",
        client
            .context_patch(supi, access.amf_resource(), &patch)
            .await,
    ) {
        return err_resp;
    }

    SbiResponse::with_status(204)
}

/// Process a `POST .../registrations/amf-3gpp-access/dereg-amf` (TS 29.503 §5.3.2.9.2): the
/// HSS says that the UE is not served by 5GS any more. The registration gets its `purgeFlag`,
/// and the AMF is told the reason of the HSS, `AmfDeregInfo.deregReason`.
pub async fn process_dereg_amf(supi: &str, body: &Value, client: &UdrClient) -> SbiResponse {
    let reason = match require_str(body, "deregReason", "AmfDeregInfo.deregReason") {
        Ok(reason) => reason,
        Err(problem) => {
            log::warn!(
                "[{ue}] dereg-amf rejected: {}",
                problem.detail,
                ue = log_ue(supi)
            );
            return problem.into_response();
        }
    };
    log::info!(
        "[{ue}] UECM dereg-amf (deregReason={reason})",
        ue = log_ue(supi)
    );
    let access = UecmAccess::ThreeGpp;
    let _one_at_a_time = amf_registration_lock(supi).await;
    let stored = match read_context_resource(supi, client, access.amf_resource()).await {
        Ok(Some(stored)) => stored,
        Ok(None) => return context_not_found(access.amf_resource()),
        Err(unavailable) => return unavailable,
    };
    if is_purged(&stored) {
        return SbiResponse::with_status(204);
    }
    let answer = deregister_amf(supi, client, access, After::Purged).await;
    let callback = nf_of(&stored, "deregCallbackUri").filter(|uri| !uri.is_empty());
    if let (204, Some(amf), Some(callback)) =
        (answer.status, nf_of(&stored, "amfInstanceId"), callback)
    {
        let body = json!({ "deregReason": reason, "accessType": access.access_type() });
        client.tell_old_amf(supi, access, body, &amf, &callback);
    }
    answer
}

/// The NF instance that `member` of the registration `doc` names.
fn nf_of(doc: &Value, member: &str) -> Option<String> {
    doc.get(member)?.as_str().map(String::from)
}

/// The NF of the registration `prior` that the one in `body` takes the place of.
fn replaced_nf(prior: Option<&Value>, body: &Value, member: &str) -> Option<String> {
    nf_of(prior?, member).filter(|prior| Some(prior) != nf_of(body, member).as_ref())
}

/// #2770: the NF whose registration `resource` is about to be removed, for the
/// subscriptions that end with it. `None`: there are none, or the UDR does not say.
async fn leaving_nf(
    supi: &str,
    client: &UdrClient,
    resource: &str,
    member: &str,
) -> Option<String> {
    if !crate::sdm_udr::any_implicit(supi) {
        return None;
    }
    let doc = read_context_resource(supi, client, resource).await.ok()??;
    nf_of(&doc, member)
}

/// #2770: the NF that `member` of `body` names is registered for `supi` now.
async fn note_registered(supi: &str, body: &Value, member: &str) {
    if let Some(nf) = nf_of(body, member) {
        crate::sdm_udr::registered(supi, &nf).await;
    }
}

/// The UDR `context-data` resource for one PDU session's SMF registration.
fn smf_registration_resource(pdu_session_id: &str) -> String {
    format!("smf-registrations/{pdu_session_id}")
}

/// One operation at a time on the SMF and SMSF registrations of a UE, so that a
/// deregistration cannot delete a registration that arrives between its look at the
/// registered NF and its delete. Within this UDM, as [`amf_registration_lock`].
async fn nf_registration_lock(supi: &str) -> tokio::sync::MutexGuard<'static, ()> {
    static LOCKS: UeLocks = UeLocks::new();
    LOCKS.lock(supi).await
}

/// The registration at `resource` that `request` is about to delete; `None`: there is none.
/// `Err`: the UDR could not answer, or it is another NF's.
async fn registration_to_delete(
    supi: &str,
    request: &SbiRequest,
    client: &UdrClient,
    resource: &str,
    (nf_type, what): (NfType, &str),
) -> Result<Option<Value>, Box<SbiResponse>> {
    let Some(stored) = read_context_resource(supi, client, resource).await? else {
        return Ok(None);
    };
    match consumer_gate::not_its_registration(request, &stored, nf_type, what).await {
        Some(refused) => Err(Box::new(refused)),
        None => Ok(Some(stored)),
    }
}

/// Tell the SMF of the registration `prior` that the one in `new` has the PDU session now
/// (#2777, TS 29.503 §5.3.2.2.4 step 2b), unless it is the same SMF or one of its set.
async fn tell_old_smf(
    supi: &str,
    pdu_session_id: &str,
    prior: &Value,
    new: &Value,
    client: &UdrClient,
) {
    let of = |doc: &Value| nf_of(doc, "smfInstanceId");
    let (Some(old), Some(new_smf)) = (of(prior), of(new)) else {
        return;
    };
    let Some(callback) = nf_of(prior, "deregCallbackUri") else {
        return;
    };
    if nextgcore_sbi::owner_binding::same_nf_instance_id(&old, &new_smf) {
        return;
    }
    if consumer_gate::in_one_smf_set(prior, new).await {
        return;
    }
    // §5.3.2.3.2 step 1.
    let reason = if new["registrationReason"] == "SMF_CONTEXT_TRANSFERRED" {
        "SMF_CONTEXT_TRANSFERRED"
    } else if new["epdgInd"] == true {
        "DUPLICATE_PDU_SESSION_EPDG"
    } else {
        "DUPLICATE_PDU_SESSION"
    };
    let mut body = json!({ "deregReason": reason, "newSmfInstanceId": new_smf });
    if let Ok(psi) = pdu_session_id.parse::<u8>() {
        body["pduSessionId"] = json!(psi);
    }
    client.tell_old_smf(supi, pdu_session_id, body, &old, &callback);
}

/// The `deregCallbackUri` of the registration for the PDU session, as the UDR has it.
pub(crate) async fn session_callback(
    supi: &str,
    pdu_session_id: &str,
) -> Result<Option<String>, SbiResponse> {
    let resource = smf_registration_resource(pdu_session_id);
    let stored = read_context_resource(supi, &UdrClient::Live, &resource).await?;
    Ok(stored.and_then(|doc| nf_of(&doc, "deregCallbackUri")))
}

/// Process an SMF registration PUT (udmd-03/01/06).
pub async fn process_smf_registration(
    supi: &str,
    pdu_session_id: &str,
    body: &Value,
    client: &UdrClient,
) -> SbiResponse {
    // udmd-03: reject payloads missing any mandatory IE.
    if let Err(problem) = validate_smf_registration(pdu_session_id, body) {
        log::warn!(
            "[{ue}] SMF registration rejected: {}",
            problem.detail,
            ue = log_ue(supi)
        );
        return problem.into_response();
    }

    let reason = match restored::Reason::of(body) {
        Ok(reason) => reason,
        Err(problem) => return problem.into_response(),
    };

    let resource = smf_registration_resource(pdu_session_id);
    let one_at_a_time = nf_registration_lock(supi).await;

    // udmd-06: check whether a prior registration exists.
    let prior = read_context_resource(supi, client, &resource).await;
    let prior = match (reason, prior) {
        (restored::Reason::Synchronized(_), Err(unavailable)) => return unavailable,
        (_, prior) => prior,
    };
    let known = prior.as_ref().ok().and_then(Option::as_ref);
    if reason.is_outdated(supi, &resource, known, body, "smfInstanceId") {
        log::debug!("[{supi}] {resource} not restored: another SMF registered later");
        return restored::refused_nf();
    }
    let is_update = matches!(prior, Ok(Some(_)));
    let prior = prior.ok().flatten();
    let replaced = replaced_nf(prior.as_ref(), body, "smfInstanceId");

    // udmd-01: persist the per-PDU-session registration to UDR.
    let stored = restored::to_store(body);
    if let Some(resp) = udr_write_outcome(
        supi,
        "SMF context PUT",
        client.context_put(supi, &resource, &stored).await,
    ) {
        return resp;
    }
    reason.note(supi, &resource, &stored, "smfInstanceId");
    drop(one_at_a_time);
    if let Some(prior) = &prior {
        tell_old_smf(supi, pdu_session_id, prior, body, client).await;
    }
    // #2770: another SMF took over the PDU session; it may have been the old one's last.
    note_registered(supi, body, "smfInstanceId").await;
    if replaced.is_some() {
        crate::sdm_udr::end_unregistered(supi, replaced.as_deref(), client).await;
    }

    // #83: the UE's SMF context data set just changed, so SDM subscribers
    // monitoring it get a ModificationNotification and EE subscribers get a
    // MonitoringReport. Queued here, after the UDR write it reports; the
    // operation does not wait for the consumers (#2776). What is only restored is no change.
    if reason == restored::Reason::New || replaced.is_some() {
        crate::notify::notify_ue_context_change(supi, crate::notify::UeContextEvent::SmfRegistered)
            .await;
    }

    // udmd-06: 201 on create, 200 on update.
    let status = if is_update { 200 } else { 201 };
    let mut resp = SbiResponse::with_status(status)
        .with_json_body(&stored)
        .unwrap_or_else(|_| SbiResponse::with_status(status));
    if status == 201 {
        resp = resp.with_header(
            "Location",
            format!("/nudm-uecm/v1/{supi}/registrations/smf-registrations/{pdu_session_id}"),
        );
    }
    resp
}

/// Process an AMF deregistration for `access` (udmd-01): purge the UDR
/// context-data resource for that access, then return 204.
///
/// #2109: only once the UDR took the DELETE (`udr_write_outcome`). A DELETE
/// it did not take is answered with the mapped error, and nothing local
/// changes: no cache slot cleared, no notification.
///
/// The local UE context is only dropped once **neither** access holds a
/// registration: a UE deregistering from non-3GPP access while still registered
/// over 3GPP must keep its cached 3GPP serving AMF, or the next 3GPP
/// re-registration cannot find an old AMF to notify.
pub async fn process_amf_deregistration(
    supi: &str,
    client: &UdrClient,
    access: UecmAccess,
) -> SbiResponse {
    let _one_at_a_time = amf_registration_lock(supi).await;
    deregister_amf(supi, client, access, After::Removed).await
}

/// What is left of an AMF registration at the UDR when it ends.
#[derive(Clone, Copy, PartialEq)]
enum After {
    /// Nothing: the AMF ended it.
    Removed,
    /// The registration with its `purgeFlag` (TS 29.503 §5.3.2.9.2).
    Purged,
}

/// [`process_amf_deregistration`], under [`amf_registration_lock`].
async fn deregister_amf(
    supi: &str,
    client: &UdrClient,
    access: UecmAccess,
    after: After,
) -> SbiResponse {
    let left = leaving_nf(supi, client, access.amf_resource(), "amfInstanceId").await;
    let left = left.or_else(|| {
        nf_of(
            &cached_prior_amf_registration(supi, access)?,
            "amfInstanceId",
        )
    });
    let (op, written) = match after {
        After::Removed => (
            "AMF context DELETE",
            client.context_delete(supi, access.amf_resource()).await,
        ),
        After::Purged => {
            let flag = json!({ "purgeFlag": true });
            let written = client.context_patch(supi, access.amf_resource(), &flag);
            ("AMF context PATCH", written.await)
        }
    };
    if let Some(resp) = udr_write_outcome(supi, op, written) {
        return resp;
    }

    // Local cache cleanup: clear this access's slot, and drop the UE entirely
    // only when the other access is not registered either.
    cache_amf_registration(supi, None, access);
    let ctx = udm_self();
    if let Ok(context) = ctx.read() {
        if let Some(ue) = context.ue_find_by_supi(supi) {
            // #2769: what only this UDM knows stays: the UE may come back with
            // its security context, or be registered over the other access with
            // that registration in the UDR only.
            if !ue.is_amf_registered() {
                context.ue_release(ue.id);
            }
        }
    }
    // #2770: and so do the subscriptions the AMF had for this registration.
    crate::sdm_udr::end_unregistered(supi, left.as_deref(), client).await;

    // #83: the UE's AMF context data set just changed, so SDM subscribers
    // monitoring it get a ModificationNotification and EE subscribers get a
    // MonitoringReport. Queued here, after the UDR write it reports; the
    // operation does not wait for the consumers (#2776).
    crate::notify::notify_ue_context_change(supi, crate::notify::UeContextEvent::AmfDeregistered)
        .await;

    SbiResponse::with_status(204)
}

/// Process an SMF deregistration DELETE (udmd-01): purge the per-PDU-session UDR
/// context-data, then return 204; a DELETE the UDR did not take is answered
/// with the mapped error and notifies nobody (#2109, `udr_write_outcome`). The
/// registration of another SMF stays.
pub async fn process_smf_deregistration(
    supi: &str,
    pdu_session_id: &str,
    request: &SbiRequest,
    client: &UdrClient,
) -> SbiResponse {
    let relative = smf_registration_resource(pdu_session_id);
    let one_at_a_time = nf_registration_lock(supi).await;
    let smf = (NfType::Smf, "SMF deregistration");
    let left = match registration_to_delete(supi, request, client, &relative, smf).await {
        Ok(stored) => stored.and_then(|doc| nf_of(&doc, "smfInstanceId")),
        Err(resp) => return *resp,
    };
    if let Some(resp) = udr_write_outcome(
        supi,
        "SMF context DELETE",
        client.context_delete(supi, &relative).await,
    ) {
        return resp;
    }
    drop(one_at_a_time);
    // #2770 (TS 29.503 §5.3.2.4.4): with the last PDU session of an SMF, its
    // subscriptions end.
    crate::sdm_udr::end_unregistered(supi, left.as_deref(), client).await;

    // #83: the SMF context data set changed; see the AMF sites above.
    crate::notify::notify_ue_context_change(supi, crate::notify::UeContextEvent::SmfDeregistered)
        .await;

    SbiResponse::with_status(204)
}

/// Process a GET of one PDU session's SMF registration (TS 29.503 §5.3.2.5).
pub async fn process_smf_registration_get(
    supi: &str,
    pdu_session_id: &str,
    client: &UdrClient,
) -> SbiResponse {
    let resource = smf_registration_resource(pdu_session_id);
    match read_context_resource(supi, client, &resource).await {
        Ok(Some(doc)) => SbiResponse::with_status(200)
            .with_json_body(&doc)
            .unwrap_or_else(|_| nextgcore_sbi::server::send_internal_error("serialize failed")),
        Ok(None) => context_not_found(&resource),
        Err(resp) => resp,
    }
}

/// The SMF registrations of `supi`, one for each PDU session.
async fn smf_registrations(supi: &str, client: &UdrClient) -> Result<Vec<Value>, SbiResponse> {
    match read_context_resource(supi, client, "smf-registrations").await? {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items),
        // Accept an already-wrapped object too, so a UDR that grows the object form later
        // does not double-wrap.
        Some(Value::Object(mut doc)) => match doc.remove("smfRegistrationList") {
            Some(Value::Array(items)) => Ok(items),
            // A single SmfRegistration document: treat as a one-element list.
            _ => Ok(vec![Value::Object(doc)]),
        },
        Some(_) => {
            log::error!(
                "[{ue}] UDR smf-registrations returned neither array nor object",
                ue = log_ue(supi)
            );
            Err(crate::upstream::failed("UDR", Some(200)))
        }
    }
}

/// Process a GET of the SMF-registration **collection** (TS 29.503 §5.3.2.5
/// `GetSmfRegistration`), returning an `SmfRegistrationInfo`.
///
/// The UDR collection resource answers with a bare JSON array (TS 29.505), while
/// the UECM operation is defined to return the `SmfRegistrationInfo` object with
/// its `smfRegistrationList` member — so the wrap happens here rather than
/// forwarding the UDR shape and hoping the consumer is lenient. An empty list is
/// a 404: `smfRegistrationList` has `minItems: 1`, so "registered for nothing"
/// is not a representable answer.
pub async fn process_smf_registrations_get(supi: &str, client: &UdrClient) -> SbiResponse {
    let list = match smf_registrations(supi, client).await {
        Ok(list) => list,
        Err(resp) => return resp,
    };
    if list.is_empty() {
        return context_not_found("smf-registrations");
    }
    SbiResponse::with_status(200)
        .with_json_body(&json!({ "smfRegistrationList": list }))
        .unwrap_or_else(|_| nextgcore_sbi::server::send_internal_error("serialize failed"))
}

/// The members of `doc` that `names` has, but for those that are missing or `null`.
pub(crate) fn members(doc: &Value, names: &[&str]) -> Value {
    let there = names.iter().filter(|name| !doc[**name].is_null());
    there
        .map(|name| (name.to_string(), doc[*name].clone()))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// The `UeContextInSmfData` of `supi` (#2785, TS 29.503 §5.2.2.2.8, §6.1.6.2.16), from its SMF
/// registrations; empty without one. A `PduSession` and a `PgwInfo` must name the DNN, so a
/// registration without it is not in those. The callback URIs of an SMF stay in the UDM.
pub(crate) async fn ue_context_in_smf_data(
    supi: &str,
    client: &UdrClient,
) -> Result<Value, SbiResponse> {
    let mut data = json!({});
    let mut pgws = Vec::new();
    for registration in smf_registrations(supi, client).await? {
        let has = |names: &[&str]| names.iter().all(|name| !registration[*name].is_null());
        if has(&["pduSessionId", "dnn", "smfInstanceId", "plmnId"]) {
            let id = registration["pduSessionId"].to_string();
            let names = ["dnn", "smfInstanceId", "plmnId", "singleNssai"];
            data["pduSessions"][id] = members(&registration, &names);
        }
        if registration["emergencyServices"] == true {
            // An `EmergencyInfo` has the FQDN or the address of the PGW, not both.
            let names = ["smfInstanceId", "epdgInd", "plmnId"];
            let mut info = members(&registration, &names);
            if has(&["pgwFqdn"]) {
                info["pgwFqdn"] = registration["pgwFqdn"].clone();
            } else if has(&["pgwIpAddr"]) {
                info["pgwIpAddress"] = registration["pgwIpAddr"].clone();
            } else {
                continue;
            }
            if has(&["registrationTime"]) {
                info["emergencyRegistrationTime"] = registration["registrationTime"].clone();
            }
            data["emergencyInfo"] = info;
        } else if has(&["dnn", "pgwFqdn"]) {
            pgws.push(members(
                &registration,
                &[
                    "dnn",
                    "pgwFqdn",
                    "pgwIpAddr",
                    "plmnId",
                    "epdgInd",
                    "pcfId",
                    "registrationTime",
                    "wildcardInd",
                ],
            ));
        }
    }
    if !pgws.is_empty() {
        data["pgwInfo"] = pgws.into();
    }
    Ok(data)
}

/// Process a GET of the UE's location information (TS 29.503 §5.3.2.5
/// `GetLocationInfo`), returning a `LocationInfo`.
///
/// Composed from the stored AMF registrations rather than read from a UDR
/// resource of its own, because that is what the IE holds: `LocationInfo` is a
/// list of `RegistrationLocationInfo`, each naming the serving AMF and the
/// access types it serves. One AMF serving both accesses therefore yields ONE
/// entry with two `accessTypeList` members — not two entries — which is also
/// what keeps the list inside its `maxItems: 2` bound.
pub async fn process_location_info_get(supi: &str, client: &UdrClient) -> SbiResponse {
    let three_gpp = read_amf_registration(supi, client, UecmAccess::ThreeGpp).await;
    let non_3gpp = read_amf_registration(supi, client, UecmAccess::Non3Gpp).await;
    // A UDR fault on either read is reported as such: answering with a partial
    // location would claim the UE is registered over one access only.
    let three_gpp = match three_gpp {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let non_3gpp = match non_3gpp {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let mut entries: Vec<Value> = Vec::new();
    for (reg, access) in [
        (three_gpp, UecmAccess::ThreeGpp),
        (non_3gpp, UecmAccess::Non3Gpp),
    ] {
        let Some(reg) = reg else { continue };
        let Some(amf_instance_id) = reg.get("amfInstanceId").and_then(|v| v.as_str()) else {
            log::warn!(
                "[{ue}] stored {} registration has no amfInstanceId — omitted from LocationInfo",
                access.amf_resource(),
                ue = log_ue(supi)
            );
            continue;
        };
        // Same AMF on both accesses -> one entry carrying both access types.
        if let Some(existing) = entries
            .iter_mut()
            .find(|e| e.get("amfInstanceId").and_then(|v| v.as_str()) == Some(amf_instance_id))
        {
            if let Some(list) = existing
                .get_mut("accessTypeList")
                .and_then(|v| v.as_array_mut())
            {
                list.push(json!(access.access_type()));
            }
            continue;
        }
        let mut entry = json!({
            "amfInstanceId": amf_instance_id,
            "accessTypeList": [access.access_type()],
        });
        if let (Some(obj), Some(guami)) = (entry.as_object_mut(), reg.get("guami")) {
            obj.insert("guami".to_string(), guami.clone());
            if let Some(plmn) = guami.get("plmnId") {
                obj.insert("plmnId".to_string(), plmn.clone());
            }
        }
        entries.push(entry);
    }

    if entries.is_empty() {
        return context_not_found("location");
    }
    let mut info = json!({ "registrationLocationInfoList": entries, "supi": supi });
    if let (Some(obj), Some(gpsi)) = (info.as_object_mut(), cached_gpsi(supi)) {
        obj.insert("gpsi".to_string(), json!(gpsi));
    }
    SbiResponse::with_status(200)
        .with_json_body(&info)
        .unwrap_or_else(|_| nextgcore_sbi::server::send_internal_error("serialize failed"))
}

/// The UE's GPSI, if the UDM happens to hold one.
///
/// Always `None` today: the UDM never learns a GPSI, which is its own tracked
/// defect (#205 on the AMF side, #85 for the UDM's identifier translation). The
/// hook exists so `LocationInfo.gpsi` is populated the moment a GPSI is
/// available rather than fabricating one from the SUPI, which would be a
/// different subscriber identity.
fn cached_gpsi(_supi: &str) -> Option<String> {
    None
}

/// Process an SMSF registration PUT for `access` (TS 29.503 §5.3.2.x
/// `3GppSmsfRegistration` / `Non3GppSmsfRegistration`).
pub async fn process_smsf_registration(
    supi: &str,
    body: &Value,
    client: &UdrClient,
    access: UecmAccess,
) -> SbiResponse {
    if let Err(problem) = validate_smsf_registration(body) {
        log::warn!(
            "[{ue}] SMSF registration rejected: {}",
            problem.detail,
            ue = log_ue(supi)
        );
        return problem.into_response();
    }
    let reason = match restored::Reason::of(body) {
        Ok(reason) => reason,
        Err(problem) => return problem.into_response(),
    };
    let resource = access.smsf_resource();
    let one_at_a_time = nf_registration_lock(supi).await;
    let prior = read_context_resource(supi, client, resource).await;
    let prior = match (reason, prior) {
        (restored::Reason::Synchronized(_), Err(unavailable)) => return unavailable,
        (_, prior) => prior,
    };
    let known = prior.as_ref().ok().and_then(Option::as_ref);
    if reason.is_outdated(supi, resource, known, body, "smsfInstanceId") {
        log::debug!("[{supi}] {resource} not restored: another SMSF registered later");
        return restored::refused_nf();
    }
    let is_update = matches!(prior, Ok(Some(_)));
    let prior = prior.ok().flatten();
    let replaced = replaced_nf(prior.as_ref(), body, "smsfInstanceId");
    let stored = restored::to_store(body);
    if let Some(resp) = udr_write_outcome(
        supi,
        "SMSF context PUT",
        client.context_put(supi, resource, &stored).await,
    ) {
        return resp;
    }
    reason.note(supi, resource, &stored, "smsfInstanceId");
    drop(one_at_a_time);
    note_registered(supi, body, "smsfInstanceId").await;
    if replaced.is_some() {
        crate::sdm_udr::end_unregistered(supi, replaced.as_deref(), client).await;
    }
    if reason == restored::Reason::New || replaced.is_some() {
        let event = crate::notify::UeContextEvent::SmsfRegistered(access);
        crate::notify::notify_ue_context_change(supi, event).await;
    }
    let status = if is_update { 200 } else { 201 };
    let mut resp = SbiResponse::with_status(status)
        .with_json_body(&stored)
        .unwrap_or_else(|_| SbiResponse::with_status(status));
    if status == 201 {
        resp = resp.with_header(
            "Location",
            format!("/nudm-uecm/v1/{supi}/registrations/{resource}"),
        );
    }
    resp
}

/// Process an SMSF registration GET for `access` (TS 29.503
/// `Get3GppSmsfRegistration` / `GetNon3GppSmsfRegistration`).
pub async fn process_smsf_registration_get(
    supi: &str,
    client: &UdrClient,
    access: UecmAccess,
) -> SbiResponse {
    match read_context_resource(supi, client, access.smsf_resource()).await {
        Ok(Some(doc)) => SbiResponse::with_status(200)
            .with_json_body(&doc)
            .unwrap_or_else(|_| nextgcore_sbi::server::send_internal_error("serialize failed")),
        Ok(None) => context_not_found(access.smsf_resource()),
        Err(resp) => resp,
    }
}

/// Process an SMSF deregistration DELETE for `access`
/// (`3GppSmsfDeregistration` / `Non3GppSmsfDeregistration`).
pub async fn process_smsf_deregistration(
    supi: &str,
    request: &SbiRequest,
    client: &UdrClient,
    access: UecmAccess,
) -> SbiResponse {
    let resource = access.smsf_resource();
    let one_at_a_time = nf_registration_lock(supi).await;
    let smsf = (NfType::Smsf, "SMSF deregistration");
    let left = match registration_to_delete(supi, request, client, resource, smsf).await {
        Ok(stored) => stored.and_then(|doc| nf_of(&doc, "smsfInstanceId")),
        Err(resp) => return *resp,
    };
    // #2109: as the AMF and SMF deregistrations.
    if let Some(resp) = udr_write_outcome(
        supi,
        "SMSF context DELETE",
        client.context_delete(supi, resource).await,
    ) {
        return resp;
    }
    drop(one_at_a_time);
    crate::sdm_udr::end_unregistered(supi, left.as_deref(), client).await;
    SbiResponse::with_status(204)
}

/// The UDR `context-data` resource holding the IP-SM-GW registration.
const IP_SM_GW_RESOURCE: &str = "ip-sm-gw";

/// Process an IP-SM-GW registration PUT (TS 29.503 `IpSmGwRegistration`).
pub async fn process_ip_sm_gw_registration(
    supi: &str,
    body: &Value,
    client: &UdrClient,
) -> SbiResponse {
    if let Err(problem) = validate_ip_sm_gw_registration(body) {
        log::warn!(
            "[{ue}] IP-SM-GW registration rejected: {}",
            problem.detail,
            ue = log_ue(supi)
        );
        return problem.into_response();
    }
    let is_update = matches!(
        client.context_get(supi, IP_SM_GW_RESOURCE).await,
        Ok(resp) if resp.is_success()
    );
    if let Some(resp) = udr_write_outcome(
        supi,
        "IP-SM-GW context PUT",
        client.context_put(supi, IP_SM_GW_RESOURCE, body).await,
    ) {
        return resp;
    }
    let status = if is_update { 200 } else { 201 };
    let mut resp = SbiResponse::with_status(status)
        .with_json_body(body)
        .unwrap_or_else(|_| SbiResponse::with_status(status));
    if status == 201 {
        resp = resp.with_header(
            "Location",
            format!("/nudm-uecm/v1/{supi}/registrations/{IP_SM_GW_RESOURCE}"),
        );
    }
    resp
}

/// Process an IP-SM-GW registration GET (`GetIpSmGwRegistration`).
pub async fn process_ip_sm_gw_registration_get(supi: &str, client: &UdrClient) -> SbiResponse {
    match read_context_resource(supi, client, IP_SM_GW_RESOURCE).await {
        Ok(Some(doc)) => SbiResponse::with_status(200)
            .with_json_body(&doc)
            .unwrap_or_else(|_| nextgcore_sbi::server::send_internal_error("serialize failed")),
        Ok(None) => context_not_found(IP_SM_GW_RESOURCE),
        Err(resp) => resp,
    }
}

/// Process an IP-SM-GW deregistration DELETE (`IpSmGwDeregistration`).
pub async fn process_ip_sm_gw_deregistration(supi: &str, client: &UdrClient) -> SbiResponse {
    // #2109: as the AMF and SMF deregistrations.
    if let Some(resp) = udr_write_outcome(
        supi,
        "IP-SM-GW context DELETE",
        client.context_delete(supi, IP_SM_GW_RESOURCE).await,
    ) {
        return resp;
    }
    SbiResponse::with_status(204)
}

// ---------------------------------------------------------------------------
// Test double (mock UDR)
// ---------------------------------------------------------------------------

/// A recorded outgoing UDR / old-AMF operation (test-only).
///
/// `resource` is the `context-data` resource the call addressed
/// (`amf-3gpp-access`, `amf-non-3gpp-access`, `smf-registrations/5`, ...), so a
/// test can pin *which* resource a handler touched — the assertion the #84
/// overwrite defect needed and did not have.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq)]
pub enum UdrCall {
    CtxGet {
        supi: String,
        resource: String,
    },
    CtxPut {
        supi: String,
        resource: String,
        body: Value,
    },
    CtxPatch {
        supi: String,
        resource: String,
        body: Value,
    },
    CtxDelete {
        supi: String,
        resource: String,
    },
    DeregNotify {
        callback_uri: String,
        body: Value,
    },
}

/// Stateful mock UDR: `context_get` returns the last value stored by
/// `context_put` for the SAME resource (or a seeded prior), so re-registration
/// scenarios behave like a real repository and a write to one resource is
/// invisible to a read of another.
#[cfg(test)]
pub struct MockUdr {
    stored: std::sync::Mutex<std::collections::HashMap<String, Value>>,
    put_status: u16,
    patch_status: u16,
    /// #2109: the status every `context_delete` answers; a non-2xx removes nothing.
    delete_status: u16,
    dereg_status: u16,
    /// When set, every `context_get` answers with this status instead of
    /// consulting `stored` — the UDR-fault case a read handler must not confuse
    /// with "no such registration".
    get_status: Option<u16>,
    /// How long every `context_get` takes.
    get_delay: std::time::Duration,
    calls: std::sync::Mutex<Vec<UdrCall>>,
}

#[cfg(test)]
impl MockUdr {
    pub(crate) fn new() -> Self {
        Self {
            stored: std::sync::Mutex::new(std::collections::HashMap::new()),
            put_status: 201,
            patch_status: 204,
            delete_status: 204,
            dereg_status: 204,
            get_status: None,
            get_delay: std::time::Duration::ZERO,
            calls: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// #2100: answer every `context_put` with `status`; a non-2xx stores nothing,
    /// as a UDR that refused the write.
    fn with_put_status(mut self, status: u16) -> Self {
        self.put_status = status;
        self
    }

    /// #2109: answer every `context_delete` with `status`; a non-2xx removes
    /// nothing, as a UDR that refused the DELETE.
    fn with_delete_status(mut self, status: u16) -> Self {
        self.delete_status = status;
        self
    }

    fn with_patch_status(mut self, status: u16) -> Self {
        self.patch_status = status;
        self
    }

    /// Every `context_get` is answered `status`; 0: not at all.
    fn with_get_status(mut self, status: u16) -> Self {
        self.get_status = Some(status);
        self
    }

    /// Seed a stored `amf-3gpp-access` registration.
    fn with_prior(prior: Value) -> Self {
        Self::new().with_stored(UecmAccess::ThreeGpp.amf_resource(), prior)
    }

    /// Seed an arbitrary stored `context-data` resource.
    fn with_stored(self, resource: &str, doc: Value) -> Self {
        self.stored
            .lock()
            .unwrap()
            .insert(resource.to_string(), doc);
        self
    }

    /// Override the status the mocked old-AMF dereg-notify callback returns
    /// (default 204). Used by the H3 step-3 "logs-and-continues" test to prove
    /// a FAILING notification does not wedge udmd's re-registration
    /// (TS 29.503 §5.3.2.2.2 best-effort semantics).
    fn with_dereg_status(mut self, status: u16) -> Self {
        self.dereg_status = status;
        self
    }

    /// The document currently stored under `resource`, if any.
    fn stored_doc(&self, resource: &str) -> Option<Value> {
        self.stored.lock().unwrap().get(resource).cloned()
    }

    fn context_get(&self, supi: &str, resource: &str) -> SbiResponse {
        self.calls.lock().unwrap().push(UdrCall::CtxGet {
            supi: supi.to_string(),
            resource: resource.to_string(),
        });
        if let Some(status) = self.get_status {
            return SbiResponse::with_status(status);
        }
        match self.stored_doc(resource) {
            Some(v) => SbiResponse::with_status(200)
                .with_json_body(&v)
                .unwrap_or_else(|_| SbiResponse::with_status(200)),
            None => SbiResponse::with_status(404),
        }
    }

    fn context_put(&self, supi: &str, resource: &str, body: &Value) -> SbiResponse {
        self.calls.lock().unwrap().push(UdrCall::CtxPut {
            supi: supi.to_string(),
            resource: resource.to_string(),
            body: body.clone(),
        });
        if (200..300).contains(&self.put_status) {
            self.stored
                .lock()
                .unwrap()
                .insert(resource.to_string(), body.clone());
        }
        SbiResponse::with_status(self.put_status)
    }

    fn context_patch(&self, supi: &str, resource: &str, body: &Value) -> SbiResponse {
        self.calls.lock().unwrap().push(UdrCall::CtxPatch {
            supi: supi.to_string(),
            resource: resource.to_string(),
            body: body.clone(),
        });
        let mut stored = self.stored.lock().unwrap();
        if let (204, Some(doc)) = (self.patch_status, stored.get_mut(resource)) {
            for (member, value) in body.as_object().unwrap() {
                doc[member] = value.clone();
            }
        }
        SbiResponse::with_status(self.patch_status)
    }

    fn context_delete(&self, supi: &str, resource: &str) -> SbiResponse {
        self.calls.lock().unwrap().push(UdrCall::CtxDelete {
            supi: supi.to_string(),
            resource: resource.to_string(),
        });
        if (200..300).contains(&self.delete_status) {
            self.stored.lock().unwrap().remove(resource);
        }
        SbiResponse::with_status(self.delete_status)
    }

    fn send_dereg_notification(&self, callback_uri: &str, body: &Value) -> SbiResponse {
        self.calls.lock().unwrap().push(UdrCall::DeregNotify {
            callback_uri: callback_uri.to_string(),
            body: body.clone(),
        });
        SbiResponse::with_status(self.dereg_status)
    }

    fn calls(&self) -> Vec<UdrCall> {
        self.calls.lock().unwrap().clone()
    }
}

/// `stored` as the NF sent it: without the time of the registration, which it must have.
#[cfg(test)]
pub(crate) fn as_sent(mut stored: Value) -> Value {
    let time = stored
        .as_object_mut()
        .expect("object")
        .remove("registrationTime");
    assert!(time.is_some_and(|time| time.is_string()));
    stored
}

#[cfg(test)]
mod tests {
    /// #3445: the old AMF is told with the callback type of TS 29.500 Table B-1.
    #[tokio::test]
    async fn a_deregistration_names_its_type_3445() {
        crate::context::udm_context_init(64, 64);
        let mut amf = nextgcore_sbi::test_support::CallbackSink::start().await;
        let access = super::UecmAccess::ThreeGpp;
        let supi = "imsi-001010000034450";
        let body = build_dereg_notification_body(access, false);
        super::UdrClient::Live.tell_old_amf(supi, access, body, "amf-old", &amf.uri());
        assert_eq!(amf.next().await, "Nudm_UECM_DeregistrationNotification");
    }

    /// #789 review: the old AMF's dereg-notify URI carries its bearer token. Neither a
    /// failed send nor a UE context names it. What the queue logs: `notify_queue`'s tests.
    #[tokio::test]
    async fn the_old_amfs_dereg_callback_token_is_not_logged() {
        let token = "tok-789-do-not-log";
        let uri = format!("http://10.0.0.9:7777/namf-callback/v1/x/dereg-notify/{token}");

        // The shared sender's errors name the URI redacted too.
        let err = crate::sbi_path::udm_sbi_send_callback_notification(
            nextgcore_sbi::callback::Callback::NUDM_UECM_DEREGISTRATION,
            &format!("dereg-notify/{token}"),
            None,
            &json!({}),
        )
        .await
        .expect_err("not an absolute URI");
        assert!(!err.contains(token), "{err}");

        // And a UE context's Debug never prints either callback URI.
        let mut ue = crate::context::UdmUe::new(1, "imsi-001010000000789");
        ue.dereg_callback_uri = Some(uri);
        ue.non_3gpp_dereg_callback_uri = ue.dereg_callback_uri.clone();
        let debug = format!("{ue:?}");
        assert!(!debug.contains(token), "{debug}");
    }

    use super::*;

    /// A request of a caller without an identity, as under the dev profile.
    fn anyone() -> SbiRequest {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        SbiRequest::default()
    }
    use std::sync::Arc;

    fn valid_amf_body() -> Value {
        json!({
            "amfInstanceId": "amf-a-0001",
            "deregCallbackUri": "http://amf-a.example.org:7777/namf-callback/v1/imsi-x/dereg-notify",
            "guami": {
                "plmnId": { "mcc": "001", "mnc": "01" },
                "amfId": "cafe00"
            },
            "ratType": "NR"
        })
    }

    fn valid_smf_body() -> Value {
        json!({
            "smfInstanceId": "smf-0001",
            "pduSessionId": 5,
            "singleNssai": { "sst": 1, "sd": "000001" },
            "dnn": "internet",
            "plmnId": { "mcc": "001", "mnc": "01" },
        })
    }

    fn problem_cause(resp: &SbiResponse) -> Option<String> {
        let v: Value = serde_json::from_str(resp.http.content.as_deref()?).ok()?;
        v.get("cause").and_then(|c| c.as_str()).map(String::from)
    }

    fn remove_path(mut v: Value, path: &[&str]) -> Value {
        let (last, parents) = path.split_last().expect("non-empty path");
        let mut cur = &mut v;
        for p in parents {
            cur = cur.get_mut(*p).expect("intermediate path exists");
        }
        cur.as_object_mut().expect("parent is object").remove(*last);
        v
    }

    fn deregister_count(calls: &[UdrCall]) -> usize {
        calls
            .iter()
            .filter(|c| matches!(c, UdrCall::DeregNotify { .. }))
            .count()
    }

    /// #2769: the UE's context made room for another one. A change of the AMF is
    /// still told to the old AMF, which the UDR names; while the UDR cannot
    /// answer, the registration gets a temporary error and nothing is written.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_amf_change_after_the_context_went_2769() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000027690";
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());
        let access = UecmAccess::ThreeGpp;
        let mut body = valid_amf_body();
        let old_uri = body["deregCallbackUri"].as_str().unwrap().to_string();
        let first = process_amf_registration(supi, &body, &client, access).await;
        assert_eq!(first.status, 201);

        let drop_context = || {
            let ctx = udm_self();
            let context = ctx.read().unwrap();
            let ue = context.ue_find_by_supi(supi).expect("a context");
            assert!(context.ue_release(ue.id));
        };
        drop_context();
        body["amfInstanceId"] = json!("amf-b-0002");
        for (no_answer, status) in [(503, 502), (0, 504)] {
            let fault = Arc::new(MockUdr::new().with_get_status(no_answer));
            let down = UdrClient::Mock(fault.clone());
            let refused = process_amf_registration(supi, &body, &down, access).await;
            assert_eq!(refused.status, status);
            assert!(!fault
                .calls()
                .iter()
                .any(|c| matches!(c, UdrCall::CtxPut { .. })));
        }

        let changed = process_amf_registration(supi, &body, &client, access).await;
        assert_eq!(changed.status, 200, "an update, not a new registration");
        let told: Vec<String> = mock
            .calls()
            .into_iter()
            .filter_map(|c| match c {
                UdrCall::DeregNotify { callback_uri, .. } => Some(callback_uri),
                _ => None,
            })
            .collect();
        assert_eq!(told, [old_uri]);
    }

    /// #2769: a deregistration leaves what only this UDM knows of the UE, since the
    /// other access may be registered in the UDR alone.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_deregistration_keeps_the_authenticating_ausf_2769() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000027691";
        let ctx = udm_self();
        let ue = |context: &crate::context::UdmContext| context.ue_find_by_supi(supi);
        {
            let context = ctx.read().unwrap();
            let mut ue = context.ue_add(supi).unwrap();
            ue.ausf_instance_id = Some("ausf-b".into());
            assert!(context.ue_update(&ue));
        }
        let client = UdrClient::Mock(Arc::new(MockUdr::new()));
        let left = process_amf_deregistration(supi, &client, UecmAccess::Non3Gpp).await;
        assert_eq!(left.status, 204);
        let ue = ue(&ctx.read().unwrap()).expect("restored");
        assert_eq!(ue.ausf_instance_id.as_deref(), Some("ausf-b"));
        assert!(!ue.is_amf_registered());
    }

    // ----- udmd-03 ---------------------------------------------------------

    #[tokio::test]
    async fn test_amf_registration_missing_each_mandatory_ie_returns_400() {
        let missing: &[&[&str]] = &[
            &["amfInstanceId"],
            &["deregCallbackUri"],
            &["guami"],
            &["guami", "amfId"],
            &["guami", "plmnId", "mcc"],
            &["guami", "plmnId", "mnc"],
            &["ratType"],
        ];
        for path in missing {
            let body = remove_path(valid_amf_body(), path);
            let mock = Arc::new(MockUdr::new());
            let client = UdrClient::Mock(mock.clone());
            let resp = process_amf_registration(
                "imsi-001010000000301",
                &body,
                &client,
                UecmAccess::ThreeGpp,
            )
            .await;
            assert_eq!(resp.status, 400, "missing {path:?} should be 400");
            assert_eq!(
                problem_cause(&resp).as_deref(),
                Some("MANDATORY_IE_MISSING"),
                "missing {path:?} cause"
            );
            // Validation must short-circuit before any UDR write.
            assert!(
                !mock.calls().iter().any(|c| matches!(
                    c,
                    UdrCall::CtxPut { resource, .. } if resource == "amf-3gpp-access"
                )),
                "missing {path:?} must not persist to UDR"
            );
        }
    }

    /// #2100: a UECM registration PUT the UDR does not take is never answered
    /// 2xx (TS 29.503 §6.2.7): a refusal (403) is 500 SYSTEM_FAILURE, an unknown
    /// subscriber (404) is 404 USER_NOT_FOUND, a UDR fault (503) is 502, for
    /// the AMF and the SMF registration. Nothing local changes: the AMF is not
    /// cached as serving the UE, so no EE subscription or notification follows.
    ///
    /// #2109: a deregistration whose UDR DELETE the UDR does not take is never
    /// answered 204 (TS 29.503 §6.2.7, the #2100 mapping): a refusal (403) is
    /// 500 SYSTEM_FAILURE, an unknown subscriber (404) is 404 USER_NOT_FOUND, a
    /// UDR fault (503) is 502 INBOUND_SERVER_ERROR (#2129: each cause asserted).
    /// That holds for the AMF deregistration (the
    /// purgeFlag PATCH and dereg-amf both end there), the SMF, the SMSF and the
    /// IP-SM-GW one. Nothing local changes: the registration is still stored,
    /// and the AMF is still cached as serving the UE. Once the UDR takes the
    /// DELETE (the retry), each is 204 and the record is gone.
    ///
    /// REVERT-VERIFIED: with the outcome of the AMF registration's UDR DELETE
    /// ignored again (`(degraded)`), the refused AMF deregistration is 204 and the `AMF dereg` assertion fails;
    /// with the SMF DELETE's ignored, the `SMF dereg` assertion fails.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_deregistration_the_udr_refuses_is_not_answered_204_2109() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let smf = smf_registration_resource("5");
        for (udr, status, cause) in [
            (403u16, 500u16, "SYSTEM_FAILURE"),
            (404, 404, "USER_NOT_FOUND"),
            (503, 502, "INBOUND_SERVER_ERROR"),
        ] {
            let supi = format!("imsi-00101000002109{}", udr % 10);
            let mock = Arc::new(
                MockUdr::new()
                    .with_delete_status(udr)
                    .with_patch_status(udr),
            );
            let client = UdrClient::Mock(mock.clone());
            let access = UecmAccess::ThreeGpp;
            let reg = process_amf_registration(&supi, &valid_amf_body(), &client, access).await;
            assert_eq!(reg.status, 201, "{:?}", reg.http.content);
            let reg = process_smf_registration(&supi, "5", &valid_smf_body(), &client).await;
            assert_eq!(reg.status, 201, "{:?}", reg.http.content);
            let smsf =
                json!({ "smsfInstanceId": "smsf-0001", "plmnId": { "mcc": "001", "mnc": "01" } });
            let reg = process_smsf_registration(&supi, &smsf, &client, access).await;
            assert_eq!(reg.status, 201, "{:?}", reg.http.content);
            let ipsmgw = json!({ "ipsmgwFqdn": "ipsmgw.example.org" });
            let reg = process_ip_sm_gw_registration(&supi, &ipsmgw, &client).await;
            assert_eq!(reg.status, 201, "{:?}", reg.http.content);

            let purge = json!({ "guami": valid_amf_body()["guami"], "purgeFlag": true });
            let answers = [
                (
                    "AMF dereg",
                    process_amf_deregistration(&supi, &client, access).await,
                ),
                (
                    "AMF purgeFlag",
                    process_amf_registration_update(&supi, &purge, &anyone(), &client, access)
                        .await,
                ),
                (
                    "dereg-amf",
                    process_dereg_amf(
                        &supi,
                        &json!({ "deregReason": "UE_INITIAL_REGISTRATION" }),
                        &client,
                    )
                    .await,
                ),
                (
                    "SMF dereg",
                    process_smf_deregistration(&supi, "5", &anyone(), &client).await,
                ),
                (
                    "SMSF dereg",
                    process_smsf_deregistration(&supi, &anyone(), &client, access).await,
                ),
                (
                    "IP-SM-GW dereg",
                    process_ip_sm_gw_deregistration(&supi, &client).await,
                ),
            ];
            for (what, resp) in &answers {
                assert_eq!(
                    resp.status, status,
                    "{what}, UDR {udr}: {:?}",
                    resp.http.content
                );
                assert_eq!(
                    problem_cause(resp).as_deref(),
                    Some(cause),
                    "{what}, UDR {udr}: the ProblemDetails cause"
                );
            }
            for resource in [
                access.amf_resource(),
                smf.as_str(),
                access.smsf_resource(),
                IP_SM_GW_RESOURCE,
            ] {
                assert!(
                    mock.stored_doc(resource).is_some(),
                    "UDR {udr}: {resource} is still stored"
                );
            }
            let cached = udm_self()
                .read()
                .unwrap()
                .ue_find_by_supi(&supi)
                .and_then(|ue| ue.amf_instance_id);
            assert_eq!(
                cached.as_deref(),
                Some("amf-a-0001"),
                "UDR {udr}: the AMF is still cached as serving"
            );

            // The retry, once the UDR takes the DELETE.
            let ok = Arc::new(MockUdr::new());
            for resource in [access.amf_resource(), smf.as_str()] {
                let doc = mock.stored_doc(resource).expect("stored");
                ok.stored.lock().unwrap().insert(resource.to_string(), doc);
            }
            let client = UdrClient::Mock(ok.clone());
            let resp = process_amf_deregistration(&supi, &client, access).await;
            assert_eq!(resp.status, 204, "AMF retry, UDR {udr}");
            let resp = process_smf_deregistration(&supi, "5", &anyone(), &client).await;
            assert_eq!(resp.status, 204, "SMF retry, UDR {udr}");
            assert!(ok.stored_doc(access.amf_resource()).is_none());
            assert!(ok.stored_doc(&smf).is_none());
        }
    }

    /// **#2129** (R41 on #2124): a deregistration the UDR does not take notifies
    /// nobody. A whole-UE SDM subscriber and a LOSS_OF_CONNECTIVITY EE subscriber
    /// hear nothing from a refused AMF (and SMF) deregistration, and then hear
    /// the deregistration once the UDR takes the retry, so the stubs are shown
    /// to be listening. Every UECM operation awaits its notifications, so the
    /// counts are read right after each call.
    ///
    /// REVERT-VERIFIED: with `process_amf_deregistration` notifying before its
    /// UDR outcome is checked, "a refused AMF deregistration notifies nobody"
    /// fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_refused_deregistration_notifies_nobody_2129() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000002129";
        let (_sdm_srv, sdm_uri, sdm_seen) = ee_stub().await;
        let (_ee_srv, ee_uri, ee_seen) = ee_stub().await;
        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            for sub in context.sdm_subscriptions_for_supi(supi) {
                context.sdm_subscription_remove(&sub.id);
            }
            for sub in context.ee_subscriptions_for_supi(supi) {
                context.ee_subscription_remove(&sub.id);
            }
            context.sdm_subscription_insert(crate::context::UdmSdmSubscription::for_supi(
                supi,
                Some("nf-2129".to_string()),
                Some(sdm_uri.clone()),
                vec![],
            ));
            context.ee_subscription_insert(crate::context::UdmEeSubscription::for_ue(
                supi,
                ee_uri.clone(),
                json!({
                    "callbackReference": ee_uri,
                    "monitoringConfigurations": { "loc": { "eventType": "LOSS_OF_CONNECTIVITY" } },
                })
                .to_string(),
            ));
        }
        let refusing = Arc::new(MockUdr::new().with_delete_status(403));
        let client = UdrClient::Mock(refusing.clone());
        let access = UecmAccess::ThreeGpp;
        let reg = process_amf_registration(supi, &valid_amf_body(), &client, access).await;
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(reg.status, 201, "{:?}", reg.http.content);
        let reg = process_smf_registration(supi, "5", &valid_smf_body(), &client).await;
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(reg.status, 201, "{:?}", reg.http.content);
        let before = (posts(&sdm_seen), posts(&ee_seen));

        let resp = process_amf_deregistration(supi, &client, access).await;
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);
        assert_eq!(
            (posts(&sdm_seen), posts(&ee_seen)),
            before,
            "a refused AMF deregistration notifies nobody"
        );
        let resp = process_smf_deregistration(supi, "5", &anyone(), &client).await;
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);
        assert_eq!(
            (posts(&sdm_seen), posts(&ee_seen)),
            before,
            "a refused SMF deregistration notifies nobody"
        );

        // The retry, once the UDR takes the DELETE: both subscribers hear it.
        let ok = Arc::new(MockUdr::new());
        let doc = refusing.stored_doc(access.amf_resource()).expect("stored");
        ok.stored
            .lock()
            .unwrap()
            .insert(access.amf_resource().to_string(), doc);
        let resp = process_amf_deregistration(supi, &UdrClient::Mock(ok), access).await;
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
        assert_eq!(
            (posts(&sdm_seen), posts(&ee_seen)),
            (before.0 + 1, before.1 + 1),
            "the deregistration the UDR took notifies both subscribers"
        );
        assert_eq!(
            reported(&ee_seen).last().map(|(event, _)| event.as_str()),
            Some("LOSS_OF_CONNECTIVITY")
        );
    }

    /// REVERT-VERIFIED: with a non-5xx UDR status degrading to success again,
    /// the refused AMF registration is 201 and the first assertion fails.
    #[tokio::test]
    async fn a_registration_the_udr_refuses_is_not_answered_2xx_2100() {
        for (udr, status, cause) in [
            (403u16, 500u16, Some("SYSTEM_FAILURE")),
            (404, 404, Some("USER_NOT_FOUND")),
            (503, 502, Some("INBOUND_SERVER_ERROR")),
        ] {
            let supi = format!("imsi-00101000002100{}", udr % 10);
            let mock = Arc::new(MockUdr::new().with_put_status(udr));
            let client = UdrClient::Mock(mock.clone());
            let resp =
                process_amf_registration(&supi, &valid_amf_body(), &client, UecmAccess::ThreeGpp)
                    .await;
            assert_eq!(
                resp.status, status,
                "AMF, UDR {udr}: {:?}",
                resp.http.content
            );
            if let Some(cause) = cause {
                assert_eq!(problem_cause(&resp).as_deref(), Some(cause), "UDR {udr}");
            }
            assert!(resp.http.get_header("Location").is_none());
            let cached = udm_self()
                .read()
                .unwrap()
                .ue_find_by_supi(&supi)
                .and_then(|ue| ue.amf_instance_id);
            assert!(
                cached.is_none(),
                "UDR {udr}: the AMF is not cached as serving"
            );
            assert!(mock.stored_doc("amf-3gpp-access").is_none());

            let resp = process_smf_registration(&supi, "5", &valid_smf_body(), &client).await;
            assert_eq!(
                resp.status, status,
                "SMF, UDR {udr}: {:?}",
                resp.http.content
            );
        }
    }

    #[tokio::test]
    async fn test_smf_registration_missing_each_mandatory_ie_returns_400() {
        let missing: &[&[&str]] = &[
            &["smfInstanceId"],
            &["pduSessionId"],
            &["singleNssai"],
            &["plmnId"],
            &["plmnId", "mcc"],
            &["plmnId", "mnc"],
        ];
        for path in missing {
            let body = remove_path(valid_smf_body(), path);
            let mock = Arc::new(MockUdr::new());
            let client = UdrClient::Mock(mock.clone());
            let resp = process_smf_registration("imsi-001010000000302", "5", &body, &client).await;
            assert_eq!(resp.status, 400, "missing {path:?} should be 400");
            assert_eq!(
                problem_cause(&resp).as_deref(),
                Some("MANDATORY_IE_MISSING"),
                "missing {path:?} cause"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_amf_registration_complete_returns_201() {
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());
        let resp = process_amf_registration(
            "imsi-001010000000303",
            &valid_amf_body(),
            &client,
            UecmAccess::ThreeGpp,
        )
        .await;
        assert_eq!(resp.status, 201);
    }

    // ----- udmd-01 ---------------------------------------------------------

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_amf_registration_persists_put_to_udr() {
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000310";
        let body = valid_amf_body();
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());

        let resp = process_amf_registration(supi, &body, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 201);

        let put = mock.calls().into_iter().find_map(|c| match c {
            UdrCall::CtxPut {
                supi,
                resource,
                body,
            } if resource == "amf-3gpp-access" => Some((supi, body)),
            _ => None,
        });
        let (put_supi, put_body) = put.expect("an AMF context PUT was issued to UDR");
        assert_eq!(put_supi, supi);
        assert_eq!(
            as_sent(put_body),
            body,
            "PUT carries the received registration body"
        );
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn test_smf_registration_persists_put_to_udr() {
        // #1357: an SMF registration notifies every SDM/EE subscription covering the
        // SUPI, `anyUE` ones included, so it is serialized with the tests that hold
        // such subscriptions in the process-global UDM context.
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let supi = "imsi-001010000000311";
        let body = valid_smf_body();
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());

        let resp = process_smf_registration(supi, "5", &body, &client).await;
        assert_eq!(resp.status, 201);

        let put = mock.calls().into_iter().find_map(|c| match c {
            UdrCall::CtxPut {
                supi,
                resource,
                body,
            } if resource.starts_with("smf-registrations/") => Some((supi, resource, body)),
            _ => None,
        });
        let (put_supi, resource, put_body) = put.expect("an SMF context PUT was issued to UDR");
        assert_eq!(put_supi, supi);
        assert_eq!(resource, "smf-registrations/5");
        assert_eq!(as_sent(put_body), body);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_amf_registration_udr_5xx_maps_to_502() {
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let mut mock = MockUdr::new();
        mock.put_status = 500;
        let mock = Arc::new(mock);
        let client = UdrClient::Mock(mock.clone());
        let resp = process_amf_registration(
            "imsi-001010000000312",
            &valid_amf_body(),
            &client,
            UecmAccess::ThreeGpp,
        )
        .await;
        assert_eq!(resp.status, 502, "UDR 5xx maps to 502");
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_amf_deregistration_deletes_udr_context() {
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000313";
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());
        let resp = process_amf_deregistration(supi, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 204);
        assert!(
            mock.calls().iter().any(|c| matches!(
                c,
                UdrCall::CtxDelete { resource, .. } if resource == "amf-3gpp-access"
            )),
            "deregistration issues a UDR context-data DELETE"
        );
    }

    // ----- udmd-05 ---------------------------------------------------------

    #[tokio::test]
    async fn test_amf_registration_update_wrong_guami_returns_403() {
        let stored = json!({
            "amfInstanceId": "amf-a-0001",
            "deregCallbackUri": "http://amf-a.example.org/dereg",
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
            "ratType": "NR"
        });
        let mock = Arc::new(MockUdr::with_prior(stored));
        let client = UdrClient::Mock(mock.clone());

        let wrong_guami = json!({
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "deadff" },
            "purgeFlag": true
        });
        let resp = process_amf_registration_update(
            "imsi-udmd05-0001",
            &wrong_guami,
            &anyone(),
            &client,
            UecmAccess::ThreeGpp,
        )
        .await;
        assert_eq!(resp.status, 403, "wrong GUAMI must be 403");
        assert_eq!(
            problem_cause(&resp).as_deref(),
            Some("INVALID_GUAMI"),
            "cause must be INVALID_GUAMI"
        );
        // No PATCH should have been sent to UDR
        assert!(
            !mock
                .calls()
                .iter()
                .any(|c| matches!(c, UdrCall::CtxPatch { .. } | UdrCall::CtxDelete { .. })),
            "neither a UDR PATCH nor a DELETE may be issued when GUAMI mismatches"
        );
    }

    #[tokio::test]
    async fn test_amf_registration_update_matching_guami_returns_204_and_patches_udr() {
        let stored = json!({
            "amfInstanceId": "amf-a-0001",
            "deregCallbackUri": "http://amf-a.example.org/dereg",
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
            "ratType": "NR"
        });
        let mock = Arc::new(MockUdr::with_prior(stored));
        let client = UdrClient::Mock(mock.clone());

        // A genuine field modification, NOT a purge: `purgeFlag: true` is a
        // deregistration (TS 29.503 §5.3.2.4.2) and is covered by its own test
        // below, so using it here would test the wrong branch of this handler.
        let patch = json!({
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
            "pei": "imeisv-1234567890123456"
        });
        let resp = process_amf_registration_update(
            "imsi-udmd05-0002",
            &patch,
            &anyone(),
            &client,
            UecmAccess::ThreeGpp,
        )
        .await;
        assert_eq!(resp.status, 204, "matching GUAMI must be 204");
        assert!(
            mock.calls()
                .iter()
                .any(|c| matches!(c, UdrCall::CtxPatch { .. })),
            "UDR PATCH must be issued when GUAMI matches"
        );
    }

    #[tokio::test]
    async fn test_amf_registration_update_no_prior_returns_404() {
        // Empty mock → no stored registration → 404
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock);
        let patch =
            json!({ "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" } });
        let resp = process_amf_registration_update(
            "imsi-udmd05-0003",
            &patch,
            &anyone(),
            &client,
            UecmAccess::ThreeGpp,
        )
        .await;
        assert_eq!(resp.status, 404);
    }

    /// A registration by AMF `n`, whose GUAMI has the AMF ID `amf_id`.
    fn registration_of(n: u8, amf_id: &str) -> Value {
        let mut body = valid_amf_body();
        body["amfInstanceId"] = json!(format!("amf-{n}"));
        body["deregCallbackUri"] = json!(format!("http://amf-{n}.example.org:7777/dereg"));
        body["guami"]["amfId"] = json!(amf_id);
        body
    }

    /// #2771 (TS 29.503 §6.2.6.2.2, §6.2.6.3.3): the reason that the old AMF is told is the
    /// one of the UE's registration at the new one. The indications are not stored.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_old_amf_is_told_how_the_ue_registered_2771() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000027711";
        let (area, initial) = ("UE_REGISTRATION_AREA_CHANGE", "UE_INITIAL_REGISTRATION");
        for (n, (access, ind, reason)) in [
            (UecmAccess::ThreeGpp, Some(true), initial),
            (UecmAccess::ThreeGpp, Some(false), area),
            (UecmAccess::ThreeGpp, None, area),
            (UecmAccess::Non3Gpp, None, initial),
        ]
        .into_iter()
        .enumerate()
        {
            let resource = access.amf_resource();
            let mut old = registration_of(1, "cafe00");
            let mut new = registration_of(2, "cafe40");
            for body in [&mut old, &mut new] {
                body["imsVoPs"] = json!("HOMOGENEOUS_SUPPORT");
            }
            let mock = Arc::new(MockUdr::new().with_stored(resource, old));
            let client = UdrClient::Mock(mock.clone());
            let stored = new.clone();
            if let Some(ind) = ind {
                new["initialRegistrationInd"] = json!(ind);
                new["emergencyRegistrationInd"] = json!(ind);
                new["drFlag"] = json!(false);
            }
            for _ in 0..2 {
                let resp = process_amf_registration(supi, &new, &client, access).await;
                assert_eq!(resp.status, 200, "case {n}");
            }
            let told: Vec<_> = mock
                .calls()
                .into_iter()
                .filter_map(|c| match c {
                    UdrCall::DeregNotify { callback_uri, body } => Some((callback_uri, body)),
                    _ => None,
                })
                .collect();
            let body = json!({ "deregReason": reason, "accessType": access.access_type() });
            let to = "http://amf-1.example.org:7777/dereg".to_string();
            assert_eq!(told, [(to, body)], "case {n}: once, not by the same AMF");
            assert_eq!(
                mock.stored_doc(resource).map(as_sent),
                Some(stored),
                "case {n}"
            );
        }

        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());
        let mut body = registration_of(1, "cafe00");
        body["initialRegistrationInd"] = json!("true");
        let resp = process_amf_registration(supi, &body, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 400);
        let cause = problem_cause(&resp);
        assert_eq!(cause.as_deref(), Some("OPTIONAL_IE_INCORRECT"));
        assert!(mock.calls().is_empty());
    }

    /// #2774 (TS 29.503 §5.3.2.4.2): only the AMF that is registered purges. Without its
    /// whole GUAMI a purge is refused.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn only_the_registered_amf_purges_2774() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000027741";
        for access in [UecmAccess::ThreeGpp, UecmAccess::Non3Gpp] {
            let resource = access.amf_resource();
            let mock = Arc::new(MockUdr::new());
            let client = UdrClient::Mock(mock.clone());
            // The UE changes from AMF 1 to AMF 2 of the same set.
            let mut new = registration_of(2, "CAFE41");
            for mut body in [registration_of(1, "cafe40"), new.clone()] {
                body["imsVoPs"] = json!("HOMOGENEOUS_SUPPORT");
                let resp = process_amf_registration(supi, &body, &client, access).await;
                assert!(resp.is_success());
                new = body;
            }
            let send = async |guami: Value, more: Value| {
                let mut body = more;
                body["guami"] = guami;
                let resp =
                    process_amf_registration_update(supi, &body, &anyone(), &client, access).await;
                (resp.status, problem_cause(&resp).unwrap_or_default())
            };
            let purge = || json!({ "purgeFlag": true });
            let guami = new["guami"].clone();
            let missing = (400, "MANDATORY_IE_MISSING".to_string());
            for path in ["/amfId", "/plmnId", "/plmnId/mcc", "/plmnId/mnc"] {
                let mut partial = guami.clone();
                let (parent, member) = path.rsplit_once('/').expect("a path");
                let parent = partial.pointer_mut(parent).expect("the parent");
                parent.as_object_mut().expect("object").remove(member);
                assert_eq!(send(partial, purge()).await, missing, "{path}");
            }
            assert_eq!(send(Value::Null, purge()).await, missing);
            assert_eq!(send(Value::Null, json!({})).await, missing);
            let other = |path: &str, value: &str| {
                let mut other = guami.clone();
                *other.pointer_mut(path).expect("member") = json!(value);
                other
            };
            let invalid = (403, "INVALID_GUAMI".to_string());
            for (path, value) in [
                ("/amfId", "cafe40"),
                ("/amfId", "cafe81"),
                ("/amfId", "no-hex"),
                ("/plmnId/mcc", "002"),
                ("/plmnId/mnc", "02"),
            ] {
                let answer = send(other(path, value), purge()).await;
                assert_eq!(answer, invalid, "{path} {value}");
            }
            // A modification may come from the AMF set, and does not change the GUAMI.
            let pei = json!({ "pei": "imeisv-1234567890123456" });
            let done = (204, String::new());
            assert_eq!(send(other("/amfId", "cafe40"), pei.clone()).await, done);
            let answer = send(other("/amfId", "cafe81"), pei.clone()).await;
            assert_eq!(answer, invalid);
            let patches: Vec<_> = mock
                .calls()
                .into_iter()
                .filter_map(|c| match c {
                    UdrCall::CtxPatch { body, .. } => Some(body),
                    _ => None,
                })
                .collect();
            assert_eq!(patches, std::slice::from_ref(&pei));
            let mut with_pei = new;
            with_pei["pei"] = pei["pei"].clone();
            assert_eq!(
                mock.stored_doc(resource).map(as_sent),
                Some(with_pei),
                "AMF 2 is registered"
            );

            // The digits of the AMF ID are hexadecimal, in either case.
            assert_eq!(send(other("/amfId", "cafe41"), purge()).await, done);
            assert_eq!(mock.stored_doc(resource), None);
            let gone = (404, "CONTEXT_NOT_FOUND".to_string());
            assert_eq!(send(guami, purge()).await, gone, "a repeated purge");
        }

        // A stored record without a GUAMI is nobody's.
        let mut stored = valid_amf_body();
        stored.as_object_mut().expect("object").remove("guami");
        let client = UdrClient::Mock(Arc::new(MockUdr::with_prior(stored)));
        let purge = json!({ "guami": valid_amf_body()["guami"], "purgeFlag": true });
        let access = UecmAccess::ThreeGpp;
        let resp = process_amf_registration_update(supi, &purge, &anyone(), &client, access).await;
        assert_eq!(resp.status, 403);
    }

    /// #2774: a registration that arrives while a purge of the old AMF runs is not deleted
    /// by it, whichever of the two comes first.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_purge_does_not_delete_a_registration_that_arrives_2774() {
        use std::time::Duration;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let access = UecmAccess::ThreeGpp;
        let (old, new) = (registration_of(1, "cafe40"), registration_of(2, "cafe80"));
        let purge = json!({ "guami": old["guami"], "purgeFlag": true });
        for (supi, purge_first, statuses) in [
            ("imsi-001010000027742", true, (204, 201)),
            ("imsi-001010000027743", false, (403, 200)),
        ] {
            let mut mock = MockUdr::with_prior(old.clone());
            mock.get_delay = Duration::from_millis(100);
            let mock = Arc::new(mock);
            let client = UdrClient::Mock(mock.clone());
            let wait = |later| Duration::from_millis(if later { 50 } else { 0 });
            let (purged, registered) = tokio::join!(
                async {
                    tokio::time::sleep(wait(!purge_first)).await;
                    process_amf_registration_update(supi, &purge, &anyone(), &client, access).await
                },
                async {
                    tokio::time::sleep(wait(purge_first)).await;
                    process_amf_registration(supi, &new, &client, access).await
                },
            );
            assert_eq!((purged.status, registered.status), statuses);
            assert_eq!(
                mock.stored_doc(access.amf_resource()).map(as_sent),
                Some(new.clone())
            );
            let cached = cached_prior_amf_registration(supi, access).expect("cached");
            assert_eq!(cached["amfInstanceId"], "amf-2");
        }
    }

    // ----- udmd-06 ---------------------------------------------------------

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_amf_registration_first_put_201_second_put_200() {
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-udmd06-0001";
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());

        // First PUT → no prior → 201 + Location
        let resp =
            process_amf_registration(supi, &valid_amf_body(), &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 201, "first PUT must be 201");
        // set_header lowercases all header keys (HTTP/2 convention).
        let loc = resp
            .http
            .headers
            .get("location")
            .cloned()
            .unwrap_or_default();
        assert!(
            loc.contains(supi),
            "Location header must reference the SUPI"
        );

        // Second PUT → prior exists → 200
        let resp =
            process_amf_registration(supi, &valid_amf_body(), &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 200, "second PUT must be 200");
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn test_smf_registration_first_put_201_second_put_200() {
        // #1357: an SMF registration notifies every SDM/EE subscription covering the
        // SUPI, `anyUE` ones included, so it is serialized with the tests that hold
        // such subscriptions in the process-global UDM context.
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let supi = "imsi-udmd06-0002";
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());

        // First PUT → 201
        let resp = process_smf_registration(supi, "5", &valid_smf_body(), &client).await;
        assert_eq!(resp.status, 201, "first SMF PUT must be 201");

        // Second PUT → prior stored → 200
        let resp = process_smf_registration(supi, "5", &valid_smf_body(), &client).await;
        assert_eq!(resp.status, 200, "second SMF PUT must be 200");
    }

    // ----- udmd-02 ---------------------------------------------------------

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_reregistration_notifies_old_amf_then_suppresses_same_id() {
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000320";
        let amf_a_uri =
            "http://amf-a.example.org:7777/namf-callback/v1/imsi-x/dereg-notify".to_string();

        let prior = json!({
            "amfInstanceId": "amf-a-0001",
            "deregCallbackUri": amf_a_uri,
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
            "ratType": "NR"
        });
        let mock = Arc::new(MockUdr::with_prior(prior));
        let client = UdrClient::Mock(mock.clone());

        // AMF-B registers over AMF-A -> a DeregistrationData POST to AMF-A.
        // The UDR already holds AMF-A's registration, so this is an UPDATE → 200
        // (TS 29.503 §5.3.2.2: resource exists → 200 OK, not 201 Created).
        let mut body_b = valid_amf_body();
        body_b["amfInstanceId"] = json!("amf-b-0002");
        body_b["initialRegistrationInd"] = json!(true);
        body_b["deregCallbackUri"] =
            json!("http://amf-b.example.org:7777/namf-callback/v1/imsi-x/dereg-notify");
        let resp = process_amf_registration(supi, &body_b, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(
            resp.status, 200,
            "re-registration over existing AMF-A must be 200 (update)"
        );

        let calls = mock.calls();
        assert_eq!(
            deregister_count(&calls),
            1,
            "exactly one dereg notification"
        );
        let notified = calls.iter().find_map(|c| match c {
            UdrCall::DeregNotify { callback_uri, body } => {
                Some((callback_uri.clone(), body.clone()))
            }
            _ => None,
        });
        let (uri, dereg_body) = notified.expect("a dereg notification was sent");
        assert_eq!(uri, amf_a_uri, "notification targets the OLD AMF (AMF-A)");
        assert_eq!(
            dereg_body.get("deregReason").and_then(|v| v.as_str()),
            Some("UE_INITIAL_REGISTRATION")
        );

        // Re-register with the SAME AMF-B id -> suppressed, no new notification.
        // Still an update (prior = AMF-B now stored) → 200.
        let resp = process_amf_registration(supi, &body_b, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(
            resp.status, 200,
            "same-AMF re-registration still updates the resource → 200"
        );
        assert_eq!(
            deregister_count(&mock.calls()),
            1,
            "no notification when amfInstanceId is unchanged"
        );
    }

    // ----- H3 / WSB-4: udmd -> amfd deregistration-notify STRICT-PEER -------
    //
    // Wave-6 WSB-4 (upgraded from the H3 hand-off). The emission-decision test
    // above proves udmd *decides* to notify; these tests prove udmd's
    // PRODUCTION `DeregistrationData` body is one amfd's REAL Namf_Callback
    // consumer accepts over the WIRE — POSTing the raw JSON through amfd's real
    // `nextgcore_amfd::namf_request_handler` at the `/namf-callback/v1/{supi}/
    // dereg-notify` route amfd itself registers, NOT a lenient mock and no
    // longer just the pre-WSB-4 in-memory `handle_dereg_notify` call.
    //
    // Spec: TS 29.503 §5.3.2.3.2 (Nudm_UECM DeregistrationNotification;
    // DeregistrationData = deregReason + accessType); DeregistrationReason
    // enum values verified against specs/29503-j60.txt:27268-27298. The full
    // WSB-4 round trip (absolute deregCallbackUri, router arm, serde decode,
    // fail-closed 400, network-initiated-dereg enqueue) is exercised here.

    /// Drive udmd's REAL re-registration emission and return the exact
    /// `(callbackUri, DeregistrationData)` JSON body udmd POSTs to the old AMF.
    async fn capture_udmd_dereg_body() -> (String, Value) {
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000399";
        let amf_a_uri =
            "http://amf-a.example.org:7777/namf-callback/v1/imsi-x/dereg-notify".to_string();
        let prior = json!({
            "amfInstanceId": "amf-a-0001",
            "deregCallbackUri": amf_a_uri,
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
            "ratType": "NR"
        });
        let mock = Arc::new(MockUdr::with_prior(prior));
        let client = UdrClient::Mock(mock.clone());

        // AMF-B registers over the stored AMF-A -> udmd emits a dereg notify.
        let mut body_b = valid_amf_body();
        body_b["amfInstanceId"] = json!("amf-b-0002");
        body_b["initialRegistrationInd"] = json!(true);
        body_b["deregCallbackUri"] =
            json!("http://amf-b.example.org:7777/namf-callback/v1/imsi-x/dereg-notify");
        let _ = process_amf_registration(supi, &body_b, &client, UecmAccess::ThreeGpp).await;

        mock.calls()
            .into_iter()
            .find_map(|c| match c {
                UdrCall::DeregNotify { callback_uri, body } => Some((callback_uri, body)),
                _ => None,
            })
            .expect("udmd emitted a DeregistrationData notification")
    }

    /// Seed a real `AmfUe` (resolvable by SUPI) in amfd's process-global
    /// context so `namf_request_handler`'s SUPI lookup succeeds. Returns the
    /// AMF-UE-NGAP-ID (== the enqueued dereg's `amf_ue_ngap_id`).
    fn seed_amf_ue(supi: &str, ran_ue_ngap_id: u64) -> u64 {
        let ctx = nextgcore_amfd::context::amf_self();
        let guard = ctx.read().expect("amf ctx lock");
        let ran = guard
            .ran_ue_add(900_400, ran_ue_ngap_id)
            .expect("ran_ue_add");
        let ue = guard.amf_ue_add(ran.id).expect("amf_ue_add");
        let mut ue = ue;
        ue.supi = Some(supi.to_string());
        // amfd #753: the token in this UE's UECM deregCallbackUri; a notification
        // for any other registration is acknowledged without action.
        ue.uecm_dereg_token = Some(format!("tok-{supi}"));
        // #341: publish into amfd's LIVE UE store, which is what its Namf handlers
        // resolve against now. `amf_ue_set_supi` wrote a SUPI index nothing in
        // production ever wrote -- the defect #341 removed.
        guard.amf_ue_publish(&ue, ran_ue_ngap_id as u32, 900_400);
        guard.amf_ue_update(&ue);
        ue.id
    }

    /// Drain amfd's process-global network-dereg queue, keep only this UE's
    /// items and re-add the rest (queue is process-global; parallel tests must
    /// not steal each other's enqueues).
    fn drain_network_deregs_for(ue_id: u64) -> Vec<nextgcore_amfd::context::PendingNetworkDereg> {
        let ctx = nextgcore_amfd::context::amf_self();
        let guard = ctx.read().expect("amf ctx lock");
        let (mine, others): (Vec<_>, Vec<_>) = guard
            .network_dereg_drain()
            .into_iter()
            .partition(|d| d.amf_ue_ngap_id == ue_id);
        for item in others {
            guard.network_dereg_add(item);
        }
        mine
    }

    /// WSB-4 acceptance: udmd's REAL production DeregistrationData body ->
    /// amfd's REAL Namf_Callback handler over the wire -> 204 + exactly one
    /// deregistration enqueued (a LOCAL one for UE_INITIAL_REGISTRATION, amfd
    /// #602). A relative URI or a missing router arm
    /// would fail this (the whole point of the WSB-4 round trip).
    #[tokio::test]
    // The amf-context guard is intentionally held across the async
    // namf_request_handler await to serialize the shared process-global amf
    // context (current-thread test runtime, so this is deadlock-free).
    #[allow(clippy::await_holding_lock)]
    async fn test_dereg_notify_strict_peer_amfd_accepts_udmd_body() {
        use nextgcore_sbi::message::SbiRequest;

        // Hold the guard across the capture too: it makes a real UECM
        // registration, which notifies every EE subscription covering the SUPI,
        // `anyUE` ones included (#1357). Taken after it, a sibling's anyUE
        // subscriber counted this registration as its own (found looping #1440).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (uri, body) = capture_udmd_dereg_body().await;

        // Reverse-shape pins on udmd's production body: absolute URI + both
        // mandatory members present (WSB-4 added accessType).
        assert!(
            uri.starts_with("http://") || uri.starts_with("https://"),
            "dereg callback URI must be absolute so amfd can be reached: {uri}"
        );
        assert_eq!(
            body.get("deregReason").and_then(|v| v.as_str()),
            Some("UE_INITIAL_REGISTRATION")
        );
        assert_eq!(
            body.get("accessType").and_then(|v| v.as_str()),
            Some("3GPP_ACCESS"),
            "WSB-4: udmd's DeregistrationData must carry accessType (amfd keys on it)"
        );

        let supi = "imsi-001010000000399";
        // The guard (taken above) is held across seed + real handler + drain so a
        // parallel test cannot re-init (wipe) the global amf context in between --
        // that race was the intermittent "0 vs 1 enqueued" failure.
        nextgcore_amfd::test_support::init_context();
        let ue_id = seed_amf_ue(supi, 60_100);

        // Drive udmd's REAL body through amfd's REAL Namf SBI handler at the
        // path amfd itself registers as its absolute deregCallbackUri.
        let path = format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}");
        let req = SbiRequest::post(path).with_json_body(&body).expect("json");
        let resp = nextgcore_amfd::namf_request_handler(req).await;
        assert_eq!(
            resp.status, 204,
            "amfd must 204-accept udmd's dereg body, got {} ({:?})",
            resp.status, resp.http.content
        );

        // The real handler enqueued exactly one network-initiated dereg.
        let queued = drain_network_deregs_for(ue_id);
        assert_eq!(
            queued.len(),
            1,
            "exactly one network-initiated dereg enqueued"
        );
        assert_eq!(queued[0].amf_ue_ngap_id, ue_id);
        assert!(
            queued[0].local,
            "UE_INITIAL_REGISTRATION => the old AMF deregisters the UE locally, \
             without NAS (TS 23.502 §4.2.2.2.2 step 14d, amfd #602)"
        );
    }

    /// Negative twin: a non-3GPP-access dereg is accepted (204) but triggers no
    /// 3GPP network-initiated deregistration — proves the accept above is
    /// discriminating, not a blanket 2xx-and-enqueue.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // see the twin test above
    async fn test_dereg_notify_strict_peer_non_3gpp_no_enqueue() {
        use nextgcore_sbi::message::SbiRequest;
        let supi = "imsi-001010000000398";
        // Held across the async handler + drain (see the twin test above).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_amfd::test_support::init_context();
        let ue_id = seed_amf_ue(supi, 60_101);
        let body =
            json!({ "deregReason": "UE_INITIAL_REGISTRATION", "accessType": "NON_3GPP_ACCESS" });
        let path = format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}");
        let req = SbiRequest::post(path).with_json_body(&body).expect("json");
        let resp = nextgcore_amfd::namf_request_handler(req).await;
        assert_eq!(resp.status, 204, "non-3GPP dereg is accepted");
        assert!(
            drain_network_deregs_for(ue_id).is_empty(),
            "no 3GPP network-initiated dereg for a non-3GPP-access notify"
        );
    }

    /// Fail-closed twins: a missing mandatory accessType -> 400; an unknown
    /// SUPI -> 404 CONTEXT_NOT_FOUND (TS 29.500 §5.2.7 / TS 29.518 §6.1.7.3).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // guard held across handler await (see twin above)
    async fn test_dereg_notify_fail_closed_400_and_404() {
        use nextgcore_sbi::message::SbiRequest;
        let supi = "imsi-001010000000397";
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_amfd::test_support::init_context();
        let _ue_id = seed_amf_ue(supi, 60_102);

        // 400: mandatory accessType absent (WSB-4 fail-closed).
        let missing = json!({ "deregReason": "UE_INITIAL_REGISTRATION" });
        let path = format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}");
        let resp = nextgcore_amfd::namf_request_handler(
            SbiRequest::post(path)
                .with_json_body(&missing)
                .expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 400,
            "missing accessType must fail closed (400)"
        );

        // 404: unknown SUPI (never seeded).
        let unknown = "imsi-001019999999999";
        let full = json!({ "deregReason": "UE_INITIAL_REGISTRATION", "accessType": "3GPP_ACCESS" });
        let path2 = format!("/namf-callback/v1/{unknown}/dereg-notify");
        let resp2 = nextgcore_amfd::namf_request_handler(
            SbiRequest::post(path2).with_json_body(&full).expect("json"),
        )
        .await;
        assert_eq!(
            resp2.status, 404,
            "unknown SUPI must be 404 CONTEXT_NOT_FOUND"
        );
    }

    // ----- H3 finish: reverse-shape cross-decode pin + step-3 negatives ------
    //
    // Wave-6 H3 (TS 29.503 §5.3.2.3.2) implementation steps 2 & 3. Step 1
    // (strict-peer accept + resulting AmfUe/enqueue state) is proven above; the
    // tests below close:
    //   step 2 — the reverse-shape cross-decode pin: amfd's OWN
    //            `DeregistrationData` struct (namf_handler.rs:143) <-> udmd's
    //            serializer, BOTH directions, so a `deregReason`/`accessType`
    //            field-name or enum-string drift on EITHER side fails a test;
    //   step 3 — the negatives: a deregReason amfd's REAL handler rejects
    //            (-> 400 MANDATORY_IE_INCORRECT), and udmd logs-and-continues
    //            (a FAILING notification must not wedge re-registration).

    /// Canonical TS 29.503 §5.3.2.3.2 `DeregistrationReason` wire strings for
    /// amfd's OWN enum. The match is exhaustive so a renamed/added amfd variant
    /// forces this pin to be revisited — the compile-time half of the
    /// field-drift guard the H3 cross-decode step exists to provide.
    fn amfd_dereg_reason_wire(
        r: nextgcore_amfd::namf_handler::DeregistrationReason,
    ) -> &'static str {
        use nextgcore_amfd::namf_handler::DeregistrationReason as R;
        match r {
            R::UeInitialRegistration => "UE_INITIAL_REGISTRATION",
            R::UeRegistrationAreaChange => "UE_REGISTRATION_AREA_CHANGE",
            R::SubscriptionWithdrawn => "SUBSCRIPTION_WITHDRAWN",
            R::FiveGsToEpsMobility => "5GS_TO_EPS_MOBILITY",
            R::FiveGsToEpsMobilityUeInitialRegistration => {
                "5GS_TO_EPS_MOBILITY_UE_INITIAL_REGISTRATION"
            }
            R::ReregistrationRequired => "REREGISTRATION_REQUIRED",
            R::SmfContextTransferred => "SMF_CONTEXT_TRANSFERRED",
        }
    }

    /// Canonical TS 29.503 `AccessType` wire strings for amfd's OWN enum
    /// (exhaustive — same compile-time drift-guard rationale as above).
    fn amfd_access_type_wire(a: nextgcore_amfd::namf_handler::AccessType) -> &'static str {
        use nextgcore_amfd::namf_handler::AccessType as A;
        match a {
            A::ThreeGppAccess => "3GPP_ACCESS",
            A::NonThreeGppAccess => "NON_3GPP_ACCESS",
        }
    }

    /// H3 step 2 — reverse-shape cross-decode pin, BOTH directions:
    ///  (1) ENCODE: construct amfd's OWN `DeregistrationData` struct for a UE
    ///      that re-registered in a new AMF over 3GPP access, render it to its
    ///      canonical TS 29.503 wire strings, and assert it is field/value-
    ///      identical to udmd's production `build_dereg_notification_body()`;
    ///  (2) DECODE: feed udmd's production body through amfd's REAL handler and
    ///      assert it decodes to the semantics of that same struct
    ///      (reregistration required for UE_INITIAL_REGISTRATION).
    /// A field-name or enum-string drift on either side breaks one direction.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // guard held across handler await (see twin above)
    async fn test_dereg_notify_cross_decode_amfd_struct_and_udmd_body() {
        use nextgcore_amfd::namf_handler::{AccessType, DeregistrationData, DeregistrationReason};
        use nextgcore_sbi::message::SbiRequest;

        // Direction 1 (encode pin) — amfd's OWN struct rendered to the wire.
        let amfd_struct = DeregistrationData {
            dereg_reason: DeregistrationReason::UeInitialRegistration,
            access_type: AccessType::ThreeGppAccess,
        };
        let from_amfd_struct = json!({
            "deregReason": amfd_dereg_reason_wire(amfd_struct.dereg_reason),
            "accessType": amfd_access_type_wire(amfd_struct.access_type),
        });
        assert_eq!(
            from_amfd_struct,
            build_dereg_notification_body(UecmAccess::ThreeGpp, true),
            "amfd's DeregistrationData wire form must be field/value-identical to \
             udmd's emitted body (TS 29.503 §5.3.2.3.2 cross-decode pin)"
        );

        // Direction 2 (decode pin) — udmd's body through amfd's REAL handler.
        let supi = "imsi-001010000000396";
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_amfd::test_support::init_context();
        let ue_id = seed_amf_ue(supi, 60_103);
        // #2771: and neither reason of an AMF change has the UE signalled.
        for initial in [true, false] {
            let path = format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}");
            let req = SbiRequest::post(path)
                .with_json_body(&build_dereg_notification_body(
                    UecmAccess::ThreeGpp,
                    initial,
                ))
                .expect("json");
            let resp = nextgcore_amfd::namf_request_handler(req).await;
            assert_eq!(resp.status, 204, "amfd decodes udmd's body -> 204");
            let queued = drain_network_deregs_for(ue_id);
            assert_eq!(queued.len(), 1, "one deregistration enqueued");
            assert!(queued[0].local, "initial {initial}: local (amfd #602)");
        }
    }

    /// Decoder-discrimination pin: a non-initial reason amfd recognises
    /// (SUBSCRIPTION_WITHDRAWN) is accepted (204) and still enqueues a
    /// network-initiated dereg, but with `reregistration_required=false` —
    /// proving amfd's REAL decoder keys on the EXACT deregReason string, not a
    /// blanket accept (TS 23.502 §4.2.2.3.3: only UE_INITIAL_REGISTRATION asks
    /// the UE to re-register).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // guard held across handler await (see twin above)
    async fn test_dereg_notify_strict_peer_non_initial_reason_no_rereg() {
        use nextgcore_sbi::message::SbiRequest;
        let supi = "imsi-001010000000395";
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_amfd::test_support::init_context();
        let ue_id = seed_amf_ue(supi, 60_104);
        let body = json!({ "deregReason": "SUBSCRIPTION_WITHDRAWN", "accessType": "3GPP_ACCESS" });
        let path = format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}");
        let resp = nextgcore_amfd::namf_request_handler(
            SbiRequest::post(path).with_json_body(&body).expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 204,
            "a recognised non-initial reason is accepted"
        );
        let queued = drain_network_deregs_for(ue_id);
        assert_eq!(queued.len(), 1, "3GPP-access dereg is still enqueued");
        assert!(
            !queued[0].reregistration_required,
            "SUBSCRIPTION_WITHDRAWN must NOT set reregistration_required"
        );
    }

    /// H3 step 3 (first half) — a deregReason amfd's REAL handler does not
    /// recognise fails closed: 400 MANDATORY_IE_INCORRECT and NO dereg enqueued
    /// (TS 29.500 §5.2.7). Proves the accept above is discriminating, not a
    /// blanket 2xx.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // guard held across handler await (see twin above)
    async fn test_dereg_notify_strict_peer_rejects_unknown_reason() {
        use nextgcore_sbi::message::SbiRequest;
        let supi = "imsi-001010000000394";
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_amfd::test_support::init_context();
        let ue_id = seed_amf_ue(supi, 60_105);
        let body = json!({ "deregReason": "NOT_A_REAL_REASON", "accessType": "3GPP_ACCESS" });
        let path = format!("/namf-callback/v1/{supi}/dereg-notify/tok-{supi}");
        let resp = nextgcore_amfd::namf_request_handler(
            SbiRequest::post(path).with_json_body(&body).expect("json"),
        )
        .await;
        assert_eq!(
            resp.status, 400,
            "an unknown deregReason must fail closed (400)"
        );
        assert_eq!(
            problem_cause(&resp).as_deref(),
            Some("MANDATORY_IE_INCORRECT"),
            "unknown deregReason -> MANDATORY_IE_INCORRECT"
        );
        assert!(
            drain_network_deregs_for(ue_id).is_empty(),
            "a rejected notify must not enqueue a network-initiated dereg"
        );
    }

    /// A request of the SMF or SMSF `id`, known by its certificate.
    fn sent_by(id: &str, nf_type: &str) -> SbiRequest {
        SbiRequest {
            peer_cert_nf_instance_id: Some(id.to_string()),
            peer_cert_nf_types: vec![nf_type.to_string()],
            ..SbiRequest::default()
        }
    }

    /// Without an answer of the UDR nobody knows whose registration it is: it stays.
    #[tokio::test]
    async fn a_deregistration_needs_the_answer_of_the_udr() {
        for (status, told) in [(500, 502), (0, 504)] {
            let mock = Arc::new(MockUdr::new().with_get_status(status));
            let client = UdrClient::Mock(mock.clone());
            let (smf, smsf) = (sent_by("smf-0001", "SMF"), sent_by("smsf-1", "SMSF"));
            let (supi, access) = ("imsi-001010000027766", UecmAccess::ThreeGpp);
            for resp in [
                process_smf_deregistration(supi, "5", &smf, &client).await,
                process_smsf_deregistration(supi, &smsf, &client, access).await,
            ] {
                assert_eq!(resp.status, told, "{status}");
            }
            let deleted = |c: &UdrCall| matches!(c, UdrCall::CtxDelete { .. });
            assert!(!mock.calls().iter().any(deleted));
        }
    }

    /// The old SMF deregisters while the new one registers the same PDU session: the new
    /// registration stays, whichever is first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_deregistration_does_not_delete_a_new_registration() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000027767";
        let wait = std::time::Duration::from_millis;
        let mut new = valid_smf_body();
        new["smfInstanceId"] = "smf-0002".into();
        let old = sent_by("smf-0001", "SMF");
        for (register_after, deregister_after, status) in [(0, 60, 403), (60, 0, 204)] {
            let mut mock = MockUdr::new().with_stored("smf-registrations/5", valid_smf_body());
            mock.get_delay = wait(120);
            let mock = Arc::new(mock);
            let client = UdrClient::Mock(mock.clone());
            let registered = async {
                tokio::time::sleep(wait(register_after)).await;
                process_smf_registration(supi, "5", &new, &client).await
            };
            let deregistered = async {
                tokio::time::sleep(wait(deregister_after)).await;
                process_smf_deregistration(supi, "5", &old, &client).await
            };
            let (registered, deregistered) = tokio::join!(registered, deregistered);
            assert!(registered.is_success());
            assert_eq!(deregistered.status, status);
            assert_eq!(
                mock.stored_doc("smf-registrations/5").map(as_sent),
                Some(new.clone())
            );
        }
    }

    /// #2776: no UECM operation waits for a subscriber that never answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_silent_subscriber_holds_up_no_operation_2776() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let supi = "imsi-001010000027765";
        // It accepts the connection, and says nothing.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let callback = format!("http://{}/changed", silent.local_addr().unwrap());
        let sub = crate::context::UdmSdmSubscription::for_supi(supi, None, Some(callback), vec![]);
        let id = sub.id.clone();
        assert!(udm_self().read().unwrap().sdm_subscription_insert(sub));

        let client = UdrClient::Mock(Arc::new(MockUdr::new()));
        let access = UecmAccess::ThreeGpp;
        let update = json!({ "guami": valid_amf_body()["guami"], "pei": "imei-012345678901237" });
        let began = std::time::Instant::now();
        let statuses = [
            process_amf_registration(supi, &valid_amf_body(), &client, access).await,
            process_amf_registration_update(supi, &update, &anyone(), &client, access).await,
            process_smf_registration(supi, "5", &valid_smf_body(), &client).await,
            process_smf_deregistration(supi, "5", &anyone(), &client).await,
            process_amf_deregistration(supi, &client, access).await,
        ]
        .map(|answer| answer.status);
        let took = began.elapsed();
        assert_eq!(statuses, [201, 204, 201, 204, 204]);
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
        // The subscriber had all this time to be told: the first one is on its way.
        assert!(silent.accept().await.is_ok());
        udm_self().read().unwrap().sdm_subscription_remove(&id);
    }

    /// H3 step 3 (second half) — udmd logs-and-continues: a FAILING dereg
    /// notification to the old AMF must not wedge the new registration
    /// (TS 29.503 §5.3.2.2.2 best-effort). The old-AMF callback is mocked to
    /// return 500; udmd's re-registration must still complete (200) and the
    /// notification must have been attempted exactly once.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_reregistration_continues_when_dereg_notify_fails() {
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000393";
        let amf_a_uri =
            "http://amf-a.example.org:7777/namf-callback/v1/imsi-x/dereg-notify".to_string();
        let prior = json!({
            "amfInstanceId": "amf-a-0001",
            "deregCallbackUri": amf_a_uri,
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
            "ratType": "NR"
        });
        // The old-AMF dereg-notify callback FAILS (500).
        let mock = Arc::new(MockUdr::with_prior(prior).with_dereg_status(500));
        let client = UdrClient::Mock(mock.clone());

        let mut body_b = valid_amf_body();
        body_b["amfInstanceId"] = json!("amf-b-0002");
        body_b["deregCallbackUri"] =
            json!("http://amf-b.example.org:7777/namf-callback/v1/imsi-x/dereg-notify");
        let resp = process_amf_registration(supi, &body_b, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(
            resp.status, 200,
            "a failing dereg notification must NOT wedge re-registration"
        );
        assert_eq!(
            deregister_count(&mock.calls()),
            1,
            "the (failed) dereg notification was attempted exactly once"
        );
    }

    /// #83 WIRING: a real `process_amf_registration` must produce the SDM and EE
    /// notifications, not just the standalone producer.
    ///
    /// Written because revert-verification exposed the gap: removing the
    /// `notify_ue_context_change` call from this function left every notify test
    /// green, since they all called the producer directly. That is the recorded
    /// lesson that a tested helper leaves the wiring untested — the helper was
    /// covered nine ways and the one line that invokes it was not covered at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn amf_registration_notifies_sdm_and_ee_subscribers() {
        use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::Mutex as StdMutex;

        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Declared, not inherited: loopback plaintext stub (see notify.rs).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        crate::context::udm_context_init(1024, 4096);

        let supi = "imsi-001010000000883";
        let seen: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let (addr_listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), addr_listener);
        server
            .start(move |req: SReq| {
                let sink = Arc::clone(&sink);
                async move {
                    if let Some(b) = req.http.content.as_deref() {
                        if let Ok(v) = serde_json::from_str::<Value>(b) {
                            sink.lock().expect("sink").push(v);
                        }
                    }
                    SResp::with_status(204)
                }
            })
            .await
            .expect("stub callback starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let uri = format!("http://127.0.0.1:{}/cb", addr.port());

        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            // Clear anything a previous test left for this SUPI.
            for sub in context.sdm_subscriptions_for_supi(supi) {
                context.sdm_subscription_remove(&sub.id);
            }
            for sub in context.ee_subscriptions_for_supi(supi) {
                context.ee_subscription_remove(&sub.id);
            }
            context.sdm_subscription_insert(crate::context::UdmSdmSubscription::for_supi(
                supi,
                Some("nf-1".to_string()),
                Some(uri.clone()),
                vec![format!("/nudm-sdm/v2/{supi}/ue-context-in-amf-data")],
            ));
            context.ee_subscription_insert(crate::context::UdmEeSubscription::for_ue(
                supi,
                uri.clone(),
                json!({
                    "callbackReference": uri,
                    "monitoringConfigurations": { "1": { "eventType": "UE_REACHABILITY_FOR_DATA" } },
                })
                .to_string(),
            ));
        }

        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());
        let resp =
            process_amf_registration(supi, &valid_amf_body(), &client, UecmAccess::ThreeGpp).await;
        assert_eq!(
            resp.status, 201,
            "the registration itself must still succeed"
        );

        // Both notifications must have gone out as a consequence of the
        // registration, with no extra call from the test.
        let bodies = {
            let mut out = Vec::new();
            for _ in 0..100 {
                out = seen.lock().expect("sink").clone();
                if out.len() >= 2 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            out
        };
        assert_eq!(
            bodies.len(),
            2,
            "an AMF registration must notify both the SDM and the EE subscriber: {bodies:?}"
        );
        assert!(
            bodies.iter().any(|b| b["notifyItems"][0]["resourceId"]
                == format!("/nudm-sdm/v2/{supi}/ue-context-in-amf-data")),
            "no SDM ModificationNotification among {bodies:?}"
        );
        assert!(
            bodies
                .iter()
                .any(|b| b["reportList"][0]["eventType"] == "UE_REACHABILITY_FOR_DATA"),
            "no EE MonitoringReport among {bodies:?}"
        );

        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            for sub in context.sdm_subscriptions_for_supi(supi) {
                context.sdm_subscription_remove(&sub.id);
            }
            for sub in context.ee_subscriptions_for_supi(supi) {
                context.ee_subscription_remove(&sub.id);
            }
        }
    }

    /// #2791: a registration of a UE that is not reachable is not reported as reachability;
    /// the change of the AMF context is told as ever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_unreachable_ue_is_not_reported_as_reachable_2791() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::udm_context_init(1024, 4096);
        let (server, uri, seen) = ee_stub().await;
        for (n, (indicated, reported_too)) in [
            (None, true),
            (Some("REACHABLE"), true),
            (Some("NOT_REACHABLE"), false),
            (Some("UNKNOWN"), false),
        ]
        .into_iter()
        .enumerate()
        {
            let supi = format!("imsi-00101000002791{n}");
            {
                let ctx = udm_self();
                let context = ctx.read().expect("context");
                context.sdm_subscription_insert(crate::context::UdmSdmSubscription::for_supi(
                    &supi,
                    Some("nf-1".to_string()),
                    Some(uri.clone()),
                    vec![format!("/nudm-sdm/v2/{supi}/ue-context-in-amf-data")],
                ));
                let config = json!({ "1": { "eventType": "UE_REACHABILITY_FOR_DATA" } });
                let body = json!({ "callbackReference": uri, "monitoringConfigurations": config });
                context.ee_subscription_insert(crate::context::UdmEeSubscription::for_ue(
                    &supi,
                    uri.clone(),
                    body.to_string(),
                ));
            }
            let mut body = valid_amf_body();
            if let Some(indicated) = indicated {
                body["ueReachableInd"] = json!(indicated);
            }
            let client = UdrClient::Mock(Arc::new(MockUdr::new()));
            let resp = process_amf_registration(&supi, &body, &client, UecmAccess::ThreeGpp).await;
            assert_eq!(resp.status, 201);
            let expected = 1 + usize::from(reported_too);
            for _ in 0..100 {
                if posts(&seen) >= expected {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            // A window for one too many.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            assert_eq!(posts(&seen), expected, "{indicated:?}");
            assert_eq!(
                reported(&seen).len(),
                usize::from(reported_too),
                "{indicated:?}"
            );
            seen.lock().expect("sink").clear();
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            for sub in context.sdm_subscriptions_for_supi(&supi) {
                context.sdm_subscription_remove(&sub.id);
            }
            for sub in context.ee_subscriptions_for_supi(&supi) {
                context.ee_subscription_remove(&sub.id);
            }
        }
        server.stop().await.expect("stop");
    }

    /// A loopback stub consumer recording every body POSTed to it. The server is
    /// returned so the caller holds it: dropping it closes the listener.
    async fn ee_stub() -> (
        nextgcore_sbi::server::SbiServer,
        String,
        Arc<std::sync::Mutex<Vec<Value>>>,
    ) {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        let seen: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
        let sink = Arc::clone(&seen);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |req: nextgcore_sbi::message::SbiRequest| {
                let sink = Arc::clone(&sink);
                async move {
                    if let Some(v) = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|b| serde_json::from_str::<Value>(b).ok())
                    {
                        sink.lock().expect("sink").push(v);
                    }
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("stub starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        (server, format!("http://127.0.0.1:{}/ee", addr.port()), seen)
    }

    /// How many notifications `seen` received. A POST with an empty `reportList`
    /// is still a POST, and `reported` alone would not see it.
    fn posts(seen: &std::sync::Mutex<Vec<Value>>) -> usize {
        seen.lock().expect("sink").len()
    }

    /// The event types each recorded MonitoringReport body carries, in order.
    fn reported(seen: &std::sync::Mutex<Vec<Value>>) -> Vec<(String, String)> {
        seen.lock()
            .expect("sink")
            .iter()
            .flat_map(|b| b["reportList"].as_array().cloned().unwrap_or_default())
            .map(|r| {
                (
                    r["eventType"].as_str().unwrap_or("").to_string(),
                    r["referenceId"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect()
    }

    /// **#1438.** Nudm_EE delivers only the subscribed event types (TS 29.503
    /// §5.5.2.2, §6.4.6.2.3), driven end to end: subscriptions created through
    /// the real `handle_ee_subscribe` with real `EeSubscription` bodies, events
    /// raised by the real UECM AMF registration and deregistration, reports read
    /// off loopback consumers.
    ///
    /// - a LOSS_OF_CONNECTIVITY-only subscriber hears nothing on registration;
    /// - a UE_REACHABILITY_FOR_DATA-only subscriber hears nothing on deregistration;
    /// - a subscriber with both hears both, each report echoing its own
    ///   configuration key as `referenceId`;
    /// - a PDN_CONNECTIVITY_STATUS subscriber hears only the PDU session event;
    /// - a PATCH of `monitoringConfigurations` changes what is delivered.
    ///
    /// Every UECM operation awaits its notifications, and a delivery returns only
    /// after the consumer answered, so "nothing" is read right after the
    /// operation, with no sleep.
    ///
    /// Revert-verified: removing the `configurations_for` filter in
    /// `notify_ue_context_change` fails this test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn ee_subscribers_get_only_their_subscribed_event_types() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000001438";
        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            for sub in context.ee_subscriptions_for_supi(supi) {
                context.ee_subscription_remove(&sub.id);
            }
            for sub in context.sdm_subscriptions_for_supi(supi) {
                context.sdm_subscription_remove(&sub.id);
            }
        }

        let (_loc_srv, loc_uri, loc_seen) = ee_stub().await;
        let (_reach_srv, reach_uri, reach_seen) = ee_stub().await;
        let (_both_srv, both_uri, both_seen) = ee_stub().await;
        let (_pdn_srv, pdn_uri, pdn_seen) = ee_stub().await;
        let subscribe = |uri: &str, configs: Value| {
            let mut req = nextgcore_sbi::message::SbiRequest::post(format!(
                "/nudm-ee/v1/{supi}/ee-subscriptions"
            ));
            req.http.content = Some(
                json!({ "callbackReference": uri, "monitoringConfigurations": configs })
                    .to_string(),
            );
            req
        };
        let mut ids = Vec::new();
        for (uri, configs) in [
            (
                &loc_uri,
                json!({ "loc": { "eventType": "LOSS_OF_CONNECTIVITY" } }),
            ),
            (
                &reach_uri,
                json!({ "reach": { "eventType": "UE_REACHABILITY_FOR_DATA" } }),
            ),
            (
                &both_uri,
                json!({
                    "b-loc": { "eventType": "LOSS_OF_CONNECTIVITY" },
                    "b-reach": { "eventType": "UE_REACHABILITY_FOR_DATA" },
                }),
            ),
            (
                &pdn_uri,
                json!({ "pdn": { "eventType": "PDN_CONNECTIVITY_STATUS" } }),
            ),
        ] {
            let resp = crate::app::handle_ee_subscribe(
                supi,
                &crate::app::as_test_consumer(&subscribe(uri, configs)),
            )
            .await;
            assert_eq!(resp.status, 201);
            let body: Value =
                serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
            ids.push(
                body["eeSubscription"]["subscriptionId"]
                    .as_str()
                    .expect("id")
                    .to_string(),
            );
        }

        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());

        // Registration: reachable for data.
        let resp =
            process_amf_registration(supi, &valid_amf_body(), &client, UecmAccess::ThreeGpp).await;
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(resp.status, 201);
        let reach = ("UE_REACHABILITY_FOR_DATA".to_string(), "reach".to_string());
        assert_eq!(
            posts(&loc_seen),
            0,
            "LoC-only: no POST at all on registration"
        );
        assert_eq!(posts(&pdn_seen), 0, "PDN-only: no POST on registration");
        assert_eq!(reported(&reach_seen), vec![reach.clone()]);
        let b_reach = (
            "UE_REACHABILITY_FOR_DATA".to_string(),
            "b-reach".to_string(),
        );
        assert_eq!(reported(&both_seen), vec![b_reach.clone()]);
        assert_eq!((posts(&reach_seen), posts(&both_seen)), (1, 1));

        // Deregistration: loss of connectivity.
        let resp = process_amf_deregistration(supi, &client, UecmAccess::ThreeGpp).await;
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(resp.status, 204);
        let loc = ("LOSS_OF_CONNECTIVITY".to_string(), "loc".to_string());
        assert_eq!(reported(&loc_seen), vec![loc.clone()]);
        assert_eq!(
            reported(&reach_seen),
            vec![reach.clone()],
            "reachability-only: nothing on deregistration"
        );
        let b_loc = ("LOSS_OF_CONNECTIVITY".to_string(), "b-loc".to_string());
        assert_eq!(reported(&both_seen), vec![b_reach, b_loc]);
        assert_eq!(
            (
                posts(&loc_seen),
                posts(&reach_seen),
                posts(&both_seen),
                posts(&pdn_seen)
            ),
            (1, 1, 2, 0),
            "one POST per matching event, none to the others"
        );

        // A PDU session event (the SMF UECM triggers raise PDN_CONNECTIVITY_STATUS)
        // reaches only the PDN subscriber.
        crate::notify::notify_ue_context_change(supi, crate::notify::UeContextEvent::SmfRegistered)
            .await
            .delivered()
            .await;
        assert_eq!(
            reported(&pdn_seen),
            vec![("PDN_CONNECTIVITY_STATUS".to_string(), "pdn".to_string())]
        );
        assert_eq!(
            (posts(&loc_seen), posts(&reach_seen), posts(&both_seen)),
            (1, 1, 2),
            "nobody else hears a PDU session event"
        );

        // PATCH the LoC-only subscription to monitor reachability instead: the
        // next registration reaches it, under the new key.
        let mut req = nextgcore_sbi::message::SbiRequest::patch(format!(
            "/nudm-ee/v1/{supi}/ee-subscriptions/{}",
            ids[0]
        ));
        req.http.content = Some(
            json!([{
                "op": "replace",
                "path": "/monitoringConfigurations",
                "value": { "now-reach": { "eventType": "UE_REACHABILITY_FOR_DATA" } },
            }])
            .to_string(),
        );
        assert_eq!(
            crate::app::handle_ee_modify(supi, &ids[0], &crate::app::as_test_consumer(&req))
                .await
                .status,
            204
        );
        let resp =
            process_amf_registration(supi, &valid_amf_body(), &client, UecmAccess::ThreeGpp).await;
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(resp.status, 201);
        assert_eq!(
            reported(&loc_seen),
            vec![
                loc,
                (
                    "UE_REACHABILITY_FOR_DATA".to_string(),
                    "now-reach".to_string()
                )
            ]
        );
        assert_eq!(posts(&loc_seen), 2);

        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            for sub in context.ee_subscriptions_for_supi(supi) {
                context.ee_subscription_remove(&sub.id);
            }
        }
    }

    /// **#1438.** A monitoring configuration without its mandatory `eventType`
    /// (TS 29.503 §6.4.6.2.3) is refused at subscribe and at PATCH: it could
    /// never be matched, so accepting it would be a subscription to nothing that
    /// reports success.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn ee_configuration_without_event_type_is_refused() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000002438";
        let mut req = nextgcore_sbi::message::SbiRequest::post(format!(
            "/nudm-ee/v1/{supi}/ee-subscriptions"
        ));
        req.http.content = Some(
            json!({
                "callbackReference": "http://consumer.example.com/ee",
                "monitoringConfigurations": { "1": { "immediateFlag": true } },
            })
            .to_string(),
        );
        assert_eq!(
            crate::app::handle_ee_subscribe(supi, &crate::app::as_test_consumer(&req))
                .await
                .status,
            400
        );

        req.http.content = Some(
            json!({
                "callbackReference": "http://consumer.example.com/ee",
                "monitoringConfigurations": { "1": { "eventType": "LOSS_OF_CONNECTIVITY" } },
            })
            .to_string(),
        );
        let resp = crate::app::handle_ee_subscribe(supi, &crate::app::as_test_consumer(&req)).await;
        assert_eq!(resp.status, 201);
        let body: Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        let id = body["eeSubscription"]["subscriptionId"]
            .as_str()
            .expect("id")
            .to_string();
        // Every PATCH whose result monitors nothing is refused with create's
        // cause and leaves the stored subscription as it was: a configuration
        // with no eventType, or the map removed, emptied or not a map (M, 1..N,
        // TS 29.503 §6.4.6.2.2).
        for (label, ops) in [
            (
                "configuration without eventType",
                json!([{
                    "op": "replace",
                    "path": "/monitoringConfigurations",
                    "value": { "1": { "immediateFlag": true } },
                }]),
            ),
            (
                "map removed",
                json!([{ "op": "remove", "path": "/monitoringConfigurations" }]),
            ),
            (
                "map emptied",
                json!([{ "op": "replace", "path": "/monitoringConfigurations", "value": {} }]),
            ),
            (
                "map not an object",
                json!([{ "op": "replace", "path": "/monitoringConfigurations", "value": "x" }]),
            ),
        ] {
            let mut patch = nextgcore_sbi::message::SbiRequest::patch(format!(
                "/nudm-ee/v1/{supi}/ee-subscriptions/{id}"
            ));
            patch.http.content = Some(ops.to_string());
            let resp =
                crate::app::handle_ee_modify(supi, &id, &crate::app::as_test_consumer(&patch))
                    .await;
            assert_eq!(resp.status, 400, "{label}");
            assert!(
                resp.http
                    .content
                    .as_deref()
                    .unwrap_or("")
                    .contains("MANDATORY_IE_MISSING"),
                "{label}: create's cause, got {:?}",
                resp.http.content
            );
            let stored = {
                let ctx = udm_self();
                let context = ctx.read().expect("context");
                context.ee_subscription_find_by_id(&id).expect("stored")
            };
            assert_eq!(
                stored.monitoring_configurations,
                vec![crate::context::EeMonitoringConfiguration {
                    reference_id: "1".to_string(),
                    event_type: "LOSS_OF_CONNECTIVITY".to_string(),
                }],
                "{label}: a refused PATCH leaves the subscription as it was"
            );
        }
        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            context.ee_subscription_remove(&id);
        }
    }

    // ----- #84: the two AMF access registrations are separate resources ------

    /// A valid `AmfNon3GppAccessRegistration` (the 3GPP set plus `imsVoPs`).
    fn valid_non_3gpp_body() -> Value {
        let mut b = valid_amf_body();
        b["amfInstanceId"] = json!("amf-n3-0001");
        b["deregCallbackUri"] =
            json!("http://amf-n3.example.org:7777/namf-callback/v1/imsi-x/dereg-notify");
        b["ratType"] = json!("VIRTUAL");
        b["imsVoPs"] = json!("HOMOGENEOUS_SUPPORT");
        b
    }

    /// #84 gap 1, the load-bearing one: registering over non-3GPP access must
    /// not read, rewrite or delete the `amf-3gpp-access` record, and must not
    /// tell the 3GPP AMF anything at all.
    ///
    /// Revert check: hardcoding `UecmAccess::ThreeGpp` inside
    /// `process_amf_registration` (the pre-#84 behaviour, where
    /// `handle_amf_non3gpp_registration` called the 3GPP helper) fails the
    /// stored-3GPP-record assertion with AMF-N3's id.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn non_3gpp_registration_leaves_the_3gpp_record_intact() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000840";

        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());

        let three_gpp = valid_amf_body();
        let resp = process_amf_registration(supi, &three_gpp, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 201, "3GPP registration creates the resource");

        let non_3gpp = valid_non_3gpp_body();
        let resp = process_amf_registration(supi, &non_3gpp, &client, UecmAccess::Non3Gpp).await;
        assert_eq!(
            resp.status, 201,
            "the non-3GPP resource does not exist yet, so this is a CREATE — a 200 \
             would mean it found the 3GPP registration"
        );
        assert_eq!(
            resp.http.headers.get("location").map(String::as_str),
            Some(format!("/nudm-uecm/v1/{supi}/registrations/amf-non-3gpp-access").as_str()),
            "Location must name the non-3GPP resource"
        );

        // The 3GPP record is byte-identical to what was registered.
        assert_eq!(
            mock.stored_doc("amf-3gpp-access").map(as_sent).as_ref(),
            Some(&three_gpp),
            "the non-3GPP registration overwrote the 3GPP record"
        );
        assert_eq!(
            mock.stored_doc("amf-non-3gpp-access").map(as_sent).as_ref(),
            Some(&non_3gpp),
            "the non-3GPP registration must be stored under its own resource"
        );

        // Nothing addressed at the 3GPP resource after its own PUT, and the
        // 3GPP AMF was never told its registration ended.
        let calls = mock.calls();
        let three_gpp_writes = calls
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    UdrCall::CtxPut { resource, .. }
                        | UdrCall::CtxPatch { resource, .. }
                        | UdrCall::CtxDelete { resource, .. }
                        if resource == "amf-3gpp-access"
                )
            })
            .count();
        assert_eq!(
            three_gpp_writes, 1,
            "exactly one write to amf-3gpp-access (its own registration): {calls:?}"
        );
        assert_eq!(
            deregister_count(&calls),
            0,
            "a non-3GPP registration must not deregister the 3GPP AMF"
        );

        // Both cache slots are populated independently.
        let ctx = udm_self();
        let context = ctx.read().expect("context");
        let ue = context.ue_find_by_supi(supi).expect("UE cached");
        assert_eq!(ue.amf_instance_id.as_deref(), Some("amf-a-0001"));
        assert_eq!(ue.non_3gpp_amf_instance_id.as_deref(), Some("amf-n3-0001"));
    }

    /// #84 gap 1/2: a non-3GPP re-registration notifies the OLD NON-3GPP AMF,
    /// with `accessType: NON_3GPP_ACCESS`, and leaves the 3GPP AMF alone.
    ///
    /// Revert check: `build_dereg_notification_body` with `accessType` pinned to
    /// `3GPP_ACCESS` fails the accessType assertion — and that value is what
    /// makes amfd tear a live 3GPP registration down (see the strict-peer twin
    /// `test_dereg_notify_strict_peer_non_3gpp_no_enqueue`).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn non_3gpp_reregistration_notifies_the_non_3gpp_amf() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000841";

        let n3_old_uri = "http://amf-n3-old.example.org:7777/namf-callback/v1/imsi-x/dereg-notify";
        let mock = Arc::new(
            MockUdr::new()
                .with_stored(
                    "amf-3gpp-access",
                    json!({
                        "amfInstanceId": "amf-3gpp-live",
                        "deregCallbackUri": "http://amf-3gpp.example.org:7777/namf-callback/v1/imsi-x/dereg-notify",
                        "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
                        "ratType": "NR"
                    }),
                )
                .with_stored(
                    "amf-non-3gpp-access",
                    json!({
                        "amfInstanceId": "amf-n3-old",
                        "deregCallbackUri": n3_old_uri,
                        "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe01" },
                        "ratType": "VIRTUAL",
                        "imsVoPs": "HOMOGENEOUS_SUPPORT"
                    }),
                ),
        );
        let client = UdrClient::Mock(mock.clone());

        let resp =
            process_amf_registration(supi, &valid_non_3gpp_body(), &client, UecmAccess::Non3Gpp)
                .await;
        assert_eq!(resp.status, 200, "the non-3GPP resource existed -> update");

        let calls = mock.calls();
        assert_eq!(
            deregister_count(&calls),
            1,
            "exactly one dereg notification"
        );
        let (uri, body) = calls
            .iter()
            .find_map(|c| match c {
                UdrCall::DeregNotify { callback_uri, body } => {
                    Some((callback_uri.clone(), body.clone()))
                }
                _ => None,
            })
            .expect("a dereg notification was sent");
        assert_eq!(uri, n3_old_uri, "the OLD NON-3GPP AMF is the one notified");
        assert_eq!(
            body.get("accessType").and_then(|v| v.as_str()),
            Some("NON_3GPP_ACCESS"),
            "DeregistrationData must name the access that actually changed"
        );
        assert_eq!(
            mock.stored_doc("amf-3gpp-access")
                .and_then(|d| d["amfInstanceId"].as_str().map(String::from))
                .as_deref(),
            Some("amf-3gpp-live"),
            "the 3GPP registration is untouched"
        );
    }

    /// The non-3GPP schema additionally requires `imsVoPs`
    /// (TS 29.503 `AmfNon3GppAccessRegistration`), so a body that would be a
    /// valid 3GPP registration is refused here — and refused before any write.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn non_3gpp_registration_requires_ims_vo_ps() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());
        let resp = process_amf_registration(
            "imsi-001010000000842",
            &valid_amf_body(),
            &client,
            UecmAccess::Non3Gpp,
        )
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(
            problem_cause(&resp).as_deref(),
            Some("MANDATORY_IE_MISSING")
        );
        assert!(
            mock.calls()
                .iter()
                .all(|c| !matches!(c, UdrCall::CtxPut { .. })),
            "a rejected registration must not write to UDR"
        );
        // The same body IS valid for 3GPP access, so the refusal is about the
        // non-3GPP schema and not about the body being malformed in general.
        let resp = process_amf_registration(
            "imsi-001010000000842",
            &valid_amf_body(),
            &client,
            UecmAccess::ThreeGpp,
        )
        .await;
        assert_eq!(resp.status, 201);
    }

    // ----- #84 gap 2: the UECM read operations -------------------------------

    #[tokio::test]
    async fn get_amf_registration_returns_the_stored_record_per_access() {
        for access in [UecmAccess::ThreeGpp, UecmAccess::Non3Gpp] {
            let stored = json!({ "amfInstanceId": format!("amf-for-{}", access.amf_resource()) });
            let mock = Arc::new(MockUdr::new().with_stored(access.amf_resource(), stored.clone()));
            let client = UdrClient::Mock(mock.clone());

            let resp = process_amf_registration_get("imsi-1", &client, access).await;
            assert_eq!(resp.status, 200, "{} GET", access.amf_resource());
            let body: Value =
                serde_json::from_str(resp.http.content.as_deref().expect("body")).unwrap();
            assert_eq!(body, stored, "the stored record is returned verbatim");

            // The OTHER access is not registered, so its GET is a 404 — the read
            // must not fall through to the resource that happens to exist.
            let other = match access {
                UecmAccess::ThreeGpp => UecmAccess::Non3Gpp,
                UecmAccess::Non3Gpp => UecmAccess::ThreeGpp,
            };
            let resp = process_amf_registration_get("imsi-1", &client, other).await;
            assert_eq!(resp.status, 404, "{} GET", other.amf_resource());
            assert_eq!(
                problem_cause(&resp).as_deref(),
                Some("CONTEXT_NOT_FOUND"),
                "TS 29.503 Table 6.2.7.3-1"
            );
        }
    }

    /// A UDR fault on a UECM GET must NOT be reported as "not registered": a 404
    /// would tell a consumer the UE has no serving AMF when the truth is that
    /// the UDM could not find out — and a `(H)GMLC` acting on that answer stops
    /// looking for the UE.
    #[tokio::test]
    async fn a_udr_fault_on_a_uecm_get_is_502_not_404() {
        let mock = Arc::new(MockUdr::new().with_get_status(500));
        let client = UdrClient::Mock(mock);
        for resp in [
            process_amf_registration_get("imsi-1", &client, UecmAccess::ThreeGpp).await,
            process_amf_registration_get("imsi-1", &client, UecmAccess::Non3Gpp).await,
            process_smf_registrations_get("imsi-1", &client).await,
            process_smf_registration_get("imsi-1", "5", &client).await,
            process_location_info_get("imsi-1", &client).await,
            process_smsf_registration_get("imsi-1", &client, UecmAccess::ThreeGpp).await,
            process_ip_sm_gw_registration_get("imsi-1", &client).await,
        ] {
            assert_eq!(
                resp.status, 502,
                "a UDR 5xx must surface as 502, never as an empty-but-successful read"
            );
        }
    }

    #[tokio::test]
    async fn get_smf_registrations_wraps_the_udr_array_as_smf_registration_info() {
        let reg = valid_smf_body();
        let mock = Arc::new(MockUdr::new().with_stored("smf-registrations", json!([reg.clone()])));
        let client = UdrClient::Mock(mock);

        let resp = process_smf_registrations_get("imsi-1", &client).await;
        assert_eq!(resp.status, 200);
        let body: Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).unwrap();
        assert_eq!(
            body["smfRegistrationList"],
            json!([reg]),
            "TS 29.503 SmfRegistrationInfo wraps the list the UDR returns bare"
        );

        // minItems: 1 — an empty collection is not a representable answer.
        let mock = Arc::new(MockUdr::new().with_stored("smf-registrations", json!([])));
        let client = UdrClient::Mock(mock);
        let resp = process_smf_registrations_get("imsi-1", &client).await;
        assert_eq!(resp.status, 404, "an empty smfRegistrationList is a 404");
    }

    #[tokio::test]
    async fn get_individual_smf_registration_addresses_the_pdu_session() {
        let reg = valid_smf_body();
        let mock = Arc::new(MockUdr::new().with_stored("smf-registrations/5", json!(reg.clone())));
        let client = UdrClient::Mock(mock.clone());

        let resp = process_smf_registration_get("imsi-1", "5", &client).await;
        assert_eq!(resp.status, 200);
        let body: Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).unwrap();
        assert_eq!(body, reg);

        let resp = process_smf_registration_get("imsi-1", "6", &client).await;
        assert_eq!(resp.status, 404, "another PDU session is not this one");
    }

    /// `GetLocationInfo` is composed from the AMF registrations: one entry per
    /// serving AMF, with every access that AMF serves in its `accessTypeList`.
    #[tokio::test]
    async fn get_location_info_composes_one_entry_per_serving_amf() {
        let guami = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" });

        // Two different AMFs -> two entries, one access type each.
        let mock = Arc::new(
            MockUdr::new()
                .with_stored(
                    "amf-3gpp-access",
                    json!({ "amfInstanceId": "amf-a", "guami": guami }),
                )
                .with_stored("amf-non-3gpp-access", json!({ "amfInstanceId": "amf-b" })),
        );
        let client = UdrClient::Mock(mock);
        let resp = process_location_info_get("imsi-1", &client).await;
        assert_eq!(resp.status, 200);
        let body: Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).unwrap();
        let list = body["registrationLocationInfoList"]
            .as_array()
            .expect("list")
            .clone();
        assert_eq!(list.len(), 2, "two serving AMFs -> two entries: {list:?}");
        assert_eq!(list[0]["amfInstanceId"], "amf-a");
        assert_eq!(list[0]["accessTypeList"], json!(["3GPP_ACCESS"]));
        assert_eq!(list[0]["guami"], guami, "the GUAMI is carried when stored");
        assert_eq!(list[1]["amfInstanceId"], "amf-b");
        assert_eq!(list[1]["accessTypeList"], json!(["NON_3GPP_ACCESS"]));
        assert_eq!(body["supi"], "imsi-1");
        assert!(
            body.get("gpsi").is_none(),
            "no GPSI is known, so none is fabricated"
        );

        // ONE AMF serving both accesses -> ONE entry with both access types,
        // which is also what keeps the list inside maxItems: 2.
        let mock = Arc::new(
            MockUdr::new()
                .with_stored("amf-3gpp-access", json!({ "amfInstanceId": "amf-both" }))
                .with_stored(
                    "amf-non-3gpp-access",
                    json!({ "amfInstanceId": "amf-both" }),
                ),
        );
        let client = UdrClient::Mock(mock);
        let resp = process_location_info_get("imsi-1", &client).await;
        let body: Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).unwrap();
        let list = body["registrationLocationInfoList"].as_array().unwrap();
        assert_eq!(list.len(), 1, "one AMF -> one entry: {list:?}");
        assert_eq!(
            list[0]["accessTypeList"],
            json!(["3GPP_ACCESS", "NON_3GPP_ACCESS"])
        );

        // No registration at all -> 404 (TS 29.503 §5.3.2.5.9 step 2b).
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock);
        let resp = process_location_info_get("imsi-1", &client).await;
        assert_eq!(resp.status, 404);
    }

    #[tokio::test]
    async fn smsf_registration_round_trips_per_access() {
        for access in [UecmAccess::ThreeGpp, UecmAccess::Non3Gpp] {
            let mock = Arc::new(MockUdr::new());
            let client = UdrClient::Mock(mock.clone());

            // Mandatory IEs first: smsfInstanceId + plmnId.
            let resp = process_smsf_registration(
                "imsi-1",
                &json!({ "smsfInstanceId": "smsf-1" }),
                &client,
                access,
            )
            .await;
            assert_eq!(resp.status, 400, "plmnId is mandatory");

            let body = json!({
                "smsfInstanceId": "smsf-1",
                "plmnId": { "mcc": "001", "mnc": "01" }
            });
            let resp = process_smsf_registration("imsi-1", &body, &client, access).await;
            assert_eq!(resp.status, 201, "{}", access.smsf_resource());
            assert_eq!(
                resp.http.headers.get("location").map(String::as_str),
                Some(
                    format!(
                        "/nudm-uecm/v1/imsi-1/registrations/{}",
                        access.smsf_resource()
                    )
                    .as_str()
                )
            );

            let resp = process_smsf_registration_get("imsi-1", &client, access).await;
            assert_eq!(resp.status, 200, "the SMSF registration reads back");
            let got: Value =
                serde_json::from_str(resp.http.content.as_deref().expect("body")).unwrap();
            assert_eq!(as_sent(got), body);

            let resp = process_smsf_deregistration("imsi-1", &anyone(), &client, access).await;
            assert_eq!(resp.status, 204);
            let resp = process_smsf_registration_get("imsi-1", &client, access).await;
            assert_eq!(resp.status, 404, "deregistration removed it");
        }
    }

    #[tokio::test]
    async fn ip_sm_gw_registration_round_trips_and_requires_an_address() {
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());

        // anyOf: a registration naming no IP-SM-GW address routes nowhere.
        let resp =
            process_ip_sm_gw_registration("imsi-1", &json!({ "unriIndicator": true }), &client)
                .await;
        assert_eq!(resp.status, 400);
        assert_eq!(
            problem_cause(&resp).as_deref(),
            Some("MANDATORY_IE_MISSING")
        );

        for address in [
            json!({ "ipsmgwFqdn": "ipsmgw.example.org" }),
            json!({ "ipsmgwIpv4": "10.0.0.9" }),
            json!({ "ipSmGwMapAddress": "491721075423" }),
        ] {
            let mock = Arc::new(MockUdr::new());
            let client = UdrClient::Mock(mock.clone());
            let resp = process_ip_sm_gw_registration("imsi-1", &address, &client).await;
            assert_eq!(resp.status, 201, "{address} must be accepted");
            let resp = process_ip_sm_gw_registration_get("imsi-1", &client).await;
            assert_eq!(resp.status, 200);
            let got: Value =
                serde_json::from_str(resp.http.content.as_deref().expect("body")).unwrap();
            assert_eq!(got, address);
        }

        let resp = process_ip_sm_gw_deregistration("imsi-1", &client).await;
        assert_eq!(resp.status, 204);
    }

    // ----- #84 gap 3: spec deregistration -----------------------------------

    /// The HSS ends a registration (TS 29.503 §5.3.2.9.2, #2779): it stays with its
    /// `purgeFlag`, no AMF serves the UE any more, and the AMF is told the reason.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_hss_ends_a_registration_and_the_amf_is_told_2779() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000843";
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());
        let access = UecmAccess::ThreeGpp;
        let resource = access.amf_resource();
        let reason = json!({ "deregReason": "5GS_TO_EPS_MOBILITY" });
        let told = || {
            let calls = mock.calls().into_iter();
            calls
                .filter_map(|call| match call {
                    UdrCall::DeregNotify { callback_uri, body } => Some((callback_uri, body)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };

        let resp = process_dereg_amf(supi, &reason, &client).await;
        let cause = problem_cause(&resp);
        assert_eq!(
            (resp.status, cause.as_deref()),
            (404, Some("CONTEXT_NOT_FOUND"))
        );

        let register = process_amf_registration(supi, &valid_amf_body(), &client, access).await;
        assert_eq!(register.status, 201);
        let before = mock.stored_doc(resource).expect("registered");
        let resp = process_dereg_amf(supi, &json!({}), &client).await;
        let cause = problem_cause(&resp);
        assert_eq!(
            (resp.status, cause.as_deref()),
            (400, Some("MANDATORY_IE_MISSING"))
        );
        assert_eq!(mock.stored_doc(resource), Some(before.clone()));
        assert_eq!(told(), []);

        let mut purged = before;
        purged["purgeFlag"] = true.into();
        let body = json!({
            "deregReason": "5GS_TO_EPS_MOBILITY", "accessType": "3GPP_ACCESS",
        });
        let once = [(
            valid_amf_body()["deregCallbackUri"]
                .as_str()
                .unwrap()
                .into(),
            body,
        )];
        // The HSS may ask again, and the AMF purges after it released the UE.
        let purge = json!({ "guami": valid_amf_body()["guami"], "purgeFlag": true });
        for by_the_amf in [false, false, true] {
            let resp = if by_the_amf {
                process_amf_registration_update(supi, &purge, &anyone(), &client, access).await
            } else {
                process_dereg_amf(supi, &reason, &client).await
            };
            assert_eq!(resp.status, 204, "by the AMF: {by_the_amf}");
            assert_eq!(mock.stored_doc(resource), Some(purged.clone()));
            assert_eq!(told(), once);
        }

        // Nobody finds a serving AMF.
        let ue = udm_self().read().unwrap().ue_find_by_supi(supi);
        assert!(!ue.is_some_and(|ue| ue.is_amf_registered()));
        let other = json!({ "guami": valid_amf_body()["guami"], "pei": "imeisv-1234567890123456" });
        let resp = process_amf_registration_update(supi, &other, &anyone(), &client, access).await;
        assert_eq!(resp.status, 404, "a modification");
        let resp = process_location_info_get(supi, &client).await;
        assert_eq!(resp.status, 404, "the location");
        let prior = read_prior_amf_registration(supi, &client, access).await;
        assert!(prior.unwrap().is_none());

        // The next AMF registers; the one before was told already.
        let mut next = valid_amf_body();
        next["amfInstanceId"] = "amf-b-0002".into();
        next["deregCallbackUri"] = "http://amf-b.example.org:7777/dereg".into();
        let resp = process_amf_registration(supi, &next, &client, access).await;
        assert_eq!(resp.status, 201);
        assert_eq!(told(), once);
        let stored = mock.stored_doc(resource).expect("registered");
        assert_eq!(stored["amfInstanceId"], "amf-b-0002");
        assert!(!is_purged(&stored));
    }

    /// What an `SmfRegistration` needs (#2780, TS 29.503 Table 6.2.6.2.4-1), and that all of
    /// it comes back.
    #[tokio::test]
    async fn an_smf_registration_is_checked_and_returned_whole_2780() {
        let supi = "imsi-001010000002780";
        for (id, member, value, cause) in [
            (
                "5",
                "pduSessionId",
                json!(6),
                Some("MANDATORY_IE_INCORRECT"),
            ),
            (
                "5",
                "pduSessionId",
                json!("5"),
                Some("MANDATORY_IE_INCORRECT"),
            ),
            (
                "5",
                "pduSessionId",
                json!(5.5),
                Some("MANDATORY_IE_INCORRECT"),
            ),
            (
                "256",
                "pduSessionId",
                json!(256),
                Some("MANDATORY_IE_INCORRECT"),
            ),
            (
                "05",
                "pduSessionId",
                json!(5),
                Some("MANDATORY_IE_INCORRECT"),
            ),
            (
                "5",
                "pduSessionId",
                Value::Null,
                Some("MANDATORY_IE_MISSING"),
            ),
            ("5", "dnn", json!(""), Some("OPTIONAL_IE_INCORRECT")),
            ("5", "dnn", json!(7), Some("OPTIONAL_IE_INCORRECT")),
            ("0", "pduSessionId", json!(0), None),
            ("255", "pduSessionId", json!(255), None),
            ("5", "emergencyServices", json!(true), None),
        ] {
            let mock = Arc::new(MockUdr::new());
            let client = UdrClient::Mock(mock.clone());
            let mut body = valid_smf_body();
            body[member] = value;
            if member == "emergencyServices" {
                body.as_object_mut().unwrap().remove("dnn");
            }
            let resp = process_smf_registration(supi, id, &body, &client).await;
            assert_eq!(problem_cause(&resp).as_deref(), cause, "{id} {body}");
            let stored = mock.stored_doc(&smf_registration_resource(id));
            assert_eq!(resp.status, if cause.is_some() { 400 } else { 201 });
            assert_eq!(stored.is_some(), cause.is_none());
            if let Some(stored) = stored {
                let answer: Value =
                    serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
                assert_eq!(answer, stored);
                for (name, value) in body.as_object().unwrap() {
                    assert_eq!(&answer[name], value, "{name}");
                }
            }
        }
    }

    /// The `UeContextInSmfData` of each kind of registration (#2785, TS 29.503 §6.1.6.2.16).
    #[tokio::test]
    async fn the_smf_registrations_make_the_context_in_smf_data_2785() {
        let plmn = json!({ "mcc": "001", "mnc": "01" });
        let nssai = json!({ "sst": 1 });
        let registration = |id: u8, more: Value| {
            let mut doc = json!({
                "smfInstanceId": format!("smf-{id}"), "pduSessionId": id, "singleNssai": nssai,
                "plmnId": plmn, "deregCallbackUri": "http://smf.example.org/dereg",
                "registrationTime": "2026-12-26T10:00:00Z",
            });
            for (name, value) in more.as_object().unwrap() {
                doc[name] = value.clone();
            }
            doc
        };
        let session = |id: u8| {
            json!({
                "dnn": "internet", "smfInstanceId": format!("smf-{id}"), "plmnId": plmn,
                "singleNssai": nssai,
            })
        };
        let time = "2026-12-26T10:00:00Z";
        for (stored, expected) in [
            (json!([]), json!({})),
            (
                json!([
                    registration(5, json!({ "dnn": "internet" })),
                    registration(
                        6,
                        json!({ "dnn": "internet", "pgwFqdn": "pgw.example.org",
                        "pcfId": "pcf-1", "epdgInd": null })
                    ),
                    registration(7, json!({})),
                ]),
                json!({
                    "pduSessions": { "5": session(5), "6": session(6) },
                    "pgwInfo": [{ "dnn": "internet", "pgwFqdn": "pgw.example.org",
                        "plmnId": plmn, "pcfId": "pcf-1", "registrationTime": time }],
                }),
            ),
            (
                json!([registration(
                    8,
                    json!({ "emergencyServices": true,
                    "pgwFqdn": "sos.example.org", "pgwIpAddr": { "ipv4Addr": "10.0.0.8" } })
                )]),
                json!({ "emergencyInfo": { "smfInstanceId": "smf-8", "plmnId": plmn,
                    "pgwFqdn": "sos.example.org", "emergencyRegistrationTime": time } }),
            ),
            (
                json!([registration(
                    8,
                    json!({ "emergencyServices": true,
                    "pgwIpAddr": { "ipv4Addr": "10.0.0.8" } })
                )]),
                json!({ "emergencyInfo": { "smfInstanceId": "smf-8", "plmnId": plmn,
                    "pgwIpAddress": { "ipv4Addr": "10.0.0.8" },
                    "emergencyRegistrationTime": time } }),
            ),
            (
                json!([registration(8, json!({ "emergencyServices": true }))]),
                json!({}),
            ),
        ] {
            let mock = Arc::new(MockUdr::new());
            let resource = "smf-registrations".to_string();
            mock.stored.lock().unwrap().insert(resource, stored.clone());
            let data = ue_context_in_smf_data("imsi-1", &UdrClient::Mock(mock)).await;
            assert_eq!(data.expect("data"), expected, "{stored}");
        }
    }

    /// `purgeFlag: true` on the update PATCH is a deregistration
    /// (TS 29.503 §5.3.2.4.2) — the shape this repo's own AMF sends. Before #84
    /// it was acknowledged with 204 and patched into the stored document, so the
    /// UDM kept answering with a serving AMF that had released the UE.
    ///
    /// Revert check: dropping the `purgeFlag` branch makes the stored record
    /// survive and this test fails on the `is_none()` assertion.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn purge_flag_patch_deregisters_rather_than_patching() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000844";
        let mock = Arc::new(MockUdr::with_prior(valid_amf_body()));
        let client = UdrClient::Mock(mock.clone());

        let resp = process_amf_registration_update(
            supi,
            &json!({ "guami": valid_amf_body()["guami"], "purgeFlag": true }),
            &anyone(),
            &client,
            UecmAccess::ThreeGpp,
        )
        .await;
        assert_eq!(resp.status, 204);
        assert!(
            mock.stored_doc("amf-3gpp-access").is_none(),
            "purgeFlag must deregister the UE, not patch the flag into the record"
        );
        assert!(
            mock.calls().iter().any(|c| matches!(
                c,
                UdrCall::CtxDelete { resource, .. } if resource == "amf-3gpp-access"
            )),
            "the purge issues a UDR context-data DELETE"
        );
        // A purge on one access leaves the other alone.
        assert!(
            !mock.calls().iter().any(|c| matches!(
                c,
                UdrCall::CtxDelete { resource, .. } if resource == "amf-non-3gpp-access"
            )),
            "a 3GPP purge must not delete the non-3GPP registration"
        );
    }

    /// Deregistering one access keeps the other access's cached serving AMF, so
    /// the next re-registration on the surviving access still has an old AMF to
    /// notify.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn deregistering_one_access_keeps_the_other_cached() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::context::udm_context_init(1024, 4096);
        let supi = "imsi-001010000000845";
        let mock = Arc::new(MockUdr::new());
        let client = UdrClient::Mock(mock.clone());

        let _ =
            process_amf_registration(supi, &valid_amf_body(), &client, UecmAccess::ThreeGpp).await;
        let _ =
            process_amf_registration(supi, &valid_non_3gpp_body(), &client, UecmAccess::Non3Gpp)
                .await;

        let resp = process_amf_deregistration(supi, &client, UecmAccess::Non3Gpp).await;
        assert_eq!(resp.status, 204);

        let ctx = udm_self();
        let context = ctx.read().expect("context");
        let ue = context
            .ue_find_by_supi(supi)
            .expect("the UE survives a single-access deregistration");
        assert_eq!(
            ue.amf_instance_id.as_deref(),
            Some("amf-a-0001"),
            "the 3GPP serving AMF is still cached"
        );
        assert!(
            ue.non_3gpp_amf_instance_id.is_none(),
            "the deregistered access's slot is cleared"
        );
        drop(context);

        // Deregistering the remaining access drops the UE entirely.
        let resp = process_amf_deregistration(supi, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 204);
        let context = ctx.read().expect("context");
        assert!(
            context.ue_find_by_supi(supi).is_none(),
            "with neither access registered the UE context is dropped"
        );
    }
}
