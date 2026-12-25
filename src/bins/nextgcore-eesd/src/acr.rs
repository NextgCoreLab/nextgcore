//! Application Context Relocation (ACR) data model — eesd-07.
//!
//! Data types modelled from the 3GPP tables (attribute names, mandatory /
//! optional presence, JSON casing) rather than a bespoke shape:
//!
//! * `eees-appctxtreloc` (**TS 24.558 §6.5.5**): the EEC/EAS-triggered
//!   Determine / Initiate / Declare flow. Request bodies are
//!   [`AcrDetermReq`] (§6.5.5.2.2), [`AcrInitReq`] (§6.5.5.2.3) and
//!   [`AcrDecReq`] (§6.5.5.2.4). Success is **204 No Content** (no response
//!   body) per the API tables (§8.x), so there are no `*Resp` body types.
//! * `eees-eelmanagedacr` (**TS 29.558 §8.8**): [`EELACRReq`] (§8.8.6.2.2) /
//!   [`EELACRResp`] (§8.8.6.2.3).
//! * `eees-acrstatus-update` (**TS 29.558 §8.9**): [`ACRUpdateData`]
//!   (§8.9.6.2.2), with [`ACRDataStatus`] (§8.9.6.2.3) as the optional
//!   response body.
//!
//! Rarely-used attributes whose data types live in other specs (e.g.
//! `ExpectedLocationArea`, `TunnelInfo`, `RouteToLocation`, `EasCharacteristics`)
//! are carried as passthrough JSON ([`serde_json::Value`]) so
//! the wire representation is preserved without fabricating a local structure;
//! full local models for those are a follow-up.
//!
//! The EES maintains a per-UE ACR state machine (see [`AcrStatus`]) whose
//! transitions are `DETERMINED` → `INITIATED` → `COMPLETED` (or `FAILED`),
//! held in `EesContext::acr_states`. Notifications to EAS/EEC endpoints are
//! STUB (logged, no live peer).

use serde::{Deserialize, Serialize};

use crate::types::EndPoint;

// ---------------------------------------------------------------------------
// Shared sub-types (TS 24.558 §6.5.5)
// ---------------------------------------------------------------------------

/// `AcrParameters` (TS 24.558 §6.5.5.2.7) — ACR parameters specific to an ACR
/// request initiated for service-continuity planning.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AcrParameters {
    /// Predicted expiration time of the current EAS's usefulness (DateTime,
    /// optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predict_exp_time: Option<String>,
}

/// `AcrModificationParams` (TS 24.558 §6.5.5.2.8) — parameters for an ACR
/// modification request. Per the spec the endpoints and `acrParams` "shall be
/// present although they are not specified as mandatory due to backward
/// compatibility reasons".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AcrModificationParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s_eas_endpoint: Option<EndPoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t_eas_endpoint: Option<EndPoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr_params: Option<AcrParameters>,
}

/// `EecCtxtReloc` (TS 24.558 §6.5.5.2.5) — EEC context relocation information.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EecCtxtReloc {
    /// EEC context identifier (mandatory).
    pub eec_ctxt_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s_ees_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s_eec_endpoint: Option<EndPoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t_ees_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t_eec_endpoint: Option<EndPoint>,
}

/// ACR status — the progression through the relocation state machine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AcrStatus {
    /// T-EAS selected; ACR not yet initiated.
    Determined,
    /// ACR in progress (Initiate accepted by the EES).
    Initiated,
    /// ACR successfully completed; T-EAS is now the serving EAS.
    Completed,
    /// ACR aborted or rolled back.
    Failed,
}

impl AcrStatus {
    /// `DETERMINED` or `INITIATED`: the ACR has no ACT result yet.
    pub fn in_progress(&self) -> bool {
        matches!(self, AcrStatus::Determined | AcrStatus::Initiated)
    }

    /// `COMPLETED` or `FAILED`: the ACR has its ACT result.
    pub fn is_terminal(&self) -> bool {
        matches!(self, AcrStatus::Completed | AcrStatus::Failed)
    }
}

// ---------------------------------------------------------------------------
// eees-appctxtreloc: Determine / Initiate / Declare (TS 24.558 §6.5.5)
// ---------------------------------------------------------------------------

/// `AcrDetermReq` (TS 24.558 §6.5.5.2.2) — body of `Determine`
/// (`POST .../eees-appctxtreloc/v1/determine`).
///
/// Required IEs (OpenAPI): `requestorId`, `sEasEndpoint`. `ueId` "shall be
/// present although it is not specified as mandatory due to backward
/// compatibility reasons", hence modelled as optional.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AcrDetermReq {
    /// Identifier of the EEC or EAS sending the request (mandatory).
    pub requestor_id: String,
    /// Endpoint of the selected S-EAS (mandatory).
    pub s_eas_endpoint: EndPoint,
    /// UE identifier (GPSI); SHALL be present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_id: Option<String>,
    /// Application identifier of the EAS (e.g. FQDN/URI), optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_id: Option<String>,
    /// Identifier of the AC, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ac_id: Option<String>,
    /// Predicted/expected UE location or service area (ExpectedLocationArea);
    /// passthrough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_loc_area: Option<serde_json::Value>,
    /// Target tunnel information (TunnelInfo); passthrough.
    #[serde(rename = "tunnel_Info", skip_serializing_if = "Option::is_none")]
    pub tunnel_info: Option<serde_json::Value>,
}

/// `AcrInitReq` (TS 24.558 §6.5.5.2.3) — body of `Initiate`
/// (`POST .../eees-appctxtreloc/v1/initiate`).
///
/// Required IEs (OpenAPI): `requestorId`, `tEasEndpoint`, `easNotifInd`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AcrInitReq {
    /// Identifier of the EEC sending the request (mandatory).
    pub requestor_id: String,
    /// Endpoint of the T-EAS (mandatory).
    pub t_eas_endpoint: EndPoint,
    /// Whether the EAS should be notified about the need for ACR
    /// (mandatory; default false).
    #[serde(default)]
    pub eas_notif_ind: bool,
    /// UE identifier (GPSI); SHALL be present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_id: Option<String>,
    /// Application identifier of the EAS, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_id: Option<String>,
    /// Identifier of the AC, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ac_id: Option<String>,
    /// Endpoint of the S-EAS; conditional (present when `easNotifInd` or
    /// `prevEasNotifInd` is true).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s_eas_endpoint: Option<EndPoint>,
    /// Endpoint of the previous T-EAS; conditional (present when re-sending to
    /// cancel a previous ACR).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_t_eas_endpoint: Option<EndPoint>,
    /// Whether the EAS should be notified about ACR cancellation; conditional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_eas_notif_ind: Option<bool>,
    /// T-EAS DNAI / N6 routing (RouteToLocation); passthrough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_req: Option<serde_json::Value>,
    /// Simultaneous-connectivity inactivity time guidance (DurationSec).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sim_inact_time: Option<i64>,
    /// EEC context relocation information, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eec_ctxt_reloc: Option<EecCtxtReloc>,
    /// Predicted/expected UE location or service area; passthrough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_loc_area: Option<serde_json::Value>,
    /// Service-continuity ACR parameters, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr_params: Option<AcrParameters>,
    /// ACR modification parameters, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr_modification_params: Option<AcrModificationParams>,
    /// EAS bundle information (EASBundleInfo); passthrough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_bundle_info: Option<serde_json::Value>,
    /// T-EAS endpoints for the EAS bundle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t_eas_end_point_bundle_list: Option<Vec<EndPoint>>,
    /// List of UE identifiers (EdgeApp_3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_ids: Option<Vec<String>>,
    /// List of predicted/expected location areas (EdgeApp_3); passthrough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_loc_areas: Option<Vec<serde_json::Value>>,
}

/// `AcrDecReq` (TS 24.558 §6.5.5.2.4) — body of `Declare`
/// (`POST .../eees-appctxtreloc/v1/declare`).
///
/// Required IEs (OpenAPI): `ueId`, `tEasId`, `tEasEndpoint`. `requestorId`
/// SHALL be included but is not mandatory for backward compatibility.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AcrDecReq {
    /// UE identifier (GPSI) (mandatory).
    pub ue_id: String,
    /// Target EAS identifier — the new serving EAS (mandatory).
    pub t_eas_id: String,
    /// Endpoint of the T-EAS (mandatory).
    pub t_eas_endpoint: EndPoint,
    /// Identifier of the AC, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ac_id: Option<String>,
    /// Identifier of the EAS sending the request; SHALL be included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requestor_id: Option<String>,
    /// Predicted/expected UE location or service area; passthrough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_loc_area: Option<serde_json::Value>,
    /// EAS bundle information (EASBundleInfo); passthrough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eas_bundle_info: Option<serde_json::Value>,
    /// T-EAS endpoints for the EAS bundle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t_eas_end_point_bundle_list: Option<Vec<EndPoint>>,
    /// List of UE identifiers in the application group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_grp_ue_ids: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// eees-eelmanagedacr: EEL-managed ACR request (TS 29.558 §8.8)
// ---------------------------------------------------------------------------

/// `EELACRReq` (TS 29.558 §8.8.6.2.2) — body of `Eees_EELManagedACR_Request`
/// (`POST .../eees-eelmanagedacr/v1/eel-managed-acr`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EELACRReq {
    /// UE identifier in the form of a GPSI (mandatory).
    pub ue_id: String,
    /// Set of EAS characteristics used to determine the required EASs
    /// (mandatory, 1..N; EasCharacteristics passthrough).
    pub eas_characs: Vec<serde_json::Value>,
    /// URI via which the Application Context can be accessed for ACT, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_ctxt_store_addr: Option<String>,
    /// Supported features, conditional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supp_feat: Option<String>,
}

/// `EELACRResp` (TS 29.558 §8.8.6.2.3) — response body of
/// `Eees_EELManagedACR_Request`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct EELACRResp {
    /// URI via which the Application Context can be accessed for ACT
    /// (included if not received in the request).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_ctxt_store_addr: Option<String>,
    /// Negotiated supported features.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supp_feat: Option<String>,
}

/// `ACTStatusSubsc` (`TS29558_Eees_EELManagedACR.yaml`, `ACTStatusSubsc`) — a
/// subscription to ACT status reporting (#106, TS 29.558 §5.11).
///
/// The EEL-managed ACR API served only `request-eelacr`; its subscription
/// resource did not exist and this type had no counterpart in the tree, so
/// `/subscriptions` and `/subscriptions/{subscriptionId}` fell through to 404.
///
/// Required: `easId`, `notificationUri`. The server-minted `subscriptionId` is
/// **not** a member of the schema — it is the store key, conveyed in the
/// `Location` header, exactly as `ACInfoSubscription` does.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ACTStatusSubsc {
    /// Identifier of the service consumer (REQUIRED).
    pub eas_id: String,
    /// Callback root for ACT status notifications (REQUIRED). The notification
    /// is POSTed to `{notificationUri}/act-status` — the callback path the yaml
    /// declares, not the bare URI.
    pub notification_uri: String,
    /// Supported features.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supp_feat: Option<String>,
}

/// The callback sub-path the yaml appends to `notificationUri` for an ACT status
/// notification (`'{$request.body#/notificationUri}/act-status'`).
///
/// Spelled here as a constant because getting it wrong is invisible in-process:
/// a notification POSTed to the bare `notificationUri` would be accepted by this
/// tree's own test consumers and rejected by a conformant one.
pub const ACT_STATUS_CALLBACK_SUFFIX: &str = "/act-status";

/// `ACTStatusNotif` (`TS29558_Eees_EELManagedACR.yaml`) — the ACT status
/// notification body. Required: `subscriptionId`, `actStatus`.
///
/// `actStatus` is an `ACTResult` (`TS29558_Eees_ACRStatusUpdate.yaml`), an
/// open enumeration of `SUCCESSFUL` / `FAILED` — carried as a `String` so a
/// forward-compatible value from a future release round-trips rather than
/// failing the parse.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ACTStatusNotif {
    /// Subscription identifier (REQUIRED).
    pub subscription_id: String,
    /// Result of the ACT (REQUIRED): `SUCCESSFUL` or `FAILED`.
    pub act_status: String,
}

/// `ACTResult` value for a successful ACT.
pub const ACT_RESULT_SUCCESSFUL: &str = "SUCCESSFUL";
/// `ACTResult` value for a failed ACT.
pub const ACT_RESULT_FAILED: &str = "FAILED";

// ---------------------------------------------------------------------------
// eees-acrstatus-update: ACR status update (TS 29.558 §8.9)
// ---------------------------------------------------------------------------

/// `ACRUpdateData` (TS 29.558 §8.9.6.2.2) — body of
/// `Eees_ACRStatusUpdate_Request`
/// (`POST .../eees-acrstatus-update/v1/update`).
///
/// At least one of `actResultInfo`, `e3SubscIds` or `e3NotificationUri` shall
/// be present (NOTE).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ACRUpdateData {
    /// Application identifier of the service consumer (EAS/EES) sending the
    /// request (mandatory).
    pub eas_id: String,
    /// Identifier of the concerned AC, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ac_id: Option<String>,
    /// Status of ACT (success/failure and related info); conditional.
    /// #2319: typed, so its mandatory `ueId` and `easEndPoint` are enforced
    /// (it was passthrough JSON, and only `actResult` was ever read).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act_result_info: Option<ACTResultInfo>,
    /// List of EDGE-3 subscription identifiers; conditional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e3_subsc_ids: Option<Vec<String>>,
    /// Updated notification URI for EDGE-3 subscriptions; conditional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e3_notification_uri: Option<String>,
}

/// `ACTResultInfo` (`TS29558_Eees_ACRStatusUpdate.yaml:132-149`) — the result
/// of the ACT and what identifies its ACR. `actResult`, `ueId` and
/// `easEndPoint` are mandatory: TS 23.558 §8.8.3.8 step 2, "When the ACR
/// status update request message of step 1 includes the ACT result, it shall
/// also include the UEID and endpoint information of the other EAS involved in
/// the ACT. The EES uses UEID and EAS endpoint information to identify the
/// corresponding ACR."
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ACTResultInfo {
    /// `ACTResult` (open enumeration: `SUCCESSFUL`, `FAILED`).
    pub act_result: String,
    /// `ACTFailureCause` (open enumeration: `ACR_CANCELLATION`, `OTHER`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act_failure_cause: Option<String>,
    /// `AppGroupInfo` (passthrough).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_grp_info: Option<serde_json::Value>,
    /// GPSI of the UE whose application context was transferred.
    pub ue_id: String,
    /// Endpoint of the OTHER EAS in the ACT: the T-EAS when the S-EAS reports,
    /// the S-EAS when the T-EAS does.
    pub eas_end_point: EndPoint,
}

/// `ACTFailureCause` value: the ACT failed because the ACR was cancelled. The
/// T-EES then removes the transferred EEC context (TS 23.558 §8.8.3.8 step 2).
pub const ACT_FAILURE_ACR_CANCELLATION: &str = "ACR_CANCELLATION";

/// `E3SubscsStatus` values (TS 29.558 §8.9.6.3.4; open enumeration).
pub const E3_SUBSCS_STATUS_SUCCESSFUL: &str = "SUCCESSFUL";
pub const E3_SUBSCS_STATUS_FAILED: &str = "FAILED";

/// `ACRDataStatus` (TS 29.558 §8.9.6.2.3) — optional response body of
/// `Eees_ACRStatusUpdate_Request`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ACRDataStatus {
    /// Status of the initialization of EDGE-3 subscriptions (E3SubscsStatus:
    /// `SUCCESSFUL`/`FAILED`).
    pub e3_subscs_status: String,
    /// Updated list of EDGE-3 subscription identifiers, optional.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e3_subsc_ids: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// ACR state machine (stored in EesContext::acr_states)
// ---------------------------------------------------------------------------

/// Per-UE ACR relocation state maintained by the EES.
///
/// Keyed (in `acr_states`) by the UE identity where available, else the
/// requestor (see [`acr_ue_key`]). The `eees-acrstatus-update` path finds the
/// UE's ACR by `ueId` and EAS endpoint (#2319); it records one only as the
/// T-EES of an ACR whose EEC context was transferred to it (R1 M1, see
/// `EesContext::acr_status_update`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AcrState {
    pub requestor_id: Option<String>,
    pub ue_id: Option<String>,
    pub eas_id: Option<String>,
    pub s_eas_endpoint: Option<EndPoint>,
    pub t_eas_id: Option<String>,
    pub t_eas_endpoint: Option<EndPoint>,
    pub status: Option<AcrStatus>,
    /// ACR parameters (`predictExpTime`) received via `eees-acr-param`
    /// `POST /send-acrparamsinfo` (D4); `None` until such a push arrives.
    pub acr_params: Option<AcrParameters>,
    /// The `cntxId`s of the EEC contexts transferred to this EES for this
    /// ACR, which make it the ACR's T-EES. `None` on the EES that determined
    /// or initiated the ACR (its S-EES, or both ends when the EES does not
    /// change): no context was transferred to it, so it has none to remove.
    pub transferred_cntx_ids: Option<Vec<String>>,
    /// The `cntxId`s of the UE's EEC contexts this EES held when it ran this
    /// ACR as its S-EES (determine, initiate, declare or EEL-managed ACR).
    /// They are the UE's live contexts, the source of this ACR, so they
    /// cannot be the transferred context of an ACR reported later (R4 sweep:
    /// a retransmitted S-EAS report in a ping-pong A->B->A would otherwise
    /// tie the context from A->B and, on cancellation, delete it). They
    /// count as claimed and are never removed by a cancellation.
    pub held_cntx_ids: Option<Vec<String>>,
    /// The key this record was moved off (`ue:<UE>` or the ACR parameters
    /// key) to make room for another ACR of the same UE or EEC; `None` for a
    /// record at its own key. Bounds what is kept (`prune_acr_archive`).
    pub archived_from: Option<String>,
    /// When the ACR got its result, as an EES-wide sequence number (0 while
    /// in progress): the oldest finished records are the first pruned.
    pub finished_seq: u64,
    /// #3038: the verified consumer whose request made this record, for its share of the
    /// store. `None` without a verified identity.
    pub stored_by: Option<String>,
    /// When the record was last written, in seconds of the epoch: its lifetime counts
    /// from here.
    pub stored_at: i64,
}

/// Error outcomes from ACR context operations.
#[derive(Debug, PartialEq, Eq)]
pub enum AcrContextError {
    /// S-EAS is not registered with the EES → 404.
    SEasNotFound,
    /// No eligible T-EAS found in the registered pool → 503.
    NoTEasAvailable,
    /// No place for another ACR record (#3038) → 507.
    Capacity,
    /// Internal lock failure → 500.
    Internal,
}

/// R5-M2: the `acr_states` key of the record ACR parameters
/// (`send-acrparamsinfo`) make at a T-EES. An ACR's identity includes its ACID
/// (TS 23.558 §8.8.2.4 step 2; `ACRParamsInfo.acId` is mandatory), so two ACs
/// of one EEC relocating at once keep two records.
pub fn acr_params_key(eec_id: &str, ac_id: &str) -> String {
    format!("req:{eec_id}#ac:{ac_id}")
}

/// Build the `acr_states` map key for a UE-scoped ACR record: the GPSI when
/// present, otherwise the requestor identity.
pub fn acr_ue_key(ue_id: Option<&str>, requestor_id: Option<&str>) -> String {
    match (ue_id, requestor_id) {
        (Some(u), _) if !u.trim().is_empty() => format!("ue:{u}"),
        (_, Some(r)) if !r.trim().is_empty() => format!("req:{r}"),
        _ => "acr:unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- AcrDetermReq (TS 24.558 §6.5.5.2.2) --------------------------------

    /// Spec-minimal body round-trips: required `requestorId` + `sEasEndpoint`.
    #[test]
    fn test_acr_determ_req_roundtrip() {
        let body = r#"{
            "requestorId":"eec1.example.com",
            "sEasEndpoint":{"fqdn":"eas-s.edge.example.com"},
            "ueId":"imsi-999700000000001",
            "easId":"eas-s.example.com"
        }"#;
        let req: AcrDetermReq = serde_json::from_str(body).expect("deserializes");
        assert_eq!(req.requestor_id, "eec1.example.com");
        assert_eq!(
            req.s_eas_endpoint.fqdn.as_deref(),
            Some("eas-s.edge.example.com")
        );
        assert_eq!(req.ue_id.as_deref(), Some("imsi-999700000000001"));
        let back = serde_json::to_string(&req).unwrap();
        assert!(back.contains(r#""requestorId":"eec1.example.com""#));
        assert!(back.contains(r#""sEasEndpoint""#));
    }

    /// Missing mandatory `requestorId` fails to deserialize → handler maps 400.
    #[test]
    fn test_acr_determ_req_missing_requestor_id_fails() {
        let body = r#"{"sEasEndpoint":{"fqdn":"eas-s"}}"#;
        assert!(serde_json::from_str::<AcrDetermReq>(body).is_err());
    }

    /// Missing mandatory `sEasEndpoint` fails to deserialize.
    #[test]
    fn test_acr_determ_req_missing_s_eas_endpoint_fails() {
        let body = r#"{"requestorId":"eec1"}"#;
        assert!(serde_json::from_str::<AcrDetermReq>(body).is_err());
    }

    /// `tunnel_Info` keeps its exact (non-camelCase) spec attribute name.
    #[test]
    fn test_acr_determ_req_tunnel_info_name() {
        let req = AcrDetermReq {
            requestor_id: "eec1".into(),
            s_eas_endpoint: EndPoint {
                fqdn: Some("eas-s".into()),
                ..Default::default()
            },
            ue_id: None,
            eas_id: None,
            ac_id: None,
            expected_loc_area: None,
            tunnel_info: Some(serde_json::json!({"anchor":"upf1"})),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(
            json.contains(r#""tunnel_Info""#),
            "must serialize as tunnel_Info: {json}"
        );
        assert!(!json.contains("tunnelInfo"));
    }

    // ---- AcrInitReq (TS 24.558 §6.5.5.2.3) ----------------------------------

    /// Required `requestorId` + `tEasEndpoint` + `easNotifInd` round-trip.
    #[test]
    fn test_acr_init_req_roundtrip() {
        let body = r#"{
            "requestorId":"eec1",
            "tEasEndpoint":{"fqdn":"eas-t.edge.example.com"},
            "easNotifInd":true,
            "ueId":"imsi-999700000000001"
        }"#;
        let req: AcrInitReq = serde_json::from_str(body).unwrap();
        assert_eq!(req.requestor_id, "eec1");
        assert_eq!(
            req.t_eas_endpoint.fqdn.as_deref(),
            Some("eas-t.edge.example.com")
        );
        assert!(req.eas_notif_ind);
    }

    /// Missing mandatory `tEasEndpoint` fails to deserialize.
    #[test]
    fn test_acr_init_req_missing_t_eas_endpoint_fails() {
        let body = r#"{"requestorId":"eec1","easNotifInd":false}"#;
        assert!(serde_json::from_str::<AcrInitReq>(body).is_err());
    }

    /// `easNotifInd` defaults to false when omitted (documented default).
    #[test]
    fn test_acr_init_req_eas_notif_ind_defaults_false() {
        let body = r#"{"requestorId":"eec1","tEasEndpoint":{"fqdn":"eas-t"}}"#;
        let req: AcrInitReq = serde_json::from_str(body).unwrap();
        assert!(!req.eas_notif_ind);
    }

    // ---- AcrDecReq (TS 24.558 §6.5.5.2.4) -----------------------------------

    /// Required `ueId` + `tEasId` + `tEasEndpoint` round-trip.
    #[test]
    fn test_acr_dec_req_roundtrip() {
        let body = r#"{
            "ueId":"imsi-999700000000001",
            "tEasId":"eas-t.example.com",
            "tEasEndpoint":{"fqdn":"eas-t.edge.example.com"},
            "requestorId":"eas-s.example.com"
        }"#;
        let req: AcrDecReq = serde_json::from_str(body).unwrap();
        assert_eq!(req.ue_id, "imsi-999700000000001");
        assert_eq!(req.t_eas_id, "eas-t.example.com");
        assert_eq!(
            req.t_eas_endpoint.fqdn.as_deref(),
            Some("eas-t.edge.example.com")
        );
        assert_eq!(req.requestor_id.as_deref(), Some("eas-s.example.com"));
    }

    /// Missing mandatory `tEasId` fails to deserialize.
    #[test]
    fn test_acr_dec_req_missing_t_eas_id_fails() {
        let body = r#"{"ueId":"imsi-1","tEasEndpoint":{"fqdn":"eas-t"}}"#;
        assert!(serde_json::from_str::<AcrDecReq>(body).is_err());
    }

    // ---- AcrParameters (TS 24.558 §6.5.5.2.7) -------------------------------

    /// `AcrParameters` carries only `predictExpTime`.
    #[test]
    fn test_acr_parameters_predict_exp_time() {
        let p = AcrParameters {
            predict_exp_time: Some("2026-07-01T12:00:00Z".into()),
        };
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains(r#""predictExpTime":"2026-07-01T12:00:00Z""#));
        let back: AcrParameters = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        // Empty object is valid (all-optional).
        assert_eq!(
            serde_json::to_string(&AcrParameters::default()).unwrap(),
            "{}"
        );
    }

    // ---- EELACRReq (TS 29.558 §8.8.6.2.2) -----------------------------------

    /// Required `ueId` + `easCharacs` round-trip.
    #[test]
    fn test_eel_acr_req_roundtrip() {
        let body = r#"{
            "ueId":"imsi-999700000000001",
            "easCharacs":[{"easId":"eas-t"}],
            "appCtxtStoreAddr":"https://store.example.com/ctx/1"
        }"#;
        let req: EELACRReq = serde_json::from_str(body).unwrap();
        assert_eq!(req.ue_id, "imsi-999700000000001");
        assert_eq!(req.eas_characs.len(), 1);
        assert_eq!(
            req.app_ctxt_store_addr.as_deref(),
            Some("https://store.example.com/ctx/1")
        );
    }

    /// Missing mandatory `easCharacs` fails to deserialize.
    #[test]
    fn test_eel_acr_req_missing_eas_characs_fails() {
        assert!(serde_json::from_str::<EELACRReq>(r#"{"ueId":"imsi-1"}"#).is_err());
    }

    // ---- ACRUpdateData (TS 29.558 §8.9.6.2.2) -------------------------------

    /// Required `easId` + `actResultInfo` round-trip.
    #[test]
    fn test_acr_update_data_roundtrip() {
        let body = r#"{
            "easId":"eas-t.example.com",
            "actResultInfo":{"actResult":"SUCCESSFUL","ueId":"msisdn-1",
                "easEndPoint":{"fqdn":"eas-s.example.com"}}
        }"#;
        let req: ACRUpdateData = serde_json::from_str(body).unwrap();
        assert_eq!(req.eas_id, "eas-t.example.com");
        let info = req.act_result_info.unwrap();
        assert_eq!(info.ue_id, "msisdn-1");
        assert_eq!(
            info.eas_end_point.fqdn.as_deref(),
            Some("eas-s.example.com")
        );
    }

    /// Missing mandatory `easId` fails to deserialize.
    #[test]
    fn test_acr_update_data_missing_eas_id_fails() {
        let body = r#"{"actResultInfo":{"actResult":"SUCCESSFUL","ueId":"msisdn-1",
            "easEndPoint":{"fqdn":"eas-s.example.com"}}}"#;
        assert!(serde_json::from_str::<ACRUpdateData>(body).is_err());
    }

    /// #2319: `ACTResultInfo` requires `actResult`, `ueId` and `easEndPoint`
    /// (`TS29558_Eees_ACRStatusUpdate.yaml:146-149`).
    #[test]
    fn act_result_info_requires_its_three_members_2319() {
        for info in [
            r#"{"ueId":"msisdn-1","easEndPoint":{"fqdn":"e"}}"#,
            r#"{"actResult":"SUCCESSFUL","easEndPoint":{"fqdn":"e"}}"#,
            r#"{"actResult":"SUCCESSFUL","ueId":"msisdn-1"}"#,
        ] {
            let body = format!(r#"{{"easId":"eas-t","actResultInfo":{info}}}"#);
            assert!(
                serde_json::from_str::<ACRUpdateData>(&body).is_err(),
                "{info} must not parse"
            );
        }
    }

    // ---- AcrStatus ----------------------------------------------------------

    /// `AcrStatus` serializes as SCREAMING_SNAKE_CASE.
    #[test]
    fn test_acr_status_serialization() {
        assert_eq!(
            serde_json::to_string(&AcrStatus::Determined).unwrap(),
            r#""DETERMINED""#
        );
        assert_eq!(
            serde_json::to_string(&AcrStatus::Initiated).unwrap(),
            r#""INITIATED""#
        );
        assert_eq!(
            serde_json::to_string(&AcrStatus::Completed).unwrap(),
            r#""COMPLETED""#
        );
        assert_eq!(
            serde_json::to_string(&AcrStatus::Failed).unwrap(),
            r#""FAILED""#
        );
    }

    /// The UE-scoped state key prefers the GPSI, then the requestor identity.
    #[test]
    fn test_acr_ue_key() {
        assert_eq!(acr_ue_key(Some("imsi-1"), Some("eec1")), "ue:imsi-1");
        assert_eq!(acr_ue_key(None, Some("eec1")), "req:eec1");
        assert_eq!(acr_ue_key(Some("  "), Some("eec1")), "req:eec1");
        assert_eq!(acr_ue_key(None, None), "acr:unknown");
    }
}
