//! Namf_Communication CreateUEContext and ReleaseUEContext (TS 29.518 §5.2.2.2.3, §5.2.2.2.4):
//! another AMF hands over a UE to a gNB of this one (TS 23.502 §4.9.1.3).
//!
//! The checks of the requests and their answers are here. The handover runs on the NGAP task
//! (`ngap_path/peer_handover.rs`), which takes [`Asked`] from the queue and answers on the
//! channel in it.

use tokio::sync::oneshot;

use super::*;
use crate::ngap_types::{Cause, CauseRadioNetwork, GlobalRanNodeId, TaiListItem, TargetId};
use crate::peer_amf::ReceivedSecurity;

/// The longest the NGAP task takes for the answer to a CreateUEContext: the SMFs twice, and the
/// target gNB between them. The source AMF waits longer than this, and its gNB longer still
/// (TNGRELOCprep, TS 38.413 §8.4.1.2).
pub(crate) const PREPARATION_WAIT: std::time::Duration = std::time::Duration::from_secs(4);

/// How much longer the HTTP request waits than the NGAP task, which answers within its limit.
pub(crate) const ANSWER_MARGIN: std::time::Duration = std::time::Duration::from_secs(1);

/// A UE that another AMF hands over. No `Debug`: it has the keys.
pub(crate) struct Arrival {
    /// The `ueContextId` of the request, which the source AMF knows the UE by.
    pub(crate) ue_context_id: String,
    pub(crate) supi: String,
    /// The NF instance ID of the source AMF.
    pub(crate) source_amf: String,
    pub(crate) ue_context: Value,
    pub(crate) security: ReceivedSecurity,
    pub(crate) target: TargetId,
    pub(crate) tai: Tai5gs,
    pub(crate) cause: Cause,
    pub(crate) source_to_target: Vec<u8>,
    /// The PDU sessions with a user plane, with their Handover Required Transfer.
    pub(crate) sessions: Vec<(u8, Vec<u8>)>,
    pub(crate) radio_capability: Option<Vec<u8>>,
    pub(crate) radio_capability_for_paging: Option<Vec<u8>>,
    pub(crate) notify_uri: Option<String>,
}

/// The target gNB is ready for the UE.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Prepared {
    pub(crate) target_to_source: Vec<u8>,
    /// The sessions that go along, with their Handover Command Transfer.
    pub(crate) sessions: Vec<(u8, Vec<u8>)>,
    /// The others of the request, with their Handover Preparation Unsuccessful Transfer.
    pub(crate) failed: Vec<(u8, Vec<u8>)>,
}

/// Why the target does not take the UE.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) cause: Cause,
    /// The Target to Source Failure Transparent Container, when the target gNB gave one.
    pub(crate) container: Option<Vec<u8>>,
}

impl From<Cause> for Refusal {
    fn from(cause: Cause) -> Self {
        Self {
            cause,
            container: None,
        }
    }
}

/// What became of a request about a UE that is on its way here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForArrival {
    Done,
    /// No UE is on its way here under that ID.
    Unknown,
    /// Another AMF hands it over.
    NotTheirs,
}

/// What the NGAP task is asked for.
pub(crate) enum Asked {
    Prepare(Box<Arrival>, oneshot::Sender<Result<Prepared, Refusal>>),
    Release {
        ue_context_id: String,
        source_amf: Option<String>,
        answer: oneshot::Sender<ForArrival>,
    },
    /// The RANStatusTransfer-TransparentContainer of the source gNB, for the target gNB.
    RanStatus {
        ue_context_id: String,
        source_amf: Option<String>,
        container: Vec<u8>,
        answer: oneshot::Sender<ForArrival>,
    },
}

/// Whether `amf.inter_amf_handover` is on.
pub(crate) fn is_on() -> bool {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.inter_amf_handover
}

/// In the order of arrival, so that a release finds what was asked for before it.
static ASKED: std::sync::Mutex<Vec<Asked>> = std::sync::Mutex::new(Vec::new());

fn ask(what: Asked) {
    let mut asked = ASKED.lock().unwrap_or_else(|e| e.into_inner());
    asked.push(what);
}

pub(crate) fn take_asked() -> Vec<Asked> {
    std::mem::take(&mut *ASKED.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Why this AMF does not take the UE.
const NOT_POSSIBLE: Cause = Cause::RadioNetwork(CauseRadioNetwork::HoTargetNotAllowed);

/// PUT /namf-comm/v1/ue-contexts/{ueContextId}: prepare the handover, and answer when the target
/// gNB and the SMFs have (TS 23.502 §4.9.1.3.2 steps 3 to 12).
pub(super) async fn create_ue_context(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let production = nextgcore_sbi::security::SbiProfile::resolve().is_production();
    let nrf_uri = nextgcore_sbi::context::global_context().get_nrf_uri().await;
    create_ue_context_in(ue_context_id, request, nrf_uri.as_deref(), production).await
}

/// [`create_ue_context`] with the NRF and the profile given.
pub(crate) async fn create_ue_context_in(
    ue_context_id: &str,
    request: &SbiRequest,
    nrf_uri: Option<&str>,
    tls_required: bool,
) -> SbiResponse {
    if !is_on() {
        return refused(403, "Forbidden", "Handovers between AMFs are off");
    }
    // The body has the keys of the UE: who sent it is checked before it is read.
    let plmns: Vec<PlmnId> = {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.served_guami.iter().map(|g| g.plmn_id.clone()).collect()
    };
    let source_amf =
        match crate::peer_amf::verified_peer_amf(request, nrf_uri, &plmns, tls_required).await {
            Ok(source_amf) => source_amf,
            Err(why) => {
                log::warn!("CreateUEContext refused: {why}");
                return refused(
                    403,
                    "Forbidden",
                    "The requester is not an AMF this one trusts",
                );
            }
        };
    let arrival = match read_arrival(ue_context_id, source_amf, request) {
        Ok(arrival) => arrival,
        Err(Unusable::Malformed(response)) => return ue_context_create_error(*response),
        Err(Unusable::NotPossible(why)) => {
            log::warn!("CreateUEContext refused: {why}");
            return handover_failure(why, NOT_POSSIBLE);
        }
    };
    let supi = arrival.supi.clone();
    let (answer, answered) = oneshot::channel();
    ask(Asked::Prepare(Box::new(arrival), answer));
    match tokio::time::timeout(PREPARATION_WAIT + ANSWER_MARGIN, answered).await {
        Ok(Ok(Ok(prepared))) => created(ue_context_id, &supi, prepared),
        Ok(Ok(Err(refusal))) => handover_failure("The handover cannot be prepared", refusal),
        // The channel is closed now: the NGAP task gives a preparation up when it finds that.
        Ok(Err(_)) | Err(_) => handover_failure(
            "The handover was not prepared in time",
            Cause::RadioNetwork(CauseRadioNetwork::HoFailureInTarget5gcNgranNodeOrTargetSystem),
        ),
    }
}

/// POST /namf-comm/v1/ue-contexts/{ueContextId}/release: the source AMF gives the handover up
/// (TS 23.502 §4.9.1.4). Only a UE that has not arrived yet is released, and only for the AMF
/// that hands it over.
pub(crate) async fn release_ue_context(ue_context_id: &str, request: &SbiRequest) -> SbiResponse {
    let source_amf = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Namf_Communication ReleaseUEContext",
    ) {
        Ok(source_amf) => source_amf,
        Err(refused) => return *refused,
    };
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };
    let Some(cause) = body.get("ngapCause") else {
        return mandatory_ie_missing("ngapCause");
    };
    // TS 29.571 `NgApCause`: both members are required.
    if cause["group"].as_u64().is_none() || cause["value"].as_u64().is_none() {
        return mandatory_ie_incorrect("ngapCause", "group and value must be unsigned integers");
    }
    let (answer, answered) = oneshot::channel();
    ask(Asked::Release {
        ue_context_id: ue_context_id.to_string(),
        source_amf,
        answer,
    });
    match tokio::time::timeout(PREPARATION_WAIT, answered).await {
        Ok(Ok(ForArrival::Done)) => SbiResponse::no_content(),
        Ok(Ok(ForArrival::Unknown)) if find_ue_by_context_id(ue_context_id).is_none() => {
            context_not_found(ue_context_id)
        }
        // TS 29.518 Table 6.1.3.2.4.2.2-2.
        Ok(Ok(_)) => send_error(
            403,
            "Forbidden",
            "The UE context was not prepared by this operation, or is in use",
            Some("UNSPECIFIED"),
        ),
        Ok(Err(_)) | Err(_) => send_error(
            500,
            "Internal Server Error",
            "The release was not done in time",
            None,
        ),
    }
}

/// N1N2MessageTransfer with the RAN status of a UE that is on its way here (TS 23.502
/// §4.9.1.3.3 steps 2a to 2c). `None`: the message is another one.
pub(crate) async fn ran_status_transfer(
    ue_context_id: &str,
    request: &SbiRequest,
) -> Option<SbiResponse> {
    let body = parse_json_body(request)?;
    let info = &body["n2InfoContainer"];
    let content = &info["ranInfo"]["n2InfoContent"];
    if info["n2InformationClass"] != "RAN" || content["ngapIeType"] != "RAN_STATUS_TRANS_CONTAINER"
    {
        return None;
    }
    let operation = "Namf_Communication N1N2MessageTransfer (RAN status)";
    let source_amf = match nextgcore_sbi::owner_binding::owner_for_new_resource(request, operation)
    {
        Ok(source_amf) => source_amf,
        Err(refused) => return Some(*refused),
    };
    let container = content["ngapData"]["contentId"].as_str();
    let container = container.and_then(|id| find_binary_part(request, id));
    let Some(container) = container.filter(|c| !c.is_empty()) else {
        let name = "n2InfoContainer.ranInfo.n2InfoContent.ngapData";
        return Some(mandatory_ie_incorrect(name, "names no binary part"));
    };
    let (answer, answered) = oneshot::channel();
    ask(Asked::RanStatus {
        ue_context_id: ue_context_id.to_string(),
        source_amf,
        container,
        answer,
    });
    Some(
        match tokio::time::timeout(PREPARATION_WAIT, answered).await {
            Ok(Ok(ForArrival::Done)) => SbiResponse::ok()
                .with_json_body(&json!({ "cause": "N1_N2_TRANSFER_INITIATED" }))
                .unwrap_or_else(|e| send_error(500, "Internal Server Error", &e.to_string(), None)),
            Ok(Ok(ForArrival::NotTheirs)) => send_error(
                403,
                "Forbidden",
                "Another AMF hands the UE over",
                Some("UNSPECIFIED"),
            ),
            Ok(Ok(ForArrival::Unknown)) | Ok(Err(_)) | Err(_) => context_not_found(ue_context_id),
        },
    )
}

/// Why an [`Arrival`] cannot be read.
#[derive(Debug)]
enum Unusable {
    Malformed(Box<SbiResponse>),
    /// The request is well formed, but this AMF cannot go on with the UE.
    NotPossible(&'static str),
}

impl From<Box<SbiResponse>> for Unusable {
    fn from(response: Box<SbiResponse>) -> Self {
        Self::Malformed(response)
    }
}

fn read_arrival(
    ue_context_id: &str,
    source_amf: String,
    request: &SbiRequest,
) -> Result<Arrival, Unusable> {
    let missing = |name: &str| Unusable::Malformed(Box::new(mandatory_ie_missing(name)));
    let incorrect =
        |name: &str, why: &str| Unusable::Malformed(Box::new(mandatory_ie_incorrect(name, why)));
    let mut body = parse_json_body(request).ok_or_else(|| Box::new(malformed_body()))?;
    for member in [
        "/ueContext",
        "/targetId",
        "/targetId/ranNodeId",
        "/targetId/tai",
        "/sourceToTargetData",
        "/pduSessionList",
    ] {
        if body.pointer(member).is_none() {
            return Err(missing(&member[1..].replace('/', ".")));
        }
    }
    // An `N2InfoContent`: its NGAP IE is a part of its own.
    let part = |content: &Value, name: &str| {
        let id = content["ngapData"]["contentId"].as_str();
        id.and_then(|id| find_binary_part(request, id))
            .filter(|data| !data.is_empty())
            .ok_or_else(|| incorrect(name, "names no binary part of the request"))
    };
    let listed = body["pduSessionList"].as_array().filter(|l| !l.is_empty());
    let listed = listed
        .ok_or_else(|| incorrect("pduSessionList", "must be an array with at least one entry"))?;
    let mut sessions: Vec<(u8, Vec<u8>)> = Vec::new();
    for session in listed {
        let psi = session["pduSessionId"].as_u64();
        let psi = psi.and_then(|v| u8::try_from(v).ok());
        // TS 24.007 §11.2.3.1b: 1 to 15.
        let psi = psi
            .filter(|psi| (1..=15).contains(psi) && !sessions.iter().any(|(p, _)| p == psi))
            .ok_or_else(|| incorrect("pduSessionList", "a pduSessionId is wrong or repeated"))?;
        sessions.push((psi, part(&session["n2InfoContent"], "pduSessionList")?));
    }
    let source_to_target = part(&body["sourceToTargetData"], "sourceToTargetData")?;
    let optional = |name: &str| match body.get(name) {
        Some(content) => part(content, name).map(Some),
        None => Ok(None),
    };
    let radio_capability = optional("ueRadioCapability")?;
    let radio_capability_for_paging = optional("ueRadioCapabilityForPaging")?;

    let node = ng_ran_node_from_json(&body["targetId"]["ranNodeId"])
        .ok_or_else(|| incorrect("targetId.ranNodeId", "names no gNB and no ng-eNB"))?;
    let (plmn_id, tac) = tai_from_json(&body["targetId"]["tai"], "targetId.tai")?;
    let target = target_id(node, &plmn_id, tac);
    let cause = match body.get("ngapCause") {
        Some(cause) => cause_from_json(cause)
            .ok_or_else(|| incorrect("ngapCause", "is no cause of TS 38.413"))?,
        None => Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
    };
    let notify_uri = body["n2NotifyUri"].as_str().map(str::to_string);
    if body.get("n2NotifyUri").is_some() && notify_uri.as_deref().and_then(parse_http_uri).is_none()
    {
        return Err(incorrect("n2NotifyUri", "is no HTTP URI"));
    }

    let (integrity, ciphering, tai) = {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let tai = Tai5gs { plmn_id, tac };
        if ctx.find_served_tai(&tai).is_none() {
            return Err(Unusable::NotPossible("the target TAI is not served here"));
        }
        let (integrity, ciphering) = crate::ngap_path::allowed_nas_algorithms(&ctx);
        (integrity, ciphering, tai)
    };
    let mut ue_context = body["ueContext"].take();
    let supi = ue_context["supi"].as_str().filter(|s| !s.is_empty());
    let supi = supi
        .ok_or(Unusable::NotPossible("the UE has no SUPI"))?
        .to_string();
    let security = ReceivedSecurity::read(&ue_context, &integrity, &ciphering)
        .map_err(Unusable::NotPossible)?;
    // The keys are in `security`, and nowhere else from here on.
    if let Some(context) = ue_context.as_object_mut() {
        context.remove("seafData");
    }
    Ok(Arrival {
        ue_context_id: ue_context_id.to_string(),
        supi,
        source_amf,
        ue_context,
        security,
        target,
        tai,
        cause,
        source_to_target,
        sessions,
        radio_capability,
        radio_capability_for_paging,
        notify_uri,
    })
}

fn target_id(node: GlobalRanNodeId, plmn: &PlmnId, tac: u32) -> TargetId {
    let [_, a, b, c] = tac.to_be_bytes();
    TargetId::TargetRanNodeId {
        global_ran_node_id: node,
        selected_tai: TaiListItem {
            tai_plmn: crate::n26_build::encode_plmn_bcd(plmn),
            tai_tac: [a, b, c],
        },
    }
}

/// The 201 with the container of the target gNB and the transfers of the SMFs, each in a part of
/// its own.
fn created(ue_context_id: &str, supi: &str, prepared: Prepared) -> SbiResponse {
    const CONTAINER: &str = "targetToSource";
    let mut parts = vec![(CONTAINER.to_string(), prepared.target_to_source)];
    let mut list = |sessions: Vec<(u8, Vec<u8>)>, kind: &str| {
        let mut items = Vec::new();
        for (psi, transfer) in sessions {
            let id = format!("n2Sm{psi}");
            items.push(json!({
                "pduSessionId": psi,
                "n2InfoContent": { "ngapIeType": kind, "ngapData": { "contentId": id } },
            }));
            parts.push((id, transfer));
        }
        items
    };
    let sessions = list(prepared.sessions, "HANDOVER_CMD");
    let failed = list(prepared.failed, "HANDOVER_PREP_FAIL");
    let mut body = json!({
        "ueContext": { "supi": supi },
        "targetToSourceData": {
            "ngapIeType": "TAR_TO_SRC_CONTAINER",
            "ngapData": { "contentId": CONTAINER },
        },
        "pduSessionList": sessions,
    });
    if !failed.is_empty() {
        body["failedSessionList"] = json!(failed);
    }
    let response = match SbiResponse::with_status(201).with_json_body(&body) {
        Ok(response) => response,
        Err(e) => return send_error(500, "Internal Server Error", &e.to_string(), None),
    };
    let location = format!("/namf-comm/v1/ue-contexts/{ue_context_id}");
    let response = response.with_header("location", location);
    parts.into_iter().fold(response, |response, (id, data)| {
        let kind = nextgcore_sbi::constants::content_type::APPLICATION_NGAP;
        response.with_part(SbiPart::with_content(id, kind, bytes::Bytes::from(data)))
    })
}

/// A `UeContextCreateError` of TS 29.518 §5.2.2.2.3.1 step 2b.
fn refused(status: u16, title: &str, why: &str) -> SbiResponse {
    ue_context_create_error(send_error(status, title, why, Some("HANDOVER_FAILURE")))
}

/// 403 HANDOVER_FAILURE with the cause and the container for the source gNB.
fn handover_failure(why: &str, refusal: impl Into<Refusal>) -> SbiResponse {
    const CONTAINER: &str = "targetToSourceFailure";
    let Refusal { cause, container } = refusal.into();
    let mut response = refused(403, "Forbidden", why);
    let error = response.http.content.as_deref();
    if let Some(Ok(mut error)) = error.map(serde_json::from_str::<Value>) {
        error["ngapCause"] = cause_json(cause);
        if container.is_some() {
            error["targetToSourceFailureData"] = json!({
                "ngapIeType": "TAR_TO_SRC_FAIL_CONTAINER",
                "ngapData": { "contentId": CONTAINER },
            });
        }
        response.http.content = Some(error.to_string());
    }
    let Some(container) = container else {
        return response;
    };
    let kind = nextgcore_sbi::constants::content_type::APPLICATION_NGAP;
    response.with_part(SbiPart::with_content(CONTAINER, kind, container.into()))
}

/// `NgApCause` (TS 29.571): the group in the order of the CHOICE, and the value in it.
pub(super) fn cause_json(cause: Cause) -> Value {
    let (group, value) = match cause {
        Cause::RadioNetwork(c) => (0, c as i64),
        Cause::Transport(c) => (1, c as i64),
        Cause::Nas(c) => (2, c as i64),
        Cause::Protocol(c) => (3, c as i64),
        Cause::Misc(c) => (4, c as i64),
    };
    json!({ "group": group, "value": value })
}

/// The reverse of [`cause_json`]. A value that this AMF does not know is unspecified in its
/// group.
pub(super) fn cause_from_json(cause: &Value) -> Option<Cause> {
    use crate::ngap_types::{CauseMisc, CauseNas, CauseProtocol, CauseTransport};
    let value = i64::try_from(cause["value"].as_u64()?).ok()?;
    Some(match cause["group"].as_u64()? {
        0 => Cause::RadioNetwork(
            CauseRadioNetwork::try_from(value).unwrap_or(CauseRadioNetwork::Unspecified),
        ),
        1 => Cause::Transport(match value {
            0 => CauseTransport::TransportResourceUnavailable,
            _ => CauseTransport::Unspecified,
        }),
        2 => Cause::Nas(CauseNas::Unspecified),
        3 => Cause::Protocol(CauseProtocol::try_from(value).unwrap_or(CauseProtocol::Unspecified)),
        4 => Cause::Misc(CauseMisc::try_from(value).unwrap_or(CauseMisc::Unspecified)),
        _ => return None,
    })
}

/// N2InfoNotify to the source AMF: the UE is here, and `to_release` are the PDU sessions that did
/// not come along (TS 29.518 §5.2.2.3.6.2). The connection is the AMF's own, with its certificate
/// or its access token: the other AMF takes this only from the one it handed the UE to.
pub(crate) async fn notify_completed(
    uri: &str,
    ue_context_id: &str,
    to_release: &[u8],
) -> crate::sbi_path::SbiResult<()> {
    use crate::sbi_path::SbiError;
    let (host, port, path) =
        parse_http_uri(uri).ok_or_else(|| SbiError::RequestFailed("invalid n2NotifyUri".into()))?;
    let mut body = json!({
        "n2NotifySubscriptionId": ue_context_id,
        "notifyReason": "HANDOVER_COMPLETED",
    });
    if !to_release.is_empty() {
        body["toReleaseSessionList"] = json!(to_release);
    }
    let client = crate::attach_oauth2(
        notify_client(&host, port),
        nextgcore_sbi::types::NfType::Amf,
    );
    let callback = nextgcore_sbi::callback::Callback::NAMF_COMMUNICATION_N2_INFO;
    let answer = client.notify_json(callback, &path, &body).await;
    let answer = answer.map_err(|e| SbiError::RequestFailed(format!("N2InfoNotify: {e}")))?;
    if answer.is_success() {
        return Ok(());
    }
    Err(SbiError::PeerStatus {
        what: "N2InfoNotify".to_string(),
        status: answer.status,
        cause: None,
        retry_after: None,
    })
}
