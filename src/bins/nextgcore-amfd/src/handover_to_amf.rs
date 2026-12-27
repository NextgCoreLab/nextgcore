//! Namf_Communication toward the AMF that a UE is handed over to (TS 23.502 §4.9.1.3, §4.9.1.4;
//! TS 29.518 §5.2.2.2.3, §5.2.2.2.4), and the N2InfoNotify that this AMF gives back.
//!
//! The requests and what their answers mean are here. The handover runs on the NGAP task
//! (`ngap_path/departure.rs`).

use super::inter_amf_handover::{cause_from_json, cause_json, Prepared, Refusal};
use super::*;
use crate::ngap_types::{Cause, CauseRadioNetwork, HandoverRequired};
use crate::peer_amf::NRF_WAIT;
use crate::sbi_path::SbiError as PeerError;
use nextgcore_sbi::constants::content_type::APPLICATION_NGAP;
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::security::{sbi_client_config_for_profile, SbiProfile};
use nextgcore_sbi::types::NfType;

/// The longest that the other AMF has for its answer to a CreateUEContext. The one of this
/// software answers within 6 s ([`super::inter_amf_handover`]): a source that gives up earlier
/// would leave a UE prepared there. The source gNB waits longer than this and [`NRF_WAIT`]
/// together (TNGRELOCprep, TS 38.413 §8.4.1.2).
pub(crate) const ANSWER_WAIT: std::time::Duration = {
    use super::inter_amf_handover::{ANSWER_MARGIN, PREPARATION_WAIT};
    let there = NRF_WAIT.as_secs() + PREPARATION_WAIT.as_secs() + ANSWER_MARGIN.as_secs();
    std::time::Duration::from_secs(there + 1)
};

/// To set up a connection. Nothing was sent when it takes longer.
const CONNECT_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
/// For the requests that need no gNB and no SMF.
const SHORT_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// The AMF that a UE is handed over to, as the NRF names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TargetAmf {
    pub(crate) nf_instance_id: String,
    pub(crate) host: String,
    pub(crate) port: u16,
}

/// Why a handover was not prepared at the other AMF.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotPrepared {
    /// Nothing of the request left this AMF.
    NotSent(String),
    /// The other AMF says no. It has nothing of the UE.
    Refused(Refusal),
    /// It can have the UE prepared: it has to be told that the handover is given up.
    Unknown(String),
}

/// Whether `amf.security.horizontal_derivation_at_handover` is on.
pub(crate) fn derives_kamf() -> bool {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.horizontal_derivation_at_handover
}

/// The keys that go with a UE (TS 33.501 §6.9.2.3.3). No `Debug`.
pub(crate) enum HandedKeys {
    /// The K_AMF in use and its next hop.
    InUse,
    /// The K_AMF in use, of which the gNB has no key yet, and a K_gNB of it.
    NewAsKey([u8; 32]),
    /// A K_AMF derived from the one in use, and a K_gNB of it.
    Derived { kamf: [u8; 32], kgnb: [u8; 32] },
}

impl HandedKeys {
    /// Annex A.13 with the downlink NAS COUNT of `ue`, and Annex A.9 with COUNT 2^32-1.
    pub(crate) fn derived(ue: &AmfUe) -> Self {
        use nextgcore_crypt::kdf;
        const ACCESS_3GPP: u8 = 1;
        let direction = kdf::KAMF_PRIME_DIRECTION_DOWNLINK;
        let kamf = kdf::nextgcore_kdf_kamf_prime(&ue.kamf, direction, ue.dl_count);
        let kgnb = kdf::nextgcore_kdf_kgnb_and_kn3iwf(&kamf, u32::MAX, ACCESS_3GPP);
        Self::Derived { kamf, kgnb }
    }

    fn seaf_data(&self, ue: &AmfUe) -> Value {
        let mut data = seaf_data_json(ue);
        let (nh, ncc) = match self {
            Self::InUse => (&ue.nh, ue.nhcc),
            Self::NewAsKey(kgnb) | Self::Derived { kgnb, .. } => (kgnb, 0),
        };
        data["nh"] = json!(hexadecimal(nh));
        data["ncc"] = json!(ncc);
        if ncc == 0 && !matches!(self, Self::InUse) {
            data["keyAmfChangeInd"] = json!(true);
        }
        if let Self::Derived { kamf, .. } = self {
            data["keyAmf"]["keyVal"] = json!(hexadecimal(kamf));
            data["keyAmfHDerivationInd"] = json!(true);
        }
        data
    }
}

/// What a handover to another AMF puts on the record of the UE, from the CreateUEContext to its
/// end. The Namf server answers by it.
#[derive(Clone)]
pub(crate) struct HandoverAway {
    /// The NF instance ID of the other AMF.
    pub(crate) amf: String,
    /// The secret of the `n2NotifyUri`.
    pub(crate) token: String,
    /// The source gNB has the HANDOVER COMMAND: the UE can be at the other AMF.
    commanded: bool,
    /// The other AMF has said that the UE is there.
    arrived: bool,
}

/// Without the token.
impl std::fmt::Debug for HandoverAway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandoverAway")
            .field("amf", &self.amf)
            .field("commanded", &self.commanded)
            .field("arrived", &self.arrived)
            .finish_non_exhaustive()
    }
}

impl HandoverAway {
    pub(crate) fn arrived(&self) -> bool {
        self.arrived
    }

    pub(super) fn set_arrived(&mut self) {
        self.arrived = true;
    }

    #[cfg(test)]
    pub(crate) fn of_a_test(commanded: bool, arrived: bool) -> Self {
        Self {
            amf: "other-amf".to_string(),
            token: "token".to_string(),
            commanded,
            arrived,
        }
    }

    pub(crate) fn to(amf: &TargetAmf) -> Self {
        Self {
            amf: amf.nf_instance_id.clone(),
            token: crate::sbi_path::new_callback_token(),
            commanded: false,
            arrived: false,
        }
    }

    /// A registration that goes on at `amf` ([`super::amf_reallocation`]). It can be there from
    /// the first octet on, so no NAS message is sent to the UE from here any more.
    pub(crate) fn with_registration(amf: &TargetAmf) -> Self {
        Self {
            commanded: true,
            ..Self::to(amf)
        }
    }
}

/// A CreateUEContext that is ready to go. No `Debug`: it has the keys.
pub(crate) struct Offer {
    request: SbiRequest,
    /// The PDU sessions that the context names.
    pub(crate) sessions: Vec<u8>,
    /// The PDU sessions whose user plane is handed over.
    pub(crate) offered: Vec<u8>,
    /// The event subscriptions that go along.
    pub(crate) subscriptions: Vec<String>,
}

impl Offer {
    /// The CreateUEContext for `ue`, with `keys` and the downlink NAS COUNT that `ue` has now.
    /// `None` when no PDU session of `required` can go along.
    pub(crate) fn new(
        ue: &AmfUe,
        keys: &HandedKeys,
        away: &HandoverAway,
        required: &HandoverRequired,
        target_id: Value,
    ) -> Option<Self> {
        let supi = ue.supi.as_deref()?;
        let held = {
            let ctx = amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.sess_list_for_ue(ue.id)
        };
        let mut ue_context = build_ue_context_json(ue, &held);
        let sessions = transferred_psis(&ue_context);
        let handed_over = event_subscriptions_handed_over(ue);
        let list = event_subscription_list(&handed_over, ue);
        if !list.is_empty() {
            ue_context["eventSubscriptionList"] = json!(list);
        }
        ue_context["seafData"] = keys.seaf_data(ue);

        let mut parts: Vec<SbiPart> = Vec::new();
        let mut content = |kind: &str, id: String, data: &[u8]| {
            let of = json!({ "ngapIeType": kind, "ngapData": { "contentId": id } });
            let data = bytes::Bytes::copy_from_slice(data);
            parts.push(SbiPart::with_content(id, APPLICATION_NGAP, data));
            of
        };
        let mut offered: Vec<u8> = Vec::new();
        let mut list = Vec::new();
        for item in &required.pdu_session_list {
            let psi = item.pdu_session_id;
            if !sessions.contains(&psi) || offered.contains(&psi) {
                continue;
            }
            offered.push(psi);
            list.push(json!({
                "pduSessionId": psi,
                "n2InfoContent":
                    content("HANDOVER_REQUIRED", format!("n2Sm{psi}"), &item.transfer),
            }));
        }
        if offered.is_empty() {
            return None;
        }
        let container = &required.source_to_target_container;
        let plmn = &ue.nr_tai.plmn_id;
        let mut body = json!({
            "ueContext": ue_context,
            "targetId": target_id,
            "sourceToTargetData":
                content("SRC_TO_TAR_CONTAINER", "sourceToTarget".to_string(), container),
            "pduSessionList": list,
            "n2NotifyUri": crate::sbi_path::n2_notify_uri(ue.id, &away.token),
            "ngapCause": cause_json(required.cause),
            "servingNetwork": { "mcc": plmn.mcc(), "mnc": plmn.mnc() },
        });
        if let Some(nid) = &ue.snpn_nid {
            body["servingNetwork"]["nid"] = json!(nid);
        }
        for (name, kind, held) in [
            (
                "ueRadioCapability",
                "UE_RADIO_CAPABILITY",
                &ue.ue_radio_capability,
            ),
            (
                "ueRadioCapabilityForPaging",
                "UE_RADIO_CAPABILITY_FOR_PAGING",
                &ue.ue_radio_capability_for_paging,
            ),
        ] {
            if !held.is_empty() {
                body[name] = content(kind, name.to_string(), held);
            }
        }
        let request = SbiRequest::put(path_of(supi, "")).with_json_body(&body);
        Some(Self {
            request: parts.into_iter().fold(request.ok()?, SbiRequest::with_part),
            sessions,
            offered,
            subscriptions: own_subscriptions(&handed_over),
        })
    }
}

fn path_of(supi: &str, what: &str) -> String {
    format!("/namf-comm/v1/ue-contexts/{supi}{what}")
}

/// The `SeafData` of `ue` without a next hop (TS 29.518 §6.1.6.2.49).
pub(super) fn seaf_data_json(ue: &AmfUe) -> Value {
    json!({
        "ngKsi": {
            "tsc": if ue.nas_tsc == 0 { "NATIVE" } else { "MAPPED" },
            "ksi": ue.nas_ksi,
        },
        "keyAmf": { "keyType": "KAMF", "keyVal": hexadecimal(&ue.kamf) },
    })
}

/// Whether the request that failed with `e` never left this AMF: [`TargetAmf`] uses no SCP, and a
/// TLS error is one of the configuration or of the handshake.
pub(super) fn is_not_sent(e: &SbiError) -> bool {
    use SbiError::{ConnectionError, TlsError, UnexpectedPeer};
    matches!(e, UnexpectedPeer(_) | ConnectionError(_) | TlsError(_))
}

fn hexadecimal(key: &[u8]) -> String {
    key.iter().map(|octet| format!("{octet:02x}")).collect()
}

impl TargetAmf {
    /// A client that reaches this AMF only: no SCP and no redirect, which would give the keys to
    /// another one. The server has to prove by its certificate to be the instance that the NRF
    /// names. The `dev` profile has no TLS to do that with.
    fn client(&self, wait: std::time::Duration) -> SbiClient {
        crate::attach_oauth2(self.client_without_token(wait), NfType::Amf)
    }

    /// [`Self::client`] for a callback, for which the NRF issues no access token (TS 33.501
    /// §13.4.1).
    pub(super) fn client_without_token(&self, wait: std::time::Duration) -> SbiClient {
        let profile = SbiProfile::resolve();
        let limit = crate::sbi_path::max_response_body_for(NfType::Amf);
        let config = sbi_client_config_for_profile(&self.host, self.port, profile)
            .with_connect_timeout(CONNECT_WAIT)
            .with_request_timeout(wait)
            .with_max_response_body(limit);
        let client = SbiClient::new(config).without_redirects();
        if profile == SbiProfile::Dev {
            return client;
        }
        client.with_expected_peer(&self.nf_instance_id, NfType::Amf)
    }

    /// CreateUEContext (TS 29.518 §5.2.2.2.3.1), once: it is not for another AMF, and a second
    /// one would start the preparation again. `wait` is [`ANSWER_WAIT`].
    pub(crate) async fn create(
        &self,
        offer: Offer,
        wait: std::time::Duration,
    ) -> Result<Prepared, NotPrepared> {
        let Offer {
            request, offered, ..
        } = offer;
        let client = self.client(wait);
        let answer = tokio::time::timeout(wait, client.send_request(request)).await;
        let response = match answer {
            Err(_) => return Err(NotPrepared::Unknown("it does not answer".into())),
            Ok(Err(e)) if is_not_sent(&e) => return Err(NotPrepared::NotSent(e.to_string())),
            Ok(Err(e)) => return Err(NotPrepared::Unknown(e.to_string())),
            Ok(Ok(response)) => response,
        };
        match response.status {
            201 => read_prepared(&response, &offered)
                .ok_or_else(|| NotPrepared::Unknown("its 201 cannot be used".into())),
            300..=499 => {
                let body = response.http.content.as_deref();
                let body = body.and_then(|b| serde_json::from_str::<Value>(b).ok());
                let body = body.unwrap_or_default();
                Err(NotPrepared::Refused(Refusal {
                    cause: cause_from_json(&body["ngapCause"]).unwrap_or(IN_TARGET),
                    container: part_of(&response, &body["targetToSourceFailureData"]),
                }))
            }
            status => Err(NotPrepared::Unknown(format!("it answers {status}"))),
        }
    }

    /// ReleaseUEContext (TS 29.518 §5.2.2.2.4.1): the handover of the UE is given up.
    pub(crate) async fn release(&self, supi: &str) {
        let cause = Cause::RadioNetwork(CauseRadioNetwork::HandoverCancelled);
        let body = json!({ "supi": supi, "ngapCause": cause_json(cause) });
        let what = "ReleaseUEContext";
        let released = crate::sbi_path::retry_peer_update(what, || async {
            let request = SbiRequest::post(path_of(supi, "/release")).with_json_body(&body);
            let request = request.map_err(|e| PeerError::RequestFailed(e.to_string()))?;
            self.ask(what, request).await
        });
        let _ = released.await;
    }

    /// The RANStatusTransfer-TransparentContainer of the source gNB (TS 23.502 §4.9.1.3.3 step
    /// 2b), once: the UE does not wait for it.
    pub(crate) async fn ran_status(&self, supi: &str, container: Vec<u8>) {
        const ID: &str = "ranStatus";
        let body = json!({ "n2InfoContainer": {
            "n2InformationClass": "RAN",
            "ranInfo": { "n2InfoContent": {
                "ngapIeType": "RAN_STATUS_TRANS_CONTAINER",
                "ngapData": { "contentId": ID },
            }},
        }});
        let what = "The transfer of the RAN status";
        let Ok(request) = SbiRequest::post(path_of(supi, "/n1-n2-messages")).with_json_body(&body)
        else {
            return;
        };
        let part = SbiPart::with_content(ID, APPLICATION_NGAP, container.into());
        if let Err(e) = self.ask(what, request.with_part(part)).await {
            log::warn!("{what} to AMF {} failed: {e}", self.nf_instance_id);
        }
    }

    async fn ask(&self, what: &str, request: SbiRequest) -> crate::sbi_path::SbiResult<()> {
        let client = self.client(SHORT_WAIT);
        let answer = tokio::time::timeout(SHORT_WAIT, client.send_request(request)).await;
        let answer = answer.unwrap_or(Err(SbiError::Timeout));
        let answer = answer.map_err(|e| PeerError::RequestFailed(format!("{what}: {e}")))?;
        if answer.is_success() {
            return Ok(());
        }
        Err(PeerError::PeerStatus {
            what: what.to_string(),
            status: answer.status,
            cause: None,
            retry_after: None,
        })
    }
}

/// When the other AMF gives no cause.
pub(crate) const IN_TARGET: Cause =
    Cause::RadioNetwork(CauseRadioNetwork::HoFailureInTarget5gcNgranNodeOrTargetSystem);

/// The octets that the `N2InfoContent` `content` of `response` names.
fn part_of(response: &SbiResponse, content: &Value) -> Option<Vec<u8>> {
    let id = content["ngapData"]["contentId"].as_str()?;
    let mut parts = response.http.parts.iter();
    let part = parts.find(|p| p.content_id.as_deref() == Some(id))?;
    (!part.data.is_empty()).then(|| part.data.to_vec())
}

/// A `UeContextCreatedData`, as far as it is about the `offered` PDU sessions. `None` when it
/// has no container for the source gNB or takes none of them.
fn read_prepared(response: &SbiResponse, offered: &[u8]) -> Option<Prepared> {
    let body: Value = serde_json::from_str(response.http.content.as_deref()?).ok()?;
    let part = |content: &Value| part_of(response, content);
    let list = |name: &str| {
        let mut sessions: Vec<(u8, Vec<u8>)> = Vec::new();
        for session in body[name].as_array().into_iter().flatten() {
            let psi = session["pduSessionId"].as_u64();
            let Some(psi) = psi.and_then(|psi| u8::try_from(psi).ok()) else {
                continue;
            };
            let is_new = offered.contains(&psi) && !sessions.iter().any(|(p, _)| *p == psi);
            if let Some(transfer) = part(&session["n2InfoContent"]).filter(|_| is_new) {
                sessions.push((psi, transfer));
            }
        }
        sessions
    };
    let sessions = list("pduSessionList");
    let mut failed = list("failedSessionList");
    failed.retain(|(psi, _)| !sessions.iter().any(|(p, _)| p == psi));
    let target_to_source = part(&body["targetToSourceData"])?;
    (!sessions.is_empty()).then_some(Prepared {
        target_to_source,
        sessions,
        failed,
    })
}

/// The source gNB has the HANDOVER COMMAND: UE `ue_id` can be at the other AMF from now on, with
/// `sessions` and `subscriptions`.
pub(crate) fn may_arrive(ue_id: u64, sessions: Vec<u8>, subscriptions: Vec<String>) {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.amf_ue_with_mut(ue_id, |ue| {
        if let Some(away) = ue.handover_away.as_mut() {
            away.commanded = true;
        }
        ue.handed_over_event_subscriptions = subscriptions;
        ue.moving_away = Some(crate::context::MovingAway {
            sessions,
            transfers: 1,
            ..Default::default()
        });
    });
}

/// The handover of UE `ue_id` is over, and the UE is here. False, and nothing is changed, when
/// the other AMF or the UDM has said that it is there: decided in one step with what they say.
pub(crate) fn stays(ue_id: u64) -> bool {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    let to_correct = ctx.amf_ue_with_mut(ue_id, |ue| {
        if is_elsewhere(ue) {
            return None;
        }
        ue.handover_away = None;
        let is_moving = ue.moving_away.is_some();
        Some(is_moving.then(|| super::end_transfer(ue_id, ue, now).1))
    });
    match to_correct {
        Some(None) => false,
        Some(Some(Some(psis))) if psis != 0 => {
            ctx.smf_correction_add(ue_id, psis);
            true
        }
        _ => true,
    }
}

/// Whether the other AMF or the UDM has said that the UE is at the other AMF.
pub(crate) fn is_elsewhere(ue: &AmfUe) -> bool {
    let moving = ue.moving_away.as_ref();
    moving.is_some_and(|m| m.other_amf_registered.is_some())
        || ue.handover_away.as_ref().is_some_and(|away| away.arrived)
}

/// Whether the UE can be at the other AMF. No NAS message is sent to it from here then: that
/// AMF goes on with the downlink NAS COUNT it was given, and a COUNT must not be used twice
/// with one key (TS 33.501 §6.4.3.1).
pub(crate) fn may_be_elsewhere(ue: &AmfUe) -> bool {
    let away = ue.handover_away.as_ref();
    away.is_some_and(|away| away.commanded || away.arrived)
}

/// Whether `ue` is in the handover with `token`.
pub(super) fn is_with_token(ue: &AmfUe, token: &str) -> bool {
    let away = ue.handover_away.as_ref();
    away.is_some_and(|away| nextgcore_sbi::callback_auth::token_eq(&away.token, token))
}

/// Whether the UE is being handed over to another AMF: it gets no message then, and a producer
/// of one has to keep it (TS 29.518 Table 6.1.7.3-1).
pub(super) fn is_leaving(ue: &AmfUe) -> bool {
    ue.handover_away.is_some()
}

pub(super) const HANDOVER_ONGOING: &str = "TEMPORARY_REJECT_HANDOVER_ONGOING";

/// Whether `token` is the one of the `n2NotifyUri` for UE `ue_id`, and the other AMF then.
fn target_of_token(ue_id: &str, token: &str) -> Option<(u64, HandoverAway)> {
    let ue_id: u64 = ue_id.parse().ok()?;
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let away = ctx.amf_ue_with_mut(ue_id, |ue| ue.handover_away.as_deref().cloned());
    away.flatten()
        .filter(|away| nextgcore_sbi::callback_auth::token_eq(&away.token, token))
        .map(|away| (ue_id, away))
}

/// Whether an N2InfoNotify without an access token is taken: from the AMF itself that the UE is
/// handed over to, by its certificate.
pub(super) fn is_from_target(
    ue_id: &str,
    token: &str,
    peer: &nextgcore_sbi::callback_auth::VerifiedPeer,
) -> bool {
    use nextgcore_sbi::owner_binding::same_nf_instance_id;
    peer.has_nf_type("AMF")
        && target_of_token(ue_id, token)
            .is_some_and(|(_, away)| same_nf_instance_id(&away.amf, &peer.nf_instance_id))
}

/// N2InfoNotify (TS 29.518 §5.2.2.3.6.2): the UE is at the other AMF. Only that AMF can say so,
/// whoever else has the URI. The UE and its context are dropped here, and the PDU sessions that
/// did not go along are released.
pub(super) fn handover_completed(ue_id: &str, token: &str, request: &SbiRequest) -> SbiResponse {
    let Some((ue_id, away)) = target_of_token(ue_id, token) else {
        return send_error(
            404,
            "Not Found",
            "no handover with that token",
            Some("CONTEXT_NOT_FOUND"),
        );
    };
    let caller = nextgcore_sbi::owner_binding::verified_consumer_id_with(request, true);
    let is_target = matches!(&caller, Ok(Some(id))
        if nextgcore_sbi::owner_binding::same_nf_instance_id(id, &away.amf));
    if !is_target {
        log::warn!("UE {ue_id}: an N2InfoNotify that is not from the AMF it goes to is refused");
        return send_error(
            403,
            "Forbidden",
            "The UE was not handed over to the sender",
            Some("UNSPECIFIED"),
        );
    }
    let Some(body) = parse_json_body(request) else {
        return malformed_body();
    };
    if body["n2NotifySubscriptionId"].as_str().is_none() {
        return mandatory_ie_missing("n2NotifySubscriptionId");
    }
    match body["notifyReason"].as_str() {
        Some("HANDOVER_COMPLETED") => {}
        Some(_) => return optional_ie_incorrect("notifyReason", "not HANDOVER_COMPLETED"),
        None => return mandatory_ie_missing("notifyReason"),
    }
    let to_release = match body.get("toReleaseSessionList") {
        None => Vec::new(),
        Some(list) => match pdu_session_ids(list, "toReleaseSessionList") {
            Ok(list) => list,
            Err(refused) => return *refused,
        },
    };
    if away.arrived {
        return SbiResponse::no_content();
    }
    let moved = crate::context::MovedAway::default();
    if !complete_move(ue_id, &to_release, moved, Some(token)) {
        // Another one can have been faster.
        let now = target_of_token(&ue_id.to_string(), token);
        if now.is_some_and(|(_, away)| away.arrived) {
            return SbiResponse::no_content();
        }
        return send_error(
            403,
            "Forbidden",
            "The UE has not been sent there yet",
            Some("UNSPECIFIED"),
        );
    }
    log::info!("UE {ue_id} is at AMF {} now", away.amf);
    SbiResponse::no_content()
}
